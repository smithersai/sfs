//! Everything slow happens here, on threads that hold no file-system lock. A request names what it
//! needs; one fetch serves every waiter; urgent work (a person's `read`) always has threads that
//! prefetching cannot take.

const std = @import("std");
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const cache_mod = @import("cache.zig");
const Oid = tree.Oid;

pub const Error = error{ Offline, NotFound, Denied, Corrupt, Io, OutOfMemory };
pub const Want = struct { oid: Oid, size: u64 };

/// Where a project's objects come from: the Hub, or a Git repository on this machine.
pub const Provider = struct {
    ctx: *anyopaque,
    vt: *const struct {
        /// Verify and deliver one directory, or with `deep` everything below it.
        list: *const fn (ctx: *anyopaque, oid: Oid, deep: bool, sink: tree.Sink) Error!void,
        /// Deliver contents into the cache. Objects may arrive in any order.
        blobs: *const fn (ctx: *anyopaque, wants: []const Want, cache: *cache_mod.BlobCache) Error!void,
        max_batch: usize = 256,
        max_batch_bytes: u64 = 8 << 20,
    },
};

pub const Source = struct {
    provider: Provider,
    sink: tree.Sink,
};

pub const Need = union(enum) {
    tree: struct { src: *Source, oid: Oid },
    deep: struct { src: *Source, oid: Oid },
    blob: struct { src: *Source, oid: Oid, size: u64 },
    /// Other slow work, run once per (fn, ctx, arg).
    call: struct { run: *const fn (ctx: *anyopaque, arg: usize) Error!void, ctx: *anyopaque, arg: usize },

    const Key = struct { tag: u8, a: usize, b: usize, oid: Oid };
    fn key(self: Need) Key {
        return switch (self) {
            .tree => |t| .{ .tag = 0, .a = @intFromPtr(t.src), .b = 0, .oid = t.oid },
            .deep => |t| .{ .tag = 1, .a = @intFromPtr(t.src), .b = 0, .oid = t.oid },
            .blob => |t| .{ .tag = 2, .a = 0, .b = 0, .oid = t.oid },
            .call => |x| .{ .tag = 3, .a = @intFromPtr(x.run) ^ @intFromPtr(x.ctx), .b = x.arg, .oid = tree.zero_oid },
        };
    }
};

pub const Waiter = struct {
    ctx: *anyopaque,
    /// Called on a fetch thread, with no lock held, once the need is met or has failed.
    wake: *const fn (ctx: *anyopaque, err: ?Error) void,
};

pub const Fetcher = struct {
    gpa: std.mem.Allocator,
    cache: *cache_mod.BlobCache,
    mu: sys.Mutex = .{},
    cv: sys.Cond = .{},
    flights: std.AutoHashMapUnmanaged(Need.Key, *Flight) = .{},
    urgent: Queue = .{},
    later: Queue = .{},
    background_busy: usize = 0,
    stopping: bool = false,
    threads: [thread_count]std.Thread = undefined,
    started: usize = 0,
    stats: Stats = .{},

    pub const thread_count = 12;
    /// Threads that only take urgent work.
    const reserved = 4;
    const Stats = struct { batches: u64 = 0, blobs: u64 = 0, bytes: u64 = 0, trees: u64 = 0, failures: u64 = 0 };

    const Flight = struct {
        need: Need,
        state: enum { queued, running } = .queued,
        waiters: std.ArrayListUnmanaged(Waiter) = .empty,
        /// The background queue still points here, so completion must not free it.
        in_later: bool = false,
    };

    /// First in, first out, without moving elements on every pop.
    const Queue = struct {
        items: std.ArrayListUnmanaged(*Flight) = .empty,
        head: usize = 0,
        fn push(q: *Queue, gpa: std.mem.Allocator, f: *Flight) !void {
            if (q.head > 1024 and q.head * 2 > q.items.items.len) {
                const rest = q.items.items.len - q.head;
                std.mem.copyForwards(*Flight, q.items.items[0..rest], q.items.items[q.head..]);
                q.items.items.len = rest;
                q.head = 0;
            }
            try q.items.append(gpa, f);
        }
        fn peek(q: *Queue) ?*Flight {
            return if (q.head < q.items.items.len) q.items.items[q.head] else null;
        }
        fn len(q: *const Queue) usize {
            return q.items.items.len - q.head;
        }
    };

    pub fn start(self: *Fetcher) !void {
        for (0..thread_count) |i| {
            self.threads[i] = try std.Thread.spawn(.{ .stack_size = 1 << 20 }, loop, .{ self, i });
            self.started = i + 1;
        }
    }

    /// Stop taking work, fail what is queued and wait for what is running.
    pub fn stop(self: *Fetcher) void {
        self.mu.lock();
        self.stopping = true;
        self.cv.broadcast();
        self.mu.unlock();
        for (self.threads[0..self.started]) |t| t.join();
        self.started = 0;
        // Promoted and completed: only the background queue still names these.
        for (self.later.items.items[self.later.head..]) |f| self.release(f);
        while (true) {
            self.mu.lock();
            var it = self.flights.iterator();
            const kv = it.next() orelse {
                self.mu.unlock();
                break;
            };
            const f = kv.value_ptr.*;
            _ = self.flights.remove(kv.key_ptr.*);
            self.mu.unlock();
            for (f.waiters.items) |w| w.wake(w.ctx, error.Offline);
            f.waiters.deinit(self.gpa);
            self.gpa.destroy(f);
        }
        self.flights.deinit(self.gpa);
        self.urgent.items.deinit(self.gpa);
        self.later.items.deinit(self.gpa);
    }

    /// Ask for something. With a waiter the request is urgent. Joins a fetch already in flight.
    pub fn request(self: *Fetcher, need: Need, waiter: ?Waiter) Error!void {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.stopping) return error.Offline;
        if (waiter == null and self.later.len() > 200_000) return;
        const gop = try self.flights.getOrPut(self.gpa, need.key());
        if (!gop.found_existing) {
            const f = self.gpa.create(Flight) catch {
                _ = self.flights.remove(need.key());
                return error.OutOfMemory;
            };
            f.* = .{ .need = need };
            gop.value_ptr.* = f;
        }
        const f = gop.value_ptr.*;
        const promoted = waiter != null and f.waiters.items.len == 0 and f.state == .queued;
        if (waiter) |w| try f.waiters.append(self.gpa, w);
        // A promoted flight stays in the background queue; `take` skips it there by its state.
        if (!gop.found_existing or promoted) {
            try (if (waiter != null) &self.urgent else &self.later).push(self.gpa, f);
            if (waiter == null) f.in_later = true;
            self.cv.signal();
        }
    }

    pub fn pendingBackground(self: *Fetcher) usize {
        self.mu.lock();
        defer self.mu.unlock();
        return self.later.len();
    }

    fn loop(self: *Fetcher, index: usize) void {
        var batch: std.ArrayListUnmanaged(*Flight) = .empty;
        defer batch.deinit(self.gpa);
        self.mu.lock();
        while (true) {
            if (self.stopping) break;
            var background = false;
            if (!self.take(&self.urgent, &batch)) {
                if (index < reserved or !self.take(&self.later, &batch)) {
                    self.cv.wait(&self.mu);
                    // `signal` may wake a reserved thread for background work it must refuse.
                    if (index < reserved and self.urgent.peek() == null and self.later.peek() != null) self.cv.signal();
                    continue;
                }
                background = true;
                self.background_busy += 1;
            }
            self.mu.unlock();
            self.runBatch(batch.items);
            self.mu.lock();
            if (background) self.background_busy -= 1;
            batch.clearRetainingCapacity();
        }
        self.mu.unlock();
    }

    /// Take one item, or for contents as many of one project as fit a batch.
    fn take(self: *Fetcher, q: *Queue, batch: *std.ArrayListUnmanaged(*Flight)) bool {
        var bytes: u64 = 0;
        while (q.peek()) |f| {
            if (f.state != .queued) {
                q.head += 1; // promoted, and already taken from the urgent queue
                f.in_later = false;
                self.release(f);
                continue;
            }
            if (batch.items.len > 0) {
                const first = batch.items[0].need;
                if (first != .blob or f.need != .blob or first.blob.src != f.need.blob.src) break;
                const vt = first.blob.src.provider.vt;
                if (batch.items.len >= vt.max_batch or bytes + f.need.blob.size > vt.max_batch_bytes) break;
            }
            batch.append(self.gpa, f) catch break;
            q.head += 1;
            if (q == &self.later) f.in_later = false;
            f.state = .running;
            if (f.need == .blob) bytes += f.need.blob.size;
        }
        return batch.items.len > 0;
    }

    fn release(self: *Fetcher, f: *Flight) void {
        // No flight entry left means it completed while the background queue still named it.
        if (self.flights.get(f.need.key()) != f) {
            f.waiters.deinit(self.gpa);
            self.gpa.destroy(f);
        }
    }

    fn runBatch(self: *Fetcher, batch: []*Flight) void {
        const need = batch[0].need;
        var single: ?Error = null;
        switch (need) {
            .tree => |t| t.src.provider.vt.list(t.src.provider.ctx, t.oid, false, t.src.sink) catch |e| {
                single = e;
            },
            .deep => |t| t.src.provider.vt.list(t.src.provider.ctx, t.oid, true, t.src.sink) catch |e| {
                single = e;
            },
            .call => |x| x.run(x.ctx, x.arg) catch |e| {
                single = e;
            },
            .blob => |b| {
                var wants: std.ArrayListUnmanaged(Want) = .empty;
                defer wants.deinit(self.gpa);
                for (batch) |f| {
                    const oid = f.need.blob.oid;
                    const ready = switch (self.cache.open(oid)) {
                        .fd => |fd| blk: {
                            sys.close(fd);
                            break :blk true;
                        },
                        .unverified => self.cache.verify(oid),
                        .missing => false,
                    };
                    if (!ready) wants.append(self.gpa, .{ .oid = oid, .size = f.need.blob.size }) catch {
                        single = error.OutOfMemory;
                    };
                }
                if (wants.items.len > 0) b.src.provider.vt.blobs(b.src.provider.ctx, wants.items, self.cache) catch |e| {
                    single = e;
                };
                self.mu.lock();
                self.stats.batches += 1;
                self.stats.blobs += wants.items.len;
                for (wants.items) |w| self.stats.bytes += w.size;
                self.mu.unlock();
            },
        }
        for (batch) |f| {
            // One bad object must not fail its batch: each waiter is told about its own.
            const err: ?Error = if (single != null and f.need == .blob and self.cache.has(f.need.blob.oid)) null else single;
            self.finish(f, err);
        }
    }

    fn finish(self: *Fetcher, f: *Flight, err: ?Error) void {
        self.mu.lock();
        _ = self.flights.remove(f.need.key());
        if (err != null) self.stats.failures += 1 else if (f.need == .tree or f.need == .deep) self.stats.trees += 1;
        var waiters = f.waiters;
        f.waiters = .empty;
        if (!f.in_later) self.gpa.destroy(f);
        self.mu.unlock();
        for (waiters.items) |w| w.wake(w.ctx, err);
        waiters.deinit(self.gpa);
    }

    /// Block until a need is met. For threads that are allowed to wait.
    pub fn await(self: *Fetcher, need: Need) Error!void {
        const Gate = struct {
            mu: sys.Mutex = .{},
            cv: sys.Cond = .{},
            done: bool = false,
            err: ?Error = null,
            fn wake(ctx: *anyopaque, err: ?Error) void {
                const g: *@This() = @ptrCast(@alignCast(ctx));
                g.mu.lock();
                g.err = err;
                g.done = true;
                g.cv.signal();
                g.mu.unlock();
            }
        };
        var gate = Gate{};
        try self.request(need, .{ .ctx = &gate, .wake = Gate.wake });
        gate.mu.lock();
        defer gate.mu.unlock();
        while (!gate.done) gate.cv.wait(&gate.mu);
        if (gate.err) |e| return e;
    }
};

test "single flight, promotion, isolation of slow work and per-item errors" {
    const c = std.c;
    const gpa = std.testing.allocator;
    var nb: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&nb, "/tmp/sfs-fetch-t{d}", .{c.getpid()}, 0);
    try sys.mkdir(c.AT.FDCWD, root, 0o700);
    defer sys.removeTree(c.AT.FDCWD, root) catch {};
    var cache = cache_mod.BlobCache.init(gpa, try sys.openDir(c.AT.FDCWD, root), 0);
    defer cache.deinit();

    const Fake = struct {
        calls: std.atomic.Value(u32) = .init(0),
        fetched: std.atomic.Value(u32) = .init(0),
        fn list(_: *anyopaque, _: Oid, _: bool, _: tree.Sink) Error!void {
            sys.sleepMs(300); // a stuck background listing
        }
        fn blobs(ctx: *anyopaque, wants: []const Want, cc: *cache_mod.BlobCache) Error!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .monotonic);
            sys.sleepMs(20);
            var bad = false;
            for (wants) |w| {
                var buf: [8]u8 = undefined;
                std.mem.writeInt(u64, &buf, w.size, .little);
                cc.put(w.oid, &buf) catch {
                    bad = true;
                    continue;
                };
                _ = self.fetched.fetchAdd(1, .monotonic);
            }
            if (bad) return error.Corrupt;
        }
        fn noSink(_: *anyopaque, _: Oid, _: []const tree.Entry, _: []const u8) error{OutOfMemory}!void {}
    };
    var fake = Fake{};
    var src = Source{ .provider = .{ .ctx = &fake, .vt = &.{ .list = Fake.list, .blobs = Fake.blobs } }, .sink = .{ .ctx = &fake, .treeFn = Fake.noSink } };
    var f = Fetcher{ .gpa = gpa, .cache = &cache };
    try f.start();
    defer f.stop();

    const oidOf = struct {
        fn of(i: u64) Oid {
            var buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &buf, i, .little);
            return tree.hashObject("blob", &buf);
        }
    }.of;
    // Fill every background thread with slow work, then read: the read must not wait for it.
    for (0..40) |i| try f.request(.{ .tree = .{ .src = &src, .oid = oidOf(i) } }, null);
    for (0..200) |i| try f.request(.{ .blob = .{ .src = &src, .oid = oidOf(i), .size = i } }, null);
    const t0 = sys.monoMs();
    const Job = struct {
        fn run(ff: *Fetcher, s: *Source, oid: Oid) void {
            ff.await(.{ .blob = .{ .src = s, .oid = oid, .size = 7 } }) catch unreachable;
        }
    };
    var ts: [8]std.Thread = undefined;
    for (&ts) |*t| t.* = try std.Thread.spawn(.{}, Job.run, .{ &f, &src, oidOf(7) });
    for (ts) |t| t.join();
    try std.testing.expect(sys.monoMs() - t0 < 250);
    try std.testing.expectEqual(@as(u32, 1), fake.fetched.load(.monotonic));
    // One wrong object in a batch fails alone.
    try std.testing.expectError(error.Corrupt, f.await(.{ .blob = .{ .src = &src, .oid = oidOf(900), .size = 1 } }));
    for (0..200) |i| try f.await(.{ .blob = .{ .src = &src, .oid = oidOf(i), .size = i } });
    try std.testing.expectEqual(@as(u32, 200), fake.fetched.load(.monotonic));
}

test "stopping frees a promoted fetch that the background queue still names" {
    const c = std.c;
    const gpa = std.testing.allocator;
    var nb: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&nb, "/tmp/sfs-fetch-s{d}", .{c.getpid()}, 0);
    try sys.mkdir(c.AT.FDCWD, root, 0o700);
    defer sys.removeTree(c.AT.FDCWD, root) catch {};
    var cache = cache_mod.BlobCache.init(gpa, try sys.openDir(c.AT.FDCWD, root), 0);
    defer cache.deinit();
    const Slow = struct {
        go: std.atomic.Value(bool) = .init(false),
        fn list(ctx: *anyopaque, _: Oid, _: bool, _: tree.Sink) Error!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            while (!self.go.load(.acquire)) sys.sleepMs(1);
        }
        fn blobs(_: *anyopaque, wants: []const Want, cc: *cache_mod.BlobCache) Error!void {
            for (wants) |_| cc.put(tree.hashObject("blob", "x"), "x") catch return error.Io;
        }
        fn noSink(_: *anyopaque, _: Oid, _: []const tree.Entry, _: []const u8) error{OutOfMemory}!void {}
    };
    var slow = Slow{};
    var src = Source{ .provider = .{ .ctx = &slow, .vt = &.{ .list = Slow.list, .blobs = Slow.blobs } }, .sink = .{ .ctx = &slow, .treeFn = Slow.noSink } };
    var f = Fetcher{ .gpa = gpa, .cache = &cache };
    try f.start();
    // Every background thread waits on a listing, so the contents stay in the background queue
    // while an urgent thread fetches them.
    for (0..Fetcher.thread_count) |i| try f.request(.{ .tree = .{ .src = &src, .oid = tree.hashObject("blob", &.{@intCast(i)}) } }, null);
    const want = Need{ .blob = .{ .src = &src, .oid = tree.hashObject("blob", "x"), .size = 1 } };
    try f.request(want, null);
    try f.await(want);
    f.mu.lock();
    f.stopping = true;
    f.mu.unlock();
    slow.go.store(true, .release);
    f.stop();
}

test "a cache file that went missing after adoption fails its read instead of asking forever" {
    const c = std.c;
    const gpa = std.testing.allocator;
    var nb: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&nb, "/tmp/sfs-fetch-t{d}", .{c.getpid()}, 0);
    try sys.mkdir(c.AT.FDCWD, root, 0o700);
    defer sys.removeTree(c.AT.FDCWD, root) catch {};
    const oid = tree.hashObject("blob", "aaaaaaaaaa");
    {
        var first = cache_mod.BlobCache.init(gpa, try sys.openDir(c.AT.FDCWD, root), 0);
        defer first.deinit();
        try first.put(oid, "aaaaaaaaaa");
    }
    // A new daemon adopts the file; then the file goes (cleaned behind the daemon, or a
    // concurrent verify of a torn file unlinked it between adopt's stat and its note).
    var cache = cache_mod.BlobCache.init(gpa, try sys.openDir(c.AT.FDCWD, root), 0);
    defer cache.deinit();
    cache.adopt();
    const hex = std.fmt.bytesToHex(oid, .lower);
    var pb: [128]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&pb, "{s}/{s}/{s}", .{ root, hex[0..2], hex[2..] }, 0);
    try sys.unlink(c.AT.FDCWD, path);

    const Offline = struct {
        calls: std.atomic.Value(u32) = .init(0),
        fn list(_: *anyopaque, _: Oid, _: bool, _: tree.Sink) Error!void {}
        fn blobs(ctx: *anyopaque, _: []const Want, _: *cache_mod.BlobCache) Error!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .monotonic);
            return error.Io; // offline
        }
        fn noSink(_: *anyopaque, _: Oid, _: []const tree.Entry, _: []const u8) error{OutOfMemory}!void {}
    };
    var off = Offline{};
    var src = Source{ .provider = .{ .ctx = &off, .vt = &.{ .list = Offline.list, .blobs = Offline.blobs } }, .sink = .{ .ctx = &off, .treeFn = Offline.noSink } };
    var f = Fetcher{ .gpa = gpa, .cache = &cache };
    try f.start();
    defer f.stop();
    // What a read does: open, and when it is not there, wait for the fetch and try again.
    var rounds: u32 = 0;
    var failed = false;
    while (rounds < 5) : (rounds += 1) {
        switch (cache.open(oid)) {
            .fd => |fd| {
                sys.close(fd);
                break;
            },
            else => {},
        }
        f.await(.{ .blob = .{ .src = &src, .oid = oid, .size = 10 } }) catch {
            failed = true;
            break;
        };
    }
    try std.testing.expect(failed);
}
