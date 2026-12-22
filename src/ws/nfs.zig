//! NFSv3 over a Unix socket, for the macOS kernel's client.
//!
//! The socket sits in a directory only its owner can enter and the kernel is handed the root file
//! handle directly, so there is no TCP port, no MOUNT program and nothing secret to print. Each
//! request still names a user; only the owner's are served.
//!
//! One thread per connection reads requests, a few workers answer them. An operation that needs
//! something not on this machine gives its worker back and is queued again when it has arrived.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const fetch = @import("fetch.zig");
const fs_mod = @import("fs.zig");
const Fs = fs_mod.Fs;
const Node = fs_mod.Node;

pub const max_io = 256 << 10;
const max_record = max_io + 4096;
const program = 100003;

pub const Proc = enum(u32) { null, getattr, setattr, lookup, access, readlink, read, write, create, mkdir, symlink, mknod, remove, rmdir, rename, link, readdir, readdirplus, fsstat, fsinfo, pathconf, commit };
const proc_count = @typeInfo(Proc).@"enum".field_names.len;

const Status = enum(u32) { ok = 0, perm = 1, noent = 2, io = 5, acces = 13, exist = 17, xdev = 18, notdir = 20, isdir = 21, inval = 22, nospc = 28, mlink = 31, nametoolong = 63, notempty = 66, stale = 70, badhandle = 10001, notsupp = 10004, jukebox = 10008 };

fn statusOf(e: fs_mod.Error) Status {
    return switch (e) {
        error.NotFound => .noent,
        error.Exists => .exist,
        error.NotDir => .notdir,
        error.IsDir => .isdir,
        error.NotEmpty => .notempty,
        error.Access, error.Reserved => .acces,
        error.CrossDevice => .xdev,
        error.NoSpace => .nospc,
        error.NameTooLong => .nametoolong,
        error.Invalid => .inval,
        error.TooManyLinks => .mlink,
        error.Stale => .stale,
        error.Io, error.OutOfMemory, error.Pending => .io,
    };
}

/// Bounds-checked reader over one request.
pub const Reader = struct {
    b: []const u8,
    at: usize = 0,

    pub const Bad = error{BadRequest};

    pub fn int(self: *Reader) Bad!u32 {
        if (self.b.len - self.at < 4) return error.BadRequest;
        defer self.at += 4;
        return std.mem.readInt(u32, self.b[self.at..][0..4], .big);
    }
    pub fn long(self: *Reader) Bad!u64 {
        const hi = try self.int();
        return @as(u64, hi) << 32 | try self.int();
    }
    pub fn bytes(self: *Reader, max: usize) Bad![]const u8 {
        const n = try self.int();
        if (n > max or n > self.b.len - self.at) return error.BadRequest;
        const out = self.b[self.at..][0..n];
        self.at += n;
        self.at = @min(self.b.len, std.mem.alignForward(usize, self.at, 4));
        return out;
    }
};

const Writer = struct {
    list: std.ArrayListUnmanaged(u8),
    gpa: std.mem.Allocator,

    fn int(self: *Writer, v: u32) error{OutOfMemory}!void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try self.list.appendSlice(self.gpa, &b);
    }
    fn long(self: *Writer, v: u64) error{OutOfMemory}!void {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, v, .big);
        try self.list.appendSlice(self.gpa, &b);
    }
    fn bytes(self: *Writer, v: []const u8) error{OutOfMemory}!void {
        try self.int(@intCast(v.len));
        try self.list.appendSlice(self.gpa, v);
        try self.list.appendNTimes(self.gpa, 0, (4 - v.len % 4) % 4);
    }
    fn patch(self: *Writer, at: usize, v: u32) void {
        std.mem.writeInt(u32, self.list.items[at..][0..4], v, .big);
    }
    fn time(self: *Writer, ns: i64) error{OutOfMemory}!void {
        const s = @divFloor(ns, std.time.ns_per_s);
        try self.int(@truncate(@as(u64, @bitCast(s))));
        try self.int(@intCast(@mod(ns, std.time.ns_per_s)));
    }
};

pub const Server = struct {
    gpa: std.mem.Allocator,
    fs: *Fs,
    uid: u32,
    gid: u32,
    listener: sys.Fd,

    mu: sys.Mutex = .{},
    cv: sys.Cond = .{},
    ready: ?*Request = null,
    ready_tail: ?*Request = null,
    stopping: bool = false,
    conns: std.ArrayListUnmanaged(*Conn) = .empty,
    quit: [2]sys.Fd = .{ -1, -1 },
    workers: [worker_count]std.Thread = undefined,
    started: usize = 0,
    acceptor: ?std.Thread = null,
    /// Two writers of one file must not interleave their before and after attributes.
    write_locks: [64]sys.Mutex = @splat(.{}),
    replies: Replies = .{},
    counts: [proc_count]std.atomic.Value(u64) = @splat(.init(0)),
    micros: [proc_count]std.atomic.Value(u64) = @splat(.init(0)),
    parked: std.atomic.Value(u32) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),
    /// Removes held back by `awaitAttributes`, and for how long after the file was made. The kernel
    /// took up to 28 ms from making it to writing it, with 24 programs at it during two installs.
    awaiting: std.atomic.Value(u32) = .init(0),
    await_ms: i64 = 500,
    warned_ms: std.atomic.Value(i64) = .init(0),
    /// Milliseconds since something other than an attribute was asked for.
    last_use_ms: std.atomic.Value(i64) = .init(0),

    const worker_count = 16;

    const Conn = struct {
        server: *Server,
        fd: sys.Fd,
        in: Buffered,
        /// One worker at a time reads requests from a connection.
        reading: bool = false,
        write_mu: sys.Lock = .{},
        /// Under `write_mu`: a reply went out in part, so no other may follow.
        cut: bool = false,
        refs: std.atomic.Value(u32) = .init(1),

        fn release(self: *Conn) void {
            if (self.refs.fetchSub(1, .acq_rel) != 1) return;
            sys.close(self.fd);
            self.server.gpa.free(self.in.room);
            self.server.gpa.destroy(self);
        }

        /// The next request, or null when the connection is over.
        fn next(k: *Conn) ?*Request {
            const gpa = k.server.gpa;
            var rec: std.ArrayListUnmanaged(u8) = .empty;
            defer rec.deinit(gpa);
            var too_long = false;
            while (true) {
                var mark: [4]u8 = undefined;
                if (!k.in.read(&mark)) return null;
                const m = std.mem.readInt(u32, &mark, .big);
                const n = m & 0x7fff_ffff;
                if (too_long or rec.items.len + n > max_record) {
                    // Keep the start, which names the request, and pass over the rest.
                    too_long = true;
                    var left: usize = n;
                    while (left > 0) {
                        var sink: [4096]u8 = undefined;
                        const part = sink[0..@min(left, sink.len)];
                        if (!k.in.read(part)) return null;
                        if (rec.items.len < 4) rec.appendSlice(gpa, part[0..@min(part.len, 4 - rec.items.len)]) catch return null;
                        left -= part.len;
                    }
                    if (m & 0x8000_0000 != 0) {
                        rec.items.len = @min(rec.items.len, 4);
                        break;
                    }
                    continue;
                }
                if (rec.items.len == 0) rec.ensureTotalCapacityPrecise(gpa, n) catch return null;
                if (!k.in.read(rec.addManyAsSlice(gpa, n) catch return null)) return null;
                if (m & 0x8000_0000 != 0) break;
            }
            const r = gpa.create(Request) catch return null;
            r.* = .{ .conn = k, .buf = rec.toOwnedSlice(gpa) catch {
                gpa.destroy(r);
                return null;
            } };
            _ = k.refs.fetchAdd(1, .monotonic);
            return r;
        }
    };

    const Request = struct {
        conn: *Conn,
        buf: []u8,
        next: ?*Request = null,
        failed: ?fetch.Error = null,
        parked: bool = false,

        fn wake(ctx: *anyopaque, err: ?fetch.Error) void {
            const self: *Request = @ptrCast(@alignCast(ctx));
            self.failed = err;
            _ = self.conn.server.parked.fetchSub(1, .monotonic);
            self.conn.server.push(self);
        }
    };

    /// Answers to changes, kept for a while: after a reconnect the kernel repeats requests, and a
    /// repeated remove or rename must not be judged against the state it already produced.
    /// Tags are stored apart from payloads (6 KiB total) so `find` stays inside L1d cache.
    const Replies = struct {
        mu: sys.Lock = .{},
        tags: [256]Tag = @splat(.{}),
        data: [256][512]u8 = undefined,
        next: usize = 0,
        const Tag = struct { xid: u32 = 0, proc: u32 = 0, len: u16 = 0, sum: u64 = 0 };

        fn find(self: *Replies, xid: u32, proc: u32, sum: u64, out: *[512]u8) ?[]const u8 {
            self.mu.lock();
            defer self.mu.unlock();
            for (self.tags, 0..) |t, i| if (t.len > 0 and t.xid == xid and t.proc == proc and t.sum == sum) {
                @memcpy(out[0..t.len], self.data[i][0..t.len]);
                return out[0..t.len];
            };
            return null;
        }
        fn keep(self: *Replies, xid: u32, proc: u32, sum: u64, bytes: []const u8) void {
            if (bytes.len > 512) return;
            self.mu.lock();
            defer self.mu.unlock();
            const idx = self.next & 255;
            self.next += 1;
            self.tags[idx] = .{ .xid = xid, .proc = proc, .len = @intCast(bytes.len), .sum = sum };
            @memcpy(self.data[idx][0..bytes.len], bytes);
        }
    };

    pub fn start(self: *Server) !void {
        if (c.pipe(&self.quit) != 0) return error.PipeFailed;
        for (self.quit) |fd| _ = c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC));
        for (0..worker_count) |i| {
            self.workers[i] = try std.Thread.spawn(.{ .stack_size = 1 << 20 }, work, .{self});
            self.started = i + 1;
        }
        self.acceptor = try std.Thread.spawn(.{ .stack_size = 256 << 10 }, accept, .{self});
    }

    /// Stop answering. The fetcher must already be stopped, so that no request is still parked.
    /// Once in ten seconds: a full disk fails every write.
    fn mayWarn(self: *Server) bool {
        const now = sys.monoMs();
        const last = self.warned_ms.load(.monotonic);
        return (last == 0 or now - last > 10_000) and self.warned_ms.cmpxchgStrong(last, now, .monotonic, .monotonic) == null;
    }

    fn quitting(self: *Server) bool {
        self.mu.lock();
        defer self.mu.unlock();
        return self.stopping;
    }

    pub fn stop(self: *Server) void {
        self.mu.lock();
        self.stopping = true;
        self.cv.broadcast();
        // Readers wait on this pipe too, and leave when it closes.
        sys.close(self.quit[1]);
        self.mu.unlock();
        if (self.acceptor) |t| t.join();
        for (self.workers[0..self.started]) |t| t.join();
        for (self.conns.items) |k| k.release();
        self.conns.deinit(self.gpa);
        while (self.ready) |r| {
            self.ready = r.next;
            self.free(r);
        }
        sys.close(self.listener);
        sys.close(self.quit[0]);
    }

    fn accept(self: *Server) void {
        while (true) {
            self.mu.lock();
            const stopping = self.stopping;
            self.mu.unlock();
            if (stopping) return;
            if (!sys.waitReadable(self.listener, 100)) continue;
            const fd = c.accept(self.listener, null, null);
            if (fd < 0) continue;
            const peer = sys.peerUid(fd);
            if (peer == null or (peer.? != 0 and peer.? != self.uid)) {
                sys.close(fd);
                continue;
            }
            sys.noSigPipe(fd);
            const size: c_int = 4 << 20;
            _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.SNDBUF, &size, @sizeOf(c_int));
            _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.RCVBUF, &size, @sizeOf(c_int));
            const room = self.gpa.alloc(u8, 256 << 10) catch {
                sys.close(fd);
                continue;
            };
            const k = self.gpa.create(Conn) catch {
                self.gpa.free(room);
                sys.close(fd);
                continue;
            };
            k.* = .{ .server = self, .fd = fd, .in = .{ .fd = fd, .room = room, .quit = self.quit[0] } };
            self.mu.lock();
            defer self.mu.unlock();
            self.conns.append(self.gpa, k) catch {
                k.release();
                continue;
            };
            self.cv.signal();
        }
    }

    const Buffered = struct {
        fd: sys.Fd,
        room: []u8,
        quit: sys.Fd,
        at: usize = 0,
        end: usize = 0,
        fn read(self: *Buffered, out: []u8) bool {
            var n: usize = 0;
            while (n < out.len) {
                if (self.at < self.end) {
                    const k = @min(out.len - n, self.end - self.at);
                    @memcpy(out[n..][0..k], self.room[self.at..][0..k]);
                    n += k;
                    self.at += k;
                    continue;
                }
                const direct = out.len - n >= self.room.len;
                const dst = if (direct) out[n..] else self.room;
                const got = c.recv(self.fd, dst.ptr, dst.len, c.MSG.DONTWAIT);
                if (got < 0) switch (std.posix.errno(got)) {
                    .INTR => continue,
                    .AGAIN => {
                        var p = [2]c.pollfd{ .{ .fd = self.fd, .events = c.POLL.IN, .revents = 0 }, .{ .fd = self.quit, .events = c.POLL.IN, .revents = 0 } };
                        _ = c.poll(&p, 2, -1);
                        if (p[1].revents != 0) return false;
                        continue;
                    },
                    else => {},
                };
                if (got <= 0) return false;
                if (direct) n += @intCast(got) else {
                    self.at = 0;
                    self.end = @intCast(got);
                }
            }
            return true;
        }
    };

    fn push(self: *Server, r: *Request) void {
        self.mu.lock();
        defer self.mu.unlock();
        r.next = null;
        if (self.ready_tail) |t| t.next = r else self.ready = r;
        self.ready_tail = r;
        self.cv.signal();
    }

    fn free(self: *Server, r: *Request) void {
        r.conn.release();
        self.gpa.free(r.buf);
        self.gpa.destroy(r);
    }

    fn work(self: *Server) void {
        var w = Writer{ .list = .empty, .gpa = self.gpa };
        defer w.list.deinit(self.gpa);
        self.mu.lock();
        defer self.mu.unlock();
        while (true) {
            if (self.ready) |r| {
                self.ready = r.next;
                if (r.next == null) self.ready_tail = null;
                self.mu.unlock();
                self.serve(r, &w);
                self.mu.lock();
            } else if (self.stopping) {
                return;
            } else if (for (self.conns.items) |k| {
                if (!k.reading) break k;
            } else null) |k| {
                k.reading = true;
                self.mu.unlock();
                self.lead(k, &w);
                self.mu.lock();
            } else self.cv.wait(&self.mu);
        }
    }

    /// Read requests and answer the quick ones on the spot: handing one to another thread costs more
    /// than answering it. Before slow work, let another worker take over the reading.
    fn lead(self: *Server, k: *Conn, w: *Writer) void {
        while (true) {
            const r = k.next() orelse {
                self.mu.lock();
                for (self.conns.items, 0..) |x, i| if (x == k) {
                    _ = self.conns.swapRemove(i);
                    break;
                };
                self.mu.unlock();
                k.release();
                return;
            };
            const quick = r.buf.len >= 24 and switch (std.mem.readInt(u32, r.buf[20..24], .big)) {
                1, 3, 4 => true, // getattr, lookup, access
                else => false,
            };
            if (!quick) {
                self.mu.lock();
                k.reading = false;
                self.cv.signal();
                self.mu.unlock();
                self.serve(r, w);
                return;
            }
            self.serve(r, w);
        }
    }

    fn serve(self: *Server, r: *Request, w: *Writer) void {
        const t0 = sys.nowNs();
        w.list.clearRetainingCapacity();
        const outcome: Outcome = self.answer(r, w) catch |e| blk: {
            // Always answer. Never `shutdown` this socket instead: its other end is the kernel, and
            // the call can block there for good, taking the mount and the daemon with it.
            w.list.clearRetainingCapacity();
            const code: u32 = if (e == error.OutOfMemory) 5 else 4; // SYSTEM_ERR, GARBAGE_ARGS
            const xid = if (r.buf.len >= 4) std.mem.readInt(u32, r.buf[0..4], .big) else 0;
            for ([_]u32{ 0, xid, 1, 0, 0, 0, code }) |v| w.int(v) catch {
                self.free(r);
                return;
            };
            break :blk .{ .reply = null };
        };
        switch (outcome) {
            .parked => return,
            .reply => |p| {
                std.mem.writeInt(u32, w.list.items[0..4], 0x8000_0000 | @as(u32, @intCast(w.list.items.len - 4)), .big);
                r.conn.write_mu.lock();
                // After part of a reply the next one would be read as the rest of it.
                if (!r.conn.cut and !sys.sendAll(r.conn.fd, w.list.items, self.quit[0])) r.conn.cut = true;
                r.conn.write_mu.unlock();
                if (p) |proc| {
                    _ = self.counts[@backingInt(proc)].fetchAdd(1, .monotonic);
                    _ = self.micros[@backingInt(proc)].fetchAdd(@intCast(@max(0, @divFloor(sys.nowNs() - t0, 1000))), .monotonic);
                }
            },
        }
        self.free(r);
        if (w.list.capacity > 2 * max_record) w.list.clearAndFree(self.gpa);
    }

    const Outcome = union(enum) { parked, reply: ?Proc };

    fn answer(self: *Server, r: *Request, w: *Writer) error{ BadRequest, OutOfMemory }!Outcome {
        var in = Reader{ .b = r.buf };
        const xid = try in.int();
        if (try in.int() != 0) return error.BadRequest;
        const rpc = try in.int();
        const prog = try in.int();
        const vers = try in.int();
        const procn = try in.int();
        try w.int(0);
        try w.int(xid);
        try w.int(1);
        if (rpc != 2) {
            for ([_]u32{ 1, 0, 2, 2 }) |v| try w.int(v);
            return .{ .reply = null };
        }
        const flavor = try in.int();
        const cred = try in.bytes(400);
        _ = try in.int();
        _ = try in.bytes(400);
        for ([_]u32{ 0, 0, 0 }) |v| try w.int(v); // accepted, no verifier
        if (prog != program) {
            try w.int(1);
            return .{ .reply = null };
        }
        if (vers != 3) {
            for ([_]u32{ 2, 3, 3 }) |v| try w.int(v);
            return .{ .reply = null };
        }
        if (procn >= proc_count) {
            try w.int(3);
            return .{ .reply = null };
        }
        const proc: Proc = @fromBackingInt(procn);
        try w.int(0);
        if (proc == .null) return .{ .reply = proc };

        var uid: ?u32 = null;
        if (flavor == 1) {
            var cr = Reader{ .b = cred };
            _ = try cr.int();
            _ = try cr.bytes(255);
            uid = try cr.int();
        }
        const own = uid != null and uid.? == self.uid;
        // The kernel and root may ask about the mount itself, which unmounting and `df` need.
        const about = switch (proc) {
            .getattr, .fsstat, .fsinfo, .pathconf, .access => true,
            else => false,
        };
        const body = w.list.items.len;
        if (!own and !(uid != null and uid.? == 0 and about)) {
            _ = self.refused.fetchAdd(1, .monotonic);
            try fail(w, proc, .acces);
            return .{ .reply = proc };
        }

        const changes = switch (proc) {
            .setattr, .create, .mkdir, .symlink, .remove, .rmdir, .rename, .link => true,
            else => false,
        };
        const sum = if (changes) std.hash.Wyhash.hash(0, r.buf) else 0;
        if (changes) {
            var kept: [512]u8 = undefined;
            if (self.replies.find(xid, procn, sum, &kept)) |b| {
                try w.list.appendSlice(self.gpa, b);
                return .{ .reply = proc };
            }
        }
        if (own and proc != .getattr and proc != .access and proc != .fsstat) self.last_use_ms.store(sys.monoMs(), .monotonic);

        var x = Op{ .s = self, .in = &in, .w = w, .proc = proc, .own = own };
        x.run() catch |e| switch (e) {
            error.BadRequest, error.OutOfMemory => |k| return k,
            error.Pending => if (r.failed) |f| {
                w.list.items.len = body;
                try fail(w, proc, if (f == error.Denied) .acces else .io);
            } else {
                _ = self.parked.fetchAdd(1, .monotonic);
                self.fs.fetcher.request(x.need, .{ .ctx = r, .wake = Request.wake }) catch {
                    _ = self.parked.fetchSub(1, .monotonic);
                    w.list.items.len = body;
                    try fail(w, proc, .io);
                    return .{ .reply = proc };
                };
                return .parked;
            },
            else => |k| {
                w.list.items.len = body;
                // Programs seldom hear of this: the kernel writes on their behalf, after they went on.
                if ((proc == .write or proc == .commit) and (k == error.NotFound or k == error.NoSpace or k == error.Io) and self.mayWarn()) std.log.warn("a {t} failed: {t}", .{ proc, k });
                try fail(w, proc, statusOf(@errorCast(k)));
            },
        };
        if (changes) self.replies.keep(xid, procn, sum, w.list.items[body..]);
        return .{ .reply = proc };
    }

    /// Every failure body in NFSv3 is a status followed by absent optional attributes.
    fn fail(w: *Writer, proc: Proc, st: Status) error{OutOfMemory}!void {
        try w.int(@backingInt(st));
        const absent: usize = switch (proc) {
            .null, .getattr => 0,
            .lookup, .access, .readlink, .read, .readdir, .readdirplus, .fsstat, .fsinfo, .pathconf => 1,
            .setattr, .write, .create, .mkdir, .symlink, .mknod, .remove, .rmdir, .commit => 2,
            .link => 3,
            .rename => 4,
        };
        for (0..absent) |_| try w.int(0);
    }

    const Op = struct {
        s: *Server,
        in: *Reader,
        w: *Writer,
        proc: Proc,
        own: bool,
        need: fetch.Need = undefined,

        const E = fs_mod.Error || Reader.Bad;
        const Pre = ?fs_mod.Attr;

        /// Acquires either a shared global read-lock + per-branch lock (allowing concurrent branches
        /// to run fully in parallel) or the exclusive global write-lock for root/project/unopened ops.
        const Guard = struct {
            fs: *Fs,
            branch: ?*fs_mod.Branch,

            fn acquire(fs: *Fs, id1: u64, id2: ?u64) Guard {
                fs.mu.rlock();
                if (fs.branchForHandle(id1)) |b| {
                    if (id2) |other| {
                        if (fs.branchForHandle(other) == b) {
                            b.mu.lock();
                            return .{ .fs = fs, .branch = b };
                        }
                    } else {
                        b.mu.lock();
                        return .{ .fs = fs, .branch = b };
                    }
                }
                fs.mu.runlock();
                fs.mu.wlock();
                return .{ .fs = fs, .branch = null };
            }

            fn release(self: Guard, x: *Op) void {
                x.need = self.fs.pendingNeed();
                if (self.branch) |b| {
                    b.mu.unlock();
                    self.fs.mu.runlock();
                } else {
                    self.fs.mu.wunlock();
                }
            }
        };

        /// Peek the 64-bit node ID of the next handle without advancing `x.in`.
        fn peekHandleAt(self: *const Op, at: usize) E!struct { id: u64, next: usize } {
            var r = Reader{ .b = self.in.b, .at = at };
            const h = try r.bytes(64);
            return .{ .id = try self.idOf(h), .next = r.at };
        }

        fn idOf(x: *const Op, h: []const u8) E!u64 {
            if (h.len != 16) return error.Stale;
            if (std.mem.readInt(u64, h[0..8], .little) != x.s.fs.session) return error.Stale;
            return std.mem.readInt(u64, h[8..16], .little);
        }

        fn node(x: *Op) E!*Node {
            return x.s.fs.node(try x.idOf(try x.in.bytes(64)));
        }
        fn name(x: *Op) E![]const u8 {
            const n = try x.in.bytes(1024);
            if (n.len == 0 or std.mem.indexOfAny(u8, n, "/\x00") != null) return error.Invalid;
            return n;
        }
        fn handle(x: *Op, n: *const Node) E!void {
            var h: [16]u8 = undefined;
            std.mem.writeInt(u64, h[0..8], x.s.fs.session, .little);
            std.mem.writeInt(u64, h[8..16], n.id, .little);
            try x.w.bytes(&h);
        }
        fn fattr(x: *Op, a: fs_mod.Attr) E!void {
            const w = x.w;
            try w.int(switch (a.kind) {
                .file => 1,
                .dir, .submodule => 2,
                .symlink => 5,
            });
            try w.int(a.mode & 0o777);
            try w.int(a.nlink);
            try w.int(x.s.uid);
            try w.int(x.s.gid);
            try w.long(a.size);
            try w.long(a.used);
            try w.long(0);
            try w.long(0x534653);
            try w.long(a.fileid);
            try w.time(a.mtime_ns);
            try w.time(a.mtime_ns);
            try w.time(a.ctime_ns);
        }
        /// Attributes after an operation that already succeeded are optional; never fail for them.
        fn post(x: *Op, n: *Node) E!void {
            const a = x.s.fs.attr(n) catch return x.w.int(0);
            try x.w.int(1);
            try x.fattr(a);
        }
        fn used(_: *Op, b: *fs_mod.Branch) void {
            b.used_ms.store(sys.monoMs(), .monotonic);
        }
        fn pre(x: *Op, n: *Node) Pre {
            return x.s.fs.attr(n) catch null;
        }
        fn wcc(x: *Op, before: Pre, n: *Node) E!void {
            if (before) |a| {
                try x.w.int(1);
                try x.w.long(a.size);
                try x.w.time(a.mtime_ns);
                try x.w.time(a.ctime_ns);
            } else try x.w.int(0);
            try x.post(n);
        }

        fn run(x: *Op) E!void {
            const fs = x.s.fs;
            switch (x.proc) {
                .read => return x.read(),
                .write => return x.write(),
                .commit => return x.commit(),
                else => {},
            }
            const first = try x.peekHandleAt(x.in.at);
            const second_id: ?u64 = switch (x.proc) {
                .link => (try x.peekHandleAt(first.next)).id,
                .rename => blk: {
                    var r = Reader{ .b = x.in.b, .at = first.next };
                    _ = try r.bytes(1024);
                    break :blk (try x.peekHandleAt(r.at)).id;
                },
                else => null,
            };
            if (x.proc == .remove) try x.awaitAttributes(first.id, first.next);
            const guard = Guard.acquire(fs, first.id, second_id);
            defer guard.release(x);
            const w = x.w;
            const n = try x.node();
            switch (x.proc) {
                .getattr, .access, .fsstat, .fsinfo, .pathconf => {},
                else => if (n.branch) |b| x.used(b),
            }
            switch (x.proc) {
                .null, .read, .write, .commit => unreachable,
                .getattr => {
                    const a = try fs.attr(n);
                    try w.int(0);
                    try x.fattr(a);
                },
                .setattr => {
                    const set = try x.sattr();
                    const before = x.pre(n);
                    try fs.setattr(n, set);
                    try w.int(0);
                    try x.wcc(before, n);
                },
                .lookup => {
                    const nm = try x.in.bytes(1024);
                    const k, const a = try fs.lookupAttr(n, nm);
                    try w.int(0);
                    try x.handle(k);
                    try w.int(1);
                    try x.fattr(a);
                    try x.post(n);
                },
                .access => {
                    const want = try x.in.int();
                    const a = try fs.attr(n);
                    try w.int(0);
                    try w.int(1);
                    try x.fattr(a);
                    var can: u32 = 0;
                    if (x.own) {
                        if (a.mode & 0o400 != 0) can |= 1;
                        if (a.mode & 0o200 != 0) can |= 4 | 8;
                        if (a.kind == .dir) {
                            can |= 1 | 2 | 0x10;
                        } else if (a.mode & 0o100 != 0) can |= 0x20;
                    }
                    try w.int(want & can);
                },
                .readlink => {
                    var b: [4096]u8 = undefined;
                    const t = try fs.readLink(n, &b);
                    try w.int(0);
                    try x.post(n);
                    try w.bytes(t);
                },
                .create => {
                    const nm = try x.name();
                    const how = try x.in.int();
                    var set = Fs.Set{};
                    if (how == 2) _ = try x.in.long() else set = try x.sattr();
                    const before = x.pre(n);
                    const k = try fs.create(n, nm, set.mode orelse 0o644, how != 0);
                    if (set.size != null or set.mtime_ns != null) try fs.setattr(k, .{ .size = set.size, .mtime_ns = set.mtime_ns });
                    try x.made(k, n, before);
                },
                .mkdir => {
                    const nm = try x.name();
                    const set = try x.sattr();
                    const before = x.pre(n);
                    try x.made(try fs.mkdir(n, nm, set.mode orelse 0o755), n, before);
                },
                .symlink => {
                    const nm = try x.name();
                    _ = try x.sattr();
                    const target = try x.in.bytes(1023);
                    const before = x.pre(n);
                    try x.made(try fs.symlink(n, nm, target), n, before);
                },
                // Sockets, pipes and devices need a local file system.
                .mknod => try fail(w, .mknod, .notsupp),
                .remove, .rmdir => {
                    const nm = try x.name();
                    const before = x.pre(n);
                    if (x.proc == .remove) try fs.unlink(n, nm) else try fs.rmdir(n, nm);
                    try w.int(0);
                    try x.wcc(before, n);
                },
                .rename => {
                    const n1 = try x.name();
                    const d2 = try x.node();
                    const n2 = try x.name();
                    const b1 = x.pre(n);
                    const b2 = x.pre(d2);
                    try fs.rename(n, n1, d2, n2);
                    try w.int(0);
                    try x.wcc(b1, n);
                    try x.wcc(b2, d2);
                },
                .link => {
                    const d = try x.node();
                    const nm = try x.name();
                    const before = x.pre(d);
                    try fs.link(n, d, nm);
                    try w.int(0);
                    try x.post(n);
                    try x.wcc(before, d);
                },
                .readdir, .readdirplus => try x.readdir(n),
                .fsstat => {
                    const a = try fs.attr(n);
                    const v = sys.volume(fs.cache.dir) orelse return error.Io;
                    try w.int(0);
                    try w.int(1);
                    try x.fattr(a);
                    for ([_]u64{ v.total, v.free, v.available, v.files, v.files_free, v.files_free }) |q| try w.long(q);
                    try w.int(0);
                },
                .fsinfo => {
                    const a = try fs.attr(n);
                    try w.int(0);
                    try w.int(1);
                    try x.fattr(a);
                    for ([_]u32{ max_io, max_io, 4096, max_io, max_io, 4096, 65536 }) |q| try w.int(q);
                    try w.long(1 << 60);
                    try w.int(0);
                    try w.int(1);
                    try w.int(0x1 | 0x2 | 0x8 | 0x10);
                },
                .pathconf => {
                    const a = try fs.attr(n);
                    try w.int(0);
                    try w.int(1);
                    try x.fattr(a);
                    for ([_]u32{ 32767, fs_mod.max_name, 1, 1, @intFromBool(fs.fold_case), 1 }) |q| try w.int(q);
                },
            }
        }

        /// Keep a remove of a `._name` file waiting while its first contents are still to come.
        ///
        /// macOS makes that file to keep an extended attribute, and may remove it for another
        /// program at the same moment. When the remove is answered first, the kernel forgets the
        /// file and refuses its own write to it, and `default_setxattr_doubleagent` then takes one
        /// more hold on it than it returns. The mount is busy from then on, and `umount -f` never
        /// comes back. That write does not wait for the remove, so waiting here is safe.
        fn awaitAttributes(x: *Op, dir: u64, at: usize) E!void {
            const fs = x.s.fs;
            var r = Reader{ .b = x.in.b, .at = at };
            const nm = try r.bytes(1024);
            if (!std.mem.startsWith(u8, nm, "._")) return;
            // Some workers must stay free to take the write.
            defer _ = x.s.awaiting.fetchSub(1, .monotonic);
            if (x.s.awaiting.fetchAdd(1, .monotonic) >= worker_count / 2) return;
            while (!x.s.quitting()) {
                {
                    const guard = Guard.acquire(fs, dir, null);
                    defer guard.release(x);
                    if (!fs.awaitsContents(fs.node(dir) catch return, nm, x.s.await_ms)) return;
                }
                sys.sleepMs(1);
            }
        }

        fn made(x: *Op, k: *Node, dir: *Node, before: Pre) E!void {
            try x.w.int(0);
            try x.w.int(1);
            try x.handle(k);
            try x.post(k);
            try x.wcc(before, dir);
        }

        fn sattr(x: *Op) E!Fs.Set {
            const in = x.in;
            var out = Fs.Set{};
            if (try in.int() != 0) out.mode = try in.int();
            if (try in.int() != 0) _ = try in.int(); // every file belongs to the mount's owner
            if (try in.int() != 0) _ = try in.int();
            if (try in.int() != 0) out.size = try in.long();
            if (try in.int() == 2) _ = try in.long();
            switch (try in.int()) {
                0 => {},
                1 => out.mtime_ns = sys.nowNs(),
                2 => {
                    const s = try in.int();
                    const ns = try in.int();
                    if (ns >= std.time.ns_per_s) return error.Invalid;
                    out.mtime_ns = @as(i64, s) * std.time.ns_per_s + ns;
                },
                else => return error.BadRequest,
            }
            return out;
        }

        fn readdir(x: *Op, n: *Node) E!void {
            const fs = x.s.fs;
            const w = x.w;
            const cookie = try x.in.long();
            _ = try x.in.long();
            const plus = x.proc == .readdirplus;
            const dircount = try x.in.int();
            const max: usize = @min(if (plus) try x.in.int() else dircount, max_io);
            const items = try fs.list(n);
            const begin = w.list.items.len;
            try w.int(0);
            try x.post(n);
            try w.long(0);
            var full = false;
            for ([_]struct { u64, []const u8, *Node }{ .{ 1, ".", n }, .{ 2, "..", n.parent orelse n } }) |d| {
                if (cookie >= d[0]) continue;
                try x.entry(d[0], d[1], d[2], plus);
            }
            var i = std.sort.lowerBound(fs_mod.Item, items, cookie, struct {
                fn cmp(k: u64, it: fs_mod.Item) std.math.Order {
                    return if (it.cookie <= k) .gt else .lt;
                }
            }.cmp);
            while (i < items.len) : (i += 1) {
                const mark = w.list.items.len;
                const k = fs.childForListing(n, items[i].name) catch |e| switch (e) {
                    error.OutOfMemory => return e,
                    else => continue, // gone since it was listed
                };
                try x.entry(items[i].cookie, items[i].name, k, plus);
                if (w.list.items.len - begin + 8 > max) {
                    w.list.items.len = mark;
                    full = true;
                    if (mark == begin) return error.Invalid;
                    break;
                }
            }
            try w.int(0);
            try w.int(@intFromBool(!full));
        }

        fn entry(x: *Op, cookie: u64, nm: []const u8, k: *Node, plus: bool) E!void {
            if (!plus and (k.branch == null or !k.branch.?.links)) {
                try x.w.int(1);
                try x.w.long(k.id);
                try x.w.bytes(nm);
                try x.w.long(cookie);
                return;
            }
            const a = x.s.fs.attr(k) catch null;
            try x.w.int(1);
            try x.w.long(if (a) |v| v.fileid else k.id);
            try x.w.bytes(nm);
            try x.w.long(cookie);
            if (!plus) return;
            if (a) |v| {
                try x.w.int(1);
                try x.fattr(v);
            } else try x.w.int(0);
            try x.w.int(1);
            try x.handle(k);
        }

        fn read(x: *Op) E!void {
            const fs = x.s.fs;
            const first = try x.peekHandleAt(x.in.at);
            const data, const a = blk: {
                const guard = Guard.acquire(fs, first.id, null);
                defer guard.release(x);
                const n = try x.node();
                if (n.branch) |b| x.used(b);
                const data, const a = try fs.openReadWithAttr(n);
                if (data == .memory) return x.readMemory(data.memory, a);
                break :blk .{ data, a };
            };
            const fd: ?sys.Fd = switch (data) {
                .fd => |f| f,
                .empty, .memory => null,
            };
            defer if (fd) |f| sys.close(f);
            const off = try x.in.long();
            const count: usize = @min(try x.in.int(), max_io);
            // Clamp read buffer to remaining bytes in the file so tiny files do not allocate
            // `max_io` reply slabs or trigger a second EOF `pread` inside `preadAll`.
            const rem: usize = if (off < a.size) @intCast(@min(a.size - off, count)) else 0;
            const w = x.w;
            try w.int(0);
            try w.int(1);
            try x.fattr(a);
            const at = w.list.items.len;
            try w.int(0);
            try w.int(0);
            try w.int(0);
            const dst = try w.list.addManyAsSlice(w.gpa, std.mem.alignForward(usize, rem, 4));
            const got = if (fd != null and rem > 0 and off < std.math.maxInt(i64) - max_io) try sys.preadAll(fd.?, dst[0..rem], off) else 0;
            const padded = std.mem.alignForward(usize, got, 4);
            @memset(dst[got..padded], 0);
            w.list.items.len = at + 12 + padded;
            w.patch(at, @intCast(got));
            w.patch(at + 4, @intFromBool(got < count or off + got >= a.size));
            w.patch(at + 8, @intCast(got));
        }

        /// Runs with the engine locked: the bytes belong to it.
        fn readMemory(x: *Op, bytes: []const u8, a: fs_mod.Attr) E!void {
            const w = x.w;
            const off = try x.in.long();
            const count = try x.in.int();
            const end = @min(off +| count, a.size);
            const n: usize = if (end > off) @intCast(end - off) else 0;
            if (n > max_io) return error.Invalid;
            try w.int(0);
            try w.int(1);
            try x.fattr(a);
            try w.int(@intCast(n));
            try w.int(@intFromBool(off +| n >= a.size));
            try w.int(@intCast(n));
            const have = if (off < bytes.len) bytes[@intCast(off)..][0..@min(n, bytes.len - @as(usize, @intCast(off)))] else "";
            try w.list.appendSlice(w.gpa, have);
            try w.list.appendNTimes(w.gpa, 0, std.mem.alignForward(usize, n, 4) - have.len);
        }

        fn write(x: *Op) E!void {
            const fs = x.s.fs;
            const first = x.in.at;
            const id = try x.idOf(try x.in.bytes(64));
            const lock = &x.s.write_locks[id % x.s.write_locks.len];
            lock.lock();
            defer lock.unlock();
            const args = x.in.at;
            const off = try x.in.long();
            const count = try x.in.int();
            const stable = try x.in.int();
            const data = try x.in.bytes(max_io);
            if (data.len != count) return error.BadRequest;
            if (off > std.math.maxInt(i64) - max_io) return error.Invalid;
            const fd, const before = blk: {
                const guard = Guard.acquire(fs, id, null);
                defer guard.release(x);
                x.in.at = first;
                const n = try x.node();
                if (n.branch) |b| x.used(b);
                const before = x.pre(n);
                if (n.ghost != null) {
                    x.in.at = args;
                    return x.writeMemory(n, before);
                }
                break :blk .{ try fs.openWriteCached(n), before };
            };
            const failed: ?sys.Error = blk: {
                sys.pwriteAll(fd, data, off) catch |e| break :blk e;
                if (stable != 0) sys.sync(fd) catch |e| break :blk e;
                break :blk null;
            };
            const guard = Guard.acquire(fs, id, null);
            defer guard.release(x);
            const n = fs.node(id) catch {
                sys.close(fd);
                return error.Stale;
            };
            fs.wroteThrough(n, fd, failed == null);
            if (failed) |e| return e;
            // Regenerated files are never flushed, so spare the kernel a request to flush them.
            const done = stable != 0 or Fs.isRegenerated(n);
            const w = x.w;
            try w.int(0);
            try x.wcc(before, n);
            try w.int(count);
            try w.int(if (done) 2 else 0);
            try w.long(fs.session);
        }

        fn writeMemory(x: *Op, n: *Node, before: Pre) E!void {
            const off = try x.in.long();
            const count = try x.in.int();
            _ = try x.in.int();
            const data = try x.in.bytes(max_io);
            if (data.len != count) return error.BadRequest;
            if (off > std.math.maxInt(i64) - max_io) return error.Invalid;
            _ = try x.s.fs.writeGhost(n, off, data);
            try x.w.int(0);
            try x.wcc(before, n);
            try x.w.int(count);
            try x.w.int(2);
            try x.w.long(x.s.fs.session);
        }

        fn commit(x: *Op) E!void {
            const fs = x.s.fs;
            const first = try x.peekHandleAt(x.in.at);
            const taken = blk: {
                const guard = Guard.acquire(fs, first.id, null);
                defer guard.release(x);
                const n = try x.node();
                break :blk try fs.takeForSync(n);
            };
            var sync_err: ?sys.Error = null;
            if (taken.fd) |f| {
                sys.sync(f) catch |e| {
                    sync_err = e;
                };
            }
            const guard = Guard.acquire(fs, first.id, null);
            defer guard.release(x);
            const n_opt = fs.node(first.id) catch null;
            if (taken.fd) |f| {
                if (n_opt) |n| fs.returnSyncFd(n, f, taken.cached, sync_err == null) else sys.close(f);
            }
            if (sync_err) |e| return e;
            const n = n_opt orelse return error.Stale;
            try x.w.int(0);
            try x.w.int(0);
            try x.post(n);
            try x.w.long(fs.session);
        }
    };
};

/// Valid, damaged and random requests against a live engine. Every one must get a well-formed reply
/// or be refused as unreadable, and none may touch memory it should not.
pub fn fuzzRequests(gpa: std.mem.Allocator, fs: *Fs, uid: u32, rand: std.Random, rounds: usize) !void {
    var server = Server{ .gpa = gpa, .fs = fs, .uid = uid, .gid = 20, .listener = -1, .await_ms = 0 };
    const conn = try gpa.create(Server.Conn);
    conn.* = .{ .server = &server, .fd = -1, .in = .{ .fd = -1, .room = try gpa.alloc(u8, 16), .quit = -1 } };
    defer conn.release();
    var out = Writer{ .list = .empty, .gpa = gpa };
    defer out.list.deinit(gpa);
    const names = [_][]const u8{ "a", "b", "d", "e", "node_modules", "._a", ".sfs-w.a", "..", ".", "", "x/y", &@as([300]u8, @splat('n')) };
    for (0..rounds) |round| {
        const proc = rand.uintLessThan(u32, proc_count + 1);
        var w = Writer{ .list = .empty, .gpa = gpa };
        defer w.list.deinit(gpa);
        for ([_]u32{ @intCast(round), 0, 2, if (rand.uintLessThan(u8, 50) == 0) 100005 else program, 3, proc }) |v| try w.int(v);
        const who: u32 = if (rand.uintLessThan(u8, 10) == 0) 0 else if (rand.uintLessThan(u8, 10) == 0) uid + 1 else uid;
        try w.int(1);
        try w.int(5 * 4);
        for ([_]u32{ 0, 0, who, 20, 0, 0, 0 }) |v| try w.int(v);
        const args = w.list.items.len;
        for (0..rand.uintLessThan(usize, 8)) |_| switch (rand.uintLessThan(u8, 5)) {
            0, 1 => {
                var h: [16]u8 = undefined;
                std.mem.writeInt(u64, h[0..8], if (rand.uintLessThan(u8, 20) == 0) 7 else fs.session, .little);
                std.mem.writeInt(u64, h[8..16], fs.fuzzHandleId(rand), .little);
                try w.bytes(&h);
            },
            2 => try w.bytes(names[rand.uintLessThan(usize, names.len)]),
            3 => try w.int(rand.uintLessThan(u32, 5)),
            else => try w.long(if (rand.boolean()) rand.uintLessThan(u64, 9000) else rand.int(u64)),
        };
        if (rand.uintLessThan(u8, 4) == 0 and w.list.items.len > args) w.list.items[args + rand.uintLessThan(usize, w.list.items.len - args)] = rand.int(u8);
        if (rand.uintLessThan(u8, 8) == 0) w.list.items.len = rand.uintLessThan(usize, w.list.items.len);
        const r = try gpa.create(Server.Request);
        r.* = .{ .conn = conn, .buf = try gpa.dupe(u8, w.list.items) };
        _ = conn.refs.fetchAdd(1, .monotonic);
        while (true) {
            out.list.clearRetainingCapacity();
            const outcome = server.answer(r, &out) catch |e| switch (e) {
                error.BadRequest => break,
                else => return e,
            };
            if (outcome == .parked) {
                while (true) {
                    server.mu.lock();
                    const back = server.ready;
                    if (back) |b| {
                        server.ready = b.next;
                        server.ready_tail = null;
                    }
                    server.mu.unlock();
                    if (back != null) break;
                    sys.sleepMs(1);
                }
                continue;
            }
            const reply = out.list.items;
            if (reply.len < 28 or reply.len % 4 != 0) return error.MalformedReply;
            if (std.mem.readInt(u32, reply[4..8], .big) != @as(u32, @intCast(round))) return error.WrongRequest;
            // A stranger never learns anything but the refusal.
            if (who == uid + 1 and proc > 0 and proc < proc_count and reply.len >= 32 and std.mem.readInt(u32, reply[24..28], .big) == 0) {
                if (std.mem.readInt(u32, reply[28..32], .big) != @backingInt(Status.acces)) return error.ServedAStranger;
            }
            break;
        }
        server.free(r);
    }
}

/// A well-formed request for every call, and the exact shape each reply must have.
pub const Calls = struct {
    fs: *Fs,
    /// A folder, a file and a symlink that exist.
    dir: u64,
    file: u64,
    link: u64,

    /// Arguments as separate fields, so that a test can drop, cut or reorder them.
    pub fn args(self: Calls, a: std.mem.Allocator, proc: Proc, n: usize) ![][]const u8 {
        var out: std.ArrayListUnmanaged([]const u8) = .empty;
        const name = try std.fmt.allocPrint(a, "n{d}", .{n});
        const d = try self.handle(a, self.dir);
        const f = try self.handle(a, self.file);
        const none = try words(a, &.{ 0, 0, 0, 0, 0, 0 });
        switch (proc) {
            .null => {},
            .getattr, .fsstat, .fsinfo, .pathconf => try out.append(a, f),
            .setattr => try out.appendSlice(a, &.{ f, try words(a, &.{ 1, 0o600, 0, 0, 0, 0, 0 }), try words(a, &.{0}) }),
            .lookup => try out.appendSlice(a, &.{ d, try str(a, "a") }),
            .access => try out.appendSlice(a, &.{ f, try words(a, &.{0x3f}) }),
            .readlink => try out.append(a, try self.handle(a, self.link)),
            .read => try out.appendSlice(a, &.{ f, try words(a, &.{ 0, 0 }), try words(a, &.{100}) }),
            .write => try out.appendSlice(a, &.{ f, try words(a, &.{ 0, 3 }), try words(a, &.{4}), try words(a, &.{0}), try str(a, "data") }),
            .create => try out.appendSlice(a, &.{ d, try str(a, name), try words(a, &.{1}), none }),
            .mkdir => try out.appendSlice(a, &.{ d, try str(a, name), none }),
            .symlink => try out.appendSlice(a, &.{ d, try str(a, name), none, try str(a, "target") }),
            .mknod => try out.appendSlice(a, &.{ d, try str(a, name), try words(a, &.{7}), none }),
            .remove, .rmdir => try out.appendSlice(a, &.{ d, try str(a, name) }),
            .rename => try out.appendSlice(a, &.{ d, try str(a, name), d, try str(a, "renamed") }),
            .link => try out.appendSlice(a, &.{ f, d, try str(a, name) }),
            .readdir => try out.appendSlice(a, &.{ d, try words(a, &.{ 0, 0 }), try words(a, &.{ 0, 0 }), try words(a, &.{4096}) }),
            .readdirplus => try out.appendSlice(a, &.{ d, try words(a, &.{ 0, 0 }), try words(a, &.{ 0, 0 }), try words(a, &.{4096}), try words(a, &.{65536}) }),
            .commit => try out.appendSlice(a, &.{ f, try words(a, &.{ 0, 0 }), try words(a, &.{0}) }),
        }
        return out.items;
    }

    pub fn call(a: std.mem.Allocator, xid: u32, proc: u32, fields: []const []const u8) ![]u8 {
        var w = Writer{ .list = .empty, .gpa = a };
        for ([_]u32{ xid, 0, 2, program, 3, proc, 1, 20, 0, 0, c.getuid(), 20, 0, 0, 0 }) |v| try w.int(v);
        for (fields) |f| try w.list.appendSlice(a, f);
        return w.list.items;
    }

    fn handle(self: Calls, a: std.mem.Allocator, id: u64) ![]const u8 {
        var h: [16]u8 = undefined;
        std.mem.writeInt(u64, h[0..8], self.fs.session, .little);
        std.mem.writeInt(u64, h[8..16], id, .little);
        return str(a, &h);
    }
    fn str(a: std.mem.Allocator, s: []const u8) ![]const u8 {
        var w = Writer{ .list = .empty, .gpa = a };
        try w.bytes(s);
        return w.list.items;
    }
    fn words(a: std.mem.Allocator, v: []const u32) ![]const u8 {
        var w = Writer{ .list = .empty, .gpa = a };
        for (v) |x| try w.int(x);
        return w.list.items;
    }

    /// Read a reply to its last byte, as a strict client would. Returns its NFS status, or null
    /// when the call was refused before it reached a procedure.
    pub fn check(reply: []const u8, xid: u32, procn: u32) !?u32 {
        var r = Reader{ .b = reply };
        if (try r.int() != xid) return error.WrongRequest;
        if (try r.int() != 1 or try r.int() != 0) return error.NotAnAcceptedReply;
        _ = try r.int();
        if ((try r.bytes(400)).len != 0) return error.Verifier;
        if (try r.int() != 0) return if (r.at == reply.len) null else error.TrailingBytes;
        const proc: Proc = @fromBackingInt(procn);
        if (proc == .null) return if (r.at == reply.len) null else error.TrailingBytes;
        const st = try r.int();
        const ok = st == 0;
        switch (proc) {
            .null => unreachable,
            .getattr => if (ok) try skip(&r, 84),
            .setattr, .remove, .rmdir => try wccData(&r),
            .lookup => {
                if (ok) {
                    _ = try r.bytes(64);
                    try postAttr(&r);
                }
                try postAttr(&r);
            },
            .access => {
                try postAttr(&r);
                if (ok) _ = try r.int();
            },
            .readlink => {
                try postAttr(&r);
                if (ok) _ = try r.bytes(1024);
            },
            .read => {
                try postAttr(&r);
                if (ok) {
                    const n = try r.int();
                    _ = try r.int();
                    if ((try r.bytes(max_io)).len != n) return error.CountMismatch;
                }
            },
            .write, .commit => {
                try wccData(&r);
                if (ok) try skip(&r, if (proc == .write) 16 else 8);
            },
            .create, .mkdir, .symlink, .mknod => {
                if (ok) {
                    if (try r.int() != 0) _ = try r.bytes(64);
                    try postAttr(&r);
                }
                try wccData(&r);
            },
            .rename => {
                try wccData(&r);
                try wccData(&r);
            },
            .link => {
                try postAttr(&r);
                try wccData(&r);
            },
            .readdir, .readdirplus => {
                try postAttr(&r);
                if (ok) {
                    _ = try r.long();
                    while (try r.int() != 0) {
                        _ = try r.long();
                        _ = try r.bytes(255);
                        _ = try r.long();
                        if (proc == .readdirplus) {
                            try postAttr(&r);
                            if (try r.int() != 0) _ = try r.bytes(64);
                        }
                    }
                    _ = try r.int();
                }
            },
            .fsstat => {
                try postAttr(&r);
                if (ok) try skip(&r, 52);
            },
            .fsinfo => {
                try postAttr(&r);
                if (ok) try skip(&r, 48);
            },
            .pathconf => {
                try postAttr(&r);
                if (ok) try skip(&r, 24);
            },
        }
        if (r.at != reply.len) return error.TrailingBytes;
        return st;
    }
    fn skip(r: *Reader, n: usize) !void {
        for (0..n / 4) |_| _ = try r.int();
    }
    fn postAttr(r: *Reader) !void {
        if (try r.int() != 0) try skip(r, 84);
    }
    fn wccData(r: *Reader) !void {
        if (try r.int() != 0) try skip(r, 24);
        try postAttr(r);
    }
};

/// Speaks to a running server over its socket, as the kernel does.
pub const TestClient = struct {
    gpa: std.mem.Allocator,
    fd: sys.Fd,
    xid: u32 = 100,

    /// Send one record and return the reply after its xid.
    pub fn raw(self: *TestClient, record: []const u8, out: []u8) ![]u8 {
        var mark: [4]u8 = undefined;
        std.mem.writeInt(u32, &mark, 0x8000_0000 | @as(u32, @intCast(record.len)), .big);
        try sys.writeAll(self.fd, &mark);
        try sys.writeAll(self.fd, record);
        try self.full(&mark);
        const n = std.mem.readInt(u32, &mark, .big) & 0x7fff_ffff;
        if (n > out.len) return error.TooLong;
        try self.full(out[0..n]);
        return out[0..n];
    }
    fn full(self: *TestClient, out: []u8) !void {
        var n: usize = 0;
        while (n < out.len) {
            if (!sys.waitReadable(self.fd, 5000)) return error.NoReply;
            const got = c.read(self.fd, out[n..].ptr, out.len - n);
            if (got <= 0) return error.Closed;
            n += @intCast(got);
        }
    }
    pub fn write(self: *TestClient, fs: *Fs, id: u64, off: u64, data: []const u8, out: []u8) ![]u8 {
        var w = Writer{ .list = .empty, .gpa = self.gpa };
        defer w.list.deinit(self.gpa);
        self.xid += 1;
        for ([_]u32{ self.xid, 0, 2, program, 3, @backingInt(Proc.write), 1, 20, 0, 0, c.getuid(), 20, 0, 0, 0 }) |v| try w.int(v);
        var h: [16]u8 = undefined;
        std.mem.writeInt(u64, h[0..8], fs.session, .little);
        std.mem.writeInt(u64, h[8..16], id, .little);
        try w.bytes(&h);
        try w.long(off);
        try w.int(@intCast(data.len));
        try w.int(0);
        try w.bytes(data);
        return self.raw(w.list.items, out);
    }
};
