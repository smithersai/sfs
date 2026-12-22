//! Raw file contents by Git object ID, shared by every project and branch on this machine. Contents
//! are hashed when they enter and once more the first time a restarted daemon opens them, never per
//! read. Everything here can be fetched again, so eviction needs no permission and is safe while a
//! file is open or was cloned into a branch.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const Oid = tree.Oid;

pub const BlobCache = struct {
    gpa: std.mem.Allocator,
    dir: sys.Fd,
    max_bytes: u64,
    mu: sys.Lock = .{},
    map: std.AutoHashMapUnmanaged(Oid, u32) = .{},
    slots: std.ArrayListUnmanaged(Slot) = .empty,
    free_slots: std.ArrayListUnmanaged(u32) = .empty,
    /// Intrusive O(1) doubly-linked LRU list: `head` is oldest (LRU), `tail` is newest (MRU).
    head: u32 = none,
    tail: u32 = none,
    /// OIDs currently being unlinked outside `mu`; prevents concurrent `put` from racing with unlink.
    evicting: std.AutoHashMapUnmanaged(Oid, u32) = .{},
    evicting_count: std.atomic.Value(u32) = .init(0),
    /// Set once `adopt()` finishes indexing pre-existing cache files so `has()`/`open()` skip disk misses.
    adopted: std.atomic.Value(bool) = .init(false),
    total: u64 = 0,
    evicted: u64 = 0,
    corrupt: u64 = 0,

    const none: u32 = std.math.maxInt(u32);
    const Slot = struct { oid: Oid, size: u64, verified: bool, prev: u32, next: u32 };
    pub const Opened = union(enum) { fd: sys.Fd, missing, unverified };
    pub const PathBuf = [48]u8;

    pub fn init(gpa: std.mem.Allocator, dir: sys.Fd, max_bytes: u64) BlobCache {
        return .{ .gpa = gpa, .dir = dir, .max_bytes = max_bytes };
    }

    pub fn deinit(self: *BlobCache) void {
        self.map.deinit(self.gpa);
        self.slots.deinit(self.gpa);
        self.free_slots.deinit(self.gpa);
        self.evicting.deinit(self.gpa);
        sys.close(self.dir);
    }

    pub fn pathOf(buf: *PathBuf, oid: Oid) [:0]const u8 {
        const hex = tree.oidHex(oid);
        return std.fmt.bufPrintSentinel(buf, "{s}/{s}", .{ hex[0..2], hex[2..] }, 0) catch unreachable;
    }

    fn linkTailLocked(self: *BlobCache, idx: u32) void {
        const s = &self.slots.items[idx];
        s.prev = self.tail;
        s.next = none;
        if (self.tail != none) {
            self.slots.items[self.tail].next = idx;
        } else {
            self.head = idx;
        }
        self.tail = idx;
    }

    fn unlinkLocked(self: *BlobCache, idx: u32) void {
        const s = &self.slots.items[idx];
        if (s.prev != none) self.slots.items[s.prev].next = s.next else self.head = s.next;
        if (s.next != none) self.slots.items[s.next].prev = s.prev else self.tail = s.prev;
        s.prev = none;
        s.next = none;
    }

    fn touchLocked(self: *BlobCache, idx: u32) void {
        if (self.tail == idx) return;
        self.unlinkLocked(idx);
        self.linkTailLocked(idx);
    }

    fn removeKeyLocked(self: *BlobCache, oid: Oid) void {
        if (self.map.fetchRemove(oid)) |kv| {
            const idx = kv.value;
            self.total -= self.slots.items[idx].size;
            self.unlinkLocked(idx);
            self.free_slots.append(self.gpa, idx) catch {};
        }
    }

    /// Account for files left by an earlier daemon. Slow on a large cache; call off the hot path.
    pub fn adopt(self: *BlobCache) void {
        const hex = "0123456789abcdef";
        const Found = struct { oid: Oid, size: u64 };
        var batch: std.ArrayListUnmanaged(Found) = .empty;
        defer batch.deinit(self.gpa);
        for (0..256) |i| {
            const sub = [3:0]u8{ hex[i >> 4], hex[i & 15], 0 };
            var it = sys.DirIter.init(self.dir, sub[0..2 :0]) catch continue;
            defer it.deinit();
            batch.clearRetainingCapacity();
            while (it.next()) |e| {
                var full: [40]u8 = undefined;
                var buf: PathBuf = undefined;
                const path = std.fmt.bufPrintSentinel(&buf, "{s}/{s}", .{ sub[0..2], e.name[0..@min(e.name.len, 44)] }, 0) catch continue;
                const oid = if (e.name.len == 38) blk: {
                    full[0..2].* = sub[0..2].*;
                    full[2..40].* = e.name[0..38].*;
                    break :blk tree.parseOid(&full);
                } else null;
                if (oid == null) {
                    sys.unlink(self.dir, path) catch {}; // an interrupted write
                    continue;
                }
                const st = sys.stat(self.dir, path) catch continue;
                batch.append(self.gpa, .{ .oid = oid.?, .size = @intCast(@max(st.size, 0)) }) catch {
                    self.mu.lock();
                    self.noteLocked(oid.?, @intCast(@max(st.size, 0)), false);
                    self.mu.unlock();
                };
            }
            if (batch.items.len > 0) {
                self.mu.lock();
                for (batch.items) |f| self.noteLocked(f.oid, f.size, false);
                self.mu.unlock();
            }
        }
        var victims: std.ArrayListUnmanaged(Oid) = .empty;
        defer victims.deinit(self.gpa);
        self.mu.lock();
        self.adopted.store(true, .release);
        if (self.max_bytes > 0 and self.total > self.max_bytes) {
            self.evictCollectLocked(self.max_bytes - self.max_bytes / 10, &victims);
        }
        self.mu.unlock();
        self.finishUnlink(victims.items);
    }

    fn noteLocked(self: *BlobCache, oid: Oid, size: u64, verified: bool) void {
        const gop = self.map.getOrPut(self.gpa, oid) catch return;
        if (gop.found_existing) {
            const idx = gop.value_ptr.*;
            if (verified) self.slots.items[idx].verified = true;
            self.touchLocked(idx);
            return;
        }
        const idx: u32 = if (self.free_slots.items.len > 0) self.free_slots.pop().? else blk: {
            const next_idx: u32 = @intCast(self.slots.items.len);
            self.slots.append(self.gpa, undefined) catch {
                self.map.removeByPtr(gop.key_ptr);
                return;
            };
            break :blk next_idx;
        };
        self.slots.items[idx] = .{ .oid = oid, .size = size, .verified = verified, .prev = none, .next = none };
        gop.value_ptr.* = idx;
        self.total += size;
        self.linkTailLocked(idx);
    }

    fn waitIfEvicting(self: *BlobCache, oid: Oid) void {
        if (self.evicting_count.load(.acquire) == 0) return;
        while (true) {
            self.mu.lock();
            const busy = self.evicting.contains(oid);
            self.mu.unlock();
            if (!busy) return;
            sys.sleepMs(1);
        }
    }

    pub fn has(self: *BlobCache, oid: Oid) bool {
        self.mu.lock();
        if (self.map.contains(oid)) {
            self.mu.unlock();
            return true;
        }
        if (self.adopted.load(.acquire) or self.evicting.contains(oid)) {
            self.mu.unlock();
            return false;
        }
        self.mu.unlock();
        var buf: PathBuf = undefined;
        return sys.exists(self.dir, pathOf(&buf, oid));
    }

    pub fn open(self: *BlobCache, oid: Oid) Opened {
        var buf: PathBuf = undefined;
        const path = pathOf(&buf, oid);
        self.mu.lock();
        if (self.map.get(oid)) |idx| {
            if (!self.slots.items[idx].verified) {
                self.mu.unlock();
                return .unverified;
            }
            self.touchLocked(idx);
            self.mu.unlock();
            const fd = sys.open(self.dir, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0) catch {
                self.mu.lock();
                self.removeKeyLocked(oid);
                self.mu.unlock();
                return .missing;
            };
            return .{ .fd = fd };
        }
        const done = self.adopted.load(.acquire);
        const busy = !done and self.evicting.contains(oid);
        self.mu.unlock();
        if (done or busy) return .missing;
        return if (sys.exists(self.dir, path)) .unverified else .missing;
    }

    /// Forget a file that cannot be read. While it is listed, a fetch that failed looks like one that
    /// worked, and whoever waits for the file asks again without end.
    fn lost(self: *BlobCache, oid: Oid) bool {
        self.mu.lock();
        defer self.mu.unlock();
        self.removeKeyLocked(oid);
        return false;
    }

    /// Hash a file left by an earlier daemon. False when it was missing or wrong; it is then gone.
    pub fn verify(self: *BlobCache, oid: Oid) bool {
        self.waitIfEvicting(oid);
        var buf: PathBuf = undefined;
        const path = pathOf(&buf, oid);
        const fd = sys.open(self.dir, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0) catch return self.lost(oid);
        defer sys.close(fd);
        const st = sys.fstat(fd) catch return self.lost(oid);
        const size: u64 = @intCast(@max(st.size, 0));
        var h = std.crypto.hash.Sha1.init(.{});
        var chunk: [64 * 1024]u8 = undefined;
        h.update(std.fmt.bufPrint(&chunk, "blob {d}\x00", .{size}) catch unreachable);
        var off: u64 = 0;
        while (off < size) {
            const want: usize = @intCast(@min(chunk.len, size - off));
            const n = sys.preadAll(fd, chunk[0..want], off) catch return self.lost(oid);
            if (n == 0) break;
            h.update(chunk[0..n]);
            off += n;
        }
        const good = off == size and std.mem.eql(u8, &h.finalResult(), &oid);
        self.mu.lock();
        defer self.mu.unlock();
        if (good) {
            self.noteLocked(oid, size, true);
        } else {
            self.corrupt += 1;
            sys.unlink(self.dir, path) catch {};
            self.removeKeyLocked(oid);
        }
        return good;
    }

    /// Store fetched contents. Not flushed to the device: a torn file fails `verify` after a crash
    /// and is fetched again.
    pub fn put(self: *BlobCache, oid: Oid, bytes: []const u8) !void {
        if (!std.mem.eql(u8, &tree.hashObject("blob", bytes), &oid)) return error.Corrupt;
        self.waitIfEvicting(oid);
        var buf: PathBuf = undefined;
        const path = pathOf(&buf, oid);
        sys.writeFileAtomic(self.dir, path, bytes, 0o600, false) catch |e| switch (e) {
            error.NotFound => {
                var sub: [3]u8 = .{ path[0], path[1], 0 };
                sys.mkdir(self.dir, sub[0..2 :0], 0o700) catch |m| if (m != error.Exists) return m;
                try sys.writeFileAtomic(self.dir, path, bytes, 0o600, false);
            },
            else => return e,
        };
        var victims: std.ArrayListUnmanaged(Oid) = .empty;
        defer victims.deinit(self.gpa);
        self.mu.lock();
        self.noteLocked(oid, bytes.len, true);
        if (self.max_bytes > 0 and self.total > self.max_bytes) {
            self.evictCollectLocked(self.max_bytes - self.max_bytes / 10, &victims);
        }
        self.mu.unlock();
        self.finishUnlink(victims.items);
    }

    /// Give back at least `bytes`, least recently used first. Returns what was given back.
    pub fn shrink(self: *BlobCache, bytes: u64) u64 {
        var victims: std.ArrayListUnmanaged(Oid) = .empty;
        defer victims.deinit(self.gpa);
        self.mu.lock();
        const before = self.total;
        self.evictCollectLocked(before -| bytes, &victims);
        const freed = before - self.total;
        self.mu.unlock();
        self.finishUnlink(victims.items);
        return freed;
    }

    fn evictCollectLocked(self: *BlobCache, goal: u64, out: *std.ArrayListUnmanaged(Oid)) void {
        // Leave the newest item (`head != tail`): the caller is about to open it.
        while (self.total > goal and self.head != none and self.head != self.tail) {
            const idx = self.head;
            const oid = self.slots.items[idx].oid;
            const size = self.slots.items[idx].size;
            self.unlinkLocked(idx);
            _ = self.map.remove(oid);
            self.free_slots.append(self.gpa, idx) catch {};
            self.total -= size;
            self.evicted += 1;
            if (self.evicting.getOrPut(self.gpa, oid)) |gop| {
                if (out.append(self.gpa, oid)) |_| {
                    if (gop.found_existing) gop.value_ptr.* += 1 else gop.value_ptr.* = 1;
                    _ = self.evicting_count.fetchAdd(1, .release);
                    continue;
                } else |_| {
                    if (!gop.found_existing) self.evicting.removeByPtr(gop.key_ptr);
                }
            } else |_| {}
            // OOM fallback: unlink immediately under lock.
            var buf: PathBuf = undefined;
            sys.unlink(self.dir, pathOf(&buf, oid)) catch {};
        }
    }

    fn finishUnlink(self: *BlobCache, victims: []const Oid) void {
        if (victims.len == 0) return;
        for (victims) |oid| {
            var buf: PathBuf = undefined;
            sys.unlink(self.dir, pathOf(&buf, oid)) catch {};
        }
        self.mu.lock();
        for (victims) |oid| {
            if (self.evicting.getPtr(oid)) |cnt| {
                if (cnt.* <= 1) _ = self.evicting.remove(oid) else cnt.* -= 1;
            }
            _ = self.evicting_count.fetchSub(1, .release);
        }
        self.mu.unlock();
    }
};

test "cache verifies, survives restart, drops corruption and stays under its budget" {
    const gpa = std.testing.allocator;
    var nb: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&nb, "/tmp/sfs-cache-t{d}", .{c.getpid()}, 0);
    try sys.mkdir(c.AT.FDCWD, root, 0o700);
    defer sys.removeTree(c.AT.FDCWD, root) catch {};
    const a = tree.hashObject("blob", "aaaaaaaaaa");
    const b = tree.hashObject("blob", "bbbbbbbbbb");
    {
        var cache = BlobCache.init(gpa, try sys.openDir(c.AT.FDCWD, root), 15);
        defer cache.deinit();
        try std.testing.expectError(error.Corrupt, cache.put(a, "other"));
        try cache.put(a, "aaaaaaaaaa");
        try cache.put(b, "bbbbbbbbbb");
        try std.testing.expect(cache.open(a) == .missing);
        const o = cache.open(b);
        sys.close(o.fd);
        try std.testing.expectEqual(@as(u64, 10), cache.total);
    }
    var cache = BlobCache.init(gpa, try sys.openDir(c.AT.FDCWD, root), 100);
    defer cache.deinit();
    cache.adopt();
    try std.testing.expect(cache.open(b) == .unverified);
    try std.testing.expect(cache.verify(b));
    sys.close(cache.open(b).fd);
    try cache.put(a, "aaaaaaaaaa");
    var pb: BlobCache.PathBuf = undefined;
    try sys.writeFileAtomic(cache.dir, BlobCache.pathOf(&pb, a), "torn", 0o600, false);
    try std.testing.expect(!cache.verify(a));
    try std.testing.expect(cache.open(a) == .missing);
}
