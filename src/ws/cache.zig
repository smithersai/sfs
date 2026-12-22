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
    map: std.AutoHashMapUnmanaged(Oid, Ent) = .{},
    total: u64 = 0,
    tick: u64 = 0,
    evicted: u64 = 0,
    corrupt: u64 = 0,

    const Ent = struct { size: u64, used: u64, verified: bool };
    pub const Opened = union(enum) { fd: sys.Fd, missing, unverified };
    pub const PathBuf = [48]u8;

    pub fn init(gpa: std.mem.Allocator, dir: sys.Fd, max_bytes: u64) BlobCache {
        return .{ .gpa = gpa, .dir = dir, .max_bytes = max_bytes };
    }

    pub fn deinit(self: *BlobCache) void {
        self.map.deinit(self.gpa);
        sys.close(self.dir);
    }

    pub fn pathOf(buf: *PathBuf, oid: Oid) [:0]const u8 {
        const hex = tree.oidHex(oid);
        return std.fmt.bufPrintSentinel(buf, "{s}/{s}", .{ hex[0..2], hex[2..] }, 0) catch unreachable;
    }

    /// Account for files left by an earlier daemon. Slow on a large cache; call off the hot path.
    pub fn adopt(self: *BlobCache) void {
        const hex = "0123456789abcdef";
        for (0..256) |i| {
            const sub = [3:0]u8{ hex[i >> 4], hex[i & 15], 0 };
            var it = sys.DirIter.init(self.dir, sub[0..2 :0]) catch continue;
            defer it.deinit();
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
                self.mu.lock();
                defer self.mu.unlock();
                self.noteLocked(oid.?, @intCast(st.size), false);
            }
        }
        self.mu.lock();
        defer self.mu.unlock();
        self.evictLocked();
    }

    fn noteLocked(self: *BlobCache, oid: Oid, size: u64, verified: bool) void {
        const gop = self.map.getOrPut(self.gpa, oid) catch return;
        if (!gop.found_existing) {
            gop.value_ptr.* = .{ .size = size, .used = 0, .verified = verified };
            self.total += size;
        }
        if (verified) gop.value_ptr.verified = true;
        self.tick += 1;
        gop.value_ptr.used = self.tick;
    }

    pub fn has(self: *BlobCache, oid: Oid) bool {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.map.contains(oid)) return true;
        var buf: PathBuf = undefined;
        return sys.exists(self.dir, pathOf(&buf, oid));
    }

    pub fn open(self: *BlobCache, oid: Oid) Opened {
        self.mu.lock();
        defer self.mu.unlock();
        var buf: PathBuf = undefined;
        const path = pathOf(&buf, oid);
        const fd = sys.open(self.dir, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0) catch {
            if (self.map.fetchRemove(oid)) |kv| self.total -= kv.value.size;
            return .missing;
        };
        const ent = self.map.getPtr(oid);
        if (ent == null or !ent.?.verified) {
            sys.close(fd);
            return .unverified;
        }
        self.tick += 1;
        ent.?.used = self.tick;
        return .{ .fd = fd };
    }

    /// Hash a file left by an earlier daemon. False when it was missing or wrong; it is then gone.
    pub fn verify(self: *BlobCache, oid: Oid) bool {
        var buf: PathBuf = undefined;
        const path = pathOf(&buf, oid);
        const fd = sys.open(self.dir, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0) catch return false;
        defer sys.close(fd);
        const st = sys.fstat(fd) catch return false;
        var h = std.crypto.hash.Sha1.init(.{});
        var chunk: [64 * 1024]u8 = undefined;
        h.update(std.fmt.bufPrint(&chunk, "blob {d}\x00", .{st.size}) catch unreachable);
        var off: u64 = 0;
        while (true) {
            const n = sys.preadAll(fd, &chunk, off) catch return false;
            if (n == 0) break;
            h.update(chunk[0..n]);
            off += n;
        }
        const good = std.mem.eql(u8, &h.finalResult(), &oid);
        self.mu.lock();
        defer self.mu.unlock();
        if (good) {
            self.noteLocked(oid, @intCast(st.size), true);
        } else {
            self.corrupt += 1;
            sys.unlink(self.dir, path) catch {};
            if (self.map.fetchRemove(oid)) |kv| self.total -= kv.value.size;
        }
        return good;
    }

    /// Store fetched contents. Not flushed to the device: a torn file fails `verify` after a crash
    /// and is fetched again.
    pub fn put(self: *BlobCache, oid: Oid, bytes: []const u8) !void {
        if (!std.mem.eql(u8, &tree.hashObject("blob", bytes), &oid)) return error.Corrupt;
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
        self.mu.lock();
        defer self.mu.unlock();
        self.noteLocked(oid, bytes.len, true);
        self.evictLocked();
    }

    /// Give back at least `bytes`, least recently used first. Returns what was given back.
    pub fn shrink(self: *BlobCache, bytes: u64) u64 {
        self.mu.lock();
        defer self.mu.unlock();
        const before = self.total;
        self.evictTo(before -| bytes);
        return before - self.total;
    }

    fn evictLocked(self: *BlobCache) void {
        if (self.max_bytes == 0 or self.total <= self.max_bytes) return;
        self.evictTo(self.max_bytes - self.max_bytes / 10);
    }

    fn evictTo(self: *BlobCache, goal: u64) void {
        const Item = struct { oid: Oid, used: u64, size: u64 };
        var items: std.ArrayListUnmanaged(Item) = .empty;
        defer items.deinit(self.gpa);
        items.ensureTotalCapacity(self.gpa, self.map.count()) catch return;
        var it = self.map.iterator();
        while (it.next()) |kv| items.appendAssumeCapacity(.{ .oid = kv.key_ptr.*, .used = kv.value_ptr.used, .size = kv.value_ptr.size });
        std.mem.sort(Item, items.items, {}, struct {
            fn lt(_: void, a: Item, b: Item) bool {
                return a.used < b.used;
            }
        }.lt);
        // Leave the newest item: the caller is about to open it.
        for (items.items[0..items.items.len -| 1]) |i| {
            if (self.total <= goal) break;
            var buf: PathBuf = undefined;
            sys.unlink(self.dir, pathOf(&buf, i.oid)) catch {};
            _ = self.map.remove(i.oid);
            self.total -= i.size;
            self.evicted += 1;
        }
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
