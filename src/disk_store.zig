//! Production Disk Storage Layer for `sfsd`:
//! 1. `LruBlobCache`: Bounded-capacity SHA-256 content-addressed disk cache with
//!    strict LRU eviction and SHA-256 integrity verification on every read (auto-evicts
//!    corrupted cache entries so Layer 1 re-fetches clean bytes).
//! 2. `DiskOverlayFiles`: Real local-file storage for dirty Layer 3 overlay files
//!    (avoids keeping large dirty files pinned in RAM; atomic temp+rename writes).

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");

const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

pub fn mkdirp(allocator: std.mem.Allocator, path: []const u8) void {
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            const sub = std.fmt.allocPrintSentinel(allocator, "{s}", .{path[0..i]}, 0) catch return;
            defer allocator.free(sub);
            _ = c.mkdir(sub.ptr, 0o755);
        }
    }
}

pub fn writeAllFd(fd: posix.fd_t, data: []const u8) bool {
    var written: usize = 0;
    while (written < data.len) {
        const n = c.write(fd, data.ptr + written, data.len - written);
        if (n < 0) {
            if (posix.errno(n) == .INTR) continue;
            return false;
        }
        if (n == 0) return false;
        written += @intCast(n);
    }
    return true;
}

pub fn readFilePosix(allocator: std.mem.Allocator, path_z: [:0]const u8) ?[]u8 {
    const fd = c.open(path_z.ptr, .{ .ACCMODE = .RDONLY }, @as(c.mode_t, 0));
    if (fd < 0) return null;
    defer _ = c.close(fd);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = c.read(fd, &buf, buf.len);
        if (n < 0) return null;
        if (n == 0) break;
        out.appendSlice(allocator, buf[0..@intCast(n)]) catch return null;
    }
    return out.toOwnedSlice(allocator) catch null;
}

pub fn writeFileAtomic(allocator: std.mem.Allocator, dest_z: [:0]const u8, bytes: []const u8) bool {
    const tmp_z = std.fmt.allocPrintSentinel(allocator, "{s}.tmp.{d}", .{ dest_z, c.getpid() }, 0) catch return false;
    defer allocator.free(tmp_z);
    const fd = c.open(tmp_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, @as(c.mode_t, 0o644));
    if (fd < 0) return false;
    const ok = writeAllFd(fd, bytes);
    _ = c.close(fd);
    if (!ok) {
        _ = c.unlink(tmp_z.ptr);
        return false;
    }
    if (c.rename(tmp_z.ptr, dest_z.ptr) != 0) {
        _ = c.unlink(tmp_z.ptr);
        return false;
    }
    return true;
}

/// Bounded-capacity SHA-256 LRU disk blob cache with integrity verification.
pub const LruBlobCache = struct {
    const Entry = struct {
        size: u64,
        last_used: u64,
    };

    allocator: std.mem.Allocator,
    dir: []const u8,
    max_bytes: u64,
    current_bytes: u64 = 0,
    access_seq: u64 = 0,
    hits: u64 = 0,
    misses: u64 = 0,
    evictions: u64 = 0,
    corruptions: u64 = 0,
    entries: std.AutoHashMapUnmanaged([32]u8, Entry) = .{},

    pub fn init(allocator: std.mem.Allocator, dir: []const u8, max_bytes: u64) LruBlobCache {
        mkdirp(allocator, dir);
        return .{
            .allocator = allocator,
            .dir = dir,
            .max_bytes = max_bytes,
        };
    }

    pub fn deinit(self: *LruBlobCache) void {
        self.entries.deinit(self.allocator);
    }

    fn blobPath(self: *const LruBlobCache, sha256: [32]u8) ![:0]u8 {
        const hex = manifest_mod.sha256ToHex(sha256);
        return std.fmt.allocPrintSentinel(self.allocator, "{s}/{s}", .{ self.dir, &hex }, 0);
    }

    /// Read from disk cache and verify SHA-256 integrity. Corrupted files are evicted immediately.
    pub fn get(self: *LruBlobCache, allocator: std.mem.Allocator, sha256: [32]u8) ?[]u8 {
        const path_z = self.blobPath(sha256) catch return null;
        defer self.allocator.free(path_z);

        const bytes = readFilePosix(allocator, path_z) orelse return null;
        const actual = overlay_mod.computeSha256(bytes);
        if (!std.mem.eql(u8, &actual, &sha256)) {
            // Corruption detected on disk: unlink and force re-fetch from Layer 1!
            allocator.free(bytes);
            _ = c.unlink(path_z.ptr);
            if (self.entries.fetchRemove(sha256)) |rem| {
                self.current_bytes -|= rem.value.size;
            }
            self.corruptions += 1;
            return null;
        }

        self.access_seq += 1;
        self.hits += 1;
        if (self.entries.getPtr(sha256)) |e| {
            e.last_used = self.access_seq;
        } else {
            self.entries.put(self.allocator, sha256, .{ .size = bytes.len, .last_used = self.access_seq }) catch {};
            self.current_bytes += bytes.len;
        }
        return bytes;
    }

    pub fn put(self: *LruBlobCache, sha256: [32]u8, bytes: []const u8) void {
        if (bytes.len > self.max_bytes and self.max_bytes > 0) return;

        // Evict oldest entries until we have room
        while (self.max_bytes > 0 and self.current_bytes + bytes.len > self.max_bytes and self.entries.count() > 0) {
            var oldest_key: ?[32]u8 = null;
            var oldest_seq: u64 = std.math.maxInt(u64);
            var it = self.entries.iterator();
            while (it.next()) |kv| {
                if (kv.value_ptr.last_used < oldest_seq) {
                    oldest_seq = kv.value_ptr.last_used;
                    oldest_key = kv.key_ptr.*;
                }
            }
            if (oldest_key) |k| {
                if (self.blobPath(k)) |pz| {
                    _ = c.unlink(pz.ptr);
                    self.allocator.free(pz);
                } else |_| {}
                if (self.entries.fetchRemove(k)) |rem| {
                    self.current_bytes -|= rem.value.size;
                    self.evictions += 1;
                }
            } else break;
        }

        const path_z = self.blobPath(sha256) catch return;
        defer self.allocator.free(path_z);
        if (!writeFileAtomic(self.allocator, path_z, bytes)) return;

        self.access_seq += 1;
        if (self.entries.getPtr(sha256)) |e| {
            self.current_bytes -|= e.size;
            e.size = bytes.len;
            e.last_used = self.access_seq;
        } else {
            self.entries.put(self.allocator, sha256, .{ .size = bytes.len, .last_used = self.access_seq }) catch return;
        }
        self.current_bytes += bytes.len;
    }
};

/// Real local-disk backing store for Layer 3 dirty overlay files (spills dirty file bytes
/// to real local files so editing multi-MB files never bloats `sfsd` RAM).
pub const DiskOverlayStore = struct {
    allocator: std.mem.Allocator,
    dir: []const u8,
    next_slot: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, dir: []const u8) DiskOverlayStore {
        mkdirp(allocator, dir);
        return .{ .allocator = allocator, .dir = dir };
    }

    pub fn spill(self: *DiskOverlayStore, bytes: []const u8) !u64 {
        const slot = self.next_slot;
        self.next_slot += 1;
        const path_z = try std.fmt.allocPrintSentinel(self.allocator, "{s}/{d}.dat", .{ self.dir, slot }, 0);
        defer self.allocator.free(path_z);
        if (!writeFileAtomic(self.allocator, path_z, bytes)) return error.IoFailed;
        return slot;
    }

    pub fn load(self: *const DiskOverlayStore, allocator: std.mem.Allocator, slot: u64) ?[]u8 {
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/{d}.dat", .{ self.dir, slot }, 0) catch return null;
        defer self.allocator.free(path_z);
        return readFilePosix(allocator, path_z);
    }

    pub fn remove(self: *const DiskOverlayStore, slot: u64) void {
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/{d}.dat", .{ self.dir, slot }, 0) catch return;
        defer self.allocator.free(path_z);
        _ = c.unlink(path_z.ptr);
    }

    pub fn saveWal(self: *const DiskOverlayStore, repo_safe_name: []const u8, wal_bytes: []const u8) bool {
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/{s}.wal", .{ self.dir, repo_safe_name }, 0) catch return false;
        defer self.allocator.free(path_z);
        return writeFileAtomic(self.allocator, path_z, wal_bytes);
    }

    pub fn loadWal(self: *const DiskOverlayStore, allocator: std.mem.Allocator, repo_safe_name: []const u8) ?[]u8 {
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/{s}.wal", .{ self.dir, repo_safe_name }, 0) catch return null;
        defer self.allocator.free(path_z);
        return readFilePosix(allocator, path_z);
    }
};

test "LruBlobCache enforces bounded capacity eviction and detects disk corruption" {
    const alloc = std.testing.allocator;
    var tmp_buf: [128]u8 = undefined;
    const dir = try std.fmt.bufPrint(&tmp_buf, "/tmp/sfs-lru-test-{d}", .{c.getpid()});
    var cache = LruBlobCache.init(alloc, dir, 15); // holds at most ~2 small 7-byte blobs
    defer cache.deinit();

    const b1 = "blob-01";
    const b2 = "blob-02";
    const b3 = "blob-03";
    const s1 = overlay_mod.computeSha256(b1);
    const s2 = overlay_mod.computeSha256(b2);
    const s3 = overlay_mod.computeSha256(b3);

    cache.put(s1, b1);
    cache.put(s2, b2);
    // Touch b1 so b2 becomes least-recently-used
    const got1 = cache.get(alloc, s1).?;
    defer alloc.free(got1);
    try std.testing.expectEqualStrings(b1, got1);

    // Putting b3 must evict b2 (keeping b1 and b3 within 15 bytes!)
    cache.put(s3, b3);
    try std.testing.expectEqual(@as(u64, 1), cache.evictions);
    try std.testing.expect(cache.get(alloc, s2) == null);

    // Corrupt b3 on disk -> cache.get MUST detect mismatch, unlink, and return null
    const hex3 = manifest_mod.sha256ToHex(s3);
    const p3 = try std.fmt.allocPrintSentinel(alloc, "{s}/{s}", .{ dir, &hex3 }, 0);
    defer alloc.free(p3);
    try std.testing.expect(writeFileAtomic(alloc, p3, "CORRUPT"));
    try std.testing.expect(cache.get(alloc, s3) == null);
    try std.testing.expectEqual(@as(u64, 1), cache.corruptions);

    // Cleanup test files
    const hex1 = manifest_mod.sha256ToHex(s1);
    const p1 = try std.fmt.allocPrintSentinel(alloc, "{s}/{s}", .{ dir, &hex1 }, 0);
    defer alloc.free(p1);
    _ = c.unlink(p1.ptr);
    const dir_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{dir}, 0);
    defer alloc.free(dir_z);
    _ = c.rmdir(dir_z.ptr);
}
