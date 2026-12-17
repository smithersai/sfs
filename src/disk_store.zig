//! Production Disk Storage Layer for `sfsd`:
//! 1. `LruBlobCache`: Bounded-capacity SHA-256 content-addressed disk cache with
//!    owner-only (`0700`/`0600`) permissions, startup reconciliation across restarts,
//!    strict LRU eviction, and SHA-256 integrity verification on every read.
//! 2. `DiskOverlayStore`: Real local-file spill + durable `WAL2` storage for Layer 3
//!    dirty overlay files with per-instance namespacing and atomic `fsync`+rename writes.

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");

const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

extern "c" fn fsync(fd: c_int) c_int;

var tmp_counter = std.atomic.Value(u64).init(1);

pub fn mkdirp(allocator: std.mem.Allocator, path: []const u8) void {
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            const sub = std.fmt.allocPrintSentinel(allocator, "{s}", .{path[0..i]}, 0) catch return;
            defer allocator.free(sub);
            _ = c.mkdir(sub.ptr, 0o700);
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

pub const ReadFileResult = union(enum) {
    ok: []u8,
    not_found,
    io_error,
};

/// Strict POSIX file read that distinguishes `ENOENT` (truly absent) from real I/O or permission errors!
pub fn readFilePosixStrict(allocator: std.mem.Allocator, path_z: [:0]const u8) ReadFileResult {
    return readFilePosixBounded(allocator, path_z, std.math.maxInt(usize));
}

fn readFilePosixBounded(allocator: std.mem.Allocator, path_z: [:0]const u8, limit: usize) ReadFileResult {
    const fd = c.open(path_z.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, @as(c.mode_t, 0));
    if (fd < 0) {
        return if (posix.errno(fd) == .NOENT) .not_found else .io_error;
    }
    defer _ = c.close(fd);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    var buf: [16384]u8 = undefined;
    while (true) {
        const n = c.read(fd, &buf, buf.len);
        if (n < 0) {
            if (posix.errno(n) == .INTR) continue;
            out.deinit(allocator);
            return .io_error;
        }
        if (n == 0) break;
        if (@as(usize, @intCast(n)) > limit -| out.items.len) {
            out.deinit(allocator);
            return .io_error;
        }
        out.appendSlice(allocator, buf[0..@intCast(n)]) catch {
            out.deinit(allocator);
            return .io_error;
        };
    }
    const owned = out.toOwnedSlice(allocator) catch {
        out.deinit(allocator);
        return .io_error;
    };
    return .{ .ok = owned };
}

pub fn readFilePosix(allocator: std.mem.Allocator, path_z: [:0]const u8) ?[]u8 {
    return switch (readFilePosixStrict(allocator, path_z)) {
        .ok => |b| b,
        .not_found, .io_error => null,
    };
}

/// Atomic owner-only (`0600`) write using `O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync(fd)`, `rename`,
/// AND `fsync(parent_dir_fd)` so power loss can never drop the renamed directory entry!
pub fn writeFileAtomic(allocator: std.mem.Allocator, dest_z: [:0]const u8, bytes: []const u8) bool {
    const seq = tmp_counter.fetchAdd(1, .monotonic);
    const tmp_z = std.fmt.allocPrintSentinel(allocator, "{s}.tmp.{d}.{d}", .{ dest_z, c.getpid(), seq }, 0) catch return false;
    defer allocator.free(tmp_z);
    const fd = c.open(
        tmp_z.ptr,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .NOFOLLOW = true },
        @as(c.mode_t, 0o600),
    );
    if (fd < 0) return false;
    const ok = writeAllFd(fd, bytes) and (fsync(fd) == 0);
    _ = c.close(fd);
    if (!ok) {
        _ = c.unlink(tmp_z.ptr);
        return false;
    }
    if (c.rename(tmp_z.ptr, dest_z.ptr) != 0) {
        _ = c.unlink(tmp_z.ptr);
        return false;
    }
    const parent_slice = if (std.mem.lastIndexOfScalar(u8, dest_z, '/')) |idx|
        (if (idx == 0) "/" else dest_z[0..idx])
    else
        ".";
    const parent_z = std.fmt.allocPrintSentinel(allocator, "{s}", .{parent_slice}, 0) catch return false;
    defer allocator.free(parent_z);
    const dir_fd = c.open(parent_z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, @as(c.mode_t, 0));
    if (dir_fd < 0) return false;
    const dir_ok = fsync(dir_fd) == 0;
    _ = c.close(dir_fd);
    return dir_ok;
}

/// Bounded-capacity SHA-256 LRU disk blob cache with startup reconciliation & integrity verification.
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
    skips: u64 = 0,
    entries: std.AutoHashMapUnmanaged([32]u8, Entry) = .{},
    /// In-memory pin refcounts. A pinned blob backs a live local snapshot or frozen fork lower:
    /// nothing else can re-fetch it, so LRU eviction must never unlink it. Pins die with the
    /// process, exactly like the snapshots/views that hold them.
    pins: std.AutoHashMapUnmanaged([32]u8, u32) = .{},
    pin_refusals: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, dir: []const u8, max_bytes: u64) LruBlobCache {
        mkdirp(allocator, dir);
        var self = LruBlobCache{
            .allocator = allocator,
            .dir = dir,
            .max_bytes = max_bytes,
        };
        self.reconcileExistingDir();
        return self;
    }

    pub fn deinit(self: *LruBlobCache) void {
        self.entries.deinit(self.allocator);
        self.pins.deinit(self.allocator);
    }

    /// Reconcile existing cache files on disk across restarts so total cache disk usage
    /// remains strictly bounded by `max_bytes`.
    fn reconcileExistingDir(self: *LruBlobCache) void {
        const dir_z = std.fmt.allocPrintSentinel(self.allocator, "{s}", .{self.dir}, 0) catch return;
        defer self.allocator.free(dir_z);
        const dp = c.opendir(dir_z.ptr) orelse return;
        defer _ = c.closedir(dp);

        while (c.readdir(dp)) |de| {
            const name_ptr: [*:0]const u8 = @ptrCast(&de.name);
            const name = std.mem.span(name_ptr);
            if (name.len != 64) continue;
            const sha = manifest_mod.hexToSha256(name) catch continue;
            const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/{s}", .{ self.dir, name }, 0) catch continue;
            defer self.allocator.free(path_z);
            const fd = c.open(path_z.ptr, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true }, @as(c.mode_t, 0));
            if (fd < 0) continue;
            const sz: u64 = blk: {
                if (builtin.os.tag == .linux) {
                    var stx: std.os.linux.Statx = undefined;
                    const rc = std.os.linux.statx(fd, "", std.os.linux.AT.EMPTY_PATH, .{ .TYPE = true, .SIZE = true }, &stx);
                    _ = c.close(fd);
                    if (@as(isize, @bitCast(rc)) < 0 or (@as(u32, stx.mode) & c.S.IFMT) != c.S.IFREG) continue;
                    break :blk stx.size;
                } else {
                    var st: c.Stat = undefined;
                    const stat_ok = c.fstat(fd, &st) == 0;
                    _ = c.close(fd);
                    if (!stat_ok or (st.mode & c.S.IFMT) != c.S.IFREG) continue;
                    break :blk if (st.size > 0) @intCast(st.size) else 0;
                }
            };
            self.access_seq += 1;
            self.entries.put(self.allocator, sha, .{ .size = sz, .last_used = self.access_seq }) catch continue;
            self.current_bytes += sz;
        }
        self.evictIfOverCapacity(0);
    }

    fn blobPath(self: *const LruBlobCache, sha256: [32]u8) ![:0]u8 {
        const hex = manifest_mod.sha256ToHex(sha256);
        return std.fmt.allocPrintSentinel(self.allocator, "{s}/{s}", .{ self.dir, &hex }, 0);
    }

    fn evictIfOverCapacity(self: *LruBlobCache, incoming_bytes: u64) void {
        if (self.max_bytes == 0) return;
        while (self.current_bytes + incoming_bytes > self.max_bytes and self.entries.count() > 0) {
            var oldest_key: ?[32]u8 = null;
            var oldest_seq: u64 = std.math.maxInt(u64);
            var it = self.entries.iterator();
            const has_pins = self.pins.count() > 0;
            while (it.next()) |kv| {
                if (kv.value_ptr.last_used >= oldest_seq) continue;
                // Pinned blobs are never eviction candidates: an active snapshot depends on them.
                if (has_pins and self.pins.contains(kv.key_ptr.*)) continue;
                oldest_seq = kv.value_ptr.last_used;
                oldest_key = kv.key_ptr.*;
            }
            // Only pinned blobs remain: stop. `put` then refuses the incoming blob instead of
            // silently destroying a live snapshot's backing bytes.
            const k = oldest_key orelse {
                if (has_pins) self.pin_refusals += 1;
                break;
            };
            var unlinked = false;
            if (self.blobPath(k)) |pz| {
                const rc = c.unlink(pz.ptr);
                unlinked = (rc == 0) or (posix.errno(rc) == .NOENT);
                self.allocator.free(pz);
            } else |_| {}
            if (!unlinked) break;
            if (self.entries.fetchRemove(k)) |rem| {
                self.current_bytes -|= rem.value.size;
                self.evictions += 1;
            }
        }
    }

    /// Read from disk cache and verify SHA-256 integrity. Corrupted files are evicted immediately.
    pub fn get(self: *LruBlobCache, allocator: std.mem.Allocator, sha256: [32]u8) ?[]u8 {
        const path_z = self.blobPath(sha256) catch return null;
        defer self.allocator.free(path_z);

        const bytes = readFilePosix(allocator, path_z) orelse return null;
        const actual = overlay_mod.computeSha256(bytes);
        if (!std.mem.eql(u8, &actual, &sha256)) {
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
            self.evictIfOverCapacity(0);
        }
        return bytes;
    }

    /// Returns `true` iff a verified blob for `sha256` already exists in the cache map & on disk.
    pub fn contains(self: *const LruBlobCache, sha256: [32]u8) bool {
        if (!self.entries.contains(sha256)) return false;
        const path_z = self.blobPath(sha256) catch return false;
        defer self.allocator.free(path_z);
        return c.access(path_z.ptr, 4) == 0; // R_OK
    }

    /// Store `bytes` under `sha256` only if not already cached (dedup across local snapshots & forks).
    pub fn putIfAbsent(self: *LruBlobCache, sha256: [32]u8, bytes: []const u8) bool {
        if (self.contains(sha256)) return true;
        return self.put(sha256, bytes);
    }

    /// Take one pin reference on an already-present blob. Returns `false` (and pins nothing) when
    /// the blob is absent or the refcount cannot be recorded; callers must treat that as failure.
    pub fn pin(self: *LruBlobCache, sha256: [32]u8) bool {
        if (!self.contains(sha256)) return false;
        const gop = self.pins.getOrPut(self.allocator, sha256) catch return false;
        if (!gop.found_existing) {
            gop.value_ptr.* = 1;
            return true;
        }
        if (gop.value_ptr.* == std.math.maxInt(u32)) return false;
        gop.value_ptr.* += 1;
        return true;
    }

    /// Drop one pin reference taken by `pin`/`putPinned`. The blob becomes evictable again once
    /// its last reference is released; unpinning an unpinned blob is a no-op.
    pub fn unpin(self: *LruBlobCache, sha256: [32]u8) void {
        const count = self.pins.getPtr(sha256) orelse return;
        if (count.* > 1) {
            count.* -= 1;
            return;
        }
        _ = self.pins.remove(sha256);
    }

    pub fn isPinned(self: *const LruBlobCache, sha256: [32]u8) bool {
        return self.pins.contains(sha256);
    }

    /// Store (deduplicated) and pin in one step, so a later `put` in the same capture can never
    /// evict it. Returns `false` with no pin held if the blob could not be stored within capacity.
    pub fn putPinned(self: *LruBlobCache, sha256: [32]u8, bytes: []const u8) bool {
        if (!self.putIfAbsent(sha256, bytes)) return false;
        return self.pin(sha256);
    }

    /// Returns `true` iff the blob was stored into the bounded cache.
    pub fn put(self: *LruBlobCache, sha256: [32]u8, bytes: []const u8) bool {
        if (self.max_bytes > 0 and bytes.len > self.max_bytes) {
            self.skips += 1;
            return false;
        }

        const existing_size: u64 = if (self.entries.get(sha256)) |e| e.size else 0;
        const net_growth: u64 = if (bytes.len > existing_size) bytes.len - existing_size else 0;
        self.evictIfOverCapacity(net_growth);
        if (self.max_bytes > 0 and self.current_bytes + net_growth > self.max_bytes) {
            self.skips += 1;
            return false;
        }

        const path_z = self.blobPath(sha256) catch {
            self.skips += 1;
            return false;
        };
        defer self.allocator.free(path_z);
        if (!writeFileAtomic(self.allocator, path_z, bytes)) {
            self.skips += 1;
            return false;
        }

        self.access_seq += 1;
        if (self.entries.getPtr(sha256)) |e| {
            self.current_bytes -|= e.size;
            e.size = bytes.len;
            e.last_used = self.access_seq;
        } else {
            self.entries.put(self.allocator, sha256, .{ .size = bytes.len, .last_used = self.access_seq }) catch {
                _ = c.unlink(path_z.ptr);
                self.skips += 1;
                return false;
            };
        }
        self.current_bytes += bytes.len;
        return true;
    }
};

pub fn bootEntropyBytes(out: []u8) void {
    const fd = c.open("/dev/urandom", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(c.mode_t, 0));
    if (fd >= 0) {
        defer _ = c.close(fd);
        var got: usize = 0;
        while (got < out.len) {
            const n = c.read(fd, out.ptr + got, out.len - got);
            if (n <= 0) break;
            got += @intCast(n);
        }
        if (got == out.len) return;
    }
    var off: usize = 0;
    while (off < out.len) {
        const v = bootEntropyU64();
        var tmp: [8]u8 = undefined;
        std.mem.writeInt(u64, &tmp, v, .little);
        const take = @min(8, out.len - off);
        @memcpy(out[off .. off + take], tmp[0..take]);
        off += take;
    }
}

pub fn bootEntropyU64() u64 {
    var buf: [8]u8 = undefined;
    const fd = c.open("/dev/urandom", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(c.mode_t, 0));
    if (fd >= 0) {
        defer _ = c.close(fd);
        if (c.read(fd, &buf, 8) == 8) {
            const v = std.mem.readInt(u64, &buf, .little);
            if (v != 0) return v;
        }
    }
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.MONOTONIC, &ts);
    const seq = tmp_counter.fetchAdd(1, .monotonic);
    return (@as(u64, @intCast(@as(u64, @bitCast(@as(i64, ts.sec))) ^ @as(u64, @bitCast(@as(i64, ts.nsec))))) ^ (@as(u64, @intCast(c.getpid())) << 32) ^ seq) | 1;
}

/// Real local-disk backing store for Layer 3 dirty overlay files + durable WAL2 checkpoints.
/// Spill files are namespaced by `(instance_nonce, slot)` so multiple daemons never collide.
pub const DiskOverlayStore = struct {
    allocator: std.mem.Allocator,
    dir: []const u8,
    instance_tag: u64,
    next_slot: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, dir: []const u8) DiskOverlayStore {
        mkdirp(allocator, dir);
        return .{ .allocator = allocator, .dir = dir, .instance_tag = bootEntropyU64() };
    }

    pub fn spill(self: *DiskOverlayStore, bytes: []const u8) !u64 {
        const slot = self.next_slot;
        self.next_slot += 1;
        const path_z = try std.fmt.allocPrintSentinel(
            self.allocator,
            "{s}/{x}-{d}.dat",
            .{ self.dir, self.instance_tag, slot },
            0,
        );
        defer self.allocator.free(path_z);
        if (!writeFileAtomic(self.allocator, path_z, bytes)) return error.IoFailed;
        return slot;
    }

    pub fn load(self: *const DiskOverlayStore, allocator: std.mem.Allocator, slot: u64) ?[]u8 {
        const path_z = std.fmt.allocPrintSentinel(
            self.allocator,
            "{s}/{x}-{d}.dat",
            .{ self.dir, self.instance_tag, slot },
            0,
        ) catch return null;
        defer self.allocator.free(path_z);
        return readFilePosix(allocator, path_z);
    }

    pub fn remove(self: *const DiskOverlayStore, slot: u64) void {
        const path_z = std.fmt.allocPrintSentinel(
            self.allocator,
            "{s}/{x}-{d}.dat",
            .{ self.dir, self.instance_tag, slot },
            0,
        ) catch return;
        defer self.allocator.free(path_z);
        _ = c.unlink(path_z.ptr);
    }

    /// Collision-free SHA-256 WAL2 key bound to the FULL identity:
    /// `(hub_url, actor, sandbox_id, sandbox_generation, repo_id, base_commit_id)`!
    /// Eliminates collisions (`a_b/c` vs `a/b_c`), cross-Hub/cross-principal/cross-sandbox replay,
    /// and stale-generation WAL overwrites of newer Hub overlays at the same base commit!
    pub fn walKeyHex(
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
        repo_id: []const u8,
        base_commit_id: []const u8,
    ) [64]u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        var gen_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &gen_bytes, generation, .little);
        h.update("sfs-wal2-v2\x00");
        h.update(hub_url);
        h.update("\x00");
        h.update(actor);
        h.update("\x00");
        h.update(sandbox_id);
        h.update("\x00");
        h.update(&gen_bytes);
        h.update("\x00");
        h.update(repo_id);
        h.update("\x00");
        h.update(base_commit_id);
        var digest: [32]u8 = undefined;
        h.final(&digest);
        return manifest_mod.sha256ToHex(digest);
    }

    pub fn mountIndexKeyHex(hub_url: []const u8, actor: []const u8, sandbox_id: []const u8, generation: u64) [64]u8 {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        var gen_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &gen_bytes, generation, .little);
        h.update("sfs-mounts-v1\x00");
        h.update(hub_url);
        h.update("\x00");
        h.update(actor);
        h.update("\x00");
        h.update(sandbox_id);
        h.update("\x00");
        h.update(&gen_bytes);
        var digest: [32]u8 = undefined;
        h.final(&digest);
        return manifest_mod.sha256ToHex(digest);
    }

    pub fn saveMountIndex(
        self: *const DiskOverlayStore,
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
        index_json: []const u8,
    ) bool {
        const key_hex = mountIndexKeyHex(hub_url, actor, sandbox_id, generation);
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/mounts-{s}.json", .{ self.dir, key_hex[0..32] }, 0) catch return false;
        defer self.allocator.free(path_z);
        return writeFileAtomic(self.allocator, path_z, index_json);
    }

    pub fn loadMountIndexStrict(
        self: *const DiskOverlayStore,
        allocator: std.mem.Allocator,
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
    ) ReadFileResult {
        const key_hex = mountIndexKeyHex(hub_url, actor, sandbox_id, generation);
        const path_z = std.fmt.allocPrintSentinel(allocator, "{s}/mounts-{s}.json", .{ self.dir, key_hex[0..32] }, 0) catch return .io_error;
        defer allocator.free(path_z);
        return readFilePosixStrict(allocator, path_z);
    }

    pub fn removeMountIndexStrict(
        self: *const DiskOverlayStore,
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
    ) bool {
        const key_hex = mountIndexKeyHex(hub_url, actor, sandbox_id, generation);
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/mounts-{s}.json", .{ self.dir, key_hex[0..32] }, 0) catch return false;
        defer self.allocator.free(path_z);
        const rc = c.unlink(path_z.ptr);
        if (rc != 0 and posix.errno(rc) != .NOENT) return false;
        const dir_z = std.fmt.allocPrintSentinel(self.allocator, "{s}", .{self.dir}, 0) catch return false;
        defer self.allocator.free(dir_z);
        const dir_fd = c.open(dir_z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, @as(c.mode_t, 0));
        if (dir_fd < 0) return false;
        const ok = fsync(dir_fd) == 0;
        _ = c.close(dir_fd);
        return ok;
    }

    // Dedicated metadata namespace: cannot collide with source spill or WAL names.
    pub fn saveCommitIntent(self: *const DiskOverlayStore, hub: []const u8, actor: []const u8, sandbox: []const u8, bytes: []const u8) bool {
        if (bytes.len > 1024 * 1024) return false;
        const key = walKeyHex(hub, actor, sandbox, 0, "internal-commit-intent", "v1");
        const path = std.fmt.allocPrintSentinel(self.allocator, "{s}/intent-{s}.commit", .{ self.dir, key[0..32] }, 0) catch return false;
        defer self.allocator.free(path);
        return writeFileAtomic(self.allocator, path, bytes);
    }

    pub fn loadCommitIntent(self: *const DiskOverlayStore, allocator: std.mem.Allocator, hub: []const u8, actor: []const u8, sandbox: []const u8) ReadFileResult {
        const key = walKeyHex(hub, actor, sandbox, 0, "internal-commit-intent", "v1");
        const path = std.fmt.allocPrintSentinel(allocator, "{s}/intent-{s}.commit", .{ self.dir, key[0..32] }, 0) catch return .io_error;
        defer allocator.free(path);
        return readFilePosixBounded(allocator, path, 1024 * 1024);
    }

    pub fn removeCommitIntent(self: *const DiskOverlayStore, hub: []const u8, actor: []const u8, sandbox: []const u8) bool {
        const key = walKeyHex(hub, actor, sandbox, 0, "internal-commit-intent", "v1");
        const path = std.fmt.allocPrintSentinel(self.allocator, "{s}/intent-{s}.commit", .{ self.dir, key[0..32] }, 0) catch return false;
        defer self.allocator.free(path);
        const rc = c.unlink(path.ptr);
        if (rc != 0 and posix.errno(rc) != .NOENT) return false;
        const directory = std.fmt.allocPrintSentinel(self.allocator, "{s}", .{self.dir}, 0) catch return false;
        defer self.allocator.free(directory);
        const fd = c.open(directory.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, @as(c.mode_t, 0));
        if (fd < 0) return false;
        defer _ = c.close(fd);
        return fsync(fd) == 0;
    }

    pub fn saveWalScoped(
        self: *const DiskOverlayStore,
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
        repo_id: []const u8,
        base_commit_id: []const u8,
        wal_bytes: []const u8,
    ) bool {
        const key_hex = walKeyHex(hub_url, actor, sandbox_id, generation, repo_id, base_commit_id);
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/wal-{s}.wal2", .{ self.dir, key_hex[0..32] }, 0) catch return false;
        defer self.allocator.free(path_z);
        return writeFileAtomic(self.allocator, path_z, wal_bytes);
    }

    pub fn loadWalScopedStrict(
        self: *const DiskOverlayStore,
        allocator: std.mem.Allocator,
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
        repo_id: []const u8,
        base_commit_id: []const u8,
    ) ReadFileResult {
        const key_hex = walKeyHex(hub_url, actor, sandbox_id, generation, repo_id, base_commit_id);
        const path_z = std.fmt.allocPrintSentinel(allocator, "{s}/wal-{s}.wal2", .{ self.dir, key_hex[0..32] }, 0) catch return .io_error;
        defer allocator.free(path_z);
        return readFilePosixStrict(allocator, path_z);
    }

    pub fn removeWalScopedStrict(
        self: *const DiskOverlayStore,
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
        repo_id: []const u8,
        base_commit_id: []const u8,
    ) bool {
        const key_hex = walKeyHex(hub_url, actor, sandbox_id, generation, repo_id, base_commit_id);
        const path_z = std.fmt.allocPrintSentinel(self.allocator, "{s}/wal-{s}.wal2", .{ self.dir, key_hex[0..32] }, 0) catch return false;
        defer self.allocator.free(path_z);
        const rc = c.unlink(path_z.ptr);
        if (rc != 0 and posix.errno(rc) != .NOENT) return false;
        const dir_z = std.fmt.allocPrintSentinel(self.allocator, "{s}", .{self.dir}, 0) catch return false;
        defer self.allocator.free(dir_z);
        const dir_fd = c.open(dir_z.ptr, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, @as(c.mode_t, 0));
        if (dir_fd < 0) return false;
        const ok = fsync(dir_fd) == 0;
        _ = c.close(dir_fd);
        return ok;
    }

    pub fn removeWalScoped(
        self: *const DiskOverlayStore,
        hub_url: []const u8,
        actor: []const u8,
        sandbox_id: []const u8,
        generation: u64,
        repo_id: []const u8,
        base_commit_id: []const u8,
    ) void {
        _ = self.removeWalScopedStrict(hub_url, actor, sandbox_id, generation, repo_id, base_commit_id);
    }
};

test "LruBlobCache enforces bounded capacity across restarts and detects disk corruption" {
    const alloc = std.testing.allocator;
    var tmp_buf: [128]u8 = undefined;
    const dir = try std.fmt.bufPrint(&tmp_buf, "/tmp/sfs-lru-test-{d}", .{c.getpid()});
    {
        var cache = LruBlobCache.init(alloc, dir, 15);
        defer cache.deinit();

        const b1 = "blob-01";
        const b2 = "blob-02";
        const b3 = "blob-03";
        const s1 = overlay_mod.computeSha256(b1);
        const s2 = overlay_mod.computeSha256(b2);
        const s3 = overlay_mod.computeSha256(b3);

        try std.testing.expect(cache.put(s1, b1));
        try std.testing.expect(cache.put(s2, b2));
        const got1 = cache.get(alloc, s1).?;
        defer alloc.free(got1);
        try std.testing.expectEqualStrings(b1, got1);

        try std.testing.expect(cache.put(s3, b3));
        try std.testing.expectEqual(@as(u64, 1), cache.evictions);
        try std.testing.expect(cache.get(alloc, s2) == null);

        // Corrupt b3 on disk -> cache.get MUST detect mismatch, unlink, and return null
        const hex3 = manifest_mod.sha256ToHex(s3);
        const p3 = try std.fmt.allocPrintSentinel(alloc, "{s}/{s}", .{ dir, &hex3 }, 0);
        defer alloc.free(p3);
        try std.testing.expect(writeFileAtomic(alloc, p3, "CORRUPT"));
        try std.testing.expect(cache.get(alloc, s3) == null);
        try std.testing.expectEqual(@as(u64, 1), cache.corruptions);
    }

    // Restart reconciliation: a new cache with max_bytes=5 MUST reconcile & evict the remaining 7-byte b1!
    {
        var cache2 = LruBlobCache.init(alloc, dir, 5);
        defer cache2.deinit();
        try std.testing.expect(cache2.current_bytes <= 5);
        try std.testing.expectEqual(@as(u64, 1), cache2.evictions);
    }
    const dir_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{dir}, 0);
    defer alloc.free(dir_z);
    _ = c.rmdir(dir_z.ptr);
}

test "DiskOverlayStore.walKeyHex is collision-free across hub, actor, sandbox, generation, repo, and base commit" {
    const k1 = DiskOverlayStore.walKeyHex("http://127.0.0.1:7780", "will", "sbxA", 1, "a_b/c", "c1");
    const k2 = DiskOverlayStore.walKeyHex("http://127.0.0.1:7780", "will", "sbxA", 1, "a/b_c", "c1");
    const k3 = DiskOverlayStore.walKeyHex("http://127.0.0.1:7780", "will", "sbxB", 1, "a_b/c", "c1");
    const k4 = DiskOverlayStore.walKeyHex("http://127.0.0.1:7780", "will", "sbxA", 2, "a_b/c", "c1");
    const k5 = DiskOverlayStore.walKeyHex("http://127.0.0.1:7781", "will", "sbxA", 1, "a_b/c", "c1");
    const k6 = DiskOverlayStore.walKeyHex("http://127.0.0.1:7780", "bob", "sbxA", 1, "a_b/c", "c1");
    const k7 = DiskOverlayStore.walKeyHex("http://127.0.0.1:7780", "will", "sbxA", 1, "a_b/c", "c2");
    try std.testing.expect(!std.mem.eql(u8, &k1, &k2));
    try std.testing.expect(!std.mem.eql(u8, &k1, &k3));
    try std.testing.expect(!std.mem.eql(u8, &k1, &k4));
    try std.testing.expect(!std.mem.eql(u8, &k1, &k5));
    try std.testing.expect(!std.mem.eql(u8, &k1, &k6));
    try std.testing.expect(!std.mem.eql(u8, &k1, &k7));
}

test "commit intent is bounded, identity scoped, durable and separate from WAL" {
    const alloc = std.testing.allocator;
    var tmp: [160]u8 = undefined;
    const dir = try std.fmt.bufPrint(&tmp, "/tmp/sfs-intent-{d}", .{c.getpid()});
    var store = DiskOverlayStore.init(alloc, dir);
    try std.testing.expect(store.saveCommitIntent("hub", "actor", "sandbox", "intent"));
    try std.testing.expect(store.saveWalScoped("hub", "actor", "sandbox", 0, "internal-commit-intent", "v1", "ordinary WAL"));
    for ([_][3][]const u8{ .{ "other-hub", "actor", "sandbox" }, .{ "hub", "other-actor", "sandbox" }, .{ "hub", "actor", "other-sandbox" } }) |scope| {
        try std.testing.expect(store.loadCommitIntent(alloc, scope[0], scope[1], scope[2]) == .not_found);
    }
    const loaded = store.loadCommitIntent(alloc, "hub", "actor", "sandbox");
    try std.testing.expect(loaded == .ok);
    defer alloc.free(loaded.ok);
    try std.testing.expectEqualStrings("intent", loaded.ok);
    const huge = try alloc.alloc(u8, 1024 * 1024 + 1);
    defer alloc.free(huge);
    try std.testing.expect(!store.saveCommitIntent("hub", "actor", "sandbox", huge));
    try std.testing.expect(store.removeCommitIntent("hub", "actor", "sandbox"));
    try std.testing.expect(store.loadCommitIntent(alloc, "hub", "actor", "sandbox") == .not_found);
    const wal = store.loadWalScopedStrict(alloc, "hub", "actor", "sandbox", 0, "internal-commit-intent", "v1");
    try std.testing.expect(wal == .ok);
    defer alloc.free(wal.ok);
    try std.testing.expectEqualStrings("ordinary WAL", wal.ok);
    try std.testing.expect(store.removeWalScopedStrict("hub", "actor", "sandbox", 0, "internal-commit-intent", "v1"));
    const path = try std.fmt.allocPrintSentinel(alloc, "{s}", .{dir}, 0);
    defer alloc.free(path);
    _ = c.rmdir(path);
}
