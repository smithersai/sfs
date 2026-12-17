//! Immutable Local Directory Snapshotter for `sfsd` (Linux & macOS).
//!
//! Captures a host workspace tree into a canonical `SFS1` manifest and stores every
//! regular file's bytes ONCE into the content-addressed `LruBlobCache` (deduplicated
//! by SHA-256). Views mounted over this snapshot read strictly immutable content:
//! later edits to the user's live checkout can NEVER leak into a running view.

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");
const disk_store = @import("disk_store.zig");

const manifest_mod = core.manifest;
const overlay_mod = core.overlay;
const vfs_mod = core.vfs;

pub const SnapshotError = error{
    InvalidSourceDir,
    NotFound,
    IoFailed,
    TooManyEntries,
    FileTooBig,
    CacheFull,
    OutOfMemory,
};

pub const SnapshotOptions = struct {
    exclude: []const []const u8 = &.{},
    max_entries: usize = 250_000,
    max_file_bytes: u64 = overlay_mod.max_file_size,
};

pub const SnapshotResult = struct {
    manifest_bytes: []u8,
    manifest_digest: [32]u8,
    entry_count: usize,
    blob_count: usize,
    bytes_captured: u64,
    /// One cache pin reference per captured regular file (duplicates included). The snapshot's
    /// blobs exist nowhere else, so they stay pinned against LRU eviction until the owner calls
    /// `deinit` (or `releaseSnapshotPins` after moving the fields into longer-lived storage).
    pinned_blobs: [][32]u8,

    /// Release the snapshot's cache pins and free its memory. `cache` must be the cache that was
    /// passed to `buildImmutableLocalSnapshot`.
    pub fn deinit(self: *SnapshotResult, allocator: std.mem.Allocator, cache: *disk_store.LruBlobCache) void {
        releaseSnapshotPins(allocator, cache, self.pinned_blobs);
        allocator.free(self.manifest_bytes);
        self.* = undefined;
    }
};

/// Drop every pin reference in `pinned_blobs` and free the slice.
pub fn releaseSnapshotPins(allocator: std.mem.Allocator, cache: *disk_store.LruBlobCache, pinned_blobs: [][32]u8) void {
    for (pinned_blobs) |sha| cache.unpin(sha);
    allocator.free(pinned_blobs);
}

const OwnedEntry = struct {
    kind: manifest_mod.EntryKind,
    mode: u32,
    size: u64,
    sha256: [32]u8,
    path: []u8,
    target: []u8,
};

fn isExcluded(rel: []const u8, name: []const u8, excludes: []const []const u8) bool {
    for (excludes) |ex| {
        if (ex.len == 0) continue;
        if (std.mem.eql(u8, rel, ex) or std.mem.eql(u8, name, ex)) return true;
        if (rel.len > ex.len and std.mem.startsWith(u8, rel, ex) and rel[ex.len] == '/') return true;
    }
    return false;
}

const StatInfo = struct {
    mode: u32,
    size: u64,
};

fn lstatPath(path_z: [:0]const u8) ?StatInfo {
    if (builtin.os.tag == .linux) {
        var stx: std.os.linux.Statx = undefined;
        const rc = std.os.linux.statx(
            std.os.linux.AT.FDCWD,
            path_z.ptr,
            std.os.linux.AT.SYMLINK_NOFOLLOW,
            .{ .TYPE = true, .MODE = true, .SIZE = true },
            &stx,
        );
        if (@as(isize, @bitCast(rc)) < 0) return null;
        return .{ .mode = @as(u32, stx.mode), .size = stx.size };
    } else {
        var st: c.Stat = undefined;
        if (c.fstatat(c.AT.FDCWD, path_z.ptr, &st, c.AT.SYMLINK_NOFOLLOW) != 0) return null;
        return .{
            .mode = @intCast(st.mode),
            .size = if (st.size > 0) @intCast(st.size) else 0,
        };
    }
}

fn readLinkTarget(allocator: std.mem.Allocator, path_z: [:0]const u8) ![]u8 {
    var buf: [4096]u8 = undefined;
    const n = c.readlink(path_z.ptr, &buf, buf.len);
    if (n < 0) return error.IoFailed;
    const slice = buf[0..@intCast(n)];
    if (!manifest_mod.validateTarget(slice)) return error.IoFailed;
    return allocator.dupe(u8, slice);
}

fn walkDir(
    allocator: std.mem.Allocator,
    cache: *disk_store.LruBlobCache,
    abs_root: []const u8,
    rel_dir: []const u8,
    opts: SnapshotOptions,
    entries: *std.ArrayListUnmanaged(OwnedEntry),
    blob_count: *usize,
    bytes_captured: *u64,
) SnapshotError!void {
    const dir_z = if (rel_dir.len == 0)
        try std.fmt.allocPrintSentinel(allocator, "{s}", .{abs_root}, 0)
    else
        try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ abs_root, rel_dir }, 0);
    defer allocator.free(dir_z);

    const dp = c.opendir(dir_z.ptr) orelse return error.NotFound;
    defer _ = c.closedir(dp);

    var names: std.ArrayListUnmanaged([]u8) = .empty;
    defer {
        for (names.items) |n| allocator.free(n);
        names.deinit(allocator);
    }

    while (c.readdir(dp)) |de| {
        const name_ptr: [*:0]const u8 = @ptrCast(&de.name);
        const name = std.mem.span(name_ptr);
        if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
        if (!manifest_mod.validateComponentName(name, false)) return error.InvalidSourceDir;
        if (names.items.len >= opts.max_entries) return error.TooManyEntries;
        const owned = try allocator.dupe(u8, name);
        errdefer allocator.free(owned);
        try names.append(allocator, owned);
    }

    std.mem.sort([]u8, names.items, {}, struct {
        fn lessThan(_: void, a: []u8, b: []u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lessThan);

    for (names.items) |name| {
        const rel = if (rel_dir.len == 0)
            try allocator.dupe(u8, name)
        else
            try std.fmt.allocPrint(allocator, "{s}/{s}", .{ rel_dir, name });
        var rel_owned = true;
        defer if (rel_owned) allocator.free(rel);

        if (!manifest_mod.validatePath(rel)) return error.InvalidSourceDir;
        if (isExcluded(rel, name, opts.exclude)) continue;

        if (entries.items.len >= opts.max_entries) return error.TooManyEntries;

        const abs_z = try std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ abs_root, rel }, 0);
        defer allocator.free(abs_z);
        const st = lstatPath(abs_z) orelse return error.IoFailed;
        const ftype = st.mode & c.S.IFMT;

        if (ftype == c.S.IFDIR) {
            const perm: u32 = @intCast(st.mode & 0o777);
            try entries.append(allocator, .{
                .kind = .dir,
                .mode = 0o040000 | perm,
                .size = 0,
                .sha256 = manifest_mod.zero_sha256,
                .path = rel,
                .target = &.{},
            });
            rel_owned = false;
            try walkDir(allocator, cache, abs_root, rel, opts, entries, blob_count, bytes_captured);
        } else if (ftype == c.S.IFLNK) {
            const target = readLinkTarget(allocator, abs_z) catch return error.IoFailed;
            errdefer allocator.free(target);
            try entries.append(allocator, .{
                .kind = .symlink,
                .mode = 0o120777,
                .size = target.len,
                .sha256 = manifest_mod.zero_sha256,
                .path = rel,
                .target = target,
            });
            rel_owned = false;
        } else if (ftype == c.S.IFREG) {
            const size: u64 = st.size;
            if (size > opts.max_file_bytes) return error.FileTooBig;
            const bytes = switch (disk_store.readFilePosixStrict(allocator, abs_z)) {
                .ok => |b| b,
                .not_found => return error.IoFailed,
                .io_error => return error.IoFailed,
            };
            defer allocator.free(bytes);
            if (bytes.len > opts.max_file_bytes) return error.FileTooBig;
            if (bytes.len != size) return error.IoFailed;

            const sha = overlay_mod.computeSha256(bytes);
            // Reserve the entry slot first so the pin below is always recorded in `entries`
            // (the caller releases one pin per `.file` entry if the capture fails).
            try entries.ensureUnusedCapacity(allocator, 1);
            // Pin as we go: without it a tree larger than the cache evicts its own earlier
            // blobs mid-walk and the snapshot "succeeds" with missing backing bytes.
            if (!cache.putPinned(sha, bytes)) return error.CacheFull;
            blob_count.* += 1;
            bytes_captured.* += bytes.len;

            const perm: u32 = @intCast(st.mode & 0o777);
            entries.appendAssumeCapacity(.{
                .kind = .file,
                .mode = 0o100000 | perm,
                .size = bytes.len,
                .sha256 = sha,
                .path = rel,
                .target = &.{},
            });
            rel_owned = false;
        } else return error.InvalidSourceDir;
    }
}

/// Capture an immutable snapshot of `source_dir` into `cache`, returning canonical `SFS1` manifest bytes.
pub fn buildImmutableLocalSnapshot(
    allocator: std.mem.Allocator,
    cache: *disk_store.LruBlobCache,
    source_dir: []const u8,
    opts: SnapshotOptions,
) SnapshotError!SnapshotResult {
    if (source_dir.len == 0 or source_dir[0] != '/') return error.InvalidSourceDir;
    for (source_dir) |ch| {
        if (ch == 0) return error.InvalidSourceDir;
    }
    const clean_dir = std.mem.trimEnd(u8, source_dir, "/");
    if (clean_dir.len == 0) return error.InvalidSourceDir;

    var entries: std.ArrayListUnmanaged(OwnedEntry) = .empty;
    defer {
        for (entries.items) |e| {
            allocator.free(e.path);
            if (e.target.len > 0) allocator.free(e.target);
        }
        entries.deinit(allocator);
    }

    var blob_count: usize = 0;
    var bytes_captured: u64 = 0;
    // `walkDir` holds exactly one cache pin per `.file` entry it appended. Until ownership moves
    // into `pinned_blobs` below, any failure must hand every one of them back.
    var pins_owned_by_entries = true;
    errdefer {
        if (pins_owned_by_entries) {
            for (entries.items) |e| {
                if (e.kind == .file) cache.unpin(e.sha256);
            }
        }
    }
    try walkDir(allocator, cache, clean_dir, "", opts, &entries, &blob_count, &bytes_captured);

    const pinned_blobs = try allocator.alloc([32]u8, blob_count);
    {
        var pin_idx: usize = 0;
        for (entries.items) |e| {
            if (e.kind != .file) continue;
            pinned_blobs[pin_idx] = e.sha256;
            pin_idx += 1;
        }
        std.debug.assert(pin_idx == blob_count);
    }
    pins_owned_by_entries = false;
    errdefer releaseSnapshotPins(allocator, cache, pinned_blobs);

    std.mem.sort(OwnedEntry, entries.items, {}, struct {
        fn lessThan(_: void, a: OwnedEntry, b: OwnedEntry) bool {
            return std.mem.order(u8, a.path, b.path) == .lt;
        }
    }.lessThan);

    const flat = try allocator.alloc(manifest_mod.Entry, entries.items.len);
    defer allocator.free(flat);
    for (entries.items, 0..) |e, idx| {
        flat[idx] = .{
            .kind = e.kind,
            .mode = e.mode,
            .size = e.size,
            .sha256 = e.sha256,
            .path = e.path,
            .target = e.target,
        };
    }

    const manifest_bytes = manifest_mod.encode(allocator, flat) catch return error.OutOfMemory;
    const manifest_digest = overlay_mod.computeSha256(manifest_bytes);

    return .{
        .manifest_bytes = manifest_bytes,
        .manifest_digest = manifest_digest,
        .entry_count = flat.len,
        .blob_count = blob_count,
        .bytes_captured = bytes_captured,
        .pinned_blobs = pinned_blobs,
    };
}

/// Pure local-cache `BlobSource`, `BlobSink`, and offline `RepoLoader` (zero Hub required).
pub const LocalBlobBackend = struct {
    cache: *disk_store.LruBlobCache,
    /// Distinct blobs pinned through the fork sink (one cache pin each). A frozen fork lower
    /// exists only in this cache, so it must not be evictable while any view may read it.
    sink_pins: std.AutoHashMapUnmanaged([32]u8, void) = .{},

    /// Must run before the cache is deinitialized.
    pub fn deinit(self: *LocalBlobBackend) void {
        self.releaseSinkPins();
        self.sink_pins.deinit(self.cache.allocator);
    }

    /// Drop every sink pin. Only sound when no view exists: every fork lower is read through a
    /// view, and a child can only be forked from a live parent.
    pub fn releaseSinkPins(self: *LocalBlobBackend) void {
        var it = self.sink_pins.keyIterator();
        while (it.next()) |sha| self.cache.unpin(sha.*);
        self.sink_pins.clearRetainingCapacity();
    }

    pub fn blobSource(self: *LocalBlobBackend) overlay_mod.BlobSource {
        return .{ .ctx = self, .readFn = readBlobImpl };
    }

    pub fn blobSink(self: *LocalBlobBackend) overlay_mod.BlobSink {
        return .{ .ctx = self, .putFn = putBlobImpl };
    }

    pub fn repoLoader(self: *LocalBlobBackend) vfs_mod.RepoLoader {
        return .{ .ctx = self, .loadRepoFn = loadRepoImpl, .loadStoreFn = loadStoreImpl };
    }

    fn readBlobImpl(ctx: *anyopaque, allocator: std.mem.Allocator, sha256: [32]u8) overlay_mod.FsError![]u8 {
        const self: *LocalBlobBackend = @ptrCast(@alignCast(ctx));
        return self.cache.get(allocator, sha256) orelse error.BlobUnavailable;
    }

    fn putBlobImpl(ctx: *anyopaque, sha256: [32]u8, bytes: []const u8) overlay_mod.FsError!void {
        const self: *LocalBlobBackend = @ptrCast(@alignCast(ctx));
        if (self.sink_pins.contains(sha256)) {
            // Already pinned by an earlier fork; re-store only if corruption handling dropped it.
            if (!self.cache.putIfAbsent(sha256, bytes)) return error.BlobUnavailable;
            return;
        }
        self.sink_pins.ensureUnusedCapacity(self.cache.allocator, 1) catch return error.OutOfMemory;
        // A full cache fails the fork loudly here instead of letting a live child lose bytes.
        if (!self.cache.putPinned(sha256, bytes)) return error.BlobUnavailable;
        self.sink_pins.putAssumeCapacity(sha256, {});
    }

    fn loadRepoImpl(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
        return error.NotFound;
    }

    fn loadStoreImpl(_: *anyopaque, _: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
        return error.NotFound;
    }
};

test "buildImmutableLocalSnapshot captures files, modes, symlinks, and empty dirs immutably" {
    const alloc = std.testing.allocator;
    const pid = c.getpid();
    const src_dir = try std.fmt.allocPrint(alloc, "/tmp/sfs-localsnap-src-{d}", .{pid});
    defer alloc.free(src_dir);
    const cache_dir = try std.fmt.allocPrint(alloc, "/tmp/sfs-localsnap-cache-{d}", .{pid});
    defer alloc.free(cache_dir);

    disk_store.mkdirp(alloc, src_dir);
    const sub_dir = try std.fmt.allocPrint(alloc, "{s}/empty-sub", .{src_dir});
    defer alloc.free(sub_dir);
    disk_store.mkdirp(alloc, sub_dir);

    const file_z = try std.fmt.allocPrintSentinel(alloc, "{s}/hello.txt", .{src_dir}, 0);
    defer alloc.free(file_z);
    try std.testing.expect(disk_store.writeFileAtomic(alloc, file_z, "original-bytes"));

    const link_z = try std.fmt.allocPrintSentinel(alloc, "{s}/ref.txt", .{src_dir}, 0);
    defer alloc.free(link_z);
    _ = c.unlink(link_z.ptr);
    try std.testing.expectEqual(@as(c_int, 0), c.symlink("hello.txt", link_z.ptr));

    var cache = disk_store.LruBlobCache.init(alloc, cache_dir, 4 * 1024 * 1024);
    defer cache.deinit();

    var snap = try buildImmutableLocalSnapshot(alloc, &cache, src_dir, .{});
    defer snap.deinit(alloc, &cache);
    try std.testing.expectEqual(@as(usize, 3), snap.entry_count);
    try std.testing.expectEqual(@as(usize, 1), snap.blob_count);

    // Mutate the live host file AFTER snapshot -> snapshot bytes in LruBlobCache remain 100% immutable!
    try std.testing.expect(disk_store.writeFileAtomic(alloc, file_z, "mutated-after-snapshot"));

    var local = LocalBlobBackend{ .cache = &cache };
    var vfs = try vfs_mod.Vfs.init(alloc, local.blobSource(), local.repoLoader());
    defer vfs.deinit();
    const m = try manifest_mod.Manifest.decode(alloc, snap.manifest_bytes);
    _ = try vfs.createView("v1", m, snap.manifest_digest, null, .{ .writable = true, .ephemeral = true, .observed = true });

    const got = try vfs.readFile(alloc, ".views/v1/hello.txt");
    defer alloc.free(got);
    try std.testing.expectEqualStrings("original-bytes", got);

    const lnk = try vfs.readLink(alloc, ".views/v1/ref.txt");
    defer alloc.free(lnk);
    try std.testing.expectEqualStrings("hello.txt", lnk);

    const sub_attr = try vfs.getattr(".views/v1/empty-sub");
    try std.testing.expectEqual(manifest_mod.EntryKind.dir, sub_attr.kind);

    // Cleanup temp files
    _ = c.unlink(link_z.ptr);
    _ = c.unlink(file_z.ptr);
    const sub_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{sub_dir}, 0);
    defer alloc.free(sub_z);
    _ = c.rmdir(sub_z.ptr);
    const src_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{src_dir}, 0);
    defer alloc.free(src_z);
    _ = c.rmdir(src_z.ptr);
}

test "local snapshot pins backing blobs: oversized capture fails closed and cache pressure cannot evict a live snapshot or fork lower" {
    const alloc = std.testing.allocator;
    const pid = c.getpid();
    const src_dir = try std.fmt.allocPrint(alloc, "/tmp/sfs-localsnap-pin-src-{d}", .{pid});
    defer alloc.free(src_dir);
    const cache_dir = try std.fmt.allocPrint(alloc, "/tmp/sfs-localsnap-pin-cache-{d}", .{pid});
    defer alloc.free(cache_dir);
    disk_store.mkdirp(alloc, src_dir);

    const a_bytes = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const b_bytes = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const c_bytes = "cccccccccccccccccccccccccccccc";
    const pressure_bytes = "pppppppppppppppppppppppppppppp";
    const a_z = try std.fmt.allocPrintSentinel(alloc, "{s}/a.bin", .{src_dir}, 0);
    defer alloc.free(a_z);
    const b_z = try std.fmt.allocPrintSentinel(alloc, "{s}/b.bin", .{src_dir}, 0);
    defer alloc.free(b_z);
    const c_z = try std.fmt.allocPrintSentinel(alloc, "{s}/c.bin", .{src_dir}, 0);
    defer alloc.free(c_z);
    const src_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{src_dir}, 0);
    defer alloc.free(src_z);
    const cache_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{cache_dir}, 0);
    defer alloc.free(cache_z);
    try std.testing.expect(disk_store.writeFileAtomic(alloc, a_z, a_bytes));
    try std.testing.expect(disk_store.writeFileAtomic(alloc, b_z, b_bytes));
    try std.testing.expect(disk_store.writeFileAtomic(alloc, c_z, c_bytes));
    defer {
        _ = c.unlink(a_z.ptr);
        _ = c.unlink(b_z.ptr);
        _ = c.unlink(c_z.ptr);
        _ = c.rmdir(src_z.ptr);
    }

    // 64-byte cache: any two 30-byte files fit, all three do not.
    var cache = disk_store.LruBlobCache.init(alloc, cache_dir, 64);
    defer cache.deinit();
    const blob_shas = [_][32]u8{
        overlay_mod.computeSha256(a_bytes),
        overlay_mod.computeSha256(b_bytes),
        overlay_mod.computeSha256(c_bytes),
        overlay_mod.computeSha256(pressure_bytes),
        overlay_mod.computeSha256("new!"),
        overlay_mod.computeSha256("too-big"),
    };
    defer {
        for (blob_shas) |sha| {
            const hex = manifest_mod.sha256ToHex(sha);
            var blob_buf: [512]u8 = undefined;
            if (std.fmt.bufPrintSentinel(&blob_buf, "{s}/{s}", .{ cache_dir, &hex }, 0)) |blob_z| {
                _ = c.unlink(blob_z.ptr);
            } else |_| {}
        }
        _ = c.rmdir(cache_z.ptr);
    }

    // 1. A tree larger than the cache must FAIL, not evict its own earlier blobs and "succeed".
    try std.testing.expectError(error.CacheFull, buildImmutableLocalSnapshot(alloc, &cache, src_dir, .{}));
    try std.testing.expectEqual(@as(u32, 0), cache.pins.count()); // a failed capture leaks no pins

    // 2. A tree that fits is captured with every backing blob pinned.
    _ = c.unlink(c_z.ptr);
    var snap = try buildImmutableLocalSnapshot(alloc, &cache, src_dir, .{});
    var snap_released = false;
    defer if (!snap_released) snap.deinit(alloc, &cache);
    try std.testing.expectEqual(@as(usize, 2), snap.blob_count);
    try std.testing.expect(cache.isPinned(blob_shas[0]));
    try std.testing.expect(cache.isPinned(blob_shas[1]));

    var local = LocalBlobBackend{ .cache = &cache };
    defer local.deinit();
    var vfs = try vfs_mod.Vfs.init(alloc, local.blobSource(), local.repoLoader());
    defer vfs.deinit();
    vfs.setBlobSink(local.blobSink());
    const m = try manifest_mod.Manifest.decode(alloc, snap.manifest_bytes);
    _ = try vfs.createView("pin", m, snap.manifest_digest, null, .{ .writable = true, .ephemeral = true, .observed = false });

    // 3. Unrelated cache pressure is refused instead of unlinking the live snapshot's blobs.
    try std.testing.expect(!cache.put(blob_shas[3], pressure_bytes));
    try std.testing.expect(cache.pin_refusals > 0);
    const got_a = try vfs.readFile(alloc, ".views/pin/a.bin");
    defer alloc.free(got_a);
    try std.testing.expectEqualStrings(a_bytes, got_a);
    const got_b = try vfs.readFile(alloc, ".views/pin/b.bin");
    defer alloc.free(got_b);
    try std.testing.expectEqualStrings(b_bytes, got_b);

    // 4. A fork's frozen dirty lower is pinned too; one that cannot be stored fails the fork.
    try vfs.createFile(".views/pin/d.txt", 0o644, "new!");
    _ = try vfs.forkView("pin", "child", true, true, .{ .writable = true, .ephemeral = true, .observed = false });
    try std.testing.expect(cache.isPinned(blob_shas[4]));
    const got_d = try vfs.readFile(alloc, ".views/child/d.txt");
    defer alloc.free(got_d);
    try std.testing.expectEqualStrings("new!", got_d);
    try vfs.createFile(".views/pin/e.txt", 0o644, "too-big");
    try std.testing.expectError(
        error.BlobUnavailable,
        vfs.forkView("pin", "child2", true, true, .{ .writable = true, .ephemeral = true, .observed = false }),
    );
    try std.testing.expect(vfs.getView("child2") == null);

    // 5. Releasing the owners makes the bytes evictable again (no permanent cache capture).
    try vfs.discardView("child");
    try vfs.discardView("pin");
    local.releaseSinkPins();
    snap.deinit(alloc, &cache);
    snap_released = true;
    try std.testing.expectEqual(@as(u32, 0), cache.pins.count());
    try std.testing.expect(cache.put(blob_shas[3], pressure_bytes));
}
