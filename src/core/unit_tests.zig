//! Exhaustive Unit Tests for `sfs_core` (every POSIX boundary & error branch).

const std = @import("std");
const manifest_mod = @import("manifest.zig");
const overlay_mod = @import("overlay.zig");
const vfs_mod = @import("vfs.zig");

const StaticBlobs = struct {
    allocator: std.mem.Allocator,
    data: []const u8,
    fn source(self: *StaticBlobs) overlay_mod.BlobSource {
        return .{ .ctx = self, .readFn = readFn };
    }
    fn readFn(ctx: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
        const s: *StaticBlobs = @ptrCast(@alignCast(ctx));
        return a.dupe(u8, s.data);
    }
};

const MemSpill = struct {
    allocator: std.mem.Allocator,
    slots: std.AutoHashMapUnmanaged(u64, []u8) = .{},
    next: u64 = 1,
    spill_count: u64 = 0,
    remove_count: u64 = 0,

    fn deinit(self: *MemSpill) void {
        var it = self.slots.valueIterator();
        while (it.next()) |v| self.allocator.free(v.*);
        self.slots.deinit(self.allocator);
    }

    fn vtable(self: *MemSpill) overlay_mod.SpillStore {
        return .{ .ctx = self, .spillFn = spillFn, .loadFn = loadFn, .removeFn = removeFn };
    }
    fn spillFn(ctx: *anyopaque, bytes: []const u8) overlay_mod.FsError!u64 {
        const self: *MemSpill = @ptrCast(@alignCast(ctx));
        const id = self.next;
        self.next += 1;
        try self.slots.put(self.allocator, id, try self.allocator.dupe(u8, bytes));
        self.spill_count += 1;
        return id;
    }
    fn loadFn(ctx: *anyopaque, a: std.mem.Allocator, slot: u64) overlay_mod.FsError![]u8 {
        const self: *MemSpill = @ptrCast(@alignCast(ctx));
        const val = self.slots.get(slot) orelse return error.BlobUnavailable;
        return a.dupe(u8, val);
    }
    fn removeFn(ctx: *anyopaque, slot: u64) void {
        const self: *MemSpill = @ptrCast(@alignCast(ctx));
        if (self.slots.fetchRemove(slot)) |rem| {
            self.allocator.free(rem.value);
            self.remove_count += 1;
        }
    }
};

test "SFS1 decoder rejects every malformed header & path traversal case" {
    const alloc = std.testing.allocator;
    try std.testing.expectError(error.TooShort, manifest_mod.Manifest.decode(alloc, "SFS1"));

    var bad_magic: [16]u8 = @splat(0);
    @memcpy(bad_magic[0..4], "NOPE");
    try std.testing.expectError(error.InvalidMagic, manifest_mod.Manifest.decode(alloc, &bad_magic));

    var bad_ver: [16]u8 = @splat(0);
    @memcpy(bad_ver[0..4], "SFS1");
    std.mem.writeInt(u32, bad_ver[4..8], 99, .little);
    try std.testing.expectError(error.UnsupportedVersion, manifest_mod.Manifest.decode(alloc, &bad_ver));

    try std.testing.expect(!manifest_mod.validatePath(""));
    try std.testing.expect(!manifest_mod.validatePath("/abs"));
    try std.testing.expect(!manifest_mod.validatePath("trailing/"));
    try std.testing.expect(!manifest_mod.validatePath("a//b"));
    try std.testing.expect(!manifest_mod.validatePath("a/../b"));
    try std.testing.expect(!manifest_mod.validatePath("./a"));
    try std.testing.expect(manifest_mod.validatePath("a/b/c.zig"));
}

test "Overlay handles disk spill lifecycle, symlinks, rename cycles, dir-replace, chmod, and truncate grow/shrink" {
    const alloc = std.testing.allocator;
    var blobs = StaticBlobs{ .allocator = alloc, .data = "lower-file" };
    var spill = MemSpill{ .allocator = alloc };
    defer spill.deinit();

    const sha = overlay_mod.computeSha256("lower-file");
    const base_entries = [_]manifest_mod.Entry{
        .{ .kind = .dir, .mode = 0o040755, .size = 0, .sha256 = manifest_mod.zero_sha256, .path = "d", .target = "" },
        .{ .kind = .file, .mode = 0o100644, .size = 10, .sha256 = sha, .path = "d/a.txt", .target = "" },
    };
    const enc = try manifest_mod.encode(alloc, &base_entries);
    defer alloc.free(enc);

    var ov = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, blobs.source());
    defer ov.deinit();
    ov.setSpillStore(spill.vtable(), 8); // Spill anything >= 8 bytes!

    // Writing >= 8 bytes spills to SpillStore instead of keeping inline RAM
    try ov.createFile("big.bin", 0o644, "0123456789ABCDEF");
    try std.testing.expectEqual(@as(u64, 1), spill.spill_count);
    const got = try ov.readFile(alloc, "big.bin");
    defer alloc.free(got);
    try std.testing.expectEqualStrings("0123456789ABCDEF", got);

    // Truncate shrink + grow zero-fills cleanly
    try ov.truncate("big.bin", 4);
    try ov.truncate("big.bin", 6);
    const after_trunc = try ov.readFile(alloc, "big.bin");
    defer alloc.free(after_trunc);
    try std.testing.expectEqualSlices(u8, &[_]u8{ '0', '1', '2', '3', 0, 0 }, after_trunc);

    // Chmod updates executable bit
    try ov.chmod("big.bin", 0o755);
    try std.testing.expectEqual(@as(u32, 0o100755), (try ov.getattr("big.bin")).mode);

    // Symlink create, readlink, rename, and unlink
    try ov.symlink("sym", "big.bin");
    const tgt = try ov.readLink(alloc, "sym");
    defer alloc.free(tgt);
    try std.testing.expectEqualStrings("big.bin", tgt);
    try ov.rename("sym", "sym2");
    try std.testing.expectError(error.NotFound, ov.getattr("sym"));
    try ov.unlink("sym2");

    // Rename cycle prevention (`mv d d/sub`) -> InvalidPath
    try std.testing.expectError(error.InvalidPath, ov.rename("d", "d/sub"));

    // Non-empty rmdir rejected
    try std.testing.expectError(error.DirNotEmpty, ov.rmdir("d"));

    // Rename file onto dir -> IsDir; dir onto file -> NotDir
    try std.testing.expectError(error.IsDir, ov.rename("big.bin", "d"));
    try std.testing.expectError(error.NotDir, ov.rename("d", "big.bin"));

    // Delete lower dir's file, rmdir lower dir, recreate empty dir -> lower child MUST NOT resurrect!
    try ov.unlink("d/a.txt");
    try ov.rmdir("d");
    try ov.mkdir("d", 0o755);
    try std.testing.expectError(error.NotFound, ov.getattr("d/a.txt"));

    // Scratch paths remain writable even when repo is read-only
    ov.setWritable(false);
    try std.testing.expectError(error.AccessDenied, ov.createFile("nope.txt", 0o644, "x"));
    try ov.mkdir("node_modules", 0o755);
    try ov.createFile("node_modules/a.js", 0o644, "ok");

    // advanceBase clears tracked dirty entries while keeping scratch entries
    ov.advanceBase(manifest_mod.Manifest.initEmpty(alloc), true);
    try std.testing.expectError(error.NotFound, ov.getattr("big.bin"));
    const nm = try ov.readFile(alloc, "node_modules/a.js");
    defer alloc.free(nm);
    try std.testing.expectEqualStrings("ok", nm);
}
