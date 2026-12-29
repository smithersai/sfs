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
    load_count: u64 = 0,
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
        self.load_count += 1;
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

test "copies share spilled edits until their last unlink and preflight export limits before reads" {
    const a = std.testing.allocator;
    var blobs = StaticBlobs{ .allocator = a, .data = "" };
    var spill = MemSpill{ .allocator = a };
    defer spill.deinit();
    var root = try @import("copy.zig").Copy.init(a, manifest_mod.Manifest.initEmpty(a), blobs.source(), .{
        .max_dirty_bytes = 0,
        .spill_store = spill.vtable(),
    });
    defer root.deinit();
    try root.fs.createFile("first", 0o644, "payload");
    var child = try root.fork();
    defer child.deinit();
    try child.fs.createFile("second", 0o755, "payload");
    try root.fs.unlink("first");
    try child.fs.unlink("first");
    try std.testing.expectEqual(1, spill.spill_count);
    try std.testing.expectEqual(0, spill.remove_count);
    try std.testing.expectError(error.FileTooBig, child.changesBounded(a, 17));
    try std.testing.expectEqual(0, spill.load_count);
    const delta = try child.changesBounded(a, 18);
    defer overlay_mod.RepoOverlay.freeDirtyDelta(a, delta);
    try std.testing.expectEqual(2, delta.len);
    try std.testing.expectEqual(.tombstone, delta[0].op);
    try std.testing.expectEqualStrings("payload", delta[1].bytes);
    try std.testing.expectEqual(1, spill.load_count);
    spill.slots.get(1).?[0] ^= 1;
    try std.testing.expectError(error.CorruptData, child.changes(a));
    try child.fs.unlink("second");
    try std.testing.expectEqual(1, spill.remove_count);
}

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
    try ov.advanceBase(manifest_mod.Manifest.initEmpty(alloc), true);
    try std.testing.expectError(error.NotFound, ov.getattr("big.bin"));
    const nm = try ov.readFile(alloc, "node_modules/a.js");
    defer alloc.free(nm);
    try std.testing.expectEqualStrings("ok", nm);
}

test "manifest-listed file whose blob source reports NotFound fails as BlobUnavailable, never as an absent path" {
    const alloc = std.testing.allocator;
    const GoneBlob = struct {
        fn read(_: *anyopaque, _: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return error.NotFound; // e.g. Hub 404 for a blob that only ever lived in an evicted cache
        }
    };
    var ctx: u8 = 0;
    const entries = [_]manifest_mod.Entry{
        .{ .kind = .file, .mode = 0o100644, .size = 5, .sha256 = overlay_mod.computeSha256("input"), .path = "input.txt", .target = "" },
    };
    const enc = try manifest_mod.encode(alloc, &entries);
    defer alloc.free(enc);
    var ov = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, .{ .ctx = &ctx, .readFn = GoneBlob.read });
    defer ov.deinit();

    try std.testing.expectError(error.BlobUnavailable, ov.readFile(alloc, "input.txt"));
    // A path the manifest does not name is still genuinely absent.
    try std.testing.expectError(error.NotFound, ov.readFile(alloc, "missing.txt"));
}

test "Atomic rename preserves dst on Hub outage, RENAME_NOREPLACE/EXCHANGE, zero-byte write, spill corruption, and WAL2 atomicity" {
    const alloc = std.testing.allocator;

    const FaultyBlob = struct {
        fail_reads: bool = false,
        fn read(ctx: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail_reads) return error.BlobUnavailable;
            return a.dupe(u8, "lower-src-bytes");
        }
    };
    var fb = FaultyBlob{ .fail_reads = true };
    const sha_src = overlay_mod.computeSha256("lower-src-bytes");
    const entries = [_]manifest_mod.Entry{
        .{ .kind = .file, .mode = 0o100644, .size = 15, .sha256 = sha_src, .path = "src.txt", .target = "" },
    };
    const enc = try manifest_mod.encode(alloc, &entries);
    defer alloc.free(enc);

    var ov = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, .{
        .ctx = &fb,
        .readFn = FaultyBlob.read,
    });
    defer ov.deinit();

    // 1. Atomic rename: if reading lower `src.txt` fails (Hub outage), `dst.txt` MUST remain untouched!
    try ov.createFile("dst.txt", 0o644, "precious-dst");
    try std.testing.expectError(error.BlobUnavailable, ov.rename("src.txt", "dst.txt"));
    const dst_still = try ov.readFile(alloc, "dst.txt");
    defer alloc.free(dst_still);
    try std.testing.expectEqualStrings("precious-dst", dst_still);

    // 2. RENAME_NOREPLACE rejects existing dst; RENAME_EXCHANGE swaps atomically; unknown flag rejected
    fb.fail_reads = false;
    try std.testing.expectError(error.AlreadyExists, ov.renameWithFlags("src.txt", "dst.txt", overlay_mod.RENAME_NOREPLACE));
    try std.testing.expectError(error.InvalidArgument, ov.renameWithFlags("src.txt", "dst.txt", 99));
    try ov.renameWithFlags("src.txt", "dst.txt", overlay_mod.RENAME_EXCHANGE);
    const after_src = try ov.readFile(alloc, "src.txt");
    defer alloc.free(after_src);
    const after_dst = try ov.readFile(alloc, "dst.txt");
    defer alloc.free(after_dst);
    try std.testing.expectEqualStrings("precious-dst", after_src);
    try std.testing.expectEqualStrings("lower-src-bytes", after_dst);

    // 3. Zero-byte write past EOF MUST NOT extend file size!
    const sz_before = (try ov.getattr("src.txt")).size;
    try std.testing.expectEqual(@as(usize, 0), try ov.writeAt("src.txt", 1024, ""));
    try std.testing.expectEqual(sz_before, (try ov.getattr("src.txt")).size);

    // 4. WAL2 checksum verification & atomic replay: corrupting 1 byte leaves target overlay untouched!
    const wal = try ov.encodeWal(alloc);
    defer alloc.free(wal);
    var corrupt = try alloc.dupe(u8, wal);
    defer alloc.free(corrupt);
    corrupt[corrupt.len - 1] ^= 0xff; // flip 1 bit in trailing SHA-256 checksum
    var rec = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, .{
        .ctx = &fb,
        .readFn = FaultyBlob.read,
    });
    defer rec.deinit();
    try std.testing.expectError(error.CorruptData, rec.replayWal(corrupt));
    // Verify trailing bytes also rejected
    var with_extra = try alloc.alloc(u8, wal.len + 1);
    defer alloc.free(with_extra);
    @memcpy(with_extra[0..wal.len], wal);
    with_extra[wal.len] = 0x42;
    try std.testing.expectError(error.CorruptData, rec.replayWal(with_extra));
    // Clean WAL2 replays cleanly
    try rec.replayWal(wal);
    const rec_dst = try rec.readFile(alloc, "dst.txt");
    defer alloc.free(rec_dst);
    try std.testing.expectEqualStrings("lower-src-bytes", rec_dst);

    // 5. Stale inode invalidation in Vfs: unlinking + recreating at same path mints a fresh inode!
    const DummyLoader = struct {
        enc_bytes: []const u8,
        fn loadRepo(ctx: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return .{
                .manifest = manifest_mod.Manifest.decode(a, self.enc_bytes) catch return error.OutOfMemory,
                .base_commit_id = a.dupe(u8, "c1") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var dl = DummyLoader{ .enc_bytes = enc };
    var vfs = try vfs_mod.Vfs.init(alloc, .{ .ctx = &fb, .readFn = FaultyBlob.read }, .{
        .ctx = &dl,
        .loadRepoFn = DummyLoader.loadRepo,
        .loadStoreFn = DummyLoader.loadStore,
    });
    defer vfs.deinit();
    try vfs.createFile("org/r/f.txt", 0o644, "old");
    const old_ino = try vfs.internInode("org/r/f.txt");
    try vfs.unlink("org/r/f.txt");
    try std.testing.expect(vfs.pathForInode(old_ino) == null);
    try vfs.createFile("org/r/f.txt", 0o644, "new");
    const new_ino = try vfs.internInode("org/r/f.txt");
    try std.testing.expect(old_ino != new_ino);

    // 6. Strict SFS1 decoder rejects non-zero flags and duplicate paths!
    var bad_flags = try alloc.dupe(u8, enc);
    defer alloc.free(bad_flags);
    std.mem.writeInt(u32, bad_flags[12..16], 1, .little);
    try std.testing.expectError(error.UnsupportedFlags, manifest_mod.Manifest.decode(alloc, bad_flags));

    const dup_entries = [_]manifest_mod.Entry{
        .{ .kind = .file, .mode = 0o100644, .size = 15, .sha256 = sha_src, .path = "dup.txt", .target = "" },
        .{ .kind = .file, .mode = 0o100644, .size = 15, .sha256 = sha_src, .path = "dup.txt", .target = "" },
    };
    const dup_enc = try manifest_mod.encode(alloc, &dup_entries);
    defer alloc.free(dup_enc);
    try std.testing.expectError(error.DuplicatePath, manifest_mod.Manifest.decode(alloc, dup_enc));
}

test "Pass 2 fixes: RENAME_EXCHANGE file<->symlink, mode 0000, WAL2 atomic replace, fail-closed syncPathDurably, and rebind inode invalidation" {
    const alloc = std.testing.allocator;
    const sha_a = overlay_mod.computeSha256("lower-a");
    const entries = [_]manifest_mod.Entry{
        .{ .kind = .file, .mode = 0o100644, .size = 7, .sha256 = sha_a, .path = "a.txt", .target = "" },
    };
    const enc = try manifest_mod.encode(alloc, &entries);
    defer alloc.free(enc);

    const DummyBlob = struct {
        fn read(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return a.dupe(u8, "lower-a");
        }
    };
    var db: u8 = 0;
    const m = try manifest_mod.Manifest.decode(alloc, enc);
    var ov = overlay_mod.RepoOverlay.init(alloc, m, true, .{ .ctx = &db, .readFn = DummyBlob.read });
    defer ov.deinit();

    // 1. RENAME_EXCHANGE between regular file and symlink (previously failed with AlreadyExists!)
    try ov.createFile("f.txt", 0o644, "file-body");
    try ov.symlink("l.lnk", "target-path");
    try ov.renameWithFlags("f.txt", "l.lnk", overlay_mod.RENAME_EXCHANGE);
    const f_attr = try ov.getattr("f.txt");
    const l_attr = try ov.getattr("l.lnk");
    try std.testing.expectEqual(manifest_mod.EntryKind.symlink, f_attr.kind);
    try std.testing.expectEqual(manifest_mod.EntryKind.file, l_attr.kind);
    const l_body = try ov.readFile(alloc, "l.lnk");
    defer alloc.free(l_body);
    try std.testing.expectEqualStrings("file-body", l_body);
    const f_tgt = try ov.readLink(alloc, "f.txt");
    defer alloc.free(f_tgt);
    try std.testing.expectEqualStrings("target-path", f_tgt);

    // 2. Explicit mode 0o000 preserved on createFile and mkdir (never silently rewritten to 0644/0755!)
    try ov.createFile("zero_file", 0o000, "");
    try ov.mkdir("zero_dir", 0o000);
    try std.testing.expectEqual(@as(u32, 0o100000), (try ov.getattr("zero_file")).mode);
    try std.testing.expectEqual(@as(u32, 0o040000), (try ov.getattr("zero_dir")).mode);

    // 3. WAL2 replay atomically replaces tracked entries (removes stale tracked edits not in WAL2, keeps scratch!)
    const wal = try ov.encodeWal(alloc);
    defer alloc.free(wal);
    try ov.createFile("extra_stale.txt", 0o644, "should-disappear");
    try ov.mkdir("node_modules", 0o755);
    try ov.createFile("node_modules/keep.js", 0o644, "scratch-kept");
    try ov.replayWal(wal);
    try std.testing.expectError(error.NotFound, ov.getattr("extra_stale.txt"));
    const kept = try ov.readFile(alloc, "node_modules/keep.js");
    defer alloc.free(kept);
    try std.testing.expectEqualStrings("scratch-kept", kept);

    // 4. Vfs.syncPathDurably FAILS CLOSED without WAL hook & clearInodesExceptRoot invalidates all handles!
    const Loader = struct {
        enc_bytes: []const u8,
        fn loadRepo(ctx: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return .{
                .manifest = manifest_mod.Manifest.decode(a, self.enc_bytes) catch return error.OutOfMemory,
                .base_commit_id = a.dupe(u8, "base1") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var loader = Loader{ .enc_bytes = enc };
    var vfs = try vfs_mod.Vfs.init(alloc, .{ .ctx = &db, .readFn = DummyBlob.read }, .{
        .ctx = &loader,
        .loadRepoFn = Loader.loadRepo,
        .loadStoreFn = Loader.loadStore,
    });
    defer vfs.deinit();

    const ino_a = try vfs.internInode("acme/app/a.txt");
    // Without wal_hook, syncPathDurably MUST fail closed!
    try std.testing.expectError(error.BlobUnavailable, vfs.syncPathDurably("acme/app/a.txt"));

    // clearInodesExceptRoot invalidates all non-root handles & bumps instance_id (blocks cross-sandbox writes!)
    const prev_inst = vfs.instance_id;
    vfs.clearInodesExceptRoot();
    try std.testing.expect(vfs.pathForInode(ino_a) == null);
    try std.testing.expect(vfs.pathForInode(1) != null);
    try std.testing.expect(vfs.instance_id != prev_inst);
}
test "Neon audit fixes: ghost lower files beneath replaced file/symlink, Vfs org/repo traversal guard, symlink NUL rejection, and strict WAL2 payload checks" {
    const alloc = std.testing.allocator;
    const sha_sec = overlay_mod.computeSha256("lower-secret");
    const entries = [_]manifest_mod.Entry{
        .{ .kind = .dir, .mode = 0o040755, .size = 0, .sha256 = manifest_mod.zero_sha256, .path = "d", .target = "" },
        .{ .kind = .file, .mode = 0o100644, .size = 12, .sha256 = sha_sec, .path = "d/secret.txt", .target = "" },
    };
    const enc = try manifest_mod.encode(alloc, &entries);
    defer alloc.free(enc);

    const DummyBlob = struct {
        fn read(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return a.dupe(u8, "lower-secret");
        }
    };
    var db: u8 = 0;
    var ov = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, .{ .ctx = &db, .readFn = DummyBlob.read });
    defer ov.deinit();

    // 1. Replacing lower dir `d` with a regular file via hydration MUST shadow `d/secret.txt`!
    try ov.hydrateEntryExact("d", .put, 0o100644, "now-a-file", "");
    try std.testing.expectEqual(manifest_mod.EntryKind.file, (try ov.getattr("d")).kind);
    try std.testing.expectError(error.NotFound, ov.getattr("d/secret.txt"));
    try std.testing.expectError(error.NotFound, ov.readFile(alloc, "d/secret.txt"));

    // Replacing lower dir `d` with a symlink MUST also shadow `d/secret.txt`!
    try ov.hydrateEntryExact("d", .symlink, 0o120777, "", "other");
    try std.testing.expectError(error.NotFound, ov.getattr("d/secret.txt"));

    // 2. Symlink NUL byte rejected in both symlink() and hydrateEntryExact()
    try std.testing.expectError(error.InvalidPath, ov.symlink("badlink", "abc\x00def"));
    try std.testing.expectError(error.InvalidPath, ov.hydrateEntryExact("badlink", .symlink, 0o120777, "", "abc\x00def"));

    // 3. WAL2 replay rejects non-empty payload attached to `.mkdir`!
    var bad_wal: std.ArrayListUnmanaged(u8) = .empty;
    defer bad_wal.deinit(alloc);
    try bad_wal.appendSlice(alloc, "WAL2");
    var u32b: [4]u8 = undefined;
    std.mem.writeInt(u32, &u32b, 1, .little);
    try bad_wal.appendSlice(alloc, &u32b); // count = 1
    try bad_wal.append(alloc, 2); // op = mkdir
    std.mem.writeInt(u32, &u32b, 0o040755, .little);
    try bad_wal.appendSlice(alloc, &u32b);
    try bad_wal.appendSlice(alloc, &manifest_mod.zero_sha256);
    var u16b: [2]u8 = undefined;
    std.mem.writeInt(u16, &u16b, 3, .little);
    try bad_wal.appendSlice(alloc, &u16b);
    try bad_wal.appendSlice(alloc, "dir");
    std.mem.writeInt(u32, &u32b, 4, .little);
    try bad_wal.appendSlice(alloc, &u32b); // bogus 4-byte payload on mkdir!
    try bad_wal.appendSlice(alloc, "junk");
    const frame_sha = overlay_mod.computeSha256(bad_wal.items);
    try bad_wal.appendSlice(alloc, &frame_sha);
    try std.testing.expectError(error.CorruptData, ov.replayWal(bad_wal.items));

    // 4. Vfs rejects path-traversal / query-injection org & repo segments
    const Loader = struct {
        enc_bytes: []const u8,
        fn loadRepo(ctx: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return .{
                .manifest = manifest_mod.Manifest.decode(a, self.enc_bytes) catch return error.OutOfMemory,
                .base_commit_id = a.dupe(u8, "c1") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var loader = Loader{ .enc_bytes = enc };
    var vfs = try vfs_mod.Vfs.init(alloc, .{ .ctx = &db, .readFn = DummyBlob.read }, .{
        .ctx = &loader,
        .loadRepoFn = Loader.loadRepo,
        .loadStoreFn = Loader.loadStore,
    });
    defer vfs.deinit();
    try std.testing.expectError(error.InvalidPath, vfs.getattr(".."));
    try std.testing.expectError(error.InvalidPath, vfs.getattr("org/../victim"));
    try std.testing.expectError(error.InvalidPath, vfs.getattr("org/repo?x=1"));
}

test "ambiguous publication freezes all user mutations including scratch until reconciliation" {
    const alloc = std.testing.allocator;
    var blobs = StaticBlobs{ .allocator = alloc, .data = "" };
    var overlay = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, blobs.source());
    defer overlay.deinit();
    try overlay.createFile("file", 0o644, "before");
    try overlay.mkdir("dir", 0o755);
    try overlay.mkdir(".git", 0o755);
    overlay.publication_frozen = true;
    try std.testing.expectError(error.AccessDenied, overlay.createFile("later", 0o644, "lost"));
    try std.testing.expectError(error.AccessDenied, overlay.createFile(".git/later", 0o644, "lost"));
    try std.testing.expectError(error.AccessDenied, overlay.writeAt("file", 0, "lost"));
    try std.testing.expectError(error.AccessDenied, overlay.truncate("file", 0));
    try std.testing.expectError(error.AccessDenied, overlay.chmod("file", 0o755));
    try std.testing.expectError(error.AccessDenied, overlay.mkdir("later", 0o755));
    try std.testing.expectError(error.AccessDenied, overlay.symlink("later", "file"));
    try std.testing.expectError(error.AccessDenied, overlay.unlink("file"));
    try std.testing.expectError(error.AccessDenied, overlay.rmdir("dir"));
    try std.testing.expectError(error.AccessDenied, overlay.rename("file", "later"));
    const retained = try overlay.readFile(alloc, "file");
    defer alloc.free(retained);
    try std.testing.expectEqualStrings("before", retained);
    overlay.publication_frozen = false;
    _ = try overlay.writeAt("file", 0, "after!");
}

test "publication freeze refuses lazy repository and package mounts before loader effects" {
    const alloc = std.testing.allocator;
    var vfs: vfs_mod.Vfs = undefined;
    vfs.allocator = alloc;
    vfs.repos = .{};
    vfs.stores = .{};
    vfs.publication_frozen = true;
    // Loader is deliberately absent: the global gate must precede any I/O.
    try std.testing.expectError(error.AccessDenied, vfs.ensureRepoMounted("other", "repo"));
    try std.testing.expectError(error.AccessDenied, vfs.ensureStoreMounted("pnpm"));
    try std.testing.expectEqual(@as(usize, 0), vfs.repos.count());
    try std.testing.expectEqual(@as(usize, 0), vfs.stores.count());
}
