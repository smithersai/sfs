//! Production Multi-Seed Oracle & Wire-Protocol Fuzzer for `sfs` (`zig build fuzz`):
//! 1. 5,000 mutated/corrupt `SFS1` manifests (up to 4 KB) into `Manifest.decode`
//! 2. 5,000 mutated/corrupt `WAL2` buffers (up to 4 KB) into `RepoOverlay.replayWal`
//! 3. 5,000 random/corrupt Sun RPC packets into `nfs.dispatchRpcCall`
//! 4. 5,000 random/corrupt Linux FUSE packets into `fuse.dispatchFusePacket`
//! 5. 5,000 random/corrupt HTTP/1.1 responses & chunked streams into `http_client.decodeHttpResponse`
//! 6. 10 seeds x 2,000 steps = 20,000 stateful POSIX ops WITH real disk-spill store AND independent
//!    reference oracle verifying return codes, file contents, and WAL2 roundtrip equality!

const std = @import("std");
const c = std.c;
const sfs = @import("sfs");
const core = @import("sfs_core");

const manifest_mod = core.manifest;
const overlay_mod = core.overlay;
const vfs_mod = core.vfs;

fn writeStdout(msg: []const u8) void {
    _ = c.write(1, msg.ptr, msg.len);
}

const FuzzSpillAdapter = struct {
    store: *sfs.disk_store.DiskOverlayStore,

    fn asVtable(self: *FuzzSpillAdapter) overlay_mod.SpillStore {
        return .{ .ctx = self, .spillFn = spillImpl, .loadFn = loadImpl, .removeFn = removeImpl };
    }
    fn spillImpl(ctx: *anyopaque, bytes: []const u8) overlay_mod.FsError!u64 {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        return self.store.spill(bytes) catch return error.BlobUnavailable;
    }
    fn loadImpl(ctx: *anyopaque, allocator: std.mem.Allocator, slot: u64) overlay_mod.FsError![]u8 {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        return self.store.load(allocator, slot) orelse return error.BlobUnavailable;
    }
    fn removeImpl(ctx: *anyopaque, slot: u64) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.store.remove(slot);
    }
};

/// Minimal independent reference oracle for tracked files (non-scratch) verifying exact byte parity.
const SimpleOracle = struct {
    allocator: std.mem.Allocator,
    files: std.StringHashMapUnmanaged([]u8) = .{},

    fn deinit(self: *SimpleOracle) void {
        var it = self.files.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            self.allocator.free(kv.value_ptr.*);
        }
        self.files.deinit(self.allocator);
    }

    fn put(self: *SimpleOracle, path: []const u8, bytes: []const u8) !void {
        if (self.files.getPtr(path)) |existing| {
            self.allocator.free(existing.*);
            existing.* = try self.allocator.dupe(u8, bytes);
            return;
        }
        const k = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, bytes);
        try self.files.put(self.allocator, k, v);
    }

    fn remove(self: *SimpleOracle, path: []const u8) void {
        if (self.files.fetchRemove(path)) |kv| {
            self.allocator.free(kv.key);
            self.allocator.free(kv.value);
        }
    }
};

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;

    const Dummy = struct {
        fn readBlob(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return a.dupe(u8, "fuzz-lower-blob");
        }
        fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            const sha = overlay_mod.computeSha256("fuzz-lower-blob");
            const entries = [_]manifest_mod.Entry{
                .{ .kind = .file, .mode = 0o100644, .size = 15, .sha256 = sha, .path = "base.txt", .target = "" },
            };
            const enc = manifest_mod.encode(a, &entries) catch return error.OutOfMemory;
            defer a.free(enc);
            return .{
                .manifest = manifest_mod.Manifest.decode(a, enc) catch return error.OutOfMemory,
                .base_commit_id = a.dupe(u8, "fuzz00") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };

    var prng = std.Random.DefaultPrng.init(0x5f51_f022_2026);
    const rng = prng.random();
    var verdicts: [16384]u8 = undefined;
    for (&verdicts, 0..) |*v, i| {
        var path: [7]u8 = undefined;
        var n = i;
        for (&path) |*ch| {
            ch.* = "a./\x00"[n % 4];
            n /= 4;
        }
        v.* = if (manifest_mod.validatePath(&path)) '1' else '0';
    }
    if (c.getenv("SFS_PATH_ORACLE") != null) {
        writeStdout("paths=");
        writeStdout(&verdicts);
        writeStdout("\n");
    }

    // Keep the original wire corpus stable while mutating both sides of a traversal.
    var havoc = std.Random.DefaultPrng.init(0x5f51_dead);
    const random = havoc.random();
    for (0..10000) |_| {
        var path: [128]u8 = undefined;
        for (&path) |*ch| ch.* = "abc./"[random.uintLessThan(usize, 5)];
        const at = random.uintLessThan(usize, path.len - 3);
        @memcpy(path[at..][0..4], "/../");
        if (manifest_mod.validatePath(&path)) return error.TraversalAccepted;
    }
    var buf: [4096]u8 = undefined;

    // 1. Fuzz SFS1 Manifest.decode (5,000 random & near-valid inputs up to 4 KB)
    var sfs1_decoded: usize = 0;
    for (0..5000) |i| {
        const len = rng.uintLessThan(usize, buf.len);
        rng.bytes(buf[0..len]);
        if (i % 3 == 0 and len >= 16) {
            @memcpy(buf[0..4], "SFS1");
            std.mem.writeInt(u32, buf[4..8], 1, .little);
            std.mem.writeInt(u32, buf[8..12], rng.uintLessThan(u32, 8), .little);
            std.mem.writeInt(u32, buf[12..16], 0, .little);
        }
        if (manifest_mod.Manifest.decode(alloc, buf[0..len])) |m_val| {
            var m = m_val;
            m.deinit();
            sfs1_decoded += 1;
        } else |_| {}
    }

    // Random frames rarely reach index construction. Mutate a canonical single-file frame.
    const seed_frame = try manifest_mod.encode(alloc, &.{
        .{ .kind = .file, .mode = 0o100644, .size = 15, .sha256 = overlay_mod.computeSha256("fuzz-lower-blob"), .path = "base.txt", .target = "" },
    });
    defer alloc.free(seed_frame);
    var accepted: usize = 0;
    for (0..1000) |i| {
        const frame = buf[0..seed_frame.len];
        @memcpy(frame, seed_frame);
        const at = if (i % 2 == 0) 29 + random.uintLessThan(usize, 32) else random.uintLessThan(usize, frame.len);
        frame[at] ^= 1;
        var decoded = manifest_mod.Manifest.decode(alloc, frame) catch |err| {
            if (i % 2 == 0 or err == error.OutOfMemory) return err;
            continue;
        };
        defer decoded.deinit();
        const encoded = try manifest_mod.encode(alloc, decoded.entries);
        defer alloc.free(encoded);
        if (!std.mem.eql(u8, frame, encoded)) return error.ManifestRoundtrip;
        accepted += 1;
    }

    // 2. Fuzz WAL2 replayWal (5,000 random & near-valid inputs up to 4 KB)
    var dummy: u8 = 0;
    const bs = overlay_mod.BlobSource{ .ctx = &dummy, .readFn = Dummy.readBlob };
    for (0..5000) |i| {
        const len = rng.uintLessThan(usize, buf.len);
        rng.bytes(buf[0..len]);
        if (i % 3 == 0 and len >= 40) {
            @memcpy(buf[0..4], "WAL2");
            std.mem.writeInt(u32, buf[4..8], rng.uintLessThan(u32, 4), .little);
            const frame_sha = overlay_mod.computeSha256(buf[0 .. len - 32]);
            @memcpy(buf[len - 32 .. len], &frame_sha);
        }
        var ov = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, bs);
        _ = ov.replayWal(buf[0..len]) catch {};
        ov.deinit();
    }

    // 3. Fuzz NFSv3 RPC dispatcher (5,000 random & near-valid packets)
    {
        var vfs = try vfs_mod.Vfs.init(alloc, bs, .{ .ctx = &dummy, .loadRepoFn = Dummy.loadRepo, .loadStoreFn = Dummy.loadStore });
        defer vfs.deinit();
        const export_path: sfs.nfs.ExportPath = "/0123456789abcdef0123456789abcdef".*;
        for (0..5000) |i| {
            const len = rng.uintLessThan(usize, 512);
            rng.bytes(buf[0..len]);
            if (i % 2 == 0 and len >= 44) {
                std.mem.writeInt(u32, buf[4..8], 0, .big); // CALL
                std.mem.writeInt(u32, buf[8..12], 2, .big); // rpcvers
                std.mem.writeInt(u32, buf[12..16], if (i % 4 == 0) sfs.nfs.PROG_MOUNT else sfs.nfs.PROG_NFS, .big);
                std.mem.writeInt(u32, buf[16..20], 3, .big);
                std.mem.writeInt(u32, buf[20..24], rng.uintLessThan(u32, 23), .big);
                std.mem.writeInt(u32, buf[24..28], 0, .big);
                std.mem.writeInt(u32, buf[28..32], 0, .big);
                std.mem.writeInt(u32, buf[32..36], 0, .big);
                std.mem.writeInt(u32, buf[36..40], 0, .big);
            }
            if (sfs.nfs.dispatchRpcCall(alloc, &vfs, &export_path, buf[0..len])) |rep| {
                alloc.free(rep);
            } else |_| {}
        }
    }

    // 4. Fuzz Linux FUSE packet dispatcher (5,000 random & near-valid packets)
    {
        var vfs = try vfs_mod.Vfs.init(alloc, bs, .{ .ctx = &dummy, .loadRepoFn = Dummy.loadRepo, .loadStoreFn = Dummy.loadStore });
        defer vfs.deinit();
        for (0..5000) |i| {
            const len = rng.uintLessThan(usize, 512);
            rng.bytes(buf[0..len]);
            if (i % 2 == 0 and len >= @sizeOf(sfs.fuse.FuseInHeader)) {
                var hdr = std.mem.zeroes(sfs.fuse.FuseInHeader);
                hdr.len = @intCast(len);
                hdr.opcode = rng.uintLessThan(u32, 48);
                hdr.unique = i + 1;
                hdr.nodeid = rng.uintLessThan(u64, 5);
                @memcpy(buf[0..@sizeOf(sfs.fuse.FuseInHeader)], std.mem.asBytes(&hdr));
            }
            if (sfs.fuse.dispatchFusePacket(alloc, &vfs, buf[0..len])) |maybe| {
                if (maybe) |rep| alloc.free(rep);
            } else |_| {}
        }
    }

    // 5. Fuzz HTTP/1.1 response & chunked framing decoder (5,000 cases)
    var http_valid: usize = 0;
    for (0..5000) |i| {
        const len = rng.uintLessThan(usize, 512);
        rng.bytes(buf[0..len]);
        if (i % 4 == 0 and len >= 40) {
            const hdr = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
            if (len > hdr.len) @memcpy(buf[0..hdr.len], hdr);
        } else if (i % 4 == 1 and len >= 40) {
            const hdr = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
            if (len > hdr.len) @memcpy(buf[0..hdr.len], hdr);
        }
        if (sfs.http_client.decodeHttpResponse(alloc, buf[0..len])) |r| {
            alloc.free(r.body);
            http_valid += 1;
        } else |_| {}
    }

    // 6. Multi-seed state-machine oracle + real disk-spill + WAL2 roundtrip fuzz (10 seeds x 2,000 = 20,000 ops)
    var spill_dir_buf: [128]u8 = undefined;
    const spill_dir = try std.fmt.bufPrint(&spill_dir_buf, "/tmp/sfs-fuzz-spill-{d}", .{c.getpid()});
    var disk_store = sfs.disk_store.DiskOverlayStore.init(alloc, spill_dir);
    var spill_adapter = FuzzSpillAdapter{ .store = &disk_store };

    var total_ops: usize = 0;
    var oracle_checks: usize = 0;
    var wal_roundtrips: usize = 0;

    for (0..10) |seed_idx| {
        var sprng = std.Random.DefaultPrng.init(0x9001 + seed_idx * 7919);
        const srng = sprng.random();
        const sha = overlay_mod.computeSha256("fuzz-lower-blob");
        const init_entries = [_]manifest_mod.Entry{
            .{ .kind = .dir, .mode = 0o040755, .size = 0, .sha256 = manifest_mod.zero_sha256, .path = "a", .target = "" },
            .{ .kind = .file, .mode = 0o100644, .size = 15, .sha256 = sha, .path = "a/f1", .target = "" },
        };
        const enc = try manifest_mod.encode(alloc, &init_entries);
        defer alloc.free(enc);
        var ov = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, bs);
        defer ov.deinit();
        // Low 8-byte spill threshold so disk spill + SHA-256 verification runs on thousands of ops!
        ov.setSpillStore(spill_adapter.asVtable(), 8);

        var oracle = SimpleOracle{ .allocator = alloc };
        defer oracle.deinit();
        try oracle.put("a/f1", "fuzz-lower-blob");

        const names = [_][]const u8{ "f1", "f2", "f3", "f4" };
        for (0..2000) |step| {
            total_ops += 1;
            const n = names[srng.uintLessThan(usize, names.len)];
            const p = try std.fmt.allocPrint(alloc, "a/{s}", .{n});
            defer alloc.free(p);
            switch (srng.uintLessThan(u8, 6)) {
                0 => {
                    const data = if (step % 2 == 0) "small" else "spilled-payload-over-8-bytes";
                    try ov.createFile(p, 0o644, data);
                    try oracle.put(p, data);
                },
                1 => {
                    const exists = oracle.files.contains(p);
                    const res = ov.unlink(p);
                    if (exists) {
                        try res;
                        oracle.remove(p);
                    } else {
                        if (res) |_| unreachable else |_| {}
                    }
                },
                2 => {
                    if (oracle.files.get(p)) |expected| {
                        const got = try ov.readFile(alloc, p);
                        defer alloc.free(got);
                        if (!std.mem.eql(u8, expected, got)) return error.OracleMismatch;
                        oracle_checks += 1;
                    } else {
                        if (ov.getattr(p)) |_| return error.OracleMismatch else |_| {}
                    }
                },
                3 => {
                    const dst_n = names[srng.uintLessThan(usize, names.len)];
                    const dst = try std.fmt.allocPrint(alloc, "a/{s}", .{dst_n});
                    defer alloc.free(dst);
                    if (oracle.files.get(p)) |src_bytes| {
                        const copy = try alloc.dupe(u8, src_bytes);
                        defer alloc.free(copy);
                        try ov.rename(p, dst);
                        if (!std.mem.eql(u8, p, dst)) {
                            oracle.remove(p);
                            try oracle.put(dst, copy);
                        }
                    } else {
                        if (ov.rename(p, dst)) |_| return error.OracleMismatch else |_| {}
                    }
                },
                4 => {
                    if (oracle.files.get(p)) |cur| {
                        const new_sz = srng.uintLessThan(usize, 12);
                        try ov.truncate(p, new_sz);
                        const next_buf = try alloc.alloc(u8, new_sz);
                        defer alloc.free(next_buf);
                        @memset(next_buf, 0);
                        const cp_len = @min(cur.len, new_sz);
                        @memcpy(next_buf[0..cp_len], cur[0..cp_len]);
                        try oracle.put(p, next_buf);
                    }
                },
                5 => {
                    if (step % 40 == 0) {
                        const wal = try ov.encodeWal(alloc);
                        defer alloc.free(wal);
                        // Verify truncated WAL is ALWAYS rejected!
                        if (wal.len > 1) {
                            var bad_ov = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, bs);
                            defer bad_ov.deinit();
                            if (bad_ov.replayWal(wal[0 .. wal.len - 1])) |_| return error.ExpectedWalCorruption else |_| {}
                        }
                        var rec = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, enc), true, bs);
                        rec.setSpillStore(spill_adapter.asVtable(), 8);
                        try rec.replayWal(wal);
                        // Verify EVERY oracle file matches identically after WAL2 crash recovery!
                        var oit = oracle.files.iterator();
                        while (oit.next()) |kv| {
                            const got = try rec.readFile(alloc, kv.key_ptr.*);
                            defer alloc.free(got);
                            if (!std.mem.eql(u8, kv.value_ptr.*, got)) return error.WalOracleMismatch;
                        }
                        ov.deinit();
                        ov = rec;
                        wal_roundtrips += 1;
                    }
                },
                else => unreachable,
            }
        }
    }

    if (@import("builtin").os.tag == .macos) {
        // The workspace: 60 seeds x 200 operations against a path-to-contents model with restarts
        // and removed folders, 40,000 damaged NFS requests, 5,000 listings and 20,000 undo logs.
        for (0..60) |i| try sfs.ws.fs_test.fuzzModel(alloc, 5000 + i, 200);
        for (0..8) |i| try sfs.ws.fs_test.fuzzServer(alloc, 100 + i, 5000);
        for (0..10) |i| try sfs.ws.fs_test.hostileClient(alloc, 700 + i, 10_000);
        var ws_prng = std.Random.DefaultPrng.init(0x5f5);
        _ = try sfs.ws.tree.fuzzDecoder(alloc, ws_prng.random(), 5000);
        try sfs.ws.undo.fuzzParse(alloc, ws_prng.random(), 20_000);
        writeStdout("{\"workspaceFuzz\":\"pass\",\"modelOps\":12000,\"nfsRequests\":40000,\"socketRequests\":100000,\"listings\":5000,\"undoLogs\":20000}\n");
    }

    const dir_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{spill_dir}, 0);
    defer alloc.free(dir_z);
    _ = c.rmdir(dir_z.ptr);

    const summary = try std.fmt.allocPrint(
        alloc,
        "{{\"fuzz\":\"pass\",\"traversalCases\":10000,\"seedMutations\":1000,\"seedValid\":{d},\"sfs1Cases\":5000,\"sfs1Valid\":{d},\"wal2Cases\":5000,\"nfsCases\":5000,\"fuseCases\":5000,\"httpCases\":5000,\"httpValid\":{d},\"stateMachineOps\":{d},\"oracleChecks\":{d},\"walRoundtrips\":{d}}}\n",
        .{ accepted, sfs1_decoded, http_valid, total_ops, oracle_checks, wal_roundtrips },
    );
    defer alloc.free(summary);
    writeStdout(summary);
}
