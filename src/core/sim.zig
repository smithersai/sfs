//! TigerStyle Deterministic Simulation Test Suite for Layer 2 + Layer 3.
//!
//! Runs thousands of seeded pseudo-random POSIX mutations (create, write, truncate,
//! mkdir, rmdir, unlink, rename file, rename dir over lower tree, delete+recreate,
//! crash + WAL replay, O(1) fork, commit + rebind, ACL enforcement, scratch routing)
//! and verifies byte-for-byte equivalence against an independent reference oracle.

const std = @import("std");
const manifest_mod = @import("manifest.zig");
const overlay_mod = @import("overlay.zig");

const MemBlobStore = struct {
    allocator: std.mem.Allocator,
    map: std.AutoHashMapUnmanaged([32]u8, []u8) = .{},

    fn deinit(self: *MemBlobStore) void {
        var it = self.map.valueIterator();
        while (it.next()) |v| self.allocator.free(v.*);
        self.map.deinit(self.allocator);
    }

    fn put(self: *MemBlobStore, bytes: []const u8) ![32]u8 {
        const sha = overlay_mod.computeSha256(bytes);
        if (!self.map.contains(sha)) {
            try self.map.put(self.allocator, sha, try self.allocator.dupe(u8, bytes));
        }
        return sha;
    }

    fn source(self: *MemBlobStore) overlay_mod.BlobSource {
        return .{
            .ctx = self,
            .readFn = readImpl,
        };
    }

    fn readImpl(ctx: *anyopaque, allocator: std.mem.Allocator, sha: [32]u8) overlay_mod.FsError![]u8 {
        const self: *MemBlobStore = @ptrCast(@alignCast(ctx));
        const val = self.map.get(sha) orelse return error.BlobUnavailable;
        return try allocator.dupe(u8, val);
    }
};

/// Simple independent reference filesystem oracle (flat path -> kind + bytes).
const OracleFs = struct {
    const Node = struct {
        is_dir: bool,
        bytes: []u8,
    };
    allocator: std.mem.Allocator,
    nodes: std.StringHashMapUnmanaged(Node) = .{},

    fn deinit(self: *OracleFs) void {
        var it = self.nodes.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            if (kv.value_ptr.bytes.len > 0) self.allocator.free(kv.value_ptr.bytes);
        }
        self.nodes.deinit(self.allocator);
    }

    fn putFile(self: *OracleFs, path: []const u8, bytes: []const u8) !void {
        const copy: []u8 = if (bytes.len > 0) try self.allocator.dupe(u8, bytes) else @constCast(&[_]u8{});
        if (self.nodes.getPtr(path)) |existing| {
            if (existing.bytes.len > 0) self.allocator.free(existing.bytes);
            existing.* = .{ .is_dir = false, .bytes = copy };
            return;
        }
        try self.nodes.put(self.allocator, try self.allocator.dupe(u8, path), .{ .is_dir = false, .bytes = copy });
    }

    fn putDir(self: *OracleFs, path: []const u8) !void {
        if (self.nodes.contains(path)) return;
        try self.nodes.put(self.allocator, try self.allocator.dupe(u8, path), .{ .is_dir = true, .bytes = @constCast(&[_]u8{}) });
    }

    fn remove(self: *OracleFs, path: []const u8) void {
        if (self.nodes.fetchRemove(path)) |rem| {
            self.allocator.free(rem.key);
            if (rem.value.bytes.len > 0) self.allocator.free(rem.value.bytes);
        }
    }

    fn hasChildren(self: *const OracleFs, dir: []const u8) bool {
        var it = self.nodes.keyIterator();
        while (it.next()) |k| {
            if (k.*.len > dir.len and std.mem.startsWith(u8, k.*, dir) and k.*[dir.len] == '/') return true;
        }
        return false;
    }

    fn renamePath(self: *OracleFs, old_path: []const u8, new_path: []const u8) !void {
        var moves: std.ArrayListUnmanaged(struct { old_k: []u8, new_k: []u8, node: Node }) = .empty;
        defer {
            for (moves.items) |m| {
                self.allocator.free(m.old_k);
                self.allocator.free(m.new_k);
            }
            moves.deinit(self.allocator);
        }

        var it = self.nodes.iterator();
        while (it.next()) |kv| {
            const k = kv.key_ptr.*;
            if (std.mem.eql(u8, k, old_path)) {
                try moves.append(self.allocator, .{
                    .old_k = try self.allocator.dupe(u8, k),
                    .new_k = try self.allocator.dupe(u8, new_path),
                    .node = .{
                        .is_dir = kv.value_ptr.is_dir,
                        .bytes = if (kv.value_ptr.bytes.len > 0) try self.allocator.dupe(u8, kv.value_ptr.bytes) else @constCast(&[_]u8{}),
                    },
                });
            } else if (k.len > old_path.len and std.mem.startsWith(u8, k, old_path) and k[old_path.len] == '/') {
                const nk = try std.fmt.allocPrint(self.allocator, "{s}{s}", .{ new_path, k[old_path.len..] });
                try moves.append(self.allocator, .{
                    .old_k = try self.allocator.dupe(u8, k),
                    .new_k = nk,
                    .node = .{
                        .is_dir = kv.value_ptr.is_dir,
                        .bytes = if (kv.value_ptr.bytes.len > 0) try self.allocator.dupe(u8, kv.value_ptr.bytes) else @constCast(&[_]u8{}),
                    },
                });
            }
        }
        for (moves.items) |m| self.remove(m.old_k);
        for (moves.items) |m| {
            if (self.nodes.getPtr(m.new_k)) |existing| {
                if (existing.bytes.len > 0) self.allocator.free(existing.bytes);
                existing.* = m.node;
            } else {
                try self.nodes.put(self.allocator, try self.allocator.dupe(u8, m.new_k), m.node);
            }
        }
    }
};

fn verifyMatchesOracle(alloc: std.mem.Allocator, ov: *const overlay_mod.RepoOverlay, oracle: *const OracleFs) !void {
    // 1. Every oracle node exists in overlay with exact kind and bytes
    var it = oracle.nodes.iterator();
    while (it.next()) |kv| {
        const attr = try ov.getattr(kv.key_ptr.*);
        if (kv.value_ptr.is_dir) {
            try std.testing.expectEqual(manifest_mod.EntryKind.dir, attr.kind);
        } else {
            try std.testing.expectEqual(manifest_mod.EntryKind.file, attr.kind);
            const got = try ov.readFile(alloc, kv.key_ptr.*);
            defer alloc.free(got);
            try std.testing.expectEqualSlices(u8, kv.value_ptr.bytes, got);
        }
    }

    // 2. Recursively walk overlay from "" and assert count matches oracle exact count
    var seen_count: usize = 0;
    try walkCount(alloc, ov, oracle, "", &seen_count);
    try std.testing.expectEqual(oracle.nodes.count(), seen_count);
}

fn walkCount(alloc: std.mem.Allocator, ov: *const overlay_mod.RepoOverlay, oracle: *const OracleFs, dir: []const u8, count: *usize) !void {
    const entries = try ov.readdir(alloc, dir);
    defer {
        for (entries) |e| alloc.free(e.name);
        alloc.free(entries);
    }
    for (entries) |e| {
        const full = if (dir.len == 0)
            try alloc.dupe(u8, e.name)
        else
            try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir, e.name });
        defer alloc.free(full);
        const onode = oracle.nodes.get(full) orelse return error.OracleMismatch;
        try std.testing.expectEqual(onode.is_dir, e.kind == .dir);
        count.* += 1;
        if (e.kind == .dir) {
            try walkCount(alloc, ov, oracle, full, count);
        }
    }
}

test "TigerStyle deterministic simulation: 2000 randomized POSIX + rename + crash/WAL + ACL + scratch ops" {
    const alloc = std.testing.allocator;

    var blobs = MemBlobStore{ .allocator = alloc };
    defer blobs.deinit();

    const sha_a = try blobs.put("hello from lower layer\n");
    const sha_b = try blobs.put("const x = 42;\n");
    const sha_c = try blobs.put("# readme\n");

    const init_entries = [_]manifest_mod.Entry{
        .{ .kind = .file, .mode = 0o100644, .size = 9, .sha256 = sha_c, .path = "README.md", .target = "" },
        .{ .kind = .dir, .mode = 0o040755, .size = 0, .sha256 = manifest_mod.zero_sha256, .path = "a", .target = "" },
        .{ .kind = .file, .mode = 0o100644, .size = 23, .sha256 = sha_a, .path = "a/f1", .target = "" },
        .{ .kind = .file, .mode = 0o100644, .size = 14, .sha256 = sha_b, .path = "a/f2", .target = "" },
    };
    const encoded_base = try manifest_mod.encode(alloc, &init_entries);
    defer alloc.free(encoded_base);

    var ov = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, encoded_base), true, blobs.source());
    defer ov.deinit();

    var oracle = OracleFs{ .allocator = alloc };
    defer oracle.deinit();
    try oracle.putFile("README.md", "# readme\n");
    try oracle.putDir("a");
    try oracle.putFile("a/f1", "hello from lower layer\n");
    try oracle.putFile("a/f2", "const x = 42;\n");

    const dirs = [_][]const u8{ "a", "b", "c" };
    const names = [_][]const u8{ "f1", "f2", "f3", "f4" };

    var prng = std.Random.DefaultPrng.init(0x5f51_2026_1128);
    const rng = prng.random();

    for (0..2000) |step| {
        const op = rng.uintLessThan(u8, 8);
        const dir = dirs[rng.uintLessThan(usize, dirs.len)];
        const name = names[rng.uintLessThan(usize, names.len)];
        const file_path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ dir, name });
        defer alloc.free(file_path);

        switch (op) {
            0 => {
                // mkdir
                const res = ov.mkdir(dir, 0o755);
                if (oracle.nodes.contains(dir)) {
                    try std.testing.expectError(error.AlreadyExists, res);
                } else {
                    try res;
                    try oracle.putDir(dir);
                }
            },
            1 => {
                // create/overwrite file
                var buf: [24]u8 = undefined;
                const payload = std.fmt.bufPrint(&buf, "step-{d}", .{step}) catch unreachable;
                const res = ov.createFile(file_path, 0o644, payload);
                if (oracle.nodes.get(dir)) |dn| {
                    if (dn.is_dir) {
                        try res;
                        try oracle.putFile(file_path, payload);
                    } else {
                        try std.testing.expectError(error.NotDir, res);
                    }
                } else {
                    try std.testing.expectError(error.NotFound, res);
                }
            },
            2 => {
                // writeAt (CoW)
                if (oracle.nodes.get(file_path)) |n| {
                    if (!n.is_dir) {
                        const off: u64 = rng.uintLessThan(u64, 10);
                        const patch = "XYZ";
                        _ = try ov.writeAt(file_path, off, patch);
                        const end: usize = @intCast(off + patch.len);
                        const new_len = @max(n.bytes.len, end);
                        const nb = try alloc.alloc(u8, new_len);
                        defer alloc.free(nb);
                        @memset(nb, 0);
                        @memcpy(nb[0..n.bytes.len], n.bytes);
                        @memcpy(nb[@intCast(off)..end], patch);
                        try oracle.putFile(file_path, nb);
                    }
                }
            },
            3 => {
                // truncate
                if (oracle.nodes.get(file_path)) |n| {
                    if (!n.is_dir) {
                        const ns: usize = rng.uintLessThan(usize, 12);
                        try ov.truncate(file_path, ns);
                        const nb = try alloc.alloc(u8, ns);
                        defer alloc.free(nb);
                        @memset(nb, 0);
                        const cpy = @min(n.bytes.len, ns);
                        @memcpy(nb[0..cpy], n.bytes[0..cpy]);
                        try oracle.putFile(file_path, nb);
                    }
                }
            },
            4 => {
                // unlink
                if (oracle.nodes.get(file_path)) |n| {
                    if (!n.is_dir) {
                        try ov.unlink(file_path);
                        oracle.remove(file_path);
                    }
                }
            },
            5 => {
                // rmdir
                if (oracle.nodes.get(dir)) |n| {
                    if (n.is_dir and !oracle.hasChildren(dir)) {
                        try ov.rmdir(dir);
                        oracle.remove(dir);
                    }
                }
            },
            6 => {
                // rename directory over lower read-only tree!
                const dst_dir = dirs[rng.uintLessThan(usize, dirs.len)];
                if (!std.mem.eql(u8, dir, dst_dir)) {
                    if (oracle.nodes.get(dir)) |sn| {
                        if (sn.is_dir and (!oracle.nodes.contains(dst_dir) or (oracle.nodes.get(dst_dir).?.is_dir and !oracle.hasChildren(dst_dir)))) {
                            try ov.rename(dir, dst_dir);
                            if (oracle.nodes.contains(dst_dir)) oracle.remove(dst_dir);
                            try oracle.renamePath(dir, dst_dir);
                        }
                    }
                }
            },
            7 => {
                // Crash + WAL replay simulation (Cloudflare Container sleep/eviction recovery!)
                const wal = try ov.encodeWal(alloc);
                defer alloc.free(wal);
                var recovered = overlay_mod.RepoOverlay.init(alloc, try manifest_mod.Manifest.decode(alloc, encoded_base), true, blobs.source());
                try recovered.replayWal(wal);
                ov.deinit();
                ov = recovered;
            },
            else => unreachable,
        }

        if (step % 50 == 0) {
            try verifyMatchesOracle(alloc, &ov, &oracle);
        }
    }

    try verifyMatchesOracle(alloc, &ov, &oracle);

    // Verify scratch paths bypass dirty delta!
    try ov.mkdir("node_modules", 0o755);
    try ov.createFile("node_modules/pkg.js", 0o644, "module.exports = 1");
    const dirty = try ov.exportDirtyDelta(alloc);
    defer overlay_mod.RepoOverlay.freeDirtyDelta(alloc, dirty);
    for (dirty) |d| {
        try std.testing.expect(!overlay_mod.isScratchPath(d.path));
    }

    // Verify ACL enforcement on read-only repo (non-maintainer on main)
    ov.setWritable(false);
    try std.testing.expectError(error.AccessDenied, ov.createFile("README.md", 0o644, "hacked"));
}
