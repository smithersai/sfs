//! Layer 3 CitC Copy-on-Write Overlay Engine (TigerStyle, zero OS mount deps).
//!
//! Layers mutable per-sandbox writes, mkdirs, symlinks, renames, and whiteout
//! tombstones on top of an immutable Layer 2 `Manifest`.
//!
//! Key invariants:
//! - Untouched files live only in the lower `Manifest` (0 bytes copied).
//! - Any write/truncate performs Copy-on-Write into the upper overlay.
//! - Ignored build/dep directories (`node_modules`, `target`, `.zig-cache`, `dist`, `.git`, `.jj`)
//!   are flagged as scratch paths and excluded from `exportDirtyDelta()` so they never pollute
//!   Layer 1 commits or cloud overlay sync.
//! - Directory renames over lower read-only trees materialize all live descendants at the new
//!   path and place tombstones at the old paths (guaranteeing exact POSIX semantics).
//! - Every mutation increments `fsmonitor_clock` and appends a path for O(dirty) `git`/`jj` status.

const std = @import("std");
const manifest_mod = @import("manifest.zig");
const assert = std.debug.assert;

pub const Manifest = manifest_mod.Manifest;
pub const EntryKind = manifest_mod.EntryKind;

pub const FsError = error{
    NotFound,
    AlreadyExists,
    NotDir,
    IsDir,
    DirNotEmpty,
    AccessDenied,
    InvalidPath,
    BlobUnavailable,
    OutOfMemory,
};

pub const Attr = struct {
    kind: EntryKind,
    mode: u32,
    size: u64,
    sha256: [32]u8,
    from_overlay: bool,
};

pub const DirEntry = struct {
    name: []const u8,
    kind: EntryKind,
    mode: u32,
    size: u64,
};

/// Injected read-through blob source (Layer 2 local LRU cache -> Layer 1 Hub).
pub const BlobSource = struct {
    ctx: *anyopaque,
    readFn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, sha256: [32]u8) FsError![]u8,

    pub fn read(self: BlobSource, allocator: std.mem.Allocator, sha256: [32]u8) FsError![]u8 {
        return self.readFn(self.ctx, allocator, sha256);
    }
};

/// Optional local-disk spill store for Layer 3 dirty file contents (so large dirty
/// files live as real local files on disk instead of staying pinned in RAM).
pub const SpillStore = struct {
    ctx: *anyopaque,
    spillFn: *const fn (ctx: *anyopaque, bytes: []const u8) FsError!u64,
    loadFn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, slot: u64) FsError![]u8,
    removeFn: *const fn (ctx: *anyopaque, slot: u64) void,

    pub fn spill(self: SpillStore, bytes: []const u8) FsError!u64 {
        return self.spillFn(self.ctx, bytes);
    }
    pub fn load(self: SpillStore, allocator: std.mem.Allocator, slot: u64) FsError![]u8 {
        return self.loadFn(self.ctx, allocator, slot);
    }
    pub fn remove(self: SpillStore, slot: u64) void {
        self.removeFn(self.ctx, slot);
    }
};

pub const OverlayOp = enum(u8) {
    put = 1,
    mkdir = 2,
    symlink = 3,
    tombstone = 4,
};

pub const UpperEntry = struct {
    op: OverlayOp,
    mode: u32,
    /// Inline owned bytes when `disk_slot == 0`, or empty when spilled to disk.
    data: []const u8,
    /// Non-zero when `.put` file bytes are spilled to a real local file via `SpillStore`.
    disk_slot: u64 = 0,
    size: u64 = 0,
    sha256: [32]u8,
    is_scratch: bool,
};

pub const DirtyDelta = struct {
    path: []const u8,
    op: OverlayOp,
    mode: u32,
    size: u64,
    sha256: [32]u8,
    target: []const u8,
    bytes: []const u8,
};

pub fn computeSha256(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return digest;
}

/// Returns true for build/dependency/VCS scratch directories that must stay on
/// local ephemeral scratch and NEVER be synced into Layer 1 CitC commits.
pub fn isScratchPath(path: []const u8) bool {
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "node_modules") or
            std.mem.eql(u8, seg, ".git") or
            std.mem.eql(u8, seg, ".jj") or
            std.mem.eql(u8, seg, ".zig-cache") or
            std.mem.eql(u8, seg, "zig-out") or
            std.mem.eql(u8, seg, "target") or
            std.mem.eql(u8, seg, "dist") or
            std.mem.eql(u8, seg, ".next") or
            std.mem.eql(u8, seg, ".flows"))
        {
            return true;
        }
    }
    return false;
}

pub const RepoOverlay = struct {
    allocator: std.mem.Allocator,
    base: Manifest,
    writable: bool,
    blob_source: BlobSource,
    spill_store: ?SpillStore = null,
    /// Spill files larger than this threshold to real local files when `spill_store != null`.
    spill_threshold: usize = 4096,
    /// Map from owned normalized relative path -> UpperEntry.
    upper: std.StringHashMapUnmanaged(UpperEntry),
    /// Monotonic clock incremented on every mutation for O(dirty) `fsmonitor` and cache coherence.
    clock: u64,

    pub fn init(allocator: std.mem.Allocator, base: Manifest, writable: bool, blob_source: BlobSource) RepoOverlay {
        return .{
            .allocator = allocator,
            .base = base,
            .writable = writable,
            .blob_source = blob_source,
            .spill_store = null,
            .spill_threshold = 4096,
            .upper = .{},
            .clock = 1,
        };
    }

    pub fn setSpillStore(self: *RepoOverlay, store: SpillStore, threshold: usize) void {
        self.spill_store = store;
        self.spill_threshold = threshold;
    }

    fn freeUpperPayload(self: *RepoOverlay, entry: UpperEntry) void {
        if (entry.data.len > 0) self.allocator.free(entry.data);
        if (entry.disk_slot != 0) {
            if (self.spill_store) |sp| sp.remove(entry.disk_slot);
        }
    }

    fn readUpperBytes(self: *const RepoOverlay, allocator: std.mem.Allocator, u: UpperEntry) FsError![]u8 {
        if (u.disk_slot != 0) {
            const sp = self.spill_store orelse return error.BlobUnavailable;
            return sp.load(allocator, u.disk_slot);
        }
        return try allocator.dupe(u8, u.data);
    }

    fn makePutEntry(self: *RepoOverlay, path: []const u8, mode: u32, bytes: []const u8) FsError!UpperEntry {
        const sha = computeSha256(bytes);
        if (self.spill_store) |sp| {
            if (bytes.len >= self.spill_threshold) {
                const slot = try sp.spill(bytes);
                return .{
                    .op = .put,
                    .mode = mode,
                    .data = &.{},
                    .disk_slot = slot,
                    .size = bytes.len,
                    .sha256 = sha,
                    .is_scratch = isScratchPath(path),
                };
            }
        }
        const copy = if (bytes.len > 0) try self.allocator.dupe(u8, bytes) else &[_]u8{};
        return .{
            .op = .put,
            .mode = mode,
            .data = copy,
            .disk_slot = 0,
            .size = bytes.len,
            .sha256 = sha,
            .is_scratch = isScratchPath(path),
        };
    }

    pub fn deinit(self: *RepoOverlay) void {
        var it = self.upper.iterator();
        while (it.next()) |kv| {
            self.allocator.free(kv.key_ptr.*);
            self.freeUpperPayload(kv.value_ptr.*);
        }
        self.upper.deinit(self.allocator);
        self.base.deinit();
        self.* = undefined;
    }

    pub fn setWritable(self: *RepoOverlay, writable: bool) void {
        self.writable = writable;
    }

    /// Live `rebind`: advance base manifest (e.g. after commit) and clear synced upper deltas
    /// while preserving local scratch directories (`node_modules`, `.git`, `.jj`).
    pub fn advanceBase(self: *RepoOverlay, new_base: Manifest, clear_non_scratch: bool) void {
        self.base.deinit();
        self.base = new_base;
        if (clear_non_scratch) {
            var to_remove: std.ArrayListUnmanaged([]const u8) = .empty;
            defer to_remove.deinit(self.allocator);
            var it = self.upper.iterator();
            while (it.next()) |kv| {
                if (!kv.value_ptr.is_scratch) {
                    to_remove.append(self.allocator, kv.key_ptr.*) catch unreachable;
                }
            }
            for (to_remove.items) |k| {
                if (self.upper.fetchRemove(k)) |removed| {
                    self.allocator.free(removed.key);
                    self.freeUpperPayload(removed.value);
                }
            }
        }
        self.clock += 1;
    }

    /// Deep-clone the overlay state for an O(1) sandbox fork (base manifest is re-decoded by caller).
    pub fn cloneOverlayInto(self: *const RepoOverlay, dest: *RepoOverlay) FsError!void {
        var it = self.upper.iterator();
        while (it.next()) |kv| {
            if (kv.value_ptr.is_scratch) continue;
            if (kv.value_ptr.op == .put) {
                const bytes = try self.readUpperBytes(dest.allocator, kv.value_ptr.*);
                defer dest.allocator.free(bytes);
                const entry = try dest.makePutEntry(kv.key_ptr.*, kv.value_ptr.mode, bytes);
                try dest.putUpperOwned(kv.key_ptr.*, entry);
                continue;
            }
            const copy_data = if (kv.value_ptr.data.len > 0)
                try dest.allocator.dupe(u8, kv.value_ptr.data)
            else
                &[_]u8{};
            errdefer if (copy_data.len > 0) dest.allocator.free(copy_data);
            try dest.putUpperOwned(kv.key_ptr.*, .{
                .op = kv.value_ptr.op,
                .mode = kv.value_ptr.mode,
                .data = copy_data,
                .size = copy_data.len,
                .sha256 = kv.value_ptr.sha256,
                .is_scratch = false,
            });
        }
    }

    fn putUpperOwned(self: *RepoOverlay, path: []const u8, entry: UpperEntry) FsError!void {
        if (self.upper.getPtr(path)) |existing| {
            self.freeUpperPayload(existing.*);
            existing.* = entry;
            return;
        }
        const owned_key = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(owned_key);
        try self.upper.put(self.allocator, owned_key, entry);
    }

    /// Returns true if any strict ancestor of `path` has a tombstone in upper (meaning lower
    /// entries under that deleted ancestor are shadowed until recreated).
    fn isLowerShadowed(self: *const RepoOverlay, path: []const u8) bool {
        var cur = path;
        while (true) {
            if (self.upper.get(cur)) |u| {
                return u.op == .tombstone;
            }
            const p = manifest_mod.parentPath(cur);
            if (p.len == 0) return false;
            cur = p;
        }
    }

    pub fn getattr(self: *const RepoOverlay, path: []const u8) FsError!Attr {
        if (path.len == 0) {
            return .{
                .kind = .dir,
                .mode = 0o040755,
                .size = 0,
                .sha256 = manifest_mod.zero_sha256,
                .from_overlay = false,
            };
        }
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;

        if (self.upper.get(path)) |u| {
            return switch (u.op) {
                .tombstone => error.NotFound,
                .put => .{ .kind = .file, .mode = u.mode, .size = u.size, .sha256 = u.sha256, .from_overlay = true },
                .mkdir => .{ .kind = .dir, .mode = u.mode, .size = 0, .sha256 = manifest_mod.zero_sha256, .from_overlay = true },
                .symlink => .{ .kind = .symlink, .mode = u.mode, .size = u.data.len, .sha256 = manifest_mod.zero_sha256, .from_overlay = true },
            };
        }

        if (self.isLowerShadowed(path)) return error.NotFound;

        if (self.base.lookup(path)) |lower| {
            return .{
                .kind = lower.kind,
                .mode = lower.mode,
                .size = lower.size,
                .sha256 = lower.sha256,
                .from_overlay = false,
            };
        }
        return error.NotFound;
    }

    pub fn readFile(self: *const RepoOverlay, allocator: std.mem.Allocator, path: []const u8) FsError![]u8 {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        if (self.upper.get(path)) |u| {
            return switch (u.op) {
                .tombstone => error.NotFound,
                .mkdir => error.IsDir,
                .symlink => error.NotFound,
                .put => self.readUpperBytes(allocator, u),
            };
        }
        if (self.isLowerShadowed(path)) return error.NotFound;
        const lower = self.base.lookup(path) orelse return error.NotFound;
        if (lower.kind == .dir) return error.IsDir;
        if (lower.kind != .file) return error.NotFound;
        return self.blob_source.read(allocator, lower.sha256);
    }

    pub fn readLink(self: *const RepoOverlay, allocator: std.mem.Allocator, path: []const u8) FsError![]u8 {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        if (self.upper.get(path)) |u| {
            if (u.op != .symlink) return error.InvalidPath;
            return try allocator.dupe(u8, u.data);
        }
        if (self.isLowerShadowed(path)) return error.NotFound;
        const lower = self.base.lookup(path) orelse return error.NotFound;
        if (lower.kind != .symlink) return error.InvalidPath;
        return try allocator.dupe(u8, lower.target);
    }

    /// List direct children of `dir_path` ("" for repo root), merging upper overlay + lower manifest.
    /// Caller frees returned slice and each `name` slice using `allocator`.
    pub fn readdir(self: *const RepoOverlay, allocator: std.mem.Allocator, dir_path: []const u8) FsError![]DirEntry {
        if (dir_path.len > 0) {
            const attr = try self.getattr(dir_path);
            if (attr.kind != .dir) return error.NotDir;
        }

        var seen: std.StringHashMapUnmanaged(DirEntry) = .{};
        defer {
            var sit = seen.iterator();
            while (sit.next()) |kv| allocator.free(kv.key_ptr.*);
            seen.deinit(allocator);
        }

        // 1. Add visible lower entries (unless shadowed by a tombstone or overridden in upper).
        if (!self.isLowerShadowed(dir_path)) {
            for (self.base.listDir(dir_path)) |idx| {
                const e = &self.base.entries[idx];
                if (self.upper.contains(e.path)) continue;
                const name = manifest_mod.baseName(e.path);
                const owned = try allocator.dupe(u8, name);
                errdefer allocator.free(owned);
                try seen.put(allocator, owned, .{
                    .name = owned,
                    .kind = e.kind,
                    .mode = e.mode,
                    .size = e.size,
                });
            }
        }

        // 2. Add non-tombstone upper entries whose direct parent is `dir_path`.
        var uit = self.upper.iterator();
        while (uit.next()) |kv| {
            const u = kv.value_ptr.*;
            if (u.op == .tombstone) continue;
            const parent = manifest_mod.parentPath(kv.key_ptr.*);
            if (!std.mem.eql(u8, parent, dir_path)) continue;
            const name = manifest_mod.baseName(kv.key_ptr.*);
            if (seen.getPtr(name)) |existing| {
                existing.kind = switch (u.op) {
                    .put => .file,
                    .mkdir => .dir,
                    .symlink => .symlink,
                    .tombstone => unreachable,
                };
                existing.mode = u.mode;
                existing.size = if (u.op == .mkdir) 0 else if (u.op == .put) u.size else u.data.len;
            } else {
                const owned = try allocator.dupe(u8, name);
                errdefer allocator.free(owned);
                try seen.put(allocator, owned, .{
                    .name = owned,
                    .kind = switch (u.op) {
                        .put => .file,
                        .mkdir => .dir,
                        .symlink => .symlink,
                        .tombstone => unreachable,
                    },
                    .mode = u.mode,
                    .size = if (u.op == .mkdir) 0 else if (u.op == .put) u.size else u.data.len,
                });
            }
        }

        const out = try allocator.alloc(DirEntry, seen.count());
        var i: usize = 0;
        var out_it = seen.iterator();
        while (out_it.next()) |kv| {
            out[i] = .{
                .name = try allocator.dupe(u8, kv.value_ptr.name),
                .kind = kv.value_ptr.kind,
                .mode = kv.value_ptr.mode,
                .size = kv.value_ptr.size,
            };
            i += 1;
        }
        std.mem.sort(DirEntry, out, {}, struct {
            fn lessThan(_: void, a: DirEntry, b: DirEntry) bool {
                return std.mem.order(u8, a.name, b.name) == .lt;
            }
        }.lessThan);
        return out;
    }

    fn requireWritable(self: *const RepoOverlay, path: []const u8) FsError!void {
        // Scratch paths (`.git`, `.jj`, `node_modules`) are allowed on local scratch even on read-only base,
        // while tracked repo paths enforce the repo's ACL (`writable`).
        if (!self.writable and !isScratchPath(path)) return error.AccessDenied;
    }

    fn requireParentDir(self: *const RepoOverlay, path: []const u8) FsError!void {
        const parent = manifest_mod.parentPath(path);
        if (parent.len == 0) return;
        const attr = try self.getattr(parent);
        if (attr.kind != .dir) return error.NotDir;
    }

    pub fn createFile(self: *RepoOverlay, path: []const u8, mode: u32, initial_bytes: []const u8) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);
        try self.requireParentDir(path);
        if (self.getattr(path)) |existing| {
            if (existing.kind == .dir) return error.IsDir;
        } else |err| switch (err) {
            error.NotFound => {},
            else => return err,
        }

        const final_mode = if (mode == 0) @as(u32, 0o100644) else (0o100000 | (mode & 0o777));
        const entry = try self.makePutEntry(path, final_mode, initial_bytes);
        errdefer self.freeUpperPayload(entry);
        try self.putUpperOwned(path, entry);
        self.clock += 1;
    }

    /// POSIX `pwrite`: performs Copy-on-Write if the file currently lives only in Layer 2.
    pub fn writeAt(self: *RepoOverlay, path: []const u8, offset: u64, bytes: []const u8) FsError!usize {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);

        // Ensure file is materialized in upper (CoW on first write).
        const cur_attr = try self.getattr(path);
        if (cur_attr.kind == .dir) return error.IsDir;
        if (cur_attr.kind != .file) return error.InvalidPath;

        var existing_bytes: []u8 = undefined;
        var mode: u32 = cur_attr.mode;
        if (self.upper.get(path)) |u| {
            assert(u.op == .put);
            mode = u.mode;
            existing_bytes = try self.readUpperBytes(self.allocator, u);
        } else {
            existing_bytes = try self.readFile(self.allocator, path);
        }
        defer self.allocator.free(existing_bytes);

        const end: usize = @intCast(offset + bytes.len);
        const new_len = @max(existing_bytes.len, end);
        const next_buf = try self.allocator.alloc(u8, new_len);
        defer self.allocator.free(next_buf);
        @memset(next_buf, 0);
        @memcpy(next_buf[0..existing_bytes.len], existing_bytes);
        @memcpy(next_buf[@intCast(offset)..end], bytes);

        const entry = try self.makePutEntry(path, mode, next_buf);
        errdefer self.freeUpperPayload(entry);
        try self.putUpperOwned(path, entry);
        self.clock += 1;
        return bytes.len;
    }

    pub fn truncate(self: *RepoOverlay, path: []const u8, new_size: u64) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);

        const cur_attr = try self.getattr(path);
        if (cur_attr.kind == .dir) return error.IsDir;
        if (cur_attr.kind != .file) return error.InvalidPath;

        const existing = try self.readFile(self.allocator, path);
        defer self.allocator.free(existing);

        const target_len: usize = @intCast(new_size);
        const next_buf: []const u8 = if (target_len > 0) blk: {
            const b = try self.allocator.alloc(u8, target_len);
            @memset(b, 0);
            const copy_len = @min(existing.len, target_len);
            @memcpy(b[0..copy_len], existing[0..copy_len]);
            break :blk b;
        } else &[_]u8{};
        defer if (next_buf.len > 0) self.allocator.free(next_buf);

        const entry = try self.makePutEntry(path, cur_attr.mode, next_buf);
        errdefer self.freeUpperPayload(entry);
        try self.putUpperOwned(path, entry);
        self.clock += 1;
    }

    pub fn chmod(self: *RepoOverlay, path: []const u8, new_mode: u32) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);
        const cur_attr = try self.getattr(path);
        if (cur_attr.kind == .file) {
            const bytes = try self.readFile(self.allocator, path);
            defer self.allocator.free(bytes);
            const entry = try self.makePutEntry(path, 0o100000 | (new_mode & 0o777), bytes);
            errdefer self.freeUpperPayload(entry);
            try self.putUpperOwned(path, entry);
        } else if (cur_attr.kind == .dir) {
            try self.putUpperOwned(path, .{
                .op = .mkdir,
                .mode = 0o040000 | (new_mode & 0o777),
                .data = &.{},
                .sha256 = manifest_mod.zero_sha256,
                .is_scratch = isScratchPath(path),
            });
        }
        self.clock += 1;
    }

    pub fn mkdir(self: *RepoOverlay, path: []const u8, mode: u32) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);
        try self.requireParentDir(path);
        if (self.getattr(path)) |_| {
            return error.AlreadyExists;
        } else |err| switch (err) {
            error.NotFound => {},
            else => return err,
        }

        // If a lower directory existed at `path` before being deleted, ensure any lower
        // descendants stay tombstoned when recreating an empty directory here!
        try self.tombstoneLowerDescendants(path);

        try self.putUpperOwned(path, .{
            .op = .mkdir,
            .mode = if (mode == 0) 0o040755 else (0o040000 | (mode & 0o777)),
            .data = &.{},
            .sha256 = manifest_mod.zero_sha256,
            .is_scratch = isScratchPath(path),
        });
        self.clock += 1;
    }

    pub fn symlink(self: *RepoOverlay, path: []const u8, target: []const u8) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);
        try self.requireParentDir(path);
        if (self.getattr(path)) |_| {
            return error.AlreadyExists;
        } else |err| switch (err) {
            error.NotFound => {},
            else => return err,
        }
        const tcopy = if (target.len > 0) try self.allocator.dupe(u8, target) else &[_]u8{};
        errdefer if (tcopy.len > 0) self.allocator.free(tcopy);
        try self.putUpperOwned(path, .{
            .op = .symlink,
            .mode = 0o120777,
            .data = tcopy,
            .sha256 = manifest_mod.zero_sha256,
            .is_scratch = isScratchPath(path),
        });
        self.clock += 1;
    }

    fn tombstoneLowerDescendants(self: *RepoOverlay, dir_path: []const u8) FsError!void {
        for (self.base.entries) |e| {
            if (e.path.len > dir_path.len and
                std.mem.startsWith(u8, e.path, dir_path) and
                e.path[dir_path.len] == '/')
            {
                if (!self.upper.contains(e.path)) {
                    try self.putUpperOwned(e.path, .{
                        .op = .tombstone,
                        .mode = 0,
                        .data = &.{},
                        .sha256 = manifest_mod.zero_sha256,
                        .is_scratch = isScratchPath(e.path),
                    });
                }
            }
        }
    }

    pub fn unlink(self: *RepoOverlay, path: []const u8) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);
        const attr = try self.getattr(path);
        if (attr.kind == .dir) return error.IsDir;

        if (self.base.lookup(path) != null) {
            try self.putUpperOwned(path, .{
                .op = .tombstone,
                .mode = 0,
                .data = &.{},
                .sha256 = manifest_mod.zero_sha256,
                .is_scratch = isScratchPath(path),
            });
        } else if (self.upper.fetchRemove(path)) |removed| {
            self.allocator.free(removed.key);
            self.freeUpperPayload(removed.value);
        }
        self.clock += 1;
    }

    pub fn rmdir(self: *RepoOverlay, path: []const u8) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        try self.requireWritable(path);
        const attr = try self.getattr(path);
        if (attr.kind != .dir) return error.NotDir;

        const children = try self.readdir(self.allocator, path);
        defer {
            for (children) |c| self.allocator.free(c.name);
            self.allocator.free(children);
        }
        if (children.len > 0) return error.DirNotEmpty;

        if (self.base.lookup(path) != null) {
            try self.putUpperOwned(path, .{
                .op = .tombstone,
                .mode = 0,
                .data = &.{},
                .sha256 = manifest_mod.zero_sha256,
                .is_scratch = isScratchPath(path),
            });
        } else if (self.upper.fetchRemove(path)) |removed| {
            self.allocator.free(removed.key);
            self.freeUpperPayload(removed.value);
        }
        self.clock += 1;
    }

    /// Full POSIX rename, including atomic file replacement AND moving directories
    /// whose descendants still live lazily in Layer 2!
    pub fn rename(self: *RepoOverlay, old_path: []const u8, new_path: []const u8) FsError!void {
        if (!manifest_mod.validatePath(old_path) or !manifest_mod.validatePath(new_path)) return error.InvalidPath;
        try self.requireWritable(old_path);
        try self.requireWritable(new_path);
        if (std.mem.eql(u8, old_path, new_path)) {
            _ = try self.getattr(old_path);
            return;
        }
        // Prevent moving a directory inside itself
        if (new_path.len > old_path.len and std.mem.startsWith(u8, new_path, old_path) and new_path[old_path.len] == '/') {
            return error.InvalidPath;
        }

        const src_attr = try self.getattr(old_path);
        try self.requireParentDir(new_path);

        if (self.getattr(new_path)) |dst_attr| {
            if (src_attr.kind == .dir and dst_attr.kind != .dir) return error.NotDir;
            if (src_attr.kind != .dir and dst_attr.kind == .dir) return error.IsDir;
            if (dst_attr.kind == .dir) {
                const dst_children = try self.readdir(self.allocator, new_path);
                defer {
                    for (dst_children) |c| self.allocator.free(c.name);
                    self.allocator.free(dst_children);
                }
                if (dst_children.len > 0) return error.DirNotEmpty;
                try self.rmdir(new_path);
            } else {
                try self.unlink(new_path);
            }
        } else |err| switch (err) {
            error.NotFound => {},
            else => return err,
        }

        if (src_attr.kind == .file) {
            const bytes = try self.readFile(self.allocator, old_path);
            defer self.allocator.free(bytes);
            try self.createFile(new_path, src_attr.mode, bytes);
            try self.unlink(old_path);
            return;
        }
        if (src_attr.kind == .symlink) {
            const target = try self.readLink(self.allocator, old_path);
            defer self.allocator.free(target);
            try self.symlink(new_path, target);
            try self.unlink(old_path);
            return;
        }

        // Directory rename: collect full live subtree under old_path, recreate at new_path, remove old_path.
        try self.renameDirRecursive(old_path, new_path, src_attr.mode);
    }

    fn renameDirRecursive(self: *RepoOverlay, old_dir: []const u8, new_dir: []const u8, dir_mode: u32) FsError!void {
        try self.mkdir(new_dir, dir_mode);
        const children = try self.readdir(self.allocator, old_dir);
        defer {
            for (children) |c| self.allocator.free(c.name);
            self.allocator.free(children);
        }
        for (children) |child| {
            const old_child = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ old_dir, child.name });
            defer self.allocator.free(old_child);
            const new_child = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ new_dir, child.name });
            defer self.allocator.free(new_child);
            switch (child.kind) {
                .file => {
                    const bytes = try self.readFile(self.allocator, old_child);
                    defer self.allocator.free(bytes);
                    try self.createFile(new_child, child.mode, bytes);
                    try self.unlink(old_child);
                },
                .symlink => {
                    const target = try self.readLink(self.allocator, old_child);
                    defer self.allocator.free(target);
                    try self.symlink(new_child, target);
                    try self.unlink(old_child);
                },
                .dir => {
                    try self.renameDirRecursive(old_child, new_child, child.mode);
                },
            }
        }
        try self.rmdir(old_dir);
    }

    /// O(dirty) export of tracked (non-scratch) overlay mutations for `status`, `diff`, `commit`,
    /// `flush`, and `fsmonitor`. Caller must call `freeDirtyDelta` on the returned slice.
    pub fn exportDirtyDelta(self: *const RepoOverlay, allocator: std.mem.Allocator) FsError![]DirtyDelta {
        var list: std.ArrayListUnmanaged(DirtyDelta) = .empty;
        errdefer {
            for (list.items) |d| {
                if (d.bytes.len > 0) allocator.free(d.bytes);
            }
            list.deinit(allocator);
        }

        var it = self.upper.iterator();
        while (it.next()) |kv| {
            const u = kv.value_ptr.*;
            if (u.is_scratch) continue;
            const owned_bytes: []const u8 = if (u.op == .put) try self.readUpperBytes(allocator, u) else &[_]u8{};
            errdefer if (owned_bytes.len > 0) allocator.free(owned_bytes);
            try list.append(allocator, .{
                .path = kv.key_ptr.*,
                .op = u.op,
                .mode = u.mode,
                .size = if (u.op == .mkdir or u.op == .tombstone) 0 else if (u.op == .put) u.size else u.data.len,
                .sha256 = u.sha256,
                .target = if (u.op == .symlink) u.data else "",
                .bytes = owned_bytes,
            });
        }

        const out = try list.toOwnedSlice(allocator);
        std.mem.sort(DirtyDelta, out, {}, struct {
            fn lessThan(_: void, a: DirtyDelta, b: DirtyDelta) bool {
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.lessThan);
        return out;
    }

    pub fn freeDirtyDelta(allocator: std.mem.Allocator, delta: []DirtyDelta) void {
        for (delta) |d| {
            if (d.bytes.len > 0) allocator.free(d.bytes);
        }
        allocator.free(delta);
    }

    /// Compact binary WAL snapshot for crash recovery & Cloudflare Container sleep/wake durability.
    pub fn encodeWal(self: *const RepoOverlay, allocator: std.mem.Allocator) FsError![]u8 {
        const delta = try self.exportDirtyDelta(allocator);
        defer freeDirtyDelta(allocator, delta);

        var total: usize = 8; // "WAL1" + u32 count
        for (delta) |d| {
            const payload = if (d.op == .put) d.bytes else if (d.op == .symlink) d.target else "";
            total += 1 + 4 + 32 + 2 + d.path.len + 4 + payload.len;
        }
        const out = try allocator.alloc(u8, total);
        @memcpy(out[0..4], "WAL1");
        std.mem.writeInt(u32, out[4..8], @intCast(delta.len), .little);
        var off: usize = 8;
        for (delta) |d| {
            const payload = if (d.op == .put) d.bytes else if (d.op == .symlink) d.target else "";
            out[off] = @backingInt(d.op);
            off += 1;
            std.mem.writeInt(u32, out[off..][0..4], d.mode, .little);
            off += 4;
            @memcpy(out[off .. off + 32], &d.sha256);
            off += 32;
            std.mem.writeInt(u16, out[off..][0..2], @intCast(d.path.len), .little);
            off += 2;
            @memcpy(out[off .. off + d.path.len], d.path);
            off += d.path.len;
            std.mem.writeInt(u32, out[off..][0..4], @intCast(payload.len), .little);
            off += 4;
            @memcpy(out[off .. off + payload.len], payload);
            off += payload.len;
        }
        assert(off == total);
        return out;
    }

    pub fn replayWal(self: *RepoOverlay, buf: []const u8) FsError!void {
        if (buf.len < 8 or !std.mem.eql(u8, buf[0..4], "WAL1")) return error.InvalidPath;
        const count = std.mem.readInt(u32, buf[4..8], .little);
        var off: usize = 8;
        for (0..count) |_| {
            if (off + 43 > buf.len) return error.InvalidPath;
            const op: OverlayOp = switch (buf[off]) {
                1 => .put,
                2 => .mkdir,
                3 => .symlink,
                4 => .tombstone,
                else => return error.InvalidPath,
            };
            off += 1;
            const mode = std.mem.readInt(u32, buf[off..][0..4], .little);
            off += 4;
            var sha: [32]u8 = undefined;
            @memcpy(&sha, buf[off .. off + 32]);
            off += 32;
            const path_len = std.mem.readInt(u16, buf[off..][0..2], .little);
            off += 2;
            if (off + path_len + 4 > buf.len) return error.InvalidPath;
            const path = buf[off .. off + path_len];
            off += path_len;
            const payload_len = std.mem.readInt(u32, buf[off..][0..4], .little);
            off += 4;
            if (off + payload_len > buf.len) return error.InvalidPath;
            const payload = buf[off .. off + payload_len];
            off += payload_len;

            if (op == .put) {
                const entry = try self.makePutEntry(path, mode, payload);
                errdefer self.freeUpperPayload(entry);
                try self.putUpperOwned(path, entry);
            } else {
                const data_copy = if (payload.len > 0) try self.allocator.dupe(u8, payload) else &[_]u8{};
                errdefer if (data_copy.len > 0) self.allocator.free(data_copy);
                try self.putUpperOwned(path, .{
                    .op = op,
                    .mode = mode,
                    .data = data_copy,
                    .size = data_copy.len,
                    .sha256 = sha,
                    .is_scratch = isScratchPath(path),
                });
            }
        }
        self.clock += 1;
    }
};
