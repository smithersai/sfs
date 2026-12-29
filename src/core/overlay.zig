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

pub const max_file_size: u64 = 128 * 1024 * 1024;
pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;

pub const FsError = error{
    NotFound,
    AlreadyExists,
    NotDir,
    IsDir,
    DirNotEmpty,
    AccessDenied,
    InvalidPath,
    InvalidArgument,
    CrossDevice,
    FileTooBig,
    CorruptData,
    BlobUnavailable,
    OutOfMemory,
};

pub const DirtySummary = struct {
    path: []const u8,
    op: OverlayOp,
    size: u64,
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

/// Optional content-addressed blob sink used when freezing/forking dirty views into immutable lowers.
pub const BlobSink = struct {
    ctx: *anyopaque,
    putFn: *const fn (ctx: *anyopaque, sha256: [32]u8, bytes: []const u8) FsError!void,

    pub fn put(self: BlobSink, sha256: [32]u8, bytes: []const u8) FsError!void {
        return self.putFn(self.ctx, sha256, bytes);
    }
};

pub const Preimage = struct {
    exists: bool,
    kind: EntryKind = .file,
    mode: u32 = 0,
    size: u64 = 0,
    sha256: [32]u8 = manifest_mod.zero_sha256,
    target: ?[]u8 = null,

    pub fn deinit(self: *Preimage, allocator: std.mem.Allocator) void {
        if (self.target) |t| allocator.free(t);
        self.target = null;
    }
};

/// Optional local-disk spill store for Layer 3 dirty file contents (so large dirty
/// files live as real local files on disk instead of staying pinned in RAM).
pub const SpillStore = struct {
    ctx: *anyopaque,
    spillFn: *const fn (ctx: *anyopaque, bytes: []const u8) FsError!u64,
    /// Content-addressed stores can reuse the digest already computed on write.
    spillHashedFn: ?*const fn (ctx: *anyopaque, bytes: []const u8, digest: [32]u8) FsError!u64 = null,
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
    /// A copy family owns its pinned manifest and storage adapter together.
    shared_base: bool = false,
    writable: bool,
    publication_frozen: bool = false,
    blob_source: BlobSource,
    spill_store: ?SpillStore = null,
    /// Spill files larger than this threshold to real local files when `spill_store != null`.
    spill_threshold: usize = 4096,
    /// Map from owned normalized relative path -> UpperEntry.
    upper: std.StringHashMapUnmanaged(UpperEntry),
    /// Monotonic clock incremented on every mutation for O(dirty) `fsmonitor` and cache coherence.
    clock: u64,
    /// Monotonic clock value at the most recent deletion/rename (for Git `fsmonitor` full-rescan).
    last_delete_clock: u64 = 0,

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
            .last_delete_clock = 0,
        };
    }

    /// Infallible insert/replace assuming `self.upper.ensureUnusedCapacity` was already called!
    fn putUpperPreallocated(self: *RepoOverlay, owned_key: []const u8, entry: UpperEntry) void {
        if (self.upper.getPtr(owned_key)) |existing| {
            self.freeUpperPayload(existing.*);
            existing.* = entry;
            self.allocator.free(owned_key);
        } else {
            self.upper.putAssumeCapacity(owned_key, entry);
        }
    }

    pub fn setSpillStore(self: *RepoOverlay, store: SpillStore, threshold: usize) void {
        assert(!self.shared_base);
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
            const loaded = try sp.load(allocator, u.disk_slot);
            errdefer allocator.free(loaded);
            if (loaded.len != u.size) return error.CorruptData;
            const actual = computeSha256(loaded);
            if (!std.mem.eql(u8, &actual, &u.sha256)) return error.CorruptData;
            return loaded;
        }
        return try allocator.dupe(u8, u.data);
    }

    fn makePutEntry(self: *RepoOverlay, path: []const u8, mode: u32, bytes: []const u8) FsError!UpperEntry {
        const sha = computeSha256(bytes);
        if (self.spill_store) |sp| {
            if (bytes.len >= self.spill_threshold) {
                const slot = if (sp.spillHashedFn) |put| try put(sp.ctx, bytes, sha) else try sp.spill(bytes);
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
        if (!self.shared_base) self.base.deinit();
        self.* = undefined;
    }

    pub fn setWritable(self: *RepoOverlay, writable: bool) void {
        self.writable = writable;
    }

    /// Live `rebind`: advance base manifest (e.g. after commit) and clear synced upper deltas
    /// while preserving local scratch directories (`node_modules`, `.git`, `.jj`).
    /// OOM-safe: builds replacement map before freeing old upper entries.
    pub fn advanceBase(self: *RepoOverlay, new_base: Manifest, clear_non_scratch: bool) FsError!void {
        if (self.shared_base) return error.InvalidArgument;
        if (clear_non_scratch) {
            var kept: std.StringHashMapUnmanaged(UpperEntry) = .{};
            errdefer kept.deinit(self.allocator);
            var it = self.upper.iterator();
            while (it.next()) |kv| {
                if (kv.value_ptr.is_scratch) {
                    try kept.put(self.allocator, kv.key_ptr.*, kv.value_ptr.*);
                }
            }
            // All fallible allocations succeeded; now free non-scratch entries & swap cleanly!
            var it2 = self.upper.iterator();
            while (it2.next()) |kv| {
                if (!kv.value_ptr.is_scratch) {
                    self.allocator.free(kv.key_ptr.*);
                    self.freeUpperPayload(kv.value_ptr.*);
                }
            }
            self.upper.deinit(self.allocator);
            self.upper = kept;
        }
        self.base.deinit();
        self.base = new_base;
        self.clock += 1;
    }

    /// Directly install an exact upper entry (used by Hub hydration to preserve modes,
    /// whiteouts, and type replacements without lossy public-API replay).
    pub fn hydrateEntryExact(
        self: *RepoOverlay,
        path: []const u8,
        op: OverlayOp,
        mode: u32,
        bytes: []const u8,
        target: []const u8,
    ) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        switch (op) {
            .put => {
                const entry = try self.makePutEntry(path, mode, bytes);
                errdefer self.freeUpperPayload(entry);
                try self.putUpperOwned(path, entry);
            },
            .mkdir => {
                try self.putUpperOwned(path, .{
                    .op = .mkdir,
                    .mode = mode,
                    .data = &.{},
                    .size = 0,
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(path),
                });
            },
            .symlink => {
                if (!manifest_mod.validateTarget(target)) return error.InvalidPath;
                const tcopy = if (target.len > 0) try self.allocator.dupe(u8, target) else &[_]u8{};
                errdefer if (tcopy.len > 0) self.allocator.free(tcopy);
                try self.putUpperOwned(path, .{
                    .op = .symlink,
                    .mode = if (mode != 0) mode else 0o120777,
                    .data = tcopy,
                    .size = tcopy.len,
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(path),
                });
            },
            .tombstone => {
                try self.putUpperOwned(path, .{
                    .op = .tombstone,
                    .mode = 0,
                    .data = &.{},
                    .size = 0,
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(path),
                });
            },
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
                errdefer dest.freeUpperPayload(entry);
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

    /// Returns true if `path` has a tombstone in upper, OR ANY strict ancestor of `path`
    /// has a non-directory entry (`.tombstone`, `.put`, or `.symlink`) in upper.
    /// Prevents lower descendants from resurrecting beneath a deleted OR replaced-by-file/symlink directory!
    fn isLowerShadowed(self: *const RepoOverlay, path: []const u8) bool {
        if (self.upper.get(path)) |u| {
            if (u.op == .tombstone) return true;
        }
        var anc = manifest_mod.parentPath(path);
        while (anc.len > 0) : (anc = manifest_mod.parentPath(anc)) {
            if (self.upper.get(anc)) |u| {
                if (u.op != .mkdir) return true;
            }
        }
        return false;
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
        // The manifest names this file, so a source that cannot produce its blob is a missing
        // input (EIO), never an absent path (ENOENT) that a build could mistake for "no file".
        const bytes = self.blob_source.read(allocator, lower.sha256) catch |err| switch (err) {
            error.NotFound => return error.BlobUnavailable,
            else => return err,
        };
        errdefer allocator.free(bytes);
        if (self.shared_base and bytes.len != lower.size) return error.CorruptData;
        return bytes;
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
        errdefer {
            for (out[0..i]) |e| allocator.free(e.name);
            allocator.free(out);
        }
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
        if (self.publication_frozen) return error.AccessDenied;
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

        const final_mode = 0o100000 | (mode & 0o777);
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

        // Zero-byte write is a POSIX no-op (never extends EOF!).
        if (bytes.len == 0) return 0;

        const add_res = @addWithOverflow(offset, @as(u64, @intCast(bytes.len)));
        if (add_res[1] != 0 or add_res[0] > max_file_size) return error.FileTooBig;
        const end: usize = @intCast(add_res[0]);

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
        if (new_size > max_file_size) return error.FileTooBig;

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
            .mode = 0o040000 | (mode & 0o777),
            .data = &.{},
            .sha256 = manifest_mod.zero_sha256,
            .is_scratch = isScratchPath(path),
        });
        self.clock += 1;
    }

    pub fn symlink(self: *RepoOverlay, path: []const u8, target: []const u8) FsError!void {
        if (!manifest_mod.validatePath(path)) return error.InvalidPath;
        if (!manifest_mod.validateTarget(target)) return error.InvalidPath;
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
        self.last_delete_clock = self.clock;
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
        self.last_delete_clock = self.clock;
    }

    const StagedRenameNode = struct {
        old_path: []u8,
        new_path: []u8,
        kind: EntryKind,
        mode: u32,
        bytes: []u8, // file contents or symlink target
    };

    fn stageSubtreeForRename(
        self: *const RepoOverlay,
        old_dir: []const u8,
        new_dir: []const u8,
        dir_mode: u32,
        out: *std.ArrayListUnmanaged(StagedRenameNode),
    ) FsError!void {
        const old_dir_copy = try self.allocator.dupe(u8, old_dir);
        var dir_appended = false;
        errdefer if (!dir_appended) self.allocator.free(old_dir_copy);
        const new_dir_copy = try self.allocator.dupe(u8, new_dir);
        errdefer if (!dir_appended) self.allocator.free(new_dir_copy);
        try out.append(self.allocator, .{
            .old_path = old_dir_copy,
            .new_path = new_dir_copy,
            .kind = .dir,
            .mode = dir_mode,
            .bytes = &.{},
        });
        dir_appended = true;
        const children = try self.readdir(self.allocator, old_dir);
        defer {
            for (children) |c| self.allocator.free(c.name);
            self.allocator.free(children);
        }
        for (children) |child| {
            const old_child = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ old_dir, child.name });
            var old_owned = true;
            defer if (old_owned) self.allocator.free(old_child);
            const new_child = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ new_dir, child.name });
            var new_owned = true;
            defer if (new_owned) self.allocator.free(new_child);
            switch (child.kind) {
                .file => {
                    const bytes = try self.readFile(self.allocator, old_child);
                    errdefer self.allocator.free(bytes);
                    try out.append(self.allocator, .{
                        .old_path = old_child,
                        .new_path = new_child,
                        .kind = .file,
                        .mode = child.mode,
                        .bytes = bytes,
                    });
                    old_owned = false;
                    new_owned = false;
                },
                .symlink => {
                    const target = try self.readLink(self.allocator, old_child);
                    errdefer self.allocator.free(target);
                    try out.append(self.allocator, .{
                        .old_path = old_child,
                        .new_path = new_child,
                        .kind = .symlink,
                        .mode = child.mode,
                        .bytes = target,
                    });
                    old_owned = false;
                    new_owned = false;
                },
                .dir => {
                    // `old_child` and `new_child` stay owned by this loop iteration's `defer` — zero double-free!
                    try self.stageSubtreeForRename(old_child, new_child, child.mode, out);
                },
            }
        }
    }

    fn freeStagedNodes(self: *RepoOverlay, nodes: *std.ArrayListUnmanaged(StagedRenameNode)) void {
        for (nodes.items) |n| {
            self.allocator.free(n.old_path);
            self.allocator.free(n.new_path);
            if (n.bytes.len > 0) self.allocator.free(n.bytes);
        }
        nodes.deinit(self.allocator);
    }

    /// Full POSIX rename, including atomic staged replacement and directory moves over lower trees.
    /// ALL fallible source/subtree reads complete BEFORE modifying destination or source visibility!
    pub fn rename(self: *RepoOverlay, old_path: []const u8, new_path: []const u8) FsError!void {
        return self.renameWithFlags(old_path, new_path, 0);
    }

    pub fn renameWithFlags(self: *RepoOverlay, old_path: []const u8, new_path: []const u8, flags: u32) FsError!void {
        if ((flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE)) != 0) return error.InvalidArgument;
        if ((flags & RENAME_NOREPLACE) != 0 and (flags & RENAME_EXCHANGE) != 0) return error.InvalidArgument;
        if (!manifest_mod.validatePath(old_path) or !manifest_mod.validatePath(new_path)) return error.InvalidPath;
        try self.requireWritable(old_path);
        try self.requireWritable(new_path);

        if (std.mem.eql(u8, old_path, new_path)) {
            _ = try self.getattr(old_path);
            if ((flags & RENAME_NOREPLACE) != 0) return error.AlreadyExists;
            return;
        }
        // Prevent moving a directory inside itself
        if (new_path.len > old_path.len and std.mem.startsWith(u8, new_path, old_path) and new_path[old_path.len] == '/') {
            return error.InvalidPath;
        }

        const src_attr = try self.getattr(old_path);
        try self.requireParentDir(new_path);

        var dst_kind: EntryKind = .file;
        var dst_mode: u32 = 0;
        if (self.getattr(new_path)) |dst_attr| {
            dst_kind = dst_attr.kind;
            dst_mode = dst_attr.mode;
            if ((flags & RENAME_NOREPLACE) != 0) return error.AlreadyExists;
            if ((flags & RENAME_EXCHANGE) == 0) {
                if (src_attr.kind == .dir and dst_attr.kind != .dir) return error.NotDir;
                if (src_attr.kind != .dir and dst_attr.kind == .dir) return error.IsDir;
                if (dst_attr.kind == .dir) {
                    const dst_children = try self.readdir(self.allocator, new_path);
                    defer {
                        for (dst_children) |c| self.allocator.free(c.name);
                        self.allocator.free(dst_children);
                    }
                    if (dst_children.len > 0) return error.DirNotEmpty;
                }
            }
        } else |err| switch (err) {
            error.NotFound => {
                if ((flags & RENAME_EXCHANGE) != 0) return error.NotFound;
            },
            else => return err,
        }

        // Handle RENAME_EXCHANGE (atomic pre-staged swap of two existing files/symlinks; zero partial mutation!)
        if ((flags & RENAME_EXCHANGE) != 0) {
            if (src_attr.kind == .dir or dst_kind == .dir) return error.InvalidArgument;
            const src_bytes = if (src_attr.kind == .file) try self.readFile(self.allocator, old_path) else try self.readLink(self.allocator, old_path);
            defer self.allocator.free(src_bytes);
            const dst_bytes = if (dst_kind == .file) try self.readFile(self.allocator, new_path) else try self.readLink(self.allocator, new_path);
            defer self.allocator.free(dst_bytes);

            const entry_for_new: UpperEntry = if (src_attr.kind == .file)
                try self.makePutEntry(new_path, 0o100000 | (src_attr.mode & 0o777), src_bytes)
            else blk: {
                const tcopy = if (src_bytes.len > 0) try self.allocator.dupe(u8, src_bytes) else &[_]u8{};
                break :blk .{
                    .op = .symlink,
                    .mode = 0o120777,
                    .data = tcopy,
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(new_path),
                };
            };
            errdefer self.freeUpperPayload(entry_for_new);

            const entry_for_old: UpperEntry = if (dst_kind == .file)
                try self.makePutEntry(old_path, 0o100000 | (dst_mode & 0o777), dst_bytes)
            else blk: {
                const tcopy = if (dst_bytes.len > 0) try self.allocator.dupe(u8, dst_bytes) else &[_]u8{};
                break :blk .{
                    .op = .symlink,
                    .mode = 0o120777,
                    .data = tcopy,
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(old_path),
                };
            };
            errdefer self.freeUpperPayload(entry_for_old);

            const key_new = try self.allocator.dupe(u8, new_path);
            errdefer self.allocator.free(key_new);
            const key_old = try self.allocator.dupe(u8, old_path);
            errdefer self.allocator.free(key_old);
            try self.upper.ensureUnusedCapacity(self.allocator, 2);

            // Infallible atomic commit!
            self.putUpperPreallocated(key_new, entry_for_new);
            self.putUpperPreallocated(key_old, entry_for_old);
            self.clock += 1;
            self.last_delete_clock = self.clock;
            return;
        }

        // Phase 1: Stage ALL fallible reads, spills, keys, and map capacity BEFORE touching dst or src!
        if (src_attr.kind == .file or src_attr.kind == .symlink) {
            const payload = if (src_attr.kind == .file) try self.readFile(self.allocator, old_path) else try self.readLink(self.allocator, old_path);
            defer self.allocator.free(payload);

            const new_entry: UpperEntry = if (src_attr.kind == .file)
                try self.makePutEntry(new_path, 0o100000 | (src_attr.mode & 0o777), payload)
            else blk: {
                const tcopy = if (payload.len > 0) try self.allocator.dupe(u8, payload) else &[_]u8{};
                break :blk .{
                    .op = .symlink,
                    .mode = 0o120777,
                    .data = tcopy,
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(new_path),
                };
            };
            errdefer self.freeUpperPayload(new_entry);

            const key_new = try self.allocator.dupe(u8, new_path);
            errdefer self.allocator.free(key_new);
            const old_in_base = self.base.lookup(old_path) != null;
            const key_old: ?[]u8 = if (old_in_base) try self.allocator.dupe(u8, old_path) else null;
            errdefer if (key_old) |ko| self.allocator.free(ko);
            try self.upper.ensureUnusedCapacity(self.allocator, 2);

            // Infallible atomic commit: replace dst and remove/tombstone src!
            self.putUpperPreallocated(key_new, new_entry);
            if (key_old) |ko| {
                self.putUpperPreallocated(ko, .{
                    .op = .tombstone,
                    .mode = 0,
                    .data = &.{},
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(old_path),
                });
            } else if (self.upper.fetchRemove(old_path)) |removed| {
                self.allocator.free(removed.key);
                self.freeUpperPayload(removed.value);
            }
            self.clock += 1;
            self.last_delete_clock = self.clock;
            return;
        }

        // Directory rename: stage EVERY descendant blob, UpperEntry, tombstone key, and map capacity BEFORE mutating!
        var staged: std.ArrayListUnmanaged(StagedRenameNode) = .empty;
        defer self.freeStagedNodes(&staged);
        try self.stageSubtreeForRename(old_path, new_path, src_attr.mode, &staged);

        const StagedCommitOp = struct {
            key: []u8,
            entry: UpperEntry,
        };
        var ops: std.ArrayListUnmanaged(StagedCommitOp) = .empty;
        errdefer {
            for (ops.items) |op| {
                self.allocator.free(op.key);
                self.freeUpperPayload(op.entry);
            }
            ops.deinit(self.allocator);
        }

        // 1. Tombstone any lower descendants under `new_path` so an empty/recreated destination dir never leaks old lower children
        for (self.base.entries) |e| {
            if (e.path.len > new_path.len and std.mem.startsWith(u8, e.path, new_path) and e.path[new_path.len] == '/') {
                const k = try self.allocator.dupe(u8, e.path);
                errdefer self.allocator.free(k);
                try ops.append(self.allocator, .{
                    .key = k,
                    .entry = .{
                        .op = .tombstone,
                        .mode = 0,
                        .data = &.{},
                        .sha256 = manifest_mod.zero_sha256,
                        .is_scratch = isScratchPath(e.path),
                    },
                });
            }
        }
        // 2. Build all destination UpperEntries (files spilled/hashed upfront!)
        for (staged.items) |node| {
            const k = try self.allocator.dupe(u8, node.new_path);
            errdefer self.allocator.free(k);
            const ent: UpperEntry = switch (node.kind) {
                .dir => .{
                    .op = .mkdir,
                    .mode = 0o040000 | (node.mode & 0o777),
                    .data = &.{},
                    .sha256 = manifest_mod.zero_sha256,
                    .is_scratch = isScratchPath(node.new_path),
                },
                .file => try self.makePutEntry(node.new_path, 0o100000 | (node.mode & 0o777), node.bytes),
                .symlink => blk: {
                    const tcopy = if (node.bytes.len > 0) try self.allocator.dupe(u8, node.bytes) else &[_]u8{};
                    break :blk .{
                        .op = .symlink,
                        .mode = 0o120777,
                        .data = tcopy,
                        .sha256 = manifest_mod.zero_sha256,
                        .is_scratch = isScratchPath(node.new_path),
                    };
                },
            };
            errdefer self.freeUpperPayload(ent);
            try ops.append(self.allocator, .{ .key = k, .entry = ent });
        }
        // 3. Build tombstones for all source entries that exist in `self.base`
        for (staged.items) |node| {
            if (self.base.lookup(node.old_path) != null) {
                const k = try self.allocator.dupe(u8, node.old_path);
                errdefer self.allocator.free(k);
                try ops.append(self.allocator, .{
                    .key = k,
                    .entry = .{
                        .op = .tombstone,
                        .mode = 0,
                        .data = &.{},
                        .sha256 = manifest_mod.zero_sha256,
                        .is_scratch = isScratchPath(node.old_path),
                    },
                });
            }
        }
        try self.upper.ensureUnusedCapacity(self.allocator, @intCast(ops.items.len));

        // Phase 2: Infallible atomic commit!
        for (ops.items) |op| {
            self.putUpperPreallocated(op.key, op.entry);
        }
        ops.deinit(self.allocator);
        // Remove any upper-only source entries that were not in `self.base`
        for (staged.items) |node| {
            if (self.base.lookup(node.old_path) == null) {
                if (self.upper.fetchRemove(node.old_path)) |removed| {
                    self.allocator.free(removed.key);
                    self.freeUpperPayload(removed.value);
                }
            }
        }
        self.clock += 1;
        self.last_delete_clock = self.clock;
    }

    /// Metadata-only dirty summary (does NOT read spilled payloads from local disk).
    /// Always excludes scratch paths (AGENTS invariant 2).
    pub fn exportDirtySummary(self: *const RepoOverlay, allocator: std.mem.Allocator) FsError![]DirtySummary {
        return self.exportViewSummary(allocator, false);
    }

    /// Metadata-only view summary with explicit scratch inclusion control for CI/subagent views.
    pub fn exportViewSummary(self: *const RepoOverlay, allocator: std.mem.Allocator, include_scratch: bool) FsError![]DirtySummary {
        var list: std.ArrayListUnmanaged(DirtySummary) = .empty;
        errdefer list.deinit(allocator);
        var it = self.upper.iterator();
        while (it.next()) |kv| {
            const u = kv.value_ptr.*;
            if (!include_scratch and u.is_scratch) continue;
            try list.append(allocator, .{
                .path = kv.key_ptr.*,
                .op = u.op,
                .size = if (u.op == .mkdir or u.op == .tombstone) 0 else if (u.op == .put) u.size else u.data.len,
            });
        }
        const out = try list.toOwnedSlice(allocator);
        std.mem.sort(DirtySummary, out, {}, struct {
            fn lessThan(_: void, a: DirtySummary, b: DirtySummary) bool {
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.lessThan);
        return out;
    }

    /// O(dirty) export of tracked (non-scratch) overlay mutations for `status`, `diff`, `commit`,
    /// `flush`, and `fsmonitor`. Caller must call `freeDirtyDelta` on the returned slice.
    /// Always excludes scratch paths (AGENTS invariant 2).
    pub fn exportDirtyDelta(self: *const RepoOverlay, allocator: std.mem.Allocator) FsError![]DirtyDelta {
        return self.exportViewDelta(allocator, false);
    }

    /// Separate view delta export allowing CI/subagent views to export scratch paths
    /// (`node_modules`, `dist`, `target`, etc.) without affecting Hub/WAL2 scratch exclusion.
    pub fn exportViewDelta(self: *const RepoOverlay, allocator: std.mem.Allocator, include_scratch: bool) FsError![]DirtyDelta {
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
            if (!include_scratch and u.is_scratch) continue;
            try list.ensureUnusedCapacity(allocator, 1);
            var delta = describeEntry(kv.key_ptr.*, u);
            if (u.op == .put) delta.bytes = try self.readUpperBytes(allocator, u);
            list.appendAssumeCapacity(delta);
        }

        const out = try list.toOwnedSlice(allocator);
        std.mem.sort(DirtyDelta, out, {}, struct {
            fn lessThan(_: void, a: DirtyDelta, b: DirtyDelta) bool {
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.lessThan);
        return out;
    }

    /// Borrow metadata without reading a potentially spilled file.
    pub fn describeEntry(path: []const u8, u: UpperEntry) DirtyDelta {
        return .{
            .path = path,
            .op = u.op,
            .mode = u.mode,
            .size = switch (u.op) {
                .mkdir, .tombstone => 0,
                .put => u.size,
                .symlink => u.data.len,
            },
            .sha256 = u.sha256,
            .target = if (u.op == .symlink) u.data else "",
            .bytes = &.{},
        };
    }

    /// Capture pre-mutation state of `path` (for shadow observation journaling).
    pub fn preimageOf(self: *const RepoOverlay, allocator: std.mem.Allocator, path: []const u8) Preimage {
        const attr = self.getattr(path) catch return .{ .exists = false };
        if (attr.kind == .symlink) {
            const target: ?[]u8 = self.readLink(allocator, path) catch null;
            return .{
                .exists = true,
                .kind = .symlink,
                .mode = attr.mode,
                .size = if (target) |t| t.len else 0,
                .sha256 = manifest_mod.zero_sha256,
                .target = target,
            };
        }
        return .{
            .exists = true,
            .kind = attr.kind,
            .mode = attr.mode,
            .size = attr.size,
            .sha256 = attr.sha256,
            .target = null,
        };
    }

    /// Freeze this overlay (base + optional dirty upper) into a canonical immutable `SFS1` manifest.
    /// Any dirty regular file bytes are persisted to `blob_sink` by SHA-256 so forked child views
    /// read an immutable lower completely isolated from subsequent parent writes.
    pub fn snapshotManifestBytes(
        self: *const RepoOverlay,
        allocator: std.mem.Allocator,
        include_dirty: bool,
        include_scratch: bool,
        blob_sink: ?BlobSink,
    ) FsError![]u8 {
        var entries: std.ArrayListUnmanaged(manifest_mod.Entry) = .empty;
        defer entries.deinit(allocator);

        // 1. Keep every non-shadowed base entry not replaced/tombstoned by upper (when include_dirty).
        for (self.base.entries) |e| {
            if (include_dirty) {
                if (self.upper.contains(e.path)) continue;
                if (self.isLowerShadowed(e.path)) continue;
            }
            try entries.append(allocator, e);
        }

        // 2. Materialize live upper entries into the immutable snapshot manifest.
        if (include_dirty) {
            var it = self.upper.iterator();
            while (it.next()) |kv| {
                const u = kv.value_ptr.*;
                if (u.op == .tombstone) continue;
                if (!include_scratch and u.is_scratch) continue;
                switch (u.op) {
                    .put => {
                        if (blob_sink) |sink| {
                            const bytes = try self.readUpperBytes(allocator, u);
                            defer allocator.free(bytes);
                            try sink.put(u.sha256, bytes);
                        }
                        try entries.append(allocator, .{
                            .kind = .file,
                            .mode = u.mode,
                            .size = u.size,
                            .sha256 = u.sha256,
                            .path = kv.key_ptr.*,
                            .target = "",
                        });
                    },
                    .mkdir => {
                        try entries.append(allocator, .{
                            .kind = .dir,
                            .mode = u.mode,
                            .size = 0,
                            .sha256 = manifest_mod.zero_sha256,
                            .path = kv.key_ptr.*,
                            .target = "",
                        });
                    },
                    .symlink => {
                        try entries.append(allocator, .{
                            .kind = .symlink,
                            .mode = u.mode,
                            .size = u.data.len,
                            .sha256 = manifest_mod.zero_sha256,
                            .path = kv.key_ptr.*,
                            .target = u.data,
                        });
                    },
                    .tombstone => unreachable,
                }
            }
        }

        std.mem.sort(manifest_mod.Entry, entries.items, {}, struct {
            fn lessThan(_: void, a: manifest_mod.Entry, b: manifest_mod.Entry) bool {
                return std.mem.order(u8, a.path, b.path) == .lt;
            }
        }.lessThan);

        return manifest_mod.encode(allocator, entries.items) catch return error.OutOfMemory;
    }

    pub fn freeDirtyDelta(allocator: std.mem.Allocator, delta: []DirtyDelta) void {
        for (delta) |d| {
            if (d.bytes.len > 0) allocator.free(d.bytes);
        }
        allocator.free(delta);
    }

    /// Checksummed binary WAL2 snapshot for crash recovery & Cloudflare Container sleep/wake durability.
    /// Format: "WAL2" (4B) + count (u32 LE) + repeated records + trailing 32-byte SHA-256 frame digest.
    pub fn encodeWal(self: *const RepoOverlay, allocator: std.mem.Allocator) FsError![]u8 {
        const delta = try self.exportDirtyDelta(allocator);
        defer freeDirtyDelta(allocator, delta);

        var total: usize = 8 + 32; // "WAL2" + u32 count + trailing 32-byte SHA-256 checksum
        for (delta) |d| {
            const payload = if (d.op == .put) d.bytes else if (d.op == .symlink) d.target else "";
            total += 1 + 4 + 32 + 2 + d.path.len + 4 + payload.len;
        }
        const out = try allocator.alloc(u8, total);
        @memcpy(out[0..4], "WAL2");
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
        const frame_digest = computeSha256(out[0..off]);
        @memcpy(out[off .. off + 32], &frame_digest);
        off += 32;
        assert(off == total);
        return out;
    }

    /// Atomic checksummed WAL2 replay: verifies whole-frame SHA-256, exact EOF, every path,
    /// and every `put` payload digest into a temporary map BEFORE modifying `self.upper`!
    pub fn replayWal(self: *RepoOverlay, buf: []const u8) FsError!void {
        if (buf.len < 40 or !std.mem.eql(u8, buf[0..4], "WAL2")) return error.CorruptData;
        const body_end = buf.len - 32;
        const expected_frame_sha = buf[body_end..buf.len];
        const actual_frame_sha = computeSha256(buf[0..body_end]);
        if (!std.mem.eql(u8, expected_frame_sha, &actual_frame_sha)) return error.CorruptData;

        const count = std.mem.readInt(u32, buf[4..8], .little);
        var off: usize = 8;

        // Decode into an isolated staging map so any mid-buffer error leaves `self.upper` untouched!
        var staged: std.StringHashMapUnmanaged(UpperEntry) = .{};
        errdefer {
            var it = staged.iterator();
            while (it.next()) |kv| {
                self.allocator.free(kv.key_ptr.*);
                self.freeUpperPayload(kv.value_ptr.*);
            }
            staged.deinit(self.allocator);
        }

        for (0..count) |_| {
            if (off + 43 > body_end) return error.CorruptData;
            const op: OverlayOp = switch (buf[off]) {
                1 => .put,
                2 => .mkdir,
                3 => .symlink,
                4 => .tombstone,
                else => return error.CorruptData,
            };
            off += 1;
            const mode = std.mem.readInt(u32, buf[off..][0..4], .little);
            off += 4;
            var sha: [32]u8 = undefined;
            @memcpy(&sha, buf[off .. off + 32]);
            off += 32;
            const path_len = std.mem.readInt(u16, buf[off..][0..2], .little);
            off += 2;
            if (off + path_len + 4 > body_end) return error.CorruptData;
            const path = buf[off .. off + path_len];
            if (!manifest_mod.validatePath(path)) return error.InvalidPath;
            off += path_len;
            const payload_len = std.mem.readInt(u32, buf[off..][0..4], .little);
            off += 4;
            if (off + payload_len > body_end) return error.CorruptData;
            const payload = buf[off .. off + payload_len];
            off += payload_len;

            var entry: UpperEntry = undefined;
            if (op == .put) {
                if (payload.len > max_file_size) return error.FileTooBig;
                const actual_sha = computeSha256(payload);
                if (!std.mem.eql(u8, &actual_sha, &sha)) return error.CorruptData;
                entry = try self.makePutEntry(path, mode, payload);
            } else if (op == .symlink) {
                if (!manifest_mod.validateTarget(payload)) return error.CorruptData;
                const data_copy = if (payload.len > 0) try self.allocator.dupe(u8, payload) else &[_]u8{};
                entry = .{
                    .op = .symlink,
                    .mode = mode,
                    .data = data_copy,
                    .size = data_copy.len,
                    .sha256 = sha,
                    .is_scratch = isScratchPath(path),
                };
            } else {
                // `.mkdir` and `.tombstone` MUST carry zero payload bytes!
                if (payload.len != 0) return error.CorruptData;
                entry = .{
                    .op = op,
                    .mode = mode,
                    .data = &.{},
                    .size = 0,
                    .sha256 = sha,
                    .is_scratch = isScratchPath(path),
                };
            }
            errdefer self.freeUpperPayload(entry);

            if (staged.getPtr(path)) |existing| {
                self.freeUpperPayload(existing.*);
                existing.* = entry;
            } else {
                const owned_key = try self.allocator.dupe(u8, path);
                errdefer self.allocator.free(owned_key);
                try staged.put(self.allocator, owned_key, entry);
            }
        }
        if (off != body_end) return error.CorruptData;

        // Reserve ALL map capacity BEFORE touching `self.upper` so the commit phase is 100% infallible!
        try self.upper.ensureUnusedCapacity(self.allocator, staged.count());

        // Collect existing tracked (non-scratch) keys to remove so WAL2 replay atomically
        // replaces the tracked upper map (preserving any ephemeral scratch entries).
        var stale_keys: std.ArrayListUnmanaged([]const u8) = .empty;
        defer stale_keys.deinit(self.allocator);
        var cur_it = self.upper.iterator();
        while (cur_it.next()) |kv| {
            if (!kv.value_ptr.is_scratch and !staged.contains(kv.key_ptr.*)) {
                try stale_keys.append(self.allocator, kv.key_ptr.*);
            }
        }

        // Infallible atomic commit: zero errors possible from this point onward!
        for (stale_keys.items) |k| {
            if (self.upper.fetchRemove(k)) |rem| {
                self.allocator.free(rem.key);
                self.freeUpperPayload(rem.value);
            }
        }
        var it = staged.iterator();
        while (it.next()) |kv| {
            self.putUpperPreallocated(kv.key_ptr.*, kv.value_ptr.*);
        }
        staged.deinit(self.allocator);
        self.clock += 1;
        self.last_delete_clock = self.clock;
    }
};
