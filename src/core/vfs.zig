//! Unified `/s/` Virtual Monorepo Router + Stable 64-bit Inode Table.
//!
//! Exposes:
//!   /s/                      (non-enumerable globally: lists only mounted orgs + `.stores`)
//!   /s/<org>/<repo>/...      (automounted lazily on first lookup via injected RepoLoader)
//!   /s/.stores/pnpm/...      (lazy read-only Smithers pnpm package store from Layer 1)
//!   /s/.stores/bun/...       (lazy read-only Smithers bun package store from Layer 1)

const std = @import("std");
const manifest_mod = @import("manifest.zig");
const overlay_mod = @import("overlay.zig");

pub const Manifest = manifest_mod.Manifest;
pub const EntryKind = manifest_mod.EntryKind;
pub const RepoOverlay = overlay_mod.RepoOverlay;
pub const BlobSource = overlay_mod.BlobSource;
pub const FsError = overlay_mod.FsError;
pub const Attr = overlay_mod.Attr;
pub const DirEntry = overlay_mod.DirEntry;

pub const LoadedRepo = struct {
    manifest: Manifest,
    base_commit_id: []u8,
    ref_name: []u8,
    writable: bool,
};

pub const RepoLoader = struct {
    ctx: *anyopaque,
    loadRepoFn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, org: []const u8, repo: []const u8) FsError!LoadedRepo,
    loadStoreFn: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, manager: []const u8) FsError!Manifest,

    pub fn loadRepo(self: RepoLoader, allocator: std.mem.Allocator, org: []const u8, repo: []const u8) FsError!LoadedRepo {
        return self.loadRepoFn(self.ctx, allocator, org, repo);
    }

    pub fn loadStore(self: RepoLoader, allocator: std.mem.Allocator, manager: []const u8) FsError!Manifest {
        return self.loadStoreFn(self.ctx, allocator, manager);
    }
};

pub const MountedRepo = struct {
    repo_id: []u8,
    org: []u8,
    name: []u8,
    ref_name: []u8,
    base_commit_id: []u8,
    overlay: RepoOverlay,
};

pub const MountedStore = struct {
    manager: []u8,
    overlay: RepoOverlay,
};

pub const Vfs = struct {
    allocator: std.mem.Allocator,
    blob_source: BlobSource,
    loader: RepoLoader,
    spill_store: ?overlay_mod.SpillStore = null,
    spill_threshold: usize = 4096,
    repos: std.StringHashMapUnmanaged(*MountedRepo),
    stores: std.StringHashMapUnmanaged(*MountedStore),
    /// Stable inode table: maps full virtual path ("" for `/s/`, "smithersai", "smithersai/demo",
    /// "smithersai/demo/src/app.ts", ".stores", ".stores/pnpm/...") <-> u64 inode (root = 1).
    path_to_ino: std.StringHashMapUnmanaged(u64),
    ino_to_path: std.AutoHashMapUnmanaged(u64, []const u8),
    next_ino: u64,

    pub fn init(allocator: std.mem.Allocator, blob_source: BlobSource, loader: RepoLoader) FsError!Vfs {
        var self = Vfs{
            .allocator = allocator,
            .blob_source = blob_source,
            .loader = loader,
            .spill_store = null,
            .spill_threshold = 4096,
            .repos = .{},
            .stores = .{},
            .path_to_ino = .{},
            .ino_to_path = .{},
            .next_ino = 2,
        };
        const root_str = try allocator.dupe(u8, "");
        try self.path_to_ino.put(allocator, root_str, 1);
        try self.ino_to_path.put(allocator, 1, root_str);
        return self;
    }

    pub fn setSpillStore(self: *Vfs, store: overlay_mod.SpillStore, threshold: usize) void {
        self.spill_store = store;
        self.spill_threshold = threshold;
        var it = self.repos.valueIterator();
        while (it.next()) |m| m.*.overlay.setSpillStore(store, threshold);
    }

    pub fn mutationClock(self: *Vfs, vpath: []const u8) u64 {
        const res = self.resolve(vpath, false) catch return 1;
        return switch (res) {
            .repo_path => |rp| rp.mounted.overlay.clock,
            else => 1,
        };
    }

    pub fn isPathWritable(self: *Vfs, vpath: []const u8) bool {
        const res = self.resolve(vpath, false) catch return false;
        return switch (res) {
            .repo_path => |rp| rp.mounted.overlay.writable or overlay_mod.isScratchPath(rp.rel),
            else => false,
        };
    }

    pub fn deinit(self: *Vfs) void {
        var rit = self.repos.iterator();
        while (rit.next()) |kv| {
            const m = kv.value_ptr.*;
            m.overlay.deinit();
            self.allocator.free(m.repo_id);
            self.allocator.free(m.org);
            self.allocator.free(m.name);
            self.allocator.free(m.ref_name);
            self.allocator.free(m.base_commit_id);
            self.allocator.destroy(m);
        }
        self.repos.deinit(self.allocator);

        var sit = self.stores.iterator();
        while (sit.next()) |kv| {
            const st = kv.value_ptr.*;
            st.overlay.deinit();
            self.allocator.free(st.manager);
            self.allocator.destroy(st);
        }
        self.stores.deinit(self.allocator);

        var pit = self.path_to_ino.iterator();
        while (pit.next()) |kv| self.allocator.free(kv.key_ptr.*);
        self.path_to_ino.deinit(self.allocator);
        self.ino_to_path.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn internInode(self: *Vfs, vpath: []const u8) FsError!u64 {
        if (self.path_to_ino.get(vpath)) |ino| return ino;
        const ino = self.next_ino;
        self.next_ino += 1;
        const owned = try self.allocator.dupe(u8, vpath);
        errdefer self.allocator.free(owned);
        try self.path_to_ino.put(self.allocator, owned, ino);
        try self.ino_to_path.put(self.allocator, ino, owned);
        return ino;
    }

    pub fn pathForInode(self: *const Vfs, ino: u64) ?[]const u8 {
        return self.ino_to_path.get(ino);
    }

    pub fn ensureRepoMounted(self: *Vfs, org: []const u8, repo: []const u8) FsError!*MountedRepo {
        const key = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ org, repo });
        errdefer self.allocator.free(key);
        if (self.repos.get(key)) |existing| {
            self.allocator.free(key);
            return existing;
        }
        const loaded = try self.loader.loadRepo(self.allocator, org, repo);
        const mounted = try self.allocator.create(MountedRepo);
        mounted.* = .{
            .repo_id = key,
            .org = try self.allocator.dupe(u8, org),
            .name = try self.allocator.dupe(u8, repo),
            .ref_name = loaded.ref_name,
            .base_commit_id = loaded.base_commit_id,
            .overlay = RepoOverlay.init(self.allocator, loaded.manifest, loaded.writable, self.blob_source),
        };
        if (self.spill_store) |sp| mounted.overlay.setSpillStore(sp, self.spill_threshold);
        try self.repos.put(self.allocator, mounted.repo_id, mounted);
        return mounted;
    }

    pub fn ensureStoreMounted(self: *Vfs, manager: []const u8) FsError!*MountedStore {
        if (self.stores.get(manager)) |existing| return existing;
        if (!std.mem.eql(u8, manager, "pnpm") and !std.mem.eql(u8, manager, "bun")) return error.NotFound;
        const manifest = try self.loader.loadStore(self.allocator, manager);
        const st = try self.allocator.create(MountedStore);
        st.* = .{
            .manager = try self.allocator.dupe(u8, manager),
            .overlay = RepoOverlay.init(self.allocator, manifest, false, self.blob_source),
        };
        try self.stores.put(self.allocator, st.manager, st);
        return st;
    }

    const ResolvedPath = union(enum) {
        root,
        stores_root,
        store_path: struct { store: *MountedStore, rel: []const u8 },
        org_dir: []const u8,
        repo_path: struct { mounted: *MountedRepo, rel: []const u8 },
    };

    fn resolve(self: *Vfs, raw_path: []const u8, auto_mount: bool) FsError!ResolvedPath {
        const clean = std.mem.trim(u8, raw_path, "/");
        if (clean.len == 0) return .root;

        var it = std.mem.splitScalar(u8, clean, '/');
        const first = it.next().?;
        const second = it.next();
        const rest = it.rest();

        if (std.mem.eql(u8, first, ".stores")) {
            if (second == null) return .stores_root;
            const mgr = second.?;
            const st = if (auto_mount)
                try self.ensureStoreMounted(mgr)
            else
                (self.stores.get(mgr) orelse return error.NotFound);
            return .{ .store_path = .{ .store = st, .rel = rest } };
        }

        if (second == null) {
            return .{ .org_dir = first };
        }

        const repo = second.?;
        const mounted = if (auto_mount)
            try self.ensureRepoMounted(first, repo)
        else blk: {
            const key = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ first, repo });
            defer self.allocator.free(key);
            break :blk self.repos.get(key) orelse return error.NotFound;
        };
        return .{ .repo_path = .{ .mounted = mounted, .rel = rest } };
    }

    pub fn getattr(self: *Vfs, vpath: []const u8) FsError!Attr {
        return switch (try self.resolve(vpath, true)) {
            .root, .stores_root, .org_dir => .{
                .kind = .dir,
                .mode = 0o040755,
                .size = 0,
                .sha256 = manifest_mod.zero_sha256,
                .from_overlay = false,
            },
            .store_path => |sp| sp.store.overlay.getattr(sp.rel),
            .repo_path => |rp| rp.mounted.overlay.getattr(rp.rel),
        };
    }

    pub fn readdir(self: *Vfs, allocator: std.mem.Allocator, vpath: []const u8) FsError![]DirEntry {
        switch (try self.resolve(vpath, true)) {
            .root => {
                // Non-enumerable globally: list only mounted orgs + `.stores`.
                var orgs: std.StringHashMapUnmanaged(void) = .{};
                defer orgs.deinit(allocator);
                var rit = self.repos.iterator();
                while (rit.next()) |kv| {
                    try orgs.put(allocator, kv.value_ptr.*.org, {});
                }
                const out = try allocator.alloc(DirEntry, orgs.count() + 1);
                out[0] = .{ .name = try allocator.dupe(u8, ".stores"), .kind = .dir, .mode = 0o040755, .size = 0 };
                var i: usize = 1;
                var oit = orgs.keyIterator();
                while (oit.next()) |k| {
                    out[i] = .{ .name = try allocator.dupe(u8, k.*), .kind = .dir, .mode = 0o040755, .size = 0 };
                    i += 1;
                }
                return out;
            },
            .stores_root => {
                const out = try allocator.alloc(DirEntry, 2);
                out[0] = .{ .name = try allocator.dupe(u8, "bun"), .kind = .dir, .mode = 0o040755, .size = 0 };
                out[1] = .{ .name = try allocator.dupe(u8, "pnpm"), .kind = .dir, .mode = 0o040755, .size = 0 };
                return out;
            },
            .org_dir => |org| {
                var list: std.ArrayListUnmanaged(DirEntry) = .empty;
                errdefer list.deinit(allocator);
                var rit = self.repos.iterator();
                while (rit.next()) |kv| {
                    const m = kv.value_ptr.*;
                    if (std.mem.eql(u8, m.org, org)) {
                        try list.append(allocator, .{
                            .name = try allocator.dupe(u8, m.name),
                            .kind = .dir,
                            .mode = 0o040755,
                            .size = 0,
                        });
                    }
                }
                return list.toOwnedSlice(allocator);
            },
            .store_path => |sp| return sp.store.overlay.readdir(allocator, sp.rel),
            .repo_path => |rp| return rp.mounted.overlay.readdir(allocator, rp.rel),
        }
    }

    pub fn readFile(self: *Vfs, allocator: std.mem.Allocator, vpath: []const u8) FsError![]u8 {
        return switch (try self.resolve(vpath, true)) {
            .root, .stores_root, .org_dir => error.IsDir,
            .store_path => |sp| sp.store.overlay.readFile(allocator, sp.rel),
            .repo_path => |rp| rp.mounted.overlay.readFile(allocator, rp.rel),
        };
    }

    pub fn readLink(self: *Vfs, allocator: std.mem.Allocator, vpath: []const u8) FsError![]u8 {
        return switch (try self.resolve(vpath, true)) {
            .root, .stores_root, .org_dir => error.InvalidPath,
            .store_path => |sp| sp.store.overlay.readLink(allocator, sp.rel),
            .repo_path => |rp| rp.mounted.overlay.readLink(allocator, rp.rel),
        };
    }

    pub fn createFile(self: *Vfs, vpath: []const u8, mode: u32, bytes: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.createFile(rp.rel, mode, bytes),
            else => return error.AccessDenied,
        }
    }

    pub fn writeAt(self: *Vfs, vpath: []const u8, offset: u64, bytes: []const u8) FsError!usize {
        return switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| rp.mounted.overlay.writeAt(rp.rel, offset, bytes),
            else => error.AccessDenied,
        };
    }

    pub fn truncate(self: *Vfs, vpath: []const u8, size: u64) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.truncate(rp.rel, size),
            else => return error.AccessDenied,
        }
    }

    pub fn chmod(self: *Vfs, vpath: []const u8, mode: u32) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.chmod(rp.rel, mode),
            else => return error.AccessDenied,
        }
    }

    pub fn mkdir(self: *Vfs, vpath: []const u8, mode: u32) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.mkdir(rp.rel, mode),
            else => return error.AccessDenied,
        }
    }

    pub fn symlink(self: *Vfs, vpath: []const u8, target: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.symlink(rp.rel, target),
            else => return error.AccessDenied,
        }
    }

    pub fn unlink(self: *Vfs, vpath: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.unlink(rp.rel),
            else => return error.AccessDenied,
        }
    }

    pub fn rmdir(self: *Vfs, vpath: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.rmdir(rp.rel),
            else => return error.AccessDenied,
        }
    }

    pub fn rename(self: *Vfs, old_vpath: []const u8, new_vpath: []const u8) FsError!void {
        const src = try self.resolve(old_vpath, true);
        const dst = try self.resolve(new_vpath, true);
        switch (src) {
            .repo_path => |rp_src| switch (dst) {
                .repo_path => |rp_dst| {
                    if (rp_src.mounted != rp_dst.mounted) return error.AccessDenied;
                    try rp_src.mounted.overlay.rename(rp_src.rel, rp_dst.rel);
                },
                else => return error.AccessDenied,
            },
            else => return error.AccessDenied,
        }
    }
};
