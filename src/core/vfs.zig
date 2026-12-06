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
    /// Overlay clock snapshot at last confirmed hydration or flush (detects even net-zero deletions!).
    hydrated_clock: u64 = 1,
};

pub const MountedStore = struct {
    manager: []u8,
    overlay: RepoOverlay,
};

pub const WalSyncHook = struct {
    ctx: *anyopaque,
    syncRepoFn: *const fn (ctx: *anyopaque, mounted: *const MountedRepo) FsError!void,

    pub fn syncRepo(self: WalSyncHook, mounted: *const MountedRepo) FsError!void {
        return self.syncRepoFn(self.ctx, mounted);
    }
};

pub const Vfs = struct {
    publication_frozen: bool = false,
    allocator: std.mem.Allocator,
    blob_source: BlobSource,
    loader: RepoLoader,
    spill_store: ?overlay_mod.SpillStore = null,
    spill_threshold: usize = 4096,
    wal_hook: ?WalSyncHook = null,
    /// Optional local owner UID for NFSv3 AUTH_SYS caller authorization (prevents cross-user loopback access).
    expected_uid: ?u32 = null,
    /// Boot-unique instance ID (embedded in NFS filehandles & fsmonitor tokens so
    /// stale handles/tokens across daemon restarts or rebinds are cleanly rejected).
    instance_id: u64 = 1,
    repos: std.StringHashMapUnmanaged(*MountedRepo),
    stores: std.StringHashMapUnmanaged(*MountedStore),
    /// Active path -> inode mapping. Unlink/rmdir/rename detaches the old path->ino entry
    /// so recreating a file at the same path mints a FRESH inode; stale handles never alias
    /// a newly created replacement file!
    path_to_ino: std.StringHashMapUnmanaged(u64),
    ino_to_path: std.AutoHashMapUnmanaged(u64, []const u8),
    /// RFC 1813 CREATE EXCLUSIVE createverf3 tracker (owned path -> 8-byte verifier).
    exclusive_verfs: std.StringHashMapUnmanaged(u64),
    next_ino: u64,

    pub fn init(allocator: std.mem.Allocator, blob_source: BlobSource, loader: RepoLoader) FsError!Vfs {
        var self = Vfs{
            .allocator = allocator,
            .blob_source = blob_source,
            .loader = loader,
            .spill_store = null,
            .spill_threshold = 4096,
            .wal_hook = null,
            .expected_uid = null,
            .instance_id = 1,
            .repos = .{},
            .stores = .{},
            .path_to_ino = .{},
            .ino_to_path = .{},
            .exclusive_verfs = .{},
            .next_ino = 2,
        };
        const root_str = try allocator.dupe(u8, "");
        errdefer allocator.free(root_str);
        try self.path_to_ino.ensureUnusedCapacity(allocator, 1);
        try self.ino_to_path.ensureUnusedCapacity(allocator, 1);
        self.path_to_ino.putAssumeCapacity(root_str, 1);
        self.ino_to_path.putAssumeCapacity(1, root_str);
        return self;
    }

    pub fn setWalHook(self: *Vfs, hook: WalSyncHook) void {
        self.wal_hook = hook;
    }

    /// Durably checkpoint the repo containing `vpath` to local WAL2 storage.
    /// Fail-closed: returns `error.BlobUnavailable` if no durable WAL hook is configured or path fails to resolve!
    pub fn syncPathDurably(self: *Vfs, vpath: []const u8) FsError!void {
        const hook = self.wal_hook orelse return error.BlobUnavailable;
        const res = try self.resolve(vpath, false);
        switch (res) {
            .repo_path => |rp| try hook.syncRepo(rp.mounted),
            else => return error.AccessDenied,
        }
    }

    pub fn recordExclusiveCreateVerf(self: *Vfs, vpath: []const u8, verf: u64) FsError!void {
        if (self.exclusive_verfs.getPtr(vpath)) |slot| {
            slot.* = verf;
            return;
        }
        const key = try self.allocator.dupe(u8, vpath);
        errdefer self.allocator.free(key);
        try self.exclusive_verfs.put(self.allocator, key, verf);
    }

    pub fn checkExclusiveCreateVerf(self: *const Vfs, vpath: []const u8, verf: u64) bool {
        const existing = self.exclusive_verfs.get(vpath) orelse return false;
        return existing == verf;
    }

    pub fn clearExclusiveCreateVerf(self: *Vfs, vpath: []const u8) void {
        if (self.exclusive_verfs.fetchRemove(vpath)) |kv| {
            self.allocator.free(kv.key);
        }
    }

    /// Invalidate EVERY non-root inode & bump `instance_id` on sandbox rebind so no open
    /// FUSE descriptor or NFS filehandle from Sandbox A can ever read or write Sandbox B!
    pub fn clearInodesExceptRoot(self: *Vfs) void {
        var pit = self.path_to_ino.iterator();
        while (pit.next()) |kv| {
            if (kv.value_ptr.* != 1) self.allocator.free(kv.key_ptr.*);
        }
        const root_str = self.ino_to_path.get(1);
        self.path_to_ino.clearRetainingCapacity();
        self.ino_to_path.clearRetainingCapacity();
        if (root_str) |rs| {
            self.path_to_ino.putAssumeCapacity(rs, 1);
            self.ino_to_path.putAssumeCapacity(1, rs);
        }
        var vit = self.exclusive_verfs.iterator();
        while (vit.next()) |kv| self.allocator.free(kv.key_ptr.*);
        self.exclusive_verfs.clearRetainingCapacity();
        self.instance_id +%= 1;
        if (self.instance_id == 0) self.instance_id = 1;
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
        if (self.publication_frozen) return false;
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
        var vit = self.exclusive_verfs.iterator();
        while (vit.next()) |kv| self.allocator.free(kv.key_ptr.*);
        self.exclusive_verfs.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn internInode(self: *Vfs, vpath: []const u8) FsError!u64 {
        if (self.path_to_ino.get(vpath)) |ino| return ino;
        try self.path_to_ino.ensureUnusedCapacity(self.allocator, 1);
        try self.ino_to_path.ensureUnusedCapacity(self.allocator, 1);
        const owned = try self.allocator.dupe(u8, vpath);
        const ino = self.next_ino;
        self.next_ino += 1;
        self.path_to_ino.putAssumeCapacity(owned, ino);
        self.ino_to_path.putAssumeCapacity(ino, owned);
        return ino;
    }

    /// Detach an unlinked or replaced path from the inode table so its old inode becomes
    /// stale (`pathForInode` returns null) and any new file created at `vpath` receives a
    /// fresh inode number — preventing stale handles from silently accessing replacement files!
    pub fn invalidatePathInode(self: *Vfs, vpath: []const u8) void {
        // Clear exclusive verifier BEFORE freeing `kv.key` (since `vpath` may borrow `kv.key`!).
        self.clearExclusiveCreateVerf(vpath);
        if (self.path_to_ino.fetchRemove(vpath)) |kv| {
            _ = self.ino_to_path.remove(kv.value);
            self.allocator.free(kv.key);
        }
    }

    /// Move an inode's bound path on rename (and invalidate any replaced destination inode).
    fn rebindPathInodeOnRename(self: *Vfs, old_vpath: []const u8, new_vpath: []const u8) void {
        // Invalidate any previous occupant at destination (old dst handles become stale!)
        self.invalidatePathInode(new_vpath);
        // Move source inode -> new_vpath if it was interned
        if (self.path_to_ino.fetchRemove(old_vpath)) |kv| {
            const ino = kv.value;
            const new_owned = self.allocator.dupe(u8, new_vpath) catch {
                _ = self.ino_to_path.remove(ino);
                self.allocator.free(kv.key);
                return;
            };
            self.path_to_ino.put(self.allocator, new_owned, ino) catch {
                _ = self.ino_to_path.remove(ino);
                self.allocator.free(new_owned);
                self.allocator.free(kv.key);
                return;
            };
            self.ino_to_path.put(self.allocator, ino, new_owned) catch {};
            self.allocator.free(kv.key);
        }
        // Also invalidate any cached descendant paths under old_vpath (directory rename)
        var stale_keys: std.ArrayListUnmanaged([]const u8) = .empty;
        defer stale_keys.deinit(self.allocator);
        var it = self.path_to_ino.iterator();
        while (it.next()) |entry| {
            const p = entry.key_ptr.*;
            if (p.len > old_vpath.len and std.mem.startsWith(u8, p, old_vpath) and p[old_vpath.len] == '/') {
                stale_keys.append(self.allocator, p) catch break;
            }
        }
        for (stale_keys.items) |k| self.invalidatePathInode(k);
    }

    pub fn pathForInode(self: *const Vfs, ino: u64) ?[]const u8 {
        return self.ino_to_path.get(ino);
    }

    pub fn ensureRepoMounted(self: *Vfs, org: []const u8, repo: []const u8) FsError!*MountedRepo {
        const key = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ org, repo });
        if (self.repos.get(key)) |existing| {
            self.allocator.free(key);
            return existing;
        }
        errdefer self.allocator.free(key);
        if (self.publication_frozen) return error.AccessDenied;
        var loaded = try self.loader.loadRepo(self.allocator, org, repo);
        errdefer {
            loaded.manifest.deinit();
            self.allocator.free(loaded.ref_name);
            self.allocator.free(loaded.base_commit_id);
        }
        const org_copy = try self.allocator.dupe(u8, org);
        errdefer self.allocator.free(org_copy);
        const name_copy = try self.allocator.dupe(u8, repo);
        errdefer self.allocator.free(name_copy);
        const mounted = try self.allocator.create(MountedRepo);
        errdefer self.allocator.destroy(mounted);
        try self.repos.ensureUnusedCapacity(self.allocator, 1);

        mounted.* = .{
            .repo_id = key,
            .org = org_copy,
            .name = name_copy,
            .ref_name = loaded.ref_name,
            .base_commit_id = loaded.base_commit_id,
            .overlay = RepoOverlay.init(self.allocator, loaded.manifest, loaded.writable, self.blob_source),
        };
        if (self.spill_store) |sp| mounted.overlay.setSpillStore(sp, self.spill_threshold);
        self.repos.putAssumeCapacity(mounted.repo_id, mounted);
        return mounted;
    }

    pub fn ensureStoreMounted(self: *Vfs, manager: []const u8) FsError!*MountedStore {
        if (self.stores.get(manager)) |existing| return existing;
        if (self.publication_frozen) return error.AccessDenied;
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
        for (raw_path) |ch| {
            if (ch == 0) return error.InvalidPath;
        }
        const clean = std.mem.trim(u8, raw_path, "/");
        if (clean.len == 0) return .root;

        var it = std.mem.splitScalar(u8, clean, '/');
        const first = it.next().?;
        const second = it.next();
        const rest = it.rest();

        if (std.mem.eql(u8, first, ".stores")) {
            if (second == null) return .stores_root;
            const mgr = second.?;
            if (!manifest_mod.isSafeIdentifier(mgr)) return error.InvalidPath;
            const st = if (auto_mount)
                try self.ensureStoreMounted(mgr)
            else
                (self.stores.get(mgr) orelse return error.NotFound);
            return .{ .store_path = .{ .store = st, .rel = rest } };
        }

        if (!manifest_mod.isSafeIdentifier(first)) return error.InvalidPath;

        if (second == null) {
            return .{ .org_dir = first };
        }

        const repo = second.?;
        if (!manifest_mod.isSafeIdentifier(repo)) return error.InvalidPath;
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
                var filled: usize = 0;
                errdefer {
                    for (out[0..filled]) |e| allocator.free(e.name);
                    allocator.free(out);
                }
                out[0] = .{ .name = try allocator.dupe(u8, ".stores"), .kind = .dir, .mode = 0o040755, .size = 0 };
                filled = 1;
                var oit = orgs.keyIterator();
                while (oit.next()) |k| {
                    out[filled] = .{ .name = try allocator.dupe(u8, k.*), .kind = .dir, .mode = 0o040755, .size = 0 };
                    filled += 1;
                }
                return out;
            },
            .stores_root => {
                const out = try allocator.alloc(DirEntry, 2);
                var filled: usize = 0;
                errdefer {
                    for (out[0..filled]) |e| allocator.free(e.name);
                    allocator.free(out);
                }
                out[0] = .{ .name = try allocator.dupe(u8, "bun"), .kind = .dir, .mode = 0o040755, .size = 0 };
                filled = 1;
                out[1] = .{ .name = try allocator.dupe(u8, "pnpm"), .kind = .dir, .mode = 0o040755, .size = 0 };
                filled = 2;
                return out;
            },
            .org_dir => |org| {
                var list: std.ArrayListUnmanaged(DirEntry) = .empty;
                errdefer {
                    for (list.items) |e| allocator.free(e.name);
                    list.deinit(allocator);
                }
                var rit = self.repos.iterator();
                while (rit.next()) |kv| {
                    const m = kv.value_ptr.*;
                    if (std.mem.eql(u8, m.org, org)) {
                        const owned_name = try allocator.dupe(u8, m.name);
                        errdefer allocator.free(owned_name);
                        try list.append(allocator, .{
                            .name = owned_name,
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
            .repo_path => |rp| {
                try rp.mounted.overlay.unlink(rp.rel);
                self.invalidatePathInode(vpath);
            },
            else => return error.AccessDenied,
        }
    }

    pub fn rmdir(self: *Vfs, vpath: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| {
                try rp.mounted.overlay.rmdir(rp.rel);
                self.invalidatePathInode(vpath);
            },
            else => return error.AccessDenied,
        }
    }

    pub fn rename(self: *Vfs, old_vpath: []const u8, new_vpath: []const u8) FsError!void {
        return self.renameWithFlags(old_vpath, new_vpath, 0);
    }

    pub fn renameWithFlags(self: *Vfs, old_vpath: []const u8, new_vpath: []const u8, flags: u32) FsError!void {
        const src = try self.resolve(old_vpath, true);
        const dst = try self.resolve(new_vpath, true);
        switch (src) {
            .repo_path => |rp_src| switch (dst) {
                .repo_path => |rp_dst| {
                    if (rp_src.mounted != rp_dst.mounted) return error.CrossDevice;
                    try rp_src.mounted.overlay.renameWithFlags(rp_src.rel, rp_dst.rel, flags);
                    if ((flags & overlay_mod.RENAME_EXCHANGE) != 0) {
                        self.invalidatePathInode(old_vpath);
                        self.invalidatePathInode(new_vpath);
                    } else {
                        self.rebindPathInodeOnRename(old_vpath, new_vpath);
                    }
                },
                else => return error.CrossDevice,
            },
            else => return error.AccessDenied,
        }
    }
};
