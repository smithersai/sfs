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
const copy_mod = @import("copy.zig");
const journal_mod = @import("journal.zig");

pub const Manifest = manifest_mod.Manifest;
pub const EntryKind = manifest_mod.EntryKind;
pub const RepoOverlay = overlay_mod.RepoOverlay;
pub const BlobSource = overlay_mod.BlobSource;
pub const BlobSink = overlay_mod.BlobSink;
pub const FsError = overlay_mod.FsError;
pub const Attr = overlay_mod.Attr;
pub const DirEntry = overlay_mod.DirEntry;
pub const ObservationJournal = journal_mod.ObservationJournal;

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

/// Isolated Copy-on-Write workspace view mounted under `/.views/<view_id>/...`.
/// Each view owns an immutable lower `Manifest` snapshot, a private upper overlay,
/// an independent `instance_id` salt, a per-lease verification challenge, and an
/// optional shadow `ObservationJournal`.
pub const MountedView = struct {
    view_id: []u8,
    parent_view_id: ?[]u8 = null,
    base_digest: [32]u8,
    instance_id: u64,
    challenge: [16]u8 = @splat(0),
    ephemeral: bool = true,
    observed: bool = false,
    sealed: bool = false,
    overlay: RepoOverlay,
    journal: ?ObservationJournal = null,
    copy_state: ?copy_mod.State = null,

    /// Only net changes from this copy's creation point, including all paths.
    /// The lifetime and release contract is the same as Copy.changes.
    pub fn changes(self: *const MountedView, allocator: std.mem.Allocator) FsError![]overlay_mod.DirtyDelta {
        return self.changesBounded(allocator, std.math.maxInt(usize));
    }

    pub fn changesBounded(self: *const MountedView, allocator: std.mem.Allocator, max_bytes: usize) FsError![]overlay_mod.DirtyDelta {
        const state = if (self.copy_state) |*s| s else return error.InvalidArgument;
        return state.changes(&self.overlay, allocator, max_bytes);
    }

    fn destroy(self: *MountedView, allocator: std.mem.Allocator) void {
        if (self.journal) |*j| j.deinit();
        if (self.copy_state) |*s| s.deinit(&self.overlay) else self.overlay.deinit();
        if (self.parent_view_id) |pid| allocator.free(pid);
        allocator.free(self.view_id);
        allocator.destroy(self);
    }
};

pub const ViewOptions = struct {
    writable: bool = true,
    ephemeral: bool = true,
    observed: bool = false,
    challenge: [16]u8 = @splat(0),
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
    blob_sink: ?BlobSink = null,
    loader: RepoLoader,
    spill_store: ?overlay_mod.SpillStore = null,
    spill_threshold: usize = 4096,
    wal_hook: ?WalSyncHook = null,
    /// Optional local owner UID for NFSv3 AUTH_SYS caller authorization (prevents cross-user loopback access).
    expected_uid: ?u32 = null,
    /// Boot-unique instance ID (embedded in fsmonitor tokens and NFS verifiers so stale ones
    /// across daemon restarts or rebinds are cleanly rejected). Public: the control plane prints it.
    instance_id: u64 = 1,
    /// Part of every NFS file handle. Secret and random in each run, so that a handle can only come
    /// from MOUNT, and one from an earlier run is stale.
    handle_key: u64 = 1,
    next_view_instance: u64 = 1,
    repos: std.StringHashMapUnmanaged(*MountedRepo),
    stores: std.StringHashMapUnmanaged(*MountedStore),
    views: std.StringHashMapUnmanaged(*MountedView) = .{},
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
            .next_view_instance = 1,
            .repos = .{},
            .stores = .{},
            .views = .{},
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

    pub fn setBlobSink(self: *Vfs, sink: BlobSink) void {
        self.blob_sink = sink;
    }

    pub fn setWalHook(self: *Vfs, hook: WalSyncHook) void {
        self.wal_hook = hook;
    }

    /// Durably checkpoint the repo containing `vpath` to local WAL2 storage.
    /// Ephemeral views under `/.views/<id>` intentionally skip WAL2 `fsync`.
    /// Fail-closed for durable repos: returns `error.BlobUnavailable` if no durable WAL hook is configured!
    pub fn syncPathDurably(self: *Vfs, vpath: []const u8) FsError!void {
        const res = self.resolve(vpath, false) catch |err| {
            if (self.wal_hook == null) return error.BlobUnavailable;
            return err;
        };
        switch (res) {
            .view_path => |vp| {
                if (vp.view.ephemeral) return;
                return error.BlobUnavailable;
            },
            .repo_path => |rp| {
                const hook = self.wal_hook orelse return error.BlobUnavailable;
                try hook.syncRepo(rp.mounted);
            },
            else => {
                if (self.wal_hook == null) return error.BlobUnavailable;
                return error.AccessDenied;
            },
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

    /// Invalidate EVERY non-root inode & bump `instance_id` and `handle_key` on sandbox rebind so no open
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
        self.handle_key +%= 1;
    }

    pub fn setSpillStore(self: *Vfs, store: overlay_mod.SpillStore, threshold: usize) void {
        self.spill_store = store;
        self.spill_threshold = threshold;
        var it = self.repos.valueIterator();
        while (it.next()) |m| m.*.overlay.setSpillStore(store, threshold);
        var vit = self.views.valueIterator();
        while (vit.next()) |v| {
            // Copies keep a stable shared slot namespace for their lifetime.
            if (v.*.copy_state == null) v.*.overlay.setSpillStore(store, threshold);
        }
    }

    pub fn mutationClock(self: *Vfs, vpath: []const u8) u64 {
        const res = self.resolve(vpath, false) catch return 1;
        return switch (res) {
            .repo_path => |rp| rp.mounted.overlay.clock,
            .view_path => |vp| vp.view.overlay.clock,
            else => 1,
        };
    }

    pub fn isPathWritable(self: *Vfs, vpath: []const u8) bool {
        if (self.publication_frozen) return false;
        const res = self.resolve(vpath, false) catch return false;
        return switch (res) {
            .repo_path => |rp| rp.mounted.overlay.writable or overlay_mod.isScratchPath(rp.rel),
            .view_path => |vp| !vp.view.sealed and (vp.view.overlay.writable or overlay_mod.isScratchPath(vp.rel)),
            else => false,
        };
    }

    fn allocViewInstanceId(self: *Vfs) u64 {
        self.next_view_instance +%= 1;
        if (self.next_view_instance == 0) self.next_view_instance = 1;
        return (self.instance_id ^ (self.next_view_instance *% 0x9e3779b97f4a7c15)) | 1;
    }

    /// Create an isolated CoW view mounted at `/.views/<view_id>` over an immutable `Manifest`.
    pub fn createView(
        self: *Vfs,
        view_id: []const u8,
        base_manifest: Manifest,
        base_digest: [32]u8,
        parent_view_id: ?[]const u8,
        opts: ViewOptions,
    ) FsError!*MountedView {
        var owned_manifest = base_manifest;
        errdefer owned_manifest.deinit();

        var overlay = RepoOverlay.init(self.allocator, owned_manifest, opts.writable, self.blob_source);
        if (self.spill_store) |sp| overlay.setSpillStore(sp, self.spill_threshold);
        return self.attachView(view_id, base_digest, parent_view_id, opts, overlay, null);
    }

    /// Takes ownership of the overlay and optional copy state on success.
    fn attachView(
        self: *Vfs,
        view_id: []const u8,
        base_digest: [32]u8,
        parent_view_id: ?[]const u8,
        opts: ViewOptions,
        overlay: RepoOverlay,
        copy_state: ?copy_mod.State,
    ) FsError!*MountedView {
        if (!manifest_mod.isSafeIdentifier(view_id)) return error.InvalidPath;
        if (self.views.contains(view_id)) return error.AlreadyExists;

        const id_copy = try self.allocator.dupe(u8, view_id);
        errdefer self.allocator.free(id_copy);
        const parent_copy: ?[]u8 = if (parent_view_id) |pid| try self.allocator.dupe(u8, pid) else null;
        errdefer if (parent_copy) |pc| self.allocator.free(pc);

        const view = try self.allocator.create(MountedView);
        errdefer self.allocator.destroy(view);
        try self.views.ensureUnusedCapacity(self.allocator, 1);

        view.* = .{
            .view_id = id_copy,
            .parent_view_id = parent_copy,
            .base_digest = base_digest,
            .instance_id = self.allocViewInstanceId(),
            .challenge = opts.challenge,
            .ephemeral = opts.ephemeral,
            .observed = opts.observed,
            .sealed = false,
            .overlay = overlay,
            .copy_state = copy_state,
            .journal = if (opts.observed) ObservationJournal.init(self.allocator) else null,
        };
        self.views.putAssumeCapacity(view.view_id, view);
        return view;
    }

    /// Consumes the pinned manifest even on error. Copy views share their
    /// root's SFS1 source digest. Each fork has its own changes baseline.
    pub fn createCopy(
        self: *Vfs,
        view_id: []const u8,
        base: Manifest,
        options: copy_mod.Options,
    ) FsError!*MountedView {
        var opts = options;
        if (opts.spill_store == null) {
            opts.spill_store = self.spill_store;
            opts.spill_threshold = self.spill_threshold;
        }
        var copy = try copy_mod.Copy.init(self.allocator, base, self.blob_source, opts);
        errdefer copy.deinit();
        const bytes = try manifest_mod.encode(self.allocator, base.entries);
        defer self.allocator.free(bytes);
        return self.attachView(view_id, overlay_mod.computeSha256(bytes), null, .{}, copy.fs, copy.state);
    }

    pub fn forkCopy(self: *Vfs, parent_view_id: []const u8, child_view_id: []const u8) FsError!*MountedView {
        const parent = self.views.get(parent_view_id) orelse return error.NotFound;
        const state = if (parent.copy_state) |*s| s else return error.InvalidArgument;
        var child = try state.fork(&parent.overlay);
        errdefer child.deinit();
        return self.attachView(child_view_id, parent.base_digest, parent_view_id, .{}, child.fs, child.state);
    }

    /// Fork an existing view into an isolated child view whose lower is a frozen immutable snapshot
    /// of the parent's current live state. Subsequent parent writes are never visible to the child.
    pub fn forkView(
        self: *Vfs,
        parent_view_id: []const u8,
        child_view_id: []const u8,
        include_dirty: bool,
        include_scratch: bool,
        opts: ViewOptions,
    ) FsError!*MountedView {
        const parent = self.views.get(parent_view_id) orelse return error.NotFound;
        const manifest_bytes = try parent.overlay.snapshotManifestBytes(
            self.allocator,
            include_dirty,
            include_scratch,
            self.blob_sink,
        );
        defer self.allocator.free(manifest_bytes);
        const base_digest = overlay_mod.computeSha256(manifest_bytes);
        const manifest = Manifest.decode(self.allocator, manifest_bytes) catch return error.CorruptData;
        return self.createView(child_view_id, manifest, base_digest, parent_view_id, opts);
    }

    /// Fork a mounted Hub repository (`/s/<org>/<repo>`) into an isolated private view `/.views/<child_view_id>`.
    /// Used by Cloud Forks (`AgentCi`) to run CI against an immutable snapshot without mutating the fork.
    pub fn forkRepoToView(
        self: *Vfs,
        org: []const u8,
        repo: []const u8,
        child_view_id: []const u8,
        include_dirty: bool,
        include_scratch: bool,
        opts: ViewOptions,
    ) FsError!*MountedView {
        const mounted = try self.ensureRepoMounted(org, repo);
        const manifest_bytes = try mounted.overlay.snapshotManifestBytes(
            self.allocator,
            include_dirty,
            include_scratch,
            self.blob_sink,
        );
        defer self.allocator.free(manifest_bytes);
        const base_digest = overlay_mod.computeSha256(manifest_bytes);
        const manifest = Manifest.decode(self.allocator, manifest_bytes) catch return error.CorruptData;
        return self.createView(child_view_id, manifest, base_digest, mounted.repo_id, opts);
    }

    pub fn getView(self: *const Vfs, view_id: []const u8) ?*MountedView {
        return self.views.get(view_id);
    }

    /// Freeze writes on a view and seal its shadow observation journal (if present).
    pub fn sealView(self: *Vfs, view_id: []const u8) FsError!?journal_mod.SealSummary {
        const view = self.views.get(view_id) orelse return error.NotFound;
        view.sealed = true;
        view.overlay.setWritable(false);
        if (view.journal) |*j| {
            return j.seal(view.view_id, view.instance_id, view.base_digest);
        }
        return null;
    }

    /// Invalidate all inodes under `/.views/<view_id>` and discard the view's upper & spill storage.
    pub fn discardView(self: *Vfs, view_id: []const u8) FsError!void {
        const kv = self.views.fetchRemove(view_id) orelse return error.NotFound;
        const view = kv.value;
        const prefix = std.fmt.allocPrint(self.allocator, ".views/{s}", .{view_id}) catch null;
        if (prefix) |p| {
            defer self.allocator.free(p);
            self.invalidatePathInode(p);
            var stale: std.ArrayListUnmanaged([]const u8) = .empty;
            defer stale.deinit(self.allocator);
            var it = self.path_to_ino.iterator();
            while (it.next()) |entry| {
                const ep = entry.key_ptr.*;
                if (ep.len > p.len and std.mem.startsWith(u8, ep, p) and ep[p.len] == '/') {
                    stale.append(self.allocator, ep) catch break;
                }
            }
            for (stale.items) |k| self.invalidatePathInode(k);
        }
        view.destroy(self.allocator);
    }

    fn recordViewPreimage(self: *Vfs, view: *MountedView, rel: []const u8) void {
        if (view.journal) |*j| {
            var pre = view.overlay.preimageOf(self.allocator, rel);
            defer pre.deinit(self.allocator);
            if (!pre.exists) {
                j.record(.mutation_preimage, rel, null, 0, 0, manifest_mod.zero_sha256, "missing");
            } else if (pre.kind == .symlink) {
                j.record(.mutation_preimage, rel, .symlink, pre.mode, pre.size, manifest_mod.zero_sha256, pre.target orelse "");
            } else {
                j.record(.mutation_preimage, rel, pre.kind, pre.mode, pre.size, pre.sha256, "exists");
            }
        }
    }

    /// Record an explicit OPEN reply boundary into an observed view's shadow journal.
    pub fn recordOpen(self: *Vfs, vpath: []const u8, is_write: bool) void {
        const res = self.resolve(vpath, false) catch return;
        switch (res) {
            .view_path => |vp| {
                if (vp.view.journal) |*j| {
                    if (vp.view.overlay.getattr(vp.rel)) |attr| {
                        j.record(
                            .open_read,
                            vp.rel,
                            attr.kind,
                            attr.mode,
                            attr.size,
                            attr.sha256,
                            if (is_write) "rw" else "ro",
                        );
                    } else |_| {
                        j.record(.lookup_missing, vp.rel, null, 0, 0, manifest_mod.zero_sha256, "ENOENT");
                    }
                }
            },
            else => {},
        }
    }

    /// Record an explicit ACCESS probe into an observed view's shadow journal.
    pub fn recordAccess(self: *Vfs, vpath: []const u8, mask: u32) void {
        const res = self.resolve(vpath, false) catch return;
        switch (res) {
            .view_path => |vp| {
                if (vp.view.journal) |*j| {
                    var mbuf: [16]u8 = undefined;
                    const mstr = std.fmt.bufPrint(&mbuf, "mask={d}", .{mask}) catch "mask";
                    if (vp.view.overlay.getattr(vp.rel)) |attr| {
                        j.record(.access, vp.rel, attr.kind, attr.mode, attr.size, attr.sha256, mstr);
                    } else |_| {
                        j.record(.lookup_missing, vp.rel, null, 0, 0, manifest_mod.zero_sha256, "ENOENT");
                    }
                }
            },
            else => {},
        }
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

        var view_it = self.views.iterator();
        while (view_it.next()) |kv| kv.value_ptr.*.destroy(self.allocator);
        self.views.deinit(self.allocator);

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
        views_root,
        store_path: struct { store: *MountedStore, rel: []const u8 },
        view_path: struct { view: *MountedView, rel: []const u8 },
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

        if (std.mem.eql(u8, first, ".views")) {
            if (second == null) return .views_root;
            const vid = second.?;
            if (!manifest_mod.isSafeIdentifier(vid)) return error.InvalidPath;
            const view = self.views.get(vid) orelse return error.NotFound;
            return .{ .view_path = .{ .view = view, .rel = rest } };
        }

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
            .root, .stores_root, .views_root, .org_dir => .{
                .kind = .dir,
                .mode = 0o040755,
                .size = 0,
                .sha256 = manifest_mod.zero_sha256,
                .from_overlay = false,
            },
            .store_path => |sp| sp.store.overlay.getattr(sp.rel),
            .repo_path => |rp| rp.mounted.overlay.getattr(rp.rel),
            .view_path => |vp| blk: {
                if (vp.view.overlay.getattr(vp.rel)) |attr| {
                    if (vp.view.journal) |*j| {
                        j.record(.getattr_found, vp.rel, attr.kind, attr.mode, attr.size, attr.sha256, "");
                    }
                    break :blk attr;
                } else |err| {
                    if (vp.view.journal) |*j| {
                        j.record(.getattr_missing, vp.rel, null, 0, 0, manifest_mod.zero_sha256, @errorName(err));
                    }
                    return err;
                }
            },
        };
    }

    pub fn readdir(self: *Vfs, allocator: std.mem.Allocator, vpath: []const u8) FsError![]DirEntry {
        switch (try self.resolve(vpath, true)) {
            .root => {
                // Non-enumerable globally: list only mounted orgs + `.stores`.
                // `/v` stays non-enumerable for sibling isolation.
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
            .views_root => {
                // Non-enumerable: siblings must address their own view ID explicitly.
                return try allocator.alloc(DirEntry, 0);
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
            .view_path => |vp| {
                const entries = vp.view.overlay.readdir(allocator, vp.rel) catch |err| {
                    if (vp.view.journal) |*j| {
                        j.record(.lookup_missing, vp.rel, null, 0, 0, manifest_mod.zero_sha256, @errorName(err));
                    }
                    return err;
                };
                if (vp.view.journal) |*j| {
                    var h = std.crypto.hash.sha2.Sha256.init(.{});
                    for (entries) |e| {
                        const kb = [_]u8{@backingInt(e.kind)};
                        h.update(&kb);
                        h.update(e.name);
                        h.update("\x00");
                    }
                    var digest: [32]u8 = undefined;
                    h.final(&digest);
                    const hex = manifest_mod.sha256ToHex(digest);
                    j.record(.readdir, vp.rel, .dir, 0o040755, entries.len, digest, &hex);
                }
                return entries;
            },
        }
    }

    pub fn readFile(self: *Vfs, allocator: std.mem.Allocator, vpath: []const u8) FsError![]u8 {
        return switch (try self.resolve(vpath, true)) {
            .root, .stores_root, .views_root, .org_dir => error.IsDir,
            .store_path => |sp| sp.store.overlay.readFile(allocator, sp.rel),
            .repo_path => |rp| rp.mounted.overlay.readFile(allocator, rp.rel),
            .view_path => |vp| blk: {
                const bytes = vp.view.overlay.readFile(allocator, vp.rel) catch |err| {
                    if (vp.view.journal) |*j| {
                        j.record(.lookup_missing, vp.rel, null, 0, 0, manifest_mod.zero_sha256, @errorName(err));
                    }
                    return err;
                };
                if (vp.view.journal) |*j| {
                    const attr = vp.view.overlay.getattr(vp.rel) catch null;
                    const sha = if (attr) |a| a.sha256 else overlay_mod.computeSha256(bytes);
                    const mode = if (attr) |a| a.mode else 0o100644;
                    j.record(.read_data, vp.rel, .file, mode, bytes.len, sha, "");
                }
                break :blk bytes;
            },
        };
    }

    pub fn readLink(self: *Vfs, allocator: std.mem.Allocator, vpath: []const u8) FsError![]u8 {
        return switch (try self.resolve(vpath, true)) {
            .root, .stores_root, .views_root, .org_dir => error.InvalidPath,
            .store_path => |sp| sp.store.overlay.readLink(allocator, sp.rel),
            .repo_path => |rp| rp.mounted.overlay.readLink(allocator, rp.rel),
            .view_path => |vp| blk: {
                const target = vp.view.overlay.readLink(allocator, vp.rel) catch |err| {
                    if (vp.view.journal) |*j| {
                        j.record(.lookup_missing, vp.rel, null, 0, 0, manifest_mod.zero_sha256, @errorName(err));
                    }
                    return err;
                };
                if (vp.view.journal) |*j| {
                    j.record(.readlink, vp.rel, .symlink, 0o120777, target.len, manifest_mod.zero_sha256, target);
                }
                break :blk target;
            },
        };
    }

    pub fn createFile(self: *Vfs, vpath: []const u8, mode: u32, bytes: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.createFile(rp.rel, mode, bytes),
            .view_path => |vp| {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                try vp.view.overlay.createFile(vp.rel, mode, bytes);
            },
            else => return error.AccessDenied,
        }
    }

    pub fn writeAt(self: *Vfs, vpath: []const u8, offset: u64, bytes: []const u8) FsError!usize {
        return switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| rp.mounted.overlay.writeAt(rp.rel, offset, bytes),
            .view_path => |vp| blk: {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                break :blk try vp.view.overlay.writeAt(vp.rel, offset, bytes);
            },
            else => error.AccessDenied,
        };
    }

    pub fn truncate(self: *Vfs, vpath: []const u8, size: u64) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.truncate(rp.rel, size),
            .view_path => |vp| {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                try vp.view.overlay.truncate(vp.rel, size);
            },
            else => return error.AccessDenied,
        }
    }

    pub fn chmod(self: *Vfs, vpath: []const u8, mode: u32) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.chmod(rp.rel, mode),
            .view_path => |vp| {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                try vp.view.overlay.chmod(vp.rel, mode);
            },
            else => return error.AccessDenied,
        }
    }

    pub fn mkdir(self: *Vfs, vpath: []const u8, mode: u32) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.mkdir(rp.rel, mode),
            .view_path => |vp| {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                try vp.view.overlay.mkdir(vp.rel, mode);
            },
            else => return error.AccessDenied,
        }
    }

    pub fn symlink(self: *Vfs, vpath: []const u8, target: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| try rp.mounted.overlay.symlink(rp.rel, target),
            .view_path => |vp| {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                try vp.view.overlay.symlink(vp.rel, target);
            },
            else => return error.AccessDenied,
        }
    }

    pub fn unlink(self: *Vfs, vpath: []const u8) FsError!void {
        switch (try self.resolve(vpath, true)) {
            .repo_path => |rp| {
                try rp.mounted.overlay.unlink(rp.rel);
                self.invalidatePathInode(vpath);
            },
            .view_path => |vp| {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                try vp.view.overlay.unlink(vp.rel);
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
            .view_path => |vp| {
                if (vp.view.sealed) return error.AccessDenied;
                self.recordViewPreimage(vp.view, vp.rel);
                try vp.view.overlay.rmdir(vp.rel);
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
            .view_path => |vp_src| switch (dst) {
                .view_path => |vp_dst| {
                    if (vp_src.view != vp_dst.view) return error.CrossDevice;
                    if (vp_src.view.sealed) return error.AccessDenied;
                    self.recordViewPreimage(vp_src.view, vp_src.rel);
                    self.recordViewPreimage(vp_dst.view, vp_dst.rel);
                    try vp_src.view.overlay.renameWithFlags(vp_src.rel, vp_dst.rel, flags);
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

test "Vfs isolated CoW views enforce fork non-interference, non-enumerable /v, scratch delta, and shadow journal" {
    const alloc = std.testing.allocator;
    const MemBlobs = struct {
        map: std.AutoHashMapUnmanaged([32]u8, []u8) = .{},
        alloc: std.mem.Allocator,

        fn deinit(self: *@This()) void {
            var it = self.map.valueIterator();
            while (it.next()) |v| self.alloc.free(v.*);
            self.map.deinit(self.alloc);
        }

        fn putBlob(ctx: *anyopaque, sha: [32]u8, bytes: []const u8) FsError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.map.contains(sha)) return;
            const copy = try self.alloc.dupe(u8, bytes);
            errdefer self.alloc.free(copy);
            try self.map.put(self.alloc, sha, copy);
        }

        fn readBlob(ctx: *anyopaque, a: std.mem.Allocator, sha: [32]u8) FsError![]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            const data = self.map.get(sha) orelse return error.BlobUnavailable;
            return try a.dupe(u8, data);
        }
    };
    const EmptyLoader = struct {
        fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) FsError!LoadedRepo {
            return .{
                .manifest = Manifest.initEmpty(a),
                .base_commit_id = try a.dupe(u8, "c0"),
                .ref_name = try a.dupe(u8, "main"),
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) FsError!Manifest {
            return Manifest.initEmpty(a);
        }
    };

    var blobs = MemBlobs{ .alloc = alloc };
    defer blobs.deinit();
    const hello = "hello-v1";
    const hello_sha = overlay_mod.computeSha256(hello);
    try MemBlobs.putBlob(&blobs, hello_sha, hello);

    var dummy: u8 = 0;
    var vfs = try Vfs.init(
        alloc,
        .{ .ctx = &blobs, .readFn = MemBlobs.readBlob },
        .{ .ctx = &dummy, .loadRepoFn = EmptyLoader.loadRepo, .loadStoreFn = EmptyLoader.loadStore },
    );
    defer vfs.deinit();
    vfs.setBlobSink(.{ .ctx = &blobs, .putFn = MemBlobs.putBlob });

    const base_bytes = try manifest_mod.encode(alloc, &[_]manifest_mod.Entry{
        .{ .kind = .file, .mode = 0o100644, .size = hello.len, .sha256 = hello_sha, .path = "a.txt", .target = "" },
    });
    defer alloc.free(base_bytes);
    const base_digest = overlay_mod.computeSha256(base_bytes);
    const base_m = try Manifest.decode(alloc, base_bytes);

    _ = try vfs.createView("parent", base_m, base_digest, null, .{ .writable = true, .ephemeral = true, .observed = true });
    // `/v` is non-enumerable for sibling isolation.
    const root_views = try vfs.readdir(alloc, ".views");
    defer alloc.free(root_views);
    try std.testing.expectEqual(@as(usize, 0), root_views.len);

    // Mutate parent and fork two siblings.
    try vfs.createFile(".views/parent/dirty.txt", 0o644, "from-parent");
    try vfs.mkdir(".views/parent/dist", 0o755);
    try vfs.createFile(".views/parent/dist/out.js", 0o644, "console.log(1)");

    _ = try vfs.forkView("parent", "child-a", true, true, .{ .writable = true, .ephemeral = true, .observed = true });
    _ = try vfs.forkView("parent", "child-b", true, true, .{ .writable = true, .ephemeral = true, .observed = false });

    // Parent write AFTER fork MUST NOT leak into child-a or child-b.
    _ = try vfs.writeAt(".views/parent/dirty.txt", 0, "after-fork");
    const a_dirty = try vfs.readFile(alloc, ".views/child-a/dirty.txt");
    defer alloc.free(a_dirty);
    try std.testing.expectEqualStrings("from-parent", a_dirty);

    // Write in child-a MUST NOT leak into child-b; cross-view rename MUST fail with EXDEV.
    _ = try vfs.writeAt(".views/child-a/a.txt", 0, "child-a-edit");
    const b_a = try vfs.readFile(alloc, ".views/child-b/a.txt");
    defer alloc.free(b_a);
    try std.testing.expectEqualStrings("hello-v1", b_a);
    try std.testing.expectError(error.CrossDevice, vfs.rename(".views/child-a/a.txt", ".views/child-b/a.txt"));

    // Scratch path in child-a is excluded from exportDirtyDelta (AGENTS invariant 2) but included in exportViewDelta(..., true).
    try vfs.createFile(".views/child-a/dist/new.js", 0o644, "x");
    const view_a = vfs.getView("child-a").?;
    const tracked_only = try view_a.overlay.exportDirtyDelta(alloc);
    defer RepoOverlay.freeDirtyDelta(alloc, tracked_only);
    try std.testing.expectEqual(@as(usize, 1), tracked_only.len);
    const with_scratch = try view_a.overlay.exportViewDelta(alloc, true);
    defer RepoOverlay.freeDirtyDelta(alloc, with_scratch);
    try std.testing.expectEqual(@as(usize, 2), with_scratch.len);

    // Shadow journal recorded missing lookup + reads + mutation preimage and seals cleanly.
    try std.testing.expectError(error.NotFound, vfs.getattr(".views/child-a/absent.cfg"));
    const seal = (try vfs.sealView("child-a")).?;
    try std.testing.expect(!seal.incomplete);
    try std.testing.expect(seal.entry_count >= 4);
    try std.testing.expectError(error.AccessDenied, vfs.createFile(".views/child-a/post-seal.txt", 0o644, "no"));

    try vfs.discardView("child-a");
    try vfs.discardView("child-b");
    try vfs.discardView("parent");
}

test "mounted copies work through normal VFS paths and outlive the parent" {
    const a = std.testing.allocator;
    const Unused = struct {
        fn read(_: *anyopaque, _: std.mem.Allocator, _: [32]u8) FsError![]u8 {
            unreachable;
        }
        fn repo(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) FsError!LoadedRepo {
            unreachable;
        }
        fn store(_: *anyopaque, _: std.mem.Allocator, _: []const u8) FsError!Manifest {
            unreachable;
        }
    };
    var ctx: u8 = 0;
    var vfs = try Vfs.init(a, .{ .ctx = &ctx, .readFn = Unused.read }, .{ .ctx = &ctx, .loadRepoFn = Unused.repo, .loadStoreFn = Unused.store });
    defer vfs.deinit();
    _ = try vfs.createCopy("first", Manifest.initEmpty(a), .{});
    try vfs.mkdir(".views/first/node_modules", 0o755);
    try vfs.createFile(".views/first/node_modules/bin", 0o755, "run");
    const child = try vfs.forkCopy("first", "second");
    try std.testing.expectError(error.AlreadyExists, vfs.forkCopy("first", "second"));
    try vfs.discardView("first");
    const bytes = try vfs.readFile(a, ".views/second/node_modules/bin");
    defer a.free(bytes);
    try std.testing.expectEqualStrings("run", bytes);
    try vfs.unlink(".views/second/node_modules/bin");
    const delta = try child.changes(a);
    defer RepoOverlay.freeDirtyDelta(a, delta);
    try std.testing.expectEqual(1, delta.len);
    try std.testing.expectEqualStrings("node_modules/bin", delta[0].path);
    try std.testing.expectEqual(.tombstone, delta[0].op);
}
