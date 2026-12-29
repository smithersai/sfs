//! Local HTTP/JSON Control Plane for `sfsd`.
//!
//! Hardened properties:
//! - Bounded HTTP request framing read OUTSIDE the global VFS mutex (slow clients never stall FUSE/NFS).
//! - Exact `baseCommitId` hydration (`loadRepoAtCommit`) with server-derived `writable` permissions.
//! - Exact upper-map snapshot reconstruction (`hydrateEntryExact`) + local `WAL2` crash recovery.
//! - Generation-guarded overlay flush (`expectedGeneration` CAS); refuses flushing unhydrated state.
//! - Atomic `rebind` (stages target sandbox before swapping; leaves active sandbox intact on error).
//! - Metadata-only `/ctl/status` (`exportDirtySummary`, never loads spilled payloads from disk).
//! - Zero double-frees, escaped JSON everywhere, and structured status/error codes (`409` conflict, etc.).

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");
const http_client = @import("../http_client.zig");
const hub_http = @import("../hub_http.zig");
const disk_store = @import("../disk_store.zig");
const local_snapshot = @import("../local_snapshot.zig");

const vfs_mod = core.vfs;
const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

pub const StoredSnapshot = struct {
    id: []u8,
    manifest_bytes: []u8,
    manifest_digest: [32]u8,
    entry_count: usize,
    blob_count: usize,
    bytes_captured: u64,
    /// Cache pins held for the snapshot's lifetime (see `local_snapshot.SnapshotResult`).
    pinned_blobs: [][32]u8,
};

pub const ControlError = error{
    NotFound,
    AccessDenied,
    Conflict,
    NotHydrated,
    HttpError,
    InvalidResponse,
    OutOfMemory,
};

pub const ParsedControlRequest = struct {
    allocator: std.mem.Allocator,
    raw: []u8,
    method: []const u8,
    path: []const u8,
    body: []const u8,
    auth_bearer: ?[]const u8 = null,

    pub fn deinit(self: *ParsedControlRequest) void {
        self.allocator.free(self.raw);
    }
};

pub const ReadRequestResult = union(enum) {
    ok: ParsedControlRequest,
    bad_request,
    payload_too_large,
    closed,
};

pub const WalPersistReport = struct {
    saved: usize = 0,
    failed: usize = 0,
    dirty_repos: usize = 0,
    mutated_repos: usize = 0,
};

pub const DaemonState = struct {
    allocator: std.mem.Allocator,
    sandbox_id: []u8,
    actor: []u8,
    /// Hub-verified principal (populated from Hub's authenticated sandbox `owner` response so
    /// bearer-token runs never rely on an unverified `--actor` CLI flag for WAL keying!).
    verified_principal: ?[]u8 = null,
    hub_url: []u8,
    bearer_token: ?[]u8,
    ctl_token: ?[]u8 = null,
    backend: *http_client.HubBackend,
    blob_cache: ?*disk_store.LruBlobCache = null,
    /// Fork sink whose pins are released once the last view is discarded.
    local_blobs: ?*local_snapshot.LocalBlobBackend = null,
    local_only: bool = false,
    vfs: *vfs_mod.Vfs,
    overlay_store: ?*disk_store.DiskOverlayStore = null,
    snapshots: std.StringHashMapUnmanaged(StoredSnapshot) = .{},
    hydrated_ok: bool = false,
    scoped_commit_protocol: bool = false,
    scoped_fork_base: ?[]u8 = null,
    pending_commit: ?[]u8 = null,
    reconciling_commit: bool = false,
    sandbox_generation: u64 = 0,
    /// Non-zero when a previous `flushOverlayToHub` suffered an ambiguous transport error and
    /// Hub could not yet be probed: WAL2 + mount-index writes mirror to BOTH `sandbox_generation`
    /// and `ambiguous_next_generation` so a lost flush response can NEVER strand an fsynced write!
    ambiguous_next_generation: u64 = 0,

    pub fn deinit(self: *DaemonState) void {
        var sit = self.snapshots.iterator();
        while (sit.next()) |kv| {
            self.allocator.free(kv.value_ptr.id);
            self.allocator.free(kv.value_ptr.manifest_bytes);
            // The cache outlives `DaemonState` (it is deinitialized after it), so hand pins back.
            local_snapshot.releaseSnapshotPins(self.allocator, self.activeBlobCache(), kv.value_ptr.pinned_blobs);
        }
        self.snapshots.deinit(self.allocator);
        if (self.pending_commit) |bytes| self.allocator.free(bytes);
        if (self.scoped_fork_base) |base| self.allocator.free(base);
        self.allocator.free(self.sandbox_id);
        self.allocator.free(self.actor);
        if (self.verified_principal) |p| self.allocator.free(p);
        self.allocator.free(self.hub_url);
        if (self.bearer_token) |t| self.allocator.free(t);
        if (self.ctl_token) |t| self.allocator.free(t);
    }

    pub fn activeBlobCache(self: *DaemonState) *disk_store.LruBlobCache {
        return self.blob_cache orelse &self.backend.cache;
    }

    pub fn registerLocalSnapshot(
        self: *DaemonState,
        requested_id: ?[]const u8,
        source_dir: []const u8,
        exclude: []const []const u8,
    ) local_snapshot.SnapshotError!*const StoredSnapshot {
        const cache = self.activeBlobCache();
        var result = try local_snapshot.buildImmutableLocalSnapshot(
            self.allocator,
            cache,
            source_dir,
            .{ .exclude = exclude },
        );
        errdefer result.deinit(self.allocator, cache);

        const digest_hex = manifest_mod.sha256ToHex(result.manifest_digest);
        const snap_id = if (requested_id) |rid| blk: {
            if (!manifest_mod.isSafeIdentifier(rid)) return error.InvalidSourceDir;
            break :blk try self.allocator.dupe(u8, rid);
        } else try std.fmt.allocPrint(self.allocator, "snap-{s}", .{digest_hex[0..16]});
        errdefer self.allocator.free(snap_id);

        if (self.snapshots.getPtr(snap_id)) |existing| {
            // A retry may confirm the same immutable base, never retarget a pending fork.
            if (!std.mem.eql(u8, &existing.manifest_digest, &result.manifest_digest))
                return error.InvalidSourceDir;
            // The stored snapshot already pins the same blobs; drop this capture's extra refs.
            self.allocator.free(snap_id);
            result.deinit(self.allocator, cache);
            return existing;
        }
        try self.snapshots.put(self.allocator, snap_id, .{
            .id = snap_id,
            .manifest_bytes = result.manifest_bytes,
            .manifest_digest = result.manifest_digest,
            .entry_count = result.entry_count,
            .blob_count = result.blob_count,
            .bytes_captured = result.bytes_captured,
            .pinned_blobs = result.pinned_blobs,
        });
        return self.snapshots.getPtr(snap_id).?;
    }

    pub fn walPrincipal(self: *const DaemonState) ?[]const u8 {
        if (self.verified_principal) |p| return p;
        // In bearer-token mode, NEVER fall back to an unverified `--actor` CLI flag!
        if (self.bearer_token != null) return null;
        return self.actor;
    }

    fn setVerifiedPrincipal(self: *DaemonState, caller: []const u8) !void {
        if (caller.len == 0) return;
        const copy = try self.allocator.dupe(u8, caller);
        if (self.verified_principal) |old| self.allocator.free(old);
        self.verified_principal = copy;
    }

    /// Persist the current active mount index (`repoId`, `ref`, `baseCommitId`) atomically to local
    /// disk so crash recovery ALWAYS discovers lazy mounts and post-commit bases that received `fsync`!
    pub fn persistLocalMountIndex(self: *const DaemonState) bool {
        const store = self.overlay_store orelse return false;
        const principal = self.walPrincipal() orelse return false;
        var buf: std.ArrayListUnmanaged(u8) = .empty;
        defer buf.deinit(self.allocator);
        buf.appendSlice(self.allocator, "{\"mounts\":[") catch return false;
        var first = true;
        var it = self.vfs.repos.iterator();
        while (it.next()) |kv| {
            const m = kv.value_ptr.*;
            if (!first) buf.append(self.allocator, ',') catch return false;
            first = false;
            buf.appendSlice(self.allocator, "{\"repoId\":") catch return false;
            http_client.appendJsonString(self.allocator, &buf, m.repo_id) catch return false;
            buf.appendSlice(self.allocator, ",\"ref\":") catch return false;
            http_client.appendJsonString(self.allocator, &buf, m.ref_name) catch return false;
            buf.appendSlice(self.allocator, ",\"baseCommitId\":") catch return false;
            http_client.appendJsonString(self.allocator, &buf, m.base_commit_id) catch return false;
            buf.append(self.allocator, '}') catch return false;
        }
        buf.appendSlice(self.allocator, "]}") catch return false;
        if (!store.saveMountIndex(self.hub_url, principal, self.sandbox_id, self.sandbox_generation, buf.items)) {
            return false;
        }
        if (self.ambiguous_next_generation != 0 and self.ambiguous_next_generation != self.sandbox_generation) {
            if (!store.saveMountIndex(self.hub_url, principal, self.sandbox_id, self.ambiguous_next_generation, buf.items)) {
                return false;
            }
        }
        return true;
    }

    pub fn saveRepoWalAndIndex(self: *const DaemonState, mounted: *const vfs_mod.MountedRepo) bool {
        const store = self.overlay_store orelse return false;
        const principal = self.walPrincipal() orelse return false;
        const wal = mounted.overlay.encodeWal(self.allocator) catch return false;
        defer self.allocator.free(wal);
        if (!store.saveWalScoped(
            self.hub_url,
            principal,
            self.sandbox_id,
            self.sandbox_generation,
            mounted.repo_id,
            mounted.base_commit_id,
            wal,
        )) return false;
        if (self.ambiguous_next_generation != 0 and self.ambiguous_next_generation != self.sandbox_generation) {
            if (!store.saveWalScoped(
                self.hub_url,
                principal,
                self.sandbox_id,
                self.ambiguous_next_generation,
                mounted.repo_id,
                mounted.base_commit_id,
                wal,
            )) return false;
        }
        return self.persistLocalMountIndex();
    }

    pub fn persistAllLocalWalsStrict(self: *DaemonState) WalPersistReport {
        var report: WalPersistReport = .{};
        const principal = self.walPrincipal();
        var it = self.vfs.repos.iterator();
        while (it.next()) |kv| {
            const m = kv.value_ptr.*;
            const summary = m.overlay.exportDirtySummary(self.allocator) catch {
                report.dirty_repos += 1;
                report.mutated_repos += 1;
                report.failed += 1;
                continue;
            };
            const is_dirty = summary.len > 0;
            self.allocator.free(summary);
            const is_mutated = is_dirty or (m.overlay.clock != m.hydrated_clock);
            if (is_dirty) report.dirty_repos += 1;
            if (is_mutated) report.mutated_repos += 1;

            const store = self.overlay_store orelse {
                if (is_mutated) report.failed += 1;
                continue;
            };
            const p = principal orelse {
                if (is_mutated) report.failed += 1;
                continue;
            };
            const wal = m.overlay.encodeWal(self.allocator) catch {
                report.failed += 1;
                continue;
            };
            defer self.allocator.free(wal);
            var ok = store.saveWalScoped(
                self.hub_url,
                p,
                self.sandbox_id,
                self.sandbox_generation,
                m.repo_id,
                m.base_commit_id,
                wal,
            );
            if (ok and self.ambiguous_next_generation != 0 and self.ambiguous_next_generation != self.sandbox_generation) {
                ok = store.saveWalScoped(
                    self.hub_url,
                    p,
                    self.sandbox_id,
                    self.ambiguous_next_generation,
                    m.repo_id,
                    m.base_commit_id,
                    wal,
                );
            }
            if (ok) {
                report.saved += 1;
            } else {
                report.failed += 1;
            }
        }
        if (self.vfs.repos.count() > 0) {
            if (!self.persistLocalMountIndex()) {
                report.failed += 1;
            }
        }
        return report;
    }

    pub fn persistAllLocalWals(self: *DaemonState) usize {
        return self.persistAllLocalWalsStrict().saved;
    }

    fn cleanupGenerationArtifactsStrict(self: *const DaemonState, gen: u64) bool {
        const store = self.overlay_store orelse return true;
        const principal = self.walPrincipal() orelse return false;
        var rit_clean = self.vfs.repos.valueIterator();
        while (rit_clean.next()) |m| {
            if (!store.removeWalScopedStrict(
                self.hub_url,
                principal,
                self.sandbox_id,
                gen,
                m.*.repo_id,
                m.*.base_commit_id,
            )) return false;
        }
        if (!store.removeMountIndexStrict(self.hub_url, principal, self.sandbox_id, gen)) {
            return false;
        }
        return true;
    }

    pub fn flushOverlayToHub(self: *DaemonState) !usize {
        if (self.pending_commit != null) return error.CommitOutcomeUnknown;
        if (!self.hydrated_ok) return error.NotHydrated;

        var json_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer json_buf.deinit(self.allocator);

        if (self.sandbox_generation > 0) {
            const g_hdr = try std.fmt.allocPrint(self.allocator, "{{\"expectedGeneration\":{d},\"mounts\":[", .{self.sandbox_generation});
            defer self.allocator.free(g_hdr);
            try json_buf.appendSlice(self.allocator, g_hdr);
        } else {
            try json_buf.appendSlice(self.allocator, "{\"mounts\":[");
        }
        var first_m = true;
        var rit = self.vfs.repos.iterator();
        while (rit.next()) |kv| {
            const m = kv.value_ptr.*;
            if (!first_m) try json_buf.append(self.allocator, ',');
            first_m = false;
            try json_buf.appendSlice(self.allocator, "{\"repoId\":");
            try http_client.appendJsonString(self.allocator, &json_buf, m.repo_id);
            try json_buf.appendSlice(self.allocator, ",\"ref\":");
            try http_client.appendJsonString(self.allocator, &json_buf, m.ref_name);
            try json_buf.appendSlice(self.allocator, ",\"baseCommitId\":");
            try http_client.appendJsonString(self.allocator, &json_buf, m.base_commit_id);
            try json_buf.appendSlice(self.allocator, if (m.overlay.writable) ",\"writable\":true}" else ",\"writable\":false}");
        }
        try json_buf.appendSlice(self.allocator, "],\"overlay\":[");

        var total_entries: usize = 0;
        var rit2 = self.vfs.repos.iterator();
        while (rit2.next()) |kv| {
            const m = kv.value_ptr.*;
            const dirty = try m.overlay.exportDirtyDelta(self.allocator);
            defer overlay_mod.RepoOverlay.freeDirtyDelta(self.allocator, dirty);
            for (dirty) |d| {
                if (d.op == .put) {
                    try self.backend.putBlob(d.sha256, d.bytes);
                }
                if (total_entries > 0) try json_buf.append(self.allocator, ',');
                total_entries += 1;
                const hex = manifest_mod.sha256ToHex(d.sha256);
                const op_str: []const u8 = switch (d.op) {
                    .put => "put",
                    .mkdir => "mkdir",
                    .symlink => "symlink",
                    .tombstone => "tombstone",
                };
                try json_buf.appendSlice(self.allocator, "{\"repoId\":");
                try http_client.appendJsonString(self.allocator, &json_buf, m.repo_id);
                try json_buf.appendSlice(self.allocator, ",\"path\":");
                try http_client.appendJsonString(self.allocator, &json_buf, d.path);
                try json_buf.appendSlice(self.allocator, ",\"op\":");
                try http_client.appendJsonString(self.allocator, &json_buf, op_str);
                const meta_part = try std.fmt.allocPrint(self.allocator, ",\"mode\":{d},\"size\":{d},\"sha256\":\"{s}\",\"target\":", .{ d.mode, d.size, &hex });
                defer self.allocator.free(meta_part);
                try json_buf.appendSlice(self.allocator, meta_part);
                try http_client.appendJsonString(self.allocator, &json_buf, d.target);
                try json_buf.append(self.allocator, '}');
            }
        }
        try json_buf.appendSlice(self.allocator, "]}");

        // Durably persist BOTH the current WAL2 payloads AND mount index at `(g, g+1)` BEFORE sending
        // the PUT over the wire! This guarantees:
        // 1. No crash/restart window before/during/after PUT can lose `g+1` ambiguity.
        // 2. Any prior mirrored `g+1` WAL from an earlier ambiguous PUT is atomically replaced with
        //    the exact snapshot being flushed BEFORE Hub commits `g+1` (zero rollback possible!).
        // 3. On definitive non-commit (4xx or ConnectFailed when `prev_ambiguous == 0`), we durably
        //    unlink+fsync the speculative `g+1` artifacts so a rejected PUT can NEVER clobber another
        //    writer's committed `g+1` overlay on restart!
        const prev_ambiguous = self.ambiguous_next_generation;
        if (self.sandbox_generation > 0) {
            self.ambiguous_next_generation = self.sandbox_generation + 1;
            const pre_rep = self.persistAllLocalWalsStrict();
            if (pre_rep.failed > 0) return error.IoFailed;
            if (self.vfs.repos.count() == 0 and !self.persistLocalMountIndex()) return error.IoFailed;
        }

        const path = try std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}/overlay", .{self.sandbox_id});
        defer self.allocator.free(path);
        // Sent once at most: the Hub answers a repeat of an accepted PUT with 409, which reads as a
        // rejection below.
        const resp = self.backend.request(self.allocator, .{ .method = "PUT", .path = path, .content_type = "application/json", .body = json_buf.items }) catch |err| {
            // The PUT never left this machine, so the Hub cannot have committed it.
            if (hub_http.neverSent(err) and self.sandbox_generation > 0 and prev_ambiguous == 0) {
                self.ambiguous_next_generation = 0;
                if (!self.cleanupGenerationArtifactsStrict(self.sandbox_generation + 1)) return error.IoFailed;
                return err;
            }
            if (self.sandbox_generation > 0) {
                const probe_path = std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}", .{self.sandbox_id}) catch null;
                if (probe_path) |pp| {
                    defer self.allocator.free(pp);
                    if (self.backend.request(self.allocator, .{ .path = pp, .idempotent = true })) |pr| {
                        defer self.allocator.free(pr.body);
                        if (pr.status == 200) {
                            const ProbeJson = struct { generation: u64 = 0, callerActor: []const u8 = "" };
                            if (std.json.parseFromSlice(ProbeJson, self.allocator, pr.body, .{ .ignore_unknown_fields = true })) |parsed_p| {
                                defer parsed_p.deinit();
                                const caller_ok = (self.bearer_token == null) or (parsed_p.value.callerActor.len > 0);
                                if (caller_ok) {
                                    if (parsed_p.value.callerActor.len > 0) self.setVerifiedPrincipal(parsed_p.value.callerActor) catch {};
                                    if (parsed_p.value.generation == self.sandbox_generation + 1) {
                                        self.sandbox_generation = parsed_p.value.generation;
                                        self.ambiguous_next_generation = 0;
                                    }
                                }
                            } else |_| {}
                        }
                    } else |_| {}
                }
            }
            return err;
        };
        defer self.allocator.free(resp.body);
        if (resp.status >= 400 and resp.status < 500) {
            // Definitive client/CAS rejection: Hub did NOT commit this PUT at `g+1`!
            // If there was no prior ambiguous PUT, durably unlink+fsync the speculative `g+1` WAL2 + index
            // so a concurrent writer's legitimate `g+1` overlay can NEVER be overwritten on restart!
            if (self.sandbox_generation > 0 and prev_ambiguous == 0) {
                self.ambiguous_next_generation = 0;
                if (!self.cleanupGenerationArtifactsStrict(self.sandbox_generation + 1)) return error.IoFailed;
            }
            if (resp.status == 409) return error.Conflict;
            if (resp.status == 401 or resp.status == 403) return error.AccessDenied;
            if (resp.status == 404) return error.NotFound;
            return error.HttpError;
        }
        if (resp.status != 200 and resp.status != 201) {
            // 5xx (e.g. proxy-generated 504) keeps the pre-persisted `ambiguous_next_generation = g + 1`!
            return error.HttpError;
        }

        const GenJson = struct { generation: u64 = 0, callerActor: []const u8 = "" };
        const gp = std.json.parseFromSlice(GenJson, self.allocator, resp.body, .{ .ignore_unknown_fields = true }) catch return error.InvalidResponse;
        defer gp.deinit();
        if (self.bearer_token != null and gp.value.callerActor.len == 0) return error.InvalidResponse;
        if (gp.value.callerActor.len > 0) try self.setVerifiedPrincipal(gp.value.callerActor);
        if (gp.value.generation > 0) self.sandbox_generation = gp.value.generation;
        self.ambiguous_next_generation = 0;

        // Advance each mount's hydrated_clock now that Hub durably holds this state,
        // and refresh local WAL2 + mount index under the new generation (durably unlinking
        // BOTH WAL2 files and mount index for `self.sandbox_generation` fail-closed if refresh fails!).
        var mit = self.vfs.repos.valueIterator();
        while (mit.next()) |m| m.*.hydrated_clock = m.*.overlay.clock;
        const post_rep = self.persistAllLocalWalsStrict();
        if (post_rep.failed > 0) {
            if (!self.cleanupGenerationArtifactsStrict(self.sandbox_generation)) return error.IoFailed;
        }
        return total_entries;
    }

    /// Stage hydration of `target_sandbox_id` into an isolated mount map, verify every entry,
    /// replay any local WAL2 crash checkpoint, and atomically swap into `self.vfs` on success!
    pub fn hydrateSandboxAtomic(self: *DaemonState, target_sandbox_id: []const u8, allow_not_found: bool) !usize {
        if (!manifest_mod.isSafeIdentifier(target_sandbox_id)) return error.InvalidResponse;
        const path = try std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}", .{target_sandbox_id});
        defer self.allocator.free(path);
        const resp = try self.backend.request(self.allocator, .{ .path = path, .idempotent = true });
        defer self.allocator.free(resp.body);
        if (resp.status == 404) {
            if (allow_not_found) {
                // Auto-create the sandbox in Hub so subsequent flushes NEVER fail against a missing record!
                var create_body: std.ArrayListUnmanaged(u8) = .empty;
                defer create_body.deinit(self.allocator);
                try create_body.appendSlice(self.allocator, "{\"sandboxId\":");
                try http_client.appendJsonString(self.allocator, &create_body, target_sandbox_id);
                try create_body.appendSlice(self.allocator, ",\"mounts\":[]}");
                const cr = try self.backend.request(self.allocator, .{
                    .method = "POST",
                    .path = "/v1/sandboxes",
                    .content_type = "application/json",
                    .body = create_body.items,
                });
                defer self.allocator.free(cr.body);
                if (cr.status == 401 or cr.status == 403) return error.AccessDenied;
                // If a concurrent creator won (409), DO NOT assume empty mounts — hydrate the winner!
                if (cr.status == 409) {
                    return self.hydrateSandboxAtomic(target_sandbox_id, false);
                }
                if (cr.status != 200 and cr.status != 201) return error.HttpError;
                var next_gen: u64 = 1;
                var got_caller = false;
                const GenJson = struct { generation: u64 = 1, callerActor: []const u8 = "" };
                if (std.json.parseFromSlice(GenJson, self.allocator, cr.body, .{ .ignore_unknown_fields = true })) |gp| {
                    defer gp.deinit();
                    if (gp.value.generation > 0) next_gen = gp.value.generation;
                    if (gp.value.callerActor.len > 0) {
                        try self.setVerifiedPrincipal(gp.value.callerActor);
                        got_caller = true;
                    }
                } else |_| {}
                if (self.bearer_token != null and !got_caller) return error.InvalidResponse;
                self.hydrated_ok = true;
                self.sandbox_generation = next_gen;
                self.ambiguous_next_generation = 0;
                return 0;
            }
            return error.NotFound;
        }
        if (resp.status == 401 or resp.status == 403) return error.AccessDenied;
        if (resp.status != 200) return error.HttpError;

        const MountJson = struct {
            repoId: []const u8,
            ref: []const u8,
            baseCommitId: []const u8,
            writable: bool = false,
            forkBaseCommitId: ?[]const u8 = null,
        };
        const OverlayJson = struct {
            repoId: []const u8,
            path: []const u8,
            op: []const u8,
            mode: u32 = 0o100644,
            sha256: ?[]const u8 = null,
            target: ?[]const u8 = null,
        };
        const SandboxJson = struct {
            callerActor: []const u8 = "",
            commitProtocol: []const u8 = "",
            generation: u64 = 1,
            mounts: []MountJson = &.{},
            overlay: []OverlayJson = &.{},
        };

        const parsed = try std.json.parseFromSlice(SandboxJson, self.allocator, resp.body, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();
        const hub_verified_caller = parsed.value.callerActor;
        const effective_principal = if (hub_verified_caller.len > 0)
            hub_verified_caller
        else if (self.bearer_token != null)
            return error.InvalidResponse
        else
            self.actor;

        // A rebind must never expose a target whose durable publication is unresolved.
        // Keep the current sandbox untouched and available; it is a different identity.
        if (!std.mem.eql(u8, target_sandbox_id, self.sandbox_id)) {
            if (self.overlay_store) |store| switch (store.loadCommitIntent(self.allocator, self.hub_url, effective_principal, target_sandbox_id)) {
                .not_found => {},
                .io_error => return error.IoFailed,
                .ok => |bytes| {
                    self.allocator.free(bytes);
                    return error.PendingTargetCommit;
                },
            };
        }
        if (!self.reconciling_commit and std.mem.eql(u8, target_sandbox_id, self.sandbox_id)) {
            if (self.pending_commit == null) {
                if (self.overlay_store) |store| switch (store.loadCommitIntent(self.allocator, self.hub_url, effective_principal, target_sandbox_id)) {
                    .not_found => {},
                    .io_error => return error.IoFailed,
                    .ok => |bytes| self.pending_commit = bytes,
                };
            }
            if (self.pending_commit != null) {
                try self.setVerifiedPrincipal(effective_principal);
                const receipt = self.reconcileCommitIntent() catch |err| {
                    if (err == error.CommitRejected) return self.hydrateSandboxAtomic(target_sandbox_id, false);
                    return err;
                };
                self.allocator.free(receipt);
                return self.hydrateSandboxAtomic(target_sandbox_id, false);
            }
        }
        var staged_repos: std.StringHashMapUnmanaged(*vfs_mod.MountedRepo) = .{};
        errdefer {
            var it = staged_repos.iterator();
            while (it.next()) |kv| {
                const m = kv.value_ptr.*;
                m.overlay.deinit();
                self.allocator.free(m.repo_id);
                self.allocator.free(m.org);
                self.allocator.free(m.name);
                self.allocator.free(m.ref_name);
                self.allocator.free(m.base_commit_id);
                self.allocator.destroy(m);
            }
            staged_repos.deinit(self.allocator);
        }

        // Phase 1: Mount every saved repo at its EXACT saved `baseCommitId` with server-derived `writable`!
        for (parsed.value.mounts) |m| {
            if (staged_repos.contains(m.repoId)) return error.InvalidResponse;
            const slash = std.mem.indexOfScalar(u8, m.repoId, '/') orelse return error.InvalidResponse;
            const org = m.repoId[0..slash];
            const repo = m.repoId[slash + 1 ..];
            var loaded = try self.backend.loadRepoAtCommit(self.allocator, org, repo, m.ref, m.baseCommitId);
            errdefer {
                loaded.manifest.deinit();
                self.allocator.free(loaded.ref_name);
                self.allocator.free(loaded.base_commit_id);
            }
            const mounted = try self.allocator.create(vfs_mod.MountedRepo);
            errdefer self.allocator.destroy(mounted);
            const rid_copy = try self.allocator.dupe(u8, m.repoId);
            errdefer self.allocator.free(rid_copy);
            const org_copy = try self.allocator.dupe(u8, org);
            errdefer self.allocator.free(org_copy);
            const name_copy = try self.allocator.dupe(u8, repo);
            errdefer self.allocator.free(name_copy);

            mounted.* = .{
                .repo_id = rid_copy,
                .org = org_copy,
                .name = name_copy,
                .ref_name = loaded.ref_name,
                .base_commit_id = loaded.base_commit_id,
                .overlay = overlay_mod.RepoOverlay.init(self.allocator, loaded.manifest, loaded.writable, self.backend.blobSource()),
            };
            if (self.vfs.spill_store) |sp| mounted.overlay.setSpillStore(sp, self.vfs.spill_threshold);
            try staged_repos.put(self.allocator, mounted.repo_id, mounted);
        }

        // Phase 2: Reconstruct exact upper-map entries (validating every repo, op, path, and digest!)
        var applied_count: usize = 0;
        for (parsed.value.overlay) |e| {
            const mounted = staged_repos.get(e.repoId) orelse return error.InvalidResponse;
            if (std.mem.eql(u8, e.op, "put")) {
                const hex = e.sha256 orelse return error.InvalidResponse;
                const sha = manifest_mod.hexToSha256(hex) catch return error.InvalidResponse;
                const bytes = try self.backend.blobSource().read(self.allocator, sha);
                defer self.allocator.free(bytes);
                try mounted.overlay.hydrateEntryExact(e.path, .put, e.mode, bytes, "");
                applied_count += 1;
            } else if (std.mem.eql(u8, e.op, "mkdir")) {
                try mounted.overlay.hydrateEntryExact(e.path, .mkdir, e.mode, "", "");
                applied_count += 1;
            } else if (std.mem.eql(u8, e.op, "symlink")) {
                try mounted.overlay.hydrateEntryExact(e.path, .symlink, e.mode, "", e.target orelse "");
                applied_count += 1;
            } else if (std.mem.eql(u8, e.op, "tombstone")) {
                try mounted.overlay.hydrateEntryExact(e.path, .tombstone, 0, "", "");
                applied_count += 1;
            } else {
                return error.InvalidResponse;
            }
        }

        // Phase 2b: Discover any local lazy mounts OR post-commit base advancements recorded in the
        // per-sandbox mount index for this exact `(hub_url, verified_principal, target_sandbox_id, generation)`!
        if (self.overlay_store) |store| {
            switch (store.loadMountIndexStrict(self.allocator, self.hub_url, effective_principal, target_sandbox_id, parsed.value.generation)) {
                .not_found => {},
                .io_error => return error.IoFailed,
                .ok => |idx_bytes| {
                    defer self.allocator.free(idx_bytes);
                    const LocalMountJson = struct {
                        repoId: []const u8,
                        ref: []const u8,
                        baseCommitId: []const u8,
                    };
                    const LocalIndexJson = struct {
                        mounts: []LocalMountJson = &.{},
                    };
                    const idx_parsed = std.json.parseFromSlice(LocalIndexJson, self.allocator, idx_bytes, .{ .ignore_unknown_fields = true }) catch return error.InvalidResponse;
                    defer idx_parsed.deinit();
                    for (idx_parsed.value.mounts) |lm| {
                        // If Hub already lists this repo at the exact same baseCommitId, keep it;
                        // if local mount index (scoped to this exact Hub/caller/sandbox/generation!)
                        // recorded an advanced post-commit baseCommitId, upgrade `staged_repos` directly!
                        if (staged_repos.get(lm.repoId)) |existing_m| {
                            if (std.mem.eql(u8, existing_m.base_commit_id, lm.baseCommitId)) continue;
                        }
                        const slash = std.mem.indexOfScalar(u8, lm.repoId, '/') orelse return error.InvalidResponse;
                        const org = lm.repoId[0..slash];
                        const repo = lm.repoId[slash + 1 ..];
                        var loaded = try self.backend.loadRepoAtCommit(self.allocator, org, repo, lm.ref, lm.baseCommitId);
                        errdefer {
                            loaded.manifest.deinit();
                            self.allocator.free(loaded.ref_name);
                            self.allocator.free(loaded.base_commit_id);
                        }
                        const mounted = try self.allocator.create(vfs_mod.MountedRepo);
                        errdefer self.allocator.destroy(mounted);
                        const rid_copy = try self.allocator.dupe(u8, lm.repoId);
                        errdefer self.allocator.free(rid_copy);
                        const org_copy = try self.allocator.dupe(u8, org);
                        errdefer self.allocator.free(org_copy);
                        const name_copy = try self.allocator.dupe(u8, repo);
                        errdefer self.allocator.free(name_copy);

                        mounted.* = .{
                            .repo_id = rid_copy,
                            .org = org_copy,
                            .name = name_copy,
                            .ref_name = loaded.ref_name,
                            .base_commit_id = loaded.base_commit_id,
                            .overlay = overlay_mod.RepoOverlay.init(self.allocator, loaded.manifest, loaded.writable, self.backend.blobSource()),
                        };
                        if (self.vfs.spill_store) |sp| mounted.overlay.setSpillStore(sp, self.vfs.spill_threshold);
                        if (staged_repos.fetchRemove(lm.repoId)) |old_kv| {
                            const om = old_kv.value;
                            om.overlay.deinit();
                            self.allocator.free(om.repo_id);
                            self.allocator.free(om.org);
                            self.allocator.free(om.name);
                            self.allocator.free(om.ref_name);
                            self.allocator.free(om.base_commit_id);
                            self.allocator.destroy(om);
                        }
                        try staged_repos.put(self.allocator, mounted.repo_id, mounted);
                    }
                },
            }
        }

        // Phase 3: Replay any local fsynced WAL2 crash checkpoints scoped to the exact verified identity
        // `(hub_url, effective_principal, target_sandbox_id, generation, repo_id, base_commit_id)`!
        // Distinguish ENOENT from real read errors & fail loudly on corrupt checkpoints!
        if (self.overlay_store) |store| {
            var it = staged_repos.iterator();
            while (it.next()) |kv| {
                const mounted = kv.value_ptr.*;
                switch (store.loadWalScopedStrict(
                    self.allocator,
                    self.hub_url,
                    effective_principal,
                    target_sandbox_id,
                    parsed.value.generation,
                    mounted.repo_id,
                    mounted.base_commit_id,
                )) {
                    .not_found => {},
                    .io_error => return error.IoFailed,
                    .ok => |wal_bytes| {
                        defer self.allocator.free(wal_bytes);
                        try mounted.overlay.replayWal(wal_bytes);
                        const summary = try mounted.overlay.exportDirtySummary(self.allocator);
                        defer self.allocator.free(summary);
                        if (summary.len > applied_count) applied_count = summary.len;
                    },
                }
            }
        }

        // Snapshot each mount's hydrated_clock before going live
        var h_it = staged_repos.valueIterator();
        while (h_it.next()) |m| m.*.hydrated_clock = m.*.overlay.clock;

        if (hub_verified_caller.len > 0) try self.setVerifiedPrincipal(hub_verified_caller);
        // Preserve `ambiguous_next_generation` across restart if a prior ambiguous PUT already wrote
        // a `generation + 1` mount index (protects against an in-flight PUT committing after restart!).
        var next_ambiguous: u64 = 0;
        if (self.overlay_store) |store| {
            switch (store.loadMountIndexStrict(self.allocator, self.hub_url, effective_principal, target_sandbox_id, parsed.value.generation + 1)) {
                .ok => |b| {
                    self.allocator.free(b);
                    next_ambiguous = parsed.value.generation + 1;
                },
                .not_found => {},
                .io_error => return error.IoFailed,
            }
        }
        self.ambiguous_next_generation = next_ambiguous;

        // Phase 4: Atomic swap into live VFS, invalidate ALL non-root inodes (blocking open handles
        // from Sandbox A from ever writing into Sandbox B!), and clean up previous mounts!
        var old_it = self.vfs.repos.iterator();
        while (old_it.next()) |kv| {
            const m = kv.value_ptr.*;
            m.overlay.deinit();
            self.allocator.free(m.repo_id);
            self.allocator.free(m.org);
            self.allocator.free(m.name);
            self.allocator.free(m.ref_name);
            self.allocator.free(m.base_commit_id);
            self.allocator.destroy(m);
        }
        self.vfs.repos.deinit(self.allocator);
        self.vfs.repos = staged_repos;
        self.vfs.clearInodesExceptRoot();

        self.hydrated_ok = true;
        const fork_base = if (parsed.value.mounts.len == 1) parsed.value.mounts[0].forkBaseCommitId else null;
        const fork_copy = if (fork_base) |base| try self.allocator.dupe(u8, base) else null;
        if (self.scoped_fork_base) |old| self.allocator.free(old);
        self.scoped_fork_base = fork_copy;
        self.scoped_commit_protocol = std.mem.eql(u8, parsed.value.commitProtocol, "sandbox-generation-v1");
        self.sandbox_generation = parsed.value.generation;
        return applied_count;
    }

    pub fn hydrateFromHub(self: *DaemonState) !usize {
        return self.hydrateSandboxAtomic(self.sandbox_id, true);
    }

    pub fn rebindSandbox(self: *DaemonState, new_sandbox_id: []const u8) !usize {
        if (!manifest_mod.isSafeIdentifier(new_sandbox_id)) return error.InvalidResponse;
        if (self.pending_commit != null) return error.CommitOutcomeUnknown;
        const new_id_copy = try self.allocator.dupe(u8, new_sandbox_id);
        errdefer self.allocator.free(new_id_copy);
        // Require a confirmed Hub flush OR complete local WAL2 + mount-index checkpoint whenever ANY
        // mount has dirty entries OR mutated since last flush (catches deleting the last upper-only file!).
        // On 409 Conflict (Hub advanced by another writer), DO NOT silently switch away and strand dirty edits!
        const wal_report = self.persistAllLocalWalsStrict();
        if (wal_report.dirty_repos > 0 or wal_report.mutated_repos > 0) {
            if (self.flushOverlayToHub()) |_| {} else |err| {
                if (err == error.Conflict) return error.Conflict;
                if (wal_report.failed > 0) return error.IoFailed;
            }
        }
        // Hydrate target (404 MUST fail and leave current sandbox active!)
        const count = try self.hydrateSandboxAtomic(new_id_copy, false);
        self.allocator.free(self.sandbox_id);
        self.sandbox_id = new_id_copy;
        return count;
    }

    fn freezePublication(self: *DaemonState, frozen: bool) void {
        self.vfs.publication_frozen = frozen;
        var iterator = self.vfs.repos.valueIterator();
        while (iterator.next()) |mounted| mounted.*.overlay.publication_frozen = frozen;
    }

    fn clearCommitIntent(self: *DaemonState) !void {
        if (self.pending_commit == null) return;
        const store = self.overlay_store orelse return error.IoFailed;
        const principal = self.walPrincipal() orelse return error.AccessDenied;
        if (!store.removeCommitIntent(self.hub_url, principal, self.sandbox_id)) return error.IoFailed;
        self.allocator.free(self.pending_commit.?);
        self.pending_commit = null;
        self.freezePublication(false);
    }

    fn prepareCommitIntent(self: *DaemonState, path: []const u8, body: []const u8) !void {
        if (!self.scoped_commit_protocol) return;
        const store = self.overlay_store orelse return error.IoFailed;
        const principal = self.walPrincipal() orelse return error.AccessDenied;
        var payload: std.ArrayListUnmanaged(u8) = .empty;
        defer payload.deinit(self.allocator);
        try payload.appendSlice(self.allocator, "{\"path\":");
        try http_client.appendJsonString(self.allocator, &payload, path);
        try payload.appendSlice(self.allocator, ",\"forkBaseCommitId\":");
        try http_client.appendJsonString(self.allocator, &payload, self.scoped_fork_base orelse return error.InvalidResponse);
        try payload.appendSlice(self.allocator, ",\"body\":");
        try http_client.appendJsonString(self.allocator, &payload, body);
        try payload.append(self.allocator, '}');
        if (payload.items.len > 1024 * 1024 - 32) return error.CommitIntentTooLarge;
        const bytes = try self.allocator.alloc(u8, 32 + payload.items.len);
        var transferred = false;
        errdefer if (!transferred) self.allocator.free(bytes);
        std.crypto.hash.sha2.Sha256.hash(payload.items, bytes[0..32], .{});
        @memcpy(bytes[32..], payload.items);
        const report = self.persistAllLocalWalsStrict();
        if (report.failed != 0) return error.IoFailed;
        self.pending_commit = bytes;
        transferred = true;
        self.freezePublication(true);
        if (!store.saveCommitIntent(self.hub_url, principal, self.sandbox_id, bytes)) {
            return self.failedIntentSave();
        }
    }

    fn failedIntentSave(self: *DaemonState) !void {
        // Atomic rename may have landed even when directory fsync failed. Only
        // confirmed unlink+directory fsync permits new writes after this error.
        self.clearCommitIntent() catch return error.CommitOutcomeUnknown;
        return error.IoFailed;
    }

    const CommitIntent = struct { path: []const u8, body: []const u8, forkBaseCommitId: ?[]const u8 = null };

    fn parseCommitIntent(self: *DaemonState) !std.json.Parsed(CommitIntent) {
        const bytes = self.pending_commit orelse return error.InvalidCommitIntent;
        if (bytes.len < 32 or bytes.len > 1024 * 1024) return error.InvalidCommitIntent;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes[32..], &digest, .{});
        if (!std.mem.eql(u8, &digest, bytes[0..32])) return error.InvalidCommitIntent;
        const parsed = try std.json.parseFromSlice(CommitIntent, self.allocator, bytes[32..], .{});
        errdefer parsed.deinit();
        if (!std.mem.startsWith(u8, parsed.value.path, "/v1/repos/") or
            !(std.mem.endsWith(u8, parsed.value.path, "/commits") or std.mem.endsWith(u8, parsed.value.path, "/commits/verified-tree"))) return error.InvalidCommitIntent;
        return parsed;
    }

    fn proveRejectedCommit(self: *DaemonState, intent: CommitIntent, error_body: []const u8) !bool {
        const ErrorBody = struct { tag: []const u8 = "", code: []const u8 = "" };
        const rejected = std.json.parseFromSlice(ErrorBody, self.allocator, error_body, .{ .ignore_unknown_fields = true }) catch return false;
        defer rejected.deinit();
        if (!std.mem.eql(u8, rejected.value.tag, "HubInvalidInputError") or
            !std.mem.eql(u8, rejected.value.code, "verified_tree_candidate_rejected")) return false;
        const Original = struct { expectedGeneration: u64, baseCommitId: []const u8, targetRef: []const u8, expectedGitTreeOid: []const u8 };
        const original = std.json.parseFromSlice(Original, self.allocator, intent.body, .{ .ignore_unknown_fields = true }) catch return false;
        defer original.deinit();
        const fork_base = intent.forkBaseCommitId orelse return false;
        if (!validGitTreeOid(original.value.expectedGitTreeOid)) return false;
        const path = try std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}", .{self.sandbox_id});
        defer self.allocator.free(path);
        const response = self.backend.request(self.allocator, .{ .path = path, .idempotent = true }) catch return false;
        defer self.allocator.free(response.body);
        if (response.status != 200) return false;
        const Mount = struct { repoId: []const u8, ref: []const u8, baseCommitId: []const u8, forkBaseCommitId: ?[]const u8 = null, writable: bool = false };
        const Sandbox = struct { callerActor: []const u8, commitProtocol: []const u8, generation: u64, mounts: []Mount };
        const sandbox = std.json.parseFromSlice(Sandbox, self.allocator, response.body, .{ .ignore_unknown_fields = true }) catch return false;
        defer sandbox.deinit();
        const principal = self.walPrincipal() orelse return false;
        if (!std.mem.eql(u8, sandbox.value.callerActor, principal) or
            !std.mem.eql(u8, sandbox.value.commitProtocol, "sandbox-generation-v1") or
            sandbox.value.generation != original.value.expectedGeneration or sandbox.value.mounts.len != 1) return false;
        const mount = sandbox.value.mounts[0];
        const expected_path = try std.fmt.allocPrint(self.allocator, "/v1/repos/{s}/commits/verified-tree", .{mount.repoId});
        defer self.allocator.free(expected_path);
        // Both the mismatch and all authority/base checks describe this exact,
        // immutable request. Any delayed identical request necessarily rejects.
        return mount.writable and std.mem.eql(u8, expected_path, intent.path) and
            std.mem.eql(u8, mount.ref, original.value.targetRef) and
            std.mem.eql(u8, mount.baseCommitId, original.value.baseCommitId) and
            std.mem.eql(u8, mount.forkBaseCommitId orelse return false, fork_base);
    }

    fn reconcileCommitIntent(self: *DaemonState) anyerror![]u8 {
        const parsed = try self.parseCommitIntent();
        defer parsed.deinit();
        self.freezePublication(true);
        const response = self.backend.request(self.allocator, .{ .method = "POST", .path = parsed.value.path, .content_type = "application/json", .body = parsed.value.body }) catch return error.CommitOutcomeUnknown;
        errdefer self.allocator.free(response.body);
        if (response.status == 400 and try self.proveRejectedCommit(parsed.value, response.body)) {
            try self.clearCommitIntent();
            return error.CommitRejected;
        }
        // A rejection of a replay (for example an expired credential) does not
        // prove that the original request was rejected. Retain intent and freeze.
        if (response.status != 200 and response.status != 201) return error.CommitOutcomeUnknown;
        const Receipt = struct { commitId: []const u8, sandboxGeneration: u64 };
        const receipt = std.json.parseFromSlice(Receipt, self.allocator, response.body, .{ .ignore_unknown_fields = true }) catch return error.CommitAcceptedRecoveryRequired;
        defer receipt.deinit();
        if (self.hydrated_ok) {
            var iterator = self.vfs.repos.valueIterator();
            while (iterator.next()) |mounted| {
                const path = try std.fmt.allocPrint(self.allocator, "/v1/repos/{s}/commits{s}", .{ mounted.*.repo_id, if (std.mem.endsWith(u8, parsed.value.path, "/verified-tree")) "/verified-tree" else "" });
                defer self.allocator.free(path);
                if (std.mem.eql(u8, path, parsed.value.path)) return self.applyCommitReceipt(mounted.*, response.body);
            }
            return error.CommitAcceptedRecoveryRequired;
        }
        self.reconciling_commit = true;
        defer self.reconciling_commit = false;
        _ = self.hydrateSandboxAtomic(self.sandbox_id, false) catch return error.CommitAcceptedRecoveryRequired;
        try self.clearCommitIntent();
        return response.body;
    }

    pub fn commitRepo(self: *DaemonState, repo_id: []const u8, message: []const u8) ![]u8 {
        return self.commitRepoExpected(repo_id, message, null);
    }

    pub fn commitRepoExpected(self: *DaemonState, repo_id: []const u8, message: []const u8, expected_git_tree: ?[]const u8) ![]u8 {
        if (expected_git_tree) |oid| if (!validGitTreeOid(oid)) {
            return error.InvalidGitTreeOid;
        };
        if (self.pending_commit != null) {
            const intent = try self.parseCommitIntent();
            defer intent.deinit();
            const Expected = struct { message: []const u8, expectedGitTreeOid: ?[]const u8 = null };
            const original = try std.json.parseFromSlice(Expected, self.allocator, intent.value.body, .{ .ignore_unknown_fields = true });
            defer original.deinit();
            const path = try std.fmt.allocPrint(self.allocator, "/v1/repos/{s}/commits{s}", .{ repo_id, if (expected_git_tree != null) "/verified-tree" else "" });
            defer self.allocator.free(path);
            if (!std.mem.eql(u8, path, intent.value.path) or !std.mem.eql(u8, message, original.value.message) or
                !std.meta.eql(expected_git_tree == null, original.value.expectedGitTreeOid == null) or
                (if (expected_git_tree) |oid| !std.mem.eql(u8, oid, original.value.expectedGitTreeOid.?) else false)) return error.CommitPendingDifferentRequest;
            return self.reconcileCommitIntent();
        }
        if (self.scoped_commit_protocol and self.ambiguous_next_generation != 0) return error.FlushOutcomeUnknown;
        if ((expected_git_tree != null or self.scoped_commit_protocol) and self.vfs.repos.count() != 1) return error.MultipleMountedRepos;
        // The host already serializes ctl and FUSE/NFS with one OsMutex. Freeze
        // before the snapshot as an explicit invariant, including failure paths.
        if (self.scoped_commit_protocol) self.freezePublication(true);
        errdefer if (self.scoped_commit_protocol and self.pending_commit == null) self.freezePublication(false);
        const mounted = self.vfs.repos.get(repo_id) orelse return error.NotFound;
        const dirty = try mounted.overlay.exportDirtyDelta(self.allocator);
        defer overlay_mod.RepoOverlay.freeDirtyDelta(self.allocator, dirty);

        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(self.allocator);

        try body.appendSlice(self.allocator, "{");
        if (self.scoped_commit_protocol and self.sandbox_generation > 0) {
            const generation_field = try std.fmt.allocPrint(self.allocator, "\"expectedGeneration\":{d},", .{self.sandbox_generation});
            defer self.allocator.free(generation_field);
            try body.appendSlice(self.allocator, generation_field);
        }
        try body.appendSlice(self.allocator, "\"baseCommitId\":");
        try http_client.appendJsonString(self.allocator, &body, mounted.base_commit_id);
        try body.appendSlice(self.allocator, ",\"expectedHeadCommitId\":");
        try http_client.appendJsonString(self.allocator, &body, mounted.base_commit_id);
        try body.appendSlice(self.allocator, ",\"targetRef\":");
        try http_client.appendJsonString(self.allocator, &body, mounted.ref_name);
        try body.appendSlice(self.allocator, ",\"message\":");
        try http_client.appendJsonString(self.allocator, &body, message);
        if (expected_git_tree) |oid| {
            try body.appendSlice(self.allocator, ",\"expectedGitTreeOid\":");
            try http_client.appendJsonString(self.allocator, &body, oid);
        }
        try body.appendSlice(self.allocator, ",\"delta\":[");

        for (dirty, 0..) |d, i| {
            if (d.op == .put) try self.backend.putBlob(d.sha256, d.bytes);
            if (i > 0) try body.append(self.allocator, ',');
            const hex = manifest_mod.sha256ToHex(d.sha256);
            const op_str: []const u8 = switch (d.op) {
                .put => "put",
                .mkdir => "mkdir",
                .symlink => "symlink",
                .tombstone => "tombstone",
            };
            try body.appendSlice(self.allocator, "{\"path\":");
            try http_client.appendJsonString(self.allocator, &body, d.path);
            try body.appendSlice(self.allocator, ",\"op\":");
            try http_client.appendJsonString(self.allocator, &body, op_str);
            const meta_part = try std.fmt.allocPrint(self.allocator, ",\"mode\":{d},\"size\":{d},\"sha256\":\"{s}\",\"target\":", .{ d.mode, d.size, &hex });
            defer self.allocator.free(meta_part);
            try body.appendSlice(self.allocator, meta_part);
            try http_client.appendJsonString(self.allocator, &body, d.target);
            try body.append(self.allocator, '}');
        }
        try body.appendSlice(self.allocator, "]}");

        const commit_path = try std.fmt.allocPrint(self.allocator, "/v1/repos/{s}/commits{s}", .{ repo_id, if (expected_git_tree != null) "/verified-tree" else "" });
        defer self.allocator.free(commit_path);
        try self.prepareCommitIntent(commit_path, body.items);
        const resp = self.backend.request(self.allocator, .{ .method = "POST", .path = commit_path, .content_type = "application/json", .body = body.items }) catch |err| {
            if (self.pending_commit != null) return error.CommitOutcomeUnknown;
            return err;
        };
        // Single owner on error paths (NO double-free!)
        errdefer self.allocator.free(resp.body);
        if (resp.status >= 400 and resp.status < 500 and resp.status != 408) try self.clearCommitIntent();
        if (resp.status == 401 or resp.status == 403) return error.AccessDenied;
        if (resp.status == 409) return error.Conflict;
        if (resp.status >= 400 and resp.status < 500 and resp.status != 408) return error.CommitRejected;
        if (resp.status != 200 and resp.status != 201) return if (self.pending_commit != null) error.CommitOutcomeUnknown else error.HttpError;

        return self.applyCommitReceipt(mounted, resp.body);
    }

    // Preserve the current MountedRepo, inode table, CWDs and scratch editors.
    // Only a real sandbox rebind replaces the VFS identity.
    fn applyCommitReceipt(self: *DaemonState, mounted: *vfs_mod.MountedRepo, response_body: []u8) anyerror![]u8 {
        // Parse the EXACT returned commitId and fetch its pinned manifest (never mutable ref!)
        const CommitRespJson = struct { commitId: []const u8, sandboxGeneration: ?u64 = null };
        const parsed = std.json.parseFromSlice(CommitRespJson, self.allocator, response_body, .{ .ignore_unknown_fields = true }) catch return if (self.pending_commit != null) error.CommitAcceptedRecoveryRequired else error.InvalidResponse;
        defer parsed.deinit();

        if (parsed.value.sandboxGeneration) |generation| {
            if (generation == self.sandbox_generation and std.mem.eql(u8, mounted.base_commit_id, parsed.value.commitId)) {
                if (self.overlay_store != null and !self.saveRepoWalAndIndex(mounted)) return error.IoFailed;
                try self.clearCommitIntent();
                return response_body;
            }
            if (self.sandbox_generation == std.math.maxInt(u64) or generation != self.sandbox_generation + 1) return error.CommitAcceptedRecoveryRequired;
        }
        var loaded = self.backend.loadRepoAtCommit(self.allocator, mounted.org, mounted.name, mounted.ref_name, parsed.value.commitId) catch |err| {
            if (self.pending_commit != null) return error.CommitAcceptedRecoveryRequired;
            return err;
        };
        var base_transferred = false;
        errdefer if (!base_transferred) {
            loaded.manifest.deinit();
            self.allocator.free(loaded.ref_name);
            self.allocator.free(loaded.base_commit_id);
        };
        try mounted.overlay.advanceBase(loaded.manifest, true);
        base_transferred = true;
        mounted.overlay.setWritable(loaded.writable);
        if (self.overlay_store) |store| {
            if (self.walPrincipal()) |principal| {
                store.removeWalScoped(
                    self.hub_url,
                    principal,
                    self.sandbox_id,
                    self.sandbox_generation,
                    mounted.repo_id,
                    mounted.base_commit_id,
                );
                if (self.ambiguous_next_generation != 0) {
                    store.removeWalScoped(
                        self.hub_url,
                        principal,
                        self.sandbox_id,
                        self.ambiguous_next_generation,
                        mounted.repo_id,
                        mounted.base_commit_id,
                    );
                }
            }
        }
        self.allocator.free(mounted.base_commit_id);
        self.allocator.free(loaded.ref_name);
        mounted.base_commit_id = loaded.base_commit_id;
        mounted.hydrated_clock = mounted.overlay.clock;
        if (parsed.value.sandboxGeneration) |generation| {
            // The scoped Hub atomically advanced this exact base and removed its
            // persisted draft. Never GET-latest then overwrite a newer generation.
            self.sandbox_generation = generation;
            self.ambiguous_next_generation = 0;
            // No second publication is needed. The next explicit flush uses this
            // receipt generation as its CAS. A crash before here hydrates the
            // server's new generation and cannot replay old-generation WAL.
            if (self.overlay_store != null and !self.saveRepoWalAndIndex(mounted)) return error.IoFailed;
            try self.clearCommitIntent();
            return response_body;
        }
        if (self.scoped_commit_protocol) return error.CommitAcceptedRecoveryRequired;
        // Flush updated sandbox mount baseCommitId to Hub; if Hub flush fails, durably persist BOTH
        // the clean WAL2 at the new base and the local mount index (failing if neither succeeds)!
        _ = self.flushOverlayToHub() catch {
            if (!self.saveRepoWalAndIndex(mounted)) return error.IoFailed;
        };
        return response_body;
    }

    pub fn prefetchRepoDir(self: *DaemonState, repo_id: []const u8, dir_path: []const u8) !usize {
        const mounted = self.vfs.repos.get(repo_id) orelse return error.NotFound;
        var shas: std.ArrayListUnmanaged([32]u8) = .empty;
        defer shas.deinit(self.allocator);
        for (mounted.overlay.base.listDir(dir_path)) |idx| {
            const e = &mounted.overlay.base.entries[idx];
            if (e.kind == .file and e.size <= 1024 * 1024 and shas.items.len < 64) {
                try shas.append(self.allocator, e.sha256);
            }
        }
        return self.backend.prefetchBlobs(shas.items);
    }
};

pub fn sendHttp(fd: posix.fd_t, status: u16, content_type: []const u8, body: []const u8) void {
    const reason: []const u8 = switch (status) {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        else => "Internal Server Error",
    };
    var hdr_buf: [256]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, reason, content_type, body.len },
    ) catch return;
    _ = disk_store.writeAllFd(fd, hdr);
    if (body.len > 0) _ = disk_store.writeAllFd(fd, body);
}

const ContentLengthParse = union(enum) {
    none,
    value: usize,
    invalid,
};

pub fn parseContentLengthStrict(header_part: []const u8) ContentLengthParse {
    var lines = std.mem.splitSequence(u8, header_part, "\r\n");
    _ = lines.next();
    var found: ?usize = null;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
            return .invalid;
        }
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            const parsed = std.fmt.parseInt(usize, val, 10) catch return .invalid;
            if (found) |prev| {
                if (prev != parsed) return .invalid;
            } else {
                found = parsed;
            }
        }
    }
    return if (found) |v| .{ .value = v } else .none;
}

fn isValidRepoId(repo_id: []const u8) bool {
    const slash = std.mem.indexOfScalar(u8, repo_id, '/') orelse return false;
    const org = repo_id[0..slash];
    const repo = repo_id[slash + 1 ..];
    if (std.mem.indexOfScalar(u8, repo, '/') != null) return false;
    return manifest_mod.isSafeIdentifier(org) and manifest_mod.isSafeIdentifier(repo);
}

/// Read and frame a bounded HTTP request from `client_fd` WITHOUT holding the VFS mutex!
/// Gives up when `stop` is set, or after 5 seconds without a byte.
pub fn readControlRequest(allocator: std.mem.Allocator, client_fd: posix.fd_t, stop: *const std.atomic.Value(bool)) ReadRequestResult {
    var tv: c.timeval = .{ .sec = 0, .usec = 250_000 };
    _ = c.setsockopt(client_fd, c.SOL.SOCKET, c.SO.RCVTIMEO, &tv, @sizeOf(c.timeval));
    var silent_polls: usize = 0;

    var req_buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer req_buf.deinit(allocator);

    var tmp: [8192]u8 = undefined;
    var header_end: ?usize = null;
    var expected_total: usize = 0;
    const max_req_bytes: usize = 1024 * 1024;

    while (req_buf.items.len <= max_req_bytes) {
        const n = c.read(client_fd, &tmp, tmp.len);
        if (stop.load(.acquire)) {
            req_buf.deinit(allocator);
            return .closed;
        }
        if (n < 0) {
            const err = posix.errno(n);
            if (err == .INTR) continue;
            if (err == .AGAIN) {
                silent_polls += 1;
                if (silent_polls < 20) continue;
            }
            req_buf.deinit(allocator);
            return .closed;
        }
        if (n == 0) break;
        silent_polls = 0;
        req_buf.appendSlice(allocator, tmp[0..@intCast(n)]) catch {
            req_buf.deinit(allocator);
            return .payload_too_large;
        };
        if (header_end == null) {
            if (std.mem.indexOf(u8, req_buf.items, "\r\n\r\n")) |idx| {
                header_end = idx;
                const cl = switch (parseContentLengthStrict(req_buf.items[0..idx])) {
                    .none => @as(usize, 0),
                    .value => |v| v,
                    .invalid => {
                        req_buf.deinit(allocator);
                        return .bad_request;
                    },
                };
                const sum1 = @addWithOverflow(idx, @as(usize, 4));
                const sum2 = @addWithOverflow(sum1[0], cl);
                if (sum1[1] != 0 or sum2[1] != 0 or sum2[0] > max_req_bytes) {
                    req_buf.deinit(allocator);
                    return .payload_too_large;
                }
                expected_total = sum2[0];
            } else if (req_buf.items.len > 65536) {
                req_buf.deinit(allocator);
                return .payload_too_large;
            }
        }
        if (header_end != null and req_buf.items.len >= expected_total) break;
    }

    const hdr_end = header_end orelse {
        req_buf.deinit(allocator);
        return .bad_request;
    };
    if (req_buf.items.len < expected_total) {
        req_buf.deinit(allocator);
        return .bad_request;
    }

    const raw = req_buf.toOwnedSlice(allocator) catch {
        req_buf.deinit(allocator);
        return .closed;
    };
    const first_eol = std.mem.indexOf(u8, raw[0..hdr_end], "\r\n") orelse hdr_end;
    var line_it = std.mem.splitScalar(u8, raw[0..first_eol], ' ');
    const method = line_it.next() orelse {
        allocator.free(raw);
        return .bad_request;
    };
    const raw_path = line_it.next() orelse {
        allocator.free(raw);
        return .bad_request;
    };
    var auth_bearer: ?[]const u8 = null;
    {
        var h_it = std.mem.splitSequence(u8, raw[first_eol..hdr_end], "\r\n");
        while (h_it.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const hname = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(hname, "authorization")) {
                const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.mem.startsWith(u8, hval, "Bearer ")) {
                    auth_bearer = std.mem.trim(u8, hval["Bearer ".len..], " \t");
                }
            }
        }
    }
    const body = raw[hdr_end + 4 .. expected_total];
    return .{ .ok = .{
        .allocator = allocator,
        .raw = raw,
        .method = method,
        .path = raw_path,
        .body = body,
        .auth_bearer = auth_bearer,
    } };
}

fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

pub const ControlResponse = struct {
    status: u16,
    body: []u8,
};

/// The controller names a snapshot, an existing copy, or an immutable tree
/// supplied by the daemon's reader. No branch, publication or login side effects.
pub const CopyKind = enum { folder, snapshot, repo, copy };

pub const CopyRequest = struct {
    id: []const u8,
    kind: CopyKind,
    source: []const u8,
};

fn makeCopy(state: *DaemonState, req: CopyRequest) !*vfs_mod.MountedView {
    if (!manifest_mod.isSafeIdentifier(req.id)) return error.InvalidPath;
    const vfs = state.vfs;
    if (vfs.getView(req.id) != null) return error.AlreadyExists;
    if (req.kind == .copy) {
        if (!manifest_mod.isSafeIdentifier(req.source)) return error.InvalidPath;
        return vfs.forkCopy(req.source, req.id);
    }
    const alloc = state.allocator;
    const base = switch (req.kind) {
        .folder, .snapshot => blk: {
            if (!state.local_only) return error.AccessDenied;
            const snapshot = if (req.kind == .folder)
                try state.registerLocalSnapshot(null, req.source, &.{})
            else
                state.snapshots.getPtr(req.source) orelse return error.NotFound;
            break :blk try manifest_mod.Manifest.decode(alloc, snapshot.manifest_bytes);
        },
        .repo => blk: {
            if (!isValidRepoId(req.source)) return error.InvalidPath;
            const i = std.mem.indexOfScalar(u8, req.source, '/').?;
            const loaded = try vfs.loader.loadRepo(alloc, req.source[0..i], req.source[i + 1 ..]);
            alloc.free(loaded.base_commit_id);
            alloc.free(loaded.ref_name);
            break :blk loaded.manifest;
        },
        .copy => unreachable,
    };
    return vfs.createCopy(req.id, base, .{});
}

fn copyError(alloc: std.mem.Allocator, err: anyerror) ControlResponse {
    const status: u16 = switch (err) {
        error.InvalidPath, error.InvalidSourceDir, error.InvalidArgument => 400,
        error.NotFound => 404,
        error.AccessDenied => 403,
        error.AlreadyExists => 409,
        error.TooManyEntries, error.FileTooBig, error.CacheFull => 413,
        else => 500,
    };
    return .{ .status = status, .body = std.fmt.allocPrint(alloc, "{{\"error\":\"{s}\"}}", .{@errorName(err)}) catch &.{} };
}

/// A binary-safe export. Stop before the control client's HTTP response limit:
/// either the entire set of edits is returned or the caller gets a 413.
fn exportChanges(alloc: std.mem.Allocator, view: *const vfs_mod.MountedView) ![]u8 {
    const limit = 128 * 1024 * 1024;
    const changes = try view.changesBounded(alloc, limit);
    defer overlay_mod.RepoOverlay.freeDirtyDelta(alloc, changes);
    const enc = std.base64.standard.Encoder;
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(alloc);
    try out.print(alloc, "{{\"id\":\"{s}\",\"entries\":[", .{view.view_id});
    for (changes, 0..) |change, index| {
        if (index != 0) try out.append(alloc, ',');
        try out.appendSlice(alloc, "{\"path\":");
        try http_client.appendJsonString(alloc, &out, change.path);
        try out.print(alloc, ",\"op\":\"{s}\",\"mode\":{d}", .{ @tagName(change.op), change.mode });
        switch (change.op) {
            .put => {
                try out.appendSlice(alloc, ",\"base64\":\"");
                const n = enc.calcSize(change.bytes.len);
                if (n + out.items.len + 4 > limit) return error.FileTooBig;
                _ = enc.encode(try out.addManyAsSlice(alloc, n), change.bytes);
                try out.append(alloc, '"');
            },
            .symlink => {
                try out.appendSlice(alloc, ",\"target\":");
                try http_client.appendJsonString(alloc, &out, change.target);
            },
            .mkdir, .tombstone => {},
        }
        try out.append(alloc, '}');
        if (out.items.len + 2 > limit) return error.FileTooBig;
    }
    try out.appendSlice(alloc, "]}");
    return out.toOwnedSlice(alloc);
}

/// Dispatch an already-parsed control request while holding the VFS mutex (zero socket reads inside lock).
pub fn dispatchControlRequest(state: *DaemonState, req: *const ParsedControlRequest) ControlResponse {
    const alloc = state.allocator;
    if (state.ctl_token) |expected| {
        const provided = req.auth_bearer orelse {
            return .{ .status = 401, .body = alloc.dupe(u8, "{\"error\":\"unauthorized\"}") catch &.{} };
        };
        if (!constantTimeEql(expected, provided)) {
            return .{ .status = 401, .body = alloc.dupe(u8, "{\"error\":\"unauthorized\"}") catch &.{} };
        }
    }
    const method = req.method;
    const raw_path = req.path;
    const body = req.body;

    // Keep host directory import exclusive to an explicitly local controller.
    // A Hub-backed daemon may fork its mounted repositories only.
    const importing = std.mem.eql(u8, raw_path, "/ctl/snapshots/local");
    if ((importing and !state.local_only) or
        ((importing or std.mem.eql(u8, raw_path, "/ctl/copies") or std.mem.eql(u8, raw_path, "/ctl/views") or std.mem.startsWith(u8, raw_path, "/ctl/views/")) and
            (state.ctl_token == null or state.ctl_token.?.len == 0)))
    {
        return .{ .status = 403, .body = alloc.dupe(u8, "{\"error\":\"controller_required\"}") catch &.{} };
    }

    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, raw_path, "/ctl/stats")) {
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(alloc);
        out.appendSlice(alloc, "{\"sandboxId\":") catch return .{ .status = 500, .body = alloc.dupe(u8, "{\"error\":\"oom\"}") catch &.{} };
        http_client.appendJsonString(alloc, &out, state.sandbox_id) catch return .{ .status = 500, .body = &.{} };
        out.appendSlice(alloc, ",\"actor\":") catch return .{ .status = 500, .body = &.{} };
        http_client.appendJsonString(alloc, &out, state.actor) catch return .{ .status = 500, .body = &.{} };
        const nums = std.fmt.allocPrint(
            alloc,
            ",\"instanceId\":{d},\"generation\":{d},\"hydratedOk\":{s},\"localOnly\":{s},\"mountedRepos\":{d},\"activeViews\":{d},\"cacheHits\":{d},\"cacheMisses\":{d},\"cacheEvictions\":{d},\"cacheCorruptions\":{d},\"cacheSkips\":{d},\"fetchErrors\":{d},\"batchPrefetches\":{d},\"manifestsLoaded\":{d}}}",
            .{
                state.vfs.instance_id,
                state.sandbox_generation,
                if (state.hydrated_ok) "true" else "false",
                if (state.local_only) "true" else "false",
                state.vfs.repos.count(),
                state.vfs.views.count(),
                state.activeBlobCache().hits,
                state.activeBlobCache().misses,
                state.activeBlobCache().evictions,
                state.activeBlobCache().corruptions,
                state.activeBlobCache().skips,
                state.backend.fetch_errors,
                state.backend.batch_prefetches,
                state.backend.manifests_loaded,
            },
        ) catch return .{ .status = 500, .body = &.{} };
        defer alloc.free(nums);
        out.appendSlice(alloc, nums) catch return .{ .status = 500, .body = &.{} };
        return .{ .status = 200, .body = out.toOwnedSlice(alloc) catch &.{} };
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, raw_path, "/ctl/flush")) {
        const count = state.flushOverlayToHub() catch |err| {
            const st: u16 = switch (err) {
                error.Conflict => 409,
                error.AccessDenied => 403,
                error.NotHydrated => 503,
                else => 500,
            };
            const msg = std.fmt.allocPrint(alloc, "{{\"error\":\"flush_failed\",\"reason\":\"{s}\"}}", .{@errorName(err)}) catch return .{ .status = st, .body = &.{} };
            return .{ .status = st, .body = msg };
        };
        const resp = std.fmt.allocPrint(alloc, "{{\"flushed\":{d},\"generation\":{d}}}", .{ count, state.sandbox_generation }) catch return .{ .status = 500, .body = &.{} };
        return .{ .status = 200, .body = resp };
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.startsWith(u8, raw_path, "/ctl/prefetch/")) {
        const repo_id = raw_path["/ctl/prefetch/".len..];
        if (!isValidRepoId(repo_id)) {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_repo_id\"}") catch &.{} };
        }
        const DirJson = struct { dir: []const u8 = "" };
        const parsed = std.json.parseFromSlice(DirJson, alloc, if (body.len > 0) body else "{}", .{ .ignore_unknown_fields = true }) catch {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"bad_json\"}") catch &.{} };
        };
        defer parsed.deinit();
        const prefetched = state.prefetchRepoDir(repo_id, parsed.value.dir) catch {
            return .{ .status = 404, .body = alloc.dupe(u8, "{\"error\":\"repo_not_mounted\"}") catch &.{} };
        };
        const resp = std.fmt.allocPrint(alloc, "{{\"prefetched\":{d}}}", .{prefetched}) catch return .{ .status = 500, .body = &.{} };
        return .{ .status = 200, .body = resp };
    }

    if (std.mem.eql(u8, method, "GET") and std.mem.startsWith(u8, raw_path, "/ctl/status/")) {
        const repo_id = raw_path["/ctl/status/".len..];
        if (!isValidRepoId(repo_id)) {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_repo_id\"}") catch &.{} };
        }
        const mounted = state.vfs.repos.get(repo_id) orelse {
            return .{ .status = 404, .body = alloc.dupe(u8, "{\"error\":\"repo_not_mounted\"}") catch &.{} };
        };
        // Metadata-only summary: NEVER reads spilled file payloads from disk!
        const dirty = mounted.overlay.exportDirtySummary(alloc) catch return .{ .status = 500, .body = &.{} };
        defer alloc.free(dirty);
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(alloc);
        out.appendSlice(alloc, "{\"repoId\":") catch return .{ .status = 500, .body = &.{} };
        http_client.appendJsonString(alloc, &out, repo_id) catch return .{ .status = 500, .body = &.{} };
        out.appendSlice(alloc, ",\"ref\":") catch return .{ .status = 500, .body = &.{} };
        http_client.appendJsonString(alloc, &out, mounted.ref_name) catch return .{ .status = 500, .body = &.{} };
        out.appendSlice(alloc, ",\"baseCommitId\":") catch return .{ .status = 500, .body = &.{} };
        http_client.appendJsonString(alloc, &out, mounted.base_commit_id) catch return .{ .status = 500, .body = &.{} };
        const mid = std.fmt.allocPrint(
            alloc,
            ",\"instanceId\":{d},\"clock\":{d},\"lastDeleteClock\":{d},\"writable\":{s},\"publicationFrozen\":{s},\"dirty\":[",
            .{ state.vfs.instance_id, mounted.overlay.clock, mounted.overlay.last_delete_clock, if (mounted.overlay.writable) "true" else "false", if (mounted.overlay.publication_frozen) "true" else "false" },
        ) catch return .{ .status = 500, .body = &.{} };
        defer alloc.free(mid);
        out.appendSlice(alloc, mid) catch return .{ .status = 500, .body = &.{} };
        for (dirty, 0..) |d, i| {
            if (i > 0) out.append(alloc, ',') catch return .{ .status = 500, .body = &.{} };
            const op_str: []const u8 = switch (d.op) {
                .put => "put",
                .mkdir => "mkdir",
                .symlink => "symlink",
                .tombstone => "tombstone",
            };
            out.appendSlice(alloc, "{\"path\":") catch return .{ .status = 500, .body = &.{} };
            http_client.appendJsonString(alloc, &out, d.path) catch return .{ .status = 500, .body = &.{} };
            const item = std.fmt.allocPrint(alloc, ",\"op\":\"{s}\",\"size\":{d}}}", .{ op_str, d.size }) catch return .{ .status = 500, .body = &.{} };
            defer alloc.free(item);
            out.appendSlice(alloc, item) catch return .{ .status = 500, .body = &.{} };
        }
        out.appendSlice(alloc, "]}") catch return .{ .status = 500, .body = &.{} };
        return .{ .status = 200, .body = out.toOwnedSlice(alloc) catch &.{} };
    }

    const verified_commit = std.mem.startsWith(u8, raw_path, "/ctl/commit-verified/");
    if (std.mem.eql(u8, method, "POST") and (verified_commit or std.mem.startsWith(u8, raw_path, "/ctl/commit/"))) {
        const prefix: []const u8 = if (verified_commit) "/ctl/commit-verified/" else "/ctl/commit/";
        const repo_id = raw_path[prefix.len..];
        if (!isValidRepoId(repo_id)) {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_repo_id\"}") catch &.{} };
        }
        const MsgJson = struct { message: []const u8 = "commit from sfs", expectedGitTreeOid: ?[]const u8 = null };
        const parsed = std.json.parseFromSlice(MsgJson, alloc, if (body.len > 0) body else "{}", .{ .ignore_unknown_fields = true }) catch {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"bad_json\"}") catch &.{} };
        };
        defer parsed.deinit();
        if ((verified_commit and parsed.value.expectedGitTreeOid == null) or
            (if (parsed.value.expectedGitTreeOid) |oid| !validGitTreeOid(oid) else false))
        {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_git_tree_oid\"}") catch &.{} };
        }
        const commit_json = state.commitRepoExpected(repo_id, parsed.value.message, parsed.value.expectedGitTreeOid) catch |err| {
            const st: u16 = switch (err) {
                error.AccessDenied => 403,
                error.NotFound => 404,
                error.Conflict => 409,
                error.MultipleMountedRepos, error.CommitPendingDifferentRequest => 409,
                error.CommitRejected => 400,
                error.CommitOutcomeUnknown, error.CommitAcceptedRecoveryRequired, error.FlushOutcomeUnknown => 503,
                error.CommitIntentTooLarge => 413,
                else => 500,
            };
            const msg = std.fmt.allocPrint(alloc, "{{\"error\":\"commit_failed\",\"reason\":\"{s}\"}}", .{@errorName(err)}) catch return .{ .status = st, .body = &.{} };
            return .{ .status = st, .body = msg };
        };
        return .{ .status = 201, .body = commit_json };
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, raw_path, "/ctl/rebind")) {
        const RebindJson = struct { sandboxId: []const u8 };
        const parsed = std.json.parseFromSlice(RebindJson, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"bad_json\"}") catch &.{} };
        };
        defer parsed.deinit();
        if (!manifest_mod.isSafeIdentifier(parsed.value.sandboxId)) {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_sandbox_id\"}") catch &.{} };
        }
        const count = state.rebindSandbox(parsed.value.sandboxId) catch |err| {
            const st: u16 = switch (err) {
                error.NotFound => 404,
                error.AccessDenied => 403,
                error.Conflict => 409,
                error.InvalidResponse => 400,
                error.CommitOutcomeUnknown => 503,
                else => 500,
            };
            const msg = std.fmt.allocPrint(alloc, "{{\"error\":\"rebind_failed\",\"reason\":\"{s}\"}}", .{@errorName(err)}) catch return .{ .status = st, .body = &.{} };
            return .{ .status = st, .body = msg };
        };
        const resp = std.fmt.allocPrint(alloc, "{{\"rebound\":true,\"hydrated\":{d},\"generation\":{d}}}", .{ count, state.sandbox_generation }) catch return .{ .status = 500, .body = &.{} };
        return .{ .status = 200, .body = resp };
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, raw_path, "/ctl/snapshots/local")) {
        const SnapJson = struct {
            sourceDir: []const u8,
            snapshotId: ?[]const u8 = null,
            exclude: []const []const u8 = &.{},
        };
        const parsed = std.json.parseFromSlice(SnapJson, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"bad_json\"}") catch &.{} };
        };
        defer parsed.deinit();
        const snap = state.registerLocalSnapshot(parsed.value.snapshotId, parsed.value.sourceDir, parsed.value.exclude) catch |err| {
            const st: u16 = switch (err) {
                error.InvalidSourceDir => 400,
                error.NotFound => 404,
                error.TooManyEntries, error.FileTooBig, error.CacheFull => 413,
                else => 500,
            };
            const msg = std.fmt.allocPrint(alloc, "{{\"error\":\"snapshot_failed\",\"reason\":\"{s}\"}}", .{@errorName(err)}) catch return .{ .status = st, .body = &.{} };
            return .{ .status = st, .body = msg };
        };
        const hex = manifest_mod.sha256ToHex(snap.manifest_digest);
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(alloc);
        out.appendSlice(alloc, "{\"snapshotId\":") catch return .{ .status = 500, .body = &.{} };
        http_client.appendJsonString(alloc, &out, snap.id) catch return .{ .status = 500, .body = &.{} };
        const tail = std.fmt.allocPrint(
            alloc,
            ",\"manifestDigest\":\"{s}\",\"entryCount\":{d},\"blobCount\":{d},\"bytesCaptured\":{d}}}",
            .{ &hex, snap.entry_count, snap.blob_count, snap.bytes_captured },
        ) catch return .{ .status = 500, .body = &.{} };
        defer alloc.free(tail);
        out.appendSlice(alloc, tail) catch return .{ .status = 500, .body = &.{} };
        return .{ .status = 201, .body = out.toOwnedSlice(alloc) catch &.{} };
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, raw_path, "/ctl/copies")) {
        const parsed = std.json.parseFromSlice(CopyRequest, alloc, body, .{}) catch
            return copyError(alloc, error.InvalidArgument);
        defer parsed.deinit();
        const view = makeCopy(state, parsed.value) catch |err| return copyError(alloc, err);
        const response = std.fmt.allocPrint(alloc, "{{\"id\":\"{s}\",\"path\":\".views/{s}\"}}", .{ view.view_id, view.view_id }) catch {
            state.vfs.discardView(view.view_id) catch unreachable;
            return copyError(alloc, error.OutOfMemory);
        };
        return .{ .status = 201, .body = response };
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, raw_path, "/ctl/views")) {
        const ViewReqJson = struct {
            viewId: []const u8,
            snapshotId: ?[]const u8 = null,
            parentViewId: ?[]const u8 = null,
            repoId: ?[]const u8 = null,
            includeDirty: bool = true,
            includeScratch: bool = true,
            writable: bool = true,
            ephemeral: bool = true,
            observed: bool = false,
        };
        const parsed = std.json.parseFromSlice(ViewReqJson, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"bad_json\"}") catch &.{} };
        };
        defer parsed.deinit();
        if (!manifest_mod.isSafeIdentifier(parsed.value.viewId)) {
            return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_view_id\"}") catch &.{} };
        }
        var challenge: [16]u8 = undefined;
        disk_store.bootEntropyBytes(&challenge);
        const view_opts = vfs_mod.ViewOptions{
            .writable = parsed.value.writable,
            .ephemeral = parsed.value.ephemeral,
            .observed = parsed.value.observed,
            .challenge = challenge,
        };

        const view_res: overlay_mod.FsError!*vfs_mod.MountedView = if (parsed.value.parentViewId) |pid|
            state.vfs.forkView(pid, parsed.value.viewId, parsed.value.includeDirty, parsed.value.includeScratch, view_opts)
        else if (parsed.value.repoId) |rid| blk: {
            if (!isValidRepoId(rid)) break :blk error.InvalidPath;
            const slash = std.mem.indexOfScalar(u8, rid, '/').?;
            break :blk state.vfs.forkRepoToView(rid[0..slash], rid[slash + 1 ..], parsed.value.viewId, parsed.value.includeDirty, parsed.value.includeScratch, view_opts);
        } else if (parsed.value.snapshotId) |sid| blk: {
            const snap = state.snapshots.get(sid) orelse break :blk error.NotFound;
            const decoded = manifest_mod.Manifest.decode(alloc, snap.manifest_bytes) catch break :blk error.CorruptData;
            break :blk state.vfs.createView(parsed.value.viewId, decoded, snap.manifest_digest, null, view_opts);
        } else blk: {
            const empty_m = manifest_mod.Manifest.initEmpty(alloc);
            break :blk state.vfs.createView(parsed.value.viewId, empty_m, manifest_mod.zero_sha256, null, view_opts);
        };

        const view = view_res catch |err| {
            const st: u16 = switch (err) {
                error.NotFound => 404,
                error.AlreadyExists => 409,
                error.InvalidPath => 400,
                error.AccessDenied => 403,
                else => 500,
            };
            const msg = std.fmt.allocPrint(alloc, "{{\"error\":\"view_create_failed\",\"reason\":\"{s}\"}}", .{@errorName(err)}) catch return .{ .status = st, .body = &.{} };
            return .{ .status = st, .body = msg };
        };

        const base_hex = manifest_mod.sha256ToHex(view.base_digest);
        const hex_chars = "0123456789abcdef";
        var chal_hex: [32]u8 = undefined;
        for (view.challenge, 0..) |b, ci| {
            chal_hex[ci * 2] = hex_chars[b >> 4];
            chal_hex[ci * 2 + 1] = hex_chars[b & 0x0f];
        }
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(alloc);
        out.appendSlice(alloc, "{\"viewId\":") catch return .{ .status = 500, .body = &.{} };
        http_client.appendJsonString(alloc, &out, view.view_id) catch return .{ .status = 500, .body = &.{} };
        out.appendSlice(alloc, ",\"mountSubpath\":") catch return .{ .status = 500, .body = &.{} };
        const subpath = std.fmt.allocPrint(alloc, ".views/{s}", .{view.view_id}) catch return .{ .status = 500, .body = &.{} };
        defer alloc.free(subpath);
        http_client.appendJsonString(alloc, &out, subpath) catch return .{ .status = 500, .body = &.{} };
        const tail = std.fmt.allocPrint(
            alloc,
            ",\"instanceId\":{d},\"baseDigest\":\"{s}\",\"challenge\":\"{s}\",\"writable\":{s},\"ephemeral\":{s},\"observed\":{s}}}",
            .{
                view.instance_id,
                &base_hex,
                &chal_hex,
                if (view.overlay.writable) "true" else "false",
                if (view.ephemeral) "true" else "false",
                if (view.observed) "true" else "false",
            },
        ) catch return .{ .status = 500, .body = &.{} };
        defer alloc.free(tail);
        out.appendSlice(alloc, tail) catch return .{ .status = 500, .body = &.{} };
        return .{ .status = 201, .body = out.toOwnedSlice(alloc) catch &.{} };
    }

    if (std.mem.startsWith(u8, raw_path, "/ctl/views/")) {
        const rest = raw_path["/ctl/views/".len..];
        const qmark = std.mem.indexOfScalar(u8, rest, '?');
        const path_only = if (qmark) |qi| rest[0..qi] else rest;
        const query = if (qmark) |qi| rest[qi + 1 ..] else "";

        if (std.mem.eql(u8, method, "DELETE") and std.mem.indexOfScalar(u8, path_only, '/') == null) {
            if (!manifest_mod.isSafeIdentifier(path_only)) {
                return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_view_id\"}") catch &.{} };
            }
            state.vfs.discardView(path_only) catch |err| {
                const st: u16 = if (err == error.NotFound) 404 else 500;
                return .{ .status = st, .body = alloc.dupe(u8, "{\"error\":\"view_not_found\"}") catch &.{} };
            };
            // Frozen fork lowers are only reachable through views; with none left their cache
            // pins can be returned so the bounded cache does not fill with dead fork bytes.
            if (state.vfs.views.count() == 0) {
                if (state.local_blobs) |lb| lb.releaseSinkPins();
            }
            return .{ .status = 200, .body = alloc.dupe(u8, "{\"discarded\":true}") catch &.{} };
        }

        if (std.mem.indexOfScalar(u8, path_only, '/')) |slash| {
            const view_id = path_only[0..slash];
            const action = path_only[slash + 1 ..];
            if (!manifest_mod.isSafeIdentifier(view_id)) {
                return .{ .status = 400, .body = alloc.dupe(u8, "{\"error\":\"invalid_view_id\"}") catch &.{} };
            }

            if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, action, "seal")) {
                const summary_opt = state.vfs.sealView(view_id) catch |err| {
                    const st: u16 = if (err == error.NotFound) 404 else 500;
                    return .{ .status = st, .body = alloc.dupe(u8, "{\"error\":\"view_not_found\"}") catch &.{} };
                };
                const view = state.vfs.getView(view_id).?;
                const base_hex = manifest_mod.sha256ToHex(view.base_digest);
                if (summary_opt) |sum| {
                    const rec_hex = manifest_mod.sha256ToHex(sum.receipt_sha256);
                    var out: std.ArrayListUnmanaged(u8) = .empty;
                    errdefer out.deinit(alloc);
                    out.appendSlice(alloc, "{\"viewId\":") catch return .{ .status = 500, .body = &.{} };
                    http_client.appendJsonString(alloc, &out, view_id) catch return .{ .status = 500, .body = &.{} };
                    const tail = std.fmt.allocPrint(
                        alloc,
                        ",\"sealed\":true,\"authoritative\":false,\"instanceId\":{d},\"baseDigest\":\"{s}\",\"entryCount\":{d},\"incomplete\":{s},\"receiptSha256\":\"{s}\"}}",
                        .{ view.instance_id, &base_hex, sum.entry_count, if (sum.incomplete) "true" else "false", &rec_hex },
                    ) catch return .{ .status = 500, .body = &.{} };
                    defer alloc.free(tail);
                    out.appendSlice(alloc, tail) catch return .{ .status = 500, .body = &.{} };
                    return .{ .status = 200, .body = out.toOwnedSlice(alloc) catch &.{} };
                }
                const resp = std.fmt.allocPrint(
                    alloc,
                    "{{\"viewId\":\"{s}\",\"sealed\":true,\"authoritative\":false,\"instanceId\":{d},\"baseDigest\":\"{s}\"}}",
                    .{ view_id, view.instance_id, &base_hex },
                ) catch return .{ .status = 500, .body = &.{} };
                return .{ .status = 200, .body = resp };
            }

            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, action, "journal")) {
                const view = state.vfs.getView(view_id) orelse {
                    return .{ .status = 404, .body = alloc.dupe(u8, "{\"error\":\"view_not_found\"}") catch &.{} };
                };
                const j = view.journal orelse {
                    return .{ .status = 404, .body = alloc.dupe(u8, "{\"error\":\"view_not_observed\"}") catch &.{} };
                };
                const json = j.toJson(alloc, view.view_id, view.instance_id, view.base_digest) catch return .{ .status = 500, .body = &.{} };
                return .{ .status = 200, .body = json };
            }

            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, action, "changes")) {
                const view = state.vfs.getView(view_id) orelse return copyError(alloc, error.NotFound);
                const json = exportChanges(alloc, view) catch |err| return copyError(alloc, err);
                return .{ .status = 200, .body = json };
            }

            if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, action, "delta")) {
                const view = state.vfs.getView(view_id) orelse {
                    return .{ .status = 404, .body = alloc.dupe(u8, "{\"error\":\"view_not_found\"}") catch &.{} };
                };
                const include_scratch = std.mem.indexOf(u8, query, "includeScratch=1") != null or
                    std.mem.indexOf(u8, query, "includeScratch=true") != null;
                const delta = view.overlay.exportViewDelta(alloc, include_scratch) catch return .{ .status = 500, .body = &.{} };
                defer overlay_mod.RepoOverlay.freeDirtyDelta(alloc, delta);
                var out: std.ArrayListUnmanaged(u8) = .empty;
                errdefer out.deinit(alloc);
                out.appendSlice(alloc, "{\"viewId\":") catch return .{ .status = 500, .body = &.{} };
                http_client.appendJsonString(alloc, &out, view.view_id) catch return .{ .status = 500, .body = &.{} };
                out.appendSlice(alloc, if (include_scratch) ",\"includeScratch\":true,\"entries\":[" else ",\"includeScratch\":false,\"entries\":[") catch return .{ .status = 500, .body = &.{} };
                for (delta, 0..) |d, idx| {
                    if (idx > 0) out.append(alloc, ',') catch return .{ .status = 500, .body = &.{} };
                    const op_str: []const u8 = switch (d.op) {
                        .put => "put",
                        .mkdir => "mkdir",
                        .symlink => "symlink",
                        .tombstone => "tombstone",
                    };
                    const hex = manifest_mod.sha256ToHex(d.sha256);
                    out.appendSlice(alloc, "{\"path\":") catch return .{ .status = 500, .body = &.{} };
                    http_client.appendJsonString(alloc, &out, d.path) catch return .{ .status = 500, .body = &.{} };
                    const meta = std.fmt.allocPrint(alloc, ",\"op\":\"{s}\",\"mode\":{d},\"size\":{d},\"sha256\":\"{s}\",\"target\":", .{ op_str, d.mode, d.size, &hex }) catch return .{ .status = 500, .body = &.{} };
                    defer alloc.free(meta);
                    out.appendSlice(alloc, meta) catch return .{ .status = 500, .body = &.{} };
                    http_client.appendJsonString(alloc, &out, d.target) catch return .{ .status = 500, .body = &.{} };
                    out.append(alloc, '}') catch return .{ .status = 500, .body = &.{} };
                }
                out.appendSlice(alloc, "]}") catch return .{ .status = 500, .body = &.{} };
                return .{ .status = 200, .body = out.toOwnedSlice(alloc) catch &.{} };
            }
        }
    }

    return .{ .status = 404, .body = alloc.dupe(u8, "{\"error\":\"not_found\"}") catch &.{} };
}
/// SHA-1 Git tree identity, deliberately canonical at both CLI and control ingress.
pub fn validGitTreeOid(oid: []const u8) bool {
    if (oid.len != 40) return false;
    for (oid) |char| if (!(char >= '0' and char <= '9') and !(char >= 'a' and char <= 'f')) return false;
    return true;
}

test "Neon audit fixes: 409 flush cleans up speculative g+1 WAL2+index, Transfer-Encoding rejected, and sandboxId/repoId traversal blocked" {
    const alloc = std.testing.allocator;

    // 1. Transfer-Encoding header rejected by parseContentLengthStrict
    try std.testing.expectEqual(
        ContentLengthParse.invalid,
        parseContentLengthStrict("POST /ctl/flush HTTP/1.1\r\nTransfer-Encoding: chunked"),
    );

    // 2. Real loopback stub Hub returning 409 Conflict on PUT /v1/sandboxes/sbx_409/overlay:
    //    verify speculative g+1 WAL2 + mount index are durably UNLINKED so a restart at g+1
    //    can NEVER clobber another writer's committed g+1 overlay!
    const nfs_mod = @import("../nfs/server.zig");
    const bound = try nfs_mod.bindLoopbackTcp(0);
    defer _ = c.close(bound.fd);

    const StubServer = struct {
        listen_fd: posix.fd_t,
        fn run(self: @This()) void {
            var addr: c.sockaddr.in = undefined;
            var len: c.socklen_t = @sizeOf(c.sockaddr.in);
            const cli = c.accept(self.listen_fd, @ptrCast(&addr), &len);
            if (cli < 0) return;
            defer _ = c.close(cli);
            // Read all of it: closing a socket with bytes left unread can reset the answer.
            var never = std.atomic.Value(bool).init(false);
            switch (readControlRequest(std.testing.allocator, cli, &never)) {
                .ok => |request| {
                    var owned = request;
                    owned.deinit();
                },
                else => return,
            }
            sendHttp(cli, 409, "application/json", "{\"error\":\"conflict\"}");
        }
    };
    const srv_thread = try std.Thread.spawn(.{}, StubServer.run, .{StubServer{ .listen_fd = bound.fd }});
    defer srv_thread.join();

    var dir_buf: [128]u8 = undefined;
    const tmp_ov = try std.fmt.bufPrint(&dir_buf, "/tmp/sfs-neon-409-{d}", .{c.getpid()});
    var cache_buf: [128]u8 = undefined;
    const tmp_cache = try std.fmt.bufPrint(&cache_buf, "/tmp/sfs-neon-409-cache-{d}", .{c.getpid()});
    var url_buf: [64]u8 = undefined;
    const hub_url = try std.fmt.bufPrint(&url_buf, "http://127.0.0.1:{d}", .{bound.port});

    var backend = try http_client.HubBackend.init(alloc, hub_url, "will", null, tmp_cache, 1024 * 1024, null);
    defer backend.deinit();

    const DummyLoader = struct {
        fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            return .{
                .manifest = manifest_mod.Manifest.initEmpty(a),
                .base_commit_id = a.dupe(u8, "base1") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var dummy: u8 = 0;
    var vfs = try vfs_mod.Vfs.init(alloc, backend.blobSource(), .{
        .ctx = &dummy,
        .loadRepoFn = DummyLoader.loadRepo,
        .loadStoreFn = DummyLoader.loadStore,
    });
    defer vfs.deinit();
    _ = try vfs.ensureRepoMounted("neon", "repo");
    // Empty dirty overlay (zero putBlob HTTP calls) so only PUT /overlay hits our 409 stub!

    var ov_store = disk_store.DiskOverlayStore.init(alloc, tmp_ov);
    var state = DaemonState{
        .allocator = alloc,
        .sandbox_id = try alloc.dupe(u8, "sbx_409"),
        .actor = try alloc.dupe(u8, "will"),
        .hub_url = try alloc.dupe(u8, hub_url),
        .bearer_token = null,
        .backend = &backend,
        .vfs = &vfs,
        .overlay_store = &ov_store,
        .hydrated_ok = true,
        .sandbox_generation = 1,
    };
    defer state.deinit();

    // Flush hits 409 Conflict -> MUST return error.Conflict, clear ambiguous_next_generation,
    // AND unlink BOTH WAL2 and mount index for gen=2 (while preserving gen=1)!
    try std.testing.expectError(error.Conflict, state.flushOverlayToHub());
    try std.testing.expectEqual(@as(u64, 0), state.ambiguous_next_generation);
    try std.testing.expectEqual(
        disk_store.ReadFileResult.not_found,
        ov_store.loadWalScopedStrict(alloc, hub_url, "will", "sbx_409", 2, "neon/repo", "base1"),
    );
    try std.testing.expectEqual(
        disk_store.ReadFileResult.not_found,
        ov_store.loadMountIndexStrict(alloc, hub_url, "will", "sbx_409", 2),
    );

    // Control plane rejects sandboxId traversal & invalid repoId with 400!
    const bad_rebind = ParsedControlRequest{
        .allocator = alloc,
        .raw = &.{},
        .method = "POST",
        .path = "/ctl/rebind",
        .body = "{\"sandboxId\":\"../repos/secret\"}",
    };
    const rebind_resp = dispatchControlRequest(&state, &bad_rebind);
    defer if (rebind_resp.body.len > 0) alloc.free(rebind_resp.body);
    try std.testing.expectEqual(@as(u16, 400), rebind_resp.status);

    const bad_status = ParsedControlRequest{
        .allocator = alloc,
        .raw = &.{},
        .method = "GET",
        .path = "/ctl/status/../secret",
        .body = "",
    };
    const status_resp = dispatchControlRequest(&state, &bad_status);
    defer if (status_resp.body.len > 0) alloc.free(status_resp.body);
    try std.testing.expectEqual(@as(u16, 400), status_resp.status);

    // Clean up temp test files
    ov_store.removeWalScoped(hub_url, "will", "sbx_409", 1, "neon/repo", "base1");
    _ = ov_store.removeMountIndexStrict(hub_url, "will", "sbx_409", 1);
    const ov_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{tmp_ov}, 0);
    defer alloc.free(ov_z);
    _ = c.rmdir(ov_z.ptr);
    const ca_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{tmp_cache}, 0);
    defer alloc.free(ca_z);
    _ = c.rmdir(ca_z.ptr);
}

test "Control plane enforces ctl_token bearer auth and strict Content-Length parsing" {
    const alloc = std.testing.allocator;

    // 1. parseContentLengthStrict handles conflicting duplicates, identical duplicates, and non-numeric values
    try std.testing.expectEqual(
        ContentLengthParse.invalid,
        parseContentLengthStrict("POST /ctl/flush HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8"),
    );
    try std.testing.expectEqual(
        ContentLengthParse{ .value = 12 },
        parseContentLengthStrict("POST /ctl/flush HTTP/1.1\r\nContent-Length: 12\r\nContent-Length: 12"),
    );
    try std.testing.expectEqual(
        ContentLengthParse.invalid,
        parseContentLengthStrict("POST /ctl/flush HTTP/1.1\r\nContent-Length: abc"),
    );
    try std.testing.expectEqual(
        ContentLengthParse.none,
        parseContentLengthStrict("GET /ctl/stats HTTP/1.1\r\nHost: 127.0.0.1"),
    );

    // 2. ctl_token bearer enforcement: missing/wrong token -> 401; matching token -> 200
    var cache_buf: [128]u8 = undefined;
    const tmp_cache = try std.fmt.bufPrint(&cache_buf, "/tmp/sfs-ctl-auth-cache-{d}", .{c.getpid()});
    var backend = try http_client.HubBackend.init(alloc, "http://127.0.0.1:1", "will", null, tmp_cache, 1024 * 1024, null);
    defer backend.deinit();
    const DummyLoader = struct {
        fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            return .{
                .manifest = manifest_mod.Manifest.initEmpty(a),
                .base_commit_id = a.dupe(u8, "c0") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var dummy: u8 = 0;
    var vfs = try vfs_mod.Vfs.init(alloc, backend.blobSource(), .{
        .ctx = &dummy,
        .loadRepoFn = DummyLoader.loadRepo,
        .loadStoreFn = DummyLoader.loadStore,
    });
    defer vfs.deinit();

    var state = DaemonState{
        .allocator = alloc,
        .sandbox_id = try alloc.dupe(u8, "sbx_auth"),
        .actor = try alloc.dupe(u8, "will"),
        .hub_url = try alloc.dupe(u8, "http://127.0.0.1:1"),
        .bearer_token = null,
        .ctl_token = try alloc.dupe(u8, "secret-ctl-token-12345"),
        .backend = &backend,
        .vfs = &vfs,
        .hydrated_ok = true,
        .sandbox_generation = 1,
    };
    defer state.deinit();

    const no_auth = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .method = "GET", .path = "/ctl/stats", .body = "" };
    const r1 = dispatchControlRequest(&state, &no_auth);
    defer if (r1.body.len > 0) alloc.free(r1.body);
    try std.testing.expectEqual(@as(u16, 401), r1.status);

    const bad_auth = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .method = "GET", .path = "/ctl/stats", .body = "", .auth_bearer = "wrong-token" };
    const r2 = dispatchControlRequest(&state, &bad_auth);
    defer if (r2.body.len > 0) alloc.free(r2.body);
    try std.testing.expectEqual(@as(u16, 401), r2.status);

    const ok_auth = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .method = "GET", .path = "/ctl/stats", .body = "", .auth_bearer = "secret-ctl-token-12345" };
    const r3 = dispatchControlRequest(&state, &ok_auth);
    defer if (r3.body.len > 0) alloc.free(r3.body);
    try std.testing.expectEqual(@as(u16, 200), r3.status);
    try std.testing.expect(std.mem.indexOf(u8, r3.body, "\"sandboxId\":\"sbx_auth\"") != null);

    const ca_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{tmp_cache}, 0);
    defer alloc.free(ca_z);
    _ = c.rmdir(ca_z.ptr);
}

test "verified Git tree OID accepts only canonical SHA-1" {
    try std.testing.expect(validGitTreeOid("0123456789abcdef0123456789abcdef01234567"));
    for ([_][]const u8{ "", "abc", "0123456789ABCDEF0123456789abcdef01234567", "g123456789abcdef0123456789abcdef01234567", "0123456789abcdef0123456789abcdef012345678" }) |oid| {
        try std.testing.expect(!validGitTreeOid(oid));
    }
}

test "verified commit rejects malformed identities and multi-repo before touching repository state" {
    const alloc = std.testing.allocator;
    var vfs: vfs_mod.Vfs = undefined;
    vfs.repos = .{};
    defer vfs.repos.deinit(alloc);
    var state: DaemonState = undefined;
    state.allocator = alloc;
    state.ctl_token = null;
    state.vfs = &vfs;
    state.pending_commit = null;
    state.scoped_commit_protocol = false;
    const bodies = [_][]const u8{
        "{}",
        "{\"expectedGitTreeOid\":\"ABCDEF0123456789abcdef0123456789abcdef0123\"}",
        "{\"expectedGitTreeOid\":\"abc\"}",
        "{\"expectedGitTreeOid\":null}",
    };
    for (bodies) |body| {
        const request = ParsedControlRequest{ .allocator = alloc, .raw = undefined, .method = "POST", .path = "/ctl/commit-verified/acme/demo", .body = body, .auth_bearer = null };
        const response = dispatchControlRequest(&state, &request);
        defer alloc.free(response.body);
        try std.testing.expectEqual(@as(u16, 400), response.status);
    }
    // Sentinel repositories are intentionally never dereferenced. The rejection
    // must precede dirty export, blob upload or remote publication.
    try vfs.repos.put(alloc, "acme/demo", undefined);
    try vfs.repos.put(alloc, "acme/other", undefined);
    try std.testing.expectError(error.MultipleMountedRepos, state.commitRepoExpected("acme/demo", "subject", "0123456789abcdef0123456789abcdef01234567"));
}

test "commit intent rejects corrupt metadata before any transport" {
    const alloc = std.testing.allocator;
    var state: DaemonState = undefined;
    state.allocator = alloc;
    const bytes = try alloc.alloc(u8, 40);
    defer alloc.free(bytes);
    @memset(bytes, 0);
    state.pending_commit = bytes;
    try std.testing.expectError(error.InvalidCommitIntent, state.parseCommitIntent());
}

test "post-rename intent save failure permits writes only after confirmed removal" {
    const alloc = std.testing.allocator;
    const directory = try std.fmt.allocPrint(alloc, "/tmp/sfs-intent-cleanup-{d}", .{std.c.getpid()});
    defer alloc.free(directory);
    var store = disk_store.DiskOverlayStore.init(alloc, directory);
    var vfs: vfs_mod.Vfs = undefined;
    vfs.repos = .{};
    var state: DaemonState = undefined;
    state.allocator = alloc;
    state.vfs = &vfs;
    state.overlay_store = &store;
    state.hub_url = @constCast("hub");
    state.actor = @constCast("actor");
    state.sandbox_id = @constCast("sandbox");
    state.verified_principal = null;
    state.bearer_token = null;
    // Real residual file represents rename having landed before fsync failed.
    try std.testing.expect(store.saveCommitIntent("hub", "actor", "sandbox", "residual intent"));
    state.pending_commit = try alloc.dupe(u8, "residual intent");
    state.freezePublication(true);
    try std.testing.expectError(error.IoFailed, state.failedIntentSave());
    try std.testing.expect(state.pending_commit == null);
    try std.testing.expect(!vfs.publication_frozen);
    try std.testing.expect(store.loadCommitIntent(alloc, "hub", "actor", "sandbox") == .not_found);
    // An unavailable cleanup service cannot claim that the renamed file vanished.
    try std.testing.expect(store.saveCommitIntent("hub", "actor", "sandbox", "residual intent"));
    state.pending_commit = try alloc.dupe(u8, "residual intent");
    state.freezePublication(true);
    state.overlay_store = null;
    try std.testing.expectError(error.CommitOutcomeUnknown, state.failedIntentSave());
    try std.testing.expect(state.pending_commit != null);
    try std.testing.expect(vfs.publication_frozen);
    state.overlay_store = &store;
    try state.clearCommitIntent();
    const path = try std.fmt.allocPrintSentinel(alloc, "{s}", .{directory}, 0);
    defer alloc.free(path);
    _ = std.c.rmdir(path);
}

test "scoped commit refuses unresolved flush before snapshot or publication" {
    var state: DaemonState = undefined;
    state.pending_commit = null;
    state.scoped_commit_protocol = true;
    state.ambiguous_next_generation = 2;
    try std.testing.expectError(error.FlushOutcomeUnknown, state.commitRepoExpected("acme/demo", "subject", null));
}

test "control plane local snapshot -> view -> fork -> seal -> journal -> delta -> delete lifecycle" {
    const alloc = std.testing.allocator;
    const pid = c.getpid();
    const src_dir = try std.fmt.allocPrint(alloc, "/tmp/sfs-ctl-view-src-{d}", .{pid});
    defer alloc.free(src_dir);
    const cache_dir = try std.fmt.allocPrint(alloc, "/tmp/sfs-ctl-view-cache-{d}", .{pid});
    defer alloc.free(cache_dir);
    disk_store.mkdirp(alloc, src_dir);
    const f1 = try std.fmt.allocPrintSentinel(alloc, "{s}/app.txt", .{src_dir}, 0);
    defer alloc.free(f1);
    try std.testing.expect(disk_store.writeFileAtomic(alloc, f1, "v1"));

    var backend = try http_client.HubBackend.init(alloc, "http://127.0.0.1:1", "will", null, cache_dir, 4 * 1024 * 1024, null);
    defer backend.deinit();
    var local = local_snapshot.LocalBlobBackend{ .cache = &backend.cache };
    defer local.deinit();
    var vfs = try vfs_mod.Vfs.init(alloc, local.blobSource(), local.repoLoader());
    defer vfs.deinit();
    vfs.setBlobSink(local.blobSink());

    var state = DaemonState{
        .allocator = alloc,
        .sandbox_id = try alloc.dupe(u8, "local"),
        .actor = try alloc.dupe(u8, "will"),
        .hub_url = try alloc.dupe(u8, "local://"),
        .bearer_token = null,
        .backend = &backend,
        .blob_cache = &backend.cache,
        .local_blobs = &local,
        .local_only = true,
        .vfs = &vfs,
        .hydrated_ok = true,
    };
    defer state.deinit();

    // 1. POST /ctl/snapshots/local
    const snap_body = try std.fmt.allocPrint(alloc, "{{\"sourceDir\":\"{s}\",\"snapshotId\":\"base1\"}}", .{src_dir});
    defer alloc.free(snap_body);
    const snap_req = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .auth_bearer = "local-controller", .method = "POST", .path = "/ctl/snapshots/local", .body = snap_body };
    const disabled = dispatchControlRequest(&state, &snap_req);
    defer alloc.free(disabled.body);
    try std.testing.expectEqual(@as(u16, 403), disabled.status);
    state.ctl_token = try alloc.dupe(u8, "local-controller");
    state.local_only = false;
    const hosted = dispatchControlRequest(&state, &snap_req);
    defer alloc.free(hosted.body);
    try std.testing.expectEqual(@as(u16, 403), hosted.status);
    state.local_only = true;
    const snap_resp = dispatchControlRequest(&state, &snap_req);
    defer alloc.free(snap_resp.body);
    try std.testing.expectEqual(@as(u16, 201), snap_resp.status);
    try std.testing.expect(std.mem.indexOf(u8, snap_resp.body, "\"snapshotId\":\"base1\"") != null);

    _ = try state.registerLocalSnapshot("base1", src_dir, &.{});
    try std.testing.expect(disk_store.writeFileAtomic(alloc, f1, "v2"));
    try std.testing.expectError(error.InvalidSourceDir, state.registerLocalSnapshot("base1", src_dir, &.{}));
    // The stored snapshot keeps its blob pinned against eviction; the confirmed retry added no
    // lasting extra reference and the refused retarget left no pin behind.
    try std.testing.expectEqual(@as(?u32, 1), backend.cache.pins.get(overlay_mod.computeSha256("v1")));
    try std.testing.expect(!backend.cache.isPinned(overlay_mod.computeSha256("v2")));

    // 2. POST /ctl/views (observed view)
    const view_req = ParsedControlRequest{
        .allocator = alloc,
        .raw = &.{},
        .auth_bearer = "local-controller",
        .method = "POST",
        .path = "/ctl/views",
        .body = "{\"viewId\":\"job-1\",\"snapshotId\":\"base1\",\"observed\":true,\"ephemeral\":true}",
    };
    const view_resp = dispatchControlRequest(&state, &view_req);
    defer alloc.free(view_resp.body);
    try std.testing.expectEqual(@as(u16, 201), view_resp.status);
    try std.testing.expect(std.mem.indexOf(u8, view_resp.body, "\"mountSubpath\":\".views/job-1\"") != null);

    const duplicate = dispatchControlRequest(&state, &view_req);
    defer alloc.free(duplicate.body);
    try std.testing.expectEqual(@as(u16, 409), duplicate.status);

    // Exercise view reads + scratch write
    const bytes = try vfs.readFile(alloc, ".views/job-1/app.txt");
    defer alloc.free(bytes);
    try std.testing.expectEqualStrings("v1", bytes);
    try vfs.mkdir(".views/job-1/dist", 0o755);
    try vfs.createFile(".views/job-1/dist/bundle.js", 0o644, "ok");

    // 3. GET /ctl/views/job-1/delta?includeScratch=1
    const delta_req = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .auth_bearer = "local-controller", .method = "GET", .path = "/ctl/views/job-1/delta?includeScratch=1", .body = "" };
    const delta_resp = dispatchControlRequest(&state, &delta_req);
    defer alloc.free(delta_resp.body);
    try std.testing.expectEqual(@as(u16, 200), delta_resp.status);
    try std.testing.expect(std.mem.indexOf(u8, delta_resp.body, "dist/bundle.js") != null);

    // 4. POST /ctl/views/job-1/seal & GET /ctl/views/job-1/journal
    const seal_req = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .auth_bearer = "local-controller", .method = "POST", .path = "/ctl/views/job-1/seal", .body = "{}" };
    const seal_resp = dispatchControlRequest(&state, &seal_req);
    defer alloc.free(seal_resp.body);
    try std.testing.expectEqual(@as(u16, 200), seal_resp.status);
    try std.testing.expect(std.mem.indexOf(u8, seal_resp.body, "\"authoritative\":false") != null);

    const j_req = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .auth_bearer = "local-controller", .method = "GET", .path = "/ctl/views/job-1/journal", .body = "" };
    const j_resp = dispatchControlRequest(&state, &j_req);
    defer alloc.free(j_resp.body);
    try std.testing.expectEqual(@as(u16, 200), j_resp.status);
    try std.testing.expect(std.mem.indexOf(u8, j_resp.body, "\"read_data\"") != null);

    // 5. DELETE /ctl/views/job-1
    const del_req = ParsedControlRequest{ .allocator = alloc, .raw = &.{}, .auth_bearer = "local-controller", .method = "DELETE", .path = "/ctl/views/job-1", .body = "" };
    const del_resp = dispatchControlRequest(&state, &del_req);
    defer alloc.free(del_resp.body);
    try std.testing.expectEqual(@as(u16, 200), del_resp.status);

    _ = c.unlink(f1.ptr);
    const src_z = try std.fmt.allocPrintSentinel(alloc, "{s}", .{src_dir}, 0);
    defer alloc.free(src_z);
    _ = c.rmdir(src_z.ptr);
}
