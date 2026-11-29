//! Local HTTP/JSON Control Plane for `sfsd`.
//!
//! Used by:
//! - `sfs` CLI (`status`, `commit`, `flush`, `fork`, `rebind`, `fsmonitor`)
//! - `@smithers/sfs` Effect/VibeLang SDK
//! - `git core.fsmonitor` hook (O(dirty) status with zero tree scanning)

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");
const http_client = @import("../http_client.zig");

const vfs_mod = core.vfs;
const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

pub const DaemonState = struct {
    allocator: std.mem.Allocator,
    sandbox_id: []u8,
    actor: []u8,
    hub_url: []u8,
    backend: *http_client.PiperBackend,
    vfs: *vfs_mod.Vfs,

    pub fn deinit(self: *DaemonState) void {
        self.allocator.free(self.sandbox_id);
        self.allocator.free(self.actor);
        self.allocator.free(self.hub_url);
    }

    /// Flush all dirty overlay blobs + metadata to Layer 1 Piper (for container sleep/wake).
    pub fn flushOverlayToHub(self: *DaemonState) !usize {
        var json_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer json_buf.deinit(self.allocator);

        try json_buf.appendSlice(self.allocator, "{\"mounts\":[");
        var first_m = true;
        var rit = self.vfs.repos.iterator();
        while (rit.next()) |kv| {
            const m = kv.value_ptr.*;
            if (!first_m) try json_buf.append(self.allocator, ',');
            first_m = false;
            const m_item = try std.fmt.allocPrint(
                self.allocator,
                "{{\"repoId\":\"{s}\",\"ref\":\"{s}\",\"baseCommitId\":\"{s}\",\"writable\":{s}}}",
                .{ m.repo_id, m.ref_name, m.base_commit_id, if (m.overlay.writable) "true" else "false" },
            );
            defer self.allocator.free(m_item);
            try json_buf.appendSlice(self.allocator, m_item);
        }
        try json_buf.appendSlice(self.allocator, "],\"overlay\":[");

        var total_entries: usize = 0;
        var rit2 = self.vfs.repos.iterator();
        while (rit2.next()) |kv| {
            const m = kv.value_ptr.*;
            const dirty = try m.overlay.exportDirtyDelta(self.allocator);
            defer self.allocator.free(dirty);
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
                const entry_json = try std.fmt.allocPrint(
                    self.allocator,
                    "{{\"repoId\":\"{s}\",\"path\":\"{s}\",\"op\":\"{s}\",\"mode\":{d},\"size\":{d},\"sha256\":\"{s}\",\"target\":\"{s}\"}}",
                    .{ m.repo_id, d.path, op_str, d.mode, d.size, &hex, d.target },
                );
                defer self.allocator.free(entry_json);
                try json_buf.appendSlice(self.allocator, entry_json);
            }
        }
        try json_buf.appendSlice(self.allocator, "]}");

        const path = try std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}/overlay", .{self.sandbox_id});
        defer self.allocator.free(path);
        const resp = try http_client.httpRequest(self.allocator, self.hub_url, "PUT", path, self.actor, "application/json", json_buf.items);
        defer self.allocator.free(resp.body);
        if (resp.status != 200 and resp.status != 201) return error.HttpError;
        return total_entries;
    }

    /// Hydrate sandbox mounts + dirty overlay from Layer 1 Piper (on cold start / container wake!).
    pub fn hydrateFromHub(self: *DaemonState) !usize {
        const path = try std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}", .{self.sandbox_id});
        defer self.allocator.free(path);
        const resp = try http_client.httpRequest(self.allocator, self.hub_url, "GET", path, self.actor, null, "");
        defer self.allocator.free(resp.body);
        if (resp.status == 404) return 0;
        if (resp.status != 200) return error.HttpError;

        const MountJson = struct {
            repoId: []const u8,
            ref: []const u8,
            baseCommitId: []const u8,
            writable: bool = false,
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
            mounts: []MountJson = &.{},
            overlay: []OverlayJson = &.{},
        };

        const parsed = try std.json.parseFromSlice(SandboxJson, self.allocator, resp.body, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();

        for (parsed.value.mounts) |m| {
            const slash = std.mem.indexOfScalar(u8, m.repoId, '/') orelse continue;
            const org = m.repoId[0..slash];
            const repo = m.repoId[slash + 1 ..];
            const loaded = try self.backend.loadRepoAtRef(self.allocator, org, repo, m.ref);
            const mounted = try self.allocator.create(vfs_mod.MountedRepo);
            mounted.* = .{
                .repo_id = try self.allocator.dupe(u8, m.repoId),
                .org = try self.allocator.dupe(u8, org),
                .name = try self.allocator.dupe(u8, repo),
                .ref_name = loaded.ref_name,
                .base_commit_id = loaded.base_commit_id,
                .overlay = overlay_mod.RepoOverlay.init(self.allocator, loaded.manifest, m.writable, self.backend.blobSource()),
            };
            try self.vfs.repos.put(self.allocator, mounted.repo_id, mounted);
        }

        // Apply persisted overlay entries (mkdir first, then files/symlinks, then tombstones)
        for (parsed.value.overlay) |e| {
            const mounted = self.vfs.repos.get(e.repoId) orelse continue;
            if (std.mem.eql(u8, e.op, "mkdir")) {
                mounted.overlay.mkdir(e.path, e.mode) catch {};
            }
        }
        for (parsed.value.overlay) |e| {
            const mounted = self.vfs.repos.get(e.repoId) orelse continue;
            if (std.mem.eql(u8, e.op, "put")) {
                const hex = e.sha256 orelse continue;
                const sha = manifest_mod.hexToSha256(hex) catch continue;
                const bytes = try self.backend.blobSource().read(self.allocator, sha);
                defer self.allocator.free(bytes);
                try mounted.overlay.createFile(e.path, e.mode, bytes);
            } else if (std.mem.eql(u8, e.op, "symlink")) {
                try mounted.overlay.symlink(e.path, e.target orelse "");
            } else if (std.mem.eql(u8, e.op, "tombstone")) {
                mounted.overlay.unlink(e.path) catch {
                    mounted.overlay.rmdir(e.path) catch {};
                };
            }
        }
        return parsed.value.overlay.len;
    }

    /// Commit a repo's dirty overlay directly to Layer 1 Piper and advance its base commit.
    pub fn commitRepo(self: *DaemonState, repo_id: []const u8, message: []const u8) ![]u8 {
        const mounted = self.vfs.repos.get(repo_id) orelse return error.NotFound;
        const dirty = try mounted.overlay.exportDirtyDelta(self.allocator);
        defer self.allocator.free(dirty);

        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(self.allocator);

        const hdr = try std.fmt.allocPrint(
            self.allocator,
            "{{\"baseCommitId\":\"{s}\",\"targetRef\":\"{s}\",\"message\":\"{s}\",\"delta\":[",
            .{ mounted.base_commit_id, mounted.ref_name, message },
        );
        defer self.allocator.free(hdr);
        try body.appendSlice(self.allocator, hdr);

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
            const item = try std.fmt.allocPrint(
                self.allocator,
                "{{\"path\":\"{s}\",\"op\":\"{s}\",\"mode\":{d},\"size\":{d},\"sha256\":\"{s}\",\"target\":\"{s}\"}}",
                .{ d.path, op_str, d.mode, d.size, &hex, d.target },
            );
            defer self.allocator.free(item);
            try body.appendSlice(self.allocator, item);
        }
        try body.appendSlice(self.allocator, "]}");

        const commit_path = try std.fmt.allocPrint(self.allocator, "/v1/repos/{s}/commits", .{repo_id});
        defer self.allocator.free(commit_path);
        const resp = try http_client.httpRequest(self.allocator, self.hub_url, "POST", commit_path, self.actor, "application/json", body.items);
        errdefer self.allocator.free(resp.body);
        if (resp.status == 403) {
            self.allocator.free(resp.body);
            return error.AccessDenied;
        }
        if (resp.status != 200 and resp.status != 201) {
            self.allocator.free(resp.body);
            return error.HttpError;
        }

        // Advance base manifest cleanly & clear tracked overlay entries
        const loaded = try self.backend.loadRepoAtRef(self.allocator, mounted.org, mounted.name, mounted.ref_name);
        self.allocator.free(mounted.base_commit_id);
        self.allocator.free(loaded.ref_name);
        mounted.base_commit_id = loaded.base_commit_id;
        mounted.overlay.advanceBase(loaded.manifest, true);
        return resp.body;
    }
};

fn sendHttp(fd: posix.fd_t, status: u16, content_type: []const u8, body: []const u8) void {
    var hdr_buf: [256]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {d} OK\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, content_type, body.len },
    ) catch return;
    _ = c.write(fd, hdr.ptr, hdr.len);
    if (body.len > 0) _ = c.write(fd, body.ptr, body.len);
}

pub fn handleControlConnection(state: *DaemonState, client_fd: posix.fd_t) void {
    defer _ = c.close(client_fd);
    var req_buf: [65536]u8 = undefined;
    const n = c.read(client_fd, &req_buf, req_buf.len);
    if (n <= 0) return;
    const req = req_buf[0..@intCast(n)];
    const first_eol = std.mem.indexOf(u8, req, "\r\n") orelse return;
    var line_it = std.mem.splitScalar(u8, req[0..first_eol], ' ');
    const method = line_it.next() orelse return;
    const raw_path = line_it.next() orelse return;
    const body = if (std.mem.indexOf(u8, req, "\r\n\r\n")) |idx| req[idx + 4 ..] else "";

    const alloc = state.allocator;

    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, raw_path, "/ctl/stats")) {
        const resp = std.fmt.allocPrint(
            alloc,
            "{{\"sandboxId\":\"{s}\",\"actor\":\"{s}\",\"mountedRepos\":{d},\"cacheHits\":{d},\"cacheMisses\":{d},\"manifestsLoaded\":{d}}}",
            .{
                state.sandbox_id,
                state.actor,
                state.vfs.repos.count(),
                state.backend.cache_hits,
                state.backend.cache_misses,
                state.backend.manifests_loaded,
            },
        ) catch return;
        defer alloc.free(resp);
        sendHttp(client_fd, 200, "application/json", resp);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, raw_path, "/ctl/flush")) {
        const count = state.flushOverlayToHub() catch {
            sendHttp(client_fd, 500, "application/json", "{\"error\":\"flush_failed\"}");
            return;
        };
        const resp = std.fmt.allocPrint(alloc, "{{\"flushed\":{d}}}", .{count}) catch return;
        defer alloc.free(resp);
        sendHttp(client_fd, 200, "application/json", resp);
        return;
    }

    if (std.mem.eql(u8, method, "GET") and std.mem.startsWith(u8, raw_path, "/ctl/status/")) {
        const repo_id = raw_path["/ctl/status/".len..];
        const mounted = state.vfs.repos.get(repo_id) orelse {
            sendHttp(client_fd, 404, "application/json", "{\"error\":\"repo_not_mounted\"}");
            return;
        };
        const dirty = mounted.overlay.exportDirtyDelta(alloc) catch return;
        defer alloc.free(dirty);
        var out: std.ArrayListUnmanaged(u8) = .empty;
        defer out.deinit(alloc);
        const hdr = std.fmt.allocPrint(
            alloc,
            "{{\"repoId\":\"{s}\",\"ref\":\"{s}\",\"baseCommitId\":\"{s}\",\"clock\":{d},\"writable\":{s},\"dirty\":[",
            .{ repo_id, mounted.ref_name, mounted.base_commit_id, mounted.overlay.clock, if (mounted.overlay.writable) "true" else "false" },
        ) catch return;
        defer alloc.free(hdr);
        out.appendSlice(alloc, hdr) catch return;
        for (dirty, 0..) |d, i| {
            if (i > 0) out.append(alloc, ',') catch return;
            const op_str: []const u8 = switch (d.op) {
                .put => "put",
                .mkdir => "mkdir",
                .symlink => "symlink",
                .tombstone => "tombstone",
            };
            const item = std.fmt.allocPrint(alloc, "{{\"path\":\"{s}\",\"op\":\"{s}\",\"size\":{d}}}", .{ d.path, op_str, d.size }) catch return;
            defer alloc.free(item);
            out.appendSlice(alloc, item) catch return;
        }
        out.appendSlice(alloc, "]}") catch return;
        sendHttp(client_fd, 200, "application/json", out.items);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.startsWith(u8, raw_path, "/ctl/commit/")) {
        const repo_id = raw_path["/ctl/commit/".len..];
        const MsgJson = struct { message: []const u8 = "commit from sfs" };
        const parsed = std.json.parseFromSlice(MsgJson, alloc, if (body.len > 0) body else "{}", .{ .ignore_unknown_fields = true }) catch {
            sendHttp(client_fd, 400, "application/json", "{\"error\":\"bad_json\"}");
            return;
        };
        defer parsed.deinit();
        const commit_json = state.commitRepo(repo_id, parsed.value.message) catch |err| {
            const st: u16 = if (err == error.AccessDenied) 403 else if (err == error.NotFound) 404 else 500;
            sendHttp(client_fd, st, "application/json", "{\"error\":\"commit_failed\"}");
            return;
        };
        defer alloc.free(commit_json);
        sendHttp(client_fd, 201, "application/json", commit_json);
        return;
    }

    if (std.mem.eql(u8, method, "POST") and std.mem.eql(u8, raw_path, "/ctl/rebind")) {
        const RebindJson = struct { sandboxId: []const u8 };
        const parsed = std.json.parseFromSlice(RebindJson, alloc, body, .{ .ignore_unknown_fields = true }) catch {
            sendHttp(client_fd, 400, "application/json", "{\"error\":\"bad_json\"}");
            return;
        };
        defer parsed.deinit();
        alloc.free(state.sandbox_id);
        state.sandbox_id = alloc.dupe(u8, parsed.value.sandboxId) catch return;
        _ = state.hydrateFromHub() catch {};
        sendHttp(client_fd, 200, "application/json", "{\"rebound\":true}");
        return;
    }

    sendHttp(client_fd, 404, "application/json", "{\"error\":\"not_found\"}");
}
