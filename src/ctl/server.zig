//! Local HTTP/JSON Control Plane for `sfsd`.

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");
const http_client = @import("../http_client.zig");
const disk_store = @import("../disk_store.zig");

const vfs_mod = core.vfs;
const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

pub const DaemonState = struct {
    allocator: std.mem.Allocator,
    sandbox_id: []u8,
    actor: []u8,
    hub_url: []u8,
    bearer_token: ?[]u8,
    backend: *http_client.HubBackend,
    vfs: *vfs_mod.Vfs,

    pub fn deinit(self: *DaemonState) void {
        self.allocator.free(self.sandbox_id);
        self.allocator.free(self.actor);
        self.allocator.free(self.hub_url);
        if (self.bearer_token) |t| self.allocator.free(t);
    }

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

        const path = try std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}/overlay", .{self.sandbox_id});
        defer self.allocator.free(path);
        const resp = try http_client.httpRequest(self.allocator, self.hub_url, "PUT", path, self.actor, self.bearer_token, "application/json", json_buf.items);
        defer self.allocator.free(resp.body);
        if (resp.status != 200 and resp.status != 201) return error.HttpError;
        return total_entries;
    }

    pub fn hydrateFromHub(self: *DaemonState) !usize {
        const path = try std.fmt.allocPrint(self.allocator, "/v1/sandboxes/{s}", .{self.sandbox_id});
        defer self.allocator.free(path);
        const resp = try http_client.httpRequest(self.allocator, self.hub_url, "GET", path, self.actor, self.bearer_token, null, "");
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
            if (self.vfs.spill_store) |sp| mounted.overlay.setSpillStore(sp, self.vfs.spill_threshold);
            try self.vfs.repos.put(self.allocator, mounted.repo_id, mounted);
        }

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

    pub fn commitRepo(self: *DaemonState, repo_id: []const u8, message: []const u8) ![]u8 {
        const mounted = self.vfs.repos.get(repo_id) orelse return error.NotFound;
        const dirty = try mounted.overlay.exportDirtyDelta(self.allocator);
        defer overlay_mod.RepoOverlay.freeDirtyDelta(self.allocator, dirty);

        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(self.allocator);

        try body.appendSlice(self.allocator, "{\"baseCommitId\":");
        try http_client.appendJsonString(self.allocator, &body, mounted.base_commit_id);
        try body.appendSlice(self.allocator, ",\"expectedHeadCommitId\":");
        try http_client.appendJsonString(self.allocator, &body, mounted.base_commit_id);
        try body.appendSlice(self.allocator, ",\"targetRef\":");
        try http_client.appendJsonString(self.allocator, &body, mounted.ref_name);
        try body.appendSlice(self.allocator, ",\"message\":");
        try http_client.appendJsonString(self.allocator, &body, message);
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

        const commit_path = try std.fmt.allocPrint(self.allocator, "/v1/repos/{s}/commits", .{repo_id});
        defer self.allocator.free(commit_path);
        const resp = try http_client.httpRequest(self.allocator, self.hub_url, "POST", commit_path, self.actor, self.bearer_token, "application/json", body.items);
        errdefer self.allocator.free(resp.body);
        if (resp.status == 401 or resp.status == 403) {
            self.allocator.free(resp.body);
            return error.AccessDenied;
        }
        if (resp.status != 200 and resp.status != 201) {
            self.allocator.free(resp.body);
            return error.HttpError;
        }

        const loaded = try self.backend.loadRepoAtRef(self.allocator, mounted.org, mounted.name, mounted.ref_name);
        self.allocator.free(mounted.base_commit_id);
        self.allocator.free(loaded.ref_name);
        mounted.base_commit_id = loaded.base_commit_id;
        mounted.overlay.advanceBase(loaded.manifest, true);
        return resp.body;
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

fn sendHttp(fd: posix.fd_t, status: u16, content_type: []const u8, body: []const u8) void {
    var hdr_buf: [256]u8 = undefined;
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {d} OK\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n",
        .{ status, content_type, body.len },
    ) catch return;
    _ = disk_store.writeAllFd(fd, hdr);
    if (body.len > 0) _ = disk_store.writeAllFd(fd, body);
}

fn parseContentLength(header_part: []const u8) usize {
    var lines = std.mem.splitSequence(u8, header_part, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        if (std.ascii.eqlIgnoreCase(name, "content-length")) {
            const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
            return std.fmt.parseInt(usize, val, 10) catch 0;
        }
    }
    return 0;
}

pub fn handleControlConnection(state: *DaemonState, client_fd: posix.fd_t) void {
    defer _ = c.close(client_fd);
    const alloc = state.allocator;

    var req_buf: std.ArrayListUnmanaged(u8) = .empty;
    defer req_buf.deinit(alloc);

    var tmp: [8192]u8 = undefined;
    var header_end: ?usize = null;
    var expected_total: usize = 0;

    while (req_buf.items.len < 1024 * 1024) {
        const n = c.read(client_fd, &tmp, tmp.len);
        if (n < 0) {
            if (posix.errno(n) == .INTR) continue;
            return;
        }
        if (n == 0) break;
        req_buf.appendSlice(alloc, tmp[0..@intCast(n)]) catch return;
        if (header_end == null) {
            if (std.mem.indexOf(u8, req_buf.items, "\r\n\r\n")) |idx| {
                header_end = idx;
                const cl = parseContentLength(req_buf.items[0..idx]);
                expected_total = idx + 4 + cl;
                if (expected_total > 1024 * 1024) {
                    sendHttp(client_fd, 413, "application/json", "{\"error\":\"payload_too_large\"}");
                    return;
                }
            }
        }
        if (header_end != null and req_buf.items.len >= expected_total) break;
    }

    const req = req_buf.items;
    const hdr_end = header_end orelse return;
    const first_eol = std.mem.indexOf(u8, req[0..hdr_end], "\r\n") orelse hdr_end;
    var line_it = std.mem.splitScalar(u8, req[0..first_eol], ' ');
    const method = line_it.next() orelse return;
    const raw_path = line_it.next() orelse return;
    const body = if (req.len >= hdr_end + 4) req[hdr_end + 4 .. @min(req.len, expected_total)] else "";

    if (std.mem.eql(u8, method, "GET") and std.mem.eql(u8, raw_path, "/ctl/stats")) {
        const resp = std.fmt.allocPrint(
            alloc,
            "{{\"sandboxId\":\"{s}\",\"actor\":\"{s}\",\"mountedRepos\":{d},\"cacheHits\":{d},\"cacheMisses\":{d},\"cacheEvictions\":{d},\"cacheCorruptions\":{d},\"batchPrefetches\":{d},\"manifestsLoaded\":{d}}}",
            .{
                state.sandbox_id,
                state.actor,
                state.vfs.repos.count(),
                state.backend.cache.hits,
                state.backend.cache.misses,
                state.backend.cache.evictions,
                state.backend.cache.corruptions,
                state.backend.batch_prefetches,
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

    if (std.mem.eql(u8, method, "POST") and std.mem.startsWith(u8, raw_path, "/ctl/prefetch/")) {
        const repo_id = raw_path["/ctl/prefetch/".len..];
        const DirJson = struct { dir: []const u8 = "" };
        const parsed = std.json.parseFromSlice(DirJson, alloc, if (body.len > 0) body else "{}", .{ .ignore_unknown_fields = true }) catch {
            sendHttp(client_fd, 400, "application/json", "{\"error\":\"bad_json\"}");
            return;
        };
        defer parsed.deinit();
        const prefetched = state.prefetchRepoDir(repo_id, parsed.value.dir) catch {
            sendHttp(client_fd, 404, "application/json", "{\"error\":\"repo_not_mounted\"}");
            return;
        };
        const resp = std.fmt.allocPrint(alloc, "{{\"prefetched\":{d}}}", .{prefetched}) catch return;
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
        defer overlay_mod.RepoOverlay.freeDirtyDelta(alloc, dirty);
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
            out.appendSlice(alloc, "{\"path\":") catch return;
            http_client.appendJsonString(alloc, &out, d.path) catch return;
            const item = std.fmt.allocPrint(alloc, ",\"op\":\"{s}\",\"size\":{d}}}", .{ op_str, d.size }) catch return;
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
