//! Pure Zig HTTP/1.1 Layer 1 (`@smithers/hub`) client + bounded LRU disk blob cache
//! + signed Bearer authentication + `POST /v1/blobs/batch` sibling prefetching.

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");
const disk_store = @import("disk_store.zig");

const manifest_mod = core.manifest;
const overlay_mod = core.overlay;
const vfs_mod = core.vfs;

pub const HttpError = error{
    InvalidUrl,
    ConnectFailed,
    IoFailed,
    BadResponse,
    HttpNotFound,
    HttpForbidden,
    HttpError,
    OutOfMemory,
};

pub const ParsedUrl = struct {
    host: []const u8,
    port: u16,
};

pub fn parseHttpUrl(url: []const u8) HttpError!ParsedUrl {
    const rest = if (std.mem.startsWith(u8, url, "http://"))
        url["http://".len..]
    else
        return error.InvalidUrl;
    const host_port = if (std.mem.indexOfScalar(u8, rest, '/')) |idx| rest[0..idx] else rest;
    if (std.mem.lastIndexOfScalar(u8, host_port, ':')) |colon| {
        const host = host_port[0..colon];
        const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch return error.InvalidUrl;
        return .{ .host = host, .port = port };
    }
    return .{ .host = host_port, .port = 80 };
}

pub const HttpResponse = struct {
    status: u16,
    body: []u8,
};

fn parseIpv4(host: []const u8) ?[4]u8 {
    if (std.mem.eql(u8, host, "localhost")) return .{ 127, 0, 0, 1 };
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, host, '.');
    var i: usize = 0;
    while (it.next()) |part| : (i += 1) {
        if (i >= 4) return null;
        out[i] = std.fmt.parseInt(u8, part, 10) catch return null;
    }
    if (i != 4) return null;
    return out;
}

pub fn appendJsonString(allocator: std.mem.Allocator, out: *std.ArrayListUnmanaged(u8), s: []const u8) !void {
    try out.append(allocator, '"');
    for (s) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                var ubuf: [6]u8 = undefined;
                const esc = std.fmt.bufPrint(&ubuf, "\\u{x:0>4}", .{ch}) catch unreachable;
                try out.appendSlice(allocator, esc);
            },
            else => try out.append(allocator, ch),
        }
    }
    try out.append(allocator, '"');
}

fn writeAllFd(fd: posix.fd_t, data: []const u8) HttpError!void {
    if (!disk_store.writeAllFd(fd, data)) return error.IoFailed;
}

pub fn httpRequest(
    allocator: std.mem.Allocator,
    base_url: []const u8,
    method: []const u8,
    path: []const u8,
    actor: []const u8,
    bearer_token: ?[]const u8,
    content_type: ?[]const u8,
    body: []const u8,
) HttpError!HttpResponse {
    const parsed = try parseHttpUrl(base_url);
    const ip = parseIpv4(parsed.host) orelse return error.InvalidUrl;

    // Reject control characters / whitespace in request target & auth headers (HTTP request smuggling guard)
    for (path) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return error.InvalidUrl;
    }
    for (actor) |ch| {
        if (ch == '\r' or ch == '\n') return error.InvalidUrl;
    }
    if (bearer_token) |tok| {
        for (tok) |ch| {
            if (ch == '\r' or ch == '\n') return error.InvalidUrl;
        }
    }

    const sock_raw = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (sock_raw < 0) return error.ConnectFailed;
    const fd: posix.fd_t = @intCast(sock_raw);
    defer _ = c.close(fd);

    var tv: c.timeval = .{ .sec = 15, .usec = 0 };
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.RCVTIMEO, &tv, @sizeOf(c.timeval));
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.SNDTIMEO, &tv, @sizeOf(c.timeval));

    var addr: c.sockaddr.in = .{
        .family = c.AF.INET,
        .port = std.mem.nativeToBig(u16, parsed.port),
        .addr = @bitCast(ip),
        .zero = @splat(0),
    };
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) {
        return error.ConnectFailed;
    }

    var req_buf: std.ArrayListUnmanaged(u8) = .empty;
    defer req_buf.deinit(allocator);

    try req_buf.appendSlice(allocator, method);
    try req_buf.appendSlice(allocator, " ");
    try req_buf.appendSlice(allocator, path);
    try req_buf.appendSlice(allocator, " HTTP/1.1\r\nHost: ");
    try req_buf.appendSlice(allocator, parsed.host);
    try req_buf.appendSlice(allocator, "\r\nConnection: close\r\n");
    if (bearer_token) |tok| {
        try req_buf.appendSlice(allocator, "Authorization: Bearer ");
        try req_buf.appendSlice(allocator, tok);
        try req_buf.appendSlice(allocator, "\r\n");
    } else {
        try req_buf.appendSlice(allocator, "x-smithers-actor: ");
        try req_buf.appendSlice(allocator, actor);
        try req_buf.appendSlice(allocator, "\r\n");
    }
    if (content_type) |ct| {
        try req_buf.appendSlice(allocator, "Content-Type: ");
        try req_buf.appendSlice(allocator, ct);
        try req_buf.appendSlice(allocator, "\r\n");
    }
    var len_buf: [64]u8 = undefined;
    const len_hdr = std.fmt.bufPrint(&len_buf, "Content-Length: {d}\r\n\r\n", .{body.len}) catch unreachable;
    try req_buf.appendSlice(allocator, len_hdr);

    if (body.len > 0 and body.len <= 65536) {
        try req_buf.appendSlice(allocator, body);
        try writeAllFd(fd, req_buf.items);
    } else {
        try writeAllFd(fd, req_buf.items);
        if (body.len > 0) try writeAllFd(fd, body);
    }

    var resp_buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer resp_buf.deinit(allocator);

    const max_http_response_bytes: usize = 128 * 1024 * 1024 + 65536;
    var chunk: [16384]u8 = undefined;
    while (true) {
        const n = c.read(fd, &chunk, chunk.len);
        if (n < 0) {
            if (posix.errno(n) == .INTR) continue;
            return error.IoFailed;
        }
        if (n == 0) break;
        const got: usize = @intCast(n);
        if (resp_buf.items.len + got > max_http_response_bytes) return error.BadResponse;
        try resp_buf.appendSlice(allocator, chunk[0..got]);
    }

    const out = try decodeHttpResponse(allocator, resp_buf.items);
    resp_buf.deinit(allocator);
    return out;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) return true;
    }
    return false;
}

pub fn decodeHttpResponse(allocator: std.mem.Allocator, raw: []const u8) HttpError!HttpResponse {
    const header_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.BadResponse;
    const header_part = raw[0..header_end];
    const body_raw = raw[header_end + 4 ..];

    const first_line_end = std.mem.indexOf(u8, header_part, "\r\n") orelse header_part.len;
    const status_line = header_part[0..first_line_end];
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    const proto = parts.next() orelse return error.BadResponse;
    if (!std.mem.startsWith(u8, proto, "HTTP/1.")) return error.BadResponse;
    const status_str = parts.next() orelse return error.BadResponse;
    const status = std.fmt.parseInt(u16, status_str, 10) catch return error.BadResponse;
    if (status < 100 or status > 599) return error.BadResponse;

    var is_chunked = false;
    var content_length: ?usize = null;
    var h_it = std.mem.splitSequence(u8, header_part[first_line_end..], "\r\n");
    while (h_it.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const hname = std.mem.trim(u8, line[0..colon], " \t");
        const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(hname, "transfer-encoding")) {
            if (containsIgnoreCase(hval, "chunked")) {
                is_chunked = true;
            }
        } else if (std.ascii.eqlIgnoreCase(hname, "content-length")) {
            const parsed_len = std.fmt.parseInt(usize, hval, 10) catch return error.BadResponse;
            if (content_length) |prev| {
                if (prev != parsed_len) return error.BadResponse;
            } else {
                content_length = parsed_len;
            }
        }
    }

    if (is_chunked and content_length != null) return error.BadResponse;
    if (is_chunked) {
        const decoded = try decodeChunked(allocator, body_raw);
        return .{ .status = status, .body = decoded };
    }
    if (content_length) |expected_len| {
        if (body_raw.len != expected_len) return error.BadResponse;
    }
    const final_body = try allocator.dupe(u8, body_raw);
    return .{ .status = status, .body = final_body };
}

pub fn decodeChunked(allocator: std.mem.Allocator, raw: []const u8) HttpError![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    var saw_terminal = false;
    while (pos < raw.len) {
        const crlf = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse return error.BadResponse;
        const size_str = std.mem.trim(u8, raw[pos..crlf], " \t");
        const semi = std.mem.indexOfScalar(u8, size_str, ';') orelse size_str.len;
        const hex_part = std.mem.trim(u8, size_str[0..semi], " \t");
        if (hex_part.len == 0) return error.BadResponse;
        const sz = std.fmt.parseInt(usize, hex_part, 16) catch return error.BadResponse;
        pos = crlf + 2;
        if (sz == 0) {
            // Require terminating CRLF (or trailer section ending in CRLF)
            if (pos + 2 > raw.len) return error.BadResponse;
            if (raw[pos] == '\r' and raw[pos + 1] == '\n') {
                pos += 2;
                saw_terminal = true;
                break;
            }
            const trailer_end = std.mem.indexOfPos(u8, raw, pos, "\r\n\r\n") orelse return error.BadResponse;
            pos = trailer_end + 4;
            saw_terminal = true;
            break;
        }
        const end_res = @addWithOverflow(pos, sz);
        if (end_res[1] != 0) return error.BadResponse;
        const after_crlf = @addWithOverflow(end_res[0], 2);
        if (after_crlf[1] != 0 or after_crlf[0] > raw.len) return error.BadResponse;
        if (raw[end_res[0]] != '\r' or raw[end_res[0] + 1] != '\n') return error.BadResponse;
        try out.appendSlice(allocator, raw[pos..end_res[0]]);
        pos = after_crlf[0];
    }
    if (!saw_terminal or pos != raw.len) return error.BadResponse;
    return out.toOwnedSlice(allocator);
}

/// Bridges Layer 1 Hub HTTP + bounded LRU disk blob cache + batch prefetch into `core.Vfs`.
pub const HubBackend = struct {
    allocator: std.mem.Allocator,
    hub_url: []const u8,
    actor: []const u8,
    bearer_token: ?[]const u8,
    cache: disk_store.LruBlobCache,
    manifests_loaded: u64 = 0,
    batch_prefetches: u64 = 0,
    fetch_errors: u64 = 0,

    pub fn init(
        allocator: std.mem.Allocator,
        hub_url: []const u8,
        actor: []const u8,
        bearer_token: ?[]const u8,
        cache_dir: []const u8,
        cache_max_bytes: u64,
    ) HubBackend {
        return .{
            .allocator = allocator,
            .hub_url = hub_url,
            .actor = actor,
            .bearer_token = bearer_token,
            .cache = disk_store.LruBlobCache.init(allocator, cache_dir, cache_max_bytes),
        };
    }

    pub fn deinit(self: *HubBackend) void {
        self.cache.deinit();
    }

    pub fn blobSource(self: *HubBackend) overlay_mod.BlobSource {
        return .{ .ctx = self, .readFn = readBlobImpl };
    }

    pub fn repoLoader(self: *HubBackend) vfs_mod.RepoLoader {
        return .{
            .ctx = self,
            .loadRepoFn = loadRepoImpl,
            .loadStoreFn = loadStoreImpl,
        };
    }

    fn readBlobImpl(ctx: *anyopaque, allocator: std.mem.Allocator, sha256: [32]u8) overlay_mod.FsError![]u8 {
        const self: *HubBackend = @ptrCast(@alignCast(ctx));

        if (self.cache.get(allocator, sha256)) |cached| {
            return cached;
        }
        // Account cache miss immediately upon miss (before network fetch)!
        self.cache.misses += 1;

        const hex = manifest_mod.sha256ToHex(sha256);
        const url_path = std.fmt.allocPrint(self.allocator, "/v1/blobs/{s}", .{&hex}) catch return error.OutOfMemory;
        defer self.allocator.free(url_path);

        const resp = httpRequest(allocator, self.hub_url, "GET", url_path, self.actor, self.bearer_token, null, "") catch {
            self.fetch_errors += 1;
            return error.BlobUnavailable;
        };
        // Single owner on error paths (NO manual double-free on status/integrity errors!)
        errdefer allocator.free(resp.body);
        if (resp.status == 404) return error.NotFound;
        if (resp.status == 401 or resp.status == 403) return error.AccessDenied;
        if (resp.status != 200) {
            self.fetch_errors += 1;
            return error.BlobUnavailable;
        }

        // Verify SHA-256 integrity of bytes fetched over the wire!
        const actual = overlay_mod.computeSha256(resp.body);
        if (!std.mem.eql(u8, &actual, &sha256)) {
            self.cache.corruptions += 1;
            return error.CorruptData;
        }

        _ = self.cache.put(sha256, resp.body);
        return resp.body;
    }

    /// Batch-fetch multiple blobs in one HTTP call (`POST /v1/blobs/batch`) and populate the LRU cache.
    pub fn prefetchBlobs(self: *HubBackend, shas: []const [32]u8) usize {
        if (shas.len == 0) return 0;
        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(self.allocator);
        body.appendSlice(self.allocator, "{\"sha256s\":[") catch return 0;
        var count: usize = 0;
        for (shas) |sha| {
            if (count >= 128) break;
            if (self.cache.entries.contains(sha)) continue;
            if (count > 0) body.append(self.allocator, ',') catch return 0;
            const hex = manifest_mod.sha256ToHex(sha);
            body.append(self.allocator, '"') catch return 0;
            body.appendSlice(self.allocator, &hex) catch return 0;
            body.append(self.allocator, '"') catch return 0;
            count += 1;
        }
        if (count == 0) return 0;
        body.appendSlice(self.allocator, "]}") catch return 0;

        const resp = httpRequest(self.allocator, self.hub_url, "POST", "/v1/blobs/batch", self.actor, self.bearer_token, "application/json", body.items) catch {
            self.fetch_errors += 1;
            return 0;
        };
        defer self.allocator.free(resp.body);
        if (resp.status != 200 or resp.body.len < 8 or !std.mem.eql(u8, resp.body[0..4], "BCH1")) {
            self.fetch_errors += 1;
            return 0;
        }

        const n = std.mem.readInt(u32, resp.body[4..8], .little);
        var off: usize = 8;
        var stored: usize = 0;
        for (0..n) |_| {
            if (resp.body.len - off < 68) break;
            const hex = resp.body[off .. off + 64];
            off += 64;
            const blen: usize = std.mem.readInt(u32, resp.body[off..][0..4], .little);
            off += 4;
            if (blen > resp.body.len - off) break;
            const data = resp.body[off .. off + blen];
            off += blen;
            const sha = manifest_mod.hexToSha256(hex) catch continue;
            const actual = overlay_mod.computeSha256(data);
            if (std.mem.eql(u8, &actual, &sha)) {
                if (self.cache.put(sha, data)) {
                    stored += 1;
                }
            } else {
                self.cache.corruptions += 1;
            }
        }
        if (stored > 0) self.batch_prefetches += 1;
        return stored;
    }

    pub fn putBlob(self: *HubBackend, sha256: [32]u8, bytes: []const u8) !void {
        const hex = manifest_mod.sha256ToHex(sha256);
        const url_path = try std.fmt.allocPrint(self.allocator, "/v1/blobs/{s}", .{&hex});
        defer self.allocator.free(url_path);
        const resp = try httpRequest(self.allocator, self.hub_url, "PUT", url_path, self.actor, self.bearer_token, "application/octet-stream", bytes);
        defer self.allocator.free(resp.body);
        if (resp.status != 200 and resp.status != 201) return error.HttpError;
        _ = self.cache.put(sha256, bytes);
    }

    fn loadRepoImpl(ctx: *anyopaque, allocator: std.mem.Allocator, org: []const u8, repo: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
        const self: *HubBackend = @ptrCast(@alignCast(ctx));
        return self.loadRepoAtRef(allocator, org, repo, "main");
    }

    /// Load a repo at an EXACT pinned commit ID while still querying current server-derived
    /// authorization (`writable`) from `GET /v1/repos/:org/:repo/refs/:ref`.
    /// Prevents hydration or post-commit reloads from silently drifting onto a different commit!
    fn isSafeRefPath(ref_name: []const u8) bool {
        if (ref_name.len == 0 or ref_name.len > 256) return false;
        if (ref_name[0] == '/' or ref_name[ref_name.len - 1] == '/') return false;
        var it = std.mem.splitScalar(u8, ref_name, '/');
        while (it.next()) |seg| {
            if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
            for (seg) |ch| {
                if (ch <= 0x20 or ch == 0x7f or ch == '?' or ch == '#' or ch == '%') return false;
            }
        }
        return true;
    }

    pub fn loadRepoAtCommit(
        self: *HubBackend,
        allocator: std.mem.Allocator,
        org: []const u8,
        repo: []const u8,
        ref_name: []const u8,
        pinned_commit_id: []const u8,
    ) overlay_mod.FsError!vfs_mod.LoadedRepo {
        if (!manifest_mod.isSafeIdentifier(org) or !manifest_mod.isSafeIdentifier(repo) or !isSafeRefPath(ref_name) or !manifest_mod.isSafeIdentifier(pinned_commit_id)) {
            return error.InvalidPath;
        }
        const ref_path = std.fmt.allocPrint(allocator, "/v1/repos/{s}/{s}/refs/{s}", .{ org, repo, ref_name }) catch return error.OutOfMemory;
        defer allocator.free(ref_path);
        const ref_resp = httpRequest(allocator, self.hub_url, "GET", ref_path, self.actor, self.bearer_token, null, "") catch return error.BlobUnavailable;
        defer allocator.free(ref_resp.body);
        if (ref_resp.status == 404) return error.NotFound;
        if (ref_resp.status == 401 or ref_resp.status == 403) return error.AccessDenied;
        if (ref_resp.status != 200) return error.BlobUnavailable;

        const RefJson = struct {
            commitId: []const u8,
            writable: bool = false,
        };
        const parsed = std.json.parseFromSlice(RefJson, allocator, ref_resp.body, .{ .ignore_unknown_fields = true }) catch return error.BlobUnavailable;
        defer parsed.deinit();

        const tree_path = std.fmt.allocPrint(allocator, "/v1/repos/{s}/{s}/commits/{s}/tree.sfs1", .{ org, repo, pinned_commit_id }) catch return error.OutOfMemory;
        defer allocator.free(tree_path);

        const tree_resp = httpRequest(allocator, self.hub_url, "GET", tree_path, self.actor, self.bearer_token, null, "") catch return error.BlobUnavailable;
        defer allocator.free(tree_resp.body);
        if (tree_resp.status == 404) return error.NotFound;
        if (tree_resp.status == 401 or tree_resp.status == 403) return error.AccessDenied;
        if (tree_resp.status != 200) return error.BlobUnavailable;

        const manifest = manifest_mod.Manifest.decode(allocator, tree_resp.body) catch return error.BlobUnavailable;
        self.manifests_loaded += 1;

        return .{
            .manifest = manifest,
            .base_commit_id = try allocator.dupe(u8, pinned_commit_id),
            .ref_name = try allocator.dupe(u8, ref_name),
            .writable = parsed.value.writable,
        };
    }

    pub fn loadRepoAtRef(self: *HubBackend, allocator: std.mem.Allocator, org: []const u8, repo: []const u8, ref_name: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
        if (!manifest_mod.isSafeIdentifier(org) or !manifest_mod.isSafeIdentifier(repo) or !isSafeRefPath(ref_name)) {
            return error.InvalidPath;
        }
        const ref_path = std.fmt.allocPrint(allocator, "/v1/repos/{s}/{s}/refs/{s}", .{ org, repo, ref_name }) catch return error.OutOfMemory;
        defer allocator.free(ref_path);

        const ref_resp = httpRequest(allocator, self.hub_url, "GET", ref_path, self.actor, self.bearer_token, null, "") catch return error.BlobUnavailable;
        defer allocator.free(ref_resp.body);
        if (ref_resp.status == 404) return error.NotFound;
        if (ref_resp.status == 401 or ref_resp.status == 403) return error.AccessDenied;
        if (ref_resp.status != 200) return error.BlobUnavailable;

        const RefJson = struct {
            commitId: []const u8,
            writable: bool = false,
        };
        const parsed = std.json.parseFromSlice(RefJson, allocator, ref_resp.body, .{ .ignore_unknown_fields = true }) catch return error.BlobUnavailable;
        defer parsed.deinit();

        const tree_path = std.fmt.allocPrint(allocator, "/v1/repos/{s}/{s}/commits/{s}/tree.sfs1", .{ org, repo, parsed.value.commitId }) catch return error.OutOfMemory;
        defer allocator.free(tree_path);

        const tree_resp = httpRequest(allocator, self.hub_url, "GET", tree_path, self.actor, self.bearer_token, null, "") catch return error.BlobUnavailable;
        defer allocator.free(tree_resp.body);
        if (tree_resp.status != 200) return error.BlobUnavailable;

        const manifest = manifest_mod.Manifest.decode(allocator, tree_resp.body) catch return error.BlobUnavailable;
        self.manifests_loaded += 1;

        return .{
            .manifest = manifest,
            .base_commit_id = try allocator.dupe(u8, parsed.value.commitId),
            .ref_name = try allocator.dupe(u8, ref_name),
            .writable = parsed.value.writable,
        };
    }

    fn loadStoreImpl(ctx: *anyopaque, allocator: std.mem.Allocator, manager: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
        const self: *HubBackend = @ptrCast(@alignCast(ctx));
        const store_path = std.fmt.allocPrint(allocator, "/v1/stores/{s}/latest/tree.sfs1", .{manager}) catch return error.OutOfMemory;
        defer allocator.free(store_path);

        const resp = httpRequest(allocator, self.hub_url, "GET", store_path, self.actor, self.bearer_token, null, "") catch return error.BlobUnavailable;
        defer allocator.free(resp.body);
        if (resp.status == 404) return error.NotFound;
        if (resp.status != 200) return error.BlobUnavailable;

        const manifest = manifest_mod.Manifest.decode(allocator, resp.body) catch return error.BlobUnavailable;
        self.manifests_loaded += 1;
        return manifest;
    }
};
