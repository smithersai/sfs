//! `HubBackend`: Layer 1 (`@smithers/hub`) requests over `hub_http.Client`, a bounded LRU disk blob
//! cache and `POST /v1/blobs/batch` sibling prefetching. `httpRequest` is the plain HTTP client the
//! `sfs` commands use to reach the daemon's control plane on this machine; it never talks to a Hub.

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");
const disk_store = @import("disk_store.zig");
const hub_http = @import("hub_http.zig");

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
    var completion = ResponseCompletion{};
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
        if (try completion.complete(resp_buf.items)) break;
    }

    const out = try decodeHttpResponse(allocator, resp_buf.items);
    resp_buf.deinit(allocator);
    return out;
}

pub const ResponseHeader = struct {
    status: u16,
    body_start: usize,
    chunked: bool,
    content_length: ?usize,
};

// One header interpretation for the incremental transport and strict decoder.
pub fn parseResponseHeader(raw: []const u8, header_end: usize) HttpError!ResponseHeader {
    const header_part = raw[0..header_end];
    const first_line_end = std.mem.indexOf(u8, header_part, "\r\n") orelse header_part.len;
    const status_line = header_part[0..first_line_end];
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    const proto = parts.next() orelse return error.BadResponse;
    if (!std.mem.startsWith(u8, proto, "HTTP/1.")) return error.BadResponse;
    const status_str = parts.next() orelse return error.BadResponse;
    const status = std.fmt.parseInt(u16, status_str, 10) catch return error.BadResponse;
    if (status < 100 or status > 599) return error.BadResponse;

    var is_chunked = false;
    var transfer_coding_seen = false;
    var unsupported_coding = false;
    var content_length: ?usize = null;
    var h_it = std.mem.splitSequence(u8, header_part[first_line_end..], "\r\n");
    while (h_it.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const hname = std.mem.trim(u8, line[0..colon], " \t");
        const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(hname, "transfer-encoding")) {
            var codings = std.mem.splitScalar(u8, hval, ',');
            while (codings.next()) |part| {
                const coding = std.mem.trim(u8, part, " \t");
                // Chunked must occur exactly once, as the final coding across
                // the ordered list, including repeated header fields.
                if (coding.len == 0 or is_chunked) return error.BadResponse;
                transfer_coding_seen = true;
                is_chunked = std.ascii.eqlIgnoreCase(coding, "chunked");
                if (!is_chunked) unsupported_coding = true;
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

    // This client decodes chunked framing, not gzip/deflate or arbitrary
    // transfer codings. Never return still-encoded bytes as a decoded body,
    // and reject responses carrying both Transfer-Encoding and Content-Length.
    if (transfer_coding_seen and (!is_chunked or unsupported_coding)) return error.BadResponse;
    if (is_chunked and content_length != null) return error.BadResponse;
    return .{ .status = status, .body_start = header_end + 4, .chunked = is_chunked, .content_length = content_length };
}

pub const ChunkSink = struct { allocator: std.mem.Allocator, bytes: *std.ArrayListUnmanaged(u8) };

// Offsets survive response-buffer reallocations. Partial lines search only new
// bytes plus the delimiter overlap; payload bytes are skipped, never rescanned.
pub const ChunkFraming = struct {
    state: enum { size, data, trailers, done } = .size,
    pos: usize = 0,
    search_from: usize = 0,
    data_end: usize = 0,

    pub fn advance(self: *ChunkFraming, raw: []const u8, sink: ?ChunkSink) HttpError!bool {
        while (true) switch (self.state) {
            .size => {
                const crlf = std.mem.indexOfPos(u8, raw, self.search_from, "\r\n") orelse {
                    self.search_from = @max(self.pos, raw.len -| 1);
                    return false;
                };
                const size_str = std.mem.trim(u8, raw[self.pos..crlf], " \t");
                const semi = std.mem.indexOfScalar(u8, size_str, ';') orelse size_str.len;
                const hex_part = std.mem.trim(u8, size_str[0..semi], " \t");
                if (hex_part.len == 0) return error.BadResponse;
                const size = std.fmt.parseInt(usize, hex_part, 16) catch return error.BadResponse;
                self.pos = crlf + 2;
                self.search_from = self.pos;
                if (size == 0) {
                    self.state = .trailers;
                    continue;
                }
                const end = @addWithOverflow(self.pos, size);
                if (end[1] != 0 or @addWithOverflow(end[0], 2)[1] != 0) return error.BadResponse;
                self.data_end = end[0];
                self.state = .data;
            },
            .data => {
                if (self.data_end + 2 > raw.len) return false;
                if (raw[self.data_end] != '\r' or raw[self.data_end + 1] != '\n') return error.BadResponse;
                if (sink) |out| try out.bytes.appendSlice(out.allocator, raw[self.pos..self.data_end]);
                self.pos = self.data_end + 2;
                self.search_from = self.pos;
                self.state = .size;
            },
            .trailers => {
                if (raw.len - self.pos < 2) return false;
                if (raw[self.pos] == '\r' and raw[self.pos + 1] == '\n') {
                    self.pos += 2;
                } else {
                    const end = std.mem.indexOfPos(u8, raw, self.search_from, "\r\n\r\n") orelse {
                        self.search_from = @max(self.pos, raw.len -| 3);
                        return false;
                    };
                    self.pos = end + 4;
                }
                self.state = .done;
            },
            .done => {
                if (self.pos != raw.len) return error.BadResponse;
                return true;
            },
        };
    }
};

pub const ResponseCompletion = struct {
    header: ?ResponseHeader = null,
    search_from: usize = 0,
    chunks: ChunkFraming = .{},

    pub fn complete(self: *ResponseCompletion, raw: []const u8) HttpError!bool {
        if (self.header == null) {
            const end = std.mem.indexOfPos(u8, raw, self.search_from, "\r\n\r\n") orelse {
                self.search_from = raw.len -| 3;
                return false;
            };
            self.header = try parseResponseHeader(raw, end);
        }
        const header = self.header.?;
        if (header.chunked) return self.chunks.advance(raw[header.body_start..], null);
        if (header.content_length) |length| {
            const end = @addWithOverflow(header.body_start, length);
            if (end[1] != 0 or raw.len > end[0]) return error.BadResponse;
            return raw.len == end[0];
        }
        // Without explicit framing, EOF still owns the response boundary.
        return false;
    }
};

pub fn decodeHttpResponse(allocator: std.mem.Allocator, raw: []const u8) HttpError!HttpResponse {
    const header_end = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.BadResponse;
    const header = try parseResponseHeader(raw, header_end);
    const body = raw[header.body_start..];
    if (header.chunked) return .{ .status = header.status, .body = try decodeChunked(allocator, body) };
    if (header.content_length) |expected| {
        if (body.len != expected) return error.BadResponse;
    }
    return .{ .status = header.status, .body = try allocator.dupe(u8, body) };
}

pub fn decodeChunked(allocator: std.mem.Allocator, raw: []const u8) HttpError![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var framing = ChunkFraming{};
    if (!try framing.advance(raw, .{ .allocator = allocator, .bytes = &out })) return error.BadResponse;
    return out.toOwnedSlice(allocator);
}

/// Bridges Layer 1 Hub HTTP + bounded LRU disk blob cache + batch prefetch into `core.Vfs`.
pub const HubBackend = struct {
    allocator: std.mem.Allocator,
    client: hub_http.Client,
    actor: []const u8,
    bearer_token: ?[]const u8,
    cache: disk_store.LruBlobCache,
    manifests_loaded: u64 = 0,
    batch_prefetches: u64 = 0,
    fetch_errors: u64 = 0,
    /// Set to true from any thread to abort the request that is running, and refuse others.
    cancel: ?*const std.atomic.Value(bool) = null,
    /// Every request ends by this time, on the clock of `hub_http.nowMs`.
    deadline_ms: ?u64 = null,

    pub fn init(
        allocator: std.mem.Allocator,
        hub_url: []const u8,
        actor: []const u8,
        bearer_token: ?[]const u8,
        cache_dir: []const u8,
        cache_max_bytes: u64,
        /// PEM file of certificates to trust in addition to the system roots.
        ca_file: ?[]const u8,
    ) hub_http.Client.InitError!HubBackend {
        return .{
            .allocator = allocator,
            // The file system lock is held during a request, so a silent Hub is given up on sooner
            // than the client would by itself.
            .client = try .init(allocator, .{ .endpoint_url = hub_url, .ca_file = ca_file, .io_timeout_ms = 15_000 }),
            .actor = actor,
            .bearer_token = bearer_token,
            .cache = disk_store.LruBlobCache.init(allocator, cache_dir, cache_max_bytes),
        };
    }

    pub fn deinit(self: *HubBackend) void {
        self.client.deinit();
        self.cache.deinit();
    }

    /// Sends one request with the caller's identity. Set `idempotent` only where a repeat is
    /// harmless: the client may then send it twice. The caller frees `body` with `allocator`.
    pub fn request(self: *HubBackend, allocator: std.mem.Allocator, options: hub_http.Client.Request) hub_http.Error!HttpResponse {
        var identified = options;
        identified.auth = if (self.bearer_token) |token| .{ .bearer = token } else .{ .actor = self.actor };
        identified.cancel = self.cancel;
        if (self.deadline_ms) |deadline| identified.total_timeout_ms = @intCast(@min(deadline -| hub_http.nowMs(), self.client.total_timeout_ms));
        return self.client.request(allocator, identified);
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

        const resp = self.request(allocator, .{ .path = url_path, .idempotent = true }) catch {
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

        const resp = self.request(self.allocator, .{
            .method = "POST",
            .path = "/v1/blobs/batch",
            .content_type = "application/json",
            .body = body.items,
            .idempotent = true, // it only reads
        }) catch {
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
        const resp = try self.request(self.allocator, .{
            .method = "PUT",
            .path = url_path,
            .content_type = "application/octet-stream",
            .body = bytes,
            .idempotent = true, // the path is the digest of the body
        });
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
        const ref_resp = self.request(allocator, .{ .path = ref_path, .idempotent = true }) catch return error.BlobUnavailable;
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

        const tree_resp = self.request(allocator, .{ .path = tree_path, .idempotent = true }) catch return error.BlobUnavailable;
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

        const ref_resp = self.request(allocator, .{ .path = ref_path, .idempotent = true }) catch return error.BlobUnavailable;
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

        const tree_resp = self.request(allocator, .{ .path = tree_path, .idempotent = true }) catch return error.BlobUnavailable;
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

        const resp = self.request(allocator, .{ .path = store_path, .idempotent = true }) catch return error.BlobUnavailable;
        defer allocator.free(resp.body);
        if (resp.status == 404) return error.NotFound;
        if (resp.status != 200) return error.BlobUnavailable;

        const manifest = manifest_mod.Manifest.decode(allocator, resp.body) catch return error.BlobUnavailable;
        self.manifests_loaded += 1;
        return manifest;
    }
};

test "incremental framed responses complete at every byte split and decode identically" {
    const allocator = std.testing.allocator;
    const Case = struct { raw: []const u8, body: []const u8 };
    const cases = [_]Case{
        .{ .raw = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", .body = "hello" },
        .{ .raw = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", .body = "" },
        .{ .raw = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n\x00\r\n0\r\n\r\n\xff", .body = "\x00\r\n0\r\n\r\n\xff" },
        .{ .raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n\x00\r\n0\r\n\r\n\xff\r\n0\r\n\r\n", .body = "\x00\r\n0\r\n\r\n\xff" },
        .{ .raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;ext=x\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n", .body = "hello" },
        .{ .raw = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nExample: trailer\r\nOther: value\r\n\r\n", .body = "hello" },
    };
    for (cases) |case| {
        var tracker = ResponseCompletion{};
        for (0..case.raw.len) |len| try std.testing.expect(!try tracker.complete(case.raw[0..len]));
        try std.testing.expect(try tracker.complete(case.raw));
        const response = try decodeHttpResponse(allocator, case.raw);
        defer allocator.free(response.body);
        try std.testing.expectEqualStrings(case.body, response.body);
        for (0..case.raw.len + 1) |split| {
            var two_reads = ResponseCompletion{};
            try std.testing.expectEqual(split == case.raw.len, try two_reads.complete(case.raw[0..split]));
            try std.testing.expect(try two_reads.complete(case.raw));
        }
    }
}

test "strict complete-buffer validation still rejects truncation and known trailing data" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhell",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello!",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\na",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\njunk",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\naX\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nExample: incomplete\r\n",
    }) |raw| try std.testing.expectError(error.BadResponse, decodeHttpResponse(allocator, raw));
    var length_extra = ResponseCompletion{};
    try std.testing.expectError(error.BadResponse, length_extra.complete("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nx"));
    var chunk_extra = ResponseCompletion{};
    try std.testing.expectError(error.BadResponse, chunk_extra.complete("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nx"));
    for ([_][]const u8{ "", "0\r\n", "x\r\n", "ffffffffffffffffffffffffffff\r\n", "1\r\na\r\n", "0\r\n\r\nx" }) |body| {
        try std.testing.expectError(error.BadResponse, decodeChunked(allocator, body));
    }
}

test "close-delimited completion waits for EOF and payload scanning remains incremental" {
    const allocator = std.testing.allocator;
    const raw = "HTTP/1.1 200 OK\r\nExample: header\r\n\r\nhello";
    var close = ResponseCompletion{};
    for (0..raw.len + 1) |len| try std.testing.expect(!try close.complete(raw[0..len]));
    const response = try decodeHttpResponse(allocator, raw);
    defer allocator.free(response.body);
    try std.testing.expectEqualStrings("hello", response.body);
    var wire: std.ArrayListUnmanaged(u8) = .empty;
    defer wire.deinit(allocator);
    try wire.appendSlice(allocator, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n100000\r\n");
    var tracker = ResponseCompletion{};
    try std.testing.expect(!try tracker.complete(wire.items));
    const payload = try allocator.alloc(u8, 1024 * 1024);
    defer allocator.free(payload);
    @memset(payload, 'x');
    for (0..64) |_| {
        try wire.appendSlice(allocator, payload[0..16384]);
        try std.testing.expect(!try tracker.complete(wire.items));
    }
    try wire.appendSlice(allocator, "\r\n0\r\n\r\n");
    try std.testing.expect(try tracker.complete(wire.items));
    const large = try decodeHttpResponse(allocator, wire.items);
    defer allocator.free(large.body);
    try std.testing.expectEqualSlices(u8, payload, large.body);
}

test "transfer codings are whole case-insensitive tokens with supported final framing" {
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "chunked", "Chunked", "cHuNkEd", "\tCHUNKED \t" }) |coding| {
        const raw = try std.fmt.allocPrint(allocator, "HTTP/1.1 200 OK\r\nTrAnSfEr-EnCoDiNg: {s}\r\n\r\n1\r\nx\r\n0\r\nExample: split\r\n\r\n", .{coding});
        defer allocator.free(raw);
        var tracker = ResponseCompletion{};
        for (0..raw.len) |len| try std.testing.expect(!try tracker.complete(raw[0..len]));
        try std.testing.expect(try tracker.complete(raw));
        const response = try decodeHttpResponse(allocator, raw);
        defer allocator.free(response.body);
        try std.testing.expectEqualStrings("x", response.body);
    }
    for ([_][]const u8{ "unchunked", "gzip", "identity", "gzip, Chunked", "Chunked, gzip", "chunked, CHUNKED", "", ",chunked", "chunked,", "chunked;parameter=value" }) |coding| {
        const raw = try std.fmt.allocPrint(allocator, "HTTP/1.1 200 OK\r\nTransfer-Encoding: {s}\r\n\r\n0\r\n\r\n", .{coding});
        defer allocator.free(raw);
        var tracker = ResponseCompletion{};
        try std.testing.expectError(error.BadResponse, tracker.complete(raw));
        try std.testing.expectError(error.BadResponse, decodeHttpResponse(allocator, raw));
    }
    const duplicate = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: CHUNKED\r\n\r\n0\r\n\r\n";
    var tracker = ResponseCompletion{};
    try std.testing.expectError(error.BadResponse, tracker.complete(duplicate));
    try std.testing.expectError(error.BadResponse, decodeHttpResponse(allocator, duplicate));
}
