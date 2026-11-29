//! Pure Zig HTTP/1.1 Layer 1 (Piper) client + local disk SHA-256 LRU blob cache.
//!
//! Uses direct POSIX sockets (`std.c`) + file I/O so it compiles cleanly on macOS,
//! Linux, and static `x86_64-linux-musl` without external C libraries.

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");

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

fn writeAllFd(fd: posix.fd_t, data: []const u8) HttpError!void {
    var written: usize = 0;
    while (written < data.len) {
        const n = c.write(fd, data.ptr + written, data.len - written);
        if (n <= 0) return error.IoFailed;
        written += @intCast(n);
    }
}

pub fn httpRequest(
    allocator: std.mem.Allocator,
    base_url: []const u8,
    method: []const u8,
    path: []const u8,
    actor: []const u8,
    content_type: ?[]const u8,
    body: []const u8,
) HttpError!HttpResponse {
    const parsed = try parseHttpUrl(base_url);
    const ip = parseIpv4(parsed.host) orelse return error.InvalidUrl;

    const sock_raw = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (sock_raw < 0) return error.ConnectFailed;
    const fd: posix.fd_t = @intCast(sock_raw);
    defer _ = c.close(fd);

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
    try req_buf.appendSlice(allocator, "\r\nConnection: close\r\nx-smithers-actor: ");
    try req_buf.appendSlice(allocator, actor);
    try req_buf.appendSlice(allocator, "\r\n");
    if (content_type) |ct| {
        try req_buf.appendSlice(allocator, "Content-Type: ");
        try req_buf.appendSlice(allocator, ct);
        try req_buf.appendSlice(allocator, "\r\n");
    }
    var len_buf: [64]u8 = undefined;
    const len_hdr = std.fmt.bufPrint(&len_buf, "Content-Length: {d}\r\n\r\n", .{body.len}) catch unreachable;
    try req_buf.appendSlice(allocator, len_hdr);

    try writeAllFd(fd, req_buf.items);
    if (body.len > 0) try writeAllFd(fd, body);

    var resp_buf: std.ArrayListUnmanaged(u8) = .empty;
    errdefer resp_buf.deinit(allocator);

    var chunk: [8192]u8 = undefined;
    while (true) {
        const n = c.read(fd, &chunk, chunk.len);
        if (n < 0) return error.IoFailed;
        if (n == 0) break;
        try resp_buf.appendSlice(allocator, chunk[0..@intCast(n)]);
    }

    const header_end = std.mem.indexOf(u8, resp_buf.items, "\r\n\r\n") orelse return error.BadResponse;
    const header_part = resp_buf.items[0..header_end];
    const body_raw = resp_buf.items[header_end + 4 ..];

    const first_line_end = std.mem.indexOf(u8, header_part, "\r\n") orelse header_part.len;
    const status_line = header_part[0..first_line_end];
    var parts = std.mem.splitScalar(u8, status_line, ' ');
    _ = parts.next();
    const status_str = parts.next() orelse return error.BadResponse;
    const status = std.fmt.parseInt(u16, status_str, 10) catch return error.BadResponse;

    // Handle chunked transfer encoding if present
    var is_chunked = false;
    var h_it = std.mem.splitSequence(u8, header_part, "\r\n");
    while (h_it.next()) |line| {
        if (std.ascii.startsWithIgnoreCase(line, "transfer-encoding:") and
            std.mem.indexOf(u8, line, "chunked") != null)
        {
            is_chunked = true;
            break;
        }
    }

    const final_body = if (is_chunked)
        try decodeChunked(allocator, body_raw)
    else
        try allocator.dupe(u8, body_raw);

    resp_buf.deinit(allocator);
    return .{ .status = status, .body = final_body };
}

fn decodeChunked(allocator: std.mem.Allocator, raw: []const u8) HttpError![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var pos: usize = 0;
    while (pos < raw.len) {
        const crlf = std.mem.indexOfPos(u8, raw, pos, "\r\n") orelse break;
        const size_str = std.mem.trim(u8, raw[pos..crlf], " \t;");
        const semi = std.mem.indexOfScalar(u8, size_str, ';') orelse size_str.len;
        const sz = std.fmt.parseInt(usize, size_str[0..semi], 16) catch return error.BadResponse;
        pos = crlf + 2;
        if (sz == 0) break;
        if (pos + sz > raw.len) return error.BadResponse;
        try out.appendSlice(allocator, raw[pos .. pos + sz]);
        pos += sz + 2;
    }
    return out.toOwnedSlice(allocator);
}

fn readFilePosix(allocator: std.mem.Allocator, path_z: [:0]const u8) ?[]u8 {
    const fd = c.open(path_z.ptr, .{ .ACCMODE = .RDONLY }, @as(c.mode_t, 0));
    if (fd < 0) return null;
    defer _ = c.close(fd);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [8192]u8 = undefined;
    while (true) {
        const n = c.read(fd, &buf, buf.len);
        if (n <= 0) break;
        out.appendSlice(allocator, buf[0..@intCast(n)]) catch return null;
    }
    return out.toOwnedSlice(allocator) catch null;
}

fn writeFilePosix(path_z: [:0]const u8, bytes: []const u8) void {
    const fd = c.open(path_z.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, @as(c.mode_t, 0o644));
    if (fd < 0) return;
    defer _ = c.close(fd);
    _ = writeAllFd(fd, bytes) catch {};
}

fn mkdirpPosix(allocator: std.mem.Allocator, path: []const u8) void {
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            const sub = std.fmt.allocPrintSentinel(allocator, "{s}", .{path[0..i]}, 0) catch return;
            defer allocator.free(sub);
            _ = c.mkdir(sub.ptr, 0o755);
        }
    }
}

/// Bridges Layer 1 Piper HTTP + local disk SHA-256 blob cache into `core.Vfs`.
pub const PiperBackend = struct {
    allocator: std.mem.Allocator,
    hub_url: []const u8,
    actor: []const u8,
    cache_dir: []const u8,
    cache_hits: u64 = 0,
    cache_misses: u64 = 0,
    manifests_loaded: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, hub_url: []const u8, actor: []const u8, cache_dir: []const u8) PiperBackend {
        mkdirpPosix(allocator, cache_dir);
        return .{
            .allocator = allocator,
            .hub_url = hub_url,
            .actor = actor,
            .cache_dir = cache_dir,
        };
    }

    pub fn blobSource(self: *PiperBackend) overlay_mod.BlobSource {
        return .{ .ctx = self, .readFn = readBlobImpl };
    }

    pub fn repoLoader(self: *PiperBackend) vfs_mod.RepoLoader {
        return .{
            .ctx = self,
            .loadRepoFn = loadRepoImpl,
            .loadStoreFn = loadStoreImpl,
        };
    }

    fn readBlobImpl(ctx: *anyopaque, allocator: std.mem.Allocator, sha256: [32]u8) overlay_mod.FsError![]u8 {
        const self: *PiperBackend = @ptrCast(@alignCast(ctx));
        const hex = manifest_mod.sha256ToHex(sha256);

        const cache_path = std.fmt.allocPrintSentinel(self.allocator, "{s}/{s}", .{ self.cache_dir, &hex }, 0) catch return error.OutOfMemory;
        defer self.allocator.free(cache_path);

        if (readFilePosix(allocator, cache_path)) |cached| {
            self.cache_hits += 1;
            return cached;
        }

        const url_path = std.fmt.allocPrint(self.allocator, "/v1/blobs/{s}", .{&hex}) catch return error.OutOfMemory;
        defer self.allocator.free(url_path);

        const resp = httpRequest(allocator, self.hub_url, "GET", url_path, self.actor, null, "") catch return error.BlobUnavailable;
        errdefer allocator.free(resp.body);
        if (resp.status == 404) {
            allocator.free(resp.body);
            return error.NotFound;
        }
        if (resp.status == 403) {
            allocator.free(resp.body);
            return error.AccessDenied;
        }
        if (resp.status != 200) {
            allocator.free(resp.body);
            return error.BlobUnavailable;
        }

        self.cache_misses += 1;
        writeFilePosix(cache_path, resp.body);
        return resp.body;
    }

    pub fn putBlob(self: *PiperBackend, sha256: [32]u8, bytes: []const u8) !void {
        const hex = manifest_mod.sha256ToHex(sha256);
        const url_path = try std.fmt.allocPrint(self.allocator, "/v1/blobs/{s}", .{&hex});
        defer self.allocator.free(url_path);
        const resp = try httpRequest(self.allocator, self.hub_url, "PUT", url_path, self.actor, "application/octet-stream", bytes);
        defer self.allocator.free(resp.body);
        if (resp.status != 200 and resp.status != 201) return error.HttpError;

        const cache_path = try std.fmt.allocPrintSentinel(self.allocator, "{s}/{s}", .{ self.cache_dir, &hex }, 0);
        defer self.allocator.free(cache_path);
        writeFilePosix(cache_path, bytes);
    }

    fn loadRepoImpl(ctx: *anyopaque, allocator: std.mem.Allocator, org: []const u8, repo: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
        const self: *PiperBackend = @ptrCast(@alignCast(ctx));
        return self.loadRepoAtRef(allocator, org, repo, "main");
    }

    pub fn loadRepoAtRef(self: *PiperBackend, allocator: std.mem.Allocator, org: []const u8, repo: []const u8, ref_name: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
        const ref_path = std.fmt.allocPrint(allocator, "/v1/repos/{s}/{s}/refs/{s}", .{ org, repo, ref_name }) catch return error.OutOfMemory;
        defer allocator.free(ref_path);

        const ref_resp = httpRequest(allocator, self.hub_url, "GET", ref_path, self.actor, null, "") catch return error.BlobUnavailable;
        defer allocator.free(ref_resp.body);
        if (ref_resp.status == 404) return error.NotFound;
        if (ref_resp.status == 403) return error.AccessDenied;
        if (ref_resp.status != 200) return error.BlobUnavailable;

        const RefJson = struct {
            commitId: []const u8,
            writable: bool = false,
        };
        const parsed = std.json.parseFromSlice(RefJson, allocator, ref_resp.body, .{ .ignore_unknown_fields = true }) catch return error.BlobUnavailable;
        defer parsed.deinit();

        const tree_path = std.fmt.allocPrint(allocator, "/v1/repos/{s}/{s}/commits/{s}/tree.sfs1", .{ org, repo, parsed.value.commitId }) catch return error.OutOfMemory;
        defer allocator.free(tree_path);

        const tree_resp = httpRequest(allocator, self.hub_url, "GET", tree_path, self.actor, null, "") catch return error.BlobUnavailable;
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
        const self: *PiperBackend = @ptrCast(@alignCast(ctx));
        const store_path = std.fmt.allocPrint(allocator, "/v1/stores/{s}/latest/tree.sfs1", .{manager}) catch return error.OutOfMemory;
        defer allocator.free(store_path);

        const resp = httpRequest(allocator, self.hub_url, "GET", store_path, self.actor, null, "") catch return error.BlobUnavailable;
        defer allocator.free(resp.body);
        if (resp.status == 404) return error.NotFound;
        if (resp.status != 200) return error.BlobUnavailable;

        const manifest = manifest_mod.Manifest.decode(allocator, resp.body) catch return error.BlobUnavailable;
        self.manifests_loaded += 1;
        return manifest;
    }
};
