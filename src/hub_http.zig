//! HTTPS client for the Hub: one `Client` per endpoint, shared by every daemon thread.
//!
//! `Client.request` owns the whole exchange: name lookup, connect, TLS, framing, pooling,
//! deadlines and cancellation. Nothing here logs, and no error carries a header or body.
//!
//! TLS is `std.crypto.tls`, restricted to TLS 1.3, behind a `HandshakeGate`. The gate exists
//! because std 0.17.1 (a) never checks that an issuing certificate is a CA, so any public leaf
//! certificate could sign one for the Hub, and (b) indexes certificate bytes without bounds
//! checks, so a malformed certificate from the network would panic the daemon. The gate sees
//! each handshake record before std does and refuses both.

const std = @import("std");
const builtin = @import("builtin");
const http_client = @import("http_client.zig");
const c = std.c;
const posix = std.posix;
const tls = std.crypto.tls;
const Allocator = std.mem.Allocator;
const Certificate = std.crypto.Certificate;
const ByteList = std.ArrayListUnmanaged(u8);

pub const HttpResponse = http_client.HttpResponse;

pub const Error = error{
    /// The endpoint URL is not an acceptable http(s) base URL.
    InvalidUrl,
    /// The method, path or a header value could change the request framing or escape the base path.
    InvalidRequest,
    /// A bearer token would cross a non-loopback network in clear text. No socket was opened.
    PlaintextBearer,
    DnsFailed,
    ConnectFailed,
    ConnectTimeout,
    /// The server certificate is not valid for this host, time or set of trusted roots.
    TlsCertificate,
    TlsFailed,
    /// The idle I/O timeout or the total deadline passed.
    Timeout,
    Canceled,
    ResponseTooLarge,
    MalformedResponse,
    /// The connection ended before a complete response.
    Truncated,
    OutOfMemory,
};

/// True when a request that is not `idempotent` failed before any of it was sent. After any other
/// error the server may have acted.
pub fn neverSent(err: Error) bool {
    return switch (err) {
        error.InvalidUrl, error.InvalidRequest, error.PlaintextBearer => true,
        error.DnsFailed, error.ConnectFailed, error.ConnectTimeout, error.TlsCertificate => true,
        error.TlsFailed, error.Timeout, error.Canceled, error.Truncated => false,
        error.ResponseTooLarge, error.MalformedResponse, error.OutOfMemory => false,
    };
}

const max_header_bytes = 64 * 1024;
const max_chunk_line_bytes = 16 * 1024;
const max_interim_responses = 16;
const idle_expiry_ms = 30_000;
const cancel_poll_ms = 100;

// ---------------------------------------------------------------------------------------------
// Endpoint

/// A base URL. `host` has no brackets and is lower case; `base_path` is "" or "/a/b".
pub const Endpoint = struct {
    secure: bool,
    host: []const u8,
    port: u16,
    base_path: []const u8,
    kind: Kind,
    storage: []u8,

    pub const Kind = union(enum) { name, ip4: [4]u8, ip6: [16]u8 };

    pub fn parse(allocator: Allocator, url: []const u8) error{ InvalidUrl, OutOfMemory }!Endpoint {
        if (url.len > 2048) return error.InvalidUrl;
        for (url) |ch| switch (ch) {
            0...0x20, 0x7f...0xff, '"', '<', '>', '\\', '^', '`', '{', '|', '}', '?', '#' => return error.InvalidUrl,
            else => {},
        };
        const secure = std.ascii.startsWithIgnoreCase(url, "https://");
        if (!secure and !std.ascii.startsWithIgnoreCase(url, "http://")) return error.InvalidUrl;
        const rest = url[if (secure) "https://".len else "http://".len..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
        const authority = rest[0..slash];
        var path = rest[slash..];
        if (std.mem.endsWith(u8, path, "/")) path = path[0 .. path.len - 1];
        if (!validPathSegments(path)) return error.InvalidUrl;

        const bracketed = std.mem.startsWith(u8, authority, "[");
        const host_end = if (bracketed)
            std.mem.indexOfScalar(u8, authority, ']') orelse return error.InvalidUrl
        else
            std.mem.indexOfScalar(u8, authority, ':') orelse authority.len;
        const host = authority[@intFromBool(bracketed)..host_end];
        const tail = authority[host_end + @intFromBool(bracketed) ..];
        var port: u16 = if (secure) 443 else 80;
        if (tail.len > 0) {
            if (tail[0] != ':') return error.InvalidUrl;
            port = parseDigits(u16, tail[1..]) orelse return error.InvalidUrl;
            if (port == 0) return error.InvalidUrl;
        }

        const kind: Kind = if (bracketed) blk: {
            if (std.mem.indexOfScalar(u8, host, '%') != null) return error.InvalidUrl;
            const ip = std.Io.net.Ip6Address.parse(host, 0) catch return error.InvalidUrl;
            break :blk .{ .ip6 = ip.bytes };
        } else if (parseIp4(host)) |ip| .{ .ip4 = ip } else blk: {
            if (!validDnsName(host)) return error.InvalidUrl;
            break :blk .name;
        };

        const storage = try allocator.alloc(u8, host.len + path.len);
        for (host, storage[0..host.len]) |src, *dst| dst.* = std.ascii.toLower(src);
        @memcpy(storage[host.len..], path);
        return .{
            .secure = secure,
            .host = storage[0..host.len],
            .port = port,
            .base_path = storage[host.len..],
            .kind = kind,
            .storage = storage,
        };
    }

    pub fn deinit(self: *Endpoint, allocator: Allocator) void {
        allocator.free(self.storage);
        self.* = undefined;
    }

    /// True only for 127.0.0.0/8, ::1 and the literal name "localhost", which this module
    /// connects to by address and never looks up.
    pub fn isLoopback(self: Endpoint) bool {
        return switch (self.kind) {
            .ip4 => |ip| ip[0] == 127,
            .ip6 => |ip| std.mem.eql(u8, &ip, &loopback6),
            .name => std.mem.eql(u8, self.host, "localhost"),
        };
    }

    /// Writes the canonical URL (`{f}`).
    pub fn format(self: Endpoint, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{s}{f}{s}", .{ if (self.secure) "https://" else "http://", self.authorityPart(), self.base_path });
    }

    fn authorityPart(self: Endpoint) Authority {
        return .{ .endpoint = self };
    }

    /// host[:port], as it appears in a URL and in the Host header.
    const Authority = struct {
        endpoint: Endpoint,

        pub fn format(self: Authority, w: *std.Io.Writer) std.Io.Writer.Error!void {
            const e = self.endpoint;
            if (e.kind == .ip6) try w.print("[{s}]", .{e.host}) else try w.writeAll(e.host);
            if (e.port != @as(u16, if (e.secure) 443 else 80)) try w.print(":{d}", .{e.port});
        }
    };
};

const loopback6: [16]u8 = @as([15]u8, @splat(0)) ++ .{1};

/// Unlike `std.fmt.parseInt`, accepts digits only: no sign and no underscore.
fn parseDigits(comptime T: type, text: []const u8) ?T {
    if (text.len == 0) return null;
    for (text) |ch| if (!std.ascii.isDigit(ch)) return null;
    return std.fmt.parseInt(T, text, 10) catch null;
}

fn parseIp4(host: []const u8) ?[4]u8 {
    var out: [4]u8 = undefined;
    var parts = std.mem.splitScalar(u8, host, '.');
    for (&out) |*octet| {
        const part = parts.next() orelse return null;
        if (part.len > 1 and part[0] == '0') return null;
        octet.* = parseDigits(u8, part) orelse return null;
    }
    return if (parts.next() == null) out else null;
}

fn validDnsName(host: []const u8) bool {
    if (host.len == 0 or host.len > 253) return false;
    var labels = std.mem.splitScalar(u8, host, '.');
    var last: []const u8 = "";
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return false;
        last = label;
    }
    // libc resolves "127.1", "2130706433" and "0x7f000001" as addresses. Those are not names.
    if (std.ascii.isDigit(last[0])) return false;
    return true;
}

/// Segments of "" or "/a/b": none empty, none "." or ".." (also percent-encoded).
fn validPathSegments(path: []const u8) bool {
    if (path.len == 0) return true;
    var segments = std.mem.splitScalar(u8, path[1..], '/');
    while (segments.next()) |segment| {
        if (segment.len == 0 or isDotSegment(segment)) return false;
        var i: usize = 0;
        while (std.mem.indexOfScalarPos(u8, segment, i, '%')) |at| : (i = at + 3) {
            if (at + 3 > segment.len) return false;
            if (!std.ascii.isHex(segment[at + 1]) or !std.ascii.isHex(segment[at + 2])) return false;
        }
    }
    return true;
}

fn isDotSegment(segment: []const u8) bool {
    var rest = segment;
    var dots: usize = 0;
    while (rest.len > 0) : (dots += 1) {
        if (rest[0] == '.') {
            rest = rest[1..];
        } else if (std.ascii.startsWithIgnoreCase(rest, "%2e")) {
            rest = rest[3..];
        } else return false;
    }
    return dots == 1 or dots == 2;
}

fn validRequestPath(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    for (path) |ch| if (ch <= 0x20 or ch == 0x7f or ch == '#') return false;
    const query = std.mem.indexOfScalar(u8, path, '?') orelse path.len;
    var segments = std.mem.splitScalar(u8, path[1..query], '/');
    while (segments.next()) |segment| if (isDotSegment(segment)) return false;
    return true;
}

fn isToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and std.mem.indexOfScalar(u8, "!#$%&'*+-.^_`|~", ch) == null) return false;
    }
    return true;
}

fn validHeaderValue(value: []const u8) bool {
    for (value) |ch| if ((ch < 0x20 and ch != '\t') or ch == 0x7f) return false;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Response framing

/// Turns response bytes, split anywhere, into one bounded decoded body.
const Framer = struct {
    allocator: Allocator,
    max_body: usize,
    /// A response to HEAD has no body whatever its headers say.
    head_request: bool = false,
    state: enum { head, length, chunked, until_close, done } = .head,
    /// Undecoded bytes: the header block, then the current chunk with its framing.
    raw: ByteList = .empty,
    body: ByteList = .empty,
    chunks: http_client.ChunkFraming = .{},
    search_from: usize = 0,
    remaining: usize = 0,
    interim: usize = 0,
    status: u16 = 0,
    keep_alive: bool = false,

    fn deinit(self: *Framer) void {
        self.raw.deinit(self.allocator);
        self.body.deinit(self.allocator);
    }

    fn push(self: *Framer, bytes: []const u8) Error!void {
        if (bytes.len == 0) return;
        switch (self.state) {
            .head => {
                try self.raw.appendSlice(self.allocator, bytes);
                try self.parseHead();
            },
            .chunked => {
                try self.raw.appendSlice(self.allocator, bytes);
                try self.advanceChunks();
            },
            .length => {
                if (bytes.len > self.remaining) return error.MalformedResponse;
                try self.body.appendSlice(self.allocator, bytes);
                self.remaining -= bytes.len;
                if (self.remaining == 0) self.state = .done;
            },
            .until_close => {
                if (bytes.len > self.max_body - self.body.items.len) return error.ResponseTooLarge;
                try self.body.appendSlice(self.allocator, bytes);
            },
            .done => return error.MalformedResponse,
        }
    }

    /// The peer closed cleanly. Only a close-delimited body may end this way.
    fn end(self: *Framer) Error!void {
        if (self.state == .until_close) self.state = .done;
        if (self.state != .done) return error.Truncated;
    }

    fn parseHead(self: *Framer) Error!void {
        while (true) {
            const raw = self.raw.items;
            const header_end = std.mem.indexOfPos(u8, raw, self.search_from, "\r\n\r\n") orelse {
                if (raw.len > max_header_bytes) return error.MalformedResponse;
                self.search_from = raw.len -| 3;
                return;
            };
            if (header_end > max_header_bytes) return error.MalformedResponse;
            const persistent = try strictHeaders(raw[0..header_end]);
            const header = http_client.parseResponseHeader(raw, header_end) catch return error.MalformedResponse;
            if (header.status < 200) {
                // We never ask to upgrade, so 101 has no meaning here.
                self.interim += 1;
                if (header.status == 101 or self.interim > max_interim_responses) return error.MalformedResponse;
                self.dropRaw(header.body_start);
                self.search_from = 0;
                continue;
            }
            self.status = header.status;
            self.dropRaw(header.body_start);
            const bodiless = self.head_request or header.status == 204 or header.status == 304;
            if (bodiless) {
                self.keep_alive = persistent;
                self.state = .done;
            } else if (header.chunked) {
                self.keep_alive = persistent;
                self.state = .chunked;
                return self.advanceChunks();
            } else if (header.content_length) |length| {
                if (length > self.max_body) return error.ResponseTooLarge;
                self.keep_alive = persistent;
                self.remaining = length;
                self.state = if (length == 0) .done else .length;
                // Do not commit memory on the server's word alone.
                try self.body.ensureTotalCapacity(self.allocator, @min(length, 1024 * 1024));
            } else {
                self.state = .until_close;
            }
            // Move early body bytes to where the new state expects them.
            var early = self.raw;
            self.raw = .empty;
            defer early.deinit(self.allocator);
            return self.push(early.items);
        }
    }

    fn advanceChunks(self: *Framer) Error!void {
        const complete = self.chunks.advance(self.raw.items, .{ .allocator = self.allocator, .bytes = &self.body }) catch |err|
            return if (err == error.OutOfMemory) error.OutOfMemory else error.MalformedResponse;
        const announced = if (self.chunks.state == .data) self.chunks.data_end - self.chunks.pos else 0;
        if (self.body.items.len > self.max_body or announced > self.max_body - self.body.items.len) return error.ResponseTooLarge;
        // Drop what is decoded, so that memory follows the body and not the framing.
        const used = self.chunks.pos;
        self.dropRaw(used);
        self.chunks.pos = 0;
        self.chunks.search_from -|= used;
        self.chunks.data_end -|= used;
        if (complete) {
            self.state = .done;
        } else if (self.chunks.state != .data and self.raw.items.len > max_chunk_line_bytes) {
            return error.MalformedResponse;
        }
    }

    fn dropRaw(self: *Framer, n: usize) void {
        self.raw.replaceRangeAssumeCapacity(0, n, "");
    }

    /// Rejects header blocks that `parseResponseHeader` reads leniently. Returns whether the
    /// server keeps the connection open.
    fn strictHeaders(block: []const u8) error{MalformedResponse}!bool {
        var lines = std.mem.splitSequence(u8, block, "\r\n");
        const status_line = lines.next().?;
        if (status_line.len < 12 or !std.mem.startsWith(u8, status_line, "HTTP/1.")) return error.MalformedResponse;
        if (status_line[7] != '0' and status_line[7] != '1') return error.MalformedResponse;
        if (status_line[8] != ' ' or parseDigits(u16, status_line[9..12]) == null) return error.MalformedResponse;
        if (status_line.len > 12 and status_line[12] != ' ') return error.MalformedResponse;
        if (!validHeaderValue(status_line)) return error.MalformedResponse;
        var persistent = status_line[7] == '1';
        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.MalformedResponse;
            const name = line[0..colon];
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            // A folded line starts with a space, which is not a token character.
            if (!isToken(name) or !validHeaderValue(value)) return error.MalformedResponse;
            if (std.ascii.eqlIgnoreCase(name, "content-length")) {
                if (parseDigits(u64, value) == null) return error.MalformedResponse;
            } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
                var options = std.mem.splitScalar(u8, value, ',');
                while (options.next()) |option| {
                    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, option, " \t"), "close")) persistent = false;
                }
            }
        }
        return persistent;
    }
};

// ---------------------------------------------------------------------------------------------
// Certificate policy

/// Bounds-checked DER cursor. std's reader trusts lengths; this one does not.
const Der = struct {
    bytes: []const u8,
    pos: usize = 0,

    const Bad = error{BadDer};

    fn next(self: *Der) Bad!struct { tag: u8, raw: []const u8, value: []const u8 } {
        const start = self.pos;
        const rest = self.bytes[start..];
        if (rest.len < 2 or rest[0] & 0x1f == 0x1f) return error.BadDer;
        var header: usize = 2;
        var len: usize = rest[1];
        if (len >= 0x80) {
            const width = len & 0x7f;
            if (width == 0 or width > 4 or rest.len < 2 + width) return error.BadDer;
            len = 0;
            for (rest[2..][0..width]) |byte| len = len << 8 | byte;
            header += width;
        }
        if (len > rest.len - header) return error.BadDer;
        self.pos = start + header + len;
        return .{ .tag = rest[0], .raw = rest[0 .. header + len], .value = rest[header..][0..len] };
    }

    fn take(self: *Der, tag: u8) Bad![]const u8 {
        const element = try self.next();
        return if (element.tag == tag) element.value else error.BadDer;
    }

    fn enter(self: *Der, tag: u8) Bad!Der {
        return .{ .bytes = try self.take(tag) };
    }

    fn peekTag(self: Der) ?u8 {
        return if (self.pos < self.bytes.len) self.bytes[self.pos] else null;
    }

    fn done(self: Der) bool {
        return self.pos == self.bytes.len;
    }

    fn finish(self: Der) Bad!void {
        if (!self.done()) return error.BadDer;
    }
};

/// What std does not report about a certificate. Producing one also proves that
/// `Certificate.parse` and `verifyHostName` stay in bounds on the same bytes.
const CertificateFacts = struct {
    is_ca: bool = false,
    path_len: ?usize = null,
    may_sign: bool = true,
    server_auth: bool = true,
    has_names: bool = false,
    /// Name constraints or an unknown critical extension: RFC 5280 says to refuse.
    unsupported: bool = false,
    weak_key: bool = false,
    /// Modulus length in bytes for an RSA key.
    rsa_len: ?usize = null,

    const tag_bool = 0x01;
    const tag_int = 0x02;
    const tag_bits = 0x03;
    const tag_octets = 0x04;
    const tag_oid = 0x06;
    const tag_seq = 0x30;
    const tag_set = 0x31;

    fn read(bytes: []const u8) Der.Bad!CertificateFacts {
        var facts: CertificateFacts = .{};
        var top: Der = .{ .bytes = bytes };
        var cert = try top.enter(tag_seq);
        try top.finish();
        var tbs = try cert.enter(tag_seq);
        var outer_algorithm = try cert.enter(tag_seq);
        _ = try outer_algorithm.take(tag_oid);
        if ((try cert.take(tag_bits)).len < 1) return error.BadDer;
        try cert.finish();

        if (!std.mem.eql(u8, try tbs.take(0xa0), "\x02\x01\x02")) return error.BadDer; // v3
        _ = try tbs.take(tag_int);
        _ = try tbs.take(tag_seq);
        _ = try tbs.take(tag_seq); // issuer
        var validity = try tbs.enter(tag_seq);
        for (0..2) |_| switch ((try validity.next()).tag) {
            0x17, 0x18 => {},
            else => return error.BadDer,
        };
        try validity.finish();
        var subject = try tbs.enter(tag_seq);
        while (!subject.done()) {
            var rdn = try subject.enter(tag_set);
            while (!rdn.done()) {
                var attribute = try rdn.enter(tag_seq);
                _ = try attribute.take(tag_oid);
                _ = try attribute.next();
                try attribute.finish();
            }
        }
        try facts.readKey(try tbs.enter(tag_seq));
        var wrapper = try tbs.enter(0xa3);
        try tbs.finish();
        var extensions = try wrapper.enter(tag_seq);
        try wrapper.finish();
        try facts.readExtensions(&extensions);
        return facts;
    }

    fn readKey(facts: *CertificateFacts, info: Der) Der.Bad!void {
        var spki = info;
        var algorithm = try spki.enter(tag_seq);
        const oid = try algorithm.take(tag_oid);
        while (!algorithm.done()) _ = try algorithm.next();
        const key = try spki.take(tag_bits);
        try spki.finish();
        if (key.len < 2) return error.BadDer;
        // rsaEncryption is ...1.1 and rsassa-pss is ...1.10
        const pkcs1 = "\x2a\x86\x48\x86\xf7\x0d\x01\x01";
        if (oid.len != pkcs1.len + 1 or !std.mem.startsWith(u8, oid, pkcs1)) return;
        var outer: Der = .{ .bytes = key[1..] };
        var numbers = try outer.enter(tag_seq);
        const modulus = std.mem.trimStart(u8, try numbers.take(tag_int), "\x00");
        _ = try numbers.take(tag_int);
        facts.rsa_len = modulus.len;
        // Below 2048 bits is weak. std also asserts that the bit length is a multiple of eight.
        facts.weak_key = switch (modulus.len) {
            256, 384, 512 => modulus[0] < 0x80,
            else => true,
        };
    }

    fn readExtensions(facts: *CertificateFacts, extensions: *Der) Der.Bad!void {
        var seen: [32][]const u8 = undefined;
        var count: usize = 0;
        while (!extensions.done()) : (count += 1) {
            var extension = try extensions.enter(tag_seq);
            const oid = try extension.take(tag_oid);
            const critical = if (extension.peekTag() == tag_bool)
                !std.mem.eql(u8, try extension.take(tag_bool), "\x00")
            else
                false;
            var value: Der = .{ .bytes = try extension.take(tag_octets) };
            try extension.finish();
            if (count == seen.len) return error.BadDer;
            for (seen[0..count]) |other| if (std.mem.eql(u8, other, oid)) return error.BadDer;
            seen[count] = oid;

            // 2.5.29.x
            const id: u8 = if (oid.len == 3 and oid[0] == 0x55 and oid[1] == 0x1d) oid[2] else 0;
            switch (id) {
                7 => return error.BadDer, // Obsolete, yet std reads it as subjectAltName.
                15 => { // keyUsage: bit 5 is keyCertSign
                    const bits = try value.take(tag_bits);
                    facts.may_sign = bits.len >= 2 and bits[1] & 0x04 != 0;
                },
                17 => { // subjectAltName
                    var names = try value.enter(tag_seq);
                    while (!names.done()) _ = try names.next();
                    facts.has_names = true;
                },
                19 => { // basicConstraints
                    var constraints = try value.enter(tag_seq);
                    if (constraints.peekTag() == tag_bool) {
                        facts.is_ca = !std.mem.eql(u8, try constraints.take(tag_bool), "\x00");
                    }
                    if (!constraints.done()) {
                        const limit = try constraints.take(tag_int);
                        if (limit.len != 1 or limit[0] >= 0x80) return error.BadDer;
                        facts.path_len = limit[0];
                    }
                    try constraints.finish();
                },
                30 => facts.unsupported = true, // nameConstraints
                32 => {}, // certificatePolicies
                37 => { // extKeyUsage: serverAuth or anyExtendedKeyUsage
                    var usages = try value.enter(tag_seq);
                    facts.server_auth = false;
                    while (!usages.done()) {
                        const usage = try usages.take(tag_oid);
                        if (std.mem.eql(u8, usage, "\x2b\x06\x01\x05\x05\x07\x03\x01") or
                            std.mem.eql(u8, usage, "\x55\x1d\x25\x00")) facts.server_auth = true;
                    }
                },
                else => if (critical) {
                    facts.unsupported = true;
                },
            }
        }
    }
};

/// Applies the issuer rules to the same path std will verify: leaf first, up to the first
/// certificate whose issuer is trusted. std checks names, dates and signatures.
fn checkChain(chain: []const []const u8, bundle: *const Certificate.Bundle, now_sec: i64) error{TlsCertificate}!CertificateFacts {
    var leaf: CertificateFacts = undefined;
    for (chain, 0..) |bytes, depth| {
        const facts = CertificateFacts.read(bytes) catch return error.TlsCertificate;
        const parsed = Certificate.parse(.{ .buffer = bytes, .index = 0 }) catch return error.TlsCertificate;
        if (facts.unsupported or facts.weak_key or !facts.server_auth) return error.TlsCertificate;
        if (parsed.signature_algorithm == .sha1WithRSAEncryption) return error.TlsCertificate;
        if (depth == 0) {
            if (!facts.has_names) return error.TlsCertificate;
            leaf = facts;
        } else if (!mayIssue(facts, depth - 1)) return error.TlsCertificate;

        const index = bundle.find(parsed.issuer()) orelse continue;
        const anchor = (Certificate{ .buffer = bundle.bytes.items, .index = index }).parse() catch return error.TlsCertificate;
        if (now_sec > anchor.validity.not_after) return error.TlsCertificate;
        var cursor: Der = .{ .bytes = bundle.bytes.items, .pos = index };
        const anchor_bytes = (cursor.next() catch return error.TlsCertificate).raw;
        // Trusting exactly the certificate the server presents is a pin, not an issuer.
        if (depth == 0 and std.mem.eql(u8, anchor_bytes, bytes)) return leaf;
        // Version 1 roots predate basicConstraints; being installed is their authority.
        if (anchor.version != .v1) {
            const anchor_facts = CertificateFacts.read(anchor_bytes) catch return error.TlsCertificate;
            if (!mayIssue(anchor_facts, depth)) return error.TlsCertificate;
        }
        return leaf;
    }
    return error.TlsCertificate;
}

fn mayIssue(facts: CertificateFacts, intermediates_below: usize) bool {
    return facts.is_ca and facts.may_sign and intermediates_below <= facts.path_len orelse std.math.maxInt(usize);
}

/// Vets the server's handshake flight one record at a time, before std parses it.
///
/// Server certificates are encrypted in TLS 1.3. std's key-log hook, written to a private
/// buffer that is wiped afterwards, provides the handshake secret to read them.
const HandshakeGate = struct {
    bundle: *const Certificate.Bundle,
    now_sec: i64,
    key_log: *const std.Io.Writer,
    state: enum { hello, certificate, verify, finished, open } = .hello,
    suite: tls.CipherSuite = @fromBackingInt(0),
    leaf: CertificateFacts = .{},
    sequence: u64 = 0,
    /// Decrypted handshake messages not yet complete.
    pending: [2 * tls.max_ciphertext_len]u8 = undefined,
    pending_len: usize = 0,

    const Refused = error{ TlsFailed, TlsCertificate };

    fn admit(self: *HandshakeGate, record: []const u8) Refused!void {
        const body = record[tls.record_header_len..];
        switch (@as(tls.ContentType, @fromBackingInt(record[0]))) {
            .alert => if (body.len != 2) return error.TlsFailed,
            .change_cipher_spec => if (body.len != 1) return error.TlsFailed,
            .handshake => {
                if (self.state != .hello) return error.TlsFailed;
                try self.readServerHello(body);
                self.state = .certificate;
            },
            .application_data => {
                if (self.state == .hello) return error.TlsFailed;
                if (self.state == .open) return;
                try self.decrypt(record);
                try self.readMessages();
            },
            else => return error.TlsFailed,
        }
    }

    fn readServerHello(self: *HandshakeGate, body: []const u8) Refused!void {
        // type(1) length(3) version(2) random(32) session_id(1+32) suite(2)
        if (body.len < 4 + 2 + 32 + 1 + 32 + 2) return error.TlsFailed;
        if (body[0] != @backingInt(tls.HandshakeType.server_hello)) return error.TlsFailed;
        if (std.mem.readInt(u24, body[1..4], .big) != body.len - 4) return error.TlsFailed;
        // We always send 32 bytes and TLS 1.3 echoes them. std overflows on lengths near 255.
        if (body[38] != 32) return error.TlsFailed;
        self.suite = @fromBackingInt(std.mem.readInt(u16, body[71..73], .big));
    }

    fn decrypt(self: *HandshakeGate, record: []const u8) Refused!void {
        switch (self.suite) {
            inline .AES_128_GCM_SHA256,
            .AES_256_GCM_SHA384,
            .CHACHA20_POLY1305_SHA256,
            .AEGIS_256_SHA512,
            .AEGIS_128L_SHA256,
            => |suite| {
                const P = @FieldType(tls.HandshakeCipher, @tagName(suite.with())).A;
                const tag_len = P.AEAD.tag_length;
                const body = record[tls.record_header_len..];
                if (body.len < tag_len) return error.TlsFailed;
                const ciphertext = body[0 .. body.len - tag_len];
                const out = self.pending[self.pending_len..];
                if (ciphertext.len > out.len) return error.TlsFailed;

                var secret: [P.Hash.digest_length]u8 = undefined;
                defer std.crypto.secureZero(u8, &secret);
                try self.readSecret(&secret);
                var key = tls.hkdfExpandLabel(P.Hkdf, secret, "key", "", P.AEAD.key_length);
                defer std.crypto.secureZero(u8, &key);
                var nonce = tls.hkdfExpandLabel(P.Hkdf, secret, "iv", "", P.AEAD.nonce_length);
                var counter: [8]u8 = undefined;
                std.mem.writeInt(u64, &counter, self.sequence, .big);
                for (nonce[nonce.len - 8 ..], counter) |*byte, mask| byte.* ^= mask;

                P.AEAD.decrypt(out[0..ciphertext.len], ciphertext, body[ciphertext.len..][0..tag_len].*, record[0..tls.record_header_len], nonce, key) catch
                    return error.TlsFailed;
                self.sequence += 1;
                const inner = std.mem.trimEnd(u8, out[0..ciphertext.len], "\x00");
                if (inner.len == 0) return error.TlsFailed;
                // std answers an encrypted alert; it carries no handshake message.
                if (inner[inner.len - 1] != @backingInt(tls.ContentType.handshake)) return;
                self.pending_len += inner.len - 1;
            },
            else => return error.TlsFailed, // TLS 1.2
        }
    }

    fn readSecret(self: *HandshakeGate, secret: []u8) Refused!void {
        const label = "SERVER_HANDSHAKE_TRAFFIC_SECRET ";
        const log = self.key_log.buffer[0..self.key_log.end];
        const at = std.mem.indexOf(u8, log, label) orelse return error.TlsFailed;
        // <label> <client random> <secret>
        const hex = std.mem.cutScalar(u8, log[at + label.len ..], ' ') orelse return error.TlsFailed;
        if (hex[1].len < secret.len * 2) return error.TlsFailed;
        _ = std.fmt.hexToBytes(secret, hex[1][0 .. secret.len * 2]) catch return error.TlsFailed;
    }

    fn readMessages(self: *HandshakeGate) Refused!void {
        while (self.pending_len >= 4 and self.state != .open) {
            const len = std.mem.readInt(u24, self.pending[1..4], .big);
            if (len > tls.max_ciphertext_inner_record_len) return error.TlsFailed;
            if (self.pending_len < 4 + len) return;
            const body = self.pending[4..][0..len];
            switch (@as(tls.HandshakeType, @fromBackingInt(self.pending[0]))) {
                .encrypted_extensions => if (self.state != .certificate) return error.TlsFailed,
                .certificate => {
                    if (self.state != .certificate) return error.TlsFailed;
                    try self.readCertificates(body);
                    self.state = .verify;
                },
                .certificate_verify => {
                    if (self.state != .verify or len < 4) return error.TlsFailed;
                    // std copies an RSA signature into a buffer of the modulus size, unchecked.
                    const signature_len = std.mem.readInt(u16, body[2..4], .big);
                    if (self.leaf.rsa_len) |expected| if (signature_len != expected) return error.TlsFailed;
                    self.state = .finished;
                },
                .finished => {
                    if (self.state != .finished) return error.TlsFailed;
                    self.state = .open;
                },
                else => return error.TlsFailed,
            }
            const rest = self.pending[4 + len .. self.pending_len];
            @memmove(self.pending[0..rest.len], rest);
            self.pending_len = rest.len;
        }
    }

    fn readCertificates(self: *HandshakeGate, body: []const u8) Refused!void {
        // request_context(1)=0, list length(3), then { length(3) certificate length(2) extensions }
        if (body.len < 4 or body[0] != 0) return error.TlsFailed;
        var rest = body[4..];
        if (std.mem.readInt(u24, body[1..4], .big) != rest.len) return error.TlsFailed;
        var chain: [10][]const u8 = undefined;
        var count: usize = 0;
        while (rest.len > 0) : (count += 1) {
            if (count == chain.len or rest.len < 3) return error.TlsFailed;
            const cert_len = std.mem.readInt(u24, rest[0..3], .big);
            if (rest.len < 3 + @as(usize, cert_len) + 2) return error.TlsFailed;
            chain[count] = rest[3..][0..cert_len];
            const extensions_len = std.mem.readInt(u16, rest[3 + cert_len ..][0..2], .big);
            const used = 3 + @as(usize, cert_len) + 2 + extensions_len;
            if (rest.len < used) return error.TlsFailed;
            rest = rest[used..];
        }
        self.leaf = try checkChain(chain[0..count], self.bundle, self.now_sec);
    }
};

// ---------------------------------------------------------------------------------------------
// Deadlines, sockets and name lookup

/// Milliseconds on a clock that never goes back.
pub fn nowMs() u64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

fn realtimeNow() std.Io.Timestamp {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.REALTIME, &ts);
    return .fromNanoseconds(@as(i96, ts.sec) * std.time.ns_per_s + ts.nsec);
}

/// The time and cancellation limits of one request. Every blocking step waits through here.
const Limits = struct {
    deadline: u64,
    io_timeout_ms: u32,
    cancel: ?*const std.atomic.Value(bool),

    fn check(self: Limits) Error!void {
        if (self.cancel) |flag| if (flag.load(.acquire)) return error.Canceled;
        if (nowMs() >= self.deadline) return error.Timeout;
    }

    /// Waits until `fd` is ready or has failed. `expired` is returned at `until`; the total
    /// deadline is always `Timeout`.
    fn wait(self: Limits, fd: posix.fd_t, events: i16, until: u64, expired: Error) Error!void {
        while (true) {
            try self.check();
            const now = nowMs();
            if (now >= until) return expired;
            var ms = @min(until, self.deadline) - now;
            if (self.cancel != null) ms = @min(ms, cancel_poll_ms);
            var fds = [1]c.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
            const ready = c.poll(&fds, 1, @intCast(@min(ms, 60_000)));
            if (ready > 0) return;
            if (ready < 0 and posix.errno(ready) != .INTR) return error.ConnectFailed;
        }
    }

    fn waitIo(self: Limits, fd: posix.fd_t, events: i16) Error!void {
        return self.wait(fd, events, nowMs() + self.io_timeout_ms, error.Timeout) catch |err|
            // The connection exists, so a failing poll is not a failure to connect. See `neverSent`.
            if (err == error.ConnectFailed) error.Truncated else err;
    }
};

const Address = struct {
    storage: extern union { any: c.sockaddr, in: c.sockaddr.in, in6: c.sockaddr.in6 },
    len: c.socklen_t,

    fn ip4(bytes: [4]u8, port: u16) Address {
        return .{
            .storage = .{ .in = .{ .port = std.mem.nativeToBig(u16, port), .addr = @bitCast(bytes) } },
            .len = @sizeOf(c.sockaddr.in),
        };
    }

    fn ip6(bytes: [16]u8, port: u16) Address {
        return .{
            .storage = .{ .in6 = .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = bytes, .scope_id = 0 } },
            .len = @sizeOf(c.sockaddr.in6),
        };
    }
};

/// One getaddrinfo call on its own thread. getaddrinfo cannot be interrupted and can outlast
/// any deadline, so a caller that gives up leaves the thread to finish and free this record.
const Lookup = struct {
    refs: std.atomic.Value(u32) = .init(2),
    done: std.atomic.Value(bool) = .init(false),
    host: [254]u8 = undefined,
    port: u16,
    addresses: [16]Address = undefined,
    count: usize = 0,

    /// Bounds the threads that a dead resolver can accumulate.
    var active: std.atomic.Value(u32) = .init(0);
    const max_active = 64;

    // The thread can outlive the Client, so this record cannot use the Client's allocator.
    const allocator = std.heap.c_allocator;

    fn resolve(host: []const u8, port: u16, limits: Limits, until: u64, out: *[16]Address) Error![]const Address {
        if (active.fetchAdd(1, .acq_rel) >= max_active) {
            _ = active.fetchSub(1, .acq_rel);
            return error.DnsFailed;
        }
        const self = allocator.create(Lookup) catch {
            _ = active.fetchSub(1, .acq_rel);
            return error.OutOfMemory;
        };
        self.* = .{ .port = port };
        @memcpy(self.host[0..host.len], host);
        self.host[host.len] = 0;
        const thread = std.Thread.spawn(.{}, run, .{self}) catch {
            allocator.destroy(self);
            _ = active.fetchSub(1, .acq_rel);
            return error.DnsFailed;
        };
        thread.detach();
        defer self.release();
        var pause: c_int = 1;
        while (!self.done.load(.acquire)) : (pause = @min(pause * 2, 16)) {
            try limits.check();
            if (nowMs() >= until) return error.ConnectTimeout;
            var none: [0]c.pollfd = .{};
            _ = c.poll(&none, 0, pause);
        }
        if (self.count == 0) return error.DnsFailed;
        @memcpy(out[0..self.count], self.addresses[0..self.count]);
        return out[0..self.count];
    }

    fn run(self: *Lookup) void {
        defer {
            self.done.store(true, .release);
            self.release();
            _ = active.fetchSub(1, .acq_rel);
        }
        var hints = std.mem.zeroes(c.addrinfo);
        hints.family = c.AF.UNSPEC;
        hints.socktype = c.SOCK.STREAM;
        var list: ?*c.addrinfo = null;
        if (@backingInt(c.getaddrinfo(@ptrCast(&self.host), null, &hints, &list)) != 0) return;
        defer if (list) |head| c.freeaddrinfo(head);
        var node = list;
        while (node) |info| : (node = info.next) {
            const addr = info.addr orelse continue;
            if (self.count == self.addresses.len) break;
            self.addresses[self.count] = switch (info.family) {
                c.AF.INET => .ip4(@bitCast(@as(*const c.sockaddr.in, @ptrCast(@alignCast(addr))).addr), self.port),
                c.AF.INET6 => .ip6(@as(*const c.sockaddr.in6, @ptrCast(@alignCast(addr))).addr, self.port),
                else => continue,
            };
            self.count += 1;
        }
    }

    fn release(self: *Lookup) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) allocator.destroy(self);
    }
};

/// Tries every address. Each gets an equal share of the remaining connect time, so one that
/// drops packets cannot use up the time of the next.
fn connectSocket(endpoint: Endpoint, limits: Limits, connect_timeout_ms: u32) Error!posix.fd_t {
    const until = nowMs() + connect_timeout_ms;
    var storage: [16]Address = undefined;
    const addresses: []const Address = switch (endpoint.kind) {
        .ip4 => |ip| &.{.ip4(ip, endpoint.port)},
        .ip6 => |ip| &.{.ip6(ip, endpoint.port)},
        .name => if (endpoint.isLoopback())
            &.{ .ip4(.{ 127, 0, 0, 1 }, endpoint.port), .ip6(loopback6, endpoint.port) }
        else
            try Lookup.resolve(endpoint.host, endpoint.port, limits, until, &storage),
    };
    var failure: Error = error.ConnectFailed;
    for (addresses, 0..) |*address, i| {
        const now = nowMs();
        const share = (until -| now) / (addresses.len - i);
        return connectAddress(address, limits, now + share) catch |err| switch (err) {
            error.ConnectFailed => continue,
            error.ConnectTimeout => {
                failure = err;
                continue;
            },
            else => return err,
        };
    }
    return failure;
}

fn connectAddress(address: *const Address, limits: Limits, until: u64) Error!posix.fd_t {
    const raw = c.socket(address.storage.any.family, c.SOCK.STREAM, 0);
    if (raw < 0) return error.ConnectFailed;
    const fd: posix.fd_t = @intCast(raw);
    errdefer _ = c.close(fd);
    if (c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC)) < 0) return error.ConnectFailed;
    if (c.fcntl(fd, c.F.SETFL, @as(c_int, @bitCast(c.O{ .NONBLOCK = true }))) < 0) return error.ConnectFailed;
    const on: c_int = 1;
    // Linux has no such option; `sendAll` passes MSG_NOSIGNAL there.
    if (@hasDecl(c.SO, "NOSIGPIPE")) {
        if (c.setsockopt(fd, c.SOL.SOCKET, c.SO.NOSIGPIPE, &on, @sizeOf(c_int)) != 0) return error.ConnectFailed;
    }
    _ = c.setsockopt(fd, c.IPPROTO.TCP, c.TCP.NODELAY, &on, @sizeOf(c_int));
    if (c.connect(fd, &address.storage.any, address.len) == 0) return fd;
    switch (posix.errno(-1)) {
        .INPROGRESS, .INTR, .AGAIN => {},
        else => return error.ConnectFailed,
    }
    try limits.wait(fd, c.POLL.OUT, until, error.ConnectTimeout);
    var status: c_int = 0;
    var len: c.socklen_t = @sizeOf(c_int);
    if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.ERROR, &status, &len) != 0 or status != 0) return error.ConnectFailed;
    return fd;
}

// ---------------------------------------------------------------------------------------------
// Connection

/// One socket, plain or TLS. Heap-allocated because std's TLS client keeps pointers into it.
const Connection = struct {
    fd: posix.fd_t,
    limits: *const Limits,
    secure: bool,
    gate: ?*HandshakeGate = null,
    /// The real error behind std's ReadFailed or WriteFailed.
    fault: ?Error = null,
    idle_since: u64 = 0,
    input: std.Io.Reader,
    output: std.Io.Writer,
    session: tls.Client = undefined,
    input_buffer: [tls.Client.min_buffer_len]u8 = undefined,
    output_buffer: [tls.Client.min_buffer_len]u8 = undefined,
    clear_buffer: [tls.Client.min_buffer_len]u8 = undefined,

    fn open(gpa: Allocator, client: *Client, limits: *const Limits) Error!*Connection {
        const fd = try connectSocket(client.endpoint, limits.*, client.connect_timeout_ms);
        const self = gpa.create(Connection) catch {
            _ = c.close(fd);
            return error.OutOfMemory;
        };
        self.* = .{
            .fd = fd,
            .limits = limits,
            .secure = client.endpoint.secure,
            .input = .{ .buffer = &self.input_buffer, .seek = 0, .end = 0, .vtable = &.{ .stream = streamInput, .readVec = readInput } },
            .output = .{ .buffer = &self.output_buffer, .vtable = &.{ .drain = drainOutput } },
        };
        errdefer self.close(gpa);
        if (self.secure) try self.handshake(gpa, client.endpoint.host, &client.bundle);
        return self;
    }

    fn close(self: *Connection, gpa: Allocator) void {
        _ = c.close(self.fd);
        if (self.secure) std.crypto.secureZero(u8, std.mem.asBytes(&self.session.application_cipher));
        gpa.destroy(self);
    }

    fn handshake(self: *Connection, gpa: Allocator, host: []const u8, bundle: *Certificate.Bundle) Error!void {
        var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &entropy);
        try randomBytes(&entropy);
        var secrets: [2048]u8 = undefined;
        defer std.crypto.secureZero(u8, &secrets);
        var secrets_writer: std.Io.Writer = .fixed(&secrets);
        var key_log: tls.Client.SslKeyLog = .{ .client_key_seq = 0, .server_key_seq = 0, .client_random = undefined, .writer = &secrets_writer };
        const now = realtimeNow();
        var gate: HandshakeGate = .{ .bundle = bundle, .now_sec = now.toSeconds(), .key_log = &secrets_writer };
        self.gate = &gate;
        defer self.gate = null;
        // The bundle never changes after Client.init, so this lock is never contended.
        var lock: std.Io.RwLock = .init;
        self.session = tls.Client.init(&self.input, &self.output, .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = gpa, .io = fileIo(), .lock = &lock, .bundle = bundle } },
            .read_buffer = &self.clear_buffer,
            .write_buffer = &.{},
            .entropy = &entropy,
            .realtime_now = now,
            .ssl_key_log = &key_log,
        }) catch |err| {
            if (self.fault) |fault| return if (fault == error.Truncated) error.TlsFailed else fault;
            const about_certificate = std.mem.startsWith(u8, @errorName(err), "Certificate") or
                err == error.TlsCertificateNotVerified or err == error.UnsupportedCertificateVersion;
            return if (about_certificate) error.TlsCertificate else error.TlsFailed;
        };
        self.session.ssl_key_log = null;
        if (gate.state != .open) return error.TlsFailed;
    }

    fn send(self: *Connection, bytes: []const u8) Error!void {
        if (!self.secure) return self.sendAll(bytes);
        self.session.writer.writeAll(bytes) catch return self.fault orelse error.TlsFailed;
        self.output.flush() catch return self.fault orelse error.TlsFailed;
    }

    /// Returns at least one byte, or an empty slice after a clean end. For TLS a clean end
    /// needs close_notify. The slice is valid until the next call.
    fn receive(self: *Connection) Error![]const u8 {
        if (!self.secure) return self.input_buffer[0..try self.receiveSome(&self.input_buffer)];
        const reader = &self.session.reader;
        while (reader.bufferedLen() == 0) {
            reader.fillMore() catch |err| switch (err) {
                error.EndOfStream => return "",
                error.ReadFailed => {
                    if (self.fault) |fault| return fault;
                    const cause = self.session.read_err orelse return error.TlsFailed;
                    return if (cause == error.TlsConnectionTruncated) error.Truncated else error.TlsFailed;
                },
            };
        }
        const bytes = reader.buffered();
        reader.tossBuffered();
        return bytes;
    }

    /// Nothing from the finished exchange is left over to be read as the next response.
    fn isDrained(self: *Connection) bool {
        return !self.secure or (self.input.bufferedLen() == 0 and self.session.reader.bufferedLen() == 0);
    }

    /// An idle server has nothing to say: readable means closed, or not safe to reuse.
    fn isQuiet(self: *Connection) bool {
        var fds = [1]c.pollfd{.{ .fd = self.fd, .events = c.POLL.IN, .revents = 0 }};
        return c.poll(&fds, 1, 0) == 0;
    }

    fn receiveSome(self: *Connection, buffer: []u8) Error!usize {
        while (true) {
            // Checked even when data is ready: a server that never pauses must not outrun the deadline.
            try self.limits.check();
            const n = c.recv(self.fd, buffer.ptr, buffer.len, 0);
            if (n >= 0) return @intCast(n);
            switch (posix.errno(n)) {
                .INTR => {},
                .AGAIN => try self.limits.waitIo(self.fd, c.POLL.IN),
                else => return error.Truncated,
            }
        }
    }

    fn sendAll(self: *Connection, bytes: []const u8) Error!void {
        const flags: u32 = if (@hasDecl(c.MSG, "NOSIGNAL")) c.MSG.NOSIGNAL else 0;
        var rest = bytes;
        while (rest.len > 0) {
            try self.limits.check();
            const n = c.send(self.fd, rest.ptr, rest.len, flags);
            if (n >= 0) {
                rest = rest[@intCast(n)..];
                continue;
            }
            switch (posix.errno(n)) {
                .INTR => {},
                .AGAIN => try self.limits.waitIo(self.fd, c.POLL.OUT),
                else => return error.Truncated,
            }
        }
    }

    fn readInput(r: *std.Io.Reader, _: [][]u8) std.Io.Reader.Error!usize {
        const self: *Connection = @alignCast(@fieldParentPtr("input", r));
        const n = (if (self.gate) |gate| self.readRecord(gate) else self.receiveSome(r.buffer[r.end..])) catch |err| {
            self.fault = err;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        r.end += n;
        return 0;
    }

    fn streamInput(r: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        return readInput(r, &.{});
    }

    /// Reads exactly one handshake record, so std cannot see bytes the gate has not vetted.
    fn readRecord(self: *Connection, gate: *HandshakeGate) Error!usize {
        const r = &self.input;
        if (r.bufferedLen() != 0) return error.TlsFailed;
        r.seek = 0;
        r.end = 0;
        var have: usize = 0;
        var need: usize = tls.record_header_len;
        while (have < need) {
            const n = try self.receiveSome(r.buffer[have..need]);
            if (n == 0) return if (have == 0) 0 else error.TlsFailed;
            have += n;
            if (have == tls.record_header_len) {
                const len = std.mem.readInt(u16, r.buffer[3..5], .big);
                if (len == 0 or len > tls.max_ciphertext_len) return error.TlsFailed;
                need += len;
            }
        }
        try gate.admit(r.buffer[0..have]);
        return have;
    }

    fn drainOutput(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Connection = @alignCast(@fieldParentPtr("output", w));
        var sent: usize = 0;
        self.drainAll(data, splat, &sent) catch |err| {
            self.fault = err;
            return error.WriteFailed;
        };
        return sent;
    }

    fn drainAll(self: *Connection, data: []const []const u8, splat: usize, sent: *usize) Error!void {
        try self.sendAll(self.output.buffered());
        self.output.end = 0;
        for (data, 0..) |bytes, i| {
            const times = if (i + 1 == data.len) splat else 1;
            for (0..times) |_| try self.sendAll(bytes);
            sent.* += bytes.len * times;
        }
    }
};

fn randomBytes(buffer: []u8) Error!void {
    if (builtin.os.tag != .linux) return c.arc4random_buf(buffer.ptr, buffer.len);
    var filled: usize = 0;
    while (filled < buffer.len) {
        const n = std.os.linux.getrandom(buffer.ptr + filled, buffer.len - filled, 0);
        switch (std.os.linux.errno(n)) {
            .SUCCESS => filled += n,
            .INTR => {},
            else => return error.TlsFailed,
        }
    }
}

/// Used to read CA files, and for a lock that is never contended.
fn fileIo() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

// ---------------------------------------------------------------------------------------------
// Client

/// A thread-safe client for one endpoint. Must not move after the first request.
pub const Client = struct {
    gpa: Allocator,
    endpoint: Endpoint,
    bundle: Certificate.Bundle,
    connect_timeout_ms: u32,
    io_timeout_ms: u32,
    total_timeout_ms: u32,
    mutex: c.pthread_mutex_t = .{},
    /// Most recently used last. Capacity is `max_idle` from the start.
    idle: std.ArrayListUnmanaged(*Connection),
    max_idle: usize,

    pub const Options = struct {
        endpoint_url: []const u8,
        /// PEM file of certificates to trust in addition to the system roots.
        ca_file: ?[]const u8 = null,
        /// Covers name lookup and every resolved address together.
        connect_timeout_ms: u32 = 10_000,
        /// Longest wait without a byte of progress, including during the TLS handshake.
        io_timeout_ms: u32 = 30_000,
        /// Limit for a whole request, including a retry.
        total_timeout_ms: u32 = 300_000,
        max_idle: usize = 16,
    };

    pub const InitError = error{ InvalidUrl, CaLoadFailed, OutOfMemory };

    pub const Auth = union(enum) { none, bearer: []const u8, actor: []const u8 };

    pub const Request = struct {
        method: []const u8 = "GET",
        /// Appended to the endpoint's base path. Starts with "/" and may have a query.
        path: []const u8,
        auth: Auth = .none,
        content_type: ?[]const u8 = null,
        accept: ?[]const u8 = null,
        body: []const u8 = "",
        /// The request may be sent twice. Only then can it use a pooled connection.
        idempotent: bool = false,
        /// Limit for the decoded body.
        max_response_bytes: usize = 128 * 1024 * 1024,
        total_timeout_ms: ?u32 = null,
        /// Set to true from any thread to abort within about 100 ms.
        cancel: ?*const std.atomic.Value(bool) = null,
    };

    /// `gpa` must be thread-safe. Trusted roots are read once, here, for https endpoints.
    pub fn init(gpa: Allocator, options: Options) InitError!Client {
        var endpoint = try Endpoint.parse(gpa, options.endpoint_url);
        errdefer endpoint.deinit(gpa);
        var bundle: Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);
        if (endpoint.secure) try loadRoots(gpa, &bundle, options.ca_file);
        return .{
            .gpa = gpa,
            .endpoint = endpoint,
            .bundle = bundle,
            .connect_timeout_ms = options.connect_timeout_ms,
            .io_timeout_ms = options.io_timeout_ms,
            .total_timeout_ms = options.total_timeout_ms,
            .idle = try .initCapacity(gpa, options.max_idle),
            .max_idle = options.max_idle,
        };
    }

    /// No request may be running.
    pub fn deinit(self: *Client) void {
        for (self.idle.items) |connection| connection.close(self.gpa);
        self.idle.deinit(self.gpa);
        self.bundle.deinit(self.gpa);
        self.endpoint.deinit(self.gpa);
        self.* = undefined;
    }

    /// Sends one request and returns the complete response, whatever its status; redirects are
    /// not followed. The caller frees `body` with `allocator`.
    pub fn request(self: *Client, allocator: Allocator, options: Request) Error!HttpResponse {
        const head = try self.buildHead(allocator, options);
        defer {
            std.crypto.secureZero(u8, head);
            allocator.free(head);
        }
        const limits: Limits = .{
            .deadline = nowMs() + (options.total_timeout_ms orelse self.total_timeout_ms),
            .io_timeout_ms = self.io_timeout_ms,
            .cancel = options.cancel,
        };
        try limits.check();
        if (options.idempotent) if (self.takeIdle()) |connection| {
            connection.limits = &limits;
            var answered = false;
            return self.exchange(allocator, connection, head, options, &answered) catch |err| {
                // The server closed an idle connection as we reused it. That is not a failure.
                if (err != error.Truncated or answered) return err;
                return self.exchangeFresh(allocator, &limits, head, options);
            };
        };
        return self.exchangeFresh(allocator, &limits, head, options);
    }

    fn exchangeFresh(self: *Client, allocator: Allocator, limits: *const Limits, head: []const u8, options: Request) Error!HttpResponse {
        const connection = try Connection.open(self.gpa, self, limits);
        var answered = false;
        return self.exchange(allocator, connection, head, options, &answered);
    }

    /// Consumes `connection`: it returns to the pool or closes.
    fn exchange(self: *Client, allocator: Allocator, connection: *Connection, head: []const u8, options: Request, answered: *bool) Error!HttpResponse {
        var reusable = false;
        defer if (reusable) self.putIdle(connection) else connection.close(self.gpa);
        var framer: Framer = .{
            .allocator = allocator,
            .max_body = options.max_response_bytes,
            .head_request = std.mem.eql(u8, options.method, "HEAD"),
        };
        defer framer.deinit();

        var sent = true;
        sendRequest(connection, head, options.body) catch |err| {
            // A server may answer and close without reading the body, so look for that answer.
            if (err != error.Truncated) return err;
            sent = false;
            connection.fault = null;
        };
        while (framer.state != .done) {
            const bytes = try connection.receive();
            if (bytes.len == 0) {
                try framer.end();
                break;
            }
            answered.* = true;
            try framer.push(bytes);
        }
        const body = try framer.body.toOwnedSlice(allocator);
        reusable = sent and framer.keep_alive and connection.isDrained();
        return .{ .status = framer.status, .body = body };
    }

    fn sendRequest(connection: *Connection, head: []const u8, body: []const u8) Error!void {
        try connection.send(head);
        if (body.len > 0) try connection.send(body);
    }

    fn buildHead(self: *Client, allocator: Allocator, options: Request) Error![]u8 {
        const secret = switch (options.auth) {
            .none => "",
            .bearer, .actor => |value| value,
        };
        if (options.auth == .bearer and !self.endpoint.secure and !self.endpoint.isLoopback()) return error.PlaintextBearer;
        if (!isToken(options.method) or !validRequestPath(options.path)) return error.InvalidRequest;
        const content_type: []const u8 = options.content_type orelse "";
        const accept: []const u8 = options.accept orelse "";
        for ([_][]const u8{ secret, content_type, accept }) |value| {
            if (!validHeaderValue(value)) return error.InvalidRequest;
        }
        // Sized up front: growing would leave copies of the token in freed memory.
        const size = 512 + options.method.len + self.endpoint.storage.len * 2 + options.path.len + secret.len +
            content_type.len + accept.len;
        const buffer = try allocator.alloc(u8, size);
        defer {
            std.crypto.secureZero(u8, buffer);
            allocator.free(buffer);
        }
        var w: std.Io.Writer = .fixed(buffer);
        writeHead(&w, self.endpoint, options) catch unreachable;
        return allocator.dupe(u8, w.buffered());
    }

    fn writeHead(w: *std.Io.Writer, endpoint: Endpoint, options: Request) std.Io.Writer.Error!void {
        try w.print("{s} {s}{s} HTTP/1.1\r\nHost: {f}\r\nUser-Agent: sfs\r\n", .{ options.method, endpoint.base_path, options.path, endpoint.authorityPart() });
        switch (options.auth) {
            .none => {},
            .bearer => |token| try w.print("Authorization: Bearer {s}\r\n", .{token}),
            .actor => |actor| try w.print("x-smithers-actor: {s}\r\n", .{actor}),
        }
        if (options.content_type) |value| try w.print("Content-Type: {s}\r\n", .{value});
        if (options.accept) |value| try w.print("Accept: {s}\r\n", .{value});
        try w.print("Content-Length: {d}\r\n\r\n", .{options.body.len});
    }

    fn takeIdle(self: *Client) ?*Connection {
        self.lock();
        defer self.unlock();
        self.closeExpired();
        while (self.idle.pop()) |connection| {
            if (connection.isQuiet()) return connection;
            connection.close(self.gpa);
        }
        return null;
    }

    fn putIdle(self: *Client, connection: *Connection) void {
        self.lock();
        defer self.unlock();
        self.closeExpired();
        if (self.idle.items.len >= self.max_idle) return connection.close(self.gpa);
        connection.idle_since = nowMs();
        self.idle.appendAssumeCapacity(connection);
    }

    /// Runs when the pool is used. An unused pool keeps at most `max_idle` sockets.
    fn closeExpired(self: *Client) void {
        const now = nowMs();
        var expired: usize = 0;
        while (expired < self.idle.items.len and now - self.idle.items[expired].idle_since >= idle_expiry_ms) : (expired += 1) {
            self.idle.items[expired].close(self.gpa);
        }
        self.idle.replaceRangeAssumeCapacity(0, expired, &.{});
    }

    fn lock(self: *Client) void {
        std.debug.assert(c.pthread_mutex_lock(&self.mutex) == .SUCCESS);
    }

    fn unlock(self: *Client) void {
        std.debug.assert(c.pthread_mutex_unlock(&self.mutex) == .SUCCESS);
    }

    fn loadRoots(gpa: Allocator, bundle: *Certificate.Bundle, ca_file: ?[]const u8) InitError!void {
        const io = fileIo();
        const now = realtimeNow();
        bundle.rescan(gpa, io, now) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.CaLoadFailed;
        const path = ca_file orelse return;
        // Read alone first: a file that holds no usable certificate (not PEM, or all expired) is a
        // configuration mistake, while one that repeats a system root is fine.
        var extra: Certificate.Bundle = .empty;
        defer extra.deinit(gpa);
        for ([_]*Certificate.Bundle{ &extra, bundle }) |target| {
            target.addCertsFromFilePath(gpa, io, now, std.Io.Dir.cwd(), path) catch |err|
                return if (err == error.OutOfMemory) error.OutOfMemory else error.CaLoadFailed;
            if (extra.map.count() == 0) return error.CaLoadFailed;
        }
    }
};

// ---------------------------------------------------------------------------------------------
// Tests. Real TLS runs in scripts/test-https-client.mjs, with certificates made by openssl.

const testing = std.testing;

test "endpoint URLs: accepted forms" {
    const Case = struct { url: []const u8, canonical: []const u8, host: []const u8, port: u16, base: []const u8, loopback: bool = false };
    for ([_]Case{
        .{ .url = "https://hub.example.com/api/hub", .canonical = "https://hub.example.com/api/hub", .host = "hub.example.com", .port = 443, .base = "/api/hub" },
        .{ .url = "https://hub.example.com/api/hub/", .canonical = "https://hub.example.com/api/hub", .host = "hub.example.com", .port = 443, .base = "/api/hub" },
        .{ .url = "HTTPS://Hub.Example.COM:443/A", .canonical = "https://hub.example.com/A", .host = "hub.example.com", .port = 443, .base = "/A" },
        .{ .url = "http://hub:8080", .canonical = "http://hub:8080", .host = "hub", .port = 8080, .base = "" },
        .{ .url = "http://hub:443/", .canonical = "http://hub:443", .host = "hub", .port = 443, .base = "" },
        .{ .url = "http://127.9.8.7", .canonical = "http://127.9.8.7", .host = "127.9.8.7", .port = 80, .base = "", .loopback = true },
        .{ .url = "http://localhost:4870", .canonical = "http://localhost:4870", .host = "localhost", .port = 4870, .base = "", .loopback = true },
        .{ .url = "http://[::1]:9/x", .canonical = "http://[::1]:9/x", .host = "::1", .port = 9, .base = "/x", .loopback = true },
        .{ .url = "http://[0:0:0:0:0:0:0:1]", .canonical = "http://[0:0:0:0:0:0:0:1]", .host = "0:0:0:0:0:0:0:1", .port = 80, .base = "", .loopback = true },
        .{ .url = "https://[2001:DB8::1]", .canonical = "https://[2001:db8::1]", .host = "2001:db8::1", .port = 443, .base = "" },
        .{ .url = "http://localhost.example.com", .canonical = "http://localhost.example.com", .host = "localhost.example.com", .port = 80, .base = "" },
        .{ .url = "http://127.0.0.1.example.com", .canonical = "http://127.0.0.1.example.com", .host = "127.0.0.1.example.com", .port = 80, .base = "" },
        .{ .url = "http://128.0.0.1", .canonical = "http://128.0.0.1", .host = "128.0.0.1", .port = 80, .base = "" },
        .{ .url = "http://[::ffff:127.0.0.1]", .canonical = "http://[::ffff:127.0.0.1]", .host = "::ffff:127.0.0.1", .port = 80, .base = "" },
        .{ .url = "https://h/a%20b/...", .canonical = "https://h/a%20b/...", .host = "h", .port = 443, .base = "/a%20b/..." },
    }) |case| {
        errdefer std.debug.print("case {s}\n", .{case.url});
        var endpoint = try Endpoint.parse(testing.allocator, case.url);
        defer endpoint.deinit(testing.allocator);
        try testing.expectEqualStrings(case.host, endpoint.host);
        try testing.expectEqual(case.port, endpoint.port);
        try testing.expectEqualStrings(case.base, endpoint.base_path);
        try testing.expectEqual(case.loopback, endpoint.isLoopback());
        var buffer: [256]u8 = undefined;
        try testing.expectEqualStrings(case.canonical, try std.fmt.bufPrint(&buffer, "{f}", .{endpoint}));
    }
}

test "endpoint URLs: rejected forms" {
    for ([_][]const u8{
        "",                      "ftp://h",           "https:/h",           "https://",           "https:///x",
        "https://:443",          "https://u@h",       "https://u:p@h/",     "https://h?q",        "https://h/a?q",
        "https://h#f",           "https://h/#f",      "https://h/a b",      "https://h/\r\nX: y", "https://h\n",
        "https://h\x00",         "https://h\x7f",     "https://h\\x",       "https://h:",         "https://h:0",
        "https://h:65536",       "https://h:+80",     "https://h:8_0",      "https://h:80:80",    "https://h:x",
        "https://h/.",           "https://h/..",      "https://h/a/../b",   "https://h/a/./b",    "https://h/%2e%2E/b",
        "https://h/.%2e",        "https://h//",       "https://h//a",       "https://h/a//b",     "https://h/%",
        "https://h/%2",          "https://h/%zz",     "https://[::1",       "https://[::1]x",     "https://[::1%lo0]",
        "https://[]",            "https://[1.2.3.4]", "https://::1",        "https://1.2.3",      "https://1.2.3.4.5",
        "https://256.1.1.1",     "https://127.1",     "https://2130706433", "https://0x7f000001", "https://01.2.3.4",
        "https://h.",            "https://.h",        "https://a..b",       "https://-h",         "https://h-.x",
        "https://h\xc3\xa9.com", "https://h,x",       "https://%68",
    }) |url| {
        errdefer std.debug.print("case {s}\n", .{url});
        try testing.expectError(error.InvalidUrl, Endpoint.parse(testing.allocator, url));
    }
}

test "endpoint URLs: random and mutated input never crashes, and accepted URLs round-trip" {
    const seeds = [_][]const u8{
        "https://hub.example.com/api/hub", "http://localhost:4870/", "http://[2001:db8::1]:8443/a%2fb/c", "http://127.0.0.1:80/x",
    };
    var prng = std.Random.DefaultPrng.init(0x5f51_4854);
    const random = prng.random();
    var accepted: usize = 0;
    var buffer: [80]u8 = undefined;
    for (0..60_000) |round| {
        var len: usize = 0;
        if (round % 4 == 0) {
            len = random.uintLessThan(usize, buffer.len);
            random.bytes(buffer[0..len]);
        } else {
            const seed = seeds[random.uintLessThan(usize, seeds.len)];
            @memcpy(buffer[0..seed.len], seed);
            len = seed.len;
            for (0..1 + random.uintLessThan(usize, 3)) |_| {
                const at = random.uintLessThan(usize, len);
                switch (random.uintLessThan(u8, 3)) {
                    0 => buffer[at] = random.int(u8),
                    1 => buffer[at] = ":/.[]@%?#-0a"[random.uintLessThan(usize, 12)],
                    else => len = @max(1, at),
                }
            }
        }
        var first = Endpoint.parse(testing.allocator, buffer[0..len]) catch |err| {
            try testing.expectEqual(error.InvalidUrl, err);
            continue;
        };
        defer first.deinit(testing.allocator);
        accepted += 1;
        var text: [256]u8 = undefined;
        const canonical = try std.fmt.bufPrint(&text, "{f}", .{first});
        var second = try Endpoint.parse(testing.allocator, canonical);
        defer second.deinit(testing.allocator);
        try testing.expectEqual(first.secure, second.secure);
        try testing.expectEqualStrings(first.host, second.host);
        try testing.expectEqual(first.port, second.port);
        try testing.expectEqualStrings(first.base_path, second.base_path);
        try testing.expectEqualDeep(first.kind, second.kind);
    }
    try testing.expect(accepted > 1000);
}

fn testClient(url: []const u8, options: struct { connect: u32 = 2000, io: u32 = 2000, total: u32 = 5000, max_idle: usize = 4 }) !Client {
    return Client.init(testing.allocator, .{
        .endpoint_url = url,
        .connect_timeout_ms = options.connect,
        .io_timeout_ms = options.io,
        .total_timeout_ms = options.total,
        .max_idle = options.max_idle,
    });
}

test "a bearer token is refused over clear text to a remote host, before any socket" {
    // Connecting to TEST-NET-1 would take the whole connect timeout.
    for ([_][]const u8{ "http://192.0.2.1", "http://localhost.example.com", "http://[2001:db8::1]" }) |url| {
        var client = try testClient(url, .{});
        defer client.deinit();
        const start = nowMs();
        try testing.expectError(error.PlaintextBearer, client.request(testing.allocator, .{ .path = "/v1/x", .auth = .{ .bearer = "secret" } }));
        try testing.expect(nowMs() - start < 500);
    }
}

test "request parts that could inject a header or leave the base path are refused" {
    var client = try testClient("http://127.0.0.1:1/api", .{});
    defer client.deinit();
    for ([_][]const u8{ "a\r\nX: y", "a\nb", "a\rb", "a\x00b", "a\x7f" }) |bad| {
        const requests = [_]Client.Request{
            .{ .path = "/x", .auth = .{ .bearer = bad } },
            .{ .path = "/x", .auth = .{ .actor = bad } },
            .{ .path = "/x", .content_type = bad },
            .{ .path = "/x", .accept = bad },
            .{ .path = "/x", .method = bad },
            .{ .path = bad },
        };
        for (requests) |options| try testing.expectError(error.InvalidRequest, client.request(testing.allocator, options));
    }
    for ([_][]const u8{ "", "x", "/a b", "/a#b", "/../b", "/a/%2e%2e/b", "/a/..", "/./a" }) |path| {
        try testing.expectError(error.InvalidRequest, client.request(testing.allocator, .{ .path = path }));
    }
}

test "request head carries the base path, host, and authentication headers" {
    var client = try testClient("http://[::1]:8080/api/hub/", .{});
    defer client.deinit();
    const bearer = try client.buildHead(testing.allocator, .{ .method = "POST", .path = "/v1/c?x=..", .auth = .{ .bearer = "tok" }, .content_type = "application/json", .accept = "*/*", .body = "{}" });
    defer testing.allocator.free(bearer);
    try testing.expectEqualStrings("POST /api/hub/v1/c?x=.. HTTP/1.1\r\nHost: [::1]:8080\r\nUser-Agent: sfs\r\nAuthorization: Bearer tok\r\n" ++
        "Content-Type: application/json\r\nAccept: */*\r\nContent-Length: 2\r\n\r\n", bearer);
    const actor = try client.buildHead(testing.allocator, .{ .path = "/v1/x", .auth = .{ .actor = "ada" } });
    defer testing.allocator.free(actor);
    try testing.expectEqualStrings("GET /api/hub/v1/x HTTP/1.1\r\nHost: [::1]:8080\r\nUser-Agent: sfs\r\nx-smithers-actor: ada\r\nContent-Length: 0\r\n\r\n", actor);
}

fn repeat(comptime text: []const u8, comptime n: usize) *const [text.len * n]u8 {
    const copies: [n][text.len]u8 = @splat(text[0..text.len].*);
    return @ptrCast(&copies);
}

/// Feeds `wire` in pieces of `first`, then `step` bytes, then the end of the stream.
fn frame(wire: []const u8, first: usize, step: usize, max_body: usize, head_request: bool) Error!struct { status: u16, body: []u8, keep_alive: bool } {
    var framer: Framer = .{ .allocator = testing.allocator, .max_body = max_body, .head_request = head_request };
    defer framer.deinit();
    var rest = wire;
    var take = first;
    while (rest.len > 0) : (take = step) {
        const n = @min(take, rest.len);
        try framer.push(rest[0..n]);
        rest = rest[n..];
    }
    try framer.end();
    return .{ .status = framer.status, .body = try framer.body.toOwnedSlice(testing.allocator), .keep_alive = framer.keep_alive };
}

test "framing decodes the same response under every byte split" {
    const Case = struct { wire: []const u8, status: u16 = 200, body: []const u8 = "", keep_alive: bool = true, head: bool = false };
    for ([_]Case{
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", .body = "hello" },
        .{ .wire = "HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n" },
        .{ .wire = "HTTP/1.1 200 OK\r\nconnection: x, Close\r\nContent-Length: 2\r\n\r\nhi", .body = "hi", .keep_alive = false },
        .{ .wire = "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nhi", .body = "hi", .keep_alive = false },
        .{ .wire = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;e=1\r\nhe\r\n3\r\nllo\r\n0\r\nT: v\r\n\r\n", .body = "hello" },
        .{ .wire = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 1\r\n\r\nx", .status = 201, .body = "x" },
        .{ .wire = "HTTP/1.1 204 No Content\r\n\r\n", .status = 204 },
        .{ .wire = "HTTP/1.1 304 Not Modified\r\nContent-Length: 99\r\n\r\n", .status = 304 },
        .{ .wire = "HTTP/1.1 302 Found\r\nLocation: https://elsewhere/\r\nContent-Length: 0\r\n\r\n", .status = 302 },
        .{ .wire = "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", .head = true },
        .{ .wire = "HTTP/1.1 200 OK\r\n\r\nuntil the end", .body = "until the end", .keep_alive = false },
    }) |case| {
        errdefer std.debug.print("case {s}\n", .{case.wire});
        for (1..case.wire.len + 1) |first| for ([_]usize{ 1, 7, case.wire.len }) |step| {
            const got = try frame(case.wire, first, step, 1024, case.head);
            defer testing.allocator.free(got.body);
            try testing.expectEqual(case.status, got.status);
            try testing.expectEqualStrings(case.body, got.body);
            try testing.expectEqual(case.keep_alive, got.keep_alive);
        };
        // A response cut at any byte is an error, except that a close-delimited body has no end mark.
        const head_end = std.mem.lastIndexOf(u8, case.wire, "\r\n\r\n").? + 4;
        const closes = std.mem.eql(u8, case.body, "until the end");
        for (0..if (closes) head_end else case.wire.len) |cut| {
            try testing.expectError(error.Truncated, frame(case.wire[0..cut], 1, 1, 1024, case.head));
        }
    }
}

test "framing rejects malformed and ambiguous responses" {
    const ok = "HTTP/1.1 200 OK\r\n";
    for ([_][]const u8{
        "HTTP/2 200 OK\r\n\r\n",                              "HTTP/1.1 20 OK\r\n\r\n",                                            "HTTP/1.1 2000 OK\r\n\r\n",
        "HTTP/1.1 099 No\r\n\r\n",                            "junk\r\n\r\n",                                                      "HTTP/1.1 101 Switching\r\n\r\n",
        ok ++ "Content-Length: +1\r\n\r\nx",                  ok ++ "Content-Length: 1_0\r\n\r\n",                                 ok ++ "Content-Length: 1\r\nContent-Length: 2\r\n\r\nx",
        ok ++ "Content-Length: 1\r\n\r\nxy",                  ok ++ "Content-Length : 1\r\n\r\nx",                                 ok ++ "A: b\r\n folded\r\n\r\n",
        ok ++ "no colon\r\n\r\n",                             ok ++ "A: b\nc\r\n\r\n",                                             ok ++ "A: \x00\r\n\r\n",
        ok ++ "Transfer-Encoding: gzip\r\n\r\n",              ok ++ "Transfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\nx",    ok ++ "Transfer-Encoding: chunked\r\n\r\nz\r\n",
        ok ++ "Transfer-Encoding: chunked\r\n\r\n1\r\nabc",   ok ++ "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nextra",            "HTTP/1.1 204 No Content\r\n\r\nbody",
        comptime repeat("HTTP/1.1 100 Continue\r\n\r\n", 17), ok ++ "A: " ++ comptime repeat("a", max_header_bytes) ++ "\r\n\r\n", ok ++ "Transfer-Encoding: chunked\r\n\r\n1;" ++ comptime repeat("a", max_chunk_line_bytes),
    }) |wire| {
        errdefer std.debug.print("case {s}\n", .{wire[0..@min(80, wire.len)]});
        try testing.expectError(error.MalformedResponse, frame(wire, wire.len, 1, 1024, false));
        if (wire.len < 1000) try testing.expectError(error.MalformedResponse, frame(wire, 1, 1, 1024, false));
    }
}

test "the size cap holds while streaming, for every framing" {
    const ok = "HTTP/1.1 200 OK\r\n";
    // Each response is refused before its body has arrived, or is exactly at the cap.
    for ([_][]const u8{
        ok ++ "Content-Length: 11\r\n\r\n",
        ok ++ "Transfer-Encoding: chunked\r\n\r\nb\r\n",
        ok ++ "Transfer-Encoding: chunked\r\n\r\nfffffffffff\r\n",
        ok ++ "Transfer-Encoding: chunked\r\n\r\n6\r\nabcdef\r\n5\r\n",
        ok ++ "Transfer-Encoding: chunked\r\n\r\n" ++ comptime repeat("1\r\na\r\n", 11),
        ok ++ "\r\nabcdefghijk",
    }) |wire| {
        try testing.expectError(error.ResponseTooLarge, frame(wire, wire.len, 1, 10, false));
        try testing.expectError(error.ResponseTooLarge, frame(wire, 1, 1, 10, false));
    }
    for ([_][]const u8{
        ok ++ "Content-Length: 10\r\n\r\nabcdefghij",
        ok ++ "Transfer-Encoding: chunked\r\n\r\n6\r\nabcdef\r\n4\r\nghij\r\n0\r\n\r\n",
        ok ++ "\r\nabcdefghij",
    }) |wire| {
        const got = try frame(wire, 1, 3, 10, false);
        defer testing.allocator.free(got.body);
        try testing.expectEqualStrings("abcdefghij", got.body);
    }
}

test "framing survives random bytes and mutated responses" {
    const seeds = [_][]const u8{
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        "HTTP/1.1 100 C\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;e=1\r\nhe\r\n3\r\nllo\r\n0\r\nT: v\r\n\r\n",
    };
    var prng = std.Random.DefaultPrng.init(0x5f51_4652);
    const random = prng.random();
    var buffer: [160]u8 = undefined;
    for (0..40_000) |_| {
        const seed = seeds[random.uintLessThan(usize, seeds.len)];
        @memcpy(buffer[0..seed.len], seed);
        for (0..random.uintLessThan(usize, 4)) |_| {
            buffer[random.uintLessThan(usize, seed.len)] = if (random.boolean()) random.int(u8) else "\r\n0f:; "[random.uintLessThan(usize, 7)];
        }
        const got = frame(buffer[0..seed.len], 1 + random.uintLessThan(usize, seed.len), 1 + random.uintLessThan(usize, 9), 16, false) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => continue,
        };
        defer testing.allocator.free(got.body);
        try testing.expect(got.body.len <= 16);
    }
}

/// A loopback server that runs `serve(fd, connection number)` for each connection in turn.
const TestServer = struct {
    listener: posix.fd_t,
    port: u16,
    connections: std.atomic.Value(u32) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,
    serve: *const fn (*TestServer, posix.fd_t, u32) void,

    fn start(self: *TestServer, serve: *const fn (*TestServer, posix.fd_t, u32) void) !void {
        const fd: posix.fd_t = @intCast(c.socket(c.AF.INET, c.SOCK.STREAM, 0));
        const address: Address = .ip4(.{ 127, 0, 0, 1 }, 0);
        try testing.expectEqual(0, c.bind(fd, &address.storage.any, address.len));
        try testing.expectEqual(0, c.listen(fd, 64));
        var bound = address;
        try testing.expectEqual(0, c.getsockname(fd, &bound.storage.any, &bound.len));
        self.* = .{ .listener = fd, .port = std.mem.bigToNative(u16, bound.storage.in.port), .serve = serve };
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn run(self: *TestServer) void {
        while (!self.stop.load(.acquire)) {
            if (!readable(self.listener, 20)) continue;
            const fd = c.accept(self.listener, null, null);
            if (fd < 0) continue;
            self.serve(self, fd, self.connections.fetchAdd(1, .acq_rel));
            _ = c.close(fd);
        }
    }

    fn deinit(self: *TestServer) void {
        self.stop.store(true, .release);
        self.thread.join();
        _ = c.close(self.listener);
    }

    fn client(self: *TestServer, io_timeout: u32, total_timeout: u32) !Client {
        var url: [64]u8 = undefined;
        return testClient(try std.fmt.bufPrint(&url, "http://127.0.0.1:{d}/base", .{self.port}), .{ .io = io_timeout, .total = total_timeout });
    }

    fn readable(fd: posix.fd_t, ms: c_int) bool {
        var fds = [1]c.pollfd{.{ .fd = fd, .events = c.POLL.IN, .revents = 0 }};
        return c.poll(&fds, 1, ms) > 0;
    }

    /// Reads one bodiless request head. False when the client has closed or the test ended.
    fn readHead(self: *TestServer, fd: posix.fd_t) bool {
        var buffer: [2048]u8 = undefined;
        var len: usize = 0;
        while (std.mem.indexOf(u8, buffer[0..len], "\r\n\r\n") == null) {
            while (!readable(fd, 20)) if (self.stop.load(.acquire)) return false;
            const n = c.recv(fd, buffer[len..].ptr, buffer.len - len, 0);
            if (n <= 0) return false;
            len += @intCast(n);
        }
        return true;
    }

    fn write(fd: posix.fd_t, bytes: []const u8) void {
        _ = http_client_write(fd, bytes);
    }

    /// Holds the connection open and silent until the client leaves or the test ends.
    fn hold(self: *TestServer, fd: posix.fd_t) void {
        while (!self.stop.load(.acquire)) {
            if (!readable(fd, 20)) continue;
            var sink: [4096]u8 = undefined;
            if (c.recv(fd, &sink, sink.len, 0) <= 0) return;
        }
    }

    const hello = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";

    fn keepAlive(self: *TestServer, fd: posix.fd_t, _: u32) void {
        while (self.readHead(fd)) write(fd, hello);
    }
};

fn http_client_write(fd: posix.fd_t, bytes: []const u8) bool {
    return @import("disk_store.zig").writeAllFd(fd, bytes);
}

fn expectHello(client: *Client, options: Client.Request) !void {
    const response = try client.request(testing.allocator, options);
    defer testing.allocator.free(response.body);
    try testing.expectEqual(200, response.status);
    try testing.expectEqualStrings("hello", response.body);
}

test "idempotent requests share a connection; others always open one" {
    var server: TestServer = undefined;
    try server.start(TestServer.keepAlive);
    defer server.deinit();
    var client = try server.client(2000, 5000);
    defer client.deinit();
    for (0..5) |_| try expectHello(&client, .{ .path = "/x", .idempotent = true });
    try testing.expectEqual(1, server.connections.load(.acquire));
    try testing.expectEqual(1, client.idle.items.len);

    // Expired connections are closed, not reused.
    const old = client.idle.items[0];
    old.idle_since -= idle_expiry_ms;
    try testing.expect(client.takeIdle() == null);
}

test "a non-idempotent request does not touch the pool" {
    const S = struct {
        fn serve(self: *TestServer, fd: posix.fd_t, _: u32) void {
            if (self.readHead(fd)) TestServer.write(fd, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello");
        }
    };
    var server: TestServer = undefined;
    try server.start(S.serve);
    defer server.deinit();
    var client = try server.client(2000, 5000);
    defer client.deinit();
    for (0..3) |_| try expectHello(&client, .{ .method = "POST", .path = "/commit" });
    try testing.expectEqual(3, server.connections.load(.acquire));
    try testing.expectEqual(0, client.idle.items.len); // Connection: close is obeyed.
}

test "a stale pooled connection is retried once on a fresh one, only before any response byte" {
    const S = struct {
        /// Answers the first request on a connection, then drops the second unanswered.
        fn dropSecond(self: *TestServer, fd: posix.fd_t, _: u32) void {
            if (!self.readHead(fd)) return;
            TestServer.write(fd, TestServer.hello);
            _ = self.readHead(fd);
        }
        /// As above, but sends part of the second response.
        fn cutSecond(self: *TestServer, fd: posix.fd_t, _: u32) void {
            if (!self.readHead(fd)) return;
            TestServer.write(fd, TestServer.hello);
            if (self.readHead(fd)) TestServer.write(fd, "HTTP/1.1 2");
        }
        fn dropAll(self: *TestServer, fd: posix.fd_t, _: u32) void {
            _ = self.readHead(fd);
        }
    };
    {
        var server: TestServer = undefined;
        try server.start(S.dropSecond);
        defer server.deinit();
        var client = try server.client(2000, 5000);
        defer client.deinit();
        for (0..4) |_| try expectHello(&client, .{ .path = "/x", .idempotent = true });
        try testing.expectEqual(4, server.connections.load(.acquire));
    }
    {
        var server: TestServer = undefined;
        try server.start(S.cutSecond);
        defer server.deinit();
        var client = try server.client(2000, 5000);
        defer client.deinit();
        try expectHello(&client, .{ .path = "/x", .idempotent = true });
        try testing.expectError(error.Truncated, client.request(testing.allocator, .{ .path = "/x", .idempotent = true }));
        try testing.expectEqual(1, server.connections.load(.acquire));
    }
    {
        var server: TestServer = undefined;
        try server.start(S.dropAll);
        defer server.deinit();
        var client = try server.client(2000, 5000);
        defer client.deinit();
        try testing.expectError(error.Truncated, client.request(testing.allocator, .{ .path = "/x", .idempotent = true }));
        try testing.expectEqual(1, server.connections.load(.acquire)); // A fresh connection is not retried.
    }
}

test "idle timeout, total deadline and cancellation end a request on time" {
    const S = struct {
        fn silent(self: *TestServer, fd: posix.fd_t, _: u32) void {
            self.hold(fd);
        }
        /// Makes progress for ever: only the total deadline can end this.
        fn drip(self: *TestServer, fd: posix.fd_t, _: u32) void {
            if (!self.readHead(fd)) return;
            TestServer.write(fd, "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n");
            while (!TestServer.readable(fd, 10) and !self.stop.load(.acquire)) TestServer.write(fd, "x");
        }
        fn cancelSoon(flag: *std.atomic.Value(bool)) void {
            _ = TestServer.readable(-1, 100);
            flag.store(true, .release);
        }
    };
    const Case = struct { serve: *const fn (*TestServer, posix.fd_t, u32) void, io: u32, total: u32, override: ?u32 = null, cancel: bool = false, expect: Error, min: u64, max: u64 };
    for ([_]Case{
        .{ .serve = S.silent, .io = 200, .total = 10_000, .expect = error.Timeout, .min = 200, .max = 1500 },
        .{ .serve = S.drip, .io = 5000, .total = 400, .expect = error.Timeout, .min = 400, .max = 1500 },
        .{ .serve = S.drip, .io = 5000, .total = 60_000, .override = 300, .expect = error.Timeout, .min = 300, .max = 1500 },
        .{ .serve = S.silent, .io = 10_000, .total = 10_000, .cancel = true, .expect = error.Canceled, .min = 90, .max = 1000 },
        .{ .serve = S.drip, .io = 10_000, .total = 10_000, .cancel = true, .expect = error.Canceled, .min = 90, .max = 1000 },
    }) |case| {
        var server: TestServer = undefined;
        try server.start(case.serve);
        defer server.deinit();
        var client = try server.client(case.io, case.total);
        defer client.deinit();
        var flag: std.atomic.Value(bool) = .init(false);
        const start = nowMs();
        const canceler = if (case.cancel) try std.Thread.spawn(.{}, S.cancelSoon, .{&flag}) else null;
        defer if (canceler) |thread| thread.join();
        try testing.expectError(case.expect, client.request(testing.allocator, .{ .path = "/x", .idempotent = true, .cancel = &flag, .total_timeout_ms = case.override }));
        const took = nowMs() - start;
        try testing.expect(took >= case.min);
        try testing.expect(took < case.max);
        try testing.expectEqual(0, client.idle.items.len);
    }
}

test "a blocked upload times out, and an early answer to one is returned" {
    const S = struct {
        fn neverReads(self: *TestServer, fd: posix.fd_t, _: u32) void {
            _ = fd;
            while (!self.stop.load(.acquire)) _ = TestServer.readable(-1, 10);
        }
        fn refuses(self: *TestServer, fd: posix.fd_t, _: u32) void {
            if (self.readHead(fd)) TestServer.write(fd, "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n");
            _ = c.shutdown(fd, c.SHUT.WR);
            self.hold(fd);
        }
    };
    const body = try testing.allocator.alloc(u8, 32 * 1024 * 1024);
    defer testing.allocator.free(body);
    @memset(body, 'b');
    {
        var server: TestServer = undefined;
        try server.start(S.neverReads);
        defer server.deinit();
        var client = try server.client(300, 5000);
        defer client.deinit();
        try testing.expectError(error.Timeout, client.request(testing.allocator, .{ .method = "PUT", .path = "/x", .body = body }));
    }
    {
        var server: TestServer = undefined;
        try server.start(S.refuses);
        defer server.deinit();
        var client = try server.client(2000, 10_000);
        defer client.deinit();
        const response = try client.request(testing.allocator, .{ .method = "PUT", .path = "/x", .body = body });
        defer testing.allocator.free(response.body);
        try testing.expectEqual(413, response.status);
    }
}

test "connect failures are told apart" {
    var refused = try testClient("http://127.0.0.1:1", .{});
    defer refused.deinit();
    try testing.expectError(error.ConnectFailed, refused.request(testing.allocator, .{ .path = "/x" }));

    // No resolver may answer for ".invalid" (RFC 6761).
    var unknown = try testClient("http://sfs-test.invalid", .{ .connect = 8000, .total = 10_000 });
    defer unknown.deinit();
    const result = unknown.request(testing.allocator, .{ .path = "/x" });
    try testing.expect(result == error.DnsFailed or result == error.ConnectTimeout);
}

// Certificates for policy tests, assembled by hand: enough DER to parse, with no real signature.
const TestDer = struct {
    arena: Allocator,

    fn element(self: TestDer, tag: u8, parts: []const []const u8) ![]const u8 {
        const value = try std.mem.concat(self.arena, u8, parts);
        const header = [_]u8{ tag, 0x82, @intCast(value.len >> 8), @truncate(value.len) };
        return std.mem.concat(self.arena, u8, &.{ &header, value });
    }

    fn seq(self: TestDer, parts: []const []const u8) ![]const u8 {
        return self.element(0x30, parts);
    }

    fn name(self: TestDer, text: []const u8) ![]const u8 {
        return self.seq(&.{try self.element(0x31, &.{try self.seq(&.{ "\x06\x03\x55\x04\x03", try self.element(0x0c, &.{text}) })})});
    }

    fn extension(self: TestDer, id: u8, critical: bool, value: []const u8) ![]const u8 {
        return self.seq(&.{ &.{ 0x06, 3, 0x55, 0x1d, id }, if (critical) "\x01\x01\xff" else "", try self.element(0x04, &.{value}) });
    }

    const Options = struct { subject: []const u8, issuer: []const u8, extensions: []const []const u8, not_after: []const u8 = "491231235959Z", sha1: bool = false };

    fn certificate(self: TestDer, options: Options) ![]const u8 {
        const algorithm = if (options.sha1)
            "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05\x05\x00"
        else
            "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
        const key = "\x30\x19\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x02\x00\x04";
        const tbs = try self.seq(&.{
            "\xa0\x03\x02\x01\x02",                                                     "\x02\x01\x01",
            algorithm,                                                                  try self.name(options.issuer),
            try self.seq(&.{ "\x17\x0d200101000000Z", "\x17\x0d", options.not_after }), try self.name(options.subject),
            key,                                                                        try self.element(0xa3, &.{try self.seq(options.extensions)}),
        });
        return self.seq(&.{ tbs, algorithm, "\x03\x03\x00\x01\x02" });
    }

    fn trust(self: TestDer, bundle: *Certificate.Bundle, der: []const u8) !void {
        const start: u32 = @intCast(bundle.bytes.items.len);
        try bundle.bytes.appendSlice(self.arena, der);
        try bundle.parseCert(self.arena, start, 1_700_000_000);
    }
};

test "only a CA certificate may issue, within its path length and key usage" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const d: TestDer = .{ .arena = arena_state.allocator() };
    const now = 1_702_000_000; // After "old root" expired, though it was valid when loaded.

    const names = try d.extension(17, false, try d.seq(&.{"\x82\x03hub"}));
    const ca = try d.extension(19, true, "\x30\x03\x01\x01\xff");
    const ca_len0 = try d.extension(19, true, "\x30\x06\x01\x01\xff\x02\x01\x00");
    const signs = try d.extension(15, true, "\x03\x02\x01\x06");
    const no_sign = try d.extension(15, true, "\x03\x02\x07\x80");
    const constraints = try d.extension(30, false, "\x30\x00");
    const unknown_critical = try d.extension(99, true, "\x30\x00");
    const unknown = try d.extension(99, false, "\x30\x00");
    const client_only = try d.extension(37, false, "\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02");
    const server_use = try d.extension(37, false, "\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01");

    var bundle: Certificate.Bundle = .empty;
    try d.trust(&bundle, try d.certificate(.{ .subject = "root", .issuer = "root", .extensions = &.{ ca, signs } }));
    try d.trust(&bundle, try d.certificate(.{ .subject = "short root", .issuer = "short root", .extensions = &.{ca_len0} }));
    try d.trust(&bundle, try d.certificate(.{ .subject = "installed leaf", .issuer = "x", .extensions = &.{names} }));
    try d.trust(&bundle, try d.certificate(.{ .subject = "old root", .issuer = "old root", .extensions = &.{ca}, .not_after = "231201000000Z" }));
    const pinned = try d.certificate(.{ .subject = "pinned", .issuer = "pinned", .extensions = &.{names} });
    try d.trust(&bundle, pinned);

    const Cert = TestDer.Options;
    const leaf: Cert = .{ .subject = "hub", .issuer = "mid", .extensions = &.{ names, server_use, unknown } };
    const mid: Cert = .{ .subject = "mid", .issuer = "root", .extensions = &.{ ca, signs, server_use } };
    const Case = struct { chain: []const Cert, ok: bool = false };
    for ([_]Case{
        .{ .chain = &.{ leaf, mid }, .ok = true },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "root", .extensions = &.{names} }}, .ok = true },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "short root", .extensions = &.{names} }}, .ok = true },
        // The attack std allows: an ordinary certificate, itself valid, signs one for the hub.
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "root", .extensions = &.{names} } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "root", .extensions = &.{ ca, no_sign } } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "root", .extensions = &.{ ca, client_only } } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "root", .extensions = &.{ ca, constraints } } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "root", .extensions = &.{ ca, unknown_critical } } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "root", .extensions = &.{ca}, .sha1 = true } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "root", .extensions = &.{ ca, ca } } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "short root", .extensions = &.{ca} } } },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "upper", .extensions = &.{ca_len0} }, .{ .subject = "upper", .issuer = "root", .extensions = &.{ca} } }, .ok = true },
        .{ .chain = &.{ leaf, .{ .subject = "mid", .issuer = "upper", .extensions = &.{ca} }, .{ .subject = "upper", .issuer = "root", .extensions = &.{ca_len0} } } },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "installed leaf", .extensions = &.{names} }} },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "old root", .extensions = &.{names} }} },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "root", .extensions = &.{ names, client_only } }} },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "root", .extensions = &.{server_use} }} },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "nobody", .extensions = &.{names} }} },
        .{ .chain = &.{.{ .subject = "hub", .issuer = "pinned", .extensions = &.{names} }} },
        .{ .chain = &.{} },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var chain: [4][]const u8 = undefined;
        for (case.chain, 0..) |options, j| chain[j] = try d.certificate(options);
        const result = checkChain(chain[0..case.chain.len], &bundle, now);
        if (case.ok) _ = try result else try testing.expectError(error.TlsCertificate, result);
    }
    _ = try checkChain(&.{pinned}, &bundle, now);
}

test "certificates that pass the reader cannot take std out of bounds" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const d: TestDer = .{ .arena = arena_state.allocator() };
    const good = try d.certificate(.{ .subject = "hub", .issuer = "root", .extensions = &.{
        try d.extension(17, false, try d.seq(&.{ "\x82\x03hub", "\x87\x04\x7f\x00\x00\x01" })),
        try d.extension(19, true, "\x30\x06\x01\x01\xff\x02\x01\x00"),
    } });
    _ = try CertificateFacts.read(good);
    for (0..good.len) |len| try testing.expectError(error.BadDer, CertificateFacts.read(good[0..len]));

    var prng = std.Random.DefaultPrng.init(0x5f51_4445);
    const random = prng.random();
    var passed: usize = 0;
    for (0..40_000) |_| {
        // An exact-size allocation, so that a read past the end is caught.
        const bytes = try testing.allocator.dupe(u8, good);
        defer testing.allocator.free(bytes);
        for (0..1 + random.uintLessThan(usize, 3)) |_| {
            const at = random.uintLessThan(usize, bytes.len);
            bytes[at] = if (random.boolean()) random.int(u8) else bytes[at] +% 1;
        }
        _ = CertificateFacts.read(bytes) catch continue;
        passed += 1;
        const parsed = Certificate.parse(.{ .buffer = bytes, .index = 0 }) catch continue;
        parsed.verifyHostName("hub") catch {};
        parsed.verify(parsed, 1_700_000_000) catch {};
    }
    try testing.expect(passed > 2_000);
}
