//! The daemon's half of the Smithers FS protocol (`docs/fs-protocol.md` in the Hub's repository):
//! the catalog, uploads and pushes. Contents come down through Git itself (`Project.fetchCloud`).
//!
//! Every request here may be repeated unchanged, so a lost reply is answered by asking again.

const std = @import("std");
const hub_http = @import("../hub_http.zig");
const tree = @import("tree.zig");
const Oid = tree.Oid;

pub const Error = error{ Offline, Denied, NotSupported, OutOfMemory, Refused };

/// What the Hub said when it refused, in words a person can be shown.
pub const Refusal = struct {
    code: [40]u8 = @splat(0),
    message: [300]u8 = @splat(0),
    /// Where the branch is now, for `head_moved`.
    current: ?Oid = null,

    pub fn is(self: *const Refusal, code: []const u8) bool {
        return std.mem.eql(u8, std.mem.sliceTo(&self.code, 0), code);
    }
    pub fn text(self: *const Refusal) []const u8 {
        return std.mem.sliceTo(&self.message, 0);
    }
    fn set(comptime n: usize, out: *[n]u8, s: []const u8) void {
        out.* = @splat(0);
        const k = @min(s.len, n - 1);
        for (out[0..k], s[0..k]) |*o, ch| o.* = if (ch < 0x20 or ch == 0x7f) ' ' else ch;
        // Never end inside a character.
        while (!std.unicode.utf8ValidateSlice(std.mem.sliceTo(out, 0))) {
            const len = std.mem.indexOfScalar(u8, out, 0).?;
            out[len - 1] = 0;
        }
    }
};

/// Read from the Hub, never assumed. The defaults are the smallest any Hub has published.
pub const Limits = struct {
    packBytes: u64 = 16 << 20,
    packObjects: u64 = 10_000,
    objectBytes: u64 = 16 << 20,
    packInflatedBytes: u64 = 24 << 20,
    /// Zero when the Hub takes no file larger than `objectBytes`.
    fileBytes: u64 = 0,
    partBytes: u64 = 0,
    missingOids: u64 = 10_000,
    pushCommits: u64 = 5_000,

    pub fn largestFile(self: Limits) u64 {
        return @max(self.fileBytes, @min(self.objectBytes, self.packBytes -| 1024));
    }
};

pub const Project = struct { project: []const u8, defaultBranch: []const u8 = "main", format: []const u8 = "git", revision: ?u64 = null, role: []const u8 = "" };
pub const Branch = struct { name: []const u8, head: []const u8 };
pub const Branches = struct { revision: u64 = 0, reset: bool = false, deleted: []const []const u8 = &.{}, branches: []const Branch = &.{}, next: ?[]const u8 = null };
const Projects = struct { projects: []const Project = &.{}, next: ?[]const u8 = null };

pub const Hub = struct {
    gpa: std.mem.Allocator,
    client: hub_http.Client,
    token: []const u8,
    limits: Limits = .{},
    /// Set when the daemon stops, so that no request holds it up.
    cancel: *const std.atomic.Value(bool),

    pub fn init(gpa: std.mem.Allocator, url: []const u8, token: []const u8, cancel: *const std.atomic.Value(bool)) !Hub {
        const own = try gpa.dupe(u8, token);
        errdefer gpa.free(own);
        return .{ .gpa = gpa, .client = try hub_http.Client.init(gpa, .{ .endpoint_url = url, .ca_file = if (std.c.getenv("SFS_CA_FILE")) |p| std.mem.sliceTo(p, 0) else null }), .token = own, .cancel = cancel };
    }

    pub fn deinit(self: *Hub) void {
        std.crypto.secureZero(u8, @constCast(self.token));
        self.gpa.free(self.token);
        self.client.deinit();
    }

    /// A token may be sent to this Hub: the connection is encrypted, or never leaves the machine.
    pub fn private(self: *const Hub) bool {
        return self.client.endpoint.secure or self.client.endpoint.isLoopback();
    }

    const Call = struct { method: []const u8 = "GET", body: []const u8 = "", kind: ?[]const u8 = null, open: bool = false };

    /// The body of a successful reply. The caller owns it.
    fn call(self: *Hub, path: []const u8, o: Call, no: *Refusal) Error![]u8 {
        no.* = .{};
        const r = self.client.request(self.gpa, .{
            .method = o.method,
            .path = path,
            .auth = if (o.open) .none else .{ .bearer = self.token },
            .content_type = o.kind orelse if (o.body.len > 0) "application/json" else null,
            .body = o.body,
            .idempotent = true,
            .cancel = self.cancel,
        }) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.PlaintextBearer => {
                Refusal.set(40, &no.code, "plaintext");
                Refusal.set(300, &no.message, "The Hub's address is not encrypted, so the sign-in was not sent.");
                return error.Refused;
            },
            else => return error.Offline,
        };
        if (r.status >= 200 and r.status < 300) return r.body;
        defer self.gpa.free(r.body);
        const Body = struct { @"error": []const u8 = "", code: []const u8 = "", details: struct { current: ?[]const u8 = null } = .{} };
        if (std.json.parseFromSlice(Body, self.gpa, r.body, .{ .ignore_unknown_fields = true })) |p| {
            defer p.deinit();
            Refusal.set(40, &no.code, p.value.code);
            // A Hub may quote what it was sent. The sign-in is never repeated to a person.
            const quotes = std.mem.indexOf(u8, p.value.@"error", self.token) != null or std.mem.indexOf(u8, p.value.@"error", "sh1.") != null;
            Refusal.set(300, &no.message, if (quotes) "The Hub refused." else p.value.@"error");
            if (p.value.details.current) |h| no.current = tree.parseOid(h);
        } else |_| {}
        if (r.status == 401) return error.Denied;
        if (r.status == 426) return error.NotSupported;
        if (r.status == 429 or r.status >= 500) return error.Offline;
        return error.Refused;
    }

    fn json(self: *Hub, comptime T: type, a: std.mem.Allocator, path: []const u8, o: Call, no: *Refusal) Error!T {
        const body = try self.call(path, o, no);
        defer self.gpa.free(body);
        return std.json.parseFromSliceLeaky(T, a, body, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |e| if (e == error.OutOfMemory) error.OutOfMemory else error.NotSupported;
    }

    /// Ask what this Hub is. `NotSupported` when it does not keep branches as folders.
    pub fn hello(self: *Hub) Error!void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const Hello = struct { protocol: u32 = 0, limits: Limits = .{} };
        var no = Refusal{};
        const h = self.json(Hello, arena.allocator(), "/v1/fs", .{ .open = true }, &no) catch |e| return if (e == error.Offline or e == error.OutOfMemory) e else error.NotSupported;
        if (h.protocol != 1) return error.NotSupported;
        self.limits = h.limits;
        if (h.limits.partBytes == 0) self.limits.fileBytes = 0; // no way to send one
    }

    pub fn projects(self: *Hub, a: std.mem.Allocator, no: *Refusal) Error![]Project {
        var out: std.ArrayListUnmanaged(Project) = .empty;
        var after: ?[]const u8 = null;
        while (true) {
            const page = try self.json(Projects, a, if (after) |x| try std.fmt.allocPrint(a, "/v1/fs/projects?after={s}", .{try escape(a, x)}) else "/v1/fs/projects", .{}, no);
            for (page.projects) |p| if (std.mem.eql(u8, p.format, "git")) try out.append(a, p);
            after = page.next orelse return out.items;
        }
    }

    pub fn createProject(self: *Hub, id: []const u8, default_branch: []const u8, no: *Refusal) Error!void {
        const body = try std.json.Stringify.valueAlloc(self.gpa, .{ .project = id, .visibility = "private", .defaultBranch = default_branch, .requestId = id }, .{});
        defer self.gpa.free(body);
        self.gpa.free(try self.call("/v1/fs/projects", .{ .method = "POST", .body = body }, no));
    }

    /// Branches changed after `since`, over all pages. The revision is the first page's, so a change
    /// made meanwhile is reported again rather than missed.
    pub fn branches(self: *Hub, a: std.mem.Allocator, project: []const u8, since: u64, no: *Refusal) Error!Branches {
        var out = Branches{};
        var all: std.ArrayListUnmanaged(Branch) = .empty;
        var gone: std.ArrayListUnmanaged([]const u8) = .empty;
        var after: ?[]const u8 = null;
        while (true) {
            var path: std.ArrayListUnmanaged(u8) = .empty;
            try path.print(a, "/v1/fs/projects/{s}/branches?since={d}", .{ project, since });
            if (after) |x| try path.print(a, "&after={s}", .{try escape(a, x)});
            const page = try self.json(Branches, a, path.items, .{}, no);
            if (after == null) {
                out.revision = page.revision;
                out.reset = page.reset;
            }
            try all.appendSlice(a, page.branches);
            try gone.appendSlice(a, page.deleted);
            after = page.next orelse break;
        }
        out.branches = all.items;
        out.deleted = gone.items;
        return out;
    }

    /// Which of these the Hub does not have, as lower-case IDs.
    pub fn missing(self: *Hub, a: std.mem.Allocator, project: []const u8, oids: []const []const u8, no: *Refusal) Error![]const []const u8 {
        const Missing = struct { missing: []const []const u8 = &.{} };
        const path = try std.fmt.allocPrint(a, "/v1/fs/projects/{s}/objects/missing", .{project});
        return (try self.json(Missing, a, path, .{ .method = "POST", .body = try std.json.Stringify.valueAlloc(a, .{ .oids = oids }, .{}) }, no)).missing;
    }

    pub fn uploadPack(self: *Hub, project: []const u8, pack: []const u8, no: *Refusal) Error!void {
        var pb: [300]u8 = undefined;
        const path = std.fmt.bufPrint(&pb, "/v1/fs/projects/{s}/packs", .{project}) catch return error.Refused;
        self.gpa.free(try self.call(path, .{ .method = "POST", .body = pack, .kind = "application/x-git-packed-objects" }, no));
    }

    /// Whether the Hub's project holds the same history as the one that starts at `roots`. A project
    /// with nothing in it does.
    pub fn sameHistory(self: *Hub, a: std.mem.Allocator, project: []const u8, roots: []const []const u8, no: *Refusal) Error!bool {
        if ((try self.branches(a, project, 0, no)).branches.len == 0) return true;
        return (try self.missing(a, project, roots, no)).len < roots.len;
    }

    /// Send one file too large for a pack: its zlib stream in pieces, then what they add up to.
    pub fn uploadLarge(self: *Hub, project: []const u8, oid: Oid, size: u64, zlib: []const u8, no: *Refusal) Error!void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const Part = struct { part: []const u8 };
        const path = try std.fmt.allocPrint(a, "/v1/fs/projects/{s}/parts", .{project});
        var parts: std.ArrayListUnmanaged([]const u8) = .empty;
        var rest = zlib;
        while (rest.len > 0) {
            const n: usize = @intCast(@min(rest.len, self.limits.partBytes));
            const got = try self.json(Part, a, path, .{ .method = "POST", .body = rest[0..n], .kind = "application/octet-stream" }, no);
            try parts.append(a, got.part);
            rest = rest[n..];
        }
        const body = try std.json.Stringify.valueAlloc(a, .{ .oid = @as([]const u8, &tree.oidHex(oid)), .size = size, .parts = parts.items }, .{});
        self.gpa.free(try self.call(try std.fmt.allocPrint(a, "/v1/fs/projects/{s}/files", .{project}), .{ .method = "POST", .body = body }, no));
    }

    /// Move a cloud branch from an exact old commit. Success means the commit is saved.
    pub fn push(self: *Hub, project: []const u8, branch: []const u8, expected: ?Oid, head: Oid, force: bool, no: *Refusal) Error!void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const old: ?[40]u8 = if (expected) |o| tree.oidHex(o) else null;
        const body = try std.json.Stringify.valueAlloc(a, .{ .expectedHead = if (old) |*o| @as(?[]const u8, o) else null, .head = @as([]const u8, &tree.oidHex(head)), .force = force }, .{});
        const path = try std.fmt.allocPrint(a, "/v1/fs/projects/{s}/branches/{s}/push", .{ project, try escape(a, branch) });
        self.gpa.free(try self.call(path, .{ .method = "POST", .body = body }, no));
    }

    pub fn escape(a: std.mem.Allocator, s: []const u8) error{OutOfMemory}![]const u8 {
        var out: std.ArrayListUnmanaged(u8) = .empty;
        for (s) |ch| switch (ch) {
            'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => try out.append(a, ch),
            else => try out.print(a, "%{X:0>2}", .{ch}),
        };
        return out.items;
    }
};

/// The account a token signs in as, which is the one whose projects it may create. The Hub checks
/// the token; this only reads the name in it.
pub fn accountOf(gpa: std.mem.Allocator, token: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, token, "sh1.")) return null;
    const body = std.mem.sliceTo(token[4..], '.');
    const dec = std.base64.url_safe_no_pad.Decoder;
    const n = dec.calcSizeForSlice(body) catch return null;
    const buf = gpa.alloc(u8, n) catch return null;
    defer gpa.free(buf);
    dec.decode(buf, body) catch return null;
    const Payload = struct { actor: []const u8 };
    const p = std.json.parseFromSlice(Payload, gpa, buf, .{ .ignore_unknown_fields = true }) catch return null;
    defer p.deinit();
    if (!validHalf(p.value.actor)) return null;
    return gpa.dupe(u8, p.value.actor) catch null;
}

/// One half of a project ID.
pub fn validHalf(s: []const u8) bool {
    if (s.len == 0 or s.len > 128 or std.mem.eql(u8, s, ".") or std.mem.eql(u8, s, "..")) return false;
    for (s) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != '_' and ch != '-') return false;
    return true;
}

test "the account comes from the token, and branch names become one path segment" {
    const gpa = std.testing.allocator;
    const a = accountOf(gpa, "sh1.eyJhY3RvciI6ImFkYSIsImlhdE1zIjoxfQ.sig").?;
    defer gpa.free(a);
    try std.testing.expectEqualStrings("ada", a);
    for ([_][]const u8{ "", "ghp_x", "sh1.", "sh1.!!.x", "sh1.eyJhY3RvciI6Ii4uIn0.x" }) |t| try std.testing.expectEqual(@as(?[]const u8, null), accountOf(gpa, t));
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try std.testing.expectEqualStrings("feat%2Fx%C3%BC", try Hub.escape(arena.allocator(), "feat/xü"));
}

test "a refusal keeps the Hub's words, bounded and printable" {
    var r = Refusal{};
    Refusal.set(300, &r.message, "moved\x1b[2J");
    try std.testing.expectEqualStrings("moved [2J", r.text());
    var long: [401]u8 = undefined;
    for (&long, 0..) |*ch, i| ch.* = if (i == 0) 'a' else "ü"[(i - 1) % 2];
    Refusal.set(300, &r.message, &long);
    try std.testing.expect(std.unicode.utf8ValidateSlice(r.text()));
}
