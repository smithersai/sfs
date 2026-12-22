//! Git trees as the daemon sees them: one immutable directory listing per tree object ID, decoded
//! from the Hub's `SFS1` version 2 listing (docs/fs-protocol.md section 4) and checked against the
//! Git object ID it claims to be. A listing that does not hash to its ID is refused, so a wrong or
//! hostile server cannot add, hide or repoint a name. Sizes are not covered by Git's hash; they are
//! checked when the contents arrive.

const std = @import("std");

pub const Oid = [20]u8;
pub const zero_oid: Oid = @splat(0);
pub const Kind = enum(u8) { file = 1, dir = 2, symlink = 3, submodule = 4 };

pub const Entry = struct {
    name: []const u8,
    kind: Kind,
    mode: u32,
    size: u64,
    oid: Oid,
};

pub const ListingError = error{ Malformed, WrongTree, OutOfMemory };

pub fn parseOid(hex: []const u8) ?Oid {
    if (hex.len != 40) return null;
    var out: Oid = undefined;
    for (hex) |ch| switch (ch) {
        '0'...'9', 'a'...'f' => {},
        else => return null,
    };
    _ = std.fmt.hexToBytes(&out, hex) catch return null;
    return out;
}

pub fn oidHex(oid: Oid) [40]u8 {
    return std.fmt.bytesToHex(oid, .lower);
}

pub fn hashObject(kind: []const u8, bytes: []const u8) Oid {
    var h = std.crypto.hash.Sha1.init(.{});
    var buf: [40]u8 = undefined;
    h.update(std.fmt.bufPrint(&buf, "{s} {d}\x00", .{ kind, bytes.len }) catch unreachable);
    h.update(bytes);
    return h.finalResult();
}

/// The order `readdir` returns names in. It depends on the name alone, so a listing can resume after
/// any set of names came or went.
pub fn nameCookie(name: []const u8) u64 {
    return (std.hash.Wyhash.hash(0x5f5, name) & 0x3fff_ffff_ffff_ffff) | 16;
}

const FoldContext = struct {
    entries: []const Entry,
    pub fn hash(_: FoldContext, k: u32) u64 {
        _ = k;
        unreachable;
    }
    pub fn eql(_: FoldContext, a: u32, b: u32) bool {
        return a == b;
    }
};

fn foldHash(name: []const u8) u64 {
    if (name.len <= 256) {
        var buf: [256]u8 = undefined;
        return std.hash.Wyhash.hash(0, std.ascii.lowerString(buf[0..name.len], name));
    }
    var h = std.hash.Wyhash.init(0);
    var buf: [64]u8 = undefined;
    var rest = name;
    while (rest.len > 0) {
        const n = @min(rest.len, buf.len);
        h.update(std.ascii.lowerString(&buf, rest[0..n]));
        rest = rest[n..];
    }
    return h.final();
}

const FoldLookup = struct {
    entries: []const Entry,
    pub fn hash(_: FoldLookup, k: []const u8) u64 {
        return foldHash(k);
    }
    pub fn eql(self: FoldLookup, k: []const u8, i: u32) bool {
        return std.ascii.eqlIgnoreCase(k, self.entries[i].name);
    }
};

pub const Tree = struct {
    arena: std.heap.ArenaAllocator,
    oid: Oid,
    /// In `gitOrder`.
    entries: []Entry,
    index: std.HashMapUnmanaged(u32, void, FoldContext, 80) = .{},
    case_collision: bool = false,

    pub fn deinit(self: *Tree, gpa: std.mem.Allocator) void {
        self.arena.deinit();
        gpa.destroy(self);
    }

    pub fn get(self: *const Tree, name: []const u8, fold_case: bool) ?*const Entry {
        const i = self.index.getKeyAdapted(name, FoldLookup{ .entries = self.entries }) orelse return null;
        const e = &self.entries[i];
        if (std.mem.eql(u8, e.name, name)) return e;
        if (self.case_collision) for (self.entries) |*o| if (std.mem.eql(u8, o.name, name)) return o;
        return if (fold_case) e else null;
    }

    pub fn create(gpa: std.mem.Allocator, oid: Oid, entries: []const Entry) error{OutOfMemory}!*Tree {
        const self = try gpa.create(Tree);
        errdefer gpa.destroy(self);
        self.* = .{ .arena = std.heap.ArenaAllocator.init(gpa), .oid = oid, .entries = &.{} };
        errdefer self.arena.deinit();
        const a = self.arena.allocator();
        self.entries = try a.dupe(Entry, entries);
        var names: usize = 0;
        var sorted = true;
        for (entries, 0..) |e, idx| {
            names += e.name.len;
            if (idx > 0 and sorted and !gitOrder({}, entries[idx - 1], e)) sorted = false;
        }
        var pool = try a.alloc(u8, names);
        for (self.entries) |*e| {
            @memcpy(pool[0..e.name.len], e.name);
            e.name = pool[0..e.name.len];
            pool = pool[e.name.len..];
        }
        if (!sorted) std.mem.sort(Entry, self.entries, {}, gitOrder);
        try self.index.ensureTotalCapacityContext(a, @intCast(entries.len), .{ .entries = self.entries });
        const look = FoldLookup{ .entries = self.entries };
        for (self.entries, 0..) |e, i| {
            const gop = self.index.getOrPutAssumeCapacityAdapted(e.name, look);
            if (gop.found_existing) self.case_collision = true else gop.key_ptr.* = @intCast(i);
        }
        return self;
    }
};

pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > 255) return false;
    if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    if (std.ascii.eqlIgnoreCase(name, ".git")) return false;
    return std.mem.indexOfAny(u8, name, "/\x00") == null and std.unicode.utf8ValidateSlice(name);
}

pub fn gitOrder(_: void, a: Entry, b: Entry) bool {
    const n = @min(a.name.len, b.name.len);
    switch (std.mem.order(u8, a.name[0..n], b.name[0..n])) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    const ca: u8 = if (a.name.len > n) a.name[n] else if (a.kind == .dir) '/' else 0;
    const cb: u8 = if (b.name.len > n) b.name[n] else if (b.kind == .dir) '/' else 0;
    return ca < cb;
}

/// The exact bytes of the Git tree object holding `entries`, which it sorts into Git's order.
pub fn encodeTree(gpa: std.mem.Allocator, entries: []Entry) error{OutOfMemory}![]u8 {
    std.mem.sort(Entry, entries, {}, gitOrder);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(gpa);
    for (entries) |e| {
        var buf: [16]u8 = undefined;
        try out.appendSlice(gpa, std.fmt.bufPrint(&buf, "{o} ", .{e.mode}) catch unreachable);
        try out.appendSlice(gpa, e.name);
        try out.append(gpa, 0);
        try out.appendSlice(gpa, &e.oid);
    }
    return out.toOwnedSlice(gpa);
}

/// Receives every directory of a verified listing.
pub const Sink = struct {
    ctx: *anyopaque,
    /// `entries` are borrowed for the call. `bytes` is the Git tree object.
    treeFn: *const fn (ctx: *anyopaque, oid: Oid, entries: []const Entry, bytes: []const u8) error{OutOfMemory}!void,
};

/// Decodes listings of one directory (`depth=1`) or of everything below it (`depth=all`), possibly
/// split over several pages, and hands each directory to a sink once its Git hash is confirmed.
pub const Decoder = struct {
    gpa: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    deep: bool,
    stack: std.ArrayListUnmanaged(Level) = .empty,
    last_path: []const u8 = "",
    done: bool = false,
    sink: Sink,

    const Level = struct { path: []const u8, oid: Oid, entries: std.ArrayListUnmanaged(Entry) };

    pub fn init(gpa: std.mem.Allocator, root: Oid, deep: bool, sink: Sink) error{OutOfMemory}!Decoder {
        var self = Decoder{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa), .deep = deep, .sink = sink };
        try self.stack.append(gpa, .{ .path = "", .oid = root, .entries = .empty });
        return self;
    }

    pub fn deinit(self: *Decoder) void {
        for (self.stack.items) |*l| l.entries.deinit(self.gpa);
        self.stack.deinit(self.gpa);
        self.arena.deinit();
    }

    /// Path to pass as `after` for the next page, or null when the listing is complete.
    pub fn next(self: *const Decoder) ?[]const u8 {
        return if (self.done) null else self.last_path;
    }

    pub fn page(self: *Decoder, bytes: []const u8) ListingError!void {
        if (self.done or bytes.len < 16 or !std.mem.eql(u8, bytes[0..4], "SFS1")) return error.Malformed;
        if (std.mem.readInt(u32, bytes[4..8], .little) != 2) return error.Malformed;
        const count = std.mem.readInt(u32, bytes[8..12], .little);
        const flags = std.mem.readInt(u32, bytes[12..16], .little);
        if (flags & ~@as(u32, 1) != 0) return error.Malformed;
        if (flags & 1 != 0 and count == 0) return error.Malformed; // a page that never advances
        const a = self.arena.allocator();
        var off: usize = 16;
        for (0..count) |_| {
            if (bytes.len - off < 67) return error.Malformed;
            const kind: Kind = switch (bytes[off]) {
                1 => .file,
                2 => .dir,
                3 => .symlink,
                4 => .submodule,
                else => return error.Malformed,
            };
            const mode = std.mem.readInt(u32, bytes[off + 1 ..][0..4], .little);
            const mode_ok = switch (kind) {
                .file => mode & 0o170000 == 0o100000 and mode & ~@as(u32, 0o170777) == 0,
                .dir => mode == 0o040000,
                .symlink => mode == 0o120000,
                .submodule => mode == 0o160000,
            };
            if (!mode_ok) return error.Malformed;
            const size = std.mem.readInt(u64, bytes[off + 5 ..][0..8], .little);
            if (size > 0 and kind != .file and kind != .symlink) return error.Malformed;
            const oid: Oid = bytes[off + 13 ..][0..20].*;
            const plen = std.mem.readInt(u16, bytes[off + 65 ..][0..2], .little);
            off += 67;
            if (bytes.len - off < plen) return error.Malformed;
            const path = try a.dupe(u8, bytes[off .. off + plen]);
            off += plen;

            const slash = std.mem.lastIndexOfScalar(u8, path, '/');
            const parent = if (slash) |s| path[0..s] else "";
            const name = if (slash) |s| path[s + 1 ..] else path;
            if (!validName(name)) return error.Malformed;
            // Depth-first order: anything above the current directory is finished.
            while (!std.mem.eql(u8, self.stack.items[self.stack.items.len - 1].path, parent)) {
                if (self.stack.items.len == 1) return error.Malformed;
                try self.finishTop();
            }
            const top = &self.stack.items[self.stack.items.len - 1];
            const entry = Entry{ .name = name, .kind = kind, .mode = mode, .size = size, .oid = oid };
            if (top.entries.items.len > 0 and !gitOrder({}, top.entries.items[top.entries.items.len - 1], entry)) return error.Malformed;
            try top.entries.append(self.gpa, entry);
            self.last_path = path;
            if (kind == .dir and self.deep) try self.stack.append(self.gpa, .{ .path = path, .oid = oid, .entries = .empty });
        }
        if (off != bytes.len) return error.Malformed;
        if (flags & 1 == 0) {
            while (self.stack.items.len > 0) try self.finishTop();
            self.done = true;
        }
    }

    fn finishTop(self: *Decoder) ListingError!void {
        const top = &self.stack.items[self.stack.items.len - 1];
        const object = try encodeTree(self.gpa, top.entries.items);
        defer self.gpa.free(object);
        if (!std.mem.eql(u8, &hashObject("tree", object), &top.oid)) return error.WrongTree;
        try self.sink.treeFn(self.sink.ctx, top.oid, top.entries.items, object);
        top.entries.deinit(self.gpa);
        self.stack.items.len -= 1;
    }
};

pub const Writer = struct {
    /// Encode one listing page. Paths must already be in Git's depth-first order.
    pub fn header(out: *std.ArrayListUnmanaged(u8), gpa: std.mem.Allocator, count: u32, more: bool) !void {
        try out.appendSlice(gpa, "SFS1");
        for ([_]u32{ 2, count, @intFromBool(more) }) |v| {
            var b: [4]u8 = undefined;
            std.mem.writeInt(u32, &b, v, .little);
            try out.appendSlice(gpa, &b);
        }
    }
    pub fn entry(out: *std.ArrayListUnmanaged(u8), gpa: std.mem.Allocator, path: []const u8, e: Entry) !void {
        var fixed: [67]u8 = @splat(0);
        fixed[0] = @backingInt(e.kind);
        std.mem.writeInt(u32, fixed[1..5], e.mode, .little);
        std.mem.writeInt(u64, fixed[5..13], e.size, .little);
        fixed[13..33].* = e.oid;
        std.mem.writeInt(u16, fixed[65..67], @intCast(path.len), .little);
        try out.appendSlice(gpa, &fixed);
        try out.appendSlice(gpa, path);
    }
};

const TestSink = struct {
    gpa: std.mem.Allocator,
    trees: std.AutoHashMapUnmanaged(Oid, *Tree) = .{},
    fn sink(self: *TestSink) Sink {
        return .{ .ctx = self, .treeFn = add };
    }
    fn add(ctx: *anyopaque, oid: Oid, entries: []const Entry, _: []const u8) error{OutOfMemory}!void {
        const self: *TestSink = @ptrCast(@alignCast(ctx));
        const t = try Tree.create(self.gpa, oid, entries);
        const gop = try self.trees.getOrPut(self.gpa, oid);
        if (gop.found_existing) t.deinit(self.gpa) else gop.value_ptr.* = t;
    }
    fn deinit(self: *TestSink) void {
        var it = self.trees.valueIterator();
        while (it.next()) |t| t.*.deinit(self.gpa);
        self.trees.deinit(self.gpa);
    }
};

fn sample(gpa: std.mem.Allocator, split: ?usize) !struct { root: Oid, pages: [2]std.ArrayListUnmanaged(u8) } {
    const blob = hashObject("blob", "hi\n");
    var inner = [_]Entry{.{ .name = "x", .kind = .file, .mode = 0o100755, .size = 3, .oid = blob }};
    const inner_obj = try encodeTree(gpa, &inner);
    defer gpa.free(inner_obj);
    const sub = hashObject("tree", inner_obj);
    // "a.b" < "a/" < "a0": Git's order differs from plain path order here.
    var top = [_]Entry{
        .{ .name = "a", .kind = .dir, .mode = 0o040000, .size = 0, .oid = sub },
        .{ .name = "a.b", .kind = .file, .mode = 0o100644, .size = 3, .oid = blob },
        .{ .name = "a0", .kind = .symlink, .mode = 0o120000, .size = 3, .oid = blob },
    };
    const top_obj = try encodeTree(gpa, &top);
    defer gpa.free(top_obj);
    const all = [_]struct { []const u8, Entry }{ .{ "a.b", top[0] }, .{ "a", top[1] }, .{ "a/x", inner[0] }, .{ "a0", top[2] } };
    var pages: [2]std.ArrayListUnmanaged(u8) = .{ .empty, .empty };
    const n = split orelse all.len;
    try Writer.header(&pages[0], gpa, @intCast(n), split != null);
    for (all[0..n]) |x| try Writer.entry(&pages[0], gpa, x[0], x[1]);
    if (split != null) {
        try Writer.header(&pages[1], gpa, @intCast(all.len - n), false);
        for (all[n..]) |x| try Writer.entry(&pages[1], gpa, x[0], x[1]);
    }
    return .{ .root = hashObject("tree", top_obj), .pages = pages };
}

test "listing decodes to verified trees, whole or split at any entry" {
    const gpa = std.testing.allocator;
    for ([_]?usize{ null, 1, 2, 3 }) |split| {
        var s = try sample(gpa, split);
        defer for (&s.pages) |*p| p.deinit(gpa);
        var ts = TestSink{ .gpa = gpa };
        defer ts.deinit();
        var d = try Decoder.init(gpa, s.root, true, ts.sink());
        defer d.deinit();
        try d.page(s.pages[0].items);
        if (split != null) {
            try std.testing.expect(d.next() != null);
            try d.page(s.pages[1].items);
        }
        try std.testing.expect(d.next() == null);
        try std.testing.expectEqual(@as(u32, 2), ts.trees.count());
        const root = ts.trees.get(s.root).?;
        const a = root.get("A", true).?;
        try std.testing.expect(root.get("A", false) == null);
        try std.testing.expectEqual(@as(u32, 0o100755), ts.trees.get(a.oid).?.get("x", true).?.mode);
    }
}

test "a listing that does not hash to its tree is refused" {
    const gpa = std.testing.allocator;
    var s = try sample(gpa, null);
    defer for (&s.pages) |*p| p.deinit(gpa);
    var i: usize = 0;
    while (i < s.pages[0].items.len) : (i += 1) {
        const old = s.pages[0].items[i];
        s.pages[0].items[i] = old ^ 1;
        defer s.pages[0].items[i] = old;
        var ts = TestSink{ .gpa = gpa };
        defer ts.deinit();
        var d = try Decoder.init(gpa, s.root, true, ts.sink());
        defer d.deinit();
        // Sizes and the SHA-256 column are outside Git's hash. Everything else must be caught.
        const in_entry = i >= 16;
        const col = if (in_entry) blk: {
            var off: usize = 16;
            while (true) {
                const plen = std.mem.readInt(u16, s.pages[0].items[off + 65 ..][0..2], .little) ^ (if (i == off + 65) @as(u16, 1) else 0);
                if (i < off + 67 + plen) break :blk i - off;
                off += 67 + plen;
            }
        } else 0;
        const unhashed = in_entry and ((col >= 5 and col < 13) or (col >= 33 and col < 65));
        if (d.page(s.pages[0].items)) |_| {
            try std.testing.expect(unhashed or d.next() != null);
        } else |_| {}
    }
}

/// Used by `zig build fuzz`: hostile listings never crash and never yield an unverified tree.
pub fn fuzzDecoder(gpa: std.mem.Allocator, rand: std.Random, rounds: usize) !usize {
    var accepted: usize = 0;
    for (0..rounds) |_| {
        var s = try sample(gpa, if (rand.boolean()) 2 else null);
        defer for (&s.pages) |*p| p.deinit(gpa);
        var ts = TestSink{ .gpa = gpa };
        defer ts.deinit();
        var d = try Decoder.init(gpa, s.root, rand.uintLessThan(u8, 8) != 0, ts.sink());
        defer d.deinit();
        for (0..rand.uintLessThan(usize, 4)) |_| {
            const buf = &s.pages[0];
            switch (rand.uintLessThan(u8, 3)) {
                0 => buf.items[rand.uintLessThan(usize, buf.items.len)] = rand.int(u8),
                1 => buf.items.len = rand.uintAtMost(usize, buf.items.len),
                else => try buf.append(gpa, rand.int(u8)),
            }
            if (buf.items.len == 0) break;
        }
        d.page(s.pages[0].items) catch continue;
        if (d.next() != null) d.page(s.pages[1].items) catch continue;
        accepted += 1;
        var it = ts.trees.iterator();
        while (it.next()) |kv| {
            const copy = try gpa.dupe(Entry, kv.value_ptr.*.entries);
            defer gpa.free(copy);
            const obj = try encodeTree(gpa, copy);
            defer gpa.free(obj);
            if (!std.mem.eql(u8, &hashObject("tree", obj), &kv.key_ptr.*)) return error.UnverifiedTree;
        }
    }
    return accepted;
}

test "fuzz listings" {
    var prng = std.Random.DefaultPrng.init(0x7eee);
    _ = try fuzzDecoder(std.testing.allocator, prng.random(), 2000);
}
