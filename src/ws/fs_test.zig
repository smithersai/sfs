//! The engine against a model that is nothing but a map from path to contents. Every step runs on
//! both, with restarts and removals of the whole folder in between, and the two must agree.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const fetch = @import("fetch.zig");
const cache_mod = @import("cache.zig");
const undo = @import("undo.zig");
const scan = @import("scan.zig");
const dedup = @import("dedup.zig");
const fs_mod = @import("fs.zig");
const Fs = fs_mod.Fs;
const Node = fs_mod.Node;

const Mem = struct {
    gpa: std.mem.Allocator,
    arena: std.heap.ArenaAllocator,
    blobs: std.AutoHashMapUnmanaged(tree.Oid, []const u8) = .{},
    trees: std.AutoHashMapUnmanaged(tree.Oid, []const tree.Entry) = .{},
    fetches: std.atomic.Value(u32) = .init(0),

    fn blob(self: *Mem, bytes: []const u8) !tree.Oid {
        const oid = tree.hashObject("blob", bytes);
        try self.blobs.put(self.gpa, oid, try self.arena.allocator().dupe(u8, bytes));
        return oid;
    }
    fn dir(self: *Mem, entries: []const tree.Entry) !tree.Oid {
        const copy = try self.arena.allocator().dupe(tree.Entry, entries);
        for (copy) |*e| e.name = try self.arena.allocator().dupe(u8, e.name);
        const obj = try tree.encodeTree(self.gpa, copy);
        defer self.gpa.free(obj);
        const oid = tree.hashObject("tree", obj);
        try self.trees.put(self.gpa, oid, copy);
        return oid;
    }
    fn file(self: *Mem, name: []const u8, bytes: []const u8) !tree.Entry {
        return .{ .name = name, .kind = .file, .mode = 0o100644, .size = bytes.len, .oid = try self.blob(bytes) };
    }
    fn sub(self: *Mem, name: []const u8, entries: []const tree.Entry) !tree.Entry {
        return .{ .name = name, .kind = .dir, .mode = 0o040000, .size = 0, .oid = try self.dir(entries) };
    }
    fn list(ctx: *anyopaque, oid: tree.Oid, deep: bool, sink: tree.Sink) fetch.Error!void {
        const self: *Mem = @ptrCast(@alignCast(ctx));
        if (deep) return; // exercise one directory at a time
        const e = self.trees.get(oid) orelse return error.NotFound;
        try sink.treeFn(sink.ctx, oid, e, "");
    }
    fn get(ctx: *anyopaque, wants: []const fetch.Want, cache: *cache_mod.BlobCache) fetch.Error!void {
        const self: *Mem = @ptrCast(@alignCast(ctx));
        for (wants) |w| {
            _ = self.fetches.fetchAdd(1, .monotonic);
            cache.put(w.oid, self.blobs.get(w.oid) orelse return error.NotFound) catch return error.Io;
        }
    }
    fn provider(self: *Mem) fetch.Provider {
        return .{ .ctx = self, .vt = &.{ .list = list, .blobs = get } };
    }
};

fn noMake(_: *anyopaque, _: *fs_mod.Project, _: []const u8, _: bool) fs_mod.Error!void {
    return error.Access;
}
fn noMiss(_: *anyopaque, _: *fs_mod.Project, _: []const u8) void {}
fn noAway(_: *anyopaque, _: *fs_mod.Branch) fs_mod.Error!void {}
fn noGit(_: *anyopaque, _: *fs_mod.Branch) fs_mod.Error!void {}
fn noKeep(_: *anyopaque, _: *fs_mod.Project, _: tree.Oid) void {}

pub const Rig = struct {
    gpa: std.mem.Allocator,
    mem: *Mem,
    root: sys.Fd,
    path: [64]u8,
    cache: *cache_mod.BlobCache,
    fetcher: *fetch.Fetcher,
    fs: *Fs,
    branch: *fs_mod.Branch,
    base: tree.Oid,

    pub fn start(gpa: std.mem.Allocator, mem: *Mem, base: tree.Oid, tag: []const u8) !Rig {
        var self: Rig = undefined;
        self.gpa = gpa;
        self.mem = mem;
        self.base = base;
        self.path = @splat(0);
        const p = try std.fmt.bufPrintSentinel(&self.path, "/tmp/sfs-fs-{s}-{d}", .{ tag, c.getpid() }, 0);
        try sys.removeTree(c.AT.FDCWD, p);
        try sys.mkdir(c.AT.FDCWD, p, 0o700);
        self.root = try sys.openDir(c.AT.FDCWD, p);
        try sys.mkdir(self.root, "cache", 0o700);
        try sys.mkdir(self.root, "b", 0o700);
        try self.boot();
        return self;
    }
    fn boot(self: *Rig) !void {
        self.cache = try self.gpa.create(cache_mod.BlobCache);
        self.cache.* = cache_mod.BlobCache.init(self.gpa, try sys.openDir(self.root, "cache"), 0);
        self.fetcher = try self.gpa.create(fetch.Fetcher);
        self.fetcher.* = .{ .gpa = self.gpa, .cache = self.cache };
        try self.fetcher.start();
        self.fs = try Fs.init(self.gpa, self.cache, self.fetcher, .{ .ctx = self.mem, .make_branch = noMake, .unknown_branch = noMiss, .put_away = noAway, .git_wanted = noGit, .keep_original = noKeep }, true);
        self.fs.mu.lock();
        defer self.fs.mu.unlock();
        const p = try self.fs.addProject("app", self.mem.provider());
        self.branch = try self.fs.addBranch(p, "main", try sys.openDir(self.root, "b"), .{ .base = self.base, .base_time_ns = 1_760_000_000 * std.time.ns_per_s });
    }
    fn halt(self: *Rig) void {
        self.fetcher.stop();
        self.fs.deinit();
        self.cache.deinit();
        self.gpa.destroy(self.fetcher);
        self.gpa.destroy(self.cache);
    }
    pub fn restart(self: *Rig) !void {
        self.halt();
        try self.boot();
    }
    pub fn stop(self: *Rig) void {
        self.halt();
        sys.close(self.root);
        sys.removeTree(c.AT.FDCWD, self.path[0..std.mem.indexOfScalar(u8, &self.path, 0).? :0]) catch {};
    }

    /// Run an engine call, meeting whatever it asks for, as the server does.
    fn go(self: *Rig, comptime f: anytype, args: anytype) @typeInfo(@TypeOf(f)).@"fn".return_type.? {
        while (true) {
            self.fs.mu.lock();
            const r = @call(.auto, f, args);
            const need = self.fs.pendingNeed();
            self.fs.mu.unlock();
            if (r) |v| return v else |e| {
                if (e != error.Pending) return e;
                self.fetcher.await(need) catch return error.Io;
            }
        }
    }
    fn walk(self: *Rig, path: []const u8) fs_mod.Error!*Node {
        var n = self.branch.node;
        if (path.len == 0) return n;
        var it = std.mem.splitScalar(u8, path, '/');
        while (it.next()) |s| n = try self.go(Fs.lookup, .{ self.fs, n, s });
        return n;
    }
    fn split(self: *Rig, path: []const u8) fs_mod.Error!struct { *Node, []const u8 } {
        const s = std.mem.lastIndexOfScalar(u8, path, '/') orelse return .{ self.branch.node, path };
        return .{ try self.walk(path[0..s]), path[s + 1 ..] };
    }
    pub fn read(self: *Rig, path: []const u8, buf: []u8) ![]u8 {
        switch (try self.go(Fs.openRead, .{ self.fs, try self.walk(path) })) {
            .empty => return buf[0..0],
            .memory => |m| {
                @memcpy(buf[0..m.len], m);
                return buf[0..m.len];
            },
            .fd => |fd| {
                defer sys.close(fd);
                return buf[0..try sys.preadAll(fd, buf, 0)];
            },
        }
    }
    pub fn write(self: *Rig, path: []const u8, bytes: []const u8) !void {
        const d, const name = try self.split(path);
        const n = try self.go(Fs.create, .{ self.fs, d, name, 0o644, false });
        try self.go(Fs.setattr, .{ self.fs, n, Fs.Set{ .size = 0 } });
        if (try self.go(Fs.writeGhost, .{ self.fs, n, 0, bytes })) return;
        const fd = try self.go(Fs.openWrite, .{ self.fs, n });
        defer sys.close(fd);
        try sys.pwriteAll(fd, bytes, 0);
        self.fs.mu.lock();
        self.fs.wrote(n);
        self.fs.mu.unlock();
    }
    fn append(self: *Rig, path: []const u8, bytes: []const u8) !void {
        const n = try self.walk(path);
        const a = try self.go(Fs.attr, .{ self.fs, n });
        const fd = try self.go(Fs.openWrite, .{ self.fs, n });
        defer sys.close(fd);
        try sys.pwriteAll(fd, bytes, a.size);
        self.fs.mu.lock();
        self.fs.wrote(n);
        self.fs.mu.unlock();
    }
    pub fn unlink(self: *Rig, path: []const u8) !void {
        const d, const name = try self.split(path);
        return self.go(Fs.unlink, .{ self.fs, d, name });
    }
    pub fn rmdir(self: *Rig, path: []const u8) !void {
        const d, const name = try self.split(path);
        return self.go(Fs.rmdir, .{ self.fs, d, name });
    }
    pub fn mkdir(self: *Rig, path: []const u8) !void {
        const d, const name = try self.split(path);
        _ = try self.go(Fs.mkdir, .{ self.fs, d, name, 0o755 });
    }
    fn rename(self: *Rig, a: []const u8, b: []const u8) !void {
        const d1, const n1 = try self.split(a);
        const d2, const n2 = try self.split(b);
        return self.go(Fs.rename, .{ self.fs, d1, n1, d2, n2 });
    }
    /// What `rm -rf` does: list, then unlink children before their directory.
    pub fn removeAll(self: *Rig, dir: []const u8, budget: *usize) !void {
        const n = try self.walk(dir);
        self.fs.mu.lock();
        self.fs.mu.unlock();
        var names: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (names.items) |x| self.gpa.free(x);
            names.deinit(self.gpa);
        }
        for (try self.go(Fs.list, .{ self.fs, n })) |i| {
            try names.append(self.gpa, try std.fmt.allocPrint(self.gpa, "{s}{s}{s}", .{ dir, if (dir.len > 0) "/" else "", i.name }));
        }
        for (names.items) |p| {
            if (budget.* == 0) return error.Interrupted;
            const a = try self.go(Fs.attr, .{ self.fs, try self.walk(p) });
            if (a.kind == .dir) try self.removeAll(p, budget) else {
                budget.* -= 1;
                try self.unlink(p);
                continue;
            }
            if (budget.* == 0) return error.Interrupted;
            budget.* -= 1;
            try self.rmdir(p);
        }
    }
    /// The put-away and bring-back of a folder, without the project layer.
    pub fn takeBack(self: *Rig) !undo.Restored {
        self.halt();
        const dir = try sys.openDir(self.root, "b");
        defer sys.close(dir);
        const upper = try sys.openDir(dir, "upper");
        defer sys.close(upper);
        const removed = try sys.openDir(dir, "removed");
        defer sys.close(removed);
        const log = try sys.readFile(self.gpa, dir, "undo.log", 1 << 30);
        defer self.gpa.free(log);
        const rs = try undo.parseAll(self.gpa, log);
        defer self.gpa.free(rs);
        const r = try undo.undo(rs, upper, removed);
        try sys.unlink(dir, "undo.log");
        try self.boot();
        return r;
    }

    /// Every path with its contents; directories end in "/".
    pub fn dump(self: *Rig, dir: []const u8, out: *Model) !void {
        const n = try self.walk(dir);
        var names: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (names.items) |x| self.gpa.free(x);
            names.deinit(self.gpa);
        }
        for (try self.go(Fs.list, .{ self.fs, n })) |i| try names.append(self.gpa, try std.fmt.allocPrint(self.gpa, "{s}{s}{s}", .{ dir, if (dir.len > 0) "/" else "", i.name }));
        for (names.items) |p| {
            const a = try self.go(Fs.attr, .{ self.fs, try self.walk(p) });
            if (a.kind == .dir) {
                try out.put(p, null);
                try self.dump(p, out);
            } else {
                var buf: [512]u8 = undefined;
                const got = try self.read(p, &buf);
                if (got.len != a.size) return error.SizeMismatch;
                try out.put(p, got);
            }
        }
    }
};

/// Path to contents; null marks a directory.
pub const Model = struct {
    gpa: std.mem.Allocator,
    map: std.StringArrayHashMapUnmanaged(?[]u8) = .{},

    pub fn deinit(self: *Model) void {
        while (self.map.count() > 0) self.drop(self.map.keys()[0]);
        self.map.deinit(self.gpa);
    }
    fn put(self: *Model, path: []const u8, bytes: ?[]const u8) !void {
        self.drop(path);
        try self.map.put(self.gpa, try self.gpa.dupe(u8, path), if (bytes) |b| try self.gpa.dupe(u8, b) else null);
    }
    fn drop(self: *Model, path: []const u8) void {
        if (self.map.fetchSwapRemove(path)) |kv| {
            if (kv.value) |v| self.gpa.free(v);
            self.gpa.free(kv.key);
        }
    }
    fn has(self: *Model, path: []const u8) bool {
        return path.len == 0 or self.map.contains(path);
    }
    fn isDir(self: *Model, path: []const u8) bool {
        return path.len == 0 or (if (self.map.get(path)) |v| v == null else false);
    }
    fn hasKids(self: *Model, path: []const u8) bool {
        for (self.map.keys()) |k| if (k.len > path.len + 1 and std.mem.startsWith(u8, k, path) and k[path.len] == '/') return true;
        return false;
    }
    fn parentOk(self: *Model, path: []const u8) bool {
        return self.isDir(if (std.mem.lastIndexOfScalar(u8, path, '/')) |s| path[0..s] else "");
    }
    fn move(self: *Model, a: []const u8, b: []const u8) !void {
        var olds: std.ArrayListUnmanaged([]u8) = .empty;
        defer {
            for (olds.items) |o| self.gpa.free(o);
            olds.deinit(self.gpa);
        }
        for (self.map.keys()) |k| if (std.mem.eql(u8, k, a) or (k.len > a.len and std.mem.startsWith(u8, k, a) and k[a.len] == '/')) try olds.append(self.gpa, try self.gpa.dupe(u8, k));
        self.drop(b);
        for (olds.items) |o| {
            const new = try std.fmt.allocPrint(self.gpa, "{s}{s}", .{ b, o[a.len..] });
            defer self.gpa.free(new);
            const v: ?[]u8 = if (self.map.get(o).?) |x| try self.gpa.dupe(u8, x) else null;
            defer if (v) |x| self.gpa.free(x);
            try self.put(new, v);
            self.drop(o);
        }
    }
    pub fn expectSame(want: *Model, got: *Model) !void {
        var bad = want.map.count() != got.map.count();
        for (want.map.keys(), want.map.values()) |k, v| {
            const g = got.map.get(k) orelse {
                std.debug.print("missing {s}\n", .{k});
                bad = true;
                continue;
            };
            if ((g == null) != (v == null) or (v != null and !std.mem.eql(u8, v.?, g.?))) {
                std.debug.print("differs {s}: want {?s} got {?s}\n", .{ k, v, g });
                bad = true;
            }
        }
        for (got.map.keys()) |k| if (!want.map.contains(k)) std.debug.print("extra {s}\n", .{k});
        if (bad) return error.ModelMismatch;
    }
    fn clone(self: *Model) !Model {
        var out = Model{ .gpa = self.gpa };
        for (self.map.keys(), self.map.values()) |k, v| try out.put(k, v);
        return out;
    }
};

fn sampleTree(m: *Mem) !tree.Oid {
    const deep = try m.sub("e", &.{ try m.file("y", "deep y"), try m.file("z", "") });
    const d = try m.sub("d", &.{ try m.file("a", "lower a"), try m.file("b", "lower b"), deep });
    return m.dir(&.{ d, try m.file("a", "top a"), try m.file("b", "top b"), try m.sub("e", &.{try m.file("a", "e/a")}) });
}

fn check(rig: *Rig, model: *Model) !void {
    var got = Model{ .gpa = rig.gpa };
    defer got.deinit();
    try rig.dump("", &got);
    try model.expectSame(&got);
}

/// A tree with some of what the model shows, some of it changed, and names of its own.
fn drift(mem: *Mem, model: *Model, prefix: []const u8, r: std.Random, exact: bool) !tree.Oid {
    var out: std.ArrayListUnmanaged(tree.Entry) = .empty;
    defer out.deinit(mem.gpa);
    for (model.map.keys(), model.map.values()) |k, v| {
        if (!std.mem.startsWith(u8, k, prefix)) continue;
        const name = k[prefix.len..];
        if (std.mem.indexOfScalar(u8, name, '/') != null) continue;
        if (!exact and r.uintLessThan(u8, 5) == 0) continue;
        if (v) |bytes| {
            if (!exact and r.uintLessThan(u8, 6) == 0) {
                try out.append(mem.gpa, try mem.sub(name, &.{try mem.file("a", "was a file")}));
            } else try out.append(mem.gpa, try mem.file(name, if (!exact and r.uintLessThan(u8, 4) == 0) "other" else bytes));
        } else {
            var pb: [80]u8 = undefined;
            const oid = try drift(mem, model, try std.fmt.bufPrint(&pb, "{s}/", .{k}), r, exact);
            if (mem.trees.get(oid).?.len > 0) try out.append(mem.gpa, .{ .name = name, .kind = .dir, .mode = 0o040000, .size = 0, .oid = oid });
        }
    }
    if (!exact) for ([_][]const u8{ "y", "new" }) |n| {
        if (r.uintLessThan(u8, 4) != 0) continue;
        const taken = for (out.items) |e| {
            if (std.mem.eql(u8, e.name, n)) break true;
        } else false;
        if (taken) continue;
        try out.append(mem.gpa, if (r.boolean()) try mem.file(n, "from base") else try mem.sub(n, &.{try mem.file("b", "from base")}));
    };
    return mem.dir(out.items);
}

fn noPersist(_: void) fs_mod.Error!void {}

/// Another base appears under the edits. Nothing visible may move, and copies the new base has may go.
fn rebase(rig: *Rig, model: *Model, r: std.Random) !void {
    const gpa = rig.gpa;
    const exact = r.boolean();
    const new = try drift(rig.mem, model, "", r, exact);
    try rig.go(Fs.adoptBase, .{ rig.fs, rig.branch, new, {}, noPersist });
    rig.base = new;
    try check(rig, model);
    var slot: ?*fs_mod.Branch = rig.branch;
    var seen = try scan.run(gpa, rig.fs, &slot, new, "");
    defer seen.deinit();
    // Only a file whose contents or mode differ may be called an edit.
    for (seen.edits.items) |p| {
        var differs = !model.has(p) or std.mem.indexOf(u8, p, "node_modules") != null;
        if (model.map.get(p)) |v| if (v) |bytes| {
            var t: ?[]const tree.Entry = rig.mem.trees.get(new).?;
            var it = std.mem.splitScalar(u8, p, '/');
            var found: ?tree.Entry = null;
            while (it.next()) |part| {
                found = for (t orelse &.{}) |e| {
                    if (std.mem.eql(u8, e.name, part)) break e;
                } else null;
                t = if (found) |f| rig.mem.trees.get(f.oid) else null;
            }
            const mode = (try rig.go(Fs.attr, .{ rig.fs, try rig.walk(p) })).mode;
            differs = differs or found == null or !std.mem.eql(u8, &found.?.oid, &tree.hashObject("blob", bytes)) or mode & 0o100 != 0;
        };
        try std.testing.expect(differs);
    }
    var dropped: usize = 0;
    for (seen.copies.items) |s| {
        rig.fs.mu.lock();
        rig.fs.setTime(rig.branch, s.path, sys.specToNs(s.st.mtimespec)) catch unreachable;
        rig.fs.mu.unlock();
        if (try rig.go(Fs.dropCopy, .{ rig.fs, rig.branch, s })) dropped += 1;
    }
    try check(rig, model);
}

pub fn fuzzModel(gpa: std.mem.Allocator, seed: u64, steps: usize) !void {
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    const base = try sampleTree(&mem);
    var rig = try Rig.start(gpa, &mem, base, "fuzz");
    defer rig.stop();
    var model = Model{ .gpa = gpa };
    defer model.deinit();
    try rig.dump("", &model);
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    errdefer std.debug.print("seed {d}\n", .{seed});

    const names = [_][]const u8{ "a", "b", "d", "e", "y", "node_modules" };
    for (0..steps) |step| {
        var pb: [2][64]u8 = undefined;
        var p: [2][]const u8 = undefined;
        for (0..2) |i| {
            var len: usize = 0;
            for (0..r.intRangeAtMost(usize, 1, 3)) |k| {
                if (k > 0) {
                    pb[i][len] = '/';
                    len += 1;
                }
                const s = names[r.uintLessThan(usize, names.len)];
                @memcpy(pb[i][len..][0..s.len], s);
                len += s.len;
            }
            p[i] = pb[i][0..len];
        }
        const op = r.uintLessThan(u8, 100);
        errdefer std.debug.print("step {d} op {d} {s} {s}\n", .{ step, op, p[0], p[1] });
        if (op < 25) {
            var tb: [32]u8 = undefined;
            const text = try std.fmt.bufPrint(&tb, "v{d}", .{step});
            const ok = model.parentOk(p[0]) and !(model.has(p[0]) and model.isDir(p[0]));
            if (rig.write(p[0], text)) |_| {
                try std.testing.expect(ok);
                try model.put(p[0], text);
            } else |_| try std.testing.expect(!ok);
        } else if (op < 32) {
            const ok = model.has(p[0]) and !model.isDir(p[0]);
            if (rig.append(p[0], "+")) |_| {
                try std.testing.expect(ok);
                const next = try std.fmt.allocPrint(gpa, "{s}+", .{model.map.get(p[0]).?.?});
                defer gpa.free(next);
                if (next.len < 500) try model.put(p[0], next);
            } else |_| try std.testing.expect(!ok);
        } else if (op < 45) {
            const ok = model.has(p[0]) and !model.isDir(p[0]);
            if (rig.unlink(p[0])) |_| {
                try std.testing.expect(ok);
                model.drop(p[0]);
            } else |_| try std.testing.expect(!ok);
        } else if (op < 55) {
            const ok = !model.has(p[0]) and model.parentOk(p[0]);
            if (rig.mkdir(p[0])) |_| {
                try std.testing.expect(ok);
                try model.put(p[0], null);
            } else |_| try std.testing.expect(!ok);
        } else if (op < 63) {
            const ok = model.has(p[0]) and model.isDir(p[0]) and !model.hasKids(p[0]);
            if (rig.rmdir(p[0])) |_| {
                try std.testing.expect(ok);
                model.drop(p[0]);
            } else |_| try std.testing.expect(!ok);
        } else if (op < 85) {
            const a, const b = .{ p[0], p[1] };
            const inside = b.len > a.len and std.mem.startsWith(u8, b, a) and b[a.len] == '/';
            var ok = model.has(a) and model.parentOk(b) and !inside;
            if (ok and model.has(b) and !std.mem.eql(u8, a, b)) {
                ok = if (model.isDir(b)) model.isDir(a) and !model.hasKids(b) else !model.isDir(a);
            }
            if (rig.rename(a, b)) |_| {
                try std.testing.expect(ok);
                if (!std.mem.eql(u8, a, b)) try model.move(a, b);
            } else |_| try std.testing.expect(!ok);
        } else if (op < 87) {
            try rebase(&rig, &model, r);
        } else if (op < 90) {
            const n = rig.walk(p[0]) catch continue;
            const before = try rig.go(Fs.attr, .{ rig.fs, n });
            try rig.go(Fs.setattr, .{ rig.fs, n, Fs.Set{ .mode = 0o755, .mtime_ns = 1_700_000_000 * std.time.ns_per_s } });
            const after = try rig.go(Fs.attr, .{ rig.fs, n });
            try std.testing.expectEqual(@as(i64, 1_700_000_000 * std.time.ns_per_s), after.mtime_ns);
            try std.testing.expectEqual(before.fileid, after.fileid);
        } else if (op < 94) {
            try rig.restart();
        } else if (op < 98) {
            // Remove the folder, possibly in two goes, and take it back. Regenerated files are gone;
            // everything else must return exactly.
            var want = try model.clone();
            defer want.deinit();
            var i: usize = 0;
            while (i < want.map.count()) {
                const k = want.map.keys()[i];
                if (std.mem.indexOf(u8, k, "node_modules/") != null and !want.isDir(k)) {
                    want.drop(k);
                    i = 0;
                } else i += 1;
            }
            // An edit just before must not be taken back with the removal.
            try rig.write("edited", "last");
            try want.put("edited", "last");
            var budget: usize = if (r.boolean()) 1 << 30 else r.uintLessThan(usize, 12);
            rig.removeAll("", &budget) catch |e| {
                if (e != error.Interrupted) return e;
                if (r.boolean()) try rig.restart();
                budget = 1 << 30;
                try rig.removeAll("", &budget);
            };
            try std.testing.expectEqual(@as(usize, 0), (try rig.go(Fs.list, .{ rig.fs, rig.branch.node })).len);
            const back = try rig.takeBack();
            try std.testing.expectEqual(@as(usize, 0), back.kept);
            // Directories inside node_modules are regenerated too.
            var got = Model{ .gpa = gpa };
            defer got.deinit();
            try rig.dump("", &got);
            for ([_]*Model{ &want, &got }) |m| {
                var j: usize = 0;
                while (j < m.map.count()) {
                    const k = m.map.keys()[j];
                    if (std.mem.indexOf(u8, k, "node_modules") != null) {
                        m.drop(k);
                        j = 0;
                    } else j += 1;
                }
            }
            try want.expectSame(&got);
            got.deinit();
            got = .{ .gpa = gpa };
            try rig.dump("", &got);
            model.deinit();
            model = .{ .gpa = gpa };
            model = try got.clone();
        }
        if (step % 7 == 0) try check(&rig, &model);
    }
    try check(&rig, &model);
}

/// Stop the disk after every possible number of steps of one operation, start again, and require
/// that nothing but the operation's own names changed and that no contents are gone.
fn fuzzCrash(gpa: std.mem.Allocator, seed: u64, rounds: usize) !void {
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "crash");
    defer rig.stop();
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    defer sys.steps_left = null;
    for (0..rounds) |round| {
        var old = Model{ .gpa = gpa };
        defer old.deinit();
        try rig.dump("", &old);
        if (old.map.count() < 4) return;
        const from = try gpa.dupe(u8, old.map.keys()[r.uintLessThan(usize, old.map.count())]);
        defer gpa.free(from);
        const to = switch (r.uintLessThan(u8, 3)) {
            0 => try std.fmt.allocPrint(gpa, "n{d}", .{round}),
            1 => try std.fmt.allocPrint(gpa, "d/n{d}", .{round}),
            else => try gpa.dupe(u8, old.map.keys()[r.uintLessThan(usize, old.map.count())]),
        };
        defer gpa.free(to);
        const op = r.uintLessThan(u8, 6);
        const steps = r.uintLessThan(u32, 9);
        errdefer std.debug.print("seed {d} round {d} op {d} steps {d}: {s} -> {s}\n", .{ seed, round, op, steps, from, to });
        // Meet every need first, so that only the operation itself is interrupted.
        _ = rig.walk(from) catch {};
        _ = rig.split(to) catch {};
        sys.steps_left = steps;
        const done = blk: {
            switch (op) {
                0, 1 => rig.rename(from, to) catch break :blk false,
                2 => rig.unlink(from) catch break :blk false,
                3 => rig.rmdir(from) catch break :blk false,
                4 => rig.append(from, "") catch break :blk false,
                else => rig.go(Fs.setattr, .{ rig.fs, try rig.walk(from), Fs.Set{ .mode = 0o755 } }) catch break :blk false,
            }
            break :blk true;
        };
        sys.steps_left = null;
        try rig.restart();
        var got = Model{ .gpa = gpa };
        defer got.deinit();
        try rig.dump("", &got);
        const under = struct {
            fn f(p: []const u8, d: []const u8) bool {
                return std.mem.eql(u8, p, d) or (p.len > d.len and std.mem.startsWith(u8, p, d) and p[d.len] == '/');
            }
        }.f;
        const moving = op < 2;
        var at_old = true;
        var at_new = moving;
        for (old.map.keys(), old.map.values()) |k, v| {
            const same = if (got.map.get(k)) |g| (g == null) == (v == null) and (v == null or std.mem.eql(u8, v.?, g.?)) else false;
            if (under(k, from)) {
                if (!same) at_old = false;
                if (moving) {
                    const nk = try std.fmt.allocPrint(gpa, "{s}{s}", .{ to, k[from.len..] });
                    defer gpa.free(nk);
                    const moved = if (got.map.get(nk)) |g| (g == null) == (v == null) and (v == null or std.mem.eql(u8, v.?, g.?)) else false;
                    if (!moved) at_new = false;
                }
            } else if (!same and !(moving and under(k, to))) {
                std.debug.print("lost {s}\n", .{k});
                return error.CrashLostUnrelated;
            }
        }
        // Between the two steps of a directory move the old name may show the original tree again,
        // with entries deleted from it; the complete directory is then at the new name.
        for (got.map.keys()) |k| if (!old.map.contains(k) and !(moving and (under(k, to) or (at_new and under(k, from))))) return error.CrashInvented;
        // A move leaves the whole thing at one name at least. Anything but a deletion keeps it.
        if (moving and !at_old and !at_new) return error.CrashLostMove;
        if (op >= 4 and !at_old) return error.CrashLostContents;
        if (moving and done and !at_new) return error.MoveIncomplete;
    }
}

test "a crash at any step of an operation loses nothing" {
    for (0..150) |i| try fuzzCrash(std.testing.allocator, i, 12);
}

test "engine agrees with the model" {
    for (0..40) |i| try fuzzModel(std.testing.allocator, 1000 + i, 120);
}

test "metadata changes and directory renames of unopened files download nothing" {
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "meta");
    defer rig.stop();
    const before = try rig.go(Fs.attr, .{ rig.fs, try rig.walk("d/a") });
    try rig.rename("d", "moved");
    try rig.rename("moved/a", "moved/a2");
    try rig.go(Fs.setattr, .{ rig.fs, try rig.walk("moved/b"), Fs.Set{ .mode = 0o755 } });
    try rig.unlink("a");
    try std.testing.expectEqual(@as(u32, 0), mem.fetches.load(.monotonic));
    const after = try rig.go(Fs.attr, .{ rig.fs, try rig.walk("moved/a2") });
    try std.testing.expectEqual(before.mtime_ns, after.mtime_ns);
    try std.testing.expectEqual(before.fileid, after.fileid);
    try rig.restart();
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("lower a", try rig.read("moved/a2", &buf));
    try std.testing.expectEqual(@as(u32, 0o755), (try rig.go(Fs.attr, .{ rig.fs, try rig.walk("moved/b") })).mode);
    try std.testing.expectError(error.NotFound, rig.walk("d"));
    // Case differs, file is the same, on a volume that ignores case.
    try std.testing.expectEqual(try rig.walk("moved/a2"), try rig.walk("moved/A2"));
    // A rename that changes only the case is kept, also across a restart.
    try rig.rename("moved/b", "moved/B");
    try rig.restart();
    for (try rig.go(Fs.list, .{ rig.fs, try rig.walk("moved") })) |i| try std.testing.expect(!std.mem.eql(u8, i.name, "b"));
    // Hard links share contents, one file number and a link count.
    const n = try rig.walk("moved/a2");
    try rig.go(Fs.link, .{ rig.fs, n, rig.branch.node, "hard" });
    const h = try rig.go(Fs.attr, .{ rig.fs, try rig.walk("hard") });
    try std.testing.expectEqual(@as(u32, 2), h.nlink);
    try std.testing.expectEqual((try rig.go(Fs.attr, .{ rig.fs, n })).fileid, h.fileid);
    try rig.append("hard", "!");
    try std.testing.expectEqualStrings("lower a!", try rig.read("moved/a2", &buf));
    // Our own names are not available to anyone else.
    try std.testing.expectError(error.Reserved, rig.write(".sfs-w.x", "no"));
}

pub fn fuzzServer(gpa: std.mem.Allocator, seed: u64, rounds: usize) !void {
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "nfs");
    defer rig.stop();
    for ([_][]const u8{ "a", "d/a", "d/e/y", "e/a" }) |p| _ = try rig.walk(p);
    try rig.mkdir("node_modules");
    try rig.write("node_modules/._a", "attributes");
    var prng = std.Random.DefaultPrng.init(seed);
    try @import("nfs.zig").fuzzRequests(gpa, rig.fs, 501, prng.random(), rounds);
}

test "server answers or refuses anything it is sent" {
    for (0..6) |i| try fuzzServer(std.testing.allocator, i, 4000);
}

test "attribute files beside regenerated files live in memory" {
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "ghost");
    defer rig.stop();
    try rig.mkdir("node_modules");
    const nm = try rig.walk("node_modules");
    const g = try rig.go(Fs.create, .{ rig.fs, nm, "._x", 0o644, true });
    try std.testing.expect(try rig.go(Fs.writeGhost, .{ rig.fs, g, 0, "ab\x00\x00" }));
    try std.testing.expectEqual(@as(u64, 4), (try rig.go(Fs.attr, .{ rig.fs, g })).size);
    try std.testing.expectEqualStrings("ab", (try rig.go(Fs.openRead, .{ rig.fs, g })).memory);
    // Following its file to a new name, invisible to a listing, and no obstacle to rmdir.
    try rig.rename("node_modules/._x", "node_modules/._y");
    try std.testing.expectError(error.NotFound, rig.walk("node_modules/._x"));
    try std.testing.expectEqual(g, try rig.walk("node_modules/._y"));
    try std.testing.expectEqual(@as(usize, 0), (try rig.go(Fs.list, .{ rig.fs, nm })).len);
    try rig.rmdir("node_modules");
    // Everywhere else they are ordinary files.
    try rig.write("d/._a", "kept");
    try rig.restart();
    var buf: [16]u8 = undefined;
    try std.testing.expectEqualStrings("kept", try rig.read("d/._a", &buf));
    // A listing leaves one out while its file is there, and shows it once that is gone.
    const shows = struct {
        fn in(r: *Rig, path: []const u8, name: []const u8) !bool {
            for (try r.go(Fs.list, .{ r.fs, try r.walk(path) })) |i| if (std.mem.eql(u8, i.name, name)) return true;
            return false;
        }
    }.in;
    try rig.write("d/._zz", "attributes");
    try std.testing.expect(try shows(&rig, "d", "._zz"));
    try rig.write("d/zz", "file");
    try std.testing.expect(!try shows(&rig, "d", "._zz"));
    try std.testing.expectError(error.NotEmpty, rig.rmdir("d"));
    try rig.go(Fs.unlink, .{ rig.fs, try rig.walk("d"), "zz" });
    try std.testing.expect(try shows(&rig, "d", "._zz"));
}

/// Opens and creates empty branches, slowly, counting how often it was asked.
const Maker = struct {
    rig: *Rig,
    calls: std.atomic.Value(u32) = .init(0),
    misses: u32 = 0,
    fn make(ctx: *anyopaque, p: *fs_mod.Project, folder: []const u8, create: bool) fs_mod.Error!void {
        const self: *Maker = @ptrCast(@alignCast(ctx));
        _ = self.calls.fetchAdd(1, .monotonic);
        sys.sleepMs(20);
        if (std.mem.eql(u8, folder, "refused")) return error.NoSpace;
        const fs = self.rig.fs;
        fs.mu.lock();
        defer fs.mu.unlock();
        if (!create and !p.elsewhere.contains(folder)) return error.NotFound;
        var nb: [64]u8 = undefined;
        const d = std.fmt.bufPrintSentinel(&nb, "br-{s}", .{folder}, 0) catch unreachable;
        sys.mkdir(self.rig.root, d, 0o700) catch |e| if (e != error.Exists) return e;
        _ = try fs.addBranch(p, folder, try sys.openDir(self.rig.root, d), .{ .base = self.rig.base, .base_time_ns = 0 });
    }
    fn miss(ctx: *anyopaque, _: *fs_mod.Project, _: []const u8) void {
        const self: *Maker = @ptrCast(@alignCast(ctx));
        self.misses += 1;
    }
};

test "mkdir only creates, naming a cloud branch is free, using it opens it once" {
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "make");
    defer rig.stop();
    var maker = Maker{ .rig = &rig };
    rig.fs.hooks.ctx = &maker;
    rig.fs.hooks.make_branch = Maker.make;
    rig.fs.hooks.unknown_branch = Maker.miss;
    const p = rig.branch.project;
    try p.elsewhere.put(gpa, try gpa.dupe(u8, "cloud"), true);
    try p.elsewhere.put(gpa, try gpa.dupe(u8, "origin-only"), false);

    // A listing shows branches of the cloud, not those of origin, and opens nothing.
    var seen: usize = 0;
    for (try rig.go(Fs.list, .{ rig.fs, p.node })) |i| {
        try std.testing.expect(!std.mem.eql(u8, i.name, "origin-only"));
        seen += 1;
    }
    try std.testing.expectEqual(@as(usize, 2), seen);
    const cloud = try rig.go(Fs.lookup, .{ rig.fs, p.node, "cloud" });
    _ = try rig.go(Fs.attr, .{ rig.fs, cloud });
    try std.testing.expectEqual(@as(u32, 0), maker.calls.load(.monotonic));
    // Using it opens it, and its handle stays good.
    const a = try rig.go(Fs.lookup, .{ rig.fs, cloud, "a" });
    try std.testing.expectEqual(@as(u32, 1), maker.calls.load(.monotonic));
    try std.testing.expectEqual(cloud, a.parent.?);
    _ = try rig.go(Fs.lookup, .{ rig.fs, try rig.go(Fs.lookup, .{ rig.fs, p.node, "origin-only" }), "a" });

    // mkdir refuses what exists anywhere, and tells a real failure from that.
    for ([_][]const u8{ "main", "cloud", "origin-only" }) |n| try std.testing.expectError(error.Exists, rig.go(Fs.mkdir, .{ rig.fs, p.node, n, 0o755 }));
    try std.testing.expectError(error.NoSpace, rig.go(Fs.mkdir, .{ rig.fs, p.node, "refused", 0o755 }));
    const made = try rig.go(Fs.mkdir, .{ rig.fs, p.node, "new", 0o755 });
    try std.testing.expectEqual(made, try rig.go(Fs.lookup, .{ rig.fs, p.node, "new" }));
    try std.testing.expectError(error.Exists, rig.go(Fs.mkdir, .{ rig.fs, p.node, "new", 0o755 }));

    // Probes ask nobody; an unknown name is reported once and does not exist.
    maker.misses = 0;
    for ([_][]const u8{ ".git", ".DS_Store", "._x", "node_modules", "target" }) |n| try std.testing.expectError(error.NotFound, rig.go(Fs.lookup, .{ rig.fs, p.node, n }));
    try std.testing.expectEqual(@as(u32, 0), maker.misses);
    try std.testing.expectError(error.NotFound, rig.go(Fs.lookup, .{ rig.fs, p.node, "nowhere" }));
    try std.testing.expectEqual(@as(u32, 1), maker.misses);
}

test "identical files share blocks, and nothing else about them changes" {
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "dedup");
    defer rig.stop();
    try sys.mkdir(rig.root, "pool", 0o700);
    var d = dedup.Dedup{ .gpa = gpa, .fs = rig.fs, .pool = try sys.openDir(rig.root, "pool"), .settle = 0 };
    defer sys.close(d.pool);
    var bytes: [40_000]u8 = undefined;
    for (&bytes, 0..) |*b, i| b.* = @truncate(i * 7 ^ (i >> 8));
    for ([_][]const u8{ "one", "two", "three" }) |p| try rig.write(p, &bytes);
    const n = try rig.walk("two");
    const before = try rig.go(Fs.attr, .{ rig.fs, n });
    const later = sys.monoMs() + 10;

    // A write under way, and one that lands between reading and replacing, both win.
    const fd = try rig.go(Fs.openWrite, .{ rig.fs, try rig.walk("three") });
    while (d.step(later)) {}
    try std.testing.expectEqual(@as(u64, 1), d.shared_files.load(.monotonic));
    try sys.pwriteAll(fd, "x", 0);
    sys.close(fd);
    rig.fs.mu.lock();
    rig.fs.wrote(try rig.fs.node((rig.branch.kids.get(.{ .parent = rig.branch.node.id, .name = "three" }).?).id));
    rig.fs.mu.unlock();
    const t = rig.fs.takeSettled(later + 1000).?;
    const seen = try sys.fstat(t.fd);
    try rig.write("three", "changed");
    try sys.writeFileAtomic(d.pool, "stand-in", "old", 0o600, false);
    try std.testing.expect(!try rig.fs.replaceSettled(t, seen, d.pool, "stand-in"));
    sys.close(t.fd);
    var buf: [40_000]u8 = undefined;
    try std.testing.expectEqualStrings("changed", (try rig.read("three", &buf))[0..7]);

    const after = try rig.go(Fs.attr, .{ rig.fs, n });
    try std.testing.expectEqual(before, after);
    try std.testing.expectEqualSlices(u8, &bytes, try rig.read("two", &buf));
    // Sharing is per block: writing one leaves the other alone.
    try rig.write("one", "different");
    try std.testing.expectEqualSlices(u8, &bytes, try rig.read("two", &buf));

    // A file with two names, as npm makes of a package's program, is shared under both.
    try rig.write("four", &bytes);
    const four = try rig.walk("four");
    try rig.go(Fs.link, .{ rig.fs, four, rig.branch.node, "half" });
    try rig.rename("half", "five");
    const was = try sys.stat(rig.branch.upper, "four");
    const had = try rig.go(Fs.attr, .{ rig.fs, four });
    while (d.step(later + 50_000)) {}
    const st4 = try sys.stat(rig.branch.upper, "four");
    try std.testing.expect(st4.ino != was.ino);
    try std.testing.expectEqual(st4.ino, (try sys.stat(rig.branch.upper, "five")).ino);
    try std.testing.expectEqual(had, try rig.go(Fs.attr, .{ rig.fs, four }));
    try std.testing.expectEqual(had.fileid, (try rig.go(Fs.attr, .{ rig.fs, try rig.walk("five") })).fileid);
    try rig.write("five", "both");
    try std.testing.expectEqualStrings("both", (try rig.read("four", &buf))[0..4]);
    // A name the engine never saw being made: the file stays as it is.
    try rig.write("six", &bytes);
    try sys.link(rig.branch.upper, "six", rig.branch.upper, "seven");
    const six = try sys.stat(rig.branch.upper, "six");
    while (d.step(later + 60_000)) {}
    try std.testing.expectEqual(six.ino, (try sys.stat(rig.branch.upper, "six")).ino);
    for ([_][]const u8{ "four", "five", "six", "seven" }) |p| try rig.go(Fs.unlink, .{ rig.fs, rig.branch.node, p });

    // The pool gives up what nobody else holds.
    while (d.step(later + 100_000)) {}
    for ([_][]const u8{ "one", "two", "three" }) |p| try rig.go(Fs.unlink, .{ rig.fs, rig.branch.node, p });
    _ = try d.sweep();
    const hex = "0123456789abcdef";
    for (hex) |ch| {
        const sub = [2:0]u8{ ch, 0 };
        var bit = sys.DirIter.init(d.pool, sub[0..1 :0]) catch continue;
        defer bit.deinit();
        const bfd = try sys.openDir(d.pool, sub[0..1 :0]);
        defer sys.close(bfd);
        while (bit.next()) |e| if (e.name.len == 63) {
            const st = try sys.stat(bfd, e.name);
            try std.testing.expect(sys.privateBytes(bfd, e.name).? < @as(u64, @intCast(st.blocks)) * 512);
        };
    }
    var it = try sys.DirIter.init(d.pool, ".");
    defer it.deinit();
    while (it.next()) |e| if (e.name.len == 64) {
        const st = try sys.stat(d.pool, e.name);
        try std.testing.expect(sys.privateBytes(d.pool, e.name).? < @as(u64, @intCast(st.blocks)) * 512);
    };
}

test "a written index is one Git accepts, and a moved base leaves other files alone" {
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "index");
    defer rig.stop();
    var w = try rig.go(Fs.buildIndex, .{ rig.fs, rig.branch, "sfs:1" });
    defer w.deinit();
    try sys.writeFileAtomic(rig.root, "index", w.out.items, 0o600, false);
    const dir = std.mem.sliceTo(&rig.path, 0);
    var ib: [256]u8 = undefined;
    const env = [_][2][]const u8{ .{ "GIT_INDEX_FILE", try std.fmt.bufPrint(&ib, "{s}/index", .{dir}) }, .{ "GIT_CONFIG_NOSYSTEM", "1" } };
    var gb: [256]u8 = undefined;
    const g = try std.fmt.bufPrint(&gb, "{s}/r.git", .{dir});
    const made = try sys.run(gpa, &.{ "git", "init", "-q", "--bare", g }, "", 1 << 16, .{});
    gpa.free(made.stdout);
    // write-tree checks the checksum, the order and the cache tree, and must name the same tree.
    const wt = try sys.run(gpa, &.{ "git", "--git-dir", g, "write-tree", "--missing-ok" }, "", 1 << 16, .{ .env = &env });
    defer gpa.free(wt.stdout);
    try std.testing.expectEqual(@as(u32, 0), wt.code);
    try std.testing.expectEqualStrings(&tree.oidHex(rig.base), std.mem.trim(u8, wt.stdout, "\n"));
    // With no monitor configured, write-tree can rewrite the index without FSMN.
    // Give both Git commands the original bytes and require the token we wrote.
    try sys.writeFileAtomic(rig.root, "index", w.out.items, 0o600, false);
    const monitor = "core.fsmonitor=test \"$1\" = 2 && test \"$2\" = sfs:1 && printf 'sfs:2\\0' #";
    const ls = try sys.run(gpa, &.{ "git", "-c", monitor, "--git-dir", g, "--work-tree", dir, "ls-files", "-f" }, "", 1 << 16, .{ .env = &env });
    defer gpa.free(ls.stdout);
    try std.testing.expectEqual(@as(u32, 0), ls.code);
    // Lowercase means Git trusts the change query for that file.
    try std.testing.expectEqualStrings("h a\nh b\nh d/a\nh d/b\nh d/e/y\nh d/e/z\nh e/a\n", ls.stdout);
}

test "over a socket: garbage is answered, a write lands, and stopping does not wait for the peer" {
    const nfs = @import("nfs.zig");
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "sock");
    defer rig.stop();
    try rig.write("f", "hello");
    const id = (try rig.walk("f")).id;
    var sb: [100]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&sb, "{s}/n.sock", .{std.mem.sliceTo(&rig.path, 0)}, 0);
    var server = nfs.Server{ .gpa = gpa, .fs = rig.fs, .uid = c.getuid(), .gid = c.getgid(), .listener = try sys.listenUnix(path) };
    try server.start();
    var client = nfs.TestClient{ .gpa = gpa, .fd = try sys.connectUnix(path) };
    defer sys.close(client.fd);
    var buf: [1024]u8 = undefined;
    for ([_][]const u8{ "\x00\x00\x00\x07", "\x00\x00\x00\x07\x00\x00\x00\x01", "\x00\x00\x00\x07" ++ @as([60]u8, @splat(0xff)) }) |bad| {
        const reply = try client.raw(bad, &buf);
        try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, reply[0..4], .big));
        try std.testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, reply[reply.len - 4 ..][0..4], .big));
    }
    const ok = try client.write(rig.fs, id, 5, " world", &buf);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, ok[24..28], .big));
    try std.testing.expectEqualStrings("hello world", try rig.read("f", &buf));
    const t0 = sys.monoMs();
    server.stop();
    try std.testing.expect(sys.monoMs() - t0 < 2000);
}

test "an attribute file is not removed before its first contents arrive" {
    const nfs = @import("nfs.zig");
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "bare");
    defer rig.stop();
    var sb: [100]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&sb, "{s}/n.sock", .{std.mem.sliceTo(&rig.path, 0)}, 0);
    var server = nfs.Server{ .gpa = gpa, .fs = rig.fs, .uid = c.getuid(), .gid = c.getgid(), .listener = try sys.listenUnix(path), .await_ms = 400 };
    try server.start();
    defer server.stop();
    var client = nfs.TestClient{ .gpa = gpa, .fd = try sys.connectUnix(path) };
    defer sys.close(client.fd);
    const Remover = struct {
        path: [:0]const u8,
        fs: *Fs,
        dir: u64,
        xid: u32 = 9,
        took: std.atomic.Value(i64) = .init(-1),
        fn run(r: *@This()) void {
            r.go() catch |e| std.debug.panic("remove: {t}", .{e});
        }
        fn go(r: *@This()) !void {
            var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
            defer arena.deinit();
            var cl = nfs.TestClient{ .gpa = std.testing.allocator, .fd = try sys.connectUnix(r.path) };
            defer sys.close(cl.fd);
            var h: [20]u8 = undefined;
            std.mem.writeInt(u32, h[0..4], 16, .big);
            std.mem.writeInt(u64, h[4..12], r.fs.session, .little);
            std.mem.writeInt(u64, h[12..20], r.dir, .little);
            var buf: [1024]u8 = undefined;
            const p: u32 = @backingInt(nfs.Proc.remove);
            const t0 = sys.monoMs();
            r.xid += 1; // a repeated one gets the answer already given
            const reply = try cl.raw(try nfs.Calls.call(arena.allocator(), r.xid, p, &.{ &h, "\x00\x00\x00\x03._x\x00" }), &buf);
            try std.testing.expectEqual(0, (try nfs.Calls.check(reply, r.xid, p)).?);
            r.took.store(sys.monoMs() - t0, .release);
        }
    };
    const root = rig.branch.node;
    const mods = try rig.go(Fs.mkdir, .{ rig.fs, root, "node_modules", 0o755 });
    var buf: [1024]u8 = undefined;
    // On disk, and in memory below a folder of regenerated files.
    for ([_]*Node{ root, mods }) |dir| {
        const n = try rig.go(Fs.create, .{ rig.fs, dir, "._x", 0o644, true });
        var r = Remover{ .path = path, .fs = rig.fs, .dir = dir.id };
        const t = try std.Thread.spawn(.{}, Remover.run, .{&r});
        sys.sleepMs(100);
        try std.testing.expectEqual(-1, r.took.load(.acquire));
        const said = try client.write(rig.fs, n.id, 0, "attributes", &buf);
        try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, said[24..28], .big));
        t.join();
        try std.testing.expect(r.took.raw < 350);
        // Written, it goes at once; never written, it goes in the end.
        for ([_]bool{ true, false }) |written| {
            const m = try rig.go(Fs.create, .{ rig.fs, dir, "._x", 0o644, true });
            if (written) _ = try client.write(rig.fs, m.id, 0, "attributes", &buf);
            r.took.raw = -1;
            r.run();
            try std.testing.expect(if (written) r.took.raw < 100 else r.took.raw >= 300 and r.took.raw < 2000);
        }
    }
}

test "every call, whole, cut at each byte, reordered and damaged, is answered on one connection" {
    try hostileClient(std.testing.allocator, 1, 3000);
}

/// One connection carries everything. Each request must get exactly one well-formed reply, and a
/// good request must still work at the end.
pub fn hostileClient(gpa: std.mem.Allocator, seed: u64, rounds: usize) !void {
    const nfs = @import("nfs.zig");
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.blobs.deinit(gpa);
        mem.trees.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "hostile");
    defer rig.stop();
    try rig.write("a", "contents");
    const ln = try rig.go(Fs.symlink, .{ rig.fs, rig.branch.node, "ln", "a" });
    const calls = nfs.Calls{ .fs = rig.fs, .dir = rig.branch.node.id, .file = (try rig.walk("a")).id, .link = ln.id };
    var sb: [100]u8 = undefined;
    const path = try std.fmt.bufPrintSentinel(&sb, "{s}/n.sock", .{std.mem.sliceTo(&rig.path, 0)}, 0);
    var server = nfs.Server{ .gpa = gpa, .fs = rig.fs, .uid = c.getuid(), .gid = c.getgid(), .listener = try sys.listenUnix(path) };
    try server.start();
    defer server.stop();
    var client = nfs.TestClient{ .gpa = gpa, .fd = try sys.connectUnix(path) };
    defer sys.close(client.fd);
    const buf = try gpa.alloc(u8, 2 << 20);
    defer gpa.free(buf);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var xid: u32 = 1000;
    var prng = std.Random.DefaultPrng.init(seed);
    const rand = prng.random();

    for (std.enums.values(nfs.Proc), 0..) |proc, i| {
        _ = arena.reset(.retain_capacity);
        const a = arena.allocator();
        const p: u32 = @backingInt(proc);
        const fields = try calls.args(a, proc, i);
        const send = struct {
            fn go(cl: *nfs.TestClient, rec: []const u8, x: u32, pr: u32, out: []u8) !?u32 {
                return nfs.Calls.check(try cl.raw(rec, out), x, pr);
            }
        }.go;
        // Whole: these exist or are new, so only the calls that need a missing name may fail.
        xid += 1;
        const st = try send(&client, try nfs.Calls.call(a, xid, p, fields), xid, p, buf);
        const want: ?u32 = switch (proc) {
            .null => null,
            .remove, .rmdir, .rename => 2, // no such name
            .mknod => 10004,
            else => 0,
        };
        try std.testing.expectEqual(want, st);
        // Cut after every byte, the header included.
        const full = try nfs.Calls.call(a, xid, p, try calls.args(a, proc, i + 100));
        for (4..full.len) |n| {
            xid += 1;
            std.mem.writeInt(u32, full[0..4], xid, .big);
            _ = try send(&client, full[0..n], xid, p, buf);
        }
        // Every order of up to five fields.
        const order = try a.dupe([]const u8, fields);
        const counters = try a.alloc(usize, fields.len);
        @memset(counters, 0);
        var k: usize = 0;
        while (k < order.len) if (counters[k] < k) {
            std.mem.swap([]const u8, &order[if (k % 2 == 0) 0 else counters[k]], &order[k]);
            xid += 1;
            _ = try send(&client, try nfs.Calls.call(a, xid, p, order), xid, p, buf);
            counters[k] += 1;
            k = 0;
        } else {
            counters[k] = 0;
            k += 1;
        };
    }
    for (0..rounds) |i| {
        _ = arena.reset(.retain_capacity);
        const a = arena.allocator();
        const proc = rand.enumValue(nfs.Proc);
        const p: u32 = @backingInt(proc);
        xid += 1;
        const rec = try nfs.Calls.call(a, xid, p, try calls.args(a, proc, i % 40));
        for (0..rand.intRangeAtMost(usize, 1, 3)) |_| {
            const at = rand.uintLessThan(usize, (rec.len - 56) / 4 + 1) * 4 + 56;
            if (at + 4 <= rec.len) std.mem.writeInt(u32, rec[at..][0..4], switch (rand.uintLessThan(u8, 4)) {
                0 => 0,
                1 => 0xffff_ffff,
                2 => rand.uintLessThan(u32, 64),
                else => rand.int(u32),
            }, .big);
        }
        const reply = try client.raw(rec, buf);
        _ = nfs.Calls.check(reply, xid, p) catch |e| {
            std.debug.print("seed {d} round {d} {t}: {x}\n", .{ seed, i, proc, rec });
            return e;
        };
    }
    // Longer than any request may be.
    const huge = try gpa.alloc(u8, 5 << 20);
    defer gpa.free(huge);
    @memset(huge, 0x5a);
    const said = try client.raw(huge, buf);
    try std.testing.expectEqual(@as(?u32, null), try nfs.Calls.check(said, 0x5a5a5a5a, 0));
    const ok = try client.write(rig.fs, calls.file, 0, "still here", buf);
    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, ok[24..28], .big));
}

test "a kept descriptor never outlives the file it was opened for" {
    var cache = fs_mod.FdCache{};
    defer cache.evictAll();
    const open = struct {
        fn open() !sys.Fd {
            return sys.open(c.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR }, 0);
        }
    }.open;
    cache.put(1, try open());
    cache.put(2, try open());
    cache.evict(1); // a free slot before the one that holds 2
    cache.put(2, try open());
    cache.evict(2);
    try std.testing.expectEqual(@as(?sys.Fd, null), cache.take(2));
}

test "writes, modes and flushes that cross each other" {
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.trees.deinit(gpa);
        mem.blobs.deinit(gpa);
        mem.arena.deinit();
    }
    var rig = try Rig.start(gpa, &mem, try sampleTree(&mem), "cross");
    defer rig.stop();

    // A mode set while bytes are on their way stays set.
    const n = try rig.go(Fs.create, .{ rig.fs, rig.branch.node, "tool", 0o644, false });
    const fd = try rig.go(Fs.openWriteCached, .{ rig.fs, n });
    try sys.pwriteAll(fd, "12345", 0);
    try rig.go(Fs.setattr, .{ rig.fs, n, Fs.Set{ .mode = 0o755 } });
    rig.fs.mu.lock();
    rig.fs.wroteThrough(n, fd, true);
    rig.fs.mu.unlock();
    const a = try rig.go(Fs.attr, .{ rig.fs, n });
    try std.testing.expectEqual(@as(u32, 0o755), a.mode & 0o777);
    try std.testing.expectEqual(@as(u64, 5), a.size);
    const real = try sys.stat(rig.branch.upper, "tool");
    try std.testing.expectEqual(@as(u32, 0o755), @as(u32, real.mode) & 0o777);

    // While a flush holds the file's descriptor, nobody puts another file in its place: the next
    // write would go to the old one.
    const taken = try rig.go(Fs.takeForSync, .{ rig.fs, n });
    try std.testing.expect(taken.cached);
    try std.testing.expectEqual(@as(?Fs.Settled, null), rig.fs.takeSettled(sys.monoMs() + 1000));
    rig.fs.mu.lock();
    rig.fs.returnSyncFd(n, taken.fd.?, taken.cached, true);
    rig.fs.mu.unlock();
    const t = rig.fs.takeSettled(sys.monoMs() + 1000).?;
    sys.close(t.fd);
}

test "attributes after a cut and a mode in one request, and one node for two spellings" {
    const gpa = std.testing.allocator;
    var mem = Mem{ .gpa = gpa, .arena = std.heap.ArenaAllocator.init(gpa) };
    defer {
        mem.trees.deinit(gpa);
        mem.blobs.deinit(gpa);
        mem.arena.deinit();
    }
    const base = try mem.dir(&.{try mem.file("Foo", "base")});
    var rig = try Rig.start(gpa, &mem, base, "spell");
    defer rig.stop();
    try sys.writeFileAtomic(rig.branch.upper, "foo", "1", 0o644, false);

    const first = try rig.walk("foo");
    try std.testing.expectEqualStrings("foo", first.name);
    for ([_][]const u8{ "foo", "Foo", "FOO", "foo" }) |p| try std.testing.expectEqual(first, try rig.walk(p));

    try rig.write("cut", "12345678");
    const n = try rig.walk("cut");
    try rig.go(Fs.setattr, .{ rig.fs, n, Fs.Set{ .size = 0, .mode = 0o444 } });
    const a = try rig.go(Fs.attr, .{ rig.fs, n });
    try std.testing.expectEqual(@as(u64, 0), a.size);
    try std.testing.expectEqual(@as(u32, 0o444), a.mode & 0o777);
    const real = try sys.stat(rig.branch.upper, "cut");
    try std.testing.expectEqual(@as(i64, 0), real.size);
}
