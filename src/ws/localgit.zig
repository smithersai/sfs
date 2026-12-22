//! Objects from a Git repository on this machine, through long-lived `git cat-file --batch`
//! processes. Used without an account, and for objects a branch made that the Hub does not have yet.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const fetch = @import("fetch.zig");
const cache_mod = @import("cache.zig");
const Oid = tree.Oid;

pub const LocalGit = struct {
    gpa: std.mem.Allocator,
    git_dir: []const u8,
    mu: sys.Mutex = .{},
    idle: std.ArrayListUnmanaged(Worker) = .empty,
    idle_check: std.ArrayListUnmanaged(Worker) = .empty,

    const Worker = struct {
        child: sys.Child,
        buf: []u8,
        pos: usize = 0,
        end: usize = 0,

        const buf_size = 64 << 10;

        fn init(gpa: std.mem.Allocator, child: sys.Child) error{OutOfMemory}!Worker {
            return .{ .child = child, .buf = try gpa.alloc(u8, buf_size) };
        }
        fn deinit(self: *Worker, gpa: std.mem.Allocator, kill_first: bool) void {
            if (kill_first) self.child.kill();
            _ = self.child.wait();
            gpa.free(self.buf);
        }
        fn fill(self: *Worker) bool {
            self.pos = 0;
            self.end = 0;
            if (!sys.waitReadable(self.child.stdout, patience_ms)) return false;
            while (true) {
                const r = c.read(self.child.stdout, self.buf.ptr, self.buf.len);
                if (r < 0 and std.posix.errno(r) == .INTR) continue;
                if (r <= 0) return false;
                self.end = @intCast(r);
                return true;
            }
        }
        fn readLine(self: *Worker, out: []u8) ?[]const u8 {
            var n: usize = 0;
            while (n < out.len) {
                if (self.pos == self.end and !self.fill()) return null;
                const avail = self.buf[self.pos..self.end];
                if (std.mem.indexOfScalar(u8, avail, '\n')) |nl| {
                    if (n + nl > out.len) return null;
                    @memcpy(out[n..][0..nl], avail[0..nl]);
                    self.pos += nl + 1;
                    return out[0 .. n + nl];
                }
                if (n + avail.len > out.len) return null;
                @memcpy(out[n..][0..avail.len], avail);
                n += avail.len;
                self.pos = self.end;
            }
            return null;
        }
        fn readFull(self: *Worker, dst: []u8) bool {
            var n: usize = 0;
            while (n < dst.len) {
                if (self.pos < self.end) {
                    const take = @min(dst.len - n, self.end - self.pos);
                    @memcpy(dst[n..][0..take], self.buf[self.pos..][0..take]);
                    self.pos += take;
                    n += take;
                    continue;
                }
                // Read large payloads directly without double-buffering through `self.buf`.
                if (dst.len - n >= self.buf.len) {
                    if (!sys.waitReadable(self.child.stdout, patience_ms)) return false;
                    const r = c.read(self.child.stdout, dst.ptr + n, dst.len - n);
                    if (r < 0 and std.posix.errno(r) == .INTR) continue;
                    if (r <= 0) return false;
                    n += @intCast(r);
                } else if (!self.fill()) return false;
            }
            return true;
        }
    };

    pub fn provider(self: *LocalGit) fetch.Provider {
        return .{ .ctx = self, .vt = &.{ .list = list, .blobs = blobs } };
    }

    pub fn deinit(self: *LocalGit) void {
        for (self.idle.items) |*w| w.deinit(self.gpa, false);
        self.idle.deinit(self.gpa);
        for (self.idle_check.items) |*w| w.deinit(self.gpa, false);
        self.idle_check.deinit(self.gpa);
    }

    /// Git must never reach out to a network, a pager or a person from here.
    pub const env = [_][2][]const u8{ .{ "GIT_NO_LAZY_FETCH", "1" }, .{ "GIT_TERMINAL_PROMPT", "0" }, .{ "GIT_OPTIONAL_LOCKS", "0" }, .{ "LC_ALL", "C" } };

    fn list(ctx: *anyopaque, oid: Oid, deep: bool, sink: tree.Sink) fetch.Error!void {
        const self: *LocalGit = @ptrCast(@alignCast(ctx));
        if (!deep) return self.listOne(oid, sink);
        return self.listDeep(oid, sink);
    }

    /// Single-directory listing served directly from pooled `git cat-file --batch` and
    /// `--batch-check=%(objectsize)` workers: zero process spawns per directory.
    fn listOne(self: *LocalGit, oid: Oid, sink: tree.Sink) fetch.Error!void {
        var raw: std.ArrayListUnmanaged(u8) = .empty;
        defer raw.deinit(self.gpa);
        {
            var w = self.acquireBatch() catch return error.Io;
            var healthy = false;
            defer self.releaseBatch(&w, healthy);
            var req: [41]u8 = undefined;
            req[0..40].* = tree.oidHex(oid);
            req[40] = '\n';
            sys.writeAll(w.child.stdin, &req) catch return error.Io;
            var hdr: [256]u8 = undefined;
            const line = w.readLine(&hdr) orelse return error.Io;
            if (std.mem.endsWith(u8, line, " missing")) {
                healthy = true;
                return error.NotFound;
            }
            var it = std.mem.splitScalar(u8, line, ' ');
            _ = it.next();
            const got_kind = it.next() orelse return error.Io;
            const size = std.fmt.parseInt(usize, it.next() orelse return error.Io, 10) catch return error.Io;
            try raw.resize(self.gpa, size + 1);
            if (!w.readFull(raw.items)) return error.Io;
            healthy = true;
            if (!std.mem.eql(u8, got_kind, "tree")) return error.Corrupt;
            raw.items.len = size;
            if (!std.mem.eql(u8, &tree.hashObject("tree", raw.items), &oid)) return error.Corrupt;
        }
        // Parse raw Git tree format: `<octal mode> <name>\0<20-byte oid>`.
        var entries: std.ArrayListUnmanaged(tree.Entry) = .empty;
        defer entries.deinit(self.gpa);
        var need_size: std.ArrayListUnmanaged(usize) = .empty;
        defer need_size.deinit(self.gpa);
        var at: usize = 0;
        const data = raw.items;
        while (at < data.len) {
            const sp = std.mem.indexOfScalarPos(u8, data, at, ' ') orelse return error.Corrupt;
            const mode = std.fmt.parseInt(u32, data[at..sp], 8) catch return error.Corrupt;
            const nul = std.mem.indexOfScalarPos(u8, data, sp + 1, 0) orelse return error.Corrupt;
            if (nul + 21 > data.len) return error.Corrupt;
            const name = data[sp + 1 .. nul];
            // Names become paths on this machine, and anyone may have written the tree.
            if (!tree.validName(name)) return error.Corrupt;
            const child_oid: Oid = data[nul + 1 ..][0..20].*;
            const kind: tree.Kind = switch (mode & 0o170000) {
                0o100000 => .file,
                0o040000 => .dir,
                0o120000 => .symlink,
                0o160000 => .submodule,
                else => return error.Corrupt,
            };
            const idx = entries.items.len;
            try entries.append(self.gpa, .{ .name = name, .kind = kind, .mode = mode, .size = 0, .oid = child_oid });
            if (kind == .file or kind == .symlink) try need_size.append(self.gpa, idx);
            at = nul + 21;
        }
        if (need_size.items.len > 0) {
            var ck = self.acquireCheck() catch return error.Io;
            var healthy = false;
            defer self.releaseCheck(&ck, healthy);
            // A file whose contents are missing must not look like an empty one.
            var gone = false;
            var i: usize = 0;
            while (i < need_size.items.len) {
                const n: usize = @min(need_size.items.len - i, 128);
                var req: [128 * 41]u8 = undefined;
                for (need_size.items[i..][0..n], 0..) |idx, k| {
                    req[k * 41 ..][0..40].* = tree.oidHex(entries.items[idx].oid);
                    req[k * 41 + 40] = '\n';
                }
                sys.writeAll(ck.child.stdin, req[0 .. n * 41]) catch return error.Io;
                for (need_size.items[i..][0..n]) |idx| {
                    var hdr: [128]u8 = undefined;
                    const line = ck.readLine(&hdr) orelse return error.Io;
                    entries.items[idx].size = std.fmt.parseInt(u64, line, 10) catch blk: {
                        gone = true;
                        break :blk 0;
                    };
                }
                i += n;
            }
            healthy = true;
            if (gone) return error.NotFound;
        }
        try sink.treeFn(sink.ctx, oid, entries.items, data);
    }

    /// Deep listing from one `git ls-tree -r -t -l -z` run, streaming directly into `sink` without
    /// an intermediate `SFS1` encode/decode/re-hash roundtrip.
    fn listDeep(self: *LocalGit, oid: Oid, sink: tree.Sink) fetch.Error!void {
        const hex = tree.oidHex(oid);
        const argv: []const []const u8 = &.{ "git", "--git-dir", self.git_dir, "ls-tree", "-r", "-t", "-l", "-z", "--full-tree", &hex };
        const r = sys.run(self.gpa, argv, "", 1 << 30, .{ .env = &env }) catch return error.Io;
        defer self.gpa.free(r.stdout);
        if (r.code != 0) return error.NotFound;

        const Level = struct { path: []const u8, oid: Oid, entries: std.ArrayListUnmanaged(tree.Entry) };
        var stack: std.ArrayListUnmanaged(Level) = .empty;
        defer {
            for (stack.items) |*l| l.entries.deinit(self.gpa);
            stack.deinit(self.gpa);
        }
        try stack.append(self.gpa, .{ .path = "", .oid = oid, .entries = .empty });

        var it = std.mem.splitScalar(u8, r.stdout, 0);
        while (it.next()) |line| {
            if (line.len == 0) continue;
            var e, const path = parseLine(line) orelse return error.Corrupt;
            const slash = std.mem.lastIndexOfScalar(u8, path, '/');
            const parent = if (slash) |s| path[0..s] else "";
            const name = if (slash) |s| path[s + 1 ..] else path;
            if (!tree.validName(name)) return error.Corrupt;
            e.name = name;
            while (!std.mem.eql(u8, stack.items[stack.items.len - 1].path, parent)) {
                if (stack.items.len == 1) return error.Corrupt;
                const top = &stack.items[stack.items.len - 1];
                try self.give(top.oid, top.entries.items, sink);
                top.entries.deinit(self.gpa);
                stack.items.len -= 1;
            }
            try stack.items[stack.items.len - 1].entries.append(self.gpa, e);
            if (e.kind == .dir) try stack.append(self.gpa, .{ .path = path, .oid = e.oid, .entries = .empty });
        }
        while (stack.items.len > 0) {
            const top = &stack.items[stack.items.len - 1];
            try self.give(top.oid, top.entries.items, sink);
            top.entries.deinit(self.gpa);
            stack.items.len -= 1;
        }
    }

    /// Hand on a directory whose entries are what its name says.
    fn give(self: *LocalGit, oid: Oid, entries: []tree.Entry, sink: tree.Sink) fetch.Error!void {
        const object = try tree.encodeTree(self.gpa, entries);
        defer self.gpa.free(object);
        if (!std.mem.eql(u8, &tree.hashObject("tree", object), &oid)) return error.Corrupt;
        try sink.treeFn(sink.ctx, oid, entries, object);
    }

    /// `<mode> <type> <oid> <size or ->\t<path>`
    fn parseLine(line: []const u8) ?struct { tree.Entry, []const u8 } {
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse return null;
        var it = std.mem.tokenizeScalar(u8, line[0..tab], ' ');
        const mode = std.fmt.parseInt(u32, it.next() orelse return null, 8) catch return null;
        _ = it.next() orelse return null;
        const oid = tree.parseOid(it.next() orelse return null) orelse return null;
        const text = it.next() orelse return null;
        const kind: tree.Kind = switch (mode & 0o170000) {
            0o100000 => .file,
            0o040000 => .dir,
            0o120000 => .symlink,
            0o160000 => .submodule,
            else => return null,
        };
        // Git says BAD for contents it does not have; that is not an empty file.
        const size = std.fmt.parseInt(u64, text, 10) catch if (kind == .file or kind == .symlink) return null else 0;
        return .{ .{ .name = "", .kind = kind, .mode = mode, .size = size, .oid = oid }, line[tab + 1 ..] };
    }

    fn acquireBatch(self: *LocalGit) !Worker {
        self.mu.lock();
        const w = self.idle.pop();
        self.mu.unlock();
        if (w) |x| return x;
        var child = try sys.spawn(self.gpa, &.{ "git", "--git-dir", self.git_dir, "cat-file", "--batch" }, .{ .stdin = true, .env = &env });
        errdefer _ = child.wait();
        return Worker.init(self.gpa, child);
    }

    fn releaseBatch(self: *LocalGit, w: *Worker, healthy: bool) void {
        var keep = healthy;
        if (keep) {
            self.mu.lock();
            if (self.idle.items.len < 4) {
                self.idle.append(self.gpa, w.*) catch {
                    keep = false;
                };
            } else keep = false;
            self.mu.unlock();
        }
        if (!keep) w.deinit(self.gpa, !healthy);
    }

    fn acquireCheck(self: *LocalGit) !Worker {
        self.mu.lock();
        const w = self.idle_check.pop();
        self.mu.unlock();
        if (w) |x| return x;
        var child = try sys.spawn(self.gpa, &.{ "git", "--git-dir", self.git_dir, "cat-file", "--batch-check=%(objectsize)" }, .{ .stdin = true, .env = &env });
        errdefer _ = child.wait();
        return Worker.init(self.gpa, child);
    }

    fn releaseCheck(self: *LocalGit, w: *Worker, healthy: bool) void {
        var keep = healthy;
        if (keep) {
            self.mu.lock();
            if (self.idle_check.items.len < 4) {
                self.idle_check.append(self.gpa, w.*) catch {
                    keep = false;
                };
            } else keep = false;
            self.mu.unlock();
        }
        if (!keep) w.deinit(self.gpa, !healthy);
    }

    fn blobs(ctx: *anyopaque, wants: []const fetch.Want, cache: *cache_mod.BlobCache) fetch.Error!void {
        const self: *LocalGit = @ptrCast(@alignCast(ctx));
        return self.fetchAs("blob", wants, cache);
    }

    fn fetchAs(self: *LocalGit, kind: []const u8, wants: []const fetch.Want, cache: *cache_mod.BlobCache) fetch.Error!void {
        var w = self.acquireBatch() catch return error.Io;
        var healthy = false;
        defer self.releaseBatch(&w, healthy);
        var missing = false;
        var bad = false;
        var bytes: std.ArrayListUnmanaged(u8) = .empty;
        defer bytes.deinit(self.gpa);
        var i: usize = 0;
        while (i < wants.len) {
            // Requests stay far below a pipe's capacity, so writing cannot block on unread replies.
            const n: usize = @min(wants.len - i, 128);
            var req: [128 * 41 + 8]u8 = undefined;
            for (wants[i..][0..n], 0..) |want, k| {
                req[k * 41 ..][0..40].* = tree.oidHex(want.oid);
                req[k * 41 + 40] = '\n';
            }
            sys.writeAll(w.child.stdin, req[0 .. n * 41]) catch return error.Io;
            for (wants[i..][0..n]) |want| {
                var hdr: [256]u8 = undefined;
                const line = w.readLine(&hdr) orelse return error.Io;
                if (std.mem.endsWith(u8, line, " missing")) {
                    missing = true;
                    continue;
                }
                var it = std.mem.splitScalar(u8, line, ' ');
                _ = it.next();
                const got_kind = it.next() orelse return error.Io;
                const size = std.fmt.parseInt(usize, it.next() orelse return error.Io, 10) catch return error.Io;
                bytes.clearRetainingCapacity();
                try bytes.resize(self.gpa, size + 1);
                if (!w.readFull(bytes.items)) return error.Io;
                if (!std.mem.eql(u8, got_kind, kind)) {
                    bad = true;
                    continue;
                }
                cache.put(want.oid, bytes.items[0..size]) catch |e| switch (e) {
                    error.Corrupt => bad = true,
                    else => return error.Io,
                };
            }
            i += n;
        }
        healthy = true;
        if (bad) return error.Corrupt;
        if (missing) return error.NotFound;
    }

    /// Git answers from local files. One that says nothing for this long never will, and somebody
    /// waits for it with a lock in hand.
    const patience_ms = 120_000;
};

test "lists trees and streams contents from a real repository" {
    const gpa = std.testing.allocator;
    var nb: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&nb, "/tmp/sfs-localgit-{d}", .{c.getpid()}, 0);
    try sys.removeTree(c.AT.FDCWD, root);
    try sys.mkdir(c.AT.FDCWD, root, 0o700);
    defer sys.removeTree(c.AT.FDCWD, root) catch {};
    const dir = try sys.openDir(c.AT.FDCWD, root);
    defer sys.close(dir);
    try sys.mkdirp(dir, "w/d/e", 0o755);
    try sys.mkdir(dir, "cache", 0o700);
    for (0..300) |i| {
        var pb: [64]u8 = undefined;
        var cb: [64]u8 = undefined;
        try sys.writeFileAtomic(dir, try std.fmt.bufPrintSentinel(&pb, "w/d/e/f{d}", .{i}, 0), try std.fmt.bufPrint(&cb, "contents {d}\n", .{i}), 0o644, false);
    }
    const git = struct {
        fn run(a: std.mem.Allocator, r: []const u8, args: []const []const u8) ![]u8 {
            var argv: std.ArrayListUnmanaged([]const u8) = .empty;
            defer argv.deinit(a);
            const w = try std.fmt.allocPrint(a, "{s}/w", .{r});
            defer a.free(w);
            try argv.appendSlice(a, &.{ "git", "-C", w, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main" });
            try argv.appendSlice(a, args);
            const out = try sys.run(a, argv.items, "", 1 << 20, .{});
            if (out.code != 0) return error.GitFailed;
            return out.stdout;
        }
    }.run;
    for ([_][]const []const u8{ &.{ "init", "-q" }, &.{ "add", "." }, &.{ "commit", "-qm", "x" } }) |a| gpa.free(try git(gpa, root, a));
    const hex = try git(gpa, root, &.{ "rev-parse", "HEAD^{tree}" });
    defer gpa.free(hex);

    const Seen = struct {
        gpa: std.mem.Allocator,
        trees: usize = 0,
        wants: std.ArrayListUnmanaged(fetch.Want) = .empty,
        fn take(ctx: *anyopaque, _: Oid, entries: []const tree.Entry, _: []const u8) error{OutOfMemory}!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.trees += 1;
            for (entries) |e| if (e.kind == .file) try self.wants.append(self.gpa, .{ .oid = e.oid, .size = e.size });
        }
    };
    var seen = Seen{ .gpa = gpa };
    defer seen.wants.deinit(gpa);
    const gd = try std.fmt.allocPrint(gpa, "{s}/w/.git", .{root});
    defer gpa.free(gd);
    var lg = LocalGit{ .gpa = gpa, .git_dir = gd };
    defer lg.deinit();
    const p = lg.provider();
    const root_oid = tree.parseOid(hex[0..40]).?;
    try p.vt.list(p.ctx, root_oid, true, .{ .ctx = &seen, .treeFn = Seen.take });
    try std.testing.expectEqual(@as(usize, 3), seen.trees);
    try std.testing.expectEqual(@as(usize, 300), seen.wants.items.len);
    // Single-directory listing (deep=false) uses the pooled cat-file worker and emits only the target tree.
    var one = Seen{ .gpa = gpa };
    defer one.wants.deinit(gpa);
    try p.vt.list(p.ctx, root_oid, false, .{ .ctx = &one, .treeFn = Seen.take });
    try std.testing.expectEqual(@as(usize, 1), one.trees);
    try std.testing.expectEqual(@as(usize, 0), one.wants.items.len);
    var cache = cache_mod.BlobCache.init(gpa, try sys.openDir(dir, "cache"), 0);
    defer cache.deinit();
    try p.vt.blobs(p.ctx, seen.wants.items, &cache);
    for (seen.wants.items) |w| try std.testing.expect(cache.has(w.oid));
    // An absent object is reported, and the process stays usable for the next request.
    try std.testing.expectError(error.NotFound, p.vt.blobs(p.ctx, &.{.{ .oid = tree.hashObject("blob", "absent"), .size = 6 }}, &cache));
    try p.vt.blobs(p.ctx, seen.wants.items[0..1], &cache);
    try std.testing.expectEqual(@as(usize, 1), lg.idle.items.len);

    // A tree that Git stored but that names a way out of its folder, or contents nobody has.
    const blob = seen.wants.items[0].oid;
    const absent = tree.hashObject("blob", "absent");
    for ([_]struct { name: []const u8, oid: Oid }{
        .{ .name = "..", .oid = blob },       .{ .name = "../../out", .oid = blob },
        .{ .name = ".GIT", .oid = blob },     .{ .name = "a/b", .oid = blob },
        .{ .name = "absent", .oid = absent },
    }) |bad| {
        const raw = try std.mem.concat(gpa, u8, &.{ "100644 ", bad.name, "\x00", &bad.oid });
        defer gpa.free(raw);
        try sys.writeFileAtomic(dir, "raw", raw, 0o644, false);
        gpa.free(try git(gpa, root, &.{ "hash-object", "-t", "tree", "-w", "--literally", "../raw" }));
        for ([_]bool{ false, true }) |deep| {
            var none = Seen{ .gpa = gpa };
            defer none.wants.deinit(gpa);
            if (p.vt.list(p.ctx, tree.hashObject("tree", raw), deep, .{ .ctx = &none, .treeFn = Seen.take })) |_| {
                std.debug.print("accepted {s}\n", .{bad.name});
                return error.Accepted;
            } else |_| {}
            try std.testing.expectEqual(@as(usize, 0), none.trees);
        }
    }
    try p.vt.list(p.ctx, root_oid, false, .{ .ctx = &one, .treeFn = Seen.take });
}
