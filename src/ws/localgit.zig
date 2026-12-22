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
    idle: std.ArrayListUnmanaged(sys.Child) = .empty,

    pub fn provider(self: *LocalGit) fetch.Provider {
        return .{ .ctx = self, .vt = &.{ .list = list, .blobs = blobs } };
    }

    pub fn deinit(self: *LocalGit) void {
        for (self.idle.items) |*p| _ = p.wait();
        self.idle.deinit(self.gpa);
    }

    /// Git must never reach out to a network, a pager or a person from here.
    pub const env = [_][2][]const u8{ .{ "GIT_NO_LAZY_FETCH", "1" }, .{ "GIT_TERMINAL_PROMPT", "0" }, .{ "GIT_OPTIONAL_LOCKS", "0" }, .{ "LC_ALL", "C" } };

    fn list(ctx: *anyopaque, oid: Oid, deep: bool, sink: tree.Sink) fetch.Error!void {
        const self: *LocalGit = @ptrCast(@alignCast(ctx));
        const hex = tree.oidHex(oid);
        const argv: []const []const u8 = if (deep)
            &.{ "git", "--git-dir", self.git_dir, "ls-tree", "-r", "-t", "-l", "-z", "--full-tree", &hex }
        else
            &.{ "git", "--git-dir", self.git_dir, "ls-tree", "-l", "-z", "--full-tree", &hex };
        const r = sys.run(self.gpa, argv, "", 1 << 30, .{ .env = &env }) catch return error.Io;
        defer self.gpa.free(r.stdout);
        if (r.code != 0) return error.NotFound;
        var page: std.ArrayListUnmanaged(u8) = .empty;
        defer page.deinit(self.gpa);
        const count = std.mem.count(u8, r.stdout, "\x00");
        try tree.Writer.header(&page, self.gpa, @intCast(count), false);
        var it = std.mem.splitScalar(u8, r.stdout, 0);
        while (it.next()) |line| {
            if (line.len == 0) continue;
            const e, const path = parseLine(line) orelse return error.Corrupt;
            try tree.Writer.entry(&page, self.gpa, path, e);
        }
        var d = try tree.Decoder.init(self.gpa, oid, deep, sink);
        defer d.deinit();
        d.page(page.items) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Corrupt;
    }

    /// `<mode> <type> <oid> <size or ->\t<path>`
    fn parseLine(line: []const u8) ?struct { tree.Entry, []const u8 } {
        const tab = std.mem.indexOfScalar(u8, line, '\t') orelse return null;
        var it = std.mem.tokenizeScalar(u8, line[0..tab], ' ');
        const mode = std.fmt.parseInt(u32, it.next() orelse return null, 8) catch return null;
        _ = it.next() orelse return null;
        const oid = tree.parseOid(it.next() orelse return null) orelse return null;
        const size = std.fmt.parseInt(u64, it.next() orelse return null, 10) catch 0;
        const kind: tree.Kind = switch (mode & 0o170000) {
            0o100000 => .file,
            0o040000 => .dir,
            0o120000 => .symlink,
            0o160000 => .submodule,
            else => return null,
        };
        return .{ .{ .name = "", .kind = kind, .mode = mode, .size = size, .oid = oid }, line[tab + 1 ..] };
    }

    fn acquire(self: *LocalGit) !sys.Child {
        self.mu.lock();
        const p = self.idle.pop();
        self.mu.unlock();
        return p orelse sys.spawn(self.gpa, &.{ "git", "--git-dir", self.git_dir, "cat-file", "--batch" }, .{ .stdin = true, .env = &env });
    }

    fn blobs(ctx: *anyopaque, wants: []const fetch.Want, cache: *cache_mod.BlobCache) fetch.Error!void {
        const self: *LocalGit = @ptrCast(@alignCast(ctx));
        return self.fetchAs("blob", wants, cache);
    }

    fn fetchAs(self: *LocalGit, kind: []const u8, wants: []const fetch.Want, cache: *cache_mod.BlobCache) fetch.Error!void {
        var p = self.acquire() catch return error.Io;
        var healthy = false;
        defer {
            self.mu.lock();
            const keep = healthy and self.idle.items.len < 4;
            if (keep) self.idle.append(self.gpa, p) catch {
                healthy = false;
            };
            self.mu.unlock();
            if (!healthy) p.kill();
            if (!keep or !healthy) _ = p.wait();
        }
        var missing = false;
        var bad = false;
        var bytes: std.ArrayListUnmanaged(u8) = .empty;
        defer bytes.deinit(self.gpa);
        var i: usize = 0;
        while (i < wants.len) {
            // Requests stay far below a pipe's capacity, so writing cannot block on unread replies.
            const n: usize = @min(wants.len - i, 128);
            var req: [128 * 41 + 8]u8 = undefined;
            for (wants[i..][0..n], 0..) |w, k| {
                req[k * 41 ..][0..40].* = tree.oidHex(w.oid);
                req[k * 41 + 40] = '\n';
            }
            sys.writeAll(p.stdin, req[0 .. n * 41]) catch return error.Io;
            for (wants[i..][0..n]) |w| {
                var hdr: [256]u8 = undefined;
                const line = readLine(p.stdout, &hdr) orelse return error.Io;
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
                if (!readFull(p.stdout, bytes.items)) return error.Io;
                if (!std.mem.eql(u8, got_kind, kind)) {
                    bad = true;
                    continue;
                }
                cache.put(w.oid, bytes.items[0..size]) catch |e| switch (e) {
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

    fn readLine(fd: sys.Fd, buf: []u8) ?[]const u8 {
        var n: usize = 0;
        while (n < buf.len) {
            if (n == 0 and !sys.waitReadable(fd, patience_ms)) return null;
            if (c.read(fd, buf.ptr + n, 1) != 1) return null;
            if (buf[n] == '\n') return buf[0..n];
            n += 1;
        }
        return null;
    }

    fn readFull(fd: sys.Fd, buf: []u8) bool {
        var n: usize = 0;
        while (n < buf.len) {
            if (!sys.waitReadable(fd, patience_ms)) return false;
            const r = c.read(fd, buf.ptr + n, buf.len - n);
            if (r <= 0) return false;
            n += @intCast(r);
        }
        return true;
    }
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
    try p.vt.list(p.ctx, tree.parseOid(hex[0..40]).?, true, .{ .ctx = &seen, .treeFn = Seen.take });
    try std.testing.expectEqual(@as(usize, 3), seen.trees);
    try std.testing.expectEqual(@as(usize, 300), seen.wants.items.len);
    var cache = cache_mod.BlobCache.init(gpa, try sys.openDir(dir, "cache"), 0);
    defer cache.deinit();
    try p.vt.blobs(p.ctx, seen.wants.items, &cache);
    for (seen.wants.items) |w| try std.testing.expect(cache.has(w.oid));
    // An absent object is reported, and the process stays usable for the next request.
    try std.testing.expectError(error.NotFound, p.vt.blobs(p.ctx, &.{.{ .oid = tree.hashObject("blob", "absent"), .size = 6 }}, &cache));
    try p.vt.blobs(p.ctx, seen.wants.items[0..1], &cache);
    try std.testing.expectEqual(@as(usize, 1), lg.idle.items.len);
}
