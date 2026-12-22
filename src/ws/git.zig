//! The Git side of a branch folder. Every branch of a project is a linked worktree of one ordinary
//! bare repository in the daemon's private state, on the native disk: Git's own reads and writes
//! never cross the mount, objects are stored once, and any Git command works.
//!
//! Two things make it fast. The daemon writes the index itself from the tree it mounted, so a new
//! folder is clean without a file being read. And Git asks the daemon what changed (`fsmonitor`)
//! instead of looking at every file.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const Oid = tree.Oid;

pub const Error = sys.Error || error{ OutOfMemory, SpawnFailed, OutputTooLarge, GitFailed, TimedOut, Canceled };

/// Never wait for a person, and leave index refreshes to the person's own commands.
const quiet_env = [_][2][]const u8{ .{ "GIT_TERMINAL_PROMPT", "0" }, .{ "GIT_OPTIONAL_LOCKS", "0" }, .{ "GCM_INTERACTIVE", "never" }, .{ "GIT_ASKPASS", "/usr/bin/false" }, .{ "SSH_ASKPASS", "/usr/bin/false" }, .{ "GIT_SSH_COMMAND", "ssh -oBatchMode=yes -oConnectTimeout=10 -oServerAliveInterval=15 -oServerAliveCountMax=2" }, .{ "LC_ALL", "C" } };

pub const Repo = struct {
    gpa: std.mem.Allocator,
    /// The shared repository.
    dir: []const u8,

    /// Run Git on the shared repository; the caller owns the output. A failure carries no output, so
    /// nothing Git prints about a remote can reach a log.
    pub fn run(self: Repo, args: []const []const u8, input: []const u8) Error![]u8 {
        const r = try self.attempt(args, input);
        if (r.code != 0) {
            self.gpa.free(r.stdout);
            return error.GitFailed;
        }
        return r.stdout;
    }

    pub fn attempt(self: Repo, args: []const []const u8, input: []const u8) Error!sys.RunResult {
        return self.attemptWith(args, input, .{});
    }

    pub const With = struct { secret: ?[2][]const u8 = null, index: ?[]const u8 = null, timeout_ms: i64 = std.math.maxInt(i64), cancel: ?*const std.atomic.Value(bool) = null };

    /// `secret` is one configuration setting handed over in the environment, which other users
    /// cannot read, and never on the command line, which they can.
    pub fn attemptWith(self: Repo, args: []const []const u8, input: []const u8, o: With) Error!sys.RunResult {
        var argv: std.ArrayListUnmanaged([]const u8) = .empty;
        defer argv.deinit(self.gpa);
        try argv.appendSlice(self.gpa, &.{ "git", "--git-dir", self.dir });
        try argv.appendSlice(self.gpa, args);
        var env: Env = undefined;
        return sys.run(self.gpa, argv.items, input, 1 << 30, .{ .env = environment(&env, o), .timeout_ms = o.timeout_ms, .cancel = o.cancel });
    }

    const Env = [quiet_env.len + 6][2][]const u8;
    fn environment(out: *Env, o: With) []const [2][]const u8 {
        const extra = [_][2][]const u8{ .{ "SSH_AUTH_SOCK", if (c.getenv("SSH_AUTH_SOCK")) |v| std.mem.sliceTo(v, 0) else "" }, .{ "USER", if (c.getenv("USER")) |v| std.mem.sliceTo(v, 0) else "" } };
        const s = o.secret orelse [2][]const u8{ "", "" };
        const all = quiet_env ++ extra ++ [_][2][]const u8{ .{ "GIT_CONFIG_COUNT", if (o.secret != null) "1" else "0" }, .{ "GIT_CONFIG_KEY_0", s[0] }, .{ "GIT_CONFIG_VALUE_0", s[1] } };
        @memcpy(out[0..all.len], &all);
        // An empty name would still count as a name.
        if (o.index) |x| out[all.len] = .{ "GIT_INDEX_FILE", x };
        return out[0 .. all.len + @intFromBool(o.index != null)];
    }

    /// Refs that nobody else can move until `finish`. If this process dies, Git lets go of them and
    /// they stay as they were.
    pub const Held = struct {
        child: sys.Child,

        /// Make the prepared updates, or drop them.
        pub fn finish(self: *Held, commit: bool) Error!void {
            sys.writeAll(self.child.stdin, if (commit) "commit\n" else "abort\n") catch {};
            self.child.closeStdin();
            // Git answers before it ends, and fails when nobody listens.
            var sink: [64]u8 = undefined;
            while (c.read(self.child.stdout, &sink, sink.len) > 0) {}
            if (self.child.wait() != 0) return error.GitFailed;
        }
    };

    /// Check and lock the refs named by `updates`, in the format of `git update-ref --stdin`.
    pub fn hold(self: Repo, updates: []const u8) Error!Held {
        var env: Env = undefined;
        var child = sys.spawn(self.gpa, &.{ "git", "--git-dir", self.dir, "update-ref", "--stdin" }, .{ .env = environment(&env, .{}), .stdin = true }) catch return error.SpawnFailed;
        errdefer _ = child.wait();
        for ([_][]const u8{ "start\n", updates, "prepare\n" }) |x| sys.writeAll(child.stdin, x) catch return error.GitFailed;
        const want = "start: ok\nprepare: ok\n";
        var got: [want.len]u8 = undefined;
        var n: usize = 0;
        while (n < want.len) {
            if (!sys.waitReadable(child.stdout, 10_000)) {
                child.kill();
                return error.TimedOut;
            }
            const k = c.read(child.stdout, got[n..].ptr, want.len - n);
            if (k <= 0) return error.GitFailed;
            n += @intCast(k);
        }
        return if (std.mem.eql(u8, &got, want)) .{ .child = child } else error.GitFailed;
    }

    pub fn ok(self: Repo, args: []const []const u8) bool {
        const r = self.attempt(args, "") catch return false;
        self.gpa.free(r.stdout);
        return r.code == 0;
    }

    pub fn do(self: Repo, args: []const []const u8) Error!void {
        self.gpa.free(try self.run(args, ""));
    }

    /// The object a revision names, or null when there is none.
    pub fn resolve(self: Repo, rev: []const u8) Error!?Oid {
        const r = try self.attempt(&.{ "rev-parse", "--verify", "--quiet", "--end-of-options", rev }, "");
        defer self.gpa.free(r.stdout);
        if (r.code != 0 or r.stdout.len < 40) return null;
        return tree.parseOid(r.stdout[0..40]);
    }

    pub fn treeOf(self: Repo, commit: Oid) Error!?Oid {
        var b: [48]u8 = undefined;
        return self.resolve(std.fmt.bufPrint(&b, "{s}^{{tree}}", .{&tree.oidHex(commit)}) catch unreachable);
    }

    pub fn commitTime(self: Repo, commit: Oid) Error!i64 {
        const out = try self.run(&.{ "show", "-s", "--format=%ct", &tree.oidHex(commit) }, "");
        defer self.gpa.free(out);
        return std.fmt.parseInt(i64, std.mem.trim(u8, out, "\n "), 10) catch error.GitFailed;
    }

    pub fn isAncestor(self: Repo, old: Oid, new: Oid) bool {
        return std.mem.eql(u8, &old, &new) or self.ok(&.{ "merge-base", "--is-ancestor", &tree.oidHex(old), &tree.oidHex(new) });
    }

    /// Move a ref from an exact old value; null means it must not exist yet.
    pub fn moveRef(self: Repo, ref: []const u8, new: Oid, old: ?Oid) Error!void {
        const zero: [40]u8 = @splat('0');
        const before = if (old) |o| tree.oidHex(o) else zero;
        return self.do(&.{ "update-ref", "-m", "smithers", ref, &tree.oidHex(new), &before });
    }

    pub fn setRef(self: Repo, ref: []const u8, new: Oid) Error!void {
        return self.do(&.{ "update-ref", ref, &tree.oidHex(new) });
    }
};

/// True for a name Git accepts as a branch, checked without running Git.
pub fn validBranch(name: []const u8) bool {
    if (name.len == 0 or name.len > 200 or name[0] == '-' or std.mem.eql(u8, name, "@") or std.mem.eql(u8, name, "HEAD")) return false;
    if (std.mem.endsWith(u8, name, ".") or std.mem.indexOf(u8, name, "..") != null or std.mem.indexOf(u8, name, "@{") != null) return false;
    for (name) |ch| switch (ch) {
        0...0x20, 0x7f, '~', '^', ':', '?', '*', '[', '\\' => return false,
        else => {},
    };
    var it = std.mem.splitScalar(u8, name, '/');
    while (it.next()) |s| if (s.len == 0 or s[0] == '.' or std.mem.endsWith(u8, s, ".lock")) return false;
    return true;
}

/// A remote URL without the user and password some people keep in it. Null when there is none.
pub fn withoutCredential(buf: []u8, url: []const u8) ?[]const u8 {
    const scheme = std.mem.indexOf(u8, url, "://") orelse return null;
    const s = url[0..scheme];
    // In ssh the user is part of the address and never a secret.
    const web = std.ascii.eqlIgnoreCase(s, "http") or std.ascii.eqlIgnoreCase(s, "https") or std.ascii.eqlIgnoreCase(s, "ftp") or std.ascii.eqlIgnoreCase(s, "ftps");
    const rest = url[scheme + 3 ..];
    const end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const at = std.mem.lastIndexOfScalar(u8, rest[0..end], '@') orelse return null;
    if (!web) {
        const colon = std.mem.indexOfScalar(u8, rest[0..at], ':') orelse return null;
        return std.fmt.bufPrint(buf, "{s}://{s}{s}", .{ s, rest[0..colon], rest[at..] }) catch "";
    }
    return std.fmt.bufPrint(buf, "{s}://{s}", .{ s, rest[at + 1 ..] }) catch "";
}

test "credentials leave a remote URL, addresses stay" {
    var b: [200]u8 = undefined;
    const e = std.testing.expectEqualStrings;
    try e("https://github.com/a/b.git", withoutCredential(&b, "https://user:ghp_x@github.com/a/b.git").?);
    try e("https://github.com/a/b", withoutCredential(&b, "https://ghp_x@github.com/a/b").?);
    try e("https://h/a@b", withoutCredential(&b, "https://p@ss@h/a@b").?);
    try e("ssh://git@h/a", withoutCredential(&b, "ssh://git:pw@h/a").?);
    for ([_][]const u8{ "https://github.com/a/b.git", "git@github.com:a/b.git", "ssh://git@h:22/a", "/srv/a@b", "https://h/a@b" }) |u| try std.testing.expectEqual(@as(?[]const u8, null), withoutCredential(&b, u));
}

// ---------------------------------------------------------------------------------------------
// Index

/// Writes a Git index (version 2) for a tree nobody has opened yet. Each entry's size and time are
/// what the mount reports, which is all Git compares under `core.checkStat=minimal`.
pub const IndexWriter = struct {
    gpa: std.mem.Allocator,
    out: std.ArrayListUnmanaged(u8) = .empty,
    /// Flat cache-tree directory records, emitted linearly in `finish()` (O(dirs), zero shifting).
    dirs: std.ArrayListUnmanaged(DirRec) = .empty,
    dir_names: std.ArrayListUnmanaged(u8) = .empty,
    count: u32 = 0,

    const DirRec = struct {
        name_off: u32,
        name_len: u32,
        entries: u32 = 0,
        subdirs: u32 = 0,
        oid: Oid = tree.zero_oid,
    };

    pub fn init(gpa: std.mem.Allocator) error{OutOfMemory}!IndexWriter {
        var self = IndexWriter{ .gpa = gpa };
        try self.out.ensureTotalCapacity(gpa, 4096);
        self.out.appendSliceAssumeCapacity("DIRC\x00\x00\x00\x02\x00\x00\x00\x00");
        return self;
    }

    pub fn deinit(self: *IndexWriter) void {
        self.out.deinit(self.gpa);
        self.dirs.deinit(self.gpa);
        self.dir_names.deinit(self.gpa);
    }

    pub fn file(self: *IndexWriter, path: []const u8, mode: u32, size: u64, oid: Oid, mtime_ns: i64) error{OutOfMemory}!void {
        const s: u32 = @truncate(@as(u64, @bitCast(@divFloor(mtime_ns, std.time.ns_per_s))));
        const ns: u32 = @intCast(@mod(mtime_ns, std.time.ns_per_s));
        const raw_len = 62 + path.len;
        const pad = 8 - (raw_len % 8);
        const total = raw_len + pad;
        const dst = try self.out.addManyAsSlice(self.gpa, total);
        std.mem.writeInt(u32, dst[0..4], s, .big);
        std.mem.writeInt(u32, dst[4..8], ns, .big);
        std.mem.writeInt(u32, dst[8..12], s, .big);
        std.mem.writeInt(u32, dst[12..16], ns, .big);
        @memset(dst[16..24], 0);
        std.mem.writeInt(u32, dst[24..28], mode, .big);
        @memset(dst[28..36], 0);
        std.mem.writeInt(u32, dst[36..40], @truncate(size), .big);
        dst[40..60].* = oid;
        const flags: u16 = @intCast(@min(path.len, 0xfff));
        std.mem.writeInt(u16, dst[60..62], flags, .big);
        @memcpy(dst[62..][0..path.len], path);
        @memset(dst[62 + path.len .. total], 0);
        self.count += 1;
    }

    /// Begin a directory; finish it with `endDir` once its entries are written.
    pub fn beginDir(self: *IndexWriter, name: []const u8) error{OutOfMemory}!struct { idx: usize, first: u32 } {
        const name_off: u32 = @intCast(self.dir_names.items.len);
        try self.dir_names.appendSlice(self.gpa, name);
        const idx = self.dirs.items.len;
        try self.dirs.append(self.gpa, .{ .name_off = name_off, .name_len = @intCast(name.len) });
        return .{ .idx = idx, .first = self.count };
    }

    pub fn endDir(self: *IndexWriter, d: anytype, subdirs: u32, oid: Oid) void {
        const rec = &self.dirs.items[d.idx];
        rec.entries = self.count - d.first;
        rec.subdirs = subdirs;
        rec.oid = oid;
    }

    /// `token` is what Git will hand back when it asks what changed since this index was written.
    pub fn finish(self: *IndexWriter, token: []const u8) error{OutOfMemory}![]const u8 {
        std.mem.writeInt(u32, self.out.items[8..12], self.count, .big);
        try self.out.appendSlice(self.gpa, "TREE");
        const tree_len_at = self.out.items.len;
        try self.int(&self.out, 0);
        const tree_start = self.out.items.len;
        try self.out.ensureUnusedCapacity(self.gpa, self.dir_names.items.len + self.dirs.items.len * 36 + 64 + token.len);
        for (self.dirs.items) |rec| {
            const nm = self.dir_names.items[rec.name_off..][0..rec.name_len];
            try self.out.appendSlice(self.gpa, nm);
            try self.out.append(self.gpa, 0);
            var b: [44]u8 = undefined;
            const head = std.fmt.bufPrint(&b, "{d} {d}\n", .{ rec.entries, rec.subdirs }) catch unreachable;
            @memcpy(b[head.len..][0..20], &rec.oid);
            try self.out.appendSlice(self.gpa, b[0 .. head.len + 20]);
        }
        std.mem.writeInt(u32, self.out.items[tree_len_at..][0..4], @intCast(self.out.items.len - tree_start), .big);
        // Every entry is known to be unchanged: an empty bitmap of the ones that are not.
        try self.out.appendSlice(self.gpa, "FSMN");
        try self.int(&self.out, @intCast(4 + token.len + 1 + 4 + 20));
        try self.int(&self.out, 2);
        try self.out.appendSlice(self.gpa, token);
        try self.out.append(self.gpa, 0);
        for ([_]u32{ 20, 0, 1, 0, 0, 0 }) |v| try self.int(&self.out, v);
        var sum: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(self.out.items, &sum, .{});
        try self.out.appendSlice(self.gpa, &sum);
        return self.out.items;
    }

    fn int(self: *IndexWriter, list: *std.ArrayListUnmanaged(u8), v: u32) error{OutOfMemory}!void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try list.appendSlice(self.gpa, &b);
    }
};
