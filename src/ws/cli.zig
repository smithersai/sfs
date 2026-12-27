//! The `sfs` command. It asks the daemon, starting it first when needed, and prints the answer.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const workspace = @import("workspace.zig");
const daemon = @import("daemon.zig");
const Fault = workspace.Fault;

const usage =
    \\Usage: sfs [command] [--json]
    \\
    \\  sfs                               start if stopped, and show what is unsaved
    \\  sfs add <path or URL> [--name x]  show a repository in ~/s
    \\  sfs restore <project>/<branch>    bring back edits of a removed folder
    \\  sfs login [--hub <address>]       save commits to a Hub; reads SFS_TOKEN or asks
    \\  sfs logout                        forget this machine's sign-in
    \\  sfs stop                          unmount ~/s; everything stays on disk
    \\
    \\Branches need no command: mkdir ~/s/<project>/<branch>
    \\
;

const agents_note =
    \\
    \\## Smithers FS
    \\
    \\- Start branch (`origin`'s newest `main`): `mkdir ~/s/<project>/<branch> && cd ~/s/<project>/<branch>`.
    \\- Open existing/colleague branch: `cd ~/s/<project>/<branch>` (`/` is `-`, so `feat/x` is `feat-x`; `mkdir feat-x` makes `feat-x`). Do not use `git switch`.
    \\- Newest `main`: `main/` updates while clean; pull into a branch with `git pull origin main`.
    \\- Commit: `git add <files> && git commit -m "<msg>"` (local commit, then Cloud upload).
    \\- Open PR: `origin` is the repo's remote (`git push -u origin HEAD && gh pr create`).
    \\- Discard edits: `git restore --staged --worktree <paths>` and `rm` untracked files you created.
    \\- Free space: `rm -rf ~/s/<project>/<branch>` (keeps commits; 7-day trash, `sfs restore <project>/<branch>`).
    \\- Refused save: run `sfs --json`, check `data.issues` for your branch, run `fix` only if `needsPerson` is `false`; else stop for a person.
    \\
;

/// True when `args` belong to this command and not to the older daemon's.
pub fn handles(args: []const []const u8) bool {
    if (args.len == 0) return true;
    for ([_][]const u8{ "add", "restore", "login", "logout", "stop", "serve", "fsmonitor-query", "renew", "help", "--json", "--help", "-h" }) |x| if (std.mem.eql(u8, args[0], x)) return true;
    return false;
}

const Out = struct {
    fn text(comptime f: []const u8, args: anytype) void {
        write(1, f, args);
    }
    fn write(fd: sys.Fd, comptime f: []const u8, args: anytype) void {
        const s = std.fmt.allocPrint(std.heap.c_allocator, f, args) catch return;
        defer std.heap.c_allocator.free(s);
        sys.writeAll(fd, s) catch {};
    }
};

fn exitCode(code: []const u8) u8 {
    if (std.mem.eql(u8, code, "usage")) return 2;
    if (std.mem.eql(u8, code, "offline")) return 3;
    for ([_][]const u8{ "sign_in_refused", "clone_failed", "stale_mount" }) |x| if (std.mem.eql(u8, code, x)) return 4;
    return 1;
}

fn refuse(json: bool, f: Fault) u8 {
    if (json) {
        const s = std.json.Stringify.valueAlloc(std.heap.c_allocator, .{ .ok = false, .@"error" = f }, .{}) catch return 1;
        Out.text("{s}\n", .{s});
    } else {
        Out.write(2, "{s}\n", .{f.message});
        if (f.fix) |x| Out.write(2, "Run: {s}\n", .{x});
    }
    return exitCode(f.code);
}

pub fn main(args: []const []const u8) u8 {
    var arena = std.heap.ArenaAllocator.init(std.heap.c_allocator);
    defer arena.deinit();
    return command(arena.allocator(), args) catch |e| refuse(false, .{ .message = @errorName(e) });
}

fn parseOperation(words: []const []const u8) ?daemon.Request.Op {
    if (words.len == 0) return .status;
    const op = std.meta.stringToEnum(daemon.Request.Op, words[0]) orelse return null;
    const wanted: usize = switch (op) {
        .add, .restore => 2,
        .login, .logout, .stop => 1,
        .status, .ping, .changes => return null,
    };
    return if (words.len == wanted) op else null;
}

test "workspace CLI rejects unknown and daemon-only operations regardless of word count" {
    var words: [99][]const u8 = @splat("arg");
    for ([_][]const u8{ "unknown", "ping", "changes" }) |name| {
        words[0] = name;
        try std.testing.expect(parseOperation(words[0..1]) == null);
        try std.testing.expect(parseOperation(&words) == null);
    }
    try std.testing.expect(parseOperation(&.{}) == .status);
    try std.testing.expect(parseOperation(&.{"stop"}) == .stop);
    try std.testing.expect(parseOperation(&.{ "add", "repo" }) == .add);
    try std.testing.expect(parseOperation(&.{"restore"}) == null);
}

fn command(a: std.mem.Allocator, args: []const []const u8) !u8 {
    if (args.len > 0 and std.mem.eql(u8, args[0], "fsmonitor-query")) return changes(a, args[1..]);
    if (args.len > 0 and std.mem.eql(u8, args[0], "renew")) {
        var in: std.ArrayListUnmanaged(u8) = .empty;
        while (true) {
            const room = try in.addManyAsSlice(a, 64 << 10);
            const n = c.read(0, room.ptr, room.len);
            in.items.len -= room.len - @as(usize, @intCast(@max(n, 0)));
            if (n <= 0) break;
        }
        daemon.renew(a, in.items);
        return 0;
    }
    const paths = daemon.Paths.find(a) catch |e| return refuse(false, .{ .message = if (e == error.NotAbsolute) "SFS_HOME and SFS_MOUNT must be absolute paths." else "The home folder cannot be found." });
    if (args.len > 0 and std.mem.eql(u8, args[0], "serve")) {
        daemon.serve(std.heap.c_allocator, paths, 1) catch return 1;
        return 0;
    }
    var json = false;
    var name: ?[]const u8 = null;
    var hub: ?[]const u8 = null;
    var words: std.ArrayListUnmanaged([]const u8) = .empty;
    var bad = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const x = args[i];
        if (std.mem.eql(u8, x, "--json")) json = true else if (std.mem.eql(u8, x, "--help") or std.mem.eql(u8, x, "-h") or std.mem.eql(u8, x, "help")) {
            Out.text("{s}", .{usage});
            return 0;
        } else if (std.mem.eql(u8, x, "--name") and i + 1 < args.len) {
            i += 1;
            name = args[i];
        } else if (std.mem.eql(u8, x, "--hub") and i + 1 < args.len) {
            i += 1;
            hub = args[i];
        } else if (x.len > 0 and x[0] == '-') bad = true else try words.append(a, x);
    }
    const parsed = parseOperation(words.items);
    if (bad or parsed == null or (name != null and parsed != .add) or (hub != null and parsed != .login)) {
        if (json) return refuse(true, .{ .code = "usage", .message = "That is not an sfs command.", .fix = "sfs help" });
        Out.write(2, "{s}", .{usage});
        return 2;
    }
    const op = parsed.?;
    var q = daemon.Request{ .op = op, .name = name };
    if (words.items.len == 2) q.target = words.items[1];
    switch (op) {
        .add => if (!workspace.isUrl(q.target)) {
            var buf: [c.PATH_MAX]u8 = undefined;
            q.target = try a.dupe(u8, std.mem.sliceTo(realpath((try a.dupeSentinel(u8, q.target, 0)).ptr, &buf) orelse return refuse(json, .{ .code = "not_found", .message = try std.fmt.allocPrint(a, "There is no folder {s}.", .{q.target}) }), 0));
        },
        .restore => {
            // A path to the folder is as good as its name.
            if (std.mem.startsWith(u8, q.target, paths.mount) and q.target.len > paths.mount.len) q.target = q.target[paths.mount.len + 1 ..];
            q.target = std.mem.trimEnd(u8, q.target, "/");
            if (std.mem.count(u8, q.target, "/") != 1) return refuse(json, .{ .code = "usage", .message = "Name the folder as <project>/<branch>.", .fix = "sfs restore <project>/<branch>" });
        },
        .login => {
            q.target = hub orelse daemon.env("SFS_HUB") orelse return refuse(json, .{ .code = "usage", .message = "Say which Hub to sign in to.", .fix = "sfs login --hub https://<address>" });
            q.token = daemon.env("SFS_TOKEN") orelse askToken(a) catch return refuse(json, .{ .code = "sign_in_refused", .message = "There is no token to sign in with.", .fix = "SFS_TOKEN=<token> sfs login --hub <address>" });
        },
        .stop, .logout => if (sys.connectUnix(try std.fmt.allocPrint(a, "{s}/ctl.sock", .{paths.home}))) |fd| sys.close(fd) else |_| {
            if (op == .stop) {
                if (json) Out.text("{{\"ok\":true,\"data\":null}}\n", .{}) else Out.text("Smithers FS is not running.\n", .{});
                return 0;
            }
        },
        else => {},
    }
    var fault = Fault{};
    const reply = ask(a, paths, q, &fault) catch |e| if (op == .stop and e == error.NoAnswer) "{\"ok\":true,\"data\":null}" else return refuse(json, if (e == error.Reported) fault else .{ .message = try std.fmt.allocPrint(a, "Smithers FS did not answer ({t}). {s}/log has the details.", .{ e, paths.home }) });
    const Head = struct { ok: bool, @"error": ?Fault = null };
    if (op == .stop and std.mem.startsWith(u8, reply, "{\"ok\":true")) _ = daemon.waitEnded(paths.home, 15_000);
    const head = try std.json.parseFromSliceLeaky(Head, a, reply, .{ .ignore_unknown_fields = true });
    if (head.ok and (op == .add or op == .restore)) {
        // The new folder must be there for the next command.
        const slash = std.mem.indexOfScalar(u8, q.target, '/') orelse 0;
        daemon.renew(a, try std.fmt.allocPrint(a, "{s}\x00{s}/{s}\x00{s}/{s}", .{ paths.mount, paths.mount, if (op == .add) "" else q.target[0..slash], paths.mount, if (op == .add) "" else q.target }));
    }
    if (!head.ok) return refuse(json, head.@"error" orelse .{});
    if (json) {
        Out.text("{s}\n", .{std.mem.trimEnd(u8, reply, "\n")});
        return 0;
    }
    switch (op) {
        .status => try showStatus(a, (try std.json.parseFromSliceLeaky(struct { data: workspace.Workspace.Status }, a, reply, .{ .ignore_unknown_fields = true })).data),
        .add => {
            const d = (try std.json.parseFromSliceLeaky(struct { data: struct { folder: []const u8, stripped: []const []const u8 } }, a, reply, .{ .ignore_unknown_fields = true })).data;
            Out.text("{s}\nNew branch: mkdir {s}/<branch>\n", .{ d.folder, d.folder });
            for (d.stripped) |x| Out.text("The address of remote {s} had a password, which was left out. Git asks your credential helper instead.\n", .{x});
            if (!workspace.isUrl(q.target)) offerNote(a, q.target);
        },
        .restore => Out.text("{s}\n", .{(try std.json.parseFromSliceLeaky(struct { data: struct { folder: []const u8 } }, a, reply, .{ .ignore_unknown_fields = true })).data.folder}),
        .login => Out.text("Signed in as {s}. Earlier commits upload in the background; run sfs to see them.\n", .{(try std.json.parseFromSliceLeaky(struct { data: struct { account: ?[]const u8 } }, a, reply, .{ .ignore_unknown_fields = true })).data.account orelse "this machine"}),
        .logout => Out.text("Signed out. Commits and edits stay on this machine.\n", .{}),
        .stop => Out.text("Stopped. Commits and edits stay on disk; run sfs to see them again.\n", .{}),
        else => {},
    }
    return 0;
}

extern "c" fn realpath(path: [*:0]const u8, out: [*]u8) ?[*:0]u8;

/// Send one request, starting the daemon when nobody answers.
fn ask(a: std.mem.Allocator, paths: daemon.Paths, q: daemon.Request, fault: *Fault) ![]const u8 {
    const sock = try std.fmt.allocPrint(a, "{s}/ctl.sock", .{paths.home});
    const fd = sys.connectUnix(sock) catch blk: {
        try startDaemon(a, fault);
        // Another command may have started it a moment earlier; then it is not listening yet.
        const until = sys.monoMs() + 30_000;
        while (true) {
            if (sys.connectUnix(sock)) |fd| break :blk fd else |e| if (sys.monoMs() > until) return e;
            sys.sleepMs(20);
        }
    };
    defer sys.close(fd);
    try sys.writeAll(fd, try std.json.Stringify.valueAlloc(a, q, .{}));
    try sys.writeAll(fd, "\n");
    // Adding a large repository from a URL takes as long as Git needs.
    const r = try daemon.readLine(a, fd, 60 * std.time.ms_per_min);
    return if (r.len == 0) error.NoAnswer else r;
}

fn startDaemon(a: std.mem.Allocator, fault: *Fault) !void {
    var envs: std.ArrayListUnmanaged([2][]const u8) = .empty;
    for ([_][:0]const u8{ "SFS_HOME", "SFS_MOUNT", "SFS_BUDGET", "SFS_NO_MOUNT", "SSH_AUTH_SOCK" }) |k| if (daemon.env(k)) |v| try envs.append(a, .{ k, v });
    var child = try sys.spawn(std.heap.c_allocator, &.{ try daemon.exePath(a), "serve" }, .{ .env = envs.items, .detach = true });
    defer sys.close(child.stdout);
    child.stdin = -1;
    const line = try daemon.readLine(a, child.stdout, 60_000);
    const Head = struct { ok: bool, @"error": ?Fault = null };
    const h = std.json.parseFromSliceLeaky(Head, a, line, .{ .ignore_unknown_fields = true }) catch return error.DidNotStart;
    if (h.ok) return;
    fault.* = h.@"error" orelse .{};
    return error.Reported;
}

/// Git's hook: `fsmonitor-query <version> <token>`, in the top folder of the branch.
fn changes(a: std.mem.Allocator, args: []const []const u8) !u8 {
    if (args.len != 2 or !std.mem.eql(u8, args[0], "2")) return 1;
    var buf: [c.PATH_MAX]u8 = undefined;
    const cwd = std.mem.sliceTo(c.getcwd(&buf, buf.len) orelse return 1, 0);
    // Avoid `Paths.find()`'s two `mkdirp`+`realpath` calls on every `git status`: look up `home` directly.
    var hbuf: [c.PATH_MAX]u8 = undefined;
    const raw_home = if (daemon.env("SFS_HOME")) |v|
        v
    else blk: {
        const user = daemon.env("HOME") orelse return 1;
        break :blk std.fmt.bufPrint(&hbuf, "{s}/.sfs", .{user}) catch return 1;
    };
    const trimmed = std.mem.trimEnd(u8, raw_home, "/");
    if (trimmed.len == 0 or trimmed[0] != '/') return 1;
    var sbuf: [c.PATH_MAX]u8 = undefined;
    const sock = std.fmt.bufPrint(&sbuf, "{s}/ctl.sock", .{trimmed}) catch return 1;
    // Never start a daemon from here: with none running there is no folder to ask about.
    const fd = sys.connectUnix(sock) catch blk: {
        // Fall back to `realpath` if `SFS_HOME` goes through a symlink (e.g. `/tmp` -> `/private/tmp`).
        var hzbuf: [c.PATH_MAX]u8 = undefined;
        var rbuf: [c.PATH_MAX]u8 = undefined;
        const hz = std.fmt.bufPrintSentinel(&hzbuf, "{s}", .{trimmed}, 0) catch return 1;
        const rp = realpath(hz.ptr, &rbuf) orelse return 1;
        const sock2 = std.fmt.bufPrint(&sbuf, "{s}/ctl.sock", .{std.mem.sliceTo(rp, 0)}) catch return 1;
        break :blk sys.connectUnix(sock2) catch return 1;
    };
    defer sys.close(fd);
    try sys.writeAll(fd, try std.json.Stringify.valueAlloc(a, daemon.Request{ .op = .changes, .target = cwd, .token = args[1] }, .{}));
    try sys.writeAll(fd, "\n");
    var got: std.ArrayListUnmanaged(u8) = .empty;
    while (sys.waitReadable(fd, 10_000)) {
        const room = try got.addManyAsSlice(a, 64 << 10);
        const n = c.read(fd, room.ptr, room.len);
        got.items.len -= room.len - @as(usize, @intCast(@max(n, 0)));
        if (n <= 0) break;
    }
    // The length, a line end, and that many bytes. Anything less makes Git look for itself.
    const line = std.mem.indexOfScalar(u8, got.items, '\n') orelse return 1;
    const len = std.fmt.parseInt(usize, got.items[0..line], 10) catch return 1;
    if (got.items.len - line - 1 != len) return 1;
    try sys.writeAll(1, got.items[line + 1 ..]);
    return 0;
}

fn askToken(a: std.mem.Allocator) ![]const u8 {
    if (c.isatty(0) == 0) return error.NoTerminal;
    Out.write(2, "Token: ", .{});
    const old = try std.posix.tcgetattr(0);
    var quiet = old;
    quiet.lflag.ECHO = false;
    try std.posix.tcsetattr(0, .NOW, quiet);
    defer std.posix.tcsetattr(0, .NOW, old) catch {};
    var buf: [8192]u8 = undefined;
    const n = c.read(0, &buf, buf.len);
    Out.write(2, "\n", .{});
    const t = std.mem.trim(u8, buf[0..@intCast(@max(n, 0))], " \r\n");
    return if (t.len == 0) error.Empty else a.dupe(u8, t);
}

/// The only file in the person's checkout this program ever writes, and only on a yes.
fn offerNote(a: std.mem.Allocator, repo: []const u8) void {
    if (c.isatty(0) == 0 or c.isatty(1) == 0) return;
    const path = std.fmt.allocPrintSentinel(a, "{s}/AGENTS.md", .{repo}, 0) catch return;
    if (sys.readFile(a, c.AT.FDCWD, path, 16 << 20)) |old| {
        if (std.mem.indexOf(u8, old, "## Smithers FS") != null) return;
    } else |_| {}
    Out.text("Tell coding agents about it in {s}? [y/N] ", .{path});
    var buf: [16]u8 = undefined;
    const n = c.read(0, &buf, buf.len);
    if (n < 1 or std.ascii.toLower(buf[0]) != 'y') return;
    const fd = sys.open(c.AT.FDCWD, path, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o644) catch return;
    defer sys.close(fd);
    sys.writeAll(fd, agents_note) catch {};
}

fn size(buf: []u8, n: u64) []const u8 {
    return (if (n < 1_000_000) std.fmt.bufPrint(buf, "{d} KB", .{n / 1000}) else if (n < 1_000_000_000) std.fmt.bufPrint(buf, "{d} MB", .{n / 1_000_000}) else std.fmt.bufPrint(buf, "{d}.{d} GB", .{ n / 1_000_000_000, n % 1_000_000_000 / 100_000_000 })) catch "?";
}

fn showStatus(a: std.mem.Allocator, s: workspace.Workspace.Status) !void {
    var b1: [32]u8 = undefined;
    var out: std.ArrayListUnmanaged(u8) = .empty;
    try out.print(a, "{s}  {s}  {s} used  ", .{ s.folder, s.account orelse "not signed in", size(&b1, s.usedBytes) });
    if (s.account != null and !s.online) try out.appendSlice(a, "offline  ");
    if (s.issues.len == 0) try out.appendSlice(a, "no issues\n") else try out.print(a, "{d} issue{s}\n", .{ s.issues.len, if (s.issues.len == 1) "" else "s" });
    if (s.projects.len == 0) try out.appendSlice(a, "No projects yet. Run: sfs add <path or URL>\n");
    for (s.projects) |p| {
        try out.print(a, "{s}\n", .{p.project});
        var wide: usize = 0;
        for (p.branches) |x| wide = @max(wide, x.folder.len);
        for (p.branches) |x| {
            try out.print(a, "  {s}", .{x.folder});
            try out.appendNTimes(a, ' ', wide - x.folder.len + 2);
            const e = std.mem.eql;
            if (x.edits > 0) {
                try out.print(a, "{d}{s} unsaved edit{s} (", .{ x.edits, if (x.edits >= @import("scan.zig").max_edits) "+" else "", if (x.edits == 1) "" else "s" });
                for (x.editedFiles, 0..) |f, i| try out.print(a, "{s}{s}", .{ if (i > 0) ", " else "", f });
                try out.appendSlice(a, if (x.edits > x.editedFiles.len) ", …)" else ")");
            } else if (e(u8, x.state, "unsaved")) {
                try out.print(a, "{d} commit{s} not in the cloud yet", .{ x.unsavedCommits, if (x.unsavedCommits == 1) "" else "s" });
            } else if (e(u8, x.state, "local")) {
                try out.appendSlice(a, "committed on this machine");
            } else if (e(u8, x.state, "cloud")) {
                try out.appendSlice(a, "in the cloud");
            } else try out.appendSlice(a, x.state);
            if (e(u8, x.branch, p.main)) if (p.mainCheckedAt) |t| {
                const min = @divFloor(@divFloor(sys.nowNs(), std.time.ns_per_ms) - t, 60_000);
                if (min >= 15) try out.print(a, "  origin last read {d} {s} ago", .{ if (min < 120) min else @divFloor(min, 60), if (min < 120) "minutes" else "hours" });
            };
            try out.append(a, '\n');
        }
    }
    for (s.removed) |x| try out.print(a, "removed: {s}/{s}, {d} edit{s}. Bring back: sfs restore {s}/{s}\n", .{ x.project, x.folder, x.edits, if (x.edits == 1) "" else "s", x.project, x.folder });
    for (s.issues) |x| {
        try out.print(a, "\n{s}{s}{s}\n", .{ x.branch, if (x.branch.len > 0) ": " else "", x.message });
        if (x.fix) |f| try out.print(a, "Run: {s}\n", .{f});
    }
    try sys.writeAll(1, out.items);
}
