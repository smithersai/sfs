//! The background program behind `~/s`: it mounts the folder, answers the kernel, and answers `sfs`
//! and Git over a second private socket.
//!
//! One request is one JSON line. The answer is one JSON line, except for `changes`, which Git's
//! hook asks on every command and which answers with Git's own format.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const nfs = @import("nfs.zig");
const mount = @import("mount.zig");
const undo = @import("undo.zig");
const workspace = @import("workspace.zig");
const Workspace = workspace.Workspace;

pub const Request = struct {
    op: Op,
    target: []const u8 = "",
    name: ?[]const u8 = null,
    token: []const u8 = "",
    pub const Op = enum { status, add, restore, login, logout, stop, changes, ping };
};

/// Paths of one installation, all absolute and free of symbolic links.
pub const Paths = struct {
    home: [:0]const u8,
    mount: [:0]const u8,

    /// `SFS_HOME` holds the state, `~/.sfs` by default. `SFS_MOUNT` moves the folder itself, `~/s`.
    pub fn find(a: std.mem.Allocator) !Paths {
        const user = env("HOME") orelse return error.NoHome;
        return .{
            .home = try real(a, env("SFS_HOME") orelse try std.fmt.allocPrint(a, "{s}/.sfs", .{user})),
            .mount = try real(a, env("SFS_MOUNT") orelse try std.fmt.allocPrint(a, "{s}/s", .{user})),
        };
    }

    /// Resolve the parent only: the folder itself may be a mount that does not answer.
    fn real(a: std.mem.Allocator, path: []const u8) ![:0]const u8 {
        const t = std.mem.trimEnd(u8, path, "/");
        const i = std.mem.lastIndexOfScalar(u8, t, '/') orelse return error.NotAbsolute;
        if (t[0] != '/') return error.NotAbsolute;
        const dir = try a.dupeSentinel(u8, if (i == 0) "/" else t[0..i], 0);
        sys.mkdirp(c.AT.FDCWD, dir, 0o755) catch |e| if (e != error.Exists) return e;
        var buf: [c.PATH_MAX]u8 = undefined;
        const r = realpath(dir.ptr, &buf) orelse return error.NotFound;
        const top = std.mem.sliceTo(r, 0);
        return std.fmt.allocPrintSentinel(a, "{s}/{s}", .{ if (top.len == 1) "" else top, t[i + 1 ..] }, 0);
    }
};
extern "c" fn realpath(path: [*:0]const u8, out: [*]u8) ?[*:0]u8;
extern "c" fn _NSGetExecutablePath(buf: [*]u8, size: *u32) c_int;

pub fn env(name: [:0]const u8) ?[]const u8 {
    const v = std.mem.sliceTo(c.getenv(name.ptr) orelse return null, 0);
    return if (v.len > 0) v else null;
}

/// Where this program is, for the daemon to be started and for Git to call.
pub fn exePath(a: std.mem.Allocator) ![]const u8 {
    var buf: [c.PATH_MAX]u8 = undefined;
    var out: [c.PATH_MAX]u8 = undefined;
    var n: u32 = buf.len;
    if (_NSGetExecutablePath(&buf, &n) != 0) return error.NameTooLong;
    return a.dupe(u8, std.mem.sliceTo(realpath(@ptrCast(&buf), &out) orelse return error.NotFound, 0));
}

/// `10G`, `500M`, or bytes.
pub fn parseSize(s: []const u8) ?u64 {
    if (s.len == 0) return null;
    const t = std.mem.trimEnd(u8, s, "iB");
    if (t.len == 0) return null;
    const shift: u6 = switch (std.ascii.toUpper(t[t.len - 1])) {
        'K' => 10,
        'M' => 20,
        'G' => 30,
        'T' => 40,
        else => return std.fmt.parseInt(u64, t, 10) catch null,
    };
    const n = std.fmt.parseInt(u64, t[0 .. t.len - 1], 10) catch return null;
    return std.math.shlExact(u64, n, shift) catch null;
}

var signaled = std.atomic.Value(bool).init(false);
fn onSignal(_: std.posix.SIG) callconv(.c) void {
    signaled.store(true, .release);
}

const Daemon = struct {
    gpa: std.mem.Allocator,
    paths: Paths,
    ws: *Workspace,
    server: nfs.Server,
    sock: [:0]const u8,
    mounting: bool,
    mount_mu: sys.Mutex = .{},
    /// Under `mount_mu`: the folder is gone for good, so no request may put it back.
    ending: bool = false,
    talking: std.atomic.Value(u32) = .init(0),
    done: std.atomic.Value(bool) = .init(false),

    /// Put the folder in place, unless it already is.
    fn ensureMounted(self: *Daemon, fault: *workspace.Fault) !void {
        if (!self.mounting) return;
        self.mount_mu.lock();
        defer self.mount_mu.unlock();
        if (self.ending) {
            fault.* = .{ .code = "stopping", .message = "Smithers FS is stopping.", .fix = "sfs" };
            return error.Reported;
        }
        var buf: [1024]u8 = undefined;
        if (mount.socketAt(self.paths.mount, &buf)) |s| if (std.mem.eql(u8, s, self.sock)) return;
        self.ws.mounted.store(false, .release);
        sys.mkdir(c.AT.FDCWD, self.paths.mount, 0o700) catch |e| if (e != error.Exists) return e;
        var it = sys.DirIter.init(c.AT.FDCWD, self.paths.mount) catch {
            fault.* = .{ .code = "folder_in_use", .message = "The place for the folder is not a folder." };
            return error.Reported;
        };
        defer it.deinit();
        while (it.next()) |e| if (!std.mem.eql(u8, e.name, ".DS_Store")) {
            fault.* = .{ .code = "folder_in_use", .message = try std.fmt.allocPrint(self.gpa, "{s} already holds files, so Smithers FS did not cover it.", .{self.paths.mount}), .fix = "SFS_MOUNT=<empty folder> sfs" };
            return error.Reported;
        };
        var h: [16]u8 = undefined;
        std.mem.writeInt(u64, h[0..8], self.ws.fs.session, .little);
        std.mem.writeInt(u64, h[8..16], self.ws.fs.root().id, .little);
        mount.attach(.{ .socket = self.sock, .dir = self.paths.mount, .handle = h }) catch |e| {
            fault.* = .{ .code = "mount_failed", .message = try std.fmt.allocPrint(self.gpa, "macOS did not mount {s} ({t}).", .{ self.paths.mount, e }) };
            return error.Reported;
        };
        self.ws.mounted.store(true, .release);
    }

    /// Flush and remove the mount. Runs in another process: whatever the kernel does then, this one
    /// keeps answering it.
    fn unmount(self: *Daemon, force: bool) bool {
        self.mount_mu.lock();
        defer self.mount_mu.unlock();
        var buf: [1024]u8 = undefined;
        if (mount.socketAt(self.paths.mount, &buf)) |s| if (std.mem.eql(u8, s, self.sock) and !umount(self.gpa, self.paths.mount, force)) return false;
        self.ending = true;
        return true;
    }

    fn talk(self: *Daemon, fd: sys.Fd) void {
        defer _ = self.talking.fetchSub(1, .release);
        defer sys.close(fd);
        self.answer(fd) catch |e| std.log.warn("a request failed: {t}", .{e});
    }

    fn answer(self: *Daemon, fd: sys.Fd) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const line = try readLine(a, fd, 5000);
        if (line.len == 0) return; // it only wanted to know whether someone is here
        defer std.crypto.secureZero(u8, line);
        const q = try std.json.parseFromSliceLeaky(Request, a, line, .{ .ignore_unknown_fields = true });
        if (q.op == .changes) {
            var out: std.ArrayListUnmanaged(u8) = .empty;
            defer out.deinit(self.gpa);
            // No answer makes Git look at every file itself, which is slow and right.
            if (!try self.ws.changes(q.target, q.token, &out)) return;
            // With its length, so that half an answer is not taken for one.
            try sys.writeAll(fd, try std.fmt.allocPrint(a, "{d}\n", .{out.items.len}));
            return sys.writeAll(fd, out.items);
        }
        var fault = workspace.Fault{};
        const text = self.act(a, q, &fault) catch |e| blk: {
            if (e != error.Reported) {
                std.log.err("{t}: {t}", .{ q.op, e });
                fault = switch (e) {
                    error.NoSpace => .{ .code = "disk_full", .message = "The disk is full.", .fix = "Free some space, then run: sfs" },
                    else => .{ .code = "failed", .message = try std.fmt.allocPrint(a, "It did not work ({t}). {s}/log has the details.", .{ e, self.paths.home }) },
                };
            }
            break :blk try std.json.Stringify.valueAlloc(a, .{ .ok = false, .@"error" = fault }, .{});
        };
        try sys.writeAll(fd, text);
        try sys.writeAll(fd, "\n");
        if (q.op == .stop and std.mem.startsWith(u8, text, "{\"ok\":true")) self.done.store(true, .release);
    }

    fn act(self: *Daemon, a: std.mem.Allocator, q: Request, fault: *workspace.Fault) ![]const u8 {
        const opts = std.json.Stringify.Options{};
        switch (q.op) {
            .ping, .changes => return std.json.Stringify.valueAlloc(a, .{ .ok = true, .data = null }, opts),
            .status => {
                try self.ensureMounted(fault);
                return std.json.Stringify.valueAlloc(a, .{ .ok = true, .data = try self.ws.status(a) }, opts);
            },
            .add => {
                try self.ensureMounted(fault);
                const r = try self.ws.add(q.target, q.name, fault);
                const p = self.ws.find(r.folder).?;
                return std.json.Stringify.valueAlloc(a, .{ .ok = true, .data = .{ .project = r.folder, .folder = try std.fmt.allocPrint(a, "{s}/{s}", .{ self.paths.mount, r.folder }), .main = p.main, .stripped = r.stripped } }, opts);
            },
            .restore => {
                const i = std.mem.indexOfScalar(u8, q.target, '/') orelse q.target.len;
                const p = self.ws.find(q.target[0..i]) orelse {
                    fault.* = .{ .code = "no_project", .message = try std.fmt.allocPrint(a, "There is no project named {s}.", .{q.target[0..i]}), .fix = "sfs" };
                    return error.Reported;
                };
                const name = q.target[@min(i + 1, q.target.len)..];
                try self.ws.restore(p, name, fault);
                return std.json.Stringify.valueAlloc(a, .{ .ok = true, .data = .{ .folder = try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ self.paths.mount, p.folder, name }) } }, opts);
            },
            .login => {
                try self.ws.login(q.target, q.token, fault);
                const s = try self.ws.status(a);
                return std.json.Stringify.valueAlloc(a, .{ .ok = true, .data = .{ .account = s.account } }, opts);
            },
            .logout => {
                try self.ws.logout();
                return std.json.Stringify.valueAlloc(a, .{ .ok = true, .data = null }, opts);
            },
            .stop => {
                if (!self.unmount(false)) {
                    const busy = try sys.openPaths(a, self.paths.mount);
                    fault.* = if (busy.len > 0)
                        .{ .code = "in_use", .message = try std.fmt.allocPrint(a, "A program is still using {s}.", .{std.mem.sliceTo(busy, 0)}), .fix = "Close it or leave the folder, then run: sfs stop" }
                    else
                        .{ .code = "in_use", .message = try std.fmt.allocPrint(a, "Something is still using {s}, and it is not a program with an open file there.", .{self.paths.mount}), .fix = "Close programs you used there and try again in a minute. If it stays, restart the Mac. Files are safe." };
                    return error.Reported;
                }
                return std.json.Stringify.valueAlloc(a, .{ .ok = true, .data = null }, opts);
            },
        }
    }
};

fn umount(gpa: std.mem.Allocator, dir: []const u8, force: bool) bool {
    const args: []const []const u8 = if (force) &.{ "/sbin/umount", "-f", dir } else &.{ "/sbin/umount", dir };
    const r = sys.run(gpa, args, "", 1 << 16, .{ .timeout_ms = 20_000 }) catch return false;
    gpa.free(r.stdout);
    return r.code == 0;
}

/// Make the kernel ask the daemon about each path instead of its own memory. A file is opened. For a
/// folder that is not enough, but any request that could change it brings its attributes back, also
/// one that is refused, and the daemon refuses every name with its own prefix.
pub fn renew(a: std.mem.Allocator, paths: []const u8) void {
    var it = std.mem.splitScalar(u8, paths, 0);
    while (it.next()) |p| {
        if (p.len == 0) continue;
        const probe = std.fmt.allocPrintSentinel(a, "{s}/" ++ undo.white_prefix ++ "renew", .{p}, 0) catch return;
        if (c.mkdir(probe.ptr, 0o700) == 0 or std.posix.errno(@as(c_int, -1)) != .NOTDIR) continue;
        const o_symlink = 0x200000; // the link itself; the standard library has no name for it
        const flags = @as(u32, @bitCast(c.O{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true })) | o_symlink;
        const fd = c.open((a.dupeSentinel(u8, p, 0) catch return).ptr, @bitCast(flags));
        if (fd >= 0) _ = c.close(fd);
    }
}

/// Wait until no daemon holds `home`. False when one still does after `ms`.
pub fn waitEnded(home: [:0]const u8, ms: i64) bool {
    const dir = sys.openDir(c.AT.FDCWD, home) catch return true;
    defer sys.close(dir);
    const fd = sys.open(dir, "lock", .{ .ACCMODE = .RDWR }, 0) catch return true;
    defer sys.close(fd);
    const until = sys.monoMs() + ms;
    while (!sys.lockFile(fd)) {
        if (sys.monoMs() > until) return false;
        sys.sleepMs(20);
    }
    return true;
}

/// Everything up to a newline or the end. The other side has `ms` for each part of it.
pub fn readLine(a: std.mem.Allocator, fd: sys.Fd, ms: i32) ![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    while (out.items.len < 64 << 20) {
        if (!sys.waitReadable(fd, ms)) return error.TimedOut;
        const room = try out.addManyAsSlice(a, 16 << 10);
        const n = c.read(fd, room.ptr, room.len);
        out.items.len -= room.len - @as(usize, @intCast(@max(n, 0)));
        if (n <= 0) break;
        if (std.mem.indexOfScalar(u8, out.items[out.items.len - @as(usize, @intCast(n)) ..], '\n') != null) break;
    }
    return out.items;
}

/// Run until stopped. The first line on `out` says whether it works; whoever started it waits for
/// that line.
pub fn serve(gpa: std.mem.Allocator, paths: Paths, out: sys.Fd) !void {
    var fault = workspace.Fault{};
    run(gpa, paths, out, &fault) catch |e| {
        if (e != error.Reported) fault = .{ .code = "failed", .message = try std.fmt.allocPrint(gpa, "Smithers FS did not start ({t}).", .{e}) };
        const text = try std.json.Stringify.valueAlloc(gpa, .{ .ok = false, .@"error" = fault }, .{});
        sys.writeAll(out, text) catch {};
        sys.writeAll(out, "\n") catch {};
        return error.Reported;
    };
}

/// A login session allows 256 open files. Each branch folder needs up to 40.
fn raiseFileLimit() void {
    var l = std.posix.getrlimit(.NOFILE) catch return;
    const want: @TypeOf(l.cur) = @min(l.max, 10_240); // the most that macOS takes from everyone
    if (l.cur >= want) return;
    l.cur = want;
    std.posix.setrlimit(.NOFILE, l) catch |e| std.log.warn("only {d} files may be open at once: {t}", .{ l.cur, e });
}

fn run(gpa: std.mem.Allocator, paths: Paths, out: sys.Fd, fault: *workspace.Fault) !void {
    // The caller's folder may be deleted, or lie in our own mount, and Git fails without one.
    if (c.chdir("/") != 0) return error.Io;
    // Programs apply their own mask before they ask for a mode; ours would be a second one.
    _ = c.umask(0);
    raiseFileLimit();
    sys.mkdirp(c.AT.FDCWD, paths.home, 0o700) catch |e| if (e != error.Exists) return e;
    const home = try sys.openDir(c.AT.FDCWD, paths.home);
    const lock = try sys.open(home, "lock", .{ .ACCMODE = .RDWR, .CREAT = true }, 0o600);
    const ctl = try std.fmt.allocPrintSentinel(gpa, "{s}/ctl.sock", .{paths.home}, 0);
    if (ctl.len > 100) {
        fault.* = .{ .code = "path_too_long", .message = "SFS_HOME is too long for a socket's path.", .fix = "Set SFS_HOME to a path of at most 90 bytes." };
        return error.Reported;
    }
    const patience = sys.monoMs() + 20_000;
    while (!sys.lockFile(lock)) {
        // Another one runs, and is asked instead; or it is just ending, and then it is our turn.
        if (sys.connectUnix(ctl)) |fd| {
            sys.close(fd);
            return sys.writeAll(out, "{\"ok\":true}\n");
        } else |_| {}
        if (sys.monoMs() > patience) {
            fault.* = .{ .code = "stuck", .message = "An earlier Smithers FS is still ending." };
            return error.Reported;
        }
        sys.sleepMs(50);
    }
    var pid: [32]u8 = undefined;
    _ = c.ftruncate(lock, 0);
    try sys.pwriteAll(lock, try std.fmt.bufPrint(&pid, "{d}\n", .{c.getpid()}), 0);
    const sock = try std.fmt.allocPrintSentinel(gpa, "{s}/n.sock", .{paths.home}, 0);
    // What a crash left mounted has nobody behind it. The lock says that it is not another daemon's.
    var buf: [1024]u8 = undefined;
    if (mount.socketAt(paths.mount, &buf)) |s| {
        if (!std.mem.eql(u8, s, sock)) {
            fault.* = .{ .code = "folder_in_use", .message = try std.fmt.allocPrint(gpa, "Another Smithers FS shows {s}.", .{paths.mount}) };
            return error.Reported;
        }
        if (!umount(gpa, paths.mount, true)) {
            fault.* = .{ .code = "stale_mount", .message = try std.fmt.allocPrint(gpa, "{s} is left over from an earlier run and macOS does not let go of it.", .{paths.mount}), .fix = "Restart the Mac. Files are safe." };
            return error.Reported;
        }
    }
    const log = try sys.open(home, "log", .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true }, 0o600);
    if ((try sys.fstat(log)).size > 4 << 20) _ = c.ftruncate(log, 0);
    _ = c.dup2(log, 2);

    var sa = c.Sigaction{ .handler = .{ .handler = onSignal }, .mask = std.mem.zeroes(c.sigset_t), .flags = 0 };
    for ([_]c.SIG{ .TERM, .INT, .HUP }) |s| _ = c.sigaction(s, &sa, null);

    var budget: ?u64 = null;
    if (env("SFS_BUDGET")) |s| budget = parseSize(s) orelse {
        fault.* = .{ .code = "bad_budget", .message = "SFS_BUDGET is not a size.", .fix = "Use a size such as 20G." };
        return error.Reported;
    };
    const ws = try Workspace.create(gpa, .{ .home = paths.home, .mount = paths.mount, .exe = try exePath(gpa), .budget = budget });
    var d = Daemon{ .gpa = gpa, .paths = paths, .ws = ws, .sock = sock, .mounting = env("SFS_NO_MOUNT") == null, .server = .{ .gpa = gpa, .fs = ws.fs, .uid = c.getuid(), .gid = c.getgid(), .listener = try sys.listenUnix(sock) } };
    try d.server.start();
    const listener = try sys.listenUnix(ctl);
    try d.ensureMounted(fault);
    try ws.start();
    try sys.writeAll(out, "{\"ok\":true}\n");
    // The starter's pipe must close, or whoever reads its output waits for this process.
    const null_fd = try sys.open(c.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR }, 0);
    _ = c.dup2(null_fd, out);

    while (!d.done.load(.acquire)) {
        if (signaled.load(.acquire)) {
            // Logging out or shutting down does not wait for programs that sit in the folder. When
            // none is seen to, macOS itself may hold it, and a forced unmount might never return.
            if (!d.unmount(false)) {
                const busy = sys.openPaths(gpa, paths.mount) catch "";
                if (busy.len > 0) _ = d.unmount(true);
            }
            break;
        }
        if (!sys.waitReadable(listener, 1000)) continue;
        const fd = c.accept(listener, null, null);
        if (fd < 0) continue;
        _ = c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC));
        sys.noSigPipe(fd);
        const peer = sys.peerUid(fd);
        if (peer == null or peer.? != c.getuid() or d.talking.load(.monotonic) >= 256) {
            sys.close(fd);
            continue;
        }
        _ = d.talking.fetchAdd(1, .monotonic);
        const t = std.Thread.spawn(.{ .stack_size = 2 << 20 }, Daemon.talk, .{ &d, fd }) catch {
            _ = d.talking.fetchSub(1, .monotonic);
            sys.close(fd);
            continue;
        };
        t.detach();
    }
    sys.unlink(home, "ctl.sock") catch {};
    sys.close(listener);
    ws.stopWork();
    const until = sys.monoMs() + 10_000;
    while (d.talking.load(.acquire) > 0 and sys.monoMs() < until) sys.sleepMs(10);
    d.server.stop();
    sys.unlink(home, "n.sock") catch {};
    // Everything is on disk; a request that is still busy may finish or die with the process.
    if (d.talking.load(.acquire) == 0) ws.destroy();
}

test "sizes" {
    for ([_]struct { []const u8, ?u64 }{ .{ "10G", 10 << 30 }, .{ "500MB", 500 << 20 }, .{ "7", 7 }, .{ "2TiB", 2 << 40 }, .{ "x", null }, .{ "", null }, .{ "G", null }, .{ "99999999T", null } }) |t|
        try std.testing.expectEqual(t[1], parseSize(t[0]));
}
