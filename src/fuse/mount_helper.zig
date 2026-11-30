//! Linux's standard non-root FUSE mount handshake. Only the distro's
//! fusermount3 gains its packaged privileges; sfsd and its PTY children do not.
//! The helper returns /dev/fuse by SCM_RIGHTS, just as libfuse's mount.c does.
const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;
const helper = "/usr/bin/fusermount3";
const deadline_ms = 5000;
const max_fds = 16;

fn monotonicMs() !u64 {
    var timestamp: c.timespec = undefined;
    if (c.clock_gettime(.MONOTONIC, &timestamp) != 0) return error.FuseHelperClockFailed;
    return @intCast(@as(i128, timestamp.sec) * 1000 + @divTrunc(timestamp.nsec, 1_000_000));
}
fn remainingMs(deadline: u64) !c_int {
    const now = try monotonicMs();
    return if (now >= deadline) 0 else @intCast(@min(deadline - now, std.math.maxInt(c_int)));
}
const Child = struct { pid: c.pid_t, handle: c.fd_t };
fn childState(child: Child) !?bool {
    var info = std.mem.zeroes(std.os.linux.siginfo_t);
    const result = std.os.linux.waitid(.PIDFD, child.handle, &info, std.os.linux.W.EXITED | std.os.linux.W.NOHANG, null);
    if (@as(isize, @bitCast(result)) < 0) {
        const err: std.os.linux.E = @fromBackingInt(@intCast(-@as(isize, @bitCast(result))));
        if (err == .CHILD) return error.FuseHelperAutoReaped;
        if (err == .INTR) return null;
        return error.FuseHelperWaitFailed;
    }
    if (info.fields.common.first.piduid.pid == 0) return null;
    return info.code == @backingInt(std.os.linux.CLD.EXITED) and info.fields.common.second.sigchld.status == 0;
}
fn killAndReap(child: Child) void {
    // A pidfd remains bound to the original task even after SIGCHLD=SIG_IGN
    // auto-reaps it. Never signal or wait using a reusable numeric PID.
    _ = std.os.linux.pidfd_send_signal(child.handle, .KILL, null, 0);
    const deadline = (monotonicMs() catch return) + 500;
    var empty: [0]c.pollfd = .{};
    while ((remainingMs(deadline) catch 0) > 0) {
        if ((childState(child) catch return) != null) return;
        _ = c.poll(&empty, 0, @min(10, remainingMs(deadline) catch 0));
    }
}
fn reapBounded(child: Child, budget_ms: usize, allow_auto_reaped: bool) !void {
    const deadline = try monotonicMs() + budget_ms;
    var empty: [0]c.pollfd = .{};
    while (try remainingMs(deadline) > 0) {
        const state = childState(child) catch |err| {
            if (err == error.FuseHelperAutoReaped and allow_auto_reaped) return;
            return err;
        };
        if (state) |success| return if (success) {} else error.FuseHelperRefused;
        _ = c.poll(&empty, 0, @min(10, try remainingMs(deadline)));
    }
    killAndReap(child);
    return error.FuseHelperTimedOut;
}

/// Read only bounded kernel mount metadata. Match field five, not a substring
/// of another path; the kernel escapes space, tab, newline and backslash.
fn readMountInfo(allocator: std.mem.Allocator) ![]u8 {
    const fd = c.open("/proc/self/mountinfo", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, @as(c.mode_t, 0));
    if (fd < 0) return error.FuseMountInfoUnavailable;
    defer _ = c.close(fd);
    var bytes: std.ArrayListUnmanaged(u8) = .empty;
    errdefer bytes.deinit(allocator);
    var chunk: [8192]u8 = undefined;
    while (true) {
        const count = c.read(fd, &chunk, chunk.len);
        if (count < 0) {
            if (posix.errno(count) == .INTR) continue;
            return error.FuseMountInfoUnavailable;
        }
        if (count == 0) break;
        if (bytes.items.len + @as(usize, @intCast(count)) > 1024 * 1024) return error.FuseMountInfoTooLarge;
        try bytes.appendSlice(allocator, chunk[0..@intCast(count)]);
    }
    return bytes.toOwnedSlice(allocator);
}

pub const MountIdentity = struct { id: u64, source_hash: [32]u8 = @splat(0) };
pub const Mounted = struct { fd: c.fd_t, identity: MountIdentity };

/// O_PATH pins the visible mount without asking an idle/dead FUSE server for
/// attributes. AT_EMPTY_PATH obtains the kernel ID of that exact mount.
pub fn visibleMountId(allocator: std.mem.Allocator, mountpoint: []const u8) !?u64 {
    const path = try allocator.dupeSentinel(u8, mountpoint, 0);
    defer allocator.free(path);
    const fd = c.open(path, .{ .PATH = true, .CLOEXEC = true }, @as(c.mode_t, 0));
    if (fd < 0) {
        if (posix.errno(fd) == .NOENT) return null;
        return error.FuseMountIdentityUnavailable;
    }
    defer _ = c.close(fd);
    return try fdMountId(fd);
}
pub fn fdMountId(fd: c.fd_t) !u64 {
    var status: std.os.linux.Statx = undefined;
    if (c.statx(fd, "", c.AT.EMPTY_PATH | c.AT.STATX_DONT_SYNC, .{ .MNT_ID = true }, &status) != 0 or !status.mask.MNT_ID) return error.FuseMountIdentityUnavailable;
    return status.mnt_id;
}
pub fn recordIdentity(record: []const u8) !MountIdentity {
    const end = std.mem.indexOfScalar(u8, record, ' ') orelse return error.FuseMountInfoInvalid;
    const separator = std.mem.indexOf(u8, record, " - ") orelse return error.FuseMountInfoInvalid;
    const tail = record[separator + 3 ..];
    const fs_end = std.mem.indexOfScalar(u8, tail, ' ') orelse return error.FuseMountInfoInvalid;
    const source_end = std.mem.indexOfScalarPos(u8, tail, fs_end + 1, ' ') orelse return error.FuseMountInfoInvalid;
    var source_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(tail[0..source_end], &source_hash, .{});
    return .{ .id = std.fmt.parseInt(u64, record[0..end], 10) catch return error.FuseMountInfoInvalid, .source_hash = source_hash };
}
pub fn isSfs(record: []const u8) bool {
    return std.mem.indexOf(u8, record, " - fuse.sfs ") != null;
}
pub fn identityPresent(allocator: std.mem.Allocator, identity: MountIdentity) !bool {
    const bytes = try readMountInfo(allocator);
    defer allocator.free(bytes);
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        if (line.len > 0) {
            const candidate = try recordIdentity(line);
            if (candidate.id == identity.id and std.mem.eql(u8, &candidate.source_hash, &identity.source_hash)) return true;
        }
    }
    return false;
}
/// False means our mount is already gone. A different mount is never an
/// unmount target, even when the daemon's cleanup defer runs a second time.
pub fn identityVisible(allocator: std.mem.Allocator, mountpoint: []const u8, identity: MountIdentity) !bool {
    const visible = try visibleMountId(allocator, mountpoint);
    if (visible != null and visible.? == identity.id) {
        if (try mountRecord(allocator, mountpoint)) |record| {
            defer allocator.free(record);
            const candidate = try recordIdentity(record);
            if (std.mem.eql(u8, &candidate.source_hash, &identity.source_hash)) return true;
        }
    }
    if (try identityPresent(allocator, identity)) return error.FuseMountIdentityHidden;
    return false;
}
pub fn sourceName(allocator: std.mem.Allocator) ![]u8 {
    var nonce: u64 = undefined;
    const result = std.os.linux.getrandom(std.mem.asBytes(&nonce).ptr, @sizeOf(u64), 0);
    if (result != @sizeOf(u64)) return error.FuseMountIdentityUnavailable;
    return std.fmt.allocPrint(allocator, "sfsd-{d}-{d}-{x}", .{ c.getpid(), try monotonicMs(), nonce });
}
pub fn mountRecord(allocator: std.mem.Allocator, mountpoint: []const u8) !?[]u8 {
    const visible = try visibleMountId(allocator, mountpoint) orelse return null;
    const bytes = try readMountInfo(allocator);
    defer allocator.free(bytes);
    var escaped: std.ArrayListUnmanaged(u8) = .empty;
    defer escaped.deinit(allocator);
    for (mountpoint) |byte| switch (byte) {
        ' ' => try escaped.appendSlice(allocator, "\\040"),
        '\t' => try escaped.appendSlice(allocator, "\\011"),
        '\n' => try escaped.appendSlice(allocator, "\\012"),
        '\\' => try escaped.appendSlice(allocator, "\\134"),
        else => try escaped.append(allocator, byte),
    };
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    var answer: ?[]u8 = null;
    errdefer if (answer) |line| allocator.free(line);
    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ' ');
        for (0..4) |_| {
            _ = fields.next() orelse break;
        }
        const path = fields.next() orelse continue;
        if (std.mem.eql(u8, path, escaped.items) and (try recordIdentity(line)).id == visible) {
            if (answer) |previous| allocator.free(previous);
            answer = try allocator.dupe(u8, line);
        }
    }
    return answer;
}

/// Realpath's parent also works when the final component is a dead FUSE mount.
pub fn canonicalMountpoint(allocator: std.mem.Allocator, path: [:0]const u8) ![:0]u8 {
    // Avoid asking a stopped FUSE server to resolve its own root during
    // shutdown. An exact absolute kernel mount-table path is already canonical.
    if (std.fs.path.isAbsolute(path)) {
        if (try mountRecord(allocator, path)) |record| {
            allocator.free(record);
            return allocator.dupeSentinel(u8, path, 0);
        }
    }
    var buffer: [4096]u8 = undefined;
    if (c.realpath(path, &buffer)) |resolved| return allocator.dupeSentinel(u8, std.mem.span(resolved), 0);
    if (posix.errno(@as(c_int, -1)) != .NOTCONN) return error.FuseMountpointUnavailable;
    const parent = std.fs.path.dirname(path) orelse ".";
    const base = std.fs.path.basename(path);
    if (base.len == 0 or std.mem.eql(u8, base, ".") or std.mem.eql(u8, base, "..")) return error.FuseMountpointUnavailable;
    const parent_z = try allocator.dupeSentinel(u8, parent, 0);
    defer allocator.free(parent_z);
    const resolved = c.realpath(parent_z, &buffer) orelse return error.FuseMountpointUnavailable;
    return std.fmt.allocPrintSentinel(allocator, "{s}/{s}", .{ std.mem.trimEnd(u8, std.mem.span(resolved), "/"), base }, 0);
}

/// Root attributes may remain cached after SIGKILL. A unique uncached lookup
/// establishes actual FUSE connection health without reading customer content.
pub fn disconnected(allocator: std.mem.Allocator, mountpoint: [:0]const u8) !bool {
    const record = try mountRecord(allocator, mountpoint) orelse return false;
    defer allocator.free(record);
    if (std.mem.indexOf(u8, record, " - fuse.sfs ") == null) return false;
    const probe = try std.fmt.allocPrintSentinel(allocator, "{s}/.sfs-mount-health-{d}-{d}", .{ mountpoint, c.getpid(), try monotonicMs() }, 0);
    defer allocator.free(probe);
    var status: std.os.linux.Statx = undefined;
    const result = c.statx(c.AT.FDCWD, probe, c.AT.STATX_FORCE_SYNC, .{ .TYPE = true }, &status);
    return result < 0 and posix.errno(result) == .NOTCONN;
}

fn spawn(argv: [*:null]const ?[*:0]const u8, env: [*:null]const ?[*:0]const u8, commfd: ?c.fd_t) !Child {
    var child_signal_defaults = std.mem.zeroes(c.Sigaction);
    child_signal_defaults.handler = .{ .handler = std.posix.SIG.DFL };
    const CloneArgs = extern struct {
        flags: u64 = 0,
        pidfd: u64 = 0,
        child_tid: u64 = 0,
        parent_tid: u64 = 0,
        exit_signal: u64 = 0,
        stack: u64 = 0,
        stack_size: u64 = 0,
        tls: u64 = 0,
        set_tid: u64 = 0,
        set_tid_size: u64 = 0,
        cgroup: u64 = 0,
    };
    var handle: c.fd_t = -1;
    var args = CloneArgs{ .flags = std.os.linux.CLONE.PIDFD, .pidfd = @intFromPtr(&handle), .exit_signal = @backingInt(std.os.linux.SIG.CHLD) };
    const result = std.os.linux.syscall2(.clone3, @intFromPtr(&args), @sizeOf(CloneArgs));
    const pid = @as(isize, @bitCast(result));
    if (pid < 0) return error.FuseHelperStableSpawnUnavailable;
    if (pid == 0) {
        // All allocation and formatting happened before fork. Only async-signal
        // safe libc operations occur in this child of the multithreaded daemon.
        // Close all unrelated inherited descriptors before privilege-bearing
        // exec. The sole exception is the explicitly selected handshake FD.
        // The standard helper forks and waits for its own mount worker. Do
        // not make it inherit a launcher's SIGCHLD=SIG_IGN disposition.
        if (c.sigaction(c.SIG.CHLD, &child_signal_defaults, null) != 0) c._exit(126);
        const closed = std.os.linux.close_range(3, std.math.maxInt(c.fd_t), .{ .UNSHARE = false, .CLOEXEC = true });
        if (@as(isize, @bitCast(closed)) < 0) c._exit(126);
        if (commfd) |fd| {
            if (c.fcntl(fd, c.F.SETFD, @as(c_int, 0)) < 0) c._exit(126);
        }
        _ = c.execve(argv[0].?, argv, env);
        c._exit(127);
    }
    return .{ .pid = @intCast(pid), .handle = handle };
}

/// Receive exactly one FD, close all unexpected rights, and reject truncated
/// ancillary messages. MSG_CMSG_CLOEXEC prevents descriptor leaks on later exec.
fn receive(fd: c.fd_t, budget_ms: c_int) !c.fd_t {
    var pollfds = [_]c.pollfd{.{ .fd = fd, .events = c.POLL.IN, .revents = 0 }};
    const deadline = try monotonicMs() + @as(u64, @intCast(budget_ms));
    while (true) {
        const left = try remainingMs(deadline);
        if (left == 0) return error.FuseHelperTimedOut;
        const polled = c.poll(&pollfds, 1, left);
        if (polled > 0) break;
        if (polled == 0) return error.FuseHelperTimedOut;
        if (posix.errno(polled) != .INTR) return error.FuseHelperReceiveFailed;
    }
    var byte: [1]u8 = undefined;
    var iov = [_]posix.iovec{.{ .base = &byte, .len = byte.len }};
    var control: [@sizeOf(c.cmsghdr) + max_fds * @sizeOf(c.fd_t)]u8 align(@alignOf(c.cmsghdr)) = @splat(0);
    var message = c.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &control,
        .controllen = control.len,
        .flags = 0,
    };
    while (true) {
        message.controllen = control.len;
        message.flags = 0;
        const n = c.recvmsg(fd, &message, c.MSG.CMSG_CLOEXEC | c.MSG.DONTWAIT);
        if (n == 1) break;
        if (n < 0 and (posix.errno(n) == .INTR or posix.errno(n) == .AGAIN)) {
            const left = try remainingMs(deadline);
            if (left == 0) return error.FuseHelperTimedOut;
            const available = c.poll(&pollfds, 1, left);
            if (available == 0) return error.FuseHelperTimedOut;
            if (available < 0 and posix.errno(available) != .INTR) return error.FuseHelperReceiveFailed;
            continue;
        }
        return error.FuseHelperReceiveFailed;
    }
    var rights: [max_fds]c.fd_t = undefined;
    var count: usize = 0;
    var accepted = false;
    defer if (!accepted) {
        for (rights[0..count]) |right| {
            _ = c.close(right);
        }
    };
    var at: usize = 0;
    var invalid = (message.flags & c.MSG.CTRUNC) != 0;
    while (at + @sizeOf(c.cmsghdr) <= message.controllen) {
        const header: *const c.cmsghdr = @ptrCast(@alignCast(&control[at]));
        const length: usize = @intCast(header.len);
        if (length < @sizeOf(c.cmsghdr) or length > message.controllen - at) return error.FuseHelperInvalidRights;
        const data = control[at + @sizeOf(c.cmsghdr) .. at + length];
        if (header.level == c.SOL.SOCKET and header.type == c.SCM.RIGHTS) {
            if (data.len % @sizeOf(c.fd_t) != 0) invalid = true;
            var offset: usize = 0;
            while (offset + @sizeOf(c.fd_t) <= data.len) : (offset += @sizeOf(c.fd_t)) {
                const right = std.mem.bytesToValue(c.fd_t, data[offset..][0..@sizeOf(c.fd_t)]);
                if (count == rights.len) {
                    _ = c.close(right);
                    invalid = true;
                } else {
                    rights[count] = right;
                    count += 1;
                }
            }
        } else invalid = true;
        at += std.mem.alignForward(usize, length, @sizeOf(usize));
    }
    if (invalid or count != 1 or rights[0] < 0) return error.FuseHelperInvalidRights;
    accepted = true;
    return rights[0];
}

/// Mount through the fixed distro helper; no PATH search, shell, ambient
/// credentials, allow_other, added capabilities, or custom privileged executable.
pub fn mount(allocator: std.mem.Allocator, mountpoint: [:0]const u8) !c.fd_t {
    return (try mountTracked(allocator, mountpoint)).fd;
}
pub fn mountTracked(allocator: std.mem.Allocator, mountpoint: [:0]const u8) !Mounted {
    return mountUsing(allocator, mountpoint, helper, deadline_ms, true);
}
fn mountUsing(allocator: std.mem.Allocator, mountpoint: [:0]const u8, executable: [*:0]const u8, budget: c_int, verify_identity: bool) !Mounted {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    if (try mountRecord(allocator, mountpoint)) |record| {
        defer allocator.free(record);
        if (isSfs(record)) return error.FuseMountpointAlreadyMounted;
    }
    const source = try sourceName(allocator);
    defer allocator.free(source);
    const options = try std.fmt.allocPrintSentinel(allocator, "rw,nosuid,nodev,default_permissions,fsname={s},subtype=sfs", .{source}, 0);
    defer allocator.free(options);
    var sockets: [2]c.fd_t = undefined;
    if (c.socketpair(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0, &sockets) != 0) return error.FuseHelperSocketFailed;
    defer _ = c.close(sockets[0]);
    var child_socket_open = true;
    defer if (child_socket_open) {
        _ = c.close(sockets[1]);
    };
    const variable = try std.fmt.allocPrintSentinel(allocator, "_FUSE_COMMFD={d}", .{sockets[1]}, 0);
    defer allocator.free(variable);
    const env = [_:null]?[*:0]const u8{ variable.ptr, "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C" };
    const argv = [_:null]?[*:0]const u8{ executable, "-o", options.ptr, "--", mountpoint.ptr };
    const pid = try spawn(&argv, &env, sockets[1]);
    defer _ = c.close(pid.handle);
    _ = c.close(sockets[1]);
    child_socket_open = false;
    const fuse_fd = receive(sockets[0], budget) catch |err| {
        killAndReap(pid);
        try cleanupCreatedMount(allocator, mountpoint, source);
        return err;
    };
    errdefer _ = c.close(fuse_fd);
    reapBounded(pid, @intCast(budget), true) catch |err| {
        // Receipt of the FD proves this helper created a mount. Remove that
        // mount before returning a failure; never unmount an unproven target.
        try cleanupCreatedMount(allocator, mountpoint, source);
        return err;
    };
    errdefer cleanupCreatedMount(allocator, mountpoint, source) catch {};
    const record = try mountRecord(allocator, mountpoint) orelse return error.FuseMountVerificationFailed;
    defer allocator.free(record);
    if (verify_identity) {
        const separator = std.mem.indexOf(u8, record, " - fuse.sfs ") orelse return error.FuseMountVerificationFailed;
        var fields = std.mem.splitScalar(u8, record[separator + " - fuse.sfs ".len ..], ' ');
        if (!std.mem.eql(u8, fields.next() orelse "", source)) return error.FuseMountVerificationFailed;
    }
    return .{ .fd = fuse_fd, .identity = try recordIdentity(record) };
}

/// Unmount as the caller through fusermount3's ownership checks, bounded even
/// if the helper refuses or stalls. No arbitrary process gains mount privilege.
pub fn unmountChecked(allocator: std.mem.Allocator, mountpoint: [:0]const u8) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    const existing = try mountRecord(allocator, mountpoint) orelse return;
    defer allocator.free(existing);
    if (!isSfs(existing)) return;
    return unmountIdentityChecked(allocator, mountpoint, try recordIdentity(existing));
}
pub fn unmountIdentityChecked(allocator: std.mem.Allocator, mountpoint: [:0]const u8, identity: MountIdentity) !void {
    if (!try identityVisible(allocator, mountpoint, identity)) return;
    const argv = [_:null]?[*:0]const u8{ helper, "-u", "-z", "--", mountpoint.ptr };
    const env = [_:null]?[*:0]const u8{ "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C" };
    const pid = try spawn(&argv, &env, null);
    defer _ = c.close(pid.handle);
    // ECHILD is allowed only because the actual kernel mount table is checked
    // below. An inherited SIGCHLD=SIG_IGN cannot hide a remaining mount.
    try reapBounded(pid, deadline_ms, true);
    if (try identityPresent(allocator, identity)) return error.FuseUnmountFailed;
}
pub fn cleanupCreatedMount(allocator: std.mem.Allocator, mountpoint: [:0]const u8, source: []const u8) !void {
    const record = try mountRecord(allocator, mountpoint) orelse return;
    defer allocator.free(record);
    const separator = std.mem.indexOf(u8, record, " - fuse.sfs ") orelse return;
    var fields = std.mem.splitScalar(u8, record[separator + " - fuse.sfs ".len ..], ' ');
    if (std.mem.eql(u8, fields.next() orelse "", source)) try unmountChecked(allocator, mountpoint);
}

fn testSendRights(socket: c.fd_t, rights: []const c.fd_t) !void {
    var byte = [_]u8{0};
    var iov = [_]posix.iovec_const{.{ .base = &byte, .len = byte.len }};
    var control: [@sizeOf(c.cmsghdr) + 24 * @sizeOf(c.fd_t)]u8 align(@alignOf(c.cmsghdr)) = @splat(0);
    const header: *c.cmsghdr = @ptrCast(&control);
    header.* = .{ .len = @intCast(@sizeOf(c.cmsghdr) + rights.len * @sizeOf(c.fd_t)), .level = c.SOL.SOCKET, .type = c.SCM.RIGHTS };
    @memcpy(control[@sizeOf(c.cmsghdr)..][0 .. rights.len * @sizeOf(c.fd_t)], std.mem.sliceAsBytes(rights));
    const message = c.msghdr_const{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &control,
        .controllen = @intCast(std.mem.alignForward(usize, header.len, @sizeOf(usize))),
        .flags = 0,
    };
    try std.testing.expectEqual(@as(isize, 1), c.sendmsg(socket, &message, 0));
}

test "standard helper receives one close-on-exec right and refuses missing rights" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var sockets: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &sockets));
    defer _ = c.close(sockets[0]);
    defer _ = c.close(sockets[1]);
    const original = c.open("/dev/null", .{ .ACCMODE = .RDONLY }, @as(c.mode_t, 0));
    try std.testing.expect(original >= 0);
    defer _ = c.close(original);
    try testSendRights(sockets[1], &.{original});
    const received = try receive(sockets[0], 100);
    defer _ = c.close(received);
    try std.testing.expect(received != original);
    try std.testing.expect(c.fcntl(received, c.F.GETFD) & 1 != 0);
    try std.testing.expectEqual(@as(isize, 1), c.write(sockets[1], "x", 1));
    try std.testing.expectError(error.FuseHelperInvalidRights, receive(sockets[0], 100));
}

test "standard helper rejects multiple and truncated rights without descriptor leaks" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var sockets: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &sockets));
    defer _ = c.close(sockets[0]);
    defer _ = c.close(sockets[1]);
    const original = c.open("/dev/null", .{ .ACCMODE = .RDONLY }, @as(c.mode_t, 0));
    try std.testing.expect(original >= 0);
    defer _ = c.close(original);
    const first_free = c.dup(original);
    try std.testing.expect(first_free >= 0);
    _ = c.close(first_free);
    for ([_]usize{ 2, max_fds + 1 }) |count| {
        const rights: [max_fds + 1]c.fd_t = @splat(original);
        try testSendRights(sockets[1], rights[0..count]);
        try std.testing.expectError(error.FuseHelperInvalidRights, receive(sockets[0], 100));
        const probe_fd = c.dup(original);
        try std.testing.expectEqual(first_free, probe_fd);
        _ = c.close(probe_fd);
    }
}

test "standard helper waits are bounded and failed children are reaped" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var sockets: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &sockets));
    defer _ = c.close(sockets[0]);
    defer _ = c.close(sockets[1]);
    try std.testing.expectError(error.FuseHelperTimedOut, receive(sockets[0], 20));
    const env = [_:null]?[*:0]const u8{"LANG=C"};
    const missing = [_:null]?[*:0]const u8{"/sfs/no/such/helper"};
    const missing_pid = try spawn(&missing, &env, null);
    defer _ = c.close(missing_pid.handle);
    try std.testing.expectError(error.FuseHelperRefused, reapBounded(missing_pid, 100, false));
    try std.testing.expect(c.waitpid(missing_pid.pid, null, @intCast(posix.W.NOHANG)) < 0);
    const stalled = [_:null]?[*:0]const u8{ "/bin/sleep", "30" };
    const stalled_pid = try spawn(&stalled, &env, null);
    defer _ = c.close(stalled_pid.handle);
    try std.testing.expectError(error.FuseHelperTimedOut, reapBounded(stalled_pid, 20, false));
    try std.testing.expect(c.waitpid(stalled_pid.pid, null, @intCast(posix.W.NOHANG)) < 0);
}

fn testSignal(_: c.SIG) callconv(.c) void {}
test "poll EINTR preserves the original monotonic deadline" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var action = std.mem.zeroes(c.Sigaction);
    action.handler = .{ .handler = testSignal };
    var previous: c.Sigaction = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.sigaction(c.SIG.USR1, &action, &previous));
    defer _ = c.sigaction(c.SIG.USR1, &previous, null);
    var sockets: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &sockets));
    defer _ = c.close(sockets[0]);
    defer _ = c.close(sockets[1]);
    const Interrupt = struct {
        fn run(pid: c.pid_t) void {
            var empty: [0]c.pollfd = .{};
            for (0..4) |_| {
                _ = c.poll(&empty, 0, 10);
                _ = c.kill(pid, .USR1);
            }
        }
    };
    const thread = try std.Thread.spawn(.{}, Interrupt.run, .{c.getpid()});
    defer thread.join();
    const start = try monotonicMs();
    try std.testing.expectError(error.FuseHelperTimedOut, receive(sockets[0], 80));
    const elapsed = try monotonicMs() - start;
    try std.testing.expect(elapsed >= 60 and elapsed < 1000);
}

test "helper exec inherits only its selected communication fd" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var sockets: [2]c.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &sockets));
    defer _ = c.close(sockets[0]);
    defer _ = c.close(sockets[1]);
    const extra = c.fcntl(sockets[0], c.F.DUPFD, @as(c_int, 100));
    try std.testing.expect(extra >= 100);
    defer _ = c.close(extra);
    const command = try std.fmt.allocPrintSentinel(allocator, "test ! -e /proc/self/fd/{d} && test -e /proc/self/fd/{d}", .{ extra, sockets[1] }, 0);
    defer allocator.free(command);
    const argv = [_:null]?[*:0]const u8{ "/bin/sh", "-c", command.ptr };
    const env = [_:null]?[*:0]const u8{ "LANG=C", "PATH=/usr/bin:/bin" };
    const pid = try spawn(&argv, &env, sockets[1]);
    defer _ = c.close(pid.handle);
    try reapBounded(pid, 1000, false);
}

test "post-mount helper failure removes only its proven mount" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (c.getenv("SFS_RUN_KERNEL_TESTS") == null) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const mount_root = c.getenv("SFS_HELPER_FAILURE_MOUNT_ROOT");
    const directory = if (mount_root) |path| try allocator.dupeSentinel(u8, std.mem.span(path), 0) else try std.fmt.allocPrintSentinel(allocator, "/tmp/sfs-helper-failure-{d}", .{c.getpid()}, 0);
    defer allocator.free(directory);
    if (mount_root == null) try std.testing.expectEqual(@as(c_int, 0), c.mkdir(directory, 0o700));
    const underlying = (try visibleMountId(allocator, directory)).?;
    const program = try std.fmt.allocPrintSentinel(allocator, "/tmp/sfs-helper-failure-{d}.sh", .{c.getpid()}, 0);
    defer allocator.free(program);
    defer _ = c.unlink(program);
    const fd = c.open(program, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, @as(c.mode_t, 0o700));
    try std.testing.expect(fd >= 0);
    const script = "#!/bin/sh\n/usr/bin/fusermount3 \"$@\"\nexit 42\n";
    try std.testing.expectEqual(@as(isize, script.len), c.write(fd, script.ptr, script.len));
    _ = c.close(fd);
    try std.testing.expectError(error.FuseHelperRefused, mountUsing(allocator, directory, program.ptr, 2000, true));
    try std.testing.expectEqual(underlying, (try visibleMountId(allocator, directory)).?);
    if (mount_root == null) {
        try std.testing.expectEqual(@as(?[]u8, null), try mountRecord(allocator, directory));
        try std.testing.expectEqual(@as(c_int, 0), c.rmdir(directory));
    } else {
        const record = (try mountRecord(allocator, directory)).?;
        defer allocator.free(record);
        try std.testing.expect(!isSfs(record));
    }
}

test "auto-reaped child handles cannot signal a reused numeric PID" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var ignored = std.mem.zeroes(c.Sigaction);
    ignored.handler = .{ .handler = std.posix.SIG.IGN };
    var previous: c.Sigaction = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.sigaction(c.SIG.CHLD, &ignored, &previous));
    defer _ = c.sigaction(c.SIG.CHLD, &previous, null);
    const env = [_:null]?[*:0]const u8{"LANG=C"};
    const exited_argv = [_:null]?[*:0]const u8{"/bin/true"};
    const exited = try spawn(&exited_argv, &env, null);
    defer _ = c.close(exited.handle);
    var ready = [_]c.pollfd{.{ .fd = exited.handle, .events = c.POLL.IN, .revents = 0 }};
    try std.testing.expect(c.poll(&ready, 1, 1000) > 0);
    try std.testing.expectError(error.FuseHelperAutoReaped, childState(exited));
    const survivor_argv = [_:null]?[*:0]const u8{ "/bin/sleep", "30" };
    const survivor = try spawn(&survivor_argv, &env, null);
    defer _ = c.close(survivor.handle);
    defer killAndReap(survivor);
    // Model numeric PID reuse without trying to exhaust the host PID space.
    // Production lifecycle operations must use only the stable original fd.
    var recycled_numeric_identity = exited;
    recycled_numeric_identity.pid = survivor.pid;
    killAndReap(recycled_numeric_identity);
    var survivor_ready = [_]c.pollfd{.{ .fd = survivor.handle, .events = c.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(c_int, 0), c.poll(&survivor_ready, 1, 0));
}

test "foreign disconnected mounts remain protected from automatic recovery" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (c.getenv("SFS_RUN_KERNEL_TESTS") == null) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const linux = @import("linux.zig");
    const core = @import("sfs_core");
    const directory = try std.fmt.allocPrintSentinel(allocator, "/tmp/sfs-foreign-{d}", .{c.getpid()}, 0);
    defer allocator.free(directory);
    try std.testing.expectEqual(@as(c_int, 0), c.mkdir(directory, 0o700));
    const program = try std.fmt.allocPrintSentinel(allocator, "/tmp/sfs-foreign-{d}.sh", .{c.getpid()}, 0);
    defer allocator.free(program);
    defer _ = c.unlink(program);
    const script_fd = c.open(program, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true }, @as(c.mode_t, 0o700));
    try std.testing.expect(script_fd >= 0);
    const script = "#!/bin/sh\nexec /usr/bin/fusermount3 -o rw,nosuid,nodev,default_permissions,fsname=foreign-protected,subtype=foreign -- \"$4\"\n";
    try std.testing.expectEqual(@as(isize, script.len), c.write(script_fd, script.ptr, script.len));
    _ = c.close(script_fd);
    const foreign = try mountUsing(allocator, directory, program.ptr, 2000, false);
    const fd = foreign.fd;
    const Root = struct {
        fn blob(_: *anyopaque, _: std.mem.Allocator, _: [32]u8) core.overlay.FsError![]u8 {
            return error.BlobUnavailable;
        }
        fn repo(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) core.overlay.FsError!core.vfs.LoadedRepo {
            return error.NotFound;
        }
        fn store(_: *anyopaque, a: std.mem.Allocator, _: []const u8) core.overlay.FsError!core.manifest.Manifest {
            return core.manifest.Manifest.initEmpty(a);
        }
        fn noop(_: *anyopaque) void {}
    };
    var context: u8 = 0;
    var vfs = try core.vfs.Vfs.init(allocator, .{ .ctx = &context, .readFn = Root.blob }, .{ .ctx = &context, .loadRepoFn = Root.repo, .loadStoreFn = Root.store });
    defer vfs.deinit();
    var stopped = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, linux.serveDevFuseFd, .{ allocator, &vfs, fd, &context, Root.noop, Root.noop, &stopped });
    var status: std.os.linux.Statx = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.statx(c.AT.FDCWD, directory, c.AT.STATX_FORCE_SYNC, .{ .TYPE = true, .MODE = true, .SIZE = true }, &status));
    stopped.store(true, .release);
    thread.join();
    _ = c.close(fd);
    var empty: [0]c.pollfd = .{};
    _ = c.poll(&empty, 0, 1100);
    try std.testing.expect(c.statx(c.AT.FDCWD, directory, c.AT.STATX_FORCE_SYNC, .{ .TYPE = true, .MODE = true, .SIZE = true }, &status) < 0);
    try std.testing.expectEqual(posix.E.NOTCONN, posix.errno(@as(c_int, -1)));
    const before = (try mountRecord(allocator, directory)).?;
    defer allocator.free(before);
    try std.testing.expectError(error.FuseForeignDisconnectedMountPreserved, linux.openAndMountLinuxFuse(allocator, directory));
    const after = (try mountRecord(allocator, directory)).?;
    defer allocator.free(after);
    try std.testing.expectEqualStrings(before, after);
    try unmountIdentityChecked(allocator, directory, foreign.identity);
    try std.testing.expectEqual(@as(c_int, 0), c.rmdir(directory));
}

test "kernel mount identity parsing is exact and subtype scoped" {
    try std.testing.expectEqual(@as(u64, 42), (try recordIdentity("42 1 0:3 / /mount rw - fuse.sfs sfsd-probe rw")).id);
    try std.testing.expectError(error.FuseMountInfoInvalid, recordIdentity("missing"));
    try std.testing.expectError(error.FuseMountInfoInvalid, recordIdentity("invalid 1 rest"));
    try std.testing.expect(isSfs("42 1 0:3 / /mount rw - fuse.sfs sfsd-probe rw"));
    try std.testing.expect(!isSfs("42 1 0:3 / /mount rw - tmpfs tmpfs rw"));
    try std.testing.expect(!isSfs("42 1 0:3 / /mount rw - fuse.foreign source rw"));
    const first = try recordIdentity("42 1 0:3 / /mount rw - fuse.sfs sfsd-first rw");
    const reused = try recordIdentity("42 1 0:3 / /mount rw - tmpfs tmpfs rw");
    try std.testing.expect(!std.mem.eql(u8, &first.source_hash, &reused.source_hash));
}
