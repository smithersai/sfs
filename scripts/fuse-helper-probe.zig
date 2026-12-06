//! Real Linux kernel smoke: same non-root UID, no effective capabilities,
//! distro helper mount, kernel/VFS read+write, standard helper unmount.
const std = @import("std");
const c = std.c;
const sfs = @import("sfs");
const core = @import("sfs_core");
const Fixture = struct {
    fn readBlob(_: *anyopaque, allocator: std.mem.Allocator, _: [32]u8) core.overlay.FsError![]u8 {
        return allocator.dupe(u8, "fuse-helper-ok");
    }
    fn loadRepo(_: *anyopaque, allocator: std.mem.Allocator, _: []const u8, _: []const u8) core.overlay.FsError!core.vfs.LoadedRepo {
        const entries = [_]core.manifest.Entry{
            .{ .kind = .file, .mode = 0o100644, .size = 14, .sha256 = core.overlay.computeSha256("fuse-helper-ok"), .path = "probe.txt", .target = "" },
            .{ .kind = .file, .mode = 0o100444, .size = 14, .sha256 = core.overlay.computeSha256("fuse-helper-ok"), .path = "readonly.txt", .target = "" },
        };
        const encoded = core.manifest.encode(allocator, &entries) catch return error.OutOfMemory;
        defer allocator.free(encoded);
        return .{ .manifest = core.manifest.Manifest.decode(allocator, encoded) catch return error.OutOfMemory, .base_commit_id = allocator.dupe(u8, "fixture") catch return error.OutOfMemory, .ref_name = allocator.dupe(u8, "main") catch return error.OutOfMemory, .writable = true };
    }
    fn loadStore(_: *anyopaque, allocator: std.mem.Allocator, _: []const u8) core.overlay.FsError!core.manifest.Manifest {
        return core.manifest.Manifest.initEmpty(allocator);
    }
    fn noop(_: *anyopaque) void {}
};
fn stage(value: []const u8) void {
    _ = c.write(2, value.ptr, value.len);
}
pub fn main() !void {
    stage("probe: start\n");
    const allocator = std.heap.page_allocator;
    if (c.getenv("SFS_PROBE_UNMOUNT_PATH")) |requested| {
        sfs.fuse.unmountLinuxFuseChecked(allocator, std.mem.span(requested)) catch |err| {
            if (err != error.FuseHelperRefused and err != error.FuseUnmountFailed) return error.ProbeUnexpectedUnmountFailure;
            stage("probe: checked unmount denial observed\n");
            return;
        };
        return error.ProbeUnmountDenialWasIgnored;
    }
    const root_probe = c.getenv("SFS_PROBE_ROOT") != null;
    if (root_probe) {
        if (c.getuid() != 0 or c.geteuid() != 0) return error.ExpectedRootUser;
    } else if (c.getuid() != 1000 or c.geteuid() != 1000) return error.ExpectedNonRootUser;
    const status = sfs.disk_store.readFilePosix(allocator, "/proc/self/status") orelse return error.NoStatus;
    defer allocator.free(status);
    if (!root_probe and std.mem.indexOf(u8, status, "CapEff:\t0000000000000000") == null) return error.ExpectedZeroEffectiveCapabilities;
    if (!root_probe and std.mem.indexOf(u8, status, "CapPrm:\t0000000000000000") == null) return error.ExpectedZeroPermittedCapabilities;
    const mount_root = c.getenv("SFS_PROBE_MOUNT_ROOT");
    const mountpoint = if (mount_root) |path| try allocator.dupeSentinel(u8, std.mem.span(path), 0) else try std.fmt.allocPrintSentinel(allocator, "/tmp/sfs-kernel-probe-{d}", .{c.getpid()}, 0);
    defer allocator.free(mountpoint);
    if (mount_root == null and c.mkdir(mountpoint, 0o700) != 0) return error.ProbeDirectoryFailed;
    const underlying = (try sfs.fuse.visibleLinuxMountIdentity(allocator, mountpoint)) orelse return error.ProbeUnderlyingMountMissing;
    var context: u8 = 0;
    var vfs = try core.vfs.Vfs.init(allocator, .{ .ctx = &context, .readFn = Fixture.readBlob }, .{ .ctx = &context, .loadRepoFn = Fixture.loadRepo, .loadStoreFn = Fixture.loadStore });
    defer vfs.deinit();
    // Deliberately kill a real mounted server, then reuse the SAME mountpoint.
    // No privileged external umount or fresh directory hides ENOTCONN recovery.
    var ready_pipe: [2]c.fd_t = undefined;
    if (c.socketpair(c.AF.UNIX, c.SOCK.STREAM | c.SOCK.CLOEXEC, 0, &ready_pipe) != 0) return error.ProbeSocketFailed;
    stage("probe: launching crash server\n");
    const crashed = c.fork();
    if (crashed < 0) return error.ProbeForkFailed;
    if (crashed == 0) {
        _ = c.close(ready_pipe[0]);
        const child_fd = sfs.fuse.openAndMountLinuxFuse(allocator, mountpoint) catch |err| {
            const diagnostic = try std.fmt.allocPrint(allocator, "child mount failed: {s}\n", .{@errorName(err)});
            _ = c.write(2, diagnostic.ptr, diagnostic.len);
            c._exit(90);
        };
        var child_stopped = std.atomic.Value(bool).init(false);
        const child_thread = try std.Thread.spawn(.{}, sfs.fuse.serveDevFuseFd, .{ allocator, &vfs, child_fd, &context, Fixture.noop, Fixture.noop, &child_stopped });
        _ = child_thread;
        _ = c.write(ready_pipe[1], "1", 1);
        var empty: [0]c.pollfd = .{};
        while (true) {
            _ = c.poll(&empty, 0, 1000);
        }
    }
    _ = c.close(ready_pipe[1]);
    var pollfds = [_]c.pollfd{.{ .fd = ready_pipe[0], .events = c.POLL.IN, .revents = 0 }};
    if (c.poll(&pollfds, 1, 10000) <= 0) return error.ProbeChildNotReady;
    var ready_byte: [1]u8 = undefined;
    if (c.read(ready_pipe[0], &ready_byte, 1) != 1) {
        var child_status: c_int = 0;
        _ = c.waitpid(crashed, &child_status, 0);
        const diagnostic = try std.fmt.allocPrint(allocator, "child exit status: {d}\n", .{child_status});
        _ = c.write(2, diagnostic.ptr, diagnostic.len);
        return error.ProbeChildMountFailed;
    }
    _ = c.close(ready_pipe[0]);
    const first_path = try std.fmt.allocPrintSentinel(allocator, "{s}/own/repo/probe.txt", .{mountpoint}, 0);
    defer allocator.free(first_path);
    const first_bytes = sfs.disk_store.readFilePosix(allocator, first_path) orelse return error.ProbeFirstReadFailed;
    defer allocator.free(first_bytes);
    if (!std.mem.eql(u8, first_bytes, "fuse-helper-ok")) return error.ProbeFirstReadFailed;
    stage("probe: crash server ready\n");
    if (c.kill(crashed, .KILL) != 0 or c.waitpid(crashed, null, 0) != crashed) return error.ProbeCrashFailed;
    var stale_stat: std.os.linux.Statx = undefined;
    const stale_probe = try std.fmt.allocPrintSentinel(allocator, "{s}/.probe-after-crash", .{mountpoint}, 0);
    defer allocator.free(stale_probe);
    const dead_result = c.statx(c.AT.FDCWD, stale_probe, c.AT.STATX_FORCE_SYNC, .{ .TYPE = true, .MODE = true, .SIZE = true }, &stale_stat);
    if (dead_result == 0 or std.posix.errno(dead_result) != .NOTCONN) {
        const diagnostic = try std.fmt.allocPrint(allocator, "stale stat result={d} errno={s}\n", .{ dead_result, @tagName(std.posix.errno(dead_result)) });
        _ = c.write(2, diagnostic.ptr, diagnostic.len);
        return error.ExpectedDeadFuseMount;
    }
    stage("probe: dead mount confirmed\n");
    // Inherited SIGCHLD=SIG_IGN must not turn a verified mount into failure.
    var ignored = std.mem.zeroes(c.Sigaction);
    ignored.handler = .{ .handler = std.posix.SIG.IGN };
    var previous: c.Sigaction = undefined;
    if (c.sigaction(c.SIG.CHLD, &ignored, &previous) != 0) return error.ProbeSignalFailed;
    defer _ = c.sigaction(c.SIG.CHLD, &previous, null);
    stage("probe: recovering mount\n");
    const recovered = try sfs.fuse.openAndMountLinuxFuseTracked(allocator, mountpoint);
    const fd = recovered.fd;
    stage("probe: recovered mount\n");
    defer _ = c.close(fd);
    var stopped = std.atomic.Value(bool).init(false);
    const thread = try std.Thread.spawn(.{}, sfs.fuse.serveDevFuseFd, .{ allocator, &vfs, fd, &context, Fixture.noop, Fixture.noop, &stopped });
    var mounted = true;
    var joined = false;
    defer if (!joined) {
        stopped.store(true, .release);
        if (mounted) sfs.fuse.unmountLinuxFuse(allocator, mountpoint);
        thread.join();
    };
    const mounts = sfs.disk_store.readFilePosix(allocator, "/proc/self/mountinfo") orelse return error.ProbeMountInfoMissing;
    defer allocator.free(mounts);
    const needle = try std.fmt.allocPrint(allocator, " {s} ", .{mountpoint});
    defer allocator.free(needle);
    var lines = std.mem.splitScalar(u8, mounts, '\n');
    var found = false;
    const identity_prefix = try std.fmt.allocPrint(allocator, "{d} ", .{recovered.identity.id});
    defer allocator.free(identity_prefix);
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, identity_prefix) or std.mem.indexOf(u8, line, needle) == null) continue;
        if (std.mem.indexOf(u8, line, " - fuse.sfs ") == null or std.mem.indexOf(u8, line, "nosuid") == null or std.mem.indexOf(u8, line, "nodev") == null or std.mem.indexOf(u8, line, "default_permissions") == null or std.mem.indexOf(u8, line, "allow_other") != null) return error.ProbeUnsafeMountOptions;
        found = true;
    }
    if (!found) return error.ProbeMountInfoMissing;
    stage("probe: options verified\n");
    const readonly = try std.fmt.allocPrintSentinel(allocator, "{s}/own/repo/readonly.txt", .{mountpoint}, 0);
    defer allocator.free(readonly);
    const forbidden = if (!root_probe) c.open(readonly, .{ .ACCMODE = .RDWR }, @as(c.mode_t, 0)) else -1;
    if (forbidden >= 0) {
        _ = c.close(forbidden);
        return error.ProbeKernelAllowed0444Write;
    }
    if (!root_probe and std.posix.errno(forbidden) != .ACCES) return error.ProbeWrongPermissionError;
    stage("probe: permissions verified\n");
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/own/repo/probe.txt", .{mountpoint}, 0);
    defer allocator.free(path);
    const bytes = sfs.disk_store.readFilePosix(allocator, path) orelse return error.KernelReadFailed;
    defer allocator.free(bytes);
    if (!std.mem.eql(u8, bytes, "fuse-helper-ok")) return error.BadKernelRead;
    const writer = c.open(path, .{ .ACCMODE = .RDWR }, @as(c.mode_t, 0));
    if (writer < 0) return error.KernelWriteOpenFailed;

    if (c.write(writer, "changed", 7) != 7) return error.KernelWriteFailed;
    _ = c.close(writer);
    const changed = sfs.disk_store.readFilePosix(allocator, path) orelse return error.KernelRereadFailed;
    defer allocator.free(changed);
    if (!std.mem.startsWith(u8, changed, "changed")) return error.BadKernelWrite;
    if (c.geteuid() != (if (root_probe) @as(c.uid_t, 0) else 1000)) return error.PrivilegeChanged;
    if (sfs.fuse.openAndMountLinuxFuseTracked(allocator, mountpoint)) |unexpected| {
        _ = c.close(unexpected.fd);
        return error.ProbeLiveMountWasStacked;
    } else |err| if (err != error.FuseMountpointAlreadyMounted) return err;
    stage("probe: read/write verified\n");
    if (root_probe) {
        const layered = std.os.linux.mount("tmpfs", mountpoint, "tmpfs", 0, 0);
        if (@as(isize, @bitCast(layered)) < 0) return error.ProbeForeignLayerFailed;
        const foreign_id = (try sfs.fuse.visibleLinuxMountIdentity(allocator, mountpoint)).?.id;
        var hidden_refused = false;
        sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mountpoint, recovered.identity) catch |err| {
            if (err != error.FuseMountIdentityHidden) return err;
            hidden_refused = true;
        };
        if (!hidden_refused) return error.ProbeHiddenMountWasNotRefused;
        try sfs.fuse.unmountLinuxFuseChecked(allocator, mountpoint);
        if ((try sfs.fuse.visibleLinuxMountIdentity(allocator, mountpoint)).?.id != foreign_id) return error.ProbeForeignLayerWasDetached;
        const removed = std.os.linux.umount2(mountpoint, 2);
        if (@as(isize, @bitCast(removed)) < 0) return error.ProbeForeignLayerCleanupFailed;
        if ((try sfs.fuse.visibleLinuxMountIdentity(allocator, mountpoint)).?.id != recovered.identity.id) return error.ProbeOwnMountChanged;
        stage("probe: hidden mount refusal preserved the visible foreign layer\n");
    }

    // A separate non-root process deliberately restricts itself with
    // no_new_privs. Its checked unmount MUST report the kernel refusal;
    // the original caller can still complete normal scoped cleanup.
    if (!root_probe) {
        const deny_env_path = try std.fmt.allocPrintSentinel(allocator, "SFS_PROBE_UNMOUNT_PATH={s}", .{mountpoint}, 0);
        defer allocator.free(deny_env_path);
        const deny_env = [_:null]?[*:0]const u8{ deny_env_path.ptr, "LANG=C", "PATH=/usr/bin:/bin" };
        const deny_argv = [_:null]?[*:0]const u8{"/proc/self/exe"};
        if (c.sigaction(c.SIG.CHLD, &previous, null) != 0) return error.ProbeSignalFailed;
        const denied_child = c.fork();
        if (denied_child < 0) return error.ProbeForkFailed;
        if (denied_child == 0) {
            if (std.os.linux.prctl(38, 1, 0, 0, 0) != 0) c._exit(91);
            _ = c.execve("/proc/self/exe", &deny_argv, &deny_env);
            c._exit(92);
        }
        var denied_status: c_int = 0;
        if (c.waitpid(denied_child, &denied_status, 0) != denied_child or denied_status != 0) return error.ProbeUnmountFailureNotReported;
        if (c.sigaction(c.SIG.CHLD, &ignored, null) != 0) return error.ProbeSignalFailed;
    }
    stopped.store(true, .release);
    thread.join();
    joined = true;
    stage("probe: idle server stopped\n");
    try sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mountpoint, recovered.identity);
    try sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mountpoint, recovered.identity);
    try sfs.fuse.unmountLinuxFuseChecked(allocator, mountpoint);
    if ((try sfs.fuse.visibleLinuxMountIdentity(allocator, mountpoint)).?.id != underlying.id) return error.ProbeUnderlyingMountChanged;
    // Simulate external SFS removal before daemon shutdown, then its defer retry.
    const external = try sfs.fuse.openAndMountLinuxFuseTracked(allocator, mountpoint);
    defer _ = c.close(external.fd);
    try sfs.fuse.unmountLinuxFuseChecked(allocator, mountpoint);
    try sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mountpoint, external.identity);
    try sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mountpoint, external.identity);
    if ((try sfs.fuse.visibleLinuxMountIdentity(allocator, mountpoint)).?.id != underlying.id) return error.ProbeUnderlyingMountChanged;
    stage("probe: checked unmount and underlying identity preserved\n");
    mounted = false;
    const final_mounts = sfs.disk_store.readFilePosix(allocator, "/proc/self/mountinfo") orelse return error.ProbeMountInfoMissing;
    defer allocator.free(final_mounts);
    if (mount_root != null) {
        if ((try sfs.fuse.visibleLinuxMountIdentity(allocator, mountpoint)).?.id != underlying.id) return error.ProbeUnderlyingMountChanged;
        stage("Mount-root kernel lifecycle preserved the original underlying mount identity.\n");
        return;
    }
    if (std.mem.indexOf(u8, final_mounts, needle) != null) return error.ProbeUnmountNotConfirmed;
    if (c.rmdir(mountpoint) != 0) return error.ProbeRmdirFailed;
    if (c.statx(c.AT.FDCWD, mountpoint, c.AT.STATX_FORCE_SYNC, .{ .TYPE = true, .MODE = true, .SIZE = true }, &stale_stat) == 0 or std.posix.errno(@as(c_int, -1)) != .NOENT) return error.ProbeDirectoryStillExists;
    const message = "Nonroot kernel stale restart, SIGCHLD, permissions, options, read/write, confirmed unmount/rmdir verified.\n";
    _ = c.write(1, message.ptr, message.len);
}
