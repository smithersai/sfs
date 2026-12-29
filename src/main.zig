//! `sfs` / `sfsd` — Production Smithers Virtual Monorepo Filesystem Daemon & CLI (Pure Zig).
//!
//! Modes:
//!   sfs [add|restore|login|logout|stop]   the `~/s` workspace on macOS; see src/ws/cli.zig
//!   sfs daemon --hub <url> --actor <user> [--token-file <path>] [--ctl-token-file <path>] --sandbox <id>
//!              --cache <dir> [--cache-max-bytes <n>] [--overlay-dir <dir>]
//!              [--ca-file <pem>] [--mode nfs|fuse] [--mount <dir>] [--nfs-port <p>] [--ctl-port <p>]
//!   sfs doctor [--mount <dir>]
//!   sfs status --ctl <url> <org/repo>
//!   sfs commit --ctl <url> <org/repo> -m <message>
//!   sfs flush --ctl <url>
//!   sfs prefetch --ctl <url> <org/repo> [dir]
//!   sfs stats --ctl <url>
//!   sfs fsmonitor --ctl <url> <org/repo> <version> <token>
//!
//! The Hub's bearer token comes from SFS_TOKEN or --token-file. The control plane's token, for the
//! daemon and for the commands above, comes from SFS_CTL_TOKEN or --ctl-token-file.

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;
const sfs = @import("sfs");
const core = @import("sfs_core");

/// An optimized build hides warnings by default, and the daemon's log is made of them.
pub const std_options: std.Options = .{ .log_level = .warn };

var shutdown_flag = std.atomic.Value(bool).init(false);

fn handleSignal(_: c.SIG) callconv(.c) void {
    shutdown_flag.store(true, .release);
}

fn writeStdout(msg: []const u8) void {
    _ = c.write(1, msg.ptr, msg.len);
}

fn writeStderr(msg: []const u8) void {
    _ = c.write(2, msg.ptr, msg.len);
}

fn parseArgSlices(allocator: std.mem.Allocator, args: std.process.Args) ![][]const u8 {
    var list: std.ArrayListUnmanaged([]const u8) = .empty;
    errdefer list.deinit(allocator);
    var it = args.iterate();
    while (it.next()) |arg| {
        try list.append(allocator, arg);
    }
    return list.toOwnedSlice(allocator);
}

extern "c" fn pthread_mutex_init(mutex: *c.pthread_mutex_t, attr: ?*const anyopaque) c_int;
extern "c" fn pthread_mutex_destroy(mutex: *c.pthread_mutex_t) c_int;
extern "c" fn pthread_mutex_lock(mutex: *c.pthread_mutex_t) c_int;
extern "c" fn pthread_mutex_trylock(mutex: *c.pthread_mutex_t) c_int;
extern "c" fn pthread_mutex_unlock(mutex: *c.pthread_mutex_t) c_int;

/// Real OS mutex via `pthread_mutex_t` (zero spin-wait CPU burn under contention).
const OsMutex = struct {
    raw: c.pthread_mutex_t = std.mem.zeroes(c.pthread_mutex_t),

    fn init(self: *OsMutex) void {
        _ = pthread_mutex_init(&self.raw, null);
    }
    fn deinit(self: *OsMutex) void {
        _ = pthread_mutex_destroy(&self.raw);
    }
    fn lock(self: *OsMutex) void {
        _ = pthread_mutex_lock(&self.raw);
    }
    fn tryLock(self: *OsMutex) bool {
        return pthread_mutex_trylock(&self.raw) == 0;
    }
    fn unlock(self: *OsMutex) void {
        _ = pthread_mutex_unlock(&self.raw);
    }
    fn lockOpaque(ctx: *anyopaque) void {
        const m: *OsMutex = @ptrCast(@alignCast(ctx));
        m.lock();
    }
    fn unlockOpaque(ctx: *anyopaque) void {
        const m: *OsMutex = @ptrCast(@alignCast(ctx));
        m.unlock();
    }
};

const SpillAdapter = struct {
    store: *sfs.disk_store.DiskOverlayStore,

    fn asVtable(self: *SpillAdapter) core.overlay.SpillStore {
        return .{
            .ctx = self,
            .spillFn = spillImpl,
            .loadFn = loadImpl,
            .removeFn = removeImpl,
        };
    }

    fn spillImpl(ctx: *anyopaque, bytes: []const u8) core.overlay.FsError!u64 {
        const self: *SpillAdapter = @ptrCast(@alignCast(ctx));
        return self.store.spill(bytes) catch return error.BlobUnavailable;
    }

    fn loadImpl(ctx: *anyopaque, allocator: std.mem.Allocator, slot: u64) core.overlay.FsError![]u8 {
        const self: *SpillAdapter = @ptrCast(@alignCast(ctx));
        return self.store.load(allocator, slot) orelse return error.BlobUnavailable;
    }

    fn removeImpl(ctx: *anyopaque, slot: u64) void {
        const self: *SpillAdapter = @ptrCast(@alignCast(ctx));
        self.store.remove(slot);
    }
};

const WalAdapter = struct {
    state: *const sfs.ctl.DaemonState,

    fn asVtable(self: *WalAdapter) core.vfs.WalSyncHook {
        return .{ .ctx = self, .syncRepoFn = syncRepoImpl };
    }

    fn syncRepoImpl(ctx: *anyopaque, mounted: *const core.vfs.MountedRepo) core.overlay.FsError!void {
        const self: *WalAdapter = @ptrCast(@alignCast(ctx));
        if (!self.state.saveRepoWalAndIndex(mounted)) return error.BlobUnavailable;
    }
};

/// Waits up to 250 ms for a connection. The receive timeout of a socket does not bound accept on
/// macOS, so the listener is polled.
fn acceptWithin250Ms(listener: posix.fd_t) ?posix.fd_t {
    var fds = [1]c.pollfd{.{ .fd = listener, .events = c.POLL.IN, .revents = 0 }};
    if (c.poll(&fds, 1, 250) <= 0) return null;
    const client = c.accept(listener, null, null);
    if (client < 0) return null;
    // macOS hands the listener's non-blocking mode to the connection.
    _ = c.fcntl(client, c.F.SETFL, @as(c_int, 0));
    const send_limit: c.timeval = .{ .sec = 5, .usec = 0 };
    _ = c.setsockopt(client, c.SOL.SOCKET, c.SO.SNDTIMEO, &send_limit, @sizeOf(c.timeval));
    return client;
}

/// A connection may be gone again by the time accept runs, which must not block.
fn setNonBlocking(listener: posix.fd_t) void {
    _ = c.fcntl(listener, c.F.SETFL, @as(c_int, @bitCast(c.O{ .NONBLOCK = true })));
}

const CtlWorker = struct {
    listen_fd: posix.fd_t,
    state: *sfs.ctl.DaemonState,
    mutex: *OsMutex,
    done: std.atomic.Value(bool) = .init(false),
};

fn runCtlLoop(ctx: *CtlWorker) void {
    defer ctx.done.store(true, .release);
    while (!shutdown_flag.load(.acquire)) {
        const cfd = acceptWithin250Ms(ctx.listen_fd) orelse continue;
        defer _ = c.close(cfd);

        // Read & frame HTTP request OUTSIDE the global VFS mutex (slow clients never stall FUSE/NFS!)
        switch (sfs.ctl.readControlRequest(ctx.state.allocator, cfd, &shutdown_flag)) {
            .ok => |parsed_val| {
                var parsed = parsed_val;
                defer parsed.deinit();
                ctx.mutex.lock();
                // Nothing may change the file system after the last flush.
                if (shutdown_flag.load(.acquire)) {
                    ctx.mutex.unlock();
                    return;
                }
                const resp = sfs.ctl.dispatchControlRequest(ctx.state, &parsed);
                ctx.mutex.unlock();
                defer if (resp.body.len > 0) ctx.state.allocator.free(resp.body);
                sfs.ctl.sendHttp(cfd, resp.status, "application/json", resp.body);
            },
            .bad_request => sfs.ctl.sendHttp(cfd, 400, "application/json", "{\"error\":\"bad_request\"}"),
            .payload_too_large => sfs.ctl.sendHttp(cfd, 413, "application/json", "{\"error\":\"payload_too_large\"}"),
            .closed => {},
        }
    }
}

const max_nfs_workers: usize = 32;
const max_nfs_record_bytes: usize = 4 * 1024 * 1024;
const max_nfs_fragments: usize = 64;
const max_nfs_idle_polls: usize = 120; // 120 * 250ms = 30s idle connection reap

const NfsWorkerSlot = struct {
    active: bool = false,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    client_fd: posix.fd_t = -1,
    thread: std.Thread = undefined,
    allocator: std.mem.Allocator = undefined,
    vfs: *core.vfs.Vfs = undefined,
    export_path: *const sfs.nfs.ExportPath = undefined,
    mutex: *OsMutex = undefined,
};

fn serveNfsConnLocked(slot: *NfsWorkerSlot) void {
    defer {
        _ = c.close(slot.client_fd);
        slot.done.store(true, .release);
    }

    var rcv_tv: c.timeval = .{ .sec = 0, .usec = 250_000 };
    _ = c.setsockopt(slot.client_fd, c.SOL.SOCKET, c.SO.RCVTIMEO, &rcv_tv, @sizeOf(c.timeval));

    var idle_polls: usize = 0;
    while (!shutdown_flag.load(.acquire)) {
        var full_msg: std.ArrayListUnmanaged(u8) = .empty;
        defer full_msg.deinit(slot.allocator);

        var last_frag = false;
        var frag_count: usize = 0;
        while (!last_frag) {
            if (shutdown_flag.load(.acquire)) return;
            frag_count += 1;
            if (frag_count > max_nfs_fragments) return;

            var hdr: [4]u8 = undefined;
            var got: usize = 0;
            while (got < 4) {
                if (shutdown_flag.load(.acquire)) return;
                const n = c.read(slot.client_fd, hdr[got..].ptr, 4 - got);
                if (n < 0) {
                    const e = posix.errno(n);
                    if (e == .AGAIN or e == .INTR) {
                        idle_polls += 1;
                        if (idle_polls >= max_nfs_idle_polls) return;
                        continue;
                    }
                    return;
                }
                if (n == 0) return;
                idle_polls = 0;
                got += @intCast(n);
            }
            const mark = std.mem.readInt(u32, &hdr, .big);
            last_frag = (mark & 0x8000_0000) != 0;
            const frag_len: usize = mark & 0x7fff_ffff;
            const old_len = full_msg.items.len;
            const sum = @addWithOverflow(old_len, frag_len);
            if (sum[1] != 0 or sum[0] > max_nfs_record_bytes) return;
            full_msg.resize(slot.allocator, sum[0]) catch return;
            var fgot: usize = 0;
            while (fgot < frag_len) {
                if (shutdown_flag.load(.acquire)) return;
                const n = c.read(slot.client_fd, full_msg.items.ptr + old_len + fgot, frag_len - fgot);
                if (n < 0) {
                    const e = posix.errno(n);
                    if (e == .AGAIN or e == .INTR) {
                        idle_polls += 1;
                        if (idle_polls >= max_nfs_idle_polls) return;
                        continue;
                    }
                    return;
                }
                if (n == 0) return;
                idle_polls = 0;
                fgot += @intCast(n);
            }
        }

        if (shutdown_flag.load(.acquire)) return;
        slot.mutex.lock();
        if (shutdown_flag.load(.acquire)) {
            slot.mutex.unlock();
            return;
        }
        const reply = sfs.nfs.dispatchRpcCall(slot.allocator, slot.vfs, slot.export_path, full_msg.items) catch {
            slot.mutex.unlock();
            return;
        };
        slot.mutex.unlock();
        defer slot.allocator.free(reply);

        var rm: [4]u8 = undefined;
        std.mem.writeInt(u32, &rm, @as(u32, @intCast(reply.len)) | 0x8000_0000, .big);
        if (!sfs.disk_store.writeAllFd(slot.client_fd, &rm)) return;
        if (!sfs.disk_store.writeAllFd(slot.client_fd, reply)) return;
    }
}

fn reapFinishedNfsWorkers(workers: []NfsWorkerSlot) void {
    for (workers) |*slot| {
        if (slot.active and slot.done.load(.acquire)) {
            slot.thread.join();
            slot.active = false;
            slot.done.store(false, .release);
            slot.client_fd = -1;
        }
    }
}

// Shutdown, from the signal: requests that are running may finish, then Hub requests are aborted,
// then the overlay goes to the Hub, or to local files when the Hub does not take it in time. The sum
// stays under the 10 seconds after which Docker kills a container.
const drain_ms = 2000;
const abort_ms = 1000;
const final_flush_ms = 4000;

fn sleepMs(ms: c_int) void {
    var none: [1]c.pollfd = undefined;
    _ = c.poll(&none, 0, ms);
}

/// Aborts the running Hub request, and with it the wait for the file system lock, `drain_ms` after
/// the signal. `settled` ends the wait early.
const HubAborter = struct {
    cancel: std.atomic.Value(bool) = .init(false),
    settled: std.atomic.Value(bool) = .init(false),

    fn run(self: *HubAborter) void {
        while (!shutdown_flag.load(.acquire)) sleepMs(100);
        const until = sfs.hub_http.nowMs() + drain_ms;
        while (!self.settled.load(.acquire) and sfs.hub_http.nowMs() < until) sleepMs(10);
        self.cancel.store(true, .release);
    }
};

/// Waits for the threads that serve clients. False when one is still busy at the deadline: it holds
/// references to the daemon's state, so that state must not be torn down.
/// The connections are left alone. Calling shutdown(2) on the socket of a kernel NFS client can wedge
/// the mount; each worker sees `shutdown_flag` within 250 ms and closes its own.
fn settleWorkers(nfs_workers: []NfsWorkerSlot, ctl: *const CtlWorker, until: u64) bool {
    while (true) {
        reapFinishedNfsWorkers(nfs_workers);
        var busy = !ctl.done.load(.acquire);
        for (nfs_workers) |*slot| busy = busy or slot.active;
        if (!busy) return true;
        if (sfs.hub_http.nowMs() >= until) return false;
        sleepMs(10);
    }
}

/// Ends the process and the busy thread with it. Returning would free what that thread uses.
fn exitWithBusyThread(ok: bool) noreturn {
    writeStderr("{\"stage\":\"shutdown\",\"error\":\"RequestStillRunning\"}\n");
    std.process.exit(@intFromBool(!ok));
}

/// Sends the overlay to the Hub, or else to local files. False when some of it is in neither.
/// Call it once no new request can start.
fn saveOverlay(allocator: std.mem.Allocator, state: *sfs.ctl.DaemonState, mutex: *OsMutex, until: u64) bool {
    if (state.local_only) return true;
    while (!mutex.tryLock()) {
        if (sfs.hub_http.nowMs() >= until) {
            writeStderr("{\"stage\":\"shutdown_flush\",\"error\":\"FileSystemBusy\"}\n");
            return false;
        }
        sleepMs(10);
    }
    defer mutex.unlock();
    // Local files first: whoever ends this process during a slow upload then loses nothing.
    // A flush that succeeds replaces them with the next generation.
    _ = state.persistAllLocalWalsStrict();
    state.backend.cancel = null;
    state.backend.deadline_ms = sfs.hub_http.nowMs() + final_flush_ms;
    _ = state.flushOverlayToHub() catch |err| {
        const wal_rep = state.persistAllLocalWalsStrict();
        const diag = std.fmt.allocPrint(allocator, "{{\"stage\":\"shutdown_flush\",\"error\":\"{s}\",\"localWalsSaved\":{d},\"localWalsFailed\":{d}}}\n", .{ @errorName(err), wal_rep.saved, wal_rep.failed }) catch "";
        if (diag.len > 0) {
            writeStderr(diag);
            allocator.free(diag);
        }
        return wal_rep.failed == 0;
    };
    return true;
}

/// Stops on a token option that the caller could not use. A warning would come after `ps` had already
/// shown the secret, and ignoring the option would start a daemon without its token.
fn refuseTokenOption(arg: []const u8) void {
    const name = arg[0 .. std.mem.indexOfScalar(u8, arg, '=') orelse arg.len];
    const advice: []const u8 = if (std.mem.eql(u8, name, "--token"))
        "--token is refused, because `ps` shows arguments to every user. Set SFS_TOKEN, or pass --token-file <path>.\n"
    else if (std.mem.eql(u8, name, "--ctl-token"))
        "--ctl-token is refused, because `ps` shows arguments to every user. Set SFS_CTL_TOKEN, or pass --ctl-token-file <path>.\n"
    else if (std.mem.eql(u8, name, "--token-file") or std.mem.eql(u8, name, "--ctl-token-file"))
        "--token-file and --ctl-token-file take a path as the next argument.\n"
    else
        return;
    writeStderr(advice);
    std.process.exit(2);
}

/// Reads a secret, or explains and stops. Release the result with `sfs.secret.discard`.
fn readSecret(init: std.process.Init, file: ?[]const u8, comptime env: []const u8) ?[]u8 {
    return sfs.secret.load(init.gpa, init.io, file, init.environ_map.get(env)) catch |err| {
        writeStderr(if (file) |path| path else env);
        writeStderr(switch (err) {
            error.SecretEmpty => ": holds no secret\n",
            error.SecretMalformed => ": must hold one line without spaces\n",
            error.SecretFileUnreadable => ": not a file this user can read\n",
            error.SecretFileNotPrivate => ": other users have access to this file; run chmod 600 on it, and chmod -N if it has an access list\n",
            error.OutOfMemory => ": out of memory\n",
        });
        std.process.exit(2);
    };
}

/// Why an NFS mount by this user cannot work, or null when nothing visible rules it out.
///
/// macOS has no setting for mounts by ordinary users. Its kernel asks two questions (prepare_coveredvp
/// in XNU's vfs_syscalls.c): does the caller own the directory, or is it root; and does the system's
/// security policy allow the mount. Only the first can be answered without mounting.
fn nfsBlocker(mount_nfs: bool, mountpoint: ?[:0]const u8) ?[]const u8 {
    if (builtin.os.tag != .macos) return "NFS mode is for macOS";
    if (!mount_nfs) return "/sbin/mount_nfs is missing";
    const path = mountpoint orelse return null;
    var st: c.Stat = undefined;
    if (c.fstatat(c.AT.FDCWD, path.ptr, &st, 0) != 0) return "the mount point does not exist or cannot be reached";
    if (st.mode & c.S.IFMT != c.S.IFDIR) return "the mount point is not a directory";
    if (st.uid != c.getuid() and c.getuid() != 0) return "the mount point belongs to another user";
    return null;
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const argv = try parseArgSlices(allocator, init.minimal.args);
    defer allocator.free(argv);

    // The `~/s` workspace. Its commands and the older daemon's share no name.
    if (builtin.os.tag == .macos and sfs.ws.cli.handles(argv[@min(1, argv.len)..])) std.process.exit(sfs.ws.cli.main(argv[1..]));

    if (argv.len < 2) {
        writeStderr("usage: sfs <daemon|doctor|status|commit|flush|prefetch|stats|fsmonitor> [options]\n");
        return;
    }

    const cmd = argv[1];

    if (std.mem.eql(u8, cmd, "doctor")) {
        // Honest, read-only host capability probe (never modifies host sysctls or sandboxes).
        const plat: []const u8 = @tagName(builtin.os.tag);
        const arch: []const u8 = @tagName(builtin.cpu.arch);
        const dev_fuse_rw = if (builtin.os.tag == .linux) (c.access("/dev/fuse", 6) == 0) else false;
        const fusermount3 = if (builtin.os.tag == .linux) (c.access("/usr/bin/fusermount3", 1) == 0) else false;
        var no_new_privs = false;
        if (builtin.os.tag == .linux) {
            if (sfs.disk_store.readFilePosix(allocator, "/proc/self/status")) |st_bytes| {
                defer allocator.free(st_bytes);
                if (std.mem.indexOf(u8, st_bytes, "NoNewPrivs:\t1") != null or
                    std.mem.indexOf(u8, st_bytes, "NoNewPrivs: 1") != null)
                {
                    no_new_privs = true;
                }
            }
        }
        const mount_nfs = if (builtin.os.tag == .macos) (c.access("/sbin/mount_nfs", 1) == 0) else false;
        const mountpoint: ?[:0]const u8 = for (argv[2..], 3..) |arg, next| {
            if (std.mem.eql(u8, arg, "--mount") and next < argv.len) break try allocator.dupeSentinel(u8, argv[next], 0);
        } else null;
        defer if (mountpoint) |path| allocator.free(path);
        const nfs_blocker = nfsBlocker(mount_nfs, mountpoint);
        const fuse_usable = dev_fuse_rw and (fusermount3 and !no_new_privs or c.getuid() == 0);
        // Never "nfs": no check short of a mount proves that one works.
        const recommended: []const u8 = if (fuse_usable) "fuse" else "clone-fallback";

        var self_hex: [64]u8 = @splat('0');
        if (argv.len > 0) {
            const exe_z = std.fmt.allocPrintSentinel(allocator, "{s}", .{argv[0]}, 0) catch null;
            if (exe_z) |ez| {
                defer allocator.free(ez);
                if (sfs.disk_store.readFilePosix(allocator, ez)) |bin_bytes| {
                    defer allocator.free(bin_bytes);
                    self_hex = core.manifest.sha256ToHex(core.overlay.computeSha256(bin_bytes));
                }
            }
        }
        const doc = try std.fmt.allocPrint(
            allocator,
            "{{\"platform\":\"{s}\",\"arch\":\"{s}\",\"uid\":{d},\"binarySha256\":\"{s}\",\"devFuseRw\":{s},\"fusermount3\":{s},\"noNewPrivs\":{s},\"mountNfs\":{s},\"fuseUsable\":{s},\"nfsUsable\":{s},\"nfsReason\":\"{s}\",\"recommendedBackend\":\"{s}\",\"shadowEvidenceOnly\":true}}\n",
            .{
                plat,
                arch,
                c.getuid(),
                &self_hex,
                if (dev_fuse_rw) "true" else "false",
                if (fusermount3) "true" else "false",
                if (no_new_privs) "true" else "false",
                if (mount_nfs) "true" else "false",
                if (fuse_usable) "true" else "false",
                if (nfs_blocker == null) "null" else "false",
                nfs_blocker orelse "only a mount can tell, since system policy may still refuse one",
                recommended,
            },
        );
        defer allocator.free(doc);
        writeStdout(doc);
        return;
    }

    if (std.mem.eql(u8, cmd, "daemon")) {
        const default_hub_url = "http://127.0.0.1:7780";
        var hub_url: []const u8 = default_hub_url;
        var ca_file: ?[]const u8 = null;
        var actor: []const u8 = "will";
        var token_file: ?[]const u8 = null;
        var ctl_token_file: ?[]const u8 = null;
        var sandbox_id: []const u8 = "sbx_default";
        var local_only: bool = false;
        var initial_snapshot_dir: ?[]const u8 = null;
        var initial_snapshot_id: ?[]const u8 = null;
        var default_cache_buf: [64]u8 = undefined;
        const default_cache_dir = std.fmt.bufPrint(&default_cache_buf, "/tmp/sfs-cache-{d}", .{c.getuid()}) catch "/tmp/sfs-cache";
        var cache_dir: []const u8 = default_cache_dir;
        var overlay_dir_opt: ?[]const u8 = null;
        var cache_max_bytes: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB bounded LRU
        var mode: []const u8 = "nfs";
        var mountpoint: ?[]const u8 = null;
        var nfs_port: u16 = 0;
        var ctl_port: u16 = 0;

        var i: usize = 2;
        while (i < argv.len) : (i += 1) {
            if (std.mem.eql(u8, argv[i], "--hub") and i + 1 < argv.len) {
                i += 1;
                hub_url = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--ca-file") and i + 1 < argv.len) {
                i += 1;
                ca_file = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--actor") and i + 1 < argv.len) {
                i += 1;
                actor = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--token-file") and i + 1 < argv.len) {
                i += 1;
                token_file = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--ctl-token-file") and i + 1 < argv.len) {
                i += 1;
                ctl_token_file = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--sandbox") and i + 1 < argv.len) {
                i += 1;
                sandbox_id = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--cache") and i + 1 < argv.len) {
                i += 1;
                cache_dir = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--overlay-dir") and i + 1 < argv.len) {
                i += 1;
                overlay_dir_opt = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--cache-max-bytes") and i + 1 < argv.len) {
                i += 1;
                cache_max_bytes = try std.fmt.parseInt(u64, argv[i], 10);
            } else if (std.mem.eql(u8, argv[i], "--mode") and i + 1 < argv.len) {
                i += 1;
                mode = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--mount") and i + 1 < argv.len) {
                i += 1;
                mountpoint = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--nfs-port") and i + 1 < argv.len) {
                i += 1;
                nfs_port = try std.fmt.parseInt(u16, argv[i], 10);
            } else if (std.mem.eql(u8, argv[i], "--ctl-port") and i + 1 < argv.len) {
                i += 1;
                ctl_port = try std.fmt.parseInt(u16, argv[i], 10);
            } else if (std.mem.eql(u8, argv[i], "--local")) {
                local_only = true;
            } else if (std.mem.eql(u8, argv[i], "--snapshot") and i + 1 < argv.len) {
                i += 1;
                initial_snapshot_dir = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--snapshot-id") and i + 1 < argv.len) {
                i += 1;
                initial_snapshot_id = argv[i];
            } else refuseTokenOption(argv[i]);
        }
        const bearer_token = readSecret(init, token_file, "SFS_TOKEN");
        defer if (bearer_token) |t| sfs.secret.discard(allocator, t);
        const ctl_token = readSecret(init, ctl_token_file, "SFS_CTL_TOKEN");
        defer if (ctl_token) |t| sfs.secret.discard(allocator, t);

        // ALWAYS enable owner-only durable overlay spill + WAL2 directory by default so fsync/COMMIT never lose data!
        const default_overlay_dir = try std.fmt.allocPrint(allocator, "/tmp/sfs-overlay-{d}", .{c.getuid()});
        defer allocator.free(default_overlay_dir);
        const overlay_dir = overlay_dir_opt orelse default_overlay_dir;

        var sa = std.mem.zeroes(c.Sigaction);
        sa.handler = .{ .handler = handleSignal };
        _ = c.sigaction(c.SIG.TERM, &sa, null);
        _ = c.sigaction(c.SIG.INT, &sa, null);

        // A local daemon never asks the Hub, so its address is not looked at.
        const endpoint = if (local_only) default_hub_url else hub_url;
        var backend = sfs.http_client.HubBackend.init(allocator, endpoint, actor, bearer_token, cache_dir, cache_max_bytes, ca_file) catch |err| {
            const msg = std.fmt.allocPrint(allocator, "{{\"stage\":\"hub_client\",\"error\":\"{s}\"}}\n", .{@errorName(err)}) catch "hub client failed\n";
            writeStderr(msg);
            std.process.exit(1);
        };
        defer backend.deinit();

        var local_backend = sfs.local_snapshot.LocalBlobBackend{ .cache = &backend.cache };
        defer local_backend.deinit();

        var vfs = try core.vfs.Vfs.init(
            allocator,
            if (local_only) local_backend.blobSource() else backend.blobSource(),
            if (local_only) local_backend.repoLoader() else backend.repoLoader(),
        );
        defer vfs.deinit();
        vfs.setBlobSink(local_backend.blobSink());
        vfs.instance_id = sfs.disk_store.bootEntropyU64();
        vfs.expected_uid = @intCast(c.getuid());

        var disk_overlay = sfs.disk_store.DiskOverlayStore.init(allocator, overlay_dir);
        var spill_adapter = SpillAdapter{ .store = &disk_overlay };
        vfs.setSpillStore(spill_adapter.asVtable(), 4096);

        var state = sfs.ctl.DaemonState{
            .allocator = allocator,
            .sandbox_id = try allocator.dupe(u8, sandbox_id),
            .actor = try allocator.dupe(u8, actor),
            .hub_url = try allocator.dupe(u8, if (local_only) "local://" else hub_url),
            .bearer_token = if (bearer_token) |t| try allocator.dupe(u8, t) else null,
            .ctl_token = if (ctl_token) |t| try allocator.dupe(u8, t) else null,
            .backend = &backend,
            .blob_cache = &backend.cache,
            .local_blobs = &local_backend,
            .local_only = local_only,
            .vfs = &vfs,
            .overlay_store = &disk_overlay,
        };
        defer state.deinit();

        var wal_adapter = WalAdapter{
            .state = &state,
        };
        vfs.setWalHook(wal_adapter.asVtable());

        // Nothing to save yet, so a signal ends the start at once.
        backend.cancel = &shutdown_flag;
        const hydrated: usize = if (local_only) blk: {
            state.hydrated_ok = true;
            if (initial_snapshot_dir) |sdir| {
                _ = state.registerLocalSnapshot(initial_snapshot_id, sdir, &.{}) catch |err| {
                    const msg = std.fmt.allocPrint(allocator, "{{\"stage\":\"initial_snapshot\",\"error\":\"{s}\"}}\n", .{@errorName(err)}) catch "initial snapshot failed\n";
                    writeStderr(msg);
                    std.process.exit(1);
                };
            }
            break :blk 0;
        } else state.hydrateFromHub() catch |err| {
            const msg = std.fmt.allocPrint(allocator, "{{\"stage\":\"startup_hydrate\",\"error\":\"{s}\",\"sandboxId\":\"{s}\"}}\n", .{ @errorName(err), sandbox_id }) catch "startup hydration failed\n";
            writeStderr(msg);
            std.process.exit(1);
        };

        var mutex: OsMutex = .{};
        mutex.init();
        defer mutex.deinit();

        const ctl_bound = try sfs.nfs.bindLoopbackTcp(ctl_port);
        defer _ = c.close(ctl_bound.fd);
        setNonBlocking(ctl_bound.fd);

        var aborter: HubAborter = .{};
        backend.cancel = &aborter.cancel;
        const aborter_thread = try std.Thread.spawn(.{}, HubAborter.run, .{&aborter});
        defer {
            shutdown_flag.store(true, .release);
            aborter.settled.store(true, .release);
            aborter_thread.join();
        }
        var ctl_worker: CtlWorker = .{ .listen_fd = ctl_bound.fd, .state = &state, .mutex = &mutex };
        const ctl_thread = try std.Thread.spawn(.{}, runCtlLoop, .{&ctl_worker});
        defer {
            shutdown_flag.store(true, .release);
            ctl_thread.join();
        }

        if (std.mem.eql(u8, mode, "fuse")) {
            if (builtin.os.tag != .linux) {
                writeStderr("fuse mode requires Linux; use --mode nfs on macOS\n");
                std.process.exit(1);
            }
            const mp = mountpoint orelse "/s";
            const mounted_fuse = try sfs.fuse.openAndMountLinuxFuseTracked(allocator, mp);
            const fuse_fd = mounted_fuse.fd;
            var mounted = true;
            defer {
                if (mounted) sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mp, mounted_fuse.identity) catch |err| {
                    const diagnostic = std.fmt.allocPrint(allocator, "sfs unmount failed: {s}\n", .{@errorName(err)}) catch "";
                    if (diagnostic.len > 0) {
                        writeStderr(diagnostic);
                        allocator.free(diagnostic);
                    }
                };
                _ = c.close(fuse_fd);
            }

            var ready_buf: std.ArrayListUnmanaged(u8) = .empty;
            defer ready_buf.deinit(allocator);
            try ready_buf.appendSlice(allocator, "{\"ready\":true,\"mode\":\"fuse\",\"mount\":");
            try sfs.http_client.appendJsonString(allocator, &ready_buf, mp);
            try ready_buf.appendSlice(allocator, ",\"sandboxId\":");
            try sfs.http_client.appendJsonString(allocator, &ready_buf, sandbox_id);
            const ready_tail = try std.fmt.allocPrint(
                allocator,
                ",\"ctlPort\":{d},\"instanceId\":{d},\"generation\":{d},\"hydratedOverlayEntries\":{d}}}\n",
                .{ ctl_bound.port, vfs.instance_id, state.sandbox_generation, hydrated },
            );
            defer allocator.free(ready_tail);
            try ready_buf.appendSlice(allocator, ready_tail);
            writeStdout(ready_buf.items);

            sfs.fuse.serveDevFuseFd(allocator, &vfs, fuse_fd, &mutex, OsMutex.lockOpaque, OsMutex.unlockOpaque, &shutdown_flag);

            shutdown_flag.store(true, .release);
            const until = sfs.hub_http.nowMs() + drain_ms + abort_ms;
            const settled = settleWorkers(&.{}, &ctl_worker, until);
            const saved = saveOverlay(allocator, &state, &mutex, until);
            if (!settled) {
                var unmounted = true;
                sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mp, mounted_fuse.identity) catch {
                    unmounted = false;
                };
                exitWithBusyThread(saved and unmounted);
            }
            try sfs.fuse.unmountLinuxFuseIdentityChecked(allocator, mp, mounted_fuse.identity);
            mounted = false;
            if (!saved) return error.ShutdownFlushFailed;
            return;
        }

        const export_path = try sfs.nfs.randomExportPath(init.io);
        try init.io.randomSecure(std.mem.asBytes(&vfs.handle_key));
        const nfs_bound = try sfs.nfs.bindLoopbackTcp(nfs_port);
        defer _ = c.close(nfs_bound.fd);
        setNonBlocking(nfs_bound.fd);

        var ready_buf: std.ArrayListUnmanaged(u8) = .empty;
        defer ready_buf.deinit(allocator);
        try ready_buf.appendSlice(allocator, "{\"ready\":true,\"mode\":\"nfs\",\"sandboxId\":");
        try sfs.http_client.appendJsonString(allocator, &ready_buf, sandbox_id);
        const ready_tail = try std.fmt.allocPrint(
            allocator,
            ",\"nfsPort\":{d},\"nfsExport\":\"{s}\",\"ctlPort\":{d},\"instanceId\":{d},\"generation\":{d},\"hydratedOverlayEntries\":{d}}}\n",
            .{ nfs_bound.port, &export_path, ctl_bound.port, vfs.instance_id, state.sandbox_generation, hydrated },
        );
        defer allocator.free(ready_tail);
        try ready_buf.appendSlice(allocator, ready_tail);
        writeStdout(ready_buf.items);

        var nfs_workers: [max_nfs_workers]NfsWorkerSlot = @splat(.{});
        while (!shutdown_flag.load(.acquire)) {
            reapFinishedNfsWorkers(&nfs_workers);
            const client = acceptWithin250Ms(nfs_bound.fd) orelse continue;

            var chosen: ?*NfsWorkerSlot = null;
            for (&nfs_workers) |*slot| {
                if (!slot.active) {
                    chosen = slot;
                    break;
                }
            }
            const slot = chosen orelse {
                _ = c.close(client);
                continue;
            };
            slot.* = .{
                .active = true,
                .done = std.atomic.Value(bool).init(false),
                .client_fd = client,
                .allocator = allocator,
                .vfs = &vfs,
                .export_path = &export_path,
                .mutex = &mutex,
            };
            slot.thread = std.Thread.spawn(.{}, serveNfsConnLocked, .{slot}) catch {
                slot.active = false;
                slot.client_fd = -1;
                _ = c.close(client);
                continue;
            };
        }

        const until = sfs.hub_http.nowMs() + drain_ms + abort_ms;
        const settled = settleWorkers(&nfs_workers, &ctl_worker, until);
        const saved = saveOverlay(allocator, &state, &mutex, until);
        if (!settled) exitWithBusyThread(saved);
        if (!saved) std.process.exit(1);
        return;
    }

    // CLI control commands talking to running `sfsd`
    var ctl_url: []const u8 = "http://127.0.0.1:7781";
    var ctl_token_file: ?[]const u8 = null;
    var positional: std.ArrayListUnmanaged([]const u8) = .empty;
    defer positional.deinit(allocator);
    var message: []const u8 = "commit from sfs";
    var expected_git_tree: ?[]const u8 = null;

    var i: usize = 2;
    while (i < argv.len) : (i += 1) {
        if (std.mem.eql(u8, argv[i], "--ctl") and i + 1 < argv.len) {
            i += 1;
            ctl_url = argv[i];
        } else if (std.mem.eql(u8, argv[i], "--ctl-token-file") and i + 1 < argv.len) {
            i += 1;
            ctl_token_file = argv[i];
        } else if (std.mem.eql(u8, argv[i], "--expected-git-tree-oid")) {
            if (!std.mem.eql(u8, cmd, "commit") or i + 1 >= argv.len or !sfs.ctl.validGitTreeOid(argv[i + 1])) {
                writeStderr("expected Git tree must be a lowercase 40-hex OID on commit\n");
                std.process.exit(2);
            }
            i += 1;
            expected_git_tree = argv[i];
        } else if ((std.mem.eql(u8, argv[i], "-m") or std.mem.eql(u8, argv[i], "--message")) and i + 1 < argv.len) {
            i += 1;
            message = argv[i];
        } else {
            refuseTokenOption(argv[i]);
            try positional.append(allocator, argv[i]);
        }
    }

    if (std.mem.eql(u8, cmd, "commit-capabilities")) {
        writeStdout("verified-git-tree-v1\n");
        return;
    }

    const cli_ctl_token = readSecret(init, ctl_token_file, "SFS_CTL_TOKEN");
    defer if (cli_ctl_token) |t| sfs.secret.discard(allocator, t);

    if (std.mem.eql(u8, cmd, "copy") or std.mem.eql(u8, cmd, "changes")) {
        const create = std.mem.eql(u8, cmd, "copy");
        const args = positional.items;
        const count: usize = if (create) 3 else 1;
        if (args.len != count or !core.manifest.isSafeIdentifier(args[count - 1])) {
            writeStderr("usage: sfs copy <folder|snapshot|repo|copy> <source> <id> or sfs changes <id>\n");
            std.process.exit(2);
        }
        const path = if (create) "/ctl/copies" else try std.fmt.allocPrint(allocator, "/ctl/views/{s}/changes", .{args[0]});
        defer if (!create) allocator.free(path);
        const body = if (create) blk: {
            const kind = std.meta.stringToEnum(sfs.ctl.CopyKind, args[0]) orelse {
                writeStderr("source must be folder, snapshot, repo or copy\n");
                std.process.exit(2);
            };
            break :blk try std.json.Stringify.valueAlloc(allocator, sfs.ctl.CopyRequest{ .id = args[2], .kind = kind, .source = args[1] }, .{});
        } else "";
        defer if (create) allocator.free(body);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, if (create) "POST" else "GET", path, "cli", cli_ctl_token, if (create) "application/json" else null, body);
        defer allocator.free(resp.body);
        if (!sfs.disk_store.writeAllFd(1, resp.body)) return error.IoFailed;
        writeStdout("\n");
        if (resp.status >= 400) std.process.exit(1);
        return;
    }

    if (std.mem.eql(u8, cmd, "stats")) {
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", "/ctl/stats", "cli", cli_ctl_token, null, "");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        if (resp.status >= 400) std.process.exit(1);
        return;
    }

    if (std.mem.eql(u8, cmd, "flush")) {
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", "/ctl/flush", "cli", cli_ctl_token, "application/json", "{}");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        if (resp.status >= 400) std.process.exit(1);
        return;
    }

    if (std.mem.eql(u8, cmd, "prefetch") and positional.items.len >= 1) {
        const dir = if (positional.items.len >= 2) positional.items[1] else "";
        const path = try std.fmt.allocPrint(allocator, "/ctl/prefetch/{s}", .{positional.items[0]});
        defer allocator.free(path);
        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(allocator);
        try body.appendSlice(allocator, "{\"dir\":");
        try sfs.http_client.appendJsonString(allocator, &body, dir);
        try body.append(allocator, '}');
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", path, "cli", cli_ctl_token, "application/json", body.items);
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        if (resp.status >= 400) std.process.exit(1);
        return;
    }

    if (std.mem.eql(u8, cmd, "status") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/status/{s}", .{positional.items[0]});
        defer allocator.free(path);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", path, "cli", cli_ctl_token, null, "");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        if (resp.status >= 400) std.process.exit(1);
        return;
    }

    if (std.mem.eql(u8, cmd, "commit") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/{s}/{s}", .{ if (expected_git_tree != null) "commit-verified" else "commit", positional.items[0] });
        defer allocator.free(path);
        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(allocator);
        try body.appendSlice(allocator, "{\"message\":");
        try sfs.http_client.appendJsonString(allocator, &body, message);
        if (expected_git_tree) |oid| {
            try body.appendSlice(allocator, ",\"expectedGitTreeOid\":");
            try sfs.http_client.appendJsonString(allocator, &body, oid);
        }
        try body.append(allocator, '}');
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", path, "cli", cli_ctl_token, "application/json", body.items);
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        if (resp.status >= 400) std.process.exit(1);
        return;
    }

    if (std.mem.eql(u8, cmd, "fsmonitor") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/status/{s}", .{positional.items[0]});
        defer allocator.free(path);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", path, "cli", cli_ctl_token, null, "");
        defer allocator.free(resp.body);
        if (resp.status >= 400) {
            writeStderr(resp.body);
            std.process.exit(1);
        }

        const DirtyItem = struct { path: []const u8 };
        const StatusJson = struct { instanceId: u64 = 1, clock: u64 = 1, lastDeleteClock: u64 = 0, dirty: []DirtyItem = &.{} };
        const parsed = try std.json.parseFromSlice(StatusJson, allocator, resp.body, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();

        const prev_token: ?[]const u8 = if (positional.items.len >= 3) positional.items[2] else null;
        var prefix_buf: [48]u8 = undefined;
        const expected_prefix = std.fmt.bufPrint(&prefix_buf, "sfs:{d}:", .{parsed.value.instanceId}) catch unreachable;

        var clk_buf: [64]u8 = undefined;
        const clk_str = std.fmt.bufPrint(&clk_buf, "sfs:{d}:{d}\x00", .{ parsed.value.instanceId, parsed.value.clock }) catch unreachable;
        writeStdout(clk_str);

        // Emit "/" (Git fsmonitor v2 full-rescan signal) if:
        // 1) instance changed (daemon restart/rebind), OR
        // 2) any deletion/rename occurred since the caller's token clock (so removed upper-only files are never missed!).
        var need_full_rescan = false;
        if (prev_token) |pt| {
            if (!std.mem.eql(u8, pt, "0")) {
                if (!std.mem.startsWith(u8, pt, expected_prefix)) {
                    need_full_rescan = true;
                } else {
                    const prev_clock = std.fmt.parseInt(u64, pt[expected_prefix.len..], 10) catch 0;
                    if (parsed.value.lastDeleteClock > prev_clock) {
                        need_full_rescan = true;
                    }
                }
            }
        }
        if (need_full_rescan) {
            writeStdout("/\x00");
        }
        for (parsed.value.dirty) |d| {
            writeStdout(d.path);
            writeStdout("\x00");
        }
        return;
    }

    writeStderr("unknown command or missing arguments\n");
    std.process.exit(1);
}

test "a stopping worker closes its own descriptor and leaves the shared socket open" {
    var ends: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &ends));
    defer _ = c.close(ends[1]);
    // The kernel's NFS client shares its socket like this. shutdown(2) would reach through the copy.
    const shared = c.dup(ends[0]);
    defer _ = c.close(shared);

    var workers: [1]NfsWorkerSlot = .{.{ .active = true, .client_fd = ends[0], .allocator = std.testing.allocator }};
    workers[0].thread = try std.Thread.spawn(.{}, serveNfsConnLocked, .{&workers[0]});
    var ctl: CtlWorker = .{ .listen_fd = -1, .state = undefined, .mutex = undefined, .done = .init(true) };
    try std.testing.expect(!settleWorkers(&workers, &ctl, sfs.hub_http.nowMs() + 300));
    shutdown_flag.store(true, .release);
    defer shutdown_flag.store(false, .release);
    try std.testing.expect(settleWorkers(&workers, &ctl, sfs.hub_http.nowMs() + 2000));

    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(1, c.write(shared, "x", 1));
    try std.testing.expectEqual(1, c.read(ends[1], &byte, 1));
}
