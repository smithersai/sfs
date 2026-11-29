//! `sfs` / `sfsd` — Production Smithers Virtual Monorepo Filesystem Daemon & CLI (Pure Zig).
//!
//! Modes:
//!   sfs daemon --hub <url> --actor <user> [--token <bearer>] --sandbox <id>
//!              --cache <dir> [--cache-max-bytes <n>] [--overlay-dir <dir>]
//!              [--mode nfs|fuse] [--mount <dir>] [--nfs-port <p>] [--ctl-port <p>]
//!   sfs status --ctl <url> <org/repo>
//!   sfs commit --ctl <url> <org/repo> -m <message>
//!   sfs flush --ctl <url>
//!   sfs prefetch --ctl <url> <org/repo> [dir]
//!   sfs stats --ctl <url>
//!   sfs fsmonitor --ctl <url> <org/repo> <version> <token>

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;
const sfs = @import("sfs");
const core = @import("sfs_core");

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

const CtlThreadCtx = struct {
    listen_fd: posix.fd_t,
    state: *sfs.ctl.DaemonState,
    mutex: *OsMutex,
};

fn runCtlLoop(ctx: CtlThreadCtx) void {
    while (!shutdown_flag.load(.acquire)) {
        var addr: c.sockaddr.in = undefined;
        var len: c.socklen_t = @sizeOf(c.sockaddr.in);
        const client = c.accept(ctx.listen_fd, @ptrCast(&addr), &len);
        if (client < 0) continue;
        ctx.mutex.lock();
        sfs.ctl.handleControlConnection(ctx.state, @intCast(client));
        ctx.mutex.unlock();
    }
}

const NfsConnCtx = struct {
    allocator: std.mem.Allocator,
    client_fd: posix.fd_t,
    vfs: *core.vfs.Vfs,
    mutex: *OsMutex,
};

fn serveNfsConnLocked(ctx: NfsConnCtx) void {
    defer _ = c.close(ctx.client_fd);
    while (!shutdown_flag.load(.acquire)) {
        var full_msg: std.ArrayListUnmanaged(u8) = .empty;
        defer full_msg.deinit(ctx.allocator);

        var last_frag = false;
        while (!last_frag) {
            var hdr: [4]u8 = undefined;
            var got: usize = 0;
            while (got < 4) {
                const n = c.read(ctx.client_fd, hdr[got..].ptr, 4 - got);
                if (n <= 0) return;
                got += @intCast(n);
            }
            const mark = std.mem.readInt(u32, &hdr, .big);
            last_frag = (mark & 0x8000_0000) != 0;
            const frag_len: usize = mark & 0x7fff_ffff;
            if (frag_len > 4 * 1024 * 1024) return;
            const old_len = full_msg.items.len;
            full_msg.resize(ctx.allocator, old_len + frag_len) catch return;
            var fgot: usize = 0;
            while (fgot < frag_len) {
                const n = c.read(ctx.client_fd, full_msg.items.ptr + old_len + fgot, frag_len - fgot);
                if (n <= 0) return;
                fgot += @intCast(n);
            }
        }

        ctx.mutex.lock();
        const reply = sfs.nfs.dispatchRpcCall(ctx.allocator, ctx.vfs, full_msg.items) catch {
            ctx.mutex.unlock();
            return;
        };
        ctx.mutex.unlock();
        defer ctx.allocator.free(reply);

        var rm: [4]u8 = undefined;
        std.mem.writeInt(u32, &rm, @as(u32, @intCast(reply.len)) | 0x8000_0000, .big);
        if (c.write(ctx.client_fd, &rm, 4) != 4) return;
        var sent: usize = 0;
        while (sent < reply.len) {
            const n = c.write(ctx.client_fd, reply.ptr + sent, reply.len - sent);
            if (n <= 0) return;
            sent += @intCast(n);
        }
    }
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const argv = try parseArgSlices(allocator, init.minimal.args);
    defer allocator.free(argv);

    if (argv.len < 2) {
        writeStderr("usage: sfs <daemon|status|commit|flush|prefetch|stats|fsmonitor> [options]\n");
        return;
    }

    const cmd = argv[1];

    if (std.mem.eql(u8, cmd, "daemon")) {
        var hub_url: []const u8 = "http://127.0.0.1:7780";
        var actor: []const u8 = "will";
        var bearer_token: ?[]const u8 = null;
        var sandbox_id: []const u8 = "sbx_default";
        var cache_dir: []const u8 = "/tmp/sfs-cache";
        var overlay_dir: ?[]const u8 = null;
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
            } else if (std.mem.eql(u8, argv[i], "--actor") and i + 1 < argv.len) {
                i += 1;
                actor = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--token") and i + 1 < argv.len) {
                i += 1;
                bearer_token = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--sandbox") and i + 1 < argv.len) {
                i += 1;
                sandbox_id = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--cache") and i + 1 < argv.len) {
                i += 1;
                cache_dir = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--overlay-dir") and i + 1 < argv.len) {
                i += 1;
                overlay_dir = argv[i];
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
            }
        }

        var sa = std.mem.zeroes(c.Sigaction);
        sa.handler = .{ .handler = handleSignal };
        _ = c.sigaction(c.SIG.TERM, &sa, null);
        _ = c.sigaction(c.SIG.INT, &sa, null);

        var backend = sfs.http_client.HubBackend.init(allocator, hub_url, actor, bearer_token, cache_dir, cache_max_bytes);
        defer backend.deinit();

        var vfs = try core.vfs.Vfs.init(allocator, backend.blobSource(), backend.repoLoader());
        defer vfs.deinit();

        var disk_overlay = if (overlay_dir) |od| sfs.disk_store.DiskOverlayStore.init(allocator, od) else null;
        var spill_adapter = if (disk_overlay != null) SpillAdapter{ .store = &disk_overlay.? } else null;
        if (spill_adapter != null) {
            vfs.setSpillStore(spill_adapter.?.asVtable(), 4096);
        }

        var state = sfs.ctl.DaemonState{
            .allocator = allocator,
            .sandbox_id = try allocator.dupe(u8, sandbox_id),
            .actor = try allocator.dupe(u8, actor),
            .hub_url = try allocator.dupe(u8, hub_url),
            .bearer_token = if (bearer_token) |t| try allocator.dupe(u8, t) else null,
            .backend = &backend,
            .vfs = &vfs,
        };
        defer state.deinit();

        const hydrated = state.hydrateFromHub() catch 0;

        var mutex: OsMutex = .{};
        mutex.init();
        defer mutex.deinit();

        const ctl_bound = try sfs.nfs.bindLoopbackTcp(ctl_port);
        defer _ = c.close(ctl_bound.fd);

        const ctl_thread = try std.Thread.spawn(.{}, runCtlLoop, .{CtlThreadCtx{
            .listen_fd = ctl_bound.fd,
            .state = &state,
            .mutex = &mutex,
        }});
        ctl_thread.detach();

        if (std.mem.eql(u8, mode, "fuse")) {
            if (builtin.os.tag != .linux) {
                writeStderr("fuse mode requires Linux; use --mode nfs on macOS\n");
                return;
            }
            const mp = mountpoint orelse "/s";
            const fuse_fd = try sfs.fuse.openAndMountLinuxFuse(allocator, mp);
            defer {
                sfs.fuse.unmountLinuxFuse(allocator, mp);
                _ = c.close(fuse_fd);
            }

            const ready_line = try std.fmt.allocPrint(
                allocator,
                "{{\"ready\":true,\"mode\":\"fuse\",\"mount\":\"{s}\",\"sandboxId\":\"{s}\",\"ctlPort\":{d},\"hydratedOverlayEntries\":{d}}}\n",
                .{ mp, sandbox_id, ctl_bound.port, hydrated },
            );
            defer allocator.free(ready_line);
            writeStdout(ready_line);

            sfs.fuse.serveDevFuseFd(allocator, &vfs, fuse_fd, &mutex, OsMutex.lockOpaque, OsMutex.unlockOpaque, &shutdown_flag);

            mutex.lock();
            _ = state.flushOverlayToHub() catch {};
            mutex.unlock();
            return;
        }

        const nfs_bound = try sfs.nfs.bindLoopbackTcp(nfs_port);
        defer _ = c.close(nfs_bound.fd);

        const ready_line = try std.fmt.allocPrint(
            allocator,
            "{{\"ready\":true,\"mode\":\"nfs\",\"sandboxId\":\"{s}\",\"nfsPort\":{d},\"ctlPort\":{d},\"hydratedOverlayEntries\":{d}}}\n",
            .{ sandbox_id, nfs_bound.port, ctl_bound.port, hydrated },
        );
        defer allocator.free(ready_line);
        writeStdout(ready_line);

        while (!shutdown_flag.load(.acquire)) {
            var addr: c.sockaddr.in = undefined;
            var len: c.socklen_t = @sizeOf(c.sockaddr.in);
            const client = c.accept(nfs_bound.fd, @ptrCast(&addr), &len);
            if (client < 0) continue;
            const t = std.Thread.spawn(.{}, serveNfsConnLocked, .{NfsConnCtx{
                .allocator = allocator,
                .client_fd = @intCast(client),
                .vfs = &vfs,
                .mutex = &mutex,
            }}) catch {
                _ = c.close(client);
                continue;
            };
            t.detach();
        }

        mutex.lock();
        _ = state.flushOverlayToHub() catch {};
        mutex.unlock();
        return;
    }

    // CLI control commands talking to running `sfsd`
    var ctl_url: []const u8 = "http://127.0.0.1:7781";
    var positional: std.ArrayListUnmanaged([]const u8) = .empty;
    defer positional.deinit(allocator);
    var message: []const u8 = "commit from sfs";

    var i: usize = 2;
    while (i < argv.len) : (i += 1) {
        if (std.mem.eql(u8, argv[i], "--ctl") and i + 1 < argv.len) {
            i += 1;
            ctl_url = argv[i];
        } else if ((std.mem.eql(u8, argv[i], "-m") or std.mem.eql(u8, argv[i], "--message")) and i + 1 < argv.len) {
            i += 1;
            message = argv[i];
        } else {
            try positional.append(allocator, argv[i]);
        }
    }

    if (std.mem.eql(u8, cmd, "stats")) {
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", "/ctl/stats", "cli", null, null, "");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "flush")) {
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", "/ctl/flush", "cli", null, "application/json", "{}");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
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
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", path, "cli", null, "application/json", body.items);
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "status") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/status/{s}", .{positional.items[0]});
        defer allocator.free(path);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", path, "cli", null, null, "");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "commit") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/commit/{s}", .{positional.items[0]});
        defer allocator.free(path);
        var body: std.ArrayListUnmanaged(u8) = .empty;
        defer body.deinit(allocator);
        try body.appendSlice(allocator, "{\"message\":");
        try sfs.http_client.appendJsonString(allocator, &body, message);
        try body.append(allocator, '}');
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", path, "cli", null, "application/json", body.items);
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "fsmonitor") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/status/{s}", .{positional.items[0]});
        defer allocator.free(path);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", path, "cli", null, null, "");
        defer allocator.free(resp.body);

        const DirtyItem = struct { path: []const u8 };
        const StatusJson = struct { clock: u64 = 1, dirty: []DirtyItem = &.{} };
        const parsed = try std.json.parseFromSlice(StatusJson, allocator, resp.body, .{ .ignore_unknown_fields = true });
        defer parsed.deinit();

        var clk_buf: [32]u8 = undefined;
        const clk_str = std.fmt.bufPrint(&clk_buf, "sfs:{d}\x00", .{parsed.value.clock}) catch unreachable;
        writeStdout(clk_str);
        for (parsed.value.dirty) |d| {
            writeStdout(d.path);
            writeStdout("\x00");
        }
        return;
    }

    writeStderr("unknown command or missing arguments\n");
}
