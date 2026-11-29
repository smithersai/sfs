//! `sfs` / `sfsd` — Smithers Virtual Monorepo Filesystem Daemon & CLI (Pure Zig).
//!
//! Commands:
//!   sfs daemon --hub <url> --actor <user> --sandbox <id> --cache <dir> --nfs-port <p> --ctl-port <p>
//!   sfs status --ctl <url> <org/repo>
//!   sfs commit --ctl <url> <org/repo> -m <message>
//!   sfs flush --ctl <url>
//!   sfs stats --ctl <url>
//!   sfs fsmonitor --ctl <url> <org/repo> <version> <token>

const std = @import("std");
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

const Lock = struct {
    locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn lock(self: *Lock) void {
        while (self.locked.swap(true, .acquire)) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlock(self: *Lock) void {
        self.locked.store(false, .release);
    }
};

const CtlThreadCtx = struct {
    listen_fd: posix.fd_t,
    state: *sfs.ctl.DaemonState,
    mutex: *Lock,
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
    mutex: *Lock,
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
        writeStderr("usage: sfs <daemon|status|commit|flush|stats|fsmonitor> [options]\n");
        return;
    }

    const cmd = argv[1];

    if (std.mem.eql(u8, cmd, "daemon")) {
        var hub_url: []const u8 = "http://127.0.0.1:7780";
        var actor: []const u8 = "will";
        var sandbox_id: []const u8 = "sbx_default";
        var cache_dir: []const u8 = "/tmp/sfs-cache";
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
            } else if (std.mem.eql(u8, argv[i], "--sandbox") and i + 1 < argv.len) {
                i += 1;
                sandbox_id = argv[i];
            } else if (std.mem.eql(u8, argv[i], "--cache") and i + 1 < argv.len) {
                i += 1;
                cache_dir = argv[i];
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

        var backend = sfs.http_client.PiperBackend.init(allocator, hub_url, actor, cache_dir);
        var vfs = try core.vfs.Vfs.init(allocator, backend.blobSource(), backend.repoLoader());
        defer vfs.deinit();

        var state = sfs.ctl.DaemonState{
            .allocator = allocator,
            .sandbox_id = try allocator.dupe(u8, sandbox_id),
            .actor = try allocator.dupe(u8, actor),
            .hub_url = try allocator.dupe(u8, hub_url),
            .backend = &backend,
            .vfs = &vfs,
        };
        defer state.deinit();

        const hydrated = state.hydrateFromHub() catch 0;

        const nfs_bound = try sfs.nfs.bindLoopbackTcp(nfs_port);
        defer _ = c.close(nfs_bound.fd);
        const ctl_bound = try sfs.nfs.bindLoopbackTcp(ctl_port);
        defer _ = c.close(ctl_bound.fd);

        var mutex: Lock = .{};

        const ready_line = try std.fmt.allocPrint(
            allocator,
            "{{\"ready\":true,\"sandboxId\":\"{s}\",\"nfsPort\":{d},\"ctlPort\":{d},\"hydratedOverlayEntries\":{d}}}\n",
            .{ sandbox_id, nfs_bound.port, ctl_bound.port, hydrated },
        );
        defer allocator.free(ready_line);
        writeStdout(ready_line);

        const ctl_thread = try std.Thread.spawn(.{}, runCtlLoop, .{CtlThreadCtx{
            .listen_fd = ctl_bound.fd,
            .state = &state,
            .mutex = &mutex,
        }});
        ctl_thread.detach();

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

        // Pre-sleep / SIGTERM flush so uncommitted edits survive container eviction!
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
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", "/ctl/stats", "cli", null, "");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "flush")) {
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", "/ctl/flush", "cli", "application/json", "{}");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "status") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/status/{s}", .{positional.items[0]});
        defer allocator.free(path);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", path, "cli", null, "");
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "commit") and positional.items.len >= 1) {
        const path = try std.fmt.allocPrint(allocator, "/ctl/commit/{s}", .{positional.items[0]});
        defer allocator.free(path);
        const body = try std.fmt.allocPrint(allocator, "{{\"message\":\"{s}\"}}", .{message});
        defer allocator.free(body);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "POST", path, "cli", "application/json", body);
        defer allocator.free(resp.body);
        writeStdout(resp.body);
        writeStdout("\n");
        return;
    }

    if (std.mem.eql(u8, cmd, "fsmonitor") and positional.items.len >= 1) {
        // Git `core.fsmonitor` v2 hook output: `<clock>\0<path1>\0<path2>\0`
        const path = try std.fmt.allocPrint(allocator, "/ctl/status/{s}", .{positional.items[0]});
        defer allocator.free(path);
        const resp = try sfs.http_client.httpRequest(allocator, ctl_url, "GET", path, "cli", null, "");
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
