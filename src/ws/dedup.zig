//! Identical contents are stored once on this machine, in any branch, generated or not.
//!
//! Writing is never slowed down. Once a file has been left alone for a while, a background thread
//! hashes it and replaces it with a clone of the first file that had the same bytes. A clone shares
//! blocks until one side is written, so files stay independent. Names, times, modes and the change
//! list do not move: nobody can tell, except by the free space.
//!
//! `pool/<sha256>` holds one clone per content, which is what lets a copy made next week, after a
//! restart, or after the first branch is gone, still be recognised. A pool file nobody shares any
//! more is dropped by `sweep`; the volume knows, as the number of blocks private to the file.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");
const fs_mod = @import("fs.zig");
const Fs = fs_mod.Fs;

pub const settle_ms: i64 = 2000;

pub const Dedup = struct {
    gpa: std.mem.Allocator,
    fs: *Fs,
    pool: sys.Fd,
    settle: i64 = settle_ms,
    stopping: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,
    shared_files: std.atomic.Value(u64) = .init(0),
    shared_bytes: std.atomic.Value(u64) = .init(0),

    const Name = [65]u8;

    pub fn start(self: *Dedup) !void {
        self.thread = try std.Thread.spawn(.{ .stack_size = 1 << 20 }, loop, .{self});
    }

    pub fn stop(self: *Dedup) void {
        self.stopping.store(true, .release);
        if (self.thread) |t| t.join();
        self.thread = null;
    }

    fn loop(self: *Dedup) void {
        sys.lowPriority();
        while (!self.stopping.load(.acquire)) if (!self.step(sys.monoMs())) sys.sleepMs(200);
    }

    /// Handle one settled file. False when there is none.
    pub fn step(self: *Dedup, now_ms: i64) bool {
        const t = self.fs.takeSettled(now_ms - self.settle) orelse return false;
        defer sys.close(t.fd);
        // A file that cannot be shared stays as it is; that costs space and nothing else.
        self.share(t) catch {};
        return true;
    }

    fn share(self: *Dedup, t: Fs.Settled) !void {
        const st = try sys.fstat(t.fd);
        if (st.nlink != 1 or st.size == 0) return;
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        var buf: [128 << 10]u8 = undefined;
        var off: u64 = 0;
        while (true) {
            if (self.stopping.load(.acquire)) return;
            const n = try sys.preadAll(t.fd, &buf, off);
            if (n == 0) break;
            h.update(buf[0..n]);
            off += n;
        }
        var name: Name = undefined;
        name[0..64].* = std.fmt.bytesToHex(h.finalResult(), .lower);
        name[64] = 0;
        const key: [:0]const u8 = name[0..64 :0];
        var nb: [64]u8 = undefined;
        const tmp = sys.tmpName(&nb);
        errdefer sys.unlink(self.pool, tmp) catch {};
        sys.clone(self.pool, key, self.pool, tmp) catch |e| {
            if (e != error.NotFound) return e;
            // The first of its kind: keep a clone, unless the file changed while it was read.
            try sys.cloneFd(t.fd, self.pool, tmp);
            if (!self.fs.stillSettled(t, st)) return sys.unlink(self.pool, tmp);
            try sys.chmod(self.pool, tmp, 0o600);
            return sys.rename(self.pool, tmp, self.pool, key);
        };
        try sys.chmod(self.pool, tmp, @intCast(st.mode & 0o777));
        try sys.setMtime(self.pool, tmp, sys.specToNs(st.mtimespec));
        if (try self.fs.replaceSettled(t, st, self.pool, tmp)) {
            _ = self.shared_files.fetchAdd(1, .monotonic);
            _ = self.shared_bytes.fetchAdd(@intCast(st.size), .monotonic);
        } else try sys.unlink(self.pool, tmp);
    }

    /// Drop pool files whose blocks nobody else uses. Returns the bytes given back.
    pub fn sweep(self: *Dedup) sys.Error!u64 {
        var it = try sys.DirIter.init(self.pool, ".");
        defer it.deinit();
        var freed: u64 = 0;
        while (it.next()) |e| {
            if (self.stopping.load(.acquire)) break;
            const st = sys.stat(self.pool, e.name) catch continue;
            if (e.name.len == 64) {
                const private = sys.privateBytes(self.pool, e.name) orelse continue;
                if (private < @as(u64, @intCast(st.blocks)) * 512) continue;
            }
            sys.unlink(self.pool, e.name) catch continue;
            freed += @as(u64, @intCast(st.blocks)) * 512;
        }
        return freed;
    }
};
