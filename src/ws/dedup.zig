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
    /// Bitmask of 16 shard buckets (`0`..`f`) known to exist, avoiding `rename` ENOENT retries.
    buckets: u16 = 0,

    pub const PathBuf = [66]u8;

    pub fn poolPath(buf: *PathBuf, hex: *const [64]u8) [:0]const u8 {
        buf[0] = hex[0];
        buf[1] = '/';
        @memcpy(buf[2..65], hex[1..64]);
        buf[65] = 0;
        return buf[0..65 :0];
    }

    fn bucketIndex(ch: u8) u4 {
        return switch (ch) {
            '0'...'9' => @intCast(ch - '0'),
            else => @intCast(ch - 'a' + 10),
        };
    }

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
        while (!self.stopping.load(.acquire)) {
            if (!self.step(sys.monoMs())) sys.sleepMs(200);
        }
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
        if (st.size <= 0 or st.blocks == 0) return;
        const size: u64 = @intCast(st.size);
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        var buf: [128 << 10]u8 = undefined;
        var off: u64 = 0;
        while (off < size) {
            if (self.stopping.load(.acquire)) return;
            const want: usize = @intCast(@min(buf.len, size - off));
            const n = try sys.preadAll(t.fd, buf[0..want], off);
            if (n == 0) break;
            h.update(buf[0..n]);
            off += n;
        }
        if (off != size) return;
        const hex = std.fmt.bytesToHex(h.finalResult(), .lower);
        var pbuf: PathBuf = undefined;
        const key = poolPath(&pbuf, &hex);
        const bit = @as(u16, 1) << bucketIndex(hex[0]);
        var nb: [64]u8 = undefined;
        const tmp = sys.tmpName(&nb);
        errdefer sys.unlink(self.pool, tmp) catch {};
        sys.clone(self.pool, key, self.pool, tmp) catch |e| {
            if (e != error.NotFound) return e;
            // The first of its kind: keep a clone, unless the file changed while it was read.
            try sys.cloneFd(t.fd, self.pool, tmp);
            if (!self.fs.stillSettled(t, st)) return sys.unlink(self.pool, tmp);
            if (st.mode & 0o777 != 0o600) try sys.chmod(self.pool, tmp, 0o600);
            if (self.buckets & bit == 0) {
                const sub = [2:0]u8{ hex[0], 0 };
                sys.mkdir(self.pool, sub[0..1 :0], 0o700) catch |me| if (me != error.Exists) return me;
                self.buckets |= bit;
            }
            return sys.rename(self.pool, tmp, self.pool, key);
        };
        if (st.mode & 0o777 != 0o600) try sys.chmod(self.pool, tmp, @intCast(st.mode & 0o777));
        try sys.setMtime(self.pool, tmp, sys.specToNs(st.mtimespec));
        if (try self.fs.replaceSettled(t, st, self.pool, tmp)) {
            _ = self.shared_files.fetchAdd(1, .monotonic);
            _ = self.shared_bytes.fetchAdd(size, .monotonic);
        } else try sys.unlink(self.pool, tmp);
    }

    fn sweepOneDir(self: *Dedup, dir: sys.Fd, bulk: *sys.BulkIter, expected_len: usize) u64 {
        bulk.resetFd(dir);
        var freed: u64 = 0;
        while (bulk.next()) |e| {
            if (self.stopping.load(.acquire)) break;
            if (e.is_dir) continue;
            const alloc = e.alloc_bytes orelse blk: {
                const st = sys.stat(dir, e.name) catch continue;
                break :blk @as(u64, @intCast(@max(st.blocks, 0))) * 512;
            };
            if (e.name.len == expected_len) {
                const priv = e.private_bytes orelse sys.privateBytes(dir, e.name) orelse continue;
                if (priv < alloc) continue;
            }
            sys.unlink(dir, e.name) catch continue;
            freed += alloc;
        }
        return freed;
    }

    /// Drop pool files whose blocks nobody else uses. Returns the bytes given back.
    pub fn sweep(self: *Dedup) sys.Error!u64 {
        var bulk: sys.BulkIter = .{ .fd = -1 };
        var freed: u64 = 0;
        // Scan sharded 1-hex buckets (`pool/<x>/<63-hex>`): only 16 `openDir`+`getattrlistbulk` calls.
        const hex = "0123456789abcdef";
        for (hex) |ch| {
            if (self.stopping.load(.acquire)) break;
            const sub = [2:0]u8{ ch, 0 };
            const fd = sys.openDir(self.pool, sub[0..1 :0]) catch continue;
            defer sys.close(fd);
            freed += self.sweepOneDir(fd, &bulk, 63);
        }
        // Also clean any legacy flat 64-hex entries or stray tmp files in `pool/`.
        if (!self.stopping.load(.acquire)) {
            const root = try sys.openDir(self.pool, ".");
            defer sys.close(root);
            freed += self.sweepOneDir(root, &bulk, 64);
        }
        return freed;
    }
};
