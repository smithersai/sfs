//! Operating-system edge of the workspace engine: locks, clocks, whole-file helpers, directory
//! iteration, APFS clones and child processes. Everything takes explicit directory descriptors, so
//! no caller depends on the working directory.

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;

pub const Fd = posix.fd_t;
pub const Stat = c.Stat;

extern "c" fn pthread_mutex_lock(m: *c.pthread_mutex_t) c_int;
extern "c" fn pthread_mutex_unlock(m: *c.pthread_mutex_t) c_int;
extern "c" fn pthread_cond_wait(cv: *c.pthread_cond_t, m: *c.pthread_mutex_t) c_int;
extern "c" fn pthread_cond_timedwait(cv: *c.pthread_cond_t, m: *c.pthread_mutex_t, ts: *const c.timespec) c_int;
extern "c" fn pthread_cond_signal(cv: *c.pthread_cond_t) c_int;
extern "c" fn pthread_cond_broadcast(cv: *c.pthread_cond_t) c_int;
extern "c" fn fsync(fd: c_int) c_int;
extern "c" fn clonefileat(src_dir: c_int, src: [*:0]const u8, dst_dir: c_int, dst: [*:0]const u8, flags: u32) c_int;
extern "c" fn getpeereid(fd: c_int, uid: *c.uid_t, gid: *c.gid_t) c_int;
extern "c" fn posix_spawnp(pid: *c.pid_t, path: [*:0]const u8, actions: ?*const c.posix_spawn_file_actions_t, attr: ?*const c.posix_spawnattr_t, argv: [*:null]const ?[*:0]const u8, envp: [*:null]const ?[*:0]const u8) c_int;
pub extern "c" fn umount2(path: [*:0]const u8, flags: c_int) c_int;
extern "c" var environ: [*:null]?[*:0]u8;

/// For short critical sections on hot paths. macOS hands a contended pthread mutex to the longest
/// waiter, which costs two context switches per operation once a queue forms; this one goes to
/// whoever is running, and waits briefly before it sleeps.
pub const Lock = struct {
    raw: u32 = 0,
    extern "c" fn os_unfair_lock_lock(l: *u32) void;
    extern "c" fn os_unfair_lock_trylock(l: *u32) bool;
    extern "c" fn os_unfair_lock_unlock(l: *u32) void;
    pub fn lock(self: *Lock) void {
        for (0..200) |_| {
            if (@atomicLoad(u32, &self.raw, .monotonic) == 0 and os_unfair_lock_trylock(&self.raw)) return;
            std.atomic.spinLoopHint();
        }
        os_unfair_lock_lock(&self.raw);
    }
    pub fn unlock(self: *Lock) void {
        os_unfair_lock_unlock(&self.raw);
    }
};

pub const Mutex = struct {
    /// First-fit policy on macOS, for the reason given at `Lock`.
    raw: c.pthread_mutex_t = if (builtin.os.tag == .macos) .{ .sig = 0x32AAABA3 } else .{},
    pub fn lock(self: *Mutex) void {
        _ = pthread_mutex_lock(&self.raw);
    }
    pub fn unlock(self: *Mutex) void {
        _ = pthread_mutex_unlock(&self.raw);
    }
};

/// Fast-path reader-writer lock: uncontended `rlock`/`runlock` is one atomic CAS/sub (~4 ns) with
/// no syscall, and waiting writers prevent reader starvation.
pub const RwLock = struct {
    state: std.atomic.Value(u32) = .init(0),
    mu: Mutex = .{},
    cv: Cond = .{},

    const writer_bit: u32 = 1 << 31;
    const waiting_bit: u32 = 1 << 30;
    const count_mask: u32 = (1 << 30) - 1;

    pub fn rlock(self: *RwLock) void {
        var s = self.state.load(.monotonic);
        while (s & (writer_bit | waiting_bit) == 0) {
            if (self.state.cmpxchgWeak(s, s + 1, .acquire, .monotonic)) |actual| {
                s = actual;
            } else return;
        }
        self.mu.lock();
        defer self.mu.unlock();
        while (true) {
            s = self.state.load(.acquire);
            if (s & (writer_bit | waiting_bit) == 0) {
                if (self.state.cmpxchgWeak(s, s + 1, .acquire, .monotonic) == null) return;
                continue;
            }
            self.cv.wait(&self.mu);
        }
    }

    pub fn runlock(self: *RwLock) void {
        const prev = self.state.fetchSub(1, .release);
        if ((prev & waiting_bit) != 0 and (prev & count_mask) == 1) {
            self.mu.lock();
            self.cv.broadcast();
            self.mu.unlock();
        }
    }

    pub fn wlock(self: *RwLock) void {
        self.mu.lock();
        while (true) {
            const s = self.state.load(.acquire);
            if (s == 0 or s == waiting_bit) {
                if (self.state.cmpxchgWeak(s, writer_bit, .acquire, .monotonic) == null) {
                    self.mu.unlock();
                    return;
                }
                continue;
            }
            if (s & waiting_bit == 0) {
                // The last reader may have left between the load and here, without a reason to wake
                // anyone. Only a holder seen together with the bit is sure to.
                _ = self.state.fetchOr(waiting_bit, .monotonic);
                continue;
            }
            self.cv.wait(&self.mu);
        }
    }

    pub fn wunlock(self: *RwLock) void {
        self.mu.lock();
        _ = self.state.fetchAnd(~writer_bit, .release);
        self.cv.broadcast();
        self.mu.unlock();
    }

    /// Alias so existing callers of `lock()`/`unlock()` take the exclusive lock.
    pub fn lock(self: *RwLock) void {
        self.wlock();
    }
    pub fn unlock(self: *RwLock) void {
        self.wunlock();
    }
};

pub const Cond = struct {
    raw: c.pthread_cond_t = .{},
    pub fn wait(self: *Cond, m: *Mutex) void {
        _ = pthread_cond_wait(&self.raw, &m.raw);
    }
    pub fn timedWait(self: *Cond, m: *Mutex, ms: u64) void {
        const at = nowNs() + @as(i64, @intCast(ms)) * std.time.ns_per_ms;
        const ts = nsToSpec(at);
        _ = pthread_cond_timedwait(&self.raw, &m.raw, &ts);
    }
    pub fn signal(self: *Cond) void {
        _ = pthread_cond_signal(&self.raw);
    }
    pub fn broadcast(self: *Cond) void {
        _ = pthread_cond_broadcast(&self.raw);
    }
};

pub fn nsToSpec(ns: i64) c.timespec {
    return .{ .sec = @intCast(@divFloor(ns, std.time.ns_per_s)), .nsec = @intCast(@mod(ns, std.time.ns_per_s)) };
}

pub fn specToNs(ts: c.timespec) i64 {
    return @as(i64, @intCast(ts.sec)) * std.time.ns_per_s + @as(i64, @intCast(ts.nsec));
}

pub fn nowNs() i64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.REALTIME, &ts);
    return specToNs(ts);
}

pub fn monoMs() i64 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.MONOTONIC, &ts);
    return @divFloor(specToNs(ts), std.time.ns_per_ms);
}

pub fn sleepMs(ms: u32) void {
    var fds: [1]c.pollfd = undefined;
    _ = c.poll(&fds, 0, @intCast(ms));
}

pub fn randomU64() u64 {
    var v: u64 = 0;
    c.arc4random_buf(@ptrCast(&v), 8);
    return v;
}

pub const Error = error{ NotFound, Exists, NotDir, IsDir, NotEmpty, Access, CrossDevice, NoSpace, NameTooLong, Invalid, TooManyLinks, Io };

pub fn errnoError(e: posix.E) Error {
    return switch (e) {
        .NOENT => error.NotFound,
        .EXIST => error.Exists,
        .NOTDIR => error.NotDir,
        .ISDIR => error.IsDir,
        .NOTEMPTY => error.NotEmpty,
        .ACCES, .PERM => error.Access,
        .XDEV => error.CrossDevice,
        .NOSPC, .DQUOT => error.NoSpace,
        .NAMETOOLONG => error.NameTooLong,
        .MLINK => error.TooManyLinks,
        .INVAL, .ILSEQ, .LOOP => error.Invalid,
        else => error.Io,
    };
}

/// Tests only: the number of changes to the disk this thread may still make before every further
/// one fails, which leaves the disk as a crash at that point would.
pub threadlocal var steps_left: ?u32 = null;
/// Tests only: how many fail before the disk works again.
pub threadlocal var failures: u32 = std.math.maxInt(u32);

fn step() Error!void {
    if (!builtin.is_test) return;
    const n = steps_left orelse return;
    if (n == 0) {
        if (failures == 0) return;
        if (failures != std.math.maxInt(u32)) failures -= 1;
        return error.Io;
    }
    steps_left = n - 1;
}

fn check(rc: anytype) Error!void {
    if (rc == 0) return;
    return errnoError(posix.errno(rc));
}

pub fn stat(dir: Fd, path: [:0]const u8) Error!Stat {
    var st: Stat = undefined;
    const rc = c.fstatat(dir, path.ptr, &st, c.AT.SYMLINK_NOFOLLOW);
    try check(rc);
    return st;
}

pub fn fstat(fd: Fd) Error!Stat {
    var st: Stat = undefined;
    const rc = c.fstat(fd, &st);
    try check(rc);
    return st;
}

pub fn exists(dir: Fd, path: [:0]const u8) bool {
    _ = stat(dir, path) catch return false;
    return true;
}

pub fn open(dir: Fd, path: [:0]const u8, flags: c.O, mode: c.mode_t) Error!Fd {
    if (flags.CREAT) try step();
    var f = flags;
    f.CLOEXEC = true;
    while (true) {
        const fd = c.openat(dir, path.ptr, f, @as(c_uint, mode));
        if (fd >= 0) return fd;
        const e = posix.errno(fd);
        if (e == .INTR) continue;
        return errnoError(e);
    }
}

pub fn openDir(dir: Fd, path: [:0]const u8) Error!Fd {
    return open(dir, path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .NOFOLLOW = true }, 0);
}

pub fn close(fd: Fd) void {
    _ = c.close(fd);
}
pub fn mkdir(dir: Fd, path: [:0]const u8, mode: c.mode_t) Error!void {
    try step();
    return check(c.mkdirat(dir, path.ptr, mode));
}
pub fn unlink(dir: Fd, path: [:0]const u8) Error!void {
    try step();
    return check(c.unlinkat(dir, path.ptr, 0));
}
pub fn rmdir(dir: Fd, path: [:0]const u8) Error!void {
    try step();
    return check(c.unlinkat(dir, path.ptr, c.AT.REMOVEDIR));
}
pub fn rename(old_dir: Fd, old: [:0]const u8, new_dir: Fd, new: [:0]const u8) Error!void {
    try step();
    return check(c.renameat(old_dir, old.ptr, new_dir, new.ptr));
}
pub fn link(old_dir: Fd, old: [:0]const u8, new_dir: Fd, new: [:0]const u8) Error!void {
    try step();
    return check(c.linkat(old_dir, old.ptr, new_dir, new.ptr, 0));
}
pub fn symlink(target: [:0]const u8, dir: Fd, path: [:0]const u8) Error!void {
    try step();
    return check(c.symlinkat(target.ptr, dir, path.ptr));
}
pub fn chmod(dir: Fd, path: [:0]const u8, mode: c.mode_t) Error!void {
    try step();
    return check(c.fchmodat(dir, path.ptr, mode, c.AT.SYMLINK_NOFOLLOW));
}
pub fn setMtime(dir: Fd, path: [:0]const u8, mtime_ns: i64) Error!void {
    try step();
    const t = nsToSpec(mtime_ns);
    const times = [2]c.timespec{ t, t };
    return check(c.utimensat(dir, path.ptr, &times, c.AT.SYMLINK_NOFOLLOW));
}
pub fn sync(fd: Fd) Error!void {
    return check(fsync(fd));
}

pub fn readlink(dir: Fd, path: [:0]const u8, buf: []u8) Error![]u8 {
    const n = c.readlinkat(dir, path.ptr, buf.ptr, buf.len);
    if (n < 0) return errnoError(posix.errno(n));
    return buf[0..@intCast(n)];
}

/// Copy a file so that both share blocks where the volume supports it. Never overwrites.
pub fn clone(src_dir: Fd, src: [:0]const u8, dst_dir: Fd, dst: [:0]const u8) Error!void {
    try step();
    const rc = clonefileat(src_dir, src.ptr, dst_dir, dst.ptr, 1); // CLONE_NOFOLLOW
    if (rc == 0) return;
    const e = posix.errno(rc);
    if (e != .OPNOTSUPP and e != .XDEV) return errnoError(e);
    const in = try open(src_dir, src, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0);
    defer close(in);
    return copyFd(in, dst_dir, dst);
}

/// As `clone`, from an open file: whatever happens to its name meanwhile does not matter.
pub fn cloneOpen(src: Fd, dst_dir: Fd, dst: [:0]const u8) Error!void {
    try step();
    const rc = fclonefileat(src, dst_dir, dst.ptr, 0);
    if (rc == 0) return;
    const e = posix.errno(rc);
    if (e != .OPNOTSUPP and e != .XDEV) return errnoError(e);
    return copyFd(src, dst_dir, dst);
}

fn copyFd(in: Fd, dst_dir: Fd, dst: [:0]const u8) Error!void {
    const out = try open(dst_dir, dst, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, 0o600);
    defer close(out);
    errdefer unlink(dst_dir, dst) catch {};
    var buf: [128 * 1024]u8 = undefined;
    var off: u64 = 0;
    while (true) {
        const n = try preadAll(in, &buf, off);
        if (n == 0) return;
        try writeAll(out, buf[0..n]);
        off += n;
    }
}

extern "c" fn fclonefileat(src: c_int, dst_dir: c_int, dst: [*:0]const u8, flags: u32) c_int;
/// Clone an open file. Only for volumes that share blocks.
pub fn cloneFd(src: Fd, dst_dir: Fd, dst: [:0]const u8) Error!void {
    try step();
    const rc = fclonefileat(src, dst_dir, dst.ptr, 0);
    if (rc != 0) return errnoError(posix.errno(rc));
}

const AttrList = extern struct { count: u16 = 5, reserved: u16 = 0, common: u32 = 0, vol: u32 = 0, dir: u32 = 0, file: u32 = 0, fork: u32 = 0 };
extern "c" fn getattrlistat(dir: c_int, path: [*:0]const u8, list: *const AttrList, buf: *anyopaque, size: usize, options: c_ulong) c_int;
extern "c" fn getattrlistbulk(dir: c_int, list: *const AttrList, buf: *anyopaque, size: usize, options: u64) c_int;
/// Bytes that deleting this file would give back. Null when the volume cannot say.
pub fn privateBytes(dir: Fd, path: [:0]const u8) ?u64 {
    var out: [12]u8 = undefined;
    const list = AttrList{ .fork = 0x8 }; // ATTR_CMNEXT_PRIVATESIZE
    if (getattrlistat(dir, path.ptr, &list, &out, out.len, 0x21) != 0) return null; // NOFOLLOW | ATTR_CMN_EXTENDED
    return std.math.cast(u64, std.mem.readInt(i64, out[4..12], .little));
}

/// Bulk directory scan on macOS using `getattrlistbulk(2)`: yields name, type, allocated bytes, and
/// APFS private bytes for hundreds of entries per syscall.
pub const BulkIter = struct {
    fd: Fd,
    buf: [32 * 1024]u8 = undefined,
    pos: usize = 0,
    left: usize = 0,
    done: bool = false,

    pub const Item = struct {
        name: [:0]const u8,
        is_dir: bool,
        alloc_bytes: ?u64,
        private_bytes: ?u64,
    };

    const req = AttrList{
        // ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE
        .common = 0x8000_0000 | 0x0000_0001 | 0x0000_0008,
        // ATTR_FILE_ALLOCSIZE
        .file = 0x0000_0004,
        // ATTR_CMNEXT_PRIVATESIZE (with FSOPT_ATTR_CMN_EXTENDED)
        .fork = 0x0000_0008,
    };

    pub fn init(dir: Fd, path: [:0]const u8) Error!BulkIter {
        return .{ .fd = try openDir(dir, path) };
    }

    /// Borrow an already-open directory descriptor (caller closes it; do not call `deinit`).
    pub fn resetFd(self: *BulkIter, fd: Fd) void {
        self.fd = fd;
        self.pos = 0;
        self.left = 0;
        self.done = false;
    }

    pub fn deinit(self: *BulkIter) void {
        close(self.fd);
    }

    pub fn next(self: *BulkIter) ?Item {
        while (true) {
            if (self.left == 0) {
                if (self.done) return null;
                // FSOPT_NOFOLLOW (0x01) | FSOPT_ATTR_CMN_EXTENDED (0x20)
                const n = getattrlistbulk(self.fd, &req, &self.buf, self.buf.len, 0x21);
                if (n <= 0) {
                    self.done = true;
                    return null;
                }
                self.pos = 0;
                self.left = @intCast(n);
            }
            if (self.pos + 24 > self.buf.len) {
                self.left = 0;
                self.done = true;
                return null;
            }
            const start = self.pos;
            const entry_len = std.mem.readInt(u32, self.buf[start..][0..4], .little);
            if (entry_len < 24 or start + entry_len > self.buf.len) {
                self.left = 0;
                self.done = true;
                return null;
            }
            self.pos = start + entry_len;
            self.left -= 1;

            const ret_common = std.mem.readInt(u32, self.buf[start + 4 ..][0..4], .little);
            const ret_file = std.mem.readInt(u32, self.buf[start + 16 ..][0..4], .little);
            const ret_fork = std.mem.readInt(u32, self.buf[start + 20 ..][0..4], .little);
            var cur = start + 24;

            var name: [:0]const u8 = "";
            if (ret_common & 0x0000_0001 != 0) {
                if (cur + 8 > start + entry_len) continue;
                const off = std.mem.readInt(i32, self.buf[cur..][0..4], .little);
                const nlen = std.mem.readInt(u32, self.buf[cur + 4 ..][0..4], .little);
                if (off < 0 or nlen == 0) continue;
                const ns = cur + @as(usize, @intCast(off));
                if (ns + nlen > start + entry_len) continue;
                name = self.buf[ns .. ns + nlen - 1 :0];
                cur += 8;
            }
            var is_dir = false;
            if (ret_common & 0x0000_0008 != 0) {
                if (cur + 4 > start + entry_len) continue;
                const obj_type = std.mem.readInt(u32, self.buf[cur..][0..4], .little);
                is_dir = (obj_type == 2); // VDIR
                cur += 4;
            }
            var alloc_bytes: ?u64 = null;
            if (ret_file & 0x0000_0004 != 0) {
                if (cur + 8 > start + entry_len) continue;
                alloc_bytes = std.math.cast(u64, std.mem.readInt(i64, self.buf[cur..][0..8], .little));
                cur += 8;
            }
            var priv_bytes: ?u64 = null;
            if (ret_fork & 0x0000_0008 != 0) {
                if (cur + 8 > start + entry_len) continue;
                priv_bytes = std.math.cast(u64, std.mem.readInt(i64, self.buf[cur..][0..8], .little));
                cur += 8;
            }
            if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            return .{ .name = name, .is_dir = is_dir, .alloc_bytes = alloc_bytes, .private_bytes = priv_bytes };
        }
    }
};

extern "c" fn pthread_set_qos_class_self_np(class: c_uint, relative: c_int) c_int;
/// Run the calling thread after everything a person waits for.
pub fn lowPriority() void {
    _ = pthread_set_qos_class_self_np(0x11, 0); // QOS_CLASS_UTILITY
}

pub fn writeAll(fd: Fd, bytes: []const u8) Error!void {
    var off: usize = 0;
    while (off < bytes.len) {
        const n = c.write(fd, bytes.ptr + off, bytes.len - off);
        if (n < 0) {
            const e = posix.errno(n);
            if (e == .INTR) continue;
            return errnoError(e);
        }
        off += @intCast(n);
    }
}

/// Fill `buf` from `off`, stopping only at end of file.
/// Write everything to a socket unless `quit` becomes readable first, which it does when its other
/// end closes. False when the bytes did not all go out.
pub fn sendAll(fd: Fd, bytes: []const u8, quit: Fd) bool {
    var at: usize = 0;
    while (at < bytes.len) {
        const n = c.send(fd, bytes[at..].ptr, bytes.len - at, c.MSG.DONTWAIT);
        if (n > 0) {
            at += @intCast(n);
            continue;
        }
        switch (posix.errno(n)) {
            .INTR => continue,
            .AGAIN, .NOBUFS => {},
            else => return false,
        }
        var p = [2]c.pollfd{ .{ .fd = fd, .events = c.POLL.OUT, .revents = 0 }, .{ .fd = quit, .events = c.POLL.IN, .revents = 0 } };
        _ = c.poll(&p, 2, 1000);
        if (p[1].revents != 0) return false;
    }
    return true;
}

pub fn preadAll(fd: Fd, buf: []u8, off: u64) Error!usize {
    var got: usize = 0;
    while (got < buf.len) {
        const n = c.pread(fd, buf.ptr + got, buf.len - got, @intCast(off + got));
        if (n < 0) {
            const e = posix.errno(n);
            if (e == .INTR) continue;
            return errnoError(e);
        }
        if (n == 0) break;
        got += @intCast(n);
    }
    return got;
}

pub fn pwriteAll(fd: Fd, bytes: []const u8, off: u64) Error!void {
    var done: usize = 0;
    while (done < bytes.len) {
        const n = c.pwrite(fd, bytes.ptr + done, bytes.len - done, @intCast(off + done));
        if (n < 0) {
            const e = posix.errno(n);
            if (e == .INTR) continue;
            return errnoError(e);
        }
        done += @intCast(n);
    }
}

pub fn readFile(gpa: std.mem.Allocator, dir: Fd, path: [:0]const u8, max: usize) (Error || error{ OutOfMemory, TooBig })![]u8 {
    const fd = try open(dir, path, .{ .ACCMODE = .RDONLY }, 0);
    defer close(fd);
    const st = try fstat(fd);
    if (st.size > max) return error.TooBig;
    var list: std.ArrayListUnmanaged(u8) = .empty;
    errdefer list.deinit(gpa);
    try list.ensureTotalCapacityPrecise(gpa, @as(usize, @intCast(st.size)) + 1);
    while (true) {
        try list.ensureUnusedCapacity(gpa, 1);
        const room = list.unusedCapacitySlice();
        const n = c.read(fd, room.ptr, room.len);
        if (n < 0) {
            const e = posix.errno(n);
            if (e == .INTR) continue;
            return errnoError(e);
        }
        if (n == 0) break;
        list.items.len += @intCast(n);
        if (list.items.len > max) return error.TooBig;
    }
    return list.toOwnedSlice(gpa);
}

var tmp_seq = std.atomic.Value(u64).init(0);

pub fn tmpName(buf: *[64]u8) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, ".sfs-t.{d}.{d}", .{ c.getpid(), tmp_seq.fetchAdd(1, .monotonic) }, 0) catch unreachable;
}

/// Replace `dir/name` with `bytes`: readers see the old contents or the new, never a mixture.
pub fn writeFileAtomic(dir: Fd, name: [:0]const u8, bytes: []const u8, mode: c.mode_t, durable: bool) Error!void {
    var path_buf: [c.PATH_MAX]u8 = undefined;
    var tmp_buf: [64]u8 = undefined;
    const base = std.fs.path.dirnamePosix(name) orelse "";
    const tmp = std.fmt.bufPrintSentinel(&path_buf, "{s}{s}{s}", .{ base, if (base.len > 0) "/" else "", tmpName(&tmp_buf) }, 0) catch return error.NameTooLong;
    const fd = try open(dir, tmp, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true }, mode);
    {
        defer close(fd);
        errdefer unlink(dir, tmp) catch {};
        try writeAll(fd, bytes);
        if (durable) try sync(fd);
    }
    errdefer unlink(dir, tmp) catch {};
    try rename(dir, tmp, dir, name);
    if (durable) try syncDir(dir, base);
}

pub fn syncDir(dir: Fd, base: []const u8) Error!void {
    var buf: [c.PATH_MAX]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&buf, "{s}", .{if (base.len == 0) "." else base}, 0) catch return error.NameTooLong;
    const fd = try openDir(dir, p);
    defer close(fd);
    try sync(fd);
}

pub fn mkdirp(dir: Fd, path: []const u8, mode: c.mode_t) Error!void {
    var buf: [c.PATH_MAX]u8 = undefined;
    if (path.len >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..path.len], path);
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i != path.len and path[i] != '/') continue;
        buf[i] = 0;
        mkdir(dir, buf[0..i :0], mode) catch |e| if (e != error.Exists) return e;
        if (i != path.len) buf[i] = '/';
    }
}

pub const DirIter = struct {
    dp: *c.DIR,
    pub const Item = struct { name: [:0]const u8, kind: u8, ino: u64 };

    pub fn init(dir: Fd, path: [:0]const u8) Error!DirIter {
        const fd = try openDir(dir, path);
        const dp = c.fdopendir(fd) orelse {
            close(fd);
            return error.Io;
        };
        return .{ .dp = dp };
    }
    /// The returned name is valid until the next call.
    pub fn next(self: *DirIter) ?Item {
        while (c.readdir(self.dp)) |d| {
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&d.name)), 0);
            if (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) continue;
            return .{ .name = name, .kind = d.type, .ino = d.ino };
        }
        return null;
    }
    pub fn deinit(self: *DirIter) void {
        _ = c.closedir(self.dp);
    }
};

/// Delete a directory tree that this process owns. Refuses to leave the volume of `path`.
pub fn removeTree(dir: Fd, path: [:0]const u8) Error!void {
    const st = stat(dir, path) catch |e| return if (e == error.NotFound) {} else e;
    try removeTreeOn(dir, path, st.dev, 0, c.DT.UNKNOWN);
}

fn removeTreeOn(dir: Fd, path: [:0]const u8, dev: @TypeOf(@as(Stat, undefined).dev), depth: usize, known_kind: u8) Error!void {
    if (known_kind != c.DT.UNKNOWN and known_kind != c.DT.DIR) {
        return unlink(dir, path) catch |e| if (e == error.NotFound) {} else e;
    }
    const st = stat(dir, path) catch |e| return if (e == error.NotFound) {} else e;
    if (st.dev != dev) return error.CrossDevice;
    if (st.mode & c.S.IFMT != c.S.IFDIR) return unlink(dir, path);
    if (depth > 512) return error.NameTooLong;
    if (st.mode & 0o700 != 0o700) chmod(dir, path, 0o700) catch {};
    const fd = try openDir(dir, path);
    defer close(fd);
    while (true) {
        var it = try DirIter.init(fd, ".");
        defer it.deinit();
        var any = false;
        while (it.next()) |e| {
            any = true;
            try removeTreeOn(fd, e.name, dev, depth + 1, e.kind);
        }
        rmdir(dir, path) catch |e| {
            if (e == error.NotEmpty and any) continue;
            return e;
        };
        return;
    }
}

extern "c" fn flock(fd: c_int, op: c_int) c_int;
/// Hold a file for as long as this process lives. False when another process has it.
pub fn lockFile(fd: Fd) bool {
    return flock(fd, 2 | 4) == 0; // LOCK_EX | LOCK_NB
}

extern "c" fn proc_listpids(kind: u32, info: u32, buf: ?*anyopaque, size: c_int) c_int;
extern "c" fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buf: ?*anyopaque, size: c_int) c_int;
extern "c" fn proc_pidfdinfo(pid: c_int, fd: c_int, flavor: c_int, buf: ?*anyopaque, size: c_int) c_int;
extern "c" fn proc_pidpath(pid: c_int, buf: [*]u8, size: u32) c_int;

/// `root` and the paths under it that programs have open, run from, or work in, each NUL-terminated. Asks the
/// kernel about processes only, never the volume, so a mount that does not answer cannot block it.
pub fn openPaths(gpa: std.mem.Allocator, root: []const u8) error{OutOfMemory}![]u8 {
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(gpa);
    const Seen = struct {
        fn add(a: std.mem.Allocator, o: *std.ArrayListUnmanaged(u8), r: []const u8, raw: []const u8) error{OutOfMemory}!void {
            const p = std.mem.sliceTo(raw, 0);
            if (!std.mem.startsWith(u8, p, r) or (p.len > r.len and p[r.len] != '/')) return;
            try o.appendSlice(a, p);
            try o.append(a, 0);
        }
    };
    const pids = try gpa.alloc(c_int, 16 << 10);
    defer gpa.free(pids);
    // Only processes owned by this user can hold open files or cwd inside our 0700 mount.
    const got = proc_listpids(4, c.getuid(), pids.ptr, @intCast(pids.len * 4)); // PROC_UID_ONLY
    const FdInfo = extern struct { fd: i32, kind: u32 };
    const fds = try gpa.alloc(FdInfo, 8 << 10);
    defer gpa.free(fds);
    var path: [4096]u8 = undefined;
    for (pids[0..@intCast(@divFloor(@max(got, 0), 4))]) |pid| {
        if (pid <= 0) continue;
        const n = proc_pidpath(pid, &path, path.len);
        if (n > 0) try Seen.add(gpa, &out, root, path[0..@intCast(n)]);
        // struct proc_vnodepathinfo: working directory, then root; each 152 bytes of vnode, a path.
        var dirs: [2 * (152 + 1024)]u8 = undefined;
        if (proc_pidinfo(pid, 9, 0, &dirs, dirs.len) == dirs.len) try Seen.add(gpa, &out, root, dirs[152..][0..1024]);
        const size = proc_pidinfo(pid, 1, 0, fds.ptr, @intCast(fds.len * @sizeOf(FdInfo))); // PROC_PIDLISTFDS
        for (fds[0..@intCast(@divFloor(@max(size, 0), @sizeOf(FdInfo)))]) |f| {
            if (f.kind != 1) continue; // files
            var info: [24 + 152 + 1024]u8 = undefined;
            if (proc_pidfdinfo(pid, f.fd, 2, &info, info.len) == info.len) try Seen.add(gpa, &out, root, info[24 + 152 ..]);
        }
    }
    return out.toOwnedSlice(gpa);
}

test "open files and working directories are found" {
    const gpa = std.testing.allocator;
    var nb: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&nb, "/private/tmp/sfs-open-{d}", .{c.getpid()}, 0);
    try mkdir(c.AT.FDCWD, root, 0o700);
    defer removeTree(c.AT.FDCWD, root) catch {};
    const dir = try openDir(c.AT.FDCWD, root);
    defer close(dir);
    try mkdirp(dir, "a/w", 0o755);
    try writeFileAtomic(dir, "a/f", "x", 0o644, false);
    const fd = try open(dir, "a/f", .{ .ACCMODE = .RDONLY }, 0);
    defer close(fd);
    var sb: [128]u8 = undefined;
    var child = try spawn(gpa, &.{ "sh", "-c", try std.fmt.bufPrint(&sb, "cd {s}/a/w && echo r && read x", .{root}) }, .{ .stdin = true });
    defer _ = child.wait();
    var one: [1]u8 = undefined;
    _ = c.read(child.stdout, &one, 1);
    const got = try openPaths(gpa, root);
    defer gpa.free(got);
    var f_seen = false;
    var w_seen = false;
    var it = std.mem.splitScalar(u8, got, 0);
    while (it.next()) |p| {
        if (std.mem.endsWith(u8, p, "/a/f")) f_seen = true;
        if (std.mem.endsWith(u8, p, "/a/w")) w_seen = true;
    }
    try std.testing.expect(f_seen and w_seen);
}

pub fn peerUid(fd: Fd) ?u32 {
    var uid: c.uid_t = 0;
    var gid: c.gid_t = 0;
    if (getpeereid(fd, &uid, &gid) != 0) return null;
    return uid;
}

pub fn listenUnix(path: [:0]const u8) !Fd {
    var addr: c.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.SocketPathTooLong;
    @memcpy(addr.path[0..path.len], path);
    _ = c.unlink(path.ptr);
    const fd = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer close(fd);
    _ = c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC));
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.un)) != 0) return error.BindFailed;
    _ = c.chmod(path.ptr, 0o600);
    if (c.listen(fd, 64) != 0) return error.ListenFailed;
    return fd;
}

pub fn connectUnix(path: []const u8) !Fd {
    var addr: c.sockaddr.un = .{ .path = @splat(0) };
    if (path.len >= addr.path.len) return error.SocketPathTooLong;
    @memcpy(addr.path[0..path.len], path);
    const fd = c.socket(c.AF.UNIX, c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer close(fd);
    _ = c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC));
    noSigPipe(fd);
    if (c.connect(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.un)) != 0) return error.ConnectFailed;
    return fd;
}

pub fn noSigPipe(fd: Fd) void {
    if (builtin.os.tag == .macos) {
        const one: c_int = 1;
        _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.NOSIGPIPE, &one, @sizeOf(c_int));
    }
}

/// Wait until `fd` is readable. False on timeout; hangup counts as readable so reads see EOF.
pub fn waitReadable(fd: Fd, ms: i32) bool {
    var p = [1]c.pollfd{.{ .fd = fd, .events = c.POLL.IN, .revents = 0 }};
    return c.poll(&p, 1, ms) > 0;
}

// ---------------------------------------------------------------------------------------------
// Child processes

pub const Child = struct {
    pid: c.pid_t,
    stdin: Fd = -1,
    stdout: Fd = -1,

    pub fn closeStdin(self: *Child) void {
        if (self.stdin >= 0) close(self.stdin);
        self.stdin = -1;
    }
    /// Close both pipes, then wait. Returns the exit status, or 128 + signal.
    pub fn wait(self: *Child) u32 {
        self.closeStdin();
        if (self.stdout >= 0) close(self.stdout);
        self.stdout = -1;
        var status: c_int = 0;
        while (c.waitpid(self.pid, &status, 0) < 0) {
            if (posix.errno(@as(c_int, -1)) != .INTR) return 255;
        }
        const s: u32 = @bitCast(status);
        return if (s & 0x7f == 0) (s >> 8) & 0xff else 128 + (s & 0x7f);
    }
    pub fn kill(self: *Child) void {
        _ = c.kill(self.pid, c.SIG.KILL);
    }
    /// Kill it and give it a moment to end. One that sits in a system call that never returns, as
    /// `umount` can, is left behind: waiting for it would only add this process to it.
    pub fn end(self: *Child) void {
        self.kill();
        self.closeStdin();
        if (self.stdout >= 0) close(self.stdout);
        self.stdout = -1;
        for (0..200) |_| {
            const r = c.waitpid(self.pid, null, c.W.NOHANG);
            if (r == self.pid or (r < 0 and posix.errno(r) != .INTR)) return;
            sleepMs(10);
        }
    }
};

pub const SpawnOptions = struct {
    /// Added to a minimal environment: PATH, HOME, TMPDIR and nothing else of ours.
    env: []const [2][]const u8 = &.{},
    stdin: bool = false,
    stdout: bool = true,
    /// Start in a session of its own, so that closing the terminal does not end it.
    detach: bool = false,
    /// `run` only: end the command after this long, or when the flag is set.
    timeout_ms: i64 = std.math.maxInt(i64),
    cancel: ?*const std.atomic.Value(bool) = null,
};

pub fn spawn(gpa: std.mem.Allocator, argv: []const []const u8, opts: SpawnOptions) !Child {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const args = try a.allocSentinel(?[*:0]const u8, argv.len, null);
    for (argv, 0..) |s, i| args[i] = (try a.dupeSentinel(u8, s, 0)).ptr;
    var envs: std.ArrayListUnmanaged(?[*:0]const u8) = .empty;
    for ([_][]const u8{ "PATH", "HOME", "TMPDIR" }) |k| {
        const kz = try a.dupeSentinel(u8, k, 0);
        if (c.getenv(kz.ptr)) |v| try envs.append(a, (try std.fmt.allocPrintSentinel(a, "{s}={s}", .{ k, std.mem.sliceTo(v, 0) }, 0)).ptr);
    }
    for (opts.env) |kv| try envs.append(a, (try std.fmt.allocPrintSentinel(a, "{s}={s}", .{ kv[0], kv[1] }, 0)).ptr);
    const envp = try a.allocSentinel(?[*:0]const u8, envs.items.len, null);
    @memcpy(envp, envs.items);

    var in: [2]Fd = .{ -1, -1 };
    var out: [2]Fd = .{ -1, -1 };
    errdefer for ([_]Fd{ in[0], in[1], out[0], out[1] }) |fd| if (fd >= 0) close(fd);
    if (opts.stdin and c.pipe(&in) != 0) return error.SpawnFailed;
    if (opts.stdout and c.pipe(&out) != 0) return error.SpawnFailed;
    for ([_]Fd{ in[0], in[1], out[0], out[1] }) |fd| if (fd >= 0) {
        _ = c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC));
    };
    if (opts.stdin) noSigPipeFd(in[1]);

    var acts: c.posix_spawn_file_actions_t = undefined;
    if (c.posix_spawn_file_actions_init(&acts) != 0) return error.SpawnFailed;
    defer _ = c.posix_spawn_file_actions_destroy(&acts);
    const null_dev = "/dev/null";
    if (opts.stdin) {
        _ = c.posix_spawn_file_actions_adddup2(&acts, in[0], 0);
    } else _ = c.posix_spawn_file_actions_addopen(&acts, 0, null_dev, 0, 0);
    if (opts.stdout) {
        _ = c.posix_spawn_file_actions_adddup2(&acts, out[1], 1);
    } else _ = c.posix_spawn_file_actions_addopen(&acts, 1, null_dev, 1, 0);
    _ = c.posix_spawn_file_actions_addopen(&acts, 2, null_dev, 1, 0);

    // Another thread may be between creating a pipe and marking it private, so inherit nothing.
    var attr: c.posix_spawnattr_t = undefined;
    if (c.posix_spawnattr_init(&attr) != 0) return error.SpawnFailed;
    defer _ = c.posix_spawnattr_destroy(&attr);
    if (builtin.os.tag == .macos) _ = c.posix_spawnattr_setflags(&attr, @bitCast(@as(c_short, if (opts.detach) 0x4400 else 0x4000))); // POSIX_SPAWN_CLOEXEC_DEFAULT, SETSID

    var pid: c.pid_t = 0;
    if (posix_spawnp(&pid, args[0].?, &acts, &attr, args.ptr, envp.ptr) != 0) return error.SpawnFailed;
    if (in[0] >= 0) close(in[0]);
    if (out[1] >= 0) close(out[1]);
    return .{ .pid = pid, .stdin = in[1], .stdout = out[0] };
}

fn noSigPipeFd(fd: Fd) void {
    if (builtin.os.tag == .macos) _ = c.fcntl(fd, 73, @as(c_int, 1)); // F_SETNOSIGPIPE
}

pub const RunResult = struct { code: u32, stdout: []u8 };

/// Run a command to completion with `input` on stdin, collecting at most `max` bytes of output.
pub fn run(gpa: std.mem.Allocator, argv: []const []const u8, input: []const u8, max: usize, opts: SpawnOptions) !RunResult {
    var o = opts;
    o.stdin = input.len > 0;
    o.stdout = true;
    var child = try spawn(gpa, argv, o);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer {
        child.end();
        out.deinit(gpa);
    }
    // Feed and drain together so neither side can block on a full pipe.
    var sent: usize = 0;
    const t0 = monoMs();
    if (input.len > 0) _ = c.fcntl(child.stdin, c.F.SETFL, @as(c_int, @bitCast(c.O{ .NONBLOCK = true })));
    while (true) {
        var p = [2]c.pollfd{ .{ .fd = child.stdout, .events = c.POLL.IN, .revents = 0 }, .{ .fd = child.stdin, .events = c.POLL.OUT, .revents = 0 } };
        const n: c.nfds_t = if (child.stdin >= 0) 2 else 1;
        const ready = c.poll(&p, n, 200);
        if (monoMs() - t0 > opts.timeout_ms) return error.TimedOut;
        if (opts.cancel) |x| if (x.load(.acquire)) return error.Canceled;
        if (ready <= 0) continue;
        if (n == 2 and p[1].revents != 0) {
            const w = c.write(child.stdin, input.ptr + sent, input.len - sent);
            if (w > 0) sent += @intCast(w);
            if (sent == input.len or (w < 0 and posix.errno(w) != .AGAIN and posix.errno(w) != .INTR)) child.closeStdin();
        }
        if (p[0].revents != 0) {
            try out.ensureUnusedCapacity(gpa, 64 * 1024);
            const room = out.unusedCapacitySlice();
            const r = c.read(child.stdout, room.ptr, room.len);
            if (r < 0 and posix.errno(r) == .INTR) continue;
            if (r <= 0) break;
            out.items.len += @intCast(r);
            if (out.items.len > max) return error.OutputTooLarge;
        }
    }
    const code = child.wait();
    return .{ .code = code, .stdout = try out.toOwnedSlice(gpa) };
}

test "atomic replace, clone, recursive removal and child processes" {
    const gpa = std.testing.allocator;
    var buf: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&buf, "/tmp/sfs-sys-{d}", .{c.getpid()}, 0);
    try mkdir(c.AT.FDCWD, root, 0o700);
    const dir = try openDir(c.AT.FDCWD, root);
    defer close(dir);
    defer removeTree(c.AT.FDCWD, root) catch {};
    try mkdirp(dir, "a/b/c", 0o755);
    try writeFileAtomic(dir, "a/b/f", "one", 0o644, true);
    try writeFileAtomic(dir, "a/b/f", "two", 0o644, false);
    try clone(dir, "a/b/f", dir, "g");
    try std.testing.expectError(error.Exists, clone(dir, "a/b/f", dir, "g"));
    const g = try readFile(gpa, dir, "g", 100);
    defer gpa.free(g);
    try std.testing.expectEqualStrings("two", g);
    try std.testing.expectError(error.TooBig, readFile(gpa, dir, "g", 2));
    const big = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(big);
    @memset(big, 'x');
    const r = try run(gpa, &.{"cat"}, big, 2 << 20, .{});
    defer gpa.free(r.stdout);
    try std.testing.expectEqual(@as(u32, 0), r.code);
    try std.testing.expectEqualSlices(u8, big, r.stdout);
    const f = try run(gpa, &.{ "sh", "-c", "exit 3" }, "", 10, .{});
    defer gpa.free(f.stdout);
    try std.testing.expectEqual(@as(u32, 3), f.code);

    // Verify BulkIter matches stat/privateBytes on regular, cloned, and subdir entries.
    var big_buf: [8192]u8 = @splat('Z');
    try writeFileAtomic(dir, "a/b/big", &big_buf, 0o644, false);
    try clone(dir, "a/b/big", dir, "a/b/big_clone");
    var bi = try BulkIter.init(dir, "a/b");
    defer bi.deinit();
    var saw_c = false;
    var saw_big = false;
    var saw_clone = false;
    while (bi.next()) |it| {
        if (std.mem.eql(u8, it.name, "c")) {
            try std.testing.expect(it.is_dir);
            saw_c = true;
        } else if (std.mem.eql(u8, it.name, "big")) {
            try std.testing.expect(!it.is_dir);
            try std.testing.expect(it.alloc_bytes != null and it.alloc_bytes.? > 0);
            if (privateBytes(dir, "a/b/big")) |pb| try std.testing.expectEqual(pb, it.private_bytes.?);
            saw_big = true;
        } else if (std.mem.eql(u8, it.name, "big_clone")) {
            try std.testing.expect(!it.is_dir);
            if (privateBytes(dir, "a/b/big_clone")) |pb| try std.testing.expectEqual(pb, it.private_bytes.?);
            saw_clone = true;
        }
    }
    try std.testing.expect(saw_c and saw_big and saw_clone);

    // Verify RwLock shared + exclusive transitions.
    var rw = RwLock{};
    rw.rlock();
    rw.rlock();
    rw.runlock();
    rw.runlock();
    rw.wlock();
    rw.wunlock();
}

pub const Statfs = extern struct {
    bsize: u32,
    iosize: i32,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    fsid: [2]i32,
    owner: u32,
    type: u32,
    flags: u32,
    subtype: u32,
    type_name: [16]u8,
    mounted_on: [1024]u8,
    mounted_from: [1024]u8,
    flags_ext: u32,
    reserved: [7]u32,
};
const inode64 = if (builtin.cpu.arch == .x86_64) "$INODE64" else "";
pub const getmntinfo = @extern(*const fn (*[*]Statfs, c_int) callconv(.c) c_int, .{ .name = "getmntinfo_r_np" ++ inode64 });
const fstatfs = @extern(*const fn (c_int, *Statfs) callconv(.c) c_int, .{ .name = "fstatfs" ++ inode64 });

pub const Volume = struct { total: u64, free: u64, available: u64, files: u64, files_free: u64 };
pub fn volume(fd: Fd) ?Volume {
    var s: Statfs = undefined;
    if (fstatfs(fd, &s) != 0) return null;
    return .{ .total = s.blocks * s.bsize, .free = s.bfree * s.bsize, .available = s.bavail * s.bsize, .files = s.files, .files_free = s.ffree };
}

test "a lock with readers and writers never sleeps on nobody" {
    const Work = struct {
        rw: RwLock = .{},
        a: u64 = 0,
        b: u64 = 0,
        torn: std.atomic.Value(u32) = .init(0),
        done: std.atomic.Value(u32) = .init(0),
        fn read(w: *@This()) void {
            for (0..60_000) |_| {
                w.rw.rlock();
                if (w.a != w.b) _ = w.torn.fetchAdd(1, .monotonic);
                w.rw.runlock();
            }
            _ = w.done.fetchAdd(1, .release);
        }
        fn write(w: *@This()) void {
            for (0..60_000) |_| {
                w.rw.wlock();
                w.a += 1;
                w.b += 1;
                w.rw.wunlock();
            }
            _ = w.done.fetchAdd(1, .release);
        }
    };
    // Kept on the heap: threads that hang must not write to a stack that is gone.
    const w = try std.heap.page_allocator.create(Work);
    w.* = .{};
    for (0..2) |_| {
        (try std.Thread.spawn(.{}, Work.read, .{w})).detach();
        (try std.Thread.spawn(.{}, Work.write, .{w})).detach();
    }
    const end = monoMs() + 30_000;
    while (w.done.load(.acquire) < 4) {
        if (monoMs() > end) return error.Hung;
        sleepMs(1);
    }
    try std.testing.expectEqual(@as(u64, 120_000), w.a);
    try std.testing.expectEqual(@as(u32, 0), w.torn.load(.monotonic));
    std.heap.page_allocator.destroy(w);
}
