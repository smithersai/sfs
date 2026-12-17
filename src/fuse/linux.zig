//! Pure Zig Linux `/dev/fuse` Kernel ABI (FUSE protocol v7.23+).
//!
//! Talks directly to the Linux kernel `/dev/fuse` character device with ZERO
//! `libfuse3.so` C dependency — cross-compiles cleanly from macOS to static
//! `x86_64-linux-musl` and `aarch64-linux-musl` binaries for Cloudflare Containers
//! and bare-metal Linux hosts (`nyc-01`, `nyc-02`).

const std = @import("std");
const builtin = @import("builtin");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");

const vfs_mod = core.vfs;
const manifest_mod = core.manifest;
const overlay_mod = core.overlay;
const mount_helper = @import("mount_helper.zig");

pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 23;

pub const Opcode = enum(u32) {
    lookup = 1,
    forget = 2,
    getattr = 3,
    setattr = 4,
    readlink = 5,
    symlink = 6,
    mkdir = 9,
    unlink = 10,
    rmdir = 11,
    rename = 12,
    open = 14,
    read = 15,
    write = 16,
    statfs = 17,
    release = 18,
    fsync = 20,
    setxattr = 21,
    getxattr = 22,
    listxattr = 23,
    removexattr = 24,
    flush = 25,
    init = 26,
    opendir = 27,
    readdir = 28,
    releasedir = 29,
    fsyncdir = 30,
    access = 34,
    create = 35,
    destroy = 38,
    batch_forget = 42,
    readdirplus = 44,
    rename2 = 45,
    _,
};

pub const FuseRename2In = extern struct {
    newdir: u64,
    flags: u32,
    padding: u32,
};

pub const FuseDirentplus = extern struct {
    entry_out: FuseEntryOut,
    dirent: FuseDirent,
};

pub const FuseInHeader = extern struct {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    padding: u32,
};

pub const FuseOutHeader = extern struct {
    len: u32,
    err: i32,
    unique: u64,
};

pub const FuseAttr = extern struct {
    ino: u64,
    size: u64,
    blocks: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u32,
    blksize: u32,
    padding: u32,
};

pub const FuseAttrOut = extern struct {
    attr_valid: u64,
    attr_valid_nsec: u32,
    dummy: u32,
    attr: FuseAttr,
};

pub const FuseEntryOut = extern struct {
    nodeid: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
    entry_valid_nsec: u32,
    attr_valid_nsec: u32,
    attr: FuseAttr,
};

pub const FuseInitOut = extern struct {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_background: u16,
    congestion_threshold: u16,
    max_write: u32,
    time_gran: u32,
    unused: [9]u32,
};

pub const FuseOpenOut = extern struct {
    fh: u64,
    open_flags: u32,
    padding: u32,
};

pub const FuseReadIn = extern struct {
    fh: u64,
    offset: u64,
    size: u32,
    read_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
};

pub const FuseWriteIn = extern struct {
    fh: u64,
    offset: u64,
    size: u32,
    write_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
};

pub const FuseWriteOut = extern struct {
    size: u32,
    padding: u32,
};

pub const FuseCreateIn = extern struct {
    flags: u32,
    mode: u32,
    umask: u32,
    padding: u32,
};

pub const FuseMkdirIn = extern struct {
    mode: u32,
    umask: u32,
};

pub const FuseSetattrIn = extern struct {
    valid: u32,
    padding: u32,
    fh: u64,
    size: u64,
    lock_owner: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    unused4: u32,
    uid: u32,
    gid: u32,
    unused5: u32,
};

pub const FuseRenameIn = extern struct {
    newdir: u64,
};

pub const FuseDirent = extern struct {
    ino: u64,
    off: u64,
    namelen: u32,
    type: u32,
};

pub const FuseKstatfs = extern struct {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
    padding: u32,
    spare: [6]u32,
};

fn fsErrToErrno(err: overlay_mod.FsError) i32 {
    return switch (err) {
        error.NotFound => -2, // ENOENT
        error.AccessDenied => -13, // EACCES
        error.AlreadyExists => -17, // EEXIST
        error.CrossDevice => -18, // EXDEV
        error.NotDir => -20, // ENOTDIR
        error.IsDir => -21, // EISDIR
        error.InvalidPath, error.InvalidArgument => -22, // EINVAL
        error.FileTooBig => -27, // EFBIG
        error.DirNotEmpty => -39, // ENOTEMPTY
        error.BlobUnavailable, error.CorruptData, error.OutOfMemory => -5, // EIO
    };
}

fn toFuseAttr(ino: u64, attr: overlay_mod.Attr, mtime_clock: u64) FuseAttr {
    const uid: u32 = if (builtin.os.tag == .linux) @intCast(c.getuid()) else 0;
    const gid: u32 = if (builtin.os.tag == .linux) @intCast(c.getgid()) else 0;
    const ts: u64 = 1_760_000_000 + mtime_clock;
    return .{
        .ino = ino,
        .size = attr.size,
        .blocks = (attr.size + 511) / 512,
        .atime = ts,
        .mtime = ts,
        .ctime = ts,
        .atimensec = 0,
        .mtimensec = 0,
        .ctimensec = 0,
        .mode = attr.mode,
        .nlink = if (attr.kind == .dir) 2 else 1,
        .uid = uid,
        .gid = gid,
        .rdev = 0,
        .blksize = 4096,
        .padding = 0,
    };
}

fn replyBytes(allocator: std.mem.Allocator, unique: u64, errno_neg: i32, body: []const u8) ![]u8 {
    const total = @sizeOf(FuseOutHeader) + body.len;
    const out = try allocator.alloc(u8, total);
    const hdr = FuseOutHeader{
        .len = @intCast(total),
        .err = errno_neg,
        .unique = unique,
    };
    @memcpy(out[0..@sizeOf(FuseOutHeader)], std.mem.asBytes(&hdr));
    if (body.len > 0) @memcpy(out[@sizeOf(FuseOutHeader)..], body);
    return out;
}

fn joinChild(allocator: std.mem.Allocator, parent: []const u8, name: []const u8) ![]u8 {
    if (parent.len == 0) return allocator.dupe(u8, name);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ parent, name });
}

fn trimCString(slice: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, slice, 0)) |z| return slice[0..z];
    return slice;
}

/// Pure Linux FUSE packet dispatcher (portable & unit-testable on macOS and Linux).
pub fn dispatchFusePacket(allocator: std.mem.Allocator, vfs: *vfs_mod.Vfs, packet: []const u8) !?[]u8 {
    if (packet.len < @sizeOf(FuseInHeader)) return error.Truncated;
    const hdr = std.mem.bytesToValue(FuseInHeader, packet[0..@sizeOf(FuseInHeader)]);
    const payload = packet[@sizeOf(FuseInHeader)..];
    const op: Opcode = @fromBackingInt(@intCast(hdr.opcode));

    switch (op) {
        .forget, .batch_forget => return null, // FUSE_FORGET / BATCH_FORGET expect no reply
        .init => {
            const out = FuseInitOut{
                .major = FUSE_KERNEL_VERSION,
                .minor = FUSE_KERNEL_MINOR_VERSION,
                .max_readahead = 131072,
                .flags = 0,
                .max_background = 16,
                .congestion_threshold = 12,
                .max_write = 131072,
                .time_gran = 1,
                .unused = @splat(0),
            };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&out));
        },
        .getattr => {
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const attr = vfs.getattr(path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const out = FuseAttrOut{
                .attr_valid = 0,
                .attr_valid_nsec = 0,
                .dummy = 0,
                .attr = toFuseAttr(hdr.nodeid, attr, vfs.mutationClock(path)),
            };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&out));
        },
        .setattr => {
            if (payload.len < @sizeOf(FuseSetattrIn)) return try replyBytes(allocator, hdr.unique, -22, "");
            const arg = std.mem.bytesToValue(FuseSetattrIn, payload[0..@sizeOf(FuseSetattrIn)]);
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            if ((arg.valid & (1 << 3)) != 0) { // FATTR_SIZE
                vfs.truncate(path, arg.size) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            }
            if ((arg.valid & (1 << 0)) != 0) { // FATTR_MODE
                vfs.chmod(path, arg.mode) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            }
            const attr = vfs.getattr(path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const out = FuseAttrOut{ .attr_valid = 0, .attr_valid_nsec = 0, .dummy = 0, .attr = toFuseAttr(hdr.nodeid, attr, vfs.mutationClock(path)) };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&out));
        },
        .lookup => {
            const dir_path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const name = trimCString(payload);
            if (!manifest_mod.validateComponentName(name, false)) return try replyBytes(allocator, hdr.unique, -22, "");
            const child_path = try joinChild(allocator, dir_path, name);
            defer allocator.free(child_path);
            const attr = vfs.getattr(child_path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const child_ino = try vfs.internInode(child_path);
            const out = FuseEntryOut{
                .nodeid = child_ino,
                .generation = vfs.instance_id,
                .entry_valid = 0,
                .attr_valid = 0,
                .entry_valid_nsec = 0,
                .attr_valid_nsec = 0,
                .attr = toFuseAttr(child_ino, attr, vfs.mutationClock(child_path)),
            };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&out));
        },
        .readlink => {
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const target = vfs.readLink(allocator, path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            defer allocator.free(target);
            return try replyBytes(allocator, hdr.unique, 0, target);
        },
        .open => {
            // Check existence, non-dir kind, and write-open / O_TRUNC permission on read-only repos!
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const attr = vfs.getattr(path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            if (attr.kind == .dir) return try replyBytes(allocator, hdr.unique, -21, ""); // EISDIR
            var is_write = false;
            if (payload.len >= 4) {
                const flags = std.mem.readInt(u32, payload[0..4], .little);
                const accmode = flags & 3;
                const O_TRUNC_LINUX: u32 = 0o1000;
                is_write = accmode == 1 or accmode == 2 or (flags & O_TRUNC_LINUX) != 0;
                if (is_write and !vfs.isPathWritable(path)) {
                    return try replyBytes(allocator, hdr.unique, -13, ""); // EACCES
                }
            }
            vfs.recordOpen(path, is_write);
            // Views under `/.views/` use cached I/O (`open_flags = 0`, FOPEN_KEEP_CACHE = 0) so MAP_SHARED
            // mmap and executable mappings work on every Linux kernel while recording open intent above.
            // Existing `/s/` mounts retain `FOPEN_DIRECT_IO` (`1`).
            const open_flags: u32 = if (std.mem.startsWith(u8, path, ".views/")) 0 else 1;
            const out = FuseOpenOut{ .fh = hdr.nodeid, .open_flags = open_flags, .padding = 0 };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&out));
        },
        .opendir => {
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const attr = vfs.getattr(path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            if (attr.kind != .dir) return try replyBytes(allocator, hdr.unique, -20, ""); // ENOTDIR
            const out = FuseOpenOut{ .fh = hdr.nodeid, .open_flags = 0, .padding = 0 };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&out));
        },
        .getxattr, .listxattr => return try replyBytes(allocator, hdr.unique, -61, ""), // ENODATA
        .setxattr, .removexattr => return try replyBytes(allocator, hdr.unique, -95, ""), // ENOTSUP
        .access => {
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const mask: u32 = if (payload.len >= 4) std.mem.readInt(u32, payload[0..4], .little) else 0;
            vfs.recordAccess(path, mask);
            if ((mask & 2) != 0 and !vfs.isPathWritable(path)) { // W_OK = 2
                return try replyBytes(allocator, hdr.unique, -13, "");
            }
            return try replyBytes(allocator, hdr.unique, 0, "");
        },
        .release, .releasedir, .flush, .destroy => {
            return try replyBytes(allocator, hdr.unique, 0, "");
        },
        .fsync, .fsyncdir => {
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            vfs.syncPathDurably(path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            return try replyBytes(allocator, hdr.unique, 0, "");
        },
        .read => {
            if (payload.len < @sizeOf(FuseReadIn)) return try replyBytes(allocator, hdr.unique, -22, "");
            const arg = std.mem.bytesToValue(FuseReadIn, payload[0..@sizeOf(FuseReadIn)]);
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const data = vfs.readFile(allocator, path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            defer allocator.free(data);
            const start: usize = @min(@as(usize, @intCast(arg.offset)), data.len);
            const end: usize = @min(start + arg.size, data.len);
            return try replyBytes(allocator, hdr.unique, 0, data[start..end]);
        },
        .write => {
            if (payload.len < @sizeOf(FuseWriteIn)) return try replyBytes(allocator, hdr.unique, -22, "");
            const arg = std.mem.bytesToValue(FuseWriteIn, payload[0..@sizeOf(FuseWriteIn)]);
            const path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const data_start = @sizeOf(FuseWriteIn);
            if (arg.size > payload.len - data_start) return try replyBytes(allocator, hdr.unique, -22, "");
            const data_end = data_start + arg.size;
            const n = vfs.writeAt(path, arg.offset, payload[data_start..data_end]) catch |e|
                return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const out = FuseWriteOut{ .size = @intCast(n), .padding = 0 };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&out));
        },
        .create => {
            if (payload.len < @sizeOf(FuseCreateIn)) return try replyBytes(allocator, hdr.unique, -22, "");
            const arg = std.mem.bytesToValue(FuseCreateIn, payload[0..@sizeOf(FuseCreateIn)]);
            const name = trimCString(payload[@sizeOf(FuseCreateIn)..]);
            if (!manifest_mod.validateComponentName(name, false)) return try replyBytes(allocator, hdr.unique, -22, "");
            const dir_path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const child_path = try joinChild(allocator, dir_path, name);
            defer allocator.free(child_path);
            // Linux O_EXCL = 0o200 (0x80), O_TRUNC = 0o1000 (0x200)
            const O_EXCL_LINUX: u32 = 0o200;
            const O_TRUNC_LINUX: u32 = 0o1000;
            const existing_attr: ?overlay_mod.Attr = vfs.getattr(child_path) catch |e| switch (e) {
                error.NotFound => null,
                else => return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), ""),
            };
            if (existing_attr) |ea| {
                if ((arg.flags & O_EXCL_LINUX) != 0) return try replyBytes(allocator, hdr.unique, -17, ""); // EEXIST
                if (ea.kind == .dir) return try replyBytes(allocator, hdr.unique, -21, ""); // EISDIR
                if (!vfs.isPathWritable(child_path)) return try replyBytes(allocator, hdr.unique, -13, ""); // EACCES
                if ((arg.flags & O_TRUNC_LINUX) != 0) {
                    vfs.truncate(child_path, 0) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
                }
            } else {
                vfs.createFile(child_path, arg.mode, "") catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            }
            const child_ino = try vfs.internInode(child_path);
            const attr = vfs.getattr(child_path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const entry_out = FuseEntryOut{
                .nodeid = child_ino,
                .generation = vfs.instance_id,
                .entry_valid = 0,
                .attr_valid = 0,
                .entry_valid_nsec = 0,
                .attr_valid_nsec = 0,
                .attr = toFuseAttr(child_ino, attr, vfs.mutationClock(child_path)),
            };
            const open_flags: u32 = if (std.mem.startsWith(u8, child_path, ".views/")) 0 else 1;
            const open_out = FuseOpenOut{ .fh = child_ino, .open_flags = open_flags, .padding = 0 };
            var combined: [@sizeOf(FuseEntryOut) + @sizeOf(FuseOpenOut)]u8 = undefined;
            @memcpy(combined[0..@sizeOf(FuseEntryOut)], std.mem.asBytes(&entry_out));
            @memcpy(combined[@sizeOf(FuseEntryOut)..], std.mem.asBytes(&open_out));
            return try replyBytes(allocator, hdr.unique, 0, &combined);
        },
        .mkdir => {
            if (payload.len < @sizeOf(FuseMkdirIn)) return try replyBytes(allocator, hdr.unique, -22, "");
            const arg = std.mem.bytesToValue(FuseMkdirIn, payload[0..@sizeOf(FuseMkdirIn)]);
            const name = trimCString(payload[@sizeOf(FuseMkdirIn)..]);
            if (!manifest_mod.validateComponentName(name, false)) return try replyBytes(allocator, hdr.unique, -22, "");
            const dir_path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const child_path = try joinChild(allocator, dir_path, name);
            defer allocator.free(child_path);
            vfs.mkdir(child_path, arg.mode) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const child_ino = try vfs.internInode(child_path);
            const attr = vfs.getattr(child_path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const entry_out = FuseEntryOut{
                .nodeid = child_ino,
                .generation = vfs.instance_id,
                .entry_valid = 0,
                .attr_valid = 0,
                .entry_valid_nsec = 0,
                .attr_valid_nsec = 0,
                .attr = toFuseAttr(child_ino, attr, vfs.mutationClock(child_path)),
            };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&entry_out));
        },
        .symlink => {
            const z = std.mem.indexOfScalar(u8, payload, 0) orelse return try replyBytes(allocator, hdr.unique, -22, "");
            const name = payload[0..z];
            if (!manifest_mod.validateComponentName(name, false)) return try replyBytes(allocator, hdr.unique, -22, "");
            const target = trimCString(payload[z + 1 ..]);
            const dir_path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const child_path = try joinChild(allocator, dir_path, name);
            defer allocator.free(child_path);
            vfs.symlink(child_path, target) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const child_ino = try vfs.internInode(child_path);
            const attr = vfs.getattr(child_path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            const entry_out = FuseEntryOut{
                .nodeid = child_ino,
                .generation = vfs.instance_id,
                .entry_valid = 0,
                .attr_valid = 0,
                .entry_valid_nsec = 0,
                .attr_valid_nsec = 0,
                .attr = toFuseAttr(child_ino, attr, vfs.mutationClock(child_path)),
            };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&entry_out));
        },
        .unlink => {
            const dir_path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const name = trimCString(payload);
            if (!manifest_mod.validateComponentName(name, false)) return try replyBytes(allocator, hdr.unique, -22, "");
            const child_path = try joinChild(allocator, dir_path, name);
            defer allocator.free(child_path);
            vfs.unlink(child_path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            return try replyBytes(allocator, hdr.unique, 0, "");
        },
        .rmdir => {
            const dir_path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const name = trimCString(payload);
            if (!manifest_mod.validateComponentName(name, false)) return try replyBytes(allocator, hdr.unique, -22, "");
            const child_path = try joinChild(allocator, dir_path, name);
            defer allocator.free(child_path);
            vfs.rmdir(child_path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            return try replyBytes(allocator, hdr.unique, 0, "");
        },
        .rename, .rename2 => {
            const hdr_sz: usize = if (op == .rename2) @sizeOf(FuseRename2In) else @sizeOf(FuseRenameIn);
            if (payload.len < hdr_sz) return try replyBytes(allocator, hdr.unique, -22, "");
            const newdir: u64 = if (op == .rename2)
                std.mem.bytesToValue(FuseRename2In, payload[0..@sizeOf(FuseRename2In)]).newdir
            else
                std.mem.bytesToValue(FuseRenameIn, payload[0..@sizeOf(FuseRenameIn)]).newdir;
            const flags: u32 = if (op == .rename2)
                std.mem.bytesToValue(FuseRename2In, payload[0..@sizeOf(FuseRename2In)]).flags
            else
                0;
            const names = payload[hdr_sz..];
            const z = std.mem.indexOfScalar(u8, names, 0) orelse return try replyBytes(allocator, hdr.unique, -22, "");
            const old_name = names[0..z];
            const new_name = trimCString(names[z + 1 ..]);
            if (!manifest_mod.validateComponentName(old_name, false) or !manifest_mod.validateComponentName(new_name, false)) {
                return try replyBytes(allocator, hdr.unique, -22, "");
            }
            const old_dir = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const new_dir = vfs.pathForInode(newdir) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const old_path = try joinChild(allocator, old_dir, old_name);
            defer allocator.free(old_path);
            const new_path = try joinChild(allocator, new_dir, new_name);
            defer allocator.free(new_path);
            vfs.renameWithFlags(old_path, new_path, flags) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            return try replyBytes(allocator, hdr.unique, 0, "");
        },
        .readdir, .readdirplus => {
            const is_plus = op == .readdirplus;
            if (payload.len < @sizeOf(FuseReadIn)) return try replyBytes(allocator, hdr.unique, -22, "");
            const arg = std.mem.bytesToValue(FuseReadIn, payload[0..@sizeOf(FuseReadIn)]);
            const dir_path = vfs.pathForInode(hdr.nodeid) orelse return try replyBytes(allocator, hdr.unique, -2, "");
            const entries = vfs.readdir(allocator, dir_path) catch |e| return try replyBytes(allocator, hdr.unique, fsErrToErrno(e), "");
            defer {
                for (entries) |e| allocator.free(e.name);
                allocator.free(entries);
            }
            var buf: std.ArrayListUnmanaged(u8) = .empty;
            defer buf.deinit(allocator);
            const start: usize = @intCast(arg.offset);
            for (entries, 0..) |e, idx| {
                if (idx < start) continue;
                const child_path = try joinChild(allocator, dir_path, e.name);
                defer allocator.free(child_path);
                const child_ino = try vfs.internInode(child_path);
                const de = FuseDirent{
                    .ino = child_ino,
                    .off = @intCast(idx + 1),
                    .namelen = @intCast(e.name.len),
                    .type = switch (e.kind) {
                        .file => 8, // DT_REG
                        .dir => 4, // DT_DIR
                        .symlink => 10, // DT_LNK
                    },
                };
                if (is_plus) {
                    const rec_len = (@sizeOf(FuseDirentplus) + e.name.len + 7) & ~@as(usize, 7);
                    if (buf.items.len + rec_len > arg.size) break;
                    const attr = vfs.getattr(child_path) catch continue;
                    const dep = FuseDirentplus{
                        .entry_out = .{
                            .nodeid = child_ino,
                            .generation = vfs.instance_id,
                            .entry_valid = 0,
                            .attr_valid = 0,
                            .entry_valid_nsec = 0,
                            .attr_valid_nsec = 0,
                            .attr = toFuseAttr(child_ino, attr, vfs.mutationClock(child_path)),
                        },
                        .dirent = de,
                    };
                    try buf.appendSlice(allocator, std.mem.asBytes(&dep));
                    try buf.appendSlice(allocator, e.name);
                    const pad = rec_len - (@sizeOf(FuseDirentplus) + e.name.len);
                    for (0..pad) |_| try buf.append(allocator, 0);
                } else {
                    const rec_len = (@sizeOf(FuseDirent) + e.name.len + 7) & ~@as(usize, 7);
                    if (buf.items.len + rec_len > arg.size) break;
                    try buf.appendSlice(allocator, std.mem.asBytes(&de));
                    try buf.appendSlice(allocator, e.name);
                    const pad = rec_len - (@sizeOf(FuseDirent) + e.name.len);
                    for (0..pad) |_| try buf.append(allocator, 0);
                }
            }
            return try replyBytes(allocator, hdr.unique, 0, buf.items);
        },
        .statfs => {
            const st = FuseKstatfs{
                .blocks = 25_000_000,
                .bfree = 24_000_000,
                .bavail = 24_000_000,
                .files = 1_000_000,
                .ffree = 900_000,
                .bsize = 4096,
                .namelen = 255,
                .frsize = 4096,
                .padding = 0,
                .spare = @splat(0),
            };
            return try replyBytes(allocator, hdr.unique, 0, std.mem.asBytes(&st));
        },
        else => return try replyBytes(allocator, hdr.unique, -38, ""), // ENOSYS
    }
}

/// Mount directly where kernel capabilities permit it, otherwise delegate only
/// the mount operation to the distro fusermount3 helper. sfsd remains non-root.
pub const LinuxFuseMount = mount_helper.Mounted;
pub const LinuxFuseMountIdentity = mount_helper.MountIdentity;
pub fn visibleLinuxMountIdentity(allocator: std.mem.Allocator, mountpoint: []const u8) !?LinuxFuseMountIdentity {
    const id = try mount_helper.visibleMountId(allocator, mountpoint) orelse return null;
    return .{ .id = id };
}
pub fn openAndMountLinuxFuse(allocator: std.mem.Allocator, mountpoint: []const u8) !posix.fd_t {
    return (try openAndMountLinuxFuseTracked(allocator, mountpoint)).fd;
}
pub fn openAndMountLinuxFuseTracked(allocator: std.mem.Allocator, mountpoint: []const u8) !LinuxFuseMount {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    if (mountpoint.len == 0 or std.mem.indexOfScalar(u8, mountpoint, 0) != null) return error.InvalidMountpoint;
    const mp_z = try std.fmt.allocPrintSentinel(allocator, "{s}", .{mountpoint}, 0);
    defer allocator.free(mp_z);
    if (c.mkdir(mp_z.ptr, 0o755) != 0 and posix.errno(@as(c_int, -1)) != .EXIST) return error.FuseMountpointUnavailable;
    const canonical = try mount_helper.canonicalMountpoint(allocator, mp_z);
    defer allocator.free(canonical);
    if (try mount_helper.disconnected(allocator, canonical)) try unmountLinuxFuseChecked(allocator, canonical);
    if (try mount_helper.mountRecord(allocator, canonical)) |record| {
        defer allocator.free(record);
        if (mount_helper.isSfs(record)) return error.FuseMountpointAlreadyMounted;
    }
    var status: std.os.linux.Statx = undefined;
    if (c.statx(c.AT.FDCWD, canonical.ptr, c.AT.STATX_FORCE_SYNC, .{ .TYPE = true, .MODE = true, .SIZE = true }, &status) != 0) {
        if (posix.errno(@as(c_int, -1)) != .NOTCONN) return error.FuseMountpointUnavailable;
        // Only disconnected() above may authorize automatic recovery, after
        // matching the exact kernel mountpoint and fuse.sfs filesystem type.
        // ENOTCONN here can belong to a foreign mount; preserve it unchanged.
        return error.FuseForeignDisconnectedMountPreserved;
    }
    if (c.access(canonical.ptr, 3) != 0) return error.FuseMountpointNotWritable;

    const fd_raw = c.open("/dev/fuse", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, @as(c.mode_t, 0));
    if (fd_raw < 0) return error.OpenFuseFailed;
    const fd: posix.fd_t = @intCast(fd_raw);
    var direct_fd_open = true;
    errdefer if (direct_fd_open) {
        _ = c.close(fd);
    };

    const opts_z = try std.fmt.allocPrintSentinel(
        allocator,
        "fd={d},rootmode=40000,user_id={d},group_id={d},default_permissions",
        .{ fd, c.getuid(), c.getgid() },
        0,
    );
    defer allocator.free(opts_z);

    const MS_NOSUID: u32 = 2;
    const MS_NODEV: u32 = 4;
    const source = try mount_helper.sourceName(allocator);
    defer allocator.free(source);
    const source_z = try allocator.dupeSentinel(u8, source, 0);
    defer allocator.free(source_z);
    const rc = std.os.linux.mount(source_z, canonical.ptr, "fuse.sfs", MS_NOSUID | MS_NODEV, @intFromPtr(opts_z.ptr));
    if (@as(isize, @bitCast(rc)) < 0) {
        const kernel_errno = -@as(isize, @bitCast(rc));
        if (kernel_errno == @backingInt(std.os.linux.E.PERM) or kernel_errno == @backingInt(std.os.linux.E.ACCES)) {
            _ = c.close(fd);
            direct_fd_open = false;
            return mount_helper.mountTracked(allocator, canonical);
        }
        return error.MountFailed;
    }
    errdefer mount_helper.cleanupCreatedMount(allocator, canonical, source) catch {};
    const record = try mount_helper.mountRecord(allocator, canonical) orelse return error.FuseMountVerificationFailed;
    defer allocator.free(record);
    const separator = std.mem.indexOf(u8, record, " - fuse.sfs ") orelse return error.FuseMountVerificationFailed;
    var source_fields = std.mem.splitScalar(u8, record[separator + " - fuse.sfs ".len ..], ' ');
    if (!std.mem.eql(u8, source_fields.next() orelse "", source)) return error.FuseMountVerificationFailed;
    return .{ .fd = fd, .identity = try mount_helper.recordIdentity(record) };
}

/// Checked lifecycle boundary. Legacy unmount's void signature is preserved
/// below; callers that need a completion receipt must use this operation.
pub fn unmountLinuxFuseChecked(allocator: std.mem.Allocator, mountpoint: []const u8) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    const raw = try allocator.dupeSentinel(u8, mountpoint, 0);
    defer allocator.free(raw);
    const canonical = try mount_helper.canonicalMountpoint(allocator, raw);
    defer allocator.free(canonical);
    const previous = try mount_helper.mountRecord(allocator, canonical) orelse return;
    defer allocator.free(previous);
    if (!mount_helper.isSfs(previous)) return;
    return unmountLinuxFuseIdentityChecked(allocator, canonical, try mount_helper.recordIdentity(previous));
}
pub fn unmountLinuxFuseIdentityChecked(allocator: std.mem.Allocator, mountpoint: []const u8, identity: LinuxFuseMountIdentity) !void {
    if (builtin.os.tag != .linux) return error.UnsupportedPlatform;
    const raw = try allocator.dupeSentinel(u8, mountpoint, 0);
    defer allocator.free(raw);
    const canonical = try mount_helper.canonicalMountpoint(allocator, raw);
    defer allocator.free(canonical);
    if (!try mount_helper.identityVisible(allocator, canonical, identity)) return;
    // Resolve once to a pinned mount. If another actor detaches SFS between
    // observation and umount, /proc/self/fd still names SFS, never the volume
    // newly exposed at the original path.
    const target = c.open(canonical, .{ .PATH = true, .CLOEXEC = true }, @as(c.mode_t, 0));
    if (target < 0) return error.FuseMountIdentityUnavailable;
    defer _ = c.close(target);
    if (try mount_helper.fdMountId(target) != identity.id or !try mount_helper.identityVisible(allocator, canonical, identity)) {
        _ = try mount_helper.identityVisible(allocator, canonical, identity);
        return;
    }
    const pinned = try std.fmt.allocPrintSentinel(allocator, "/proc/self/fd/{d}", .{target}, 0);
    defer allocator.free(pinned);
    const result = std.os.linux.umount2(pinned.ptr, 2);
    if (@as(isize, @bitCast(result)) < 0 and try mount_helper.identityPresent(allocator, identity)) try mount_helper.unmountIdentityChecked(allocator, canonical, identity);
    if (try mount_helper.identityPresent(allocator, identity)) return error.FuseUnmountFailed;
}

pub fn unmountLinuxFuse(allocator: std.mem.Allocator, mountpoint: []const u8) void {
    if (builtin.os.tag != .linux) return;
    unmountLinuxFuseChecked(allocator, mountpoint) catch |err| {
        const line = std.fmt.allocPrint(allocator, "sfs unmount failed: {s}\n", .{@errorName(err)}) catch return;
        defer allocator.free(line);
        _ = c.write(2, line.ptr, line.len);
    };
}

/// Linux runtime loop reading raw FUSE packets from an already-mounted `/dev/fuse` fd.
pub fn serveDevFuseFd(
    allocator: std.mem.Allocator,
    vfs: *vfs_mod.Vfs,
    fuse_fd: posix.fd_t,
    lock_ctx: *anyopaque,
    lockFn: *const fn (*anyopaque) void,
    unlockFn: *const fn (*anyopaque) void,
    shutdown_flag: *std.atomic.Value(bool),
) void {
    if (builtin.os.tag != .linux) return;
    var buf: [256 * 1024]u8 = undefined;
    while (!shutdown_flag.load(.acquire)) {
        // A process-directed shutdown signal may run on the control thread.
        // Bound the idle wait so the serving thread still observes shutdown.
        var pollfds = [_]c.pollfd{.{ .fd = fuse_fd, .events = c.POLL.IN, .revents = 0 }};
        const available = c.poll(&pollfds, 1, 250);
        if (available == 0) continue;
        if (available < 0) {
            if (posix.errno(available) == .INTR) continue;
            break;
        }
        if (shutdown_flag.load(.acquire)) break;
        const n = c.read(fuse_fd, &buf, buf.len);
        if (n < 0) {
            const err = posix.errno(n);
            if (err == .INTR or err == .AGAIN or err == .NOENT) continue;
            break;
        }
        if (n == 0) break;
        const pkt = buf[0..@intCast(n)];
        lockFn(lock_ctx);
        const dispatch_res = dispatchFusePacket(allocator, vfs, pkt);
        unlockFn(lock_ctx);

        if (dispatch_res) |maybe_reply| {
            if (maybe_reply) |reply| {
                defer allocator.free(reply);
                _ = c.write(fuse_fd, reply.ptr, reply.len);
            }
        } else |_| {
            // Never strand a reply-bearing kernel FUSE request on internal error!
            if (pkt.len >= @sizeOf(FuseInHeader)) {
                const hdr = std.mem.bytesToValue(FuseInHeader, pkt[0..@sizeOf(FuseInHeader)]);
                const op: Opcode = @fromBackingInt(@intCast(hdr.opcode));
                if (op != .forget and op != .batch_forget) {
                    const err_hdr = FuseOutHeader{ .len = @sizeOf(FuseOutHeader), .err = -5, .unique = hdr.unique };
                    _ = c.write(fuse_fd, std.mem.asBytes(&err_hdr).ptr, @sizeOf(FuseOutHeader));
                }
            }
        }
    }
}

test "Linux FUSE kernel ABI dispatch (FUSE_INIT -> LOOKUP -> READ -> CREATE -> WRITE -> READ)" {
    const alloc = std.testing.allocator;
    const Dummy = struct {
        fn readBlob(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return a.dupe(u8, "fuse-hello");
        }
        fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            const sha = overlay_mod.computeSha256("fuse-hello");
            const entries = [_]manifest_mod.Entry{
                .{ .kind = .file, .mode = 0o100644, .size = 10, .sha256 = sha, .path = "f.txt", .target = "" },
            };
            const enc = manifest_mod.encode(a, &entries) catch return error.OutOfMemory;
            defer a.free(enc);
            return .{
                .manifest = manifest_mod.Manifest.decode(a, enc) catch return error.OutOfMemory,
                .base_commit_id = a.dupe(u8, "abc") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var d: u8 = 0;
    var vfs = try vfs_mod.Vfs.init(
        alloc,
        .{ .ctx = &d, .readFn = Dummy.readBlob },
        .{ .ctx = &d, .loadRepoFn = Dummy.loadRepo, .loadStoreFn = Dummy.loadStore },
    );
    defer vfs.deinit();

    // FUSE_INIT
    const init_hdr = FuseInHeader{ .len = @sizeOf(FuseInHeader), .opcode = @backingInt(Opcode.init), .unique = 1, .nodeid = 0, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
    const init_rep = (try dispatchFusePacket(alloc, &vfs, std.mem.asBytes(&init_hdr))).?;
    defer alloc.free(init_rep);
    const out_hdr = std.mem.bytesToValue(FuseOutHeader, init_rep[0..@sizeOf(FuseOutHeader)]);
    try std.testing.expectEqual(@as(i32, 0), out_hdr.err);

    // LOOKUP "org" -> "repo" -> "f.txt"
    const ino_org = blk: {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const h = FuseInHeader{ .len = @sizeOf(FuseInHeader) + 4, .opcode = @backingInt(Opcode.lookup), .unique = 2, .nodeid = 1, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, "org\x00");
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        const entry = std.mem.bytesToValue(FuseEntryOut, rep[@sizeOf(FuseOutHeader)..][0..@sizeOf(FuseEntryOut)]);
        break :blk entry.nodeid;
    };
    const ino_repo = blk: {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const h = FuseInHeader{ .len = @sizeOf(FuseInHeader) + 5, .opcode = @backingInt(Opcode.lookup), .unique = 3, .nodeid = ino_org, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, "repo\x00");
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        const entry = std.mem.bytesToValue(FuseEntryOut, rep[@sizeOf(FuseOutHeader)..][0..@sizeOf(FuseEntryOut)]);
        break :blk entry.nodeid;
    };
    const ino_file = blk: {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const h = FuseInHeader{ .len = @sizeOf(FuseInHeader) + 6, .opcode = @backingInt(Opcode.lookup), .unique = 4, .nodeid = ino_repo, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, "f.txt\x00");
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        const entry = std.mem.bytesToValue(FuseEntryOut, rep[@sizeOf(FuseOutHeader)..][0..@sizeOf(FuseEntryOut)]);
        break :blk entry.nodeid;
    };

    // READ f.txt
    var rreq: std.ArrayListUnmanaged(u8) = .empty;
    defer rreq.deinit(alloc);
    const rh = FuseInHeader{ .len = @sizeOf(FuseInHeader) + @sizeOf(FuseReadIn), .opcode = @backingInt(Opcode.read), .unique = 5, .nodeid = ino_file, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
    const rarg = FuseReadIn{ .fh = ino_file, .offset = 0, .size = 64, .read_flags = 0, .lock_owner = 0, .flags = 0, .padding = 0 };
    try rreq.appendSlice(alloc, std.mem.asBytes(&rh));
    try rreq.appendSlice(alloc, std.mem.asBytes(&rarg));
    const rrep = (try dispatchFusePacket(alloc, &vfs, rreq.items)).?;
    defer alloc.free(rrep);
    try std.testing.expectEqualStrings("fuse-hello", rrep[@sizeOf(FuseOutHeader)..]);

    // Neon audit fixes: FUSE_CREATE O_EXCL returns -EEXIST, without O_TRUNC preserves content, slash rejected!
    {
        var creq: std.ArrayListUnmanaged(u8) = .empty;
        defer creq.deinit(alloc);
        const ch = FuseInHeader{ .len = @sizeOf(FuseInHeader) + @sizeOf(FuseCreateIn) + 6, .opcode = @backingInt(Opcode.create), .unique = 6, .nodeid = ino_repo, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        const carg = FuseCreateIn{ .flags = 0o200, .mode = 0o644, .umask = 0, .padding = 0 }; // O_EXCL
        try creq.appendSlice(alloc, std.mem.asBytes(&ch));
        try creq.appendSlice(alloc, std.mem.asBytes(&carg));
        try creq.appendSlice(alloc, "f.txt\x00");
        const crep = (try dispatchFusePacket(alloc, &vfs, creq.items)).?;
        defer alloc.free(crep);
        const coh = std.mem.bytesToValue(FuseOutHeader, crep[0..@sizeOf(FuseOutHeader)]);
        try std.testing.expectEqual(@as(i32, -17), coh.err); // -EEXIST
    }
    {
        // FUSE_CREATE without O_EXCL or O_TRUNC on existing file MUST NOT wipe contents!
        var creq: std.ArrayListUnmanaged(u8) = .empty;
        defer creq.deinit(alloc);
        const ch = FuseInHeader{ .len = @sizeOf(FuseInHeader) + @sizeOf(FuseCreateIn) + 6, .opcode = @backingInt(Opcode.create), .unique = 7, .nodeid = ino_repo, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        const carg = FuseCreateIn{ .flags = 0, .mode = 0o644, .umask = 0, .padding = 0 };
        try creq.appendSlice(alloc, std.mem.asBytes(&ch));
        try creq.appendSlice(alloc, std.mem.asBytes(&carg));
        try creq.appendSlice(alloc, "f.txt\x00");
        const crep = (try dispatchFusePacket(alloc, &vfs, creq.items)).?;
        defer alloc.free(crep);
        const coh = std.mem.bytesToValue(FuseOutHeader, crep[0..@sizeOf(FuseOutHeader)]);
        try std.testing.expectEqual(@as(i32, 0), coh.err);
        const still = try vfs.readFile(alloc, "org/repo/f.txt");
        defer alloc.free(still);
        try std.testing.expectEqualStrings("fuse-hello", still);
    }
    {
        // FUSE_LOOKUP with slash in name rejected with -EINVAL (-22)
        var lreq: std.ArrayListUnmanaged(u8) = .empty;
        defer lreq.deinit(alloc);
        const lh = FuseInHeader{ .len = @sizeOf(FuseInHeader) + 6, .opcode = @backingInt(Opcode.lookup), .unique = 8, .nodeid = 1, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try lreq.appendSlice(alloc, std.mem.asBytes(&lh));
        try lreq.appendSlice(alloc, "a/b\x00");
        const lrep = (try dispatchFusePacket(alloc, &vfs, lreq.items)).?;
        defer alloc.free(lrep);
        const loh = std.mem.bytesToValue(FuseOutHeader, lrep[0..@sizeOf(FuseOutHeader)]);
        try std.testing.expectEqual(@as(i32, -22), loh.err);
    }
}

test "Linux FUSE security & POSIX boundaries (OPEN/OPENDIR kind+RO checks, RENAME2 flags/EXDEV, FSYNC fail-closed, traversal)" {
    const alloc = std.testing.allocator;
    const Dummy = struct {
        fn readBlob(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return a.dupe(u8, "body-1");
        }
        fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, repo: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            const sha = overlay_mod.computeSha256("body-1");
            const entries = [_]manifest_mod.Entry{
                .{ .kind = .file, .mode = 0o100644, .size = 6, .sha256 = sha, .path = "a.txt", .target = "" },
            };
            const enc = manifest_mod.encode(a, &entries) catch return error.OutOfMemory;
            defer a.free(enc);
            return .{
                .manifest = manifest_mod.Manifest.decode(a, enc) catch return error.OutOfMemory,
                .base_commit_id = a.dupe(u8, "c1") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = !std.mem.eql(u8, repo, "ro"),
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var d: u8 = 0;
    var vfs = try vfs_mod.Vfs.init(
        alloc,
        .{ .ctx = &d, .readFn = Dummy.readBlob },
        .{ .ctx = &d, .loadRepoFn = Dummy.loadRepo, .loadStoreFn = Dummy.loadStore },
    );
    defer vfs.deinit();

    // Mount writable repo `org/rw` and read-only repo `org/ro`
    _ = try vfs.ensureRepoMounted("org", "rw");
    _ = try vfs.ensureRepoMounted("org", "ro");
    try vfs.createFile("org/rw/b.txt", 0o644, "body-2");

    const ino_rw = try vfs.internInode("org/rw");
    const ino_ro = try vfs.internInode("org/ro");
    const ino_rw_a = try vfs.internInode("org/rw/a.txt");
    const ino_ro_a = try vfs.internInode("org/ro/a.txt");

    // 1. FUSE_OPEN on directory -> -EISDIR (-21); FUSE_OPENDIR on regular file -> -ENOTDIR (-20)
    {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const h = FuseInHeader{ .len = @sizeOf(FuseInHeader) + 4, .opcode = @backingInt(Opcode.open), .unique = 10, .nodeid = ino_rw, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        const flags: u32 = 0; // O_RDONLY
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, std.mem.asBytes(&flags));
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, -21), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }
    {
        const h = FuseInHeader{ .len = @sizeOf(FuseInHeader), .opcode = @backingInt(Opcode.opendir), .unique = 11, .nodeid = ino_rw_a, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        const rep = (try dispatchFusePacket(alloc, &vfs, std.mem.asBytes(&h))).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, -20), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }

    // 2. FUSE_OPEN on read-only repo: O_RDONLY succeeds (0), O_WRONLY (1) & O_TRUNC (0o1000) fail with -EACCES (-13)
    for ([_]struct { flags: u32, expect: i32 }{
        .{ .flags = 0, .expect = 0 },
        .{ .flags = 1, .expect = -13 },
        .{ .flags = 2, .expect = -13 },
        .{ .flags = 0o1000, .expect = -13 },
    }) |tc| {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const h = FuseInHeader{ .len = @sizeOf(FuseInHeader) + 4, .opcode = @backingInt(Opcode.open), .unique = 12, .nodeid = ino_ro_a, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, std.mem.asBytes(&tc.flags));
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(tc.expect, std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }

    // 3. FUSE_RENAME2: RENAME_NOREPLACE -> -EEXIST (-17), cross-repo -> -EXDEV (-18), RENAME_EXCHANGE swaps contents
    {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const r2 = FuseRename2In{ .newdir = ino_rw, .flags = overlay_mod.RENAME_NOREPLACE, .padding = 0 };
        const names = "a.txt\x00b.txt\x00";
        const h = FuseInHeader{ .len = @intCast(@sizeOf(FuseInHeader) + @sizeOf(FuseRename2In) + names.len), .opcode = @backingInt(Opcode.rename2), .unique = 13, .nodeid = ino_rw, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, std.mem.asBytes(&r2));
        try req.appendSlice(alloc, names);
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, -17), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }
    {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const r2 = FuseRename2In{ .newdir = ino_ro, .flags = 0, .padding = 0 };
        const names = "a.txt\x00moved.txt\x00";
        const h = FuseInHeader{ .len = @intCast(@sizeOf(FuseInHeader) + @sizeOf(FuseRename2In) + names.len), .opcode = @backingInt(Opcode.rename2), .unique = 14, .nodeid = ino_rw, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, std.mem.asBytes(&r2));
        try req.appendSlice(alloc, names);
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, -18), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }
    {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const r2 = FuseRename2In{ .newdir = ino_rw, .flags = overlay_mod.RENAME_EXCHANGE, .padding = 0 };
        const names = "a.txt\x00b.txt\x00";
        const h = FuseInHeader{ .len = @intCast(@sizeOf(FuseInHeader) + @sizeOf(FuseRename2In) + names.len), .opcode = @backingInt(Opcode.rename2), .unique = 15, .nodeid = ino_rw, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&h));
        try req.appendSlice(alloc, std.mem.asBytes(&r2));
        try req.appendSlice(alloc, names);
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, 0), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
        const new_a = try vfs.readFile(alloc, "org/rw/a.txt");
        defer alloc.free(new_a);
        const new_b = try vfs.readFile(alloc, "org/rw/b.txt");
        defer alloc.free(new_b);
        try std.testing.expectEqualStrings("body-2", new_a);
        try std.testing.expectEqualStrings("body-1", new_b);
    }

    // 4. FUSE_FSYNC fails closed (-EIO = -5) when no WAL hook is configured
    {
        const h = FuseInHeader{ .len = @sizeOf(FuseInHeader), .opcode = @backingInt(Opcode.fsync), .unique = 16, .nodeid = ino_ro_a, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        const rep = (try dispatchFusePacket(alloc, &vfs, std.mem.asBytes(&h))).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, -5), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }

    // 5. FUSE_MKDIR / FUSE_UNLINK reject `..` traversal component with -EINVAL (-22)
    {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const mh = FuseInHeader{ .len = @sizeOf(FuseInHeader) + @sizeOf(FuseMkdirIn) + 3, .opcode = @backingInt(Opcode.mkdir), .unique = 17, .nodeid = ino_rw, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        const marg = FuseMkdirIn{ .mode = 0o755, .umask = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&mh));
        try req.appendSlice(alloc, std.mem.asBytes(&marg));
        try req.appendSlice(alloc, "..\x00");
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, -22), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }
    {
        var req: std.ArrayListUnmanaged(u8) = .empty;
        defer req.deinit(alloc);
        const uh = FuseInHeader{ .len = @sizeOf(FuseInHeader) + 3, .opcode = @backingInt(Opcode.unlink), .unique = 18, .nodeid = ino_rw, .uid = 0, .gid = 0, .pid = 1, .padding = 0 };
        try req.appendSlice(alloc, std.mem.asBytes(&uh));
        try req.appendSlice(alloc, "..\x00");
        const rep = (try dispatchFusePacket(alloc, &vfs, req.items)).?;
        defer alloc.free(rep);
        try std.testing.expectEqual(@as(i32, -22), std.mem.bytesToValue(FuseOutHeader, rep[0..@sizeOf(FuseOutHeader)]).err);
    }
}

test {
    _ = mount_helper;
}
