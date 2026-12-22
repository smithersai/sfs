//! Pure Zig RFC 1813 NFSv3 + MOUNTv3 TCP Server (localhost macOS & Linux mount).
//!
//! Zero kernel extensions (`macFUSE` not required): macOS mounts this daemon natively via
//! `mount_nfs -o nolocks,vers=3,tcp,port=<nfsPort>,mountport=<nfsPort> 127.0.0.1:<nfsExport> <mountpoint>`,
//! with both values from the daemon's ready line.
//!
//! Handles both MOUNT (program 100005 v3) and NFS (program 100003 v3) on one TCP socket.

const std = @import("std");
const c = std.c;
const posix = std.posix;
const core = @import("sfs_core");

const vfs_mod = core.vfs;
const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

pub const PROG_NFS: u32 = 100003;
pub const PROG_MOUNT: u32 = 100005;

// NFSv3 status codes (RFC 1813)
const NFS3_OK: u32 = 0;
const NFS3ERR_NOENT: u32 = 2;
const NFS3ERR_IO: u32 = 5;
const NFS3ERR_ACCES: u32 = 13;
const NFS3ERR_EXIST: u32 = 17;
const NFS3ERR_XDEV: u32 = 18;
const NFS3ERR_NOTDIR: u32 = 20;
const NFS3ERR_ISDIR: u32 = 21;
const NFS3ERR_INVAL: u32 = 22;
const NFS3ERR_FBIG: u32 = 27;
const NFS3ERR_NOTEMPTY: u32 = 66;
const NFS3ERR_STALE: u32 = 70;
const NFS3ERR_NOT_SYNC: u32 = 10002;
const NFS3ERR_BAD_COOKIE: u32 = 10003;
const NFS3ERR_NOTSUPP: u32 = 10004;
const NFS3ERR_TOOSMALL: u32 = 10006;

// NFSv3 file types
const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
const NF3LNK: u32 = 5;

/// "/" and 128 random bits in hex. AUTH_SYS lets any local user claim to be the owner, so knowing
/// this path is what separates the owner from everyone else. After a mount it is no secret:
/// `mount` prints it to every user of the machine.
pub const ExportPath = [33]u8;

pub fn randomExportPath(io: std.Io) std.Io.RandomSecureError!ExportPath {
    var secret: [16]u8 = undefined;
    try io.randomSecure(&secret);
    return "/".* ++ std.fmt.bytesToHex(secret, .lower);
}

fn errToNfs3(err: overlay_mod.FsError) u32 {
    return switch (err) {
        error.NotFound => NFS3ERR_NOENT,
        error.AlreadyExists => NFS3ERR_EXIST,
        error.CrossDevice => NFS3ERR_XDEV,
        error.NotDir => NFS3ERR_NOTDIR,
        error.IsDir => NFS3ERR_ISDIR,
        error.DirNotEmpty => NFS3ERR_NOTEMPTY,
        error.AccessDenied => NFS3ERR_ACCES,
        error.InvalidPath, error.InvalidArgument => NFS3ERR_INVAL,
        error.FileTooBig => NFS3ERR_FBIG,
        error.BlobUnavailable, error.CorruptData, error.OutOfMemory => NFS3ERR_IO,
    };
}

pub const XdrReader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn readU32(self: *XdrReader) error{Truncated}!u32 {
        if (self.buf.len - self.pos < 4) return error.Truncated;
        const v = std.mem.readInt(u32, self.buf[self.pos..][0..4], .big);
        self.pos += 4;
        return v;
    }

    pub fn readU64(self: *XdrReader) error{Truncated}!u64 {
        if (self.buf.len - self.pos < 8) return error.Truncated;
        const v = std.mem.readInt(u64, self.buf[self.pos..][0..8], .big);
        self.pos += 8;
        return v;
    }

    pub fn readOpaque(self: *XdrReader) error{Truncated}![]const u8 {
        const len: usize = try self.readU32();
        const pad_add = @addWithOverflow(len, @as(usize, 3));
        if (pad_add[1] != 0) return error.Truncated;
        const padded = pad_add[0] & ~@as(usize, 3);
        if (padded > self.buf.len - self.pos) return error.Truncated;
        const slice = self.buf[self.pos .. self.pos + len];
        self.pos += padded;
        return slice;
    }

    pub fn readFhInoFor(self: *XdrReader, key: u64) error{ Truncated, BadFh }!u64 {
        const fh = try self.readOpaque();
        if (fh.len == 16) {
            const inst = std.mem.readInt(u64, fh[0..8], .big);
            if (inst != key) return error.BadFh;
            return std.mem.readInt(u64, fh[8..16], .big);
        }
        return error.BadFh;
    }

    pub fn readFhIno(self: *XdrReader) error{ Truncated, BadFh }!u64 {
        const fh = try self.readOpaque();
        if (fh.len == 16) return std.mem.readInt(u64, fh[8..16], .big);
        if (fh.len == 8) return std.mem.readInt(u64, fh[0..8], .big);
        return error.BadFh;
    }

    pub fn skipAuth(self: *XdrReader) error{Truncated}!void {
        _ = try self.readU32(); // flavor
        _ = try self.readOpaque(); // body
    }
};

pub const XdrWriter = struct {
    allocator: std.mem.Allocator,
    buf: std.ArrayListUnmanaged(u8) = .empty,

    pub fn deinit(self: *XdrWriter) void {
        self.buf.deinit(self.allocator);
    }

    pub fn writeU32(self: *XdrWriter, v: u32) !void {
        var tmp: [4]u8 = undefined;
        std.mem.writeInt(u32, &tmp, v, .big);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub fn writeU64(self: *XdrWriter, v: u64) !void {
        var tmp: [8]u8 = undefined;
        std.mem.writeInt(u64, &tmp, v, .big);
        try self.buf.appendSlice(self.allocator, &tmp);
    }

    pub fn writeOpaque(self: *XdrWriter, data: []const u8) !void {
        try self.writeU32(@intCast(data.len));
        try self.buf.appendSlice(self.allocator, data);
        const pad = (4 - (data.len % 4)) % 4;
        for (0..pad) |_| try self.buf.append(self.allocator, 0);
    }

    pub fn writeFhInoFor(self: *XdrWriter, key: u64, ino: u64) !void {
        var fh: [16]u8 = undefined;
        std.mem.writeInt(u64, fh[0..8], key, .big);
        std.mem.writeInt(u64, fh[8..16], ino, .big);
        try self.writeOpaque(&fh);
    }

    pub fn writeFhIno(self: *XdrWriter, ino: u64) !void {
        try self.writeFhInoFor(1, ino);
    }

    pub fn writeFattr3(self: *XdrWriter, ino: u64, attr: overlay_mod.Attr, mtime_clock: u64) !void {
        const ftype: u32 = switch (attr.kind) {
            .file => NF3REG,
            .dir => NF3DIR,
            .symlink => NF3LNK,
        };
        const uid: u32 = @intCast(c.getuid());
        const gid: u32 = @intCast(c.getgid());
        const ts: u32 = @intCast(1_760_000_000 + (mtime_clock & 0x0fff_ffff));
        try self.writeU32(ftype); // type
        try self.writeU32(attr.mode & 0o7777); // mode
        try self.writeU32(if (attr.kind == .dir) 2 else 1); // nlink
        try self.writeU32(uid); // uid
        try self.writeU32(gid); // gid
        try self.writeU64(attr.size); // size
        try self.writeU64(attr.size); // used
        try self.writeU32(0); // rdev.specdata1
        try self.writeU32(0); // rdev.specdata2
        try self.writeU64(0x5f51); // fsid
        try self.writeU64(ino); // fileid
        for (0..3) |_| {
            try self.writeU32(ts);
            try self.writeU32(0);
        }
    }

    pub fn writePostOpAttr(self: *XdrWriter, ino: u64, attr: ?overlay_mod.Attr) !void {
        return self.writePostOpAttrClock(ino, attr, 1);
    }

    pub fn writePostOpAttrClock(self: *XdrWriter, ino: u64, attr: ?overlay_mod.Attr, clock: u64) !void {
        if (attr) |a| {
            try self.writeU32(1);
            try self.writeFattr3(ino, a, clock);
        } else {
            try self.writeU32(0);
        }
    }

    pub fn writeWccDataClock(self: *XdrWriter, ino: u64, after: ?overlay_mod.Attr, clock: u64) !void {
        try self.writeU32(0); // pre_op_attr absent
        try self.writePostOpAttrClock(ino, after, clock);
    }

    pub fn writeWccData(self: *XdrWriter, ino: u64, after: ?overlay_mod.Attr) !void {
        try self.writeWccDataClock(ino, after, 1);
    }
};

fn joinChildPath(allocator: std.mem.Allocator, parent: []const u8, name: []const u8) ![]u8 {
    if (parent.len == 0) return allocator.dupe(u8, name);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ parent, name });
}

fn writeRpcReplyHeader(w: *XdrWriter, xid: u32, accept_stat: u32) !void {
    try w.writeU32(xid);
    try w.writeU32(1); // REPLY
    try w.writeU32(0); // MSG_ACCEPTED
    try w.writeU32(0); // AUTH_NONE
    try w.writeU32(0); // verifier len 0
    try w.writeU32(accept_stat); // 0 = SUCCESS
}

fn writeRpcAuthDenied(w: *XdrWriter, xid: u32) !void {
    try w.writeU32(xid);
    try w.writeU32(1); // REPLY
    try w.writeU32(1); // MSG_DENIED
    try w.writeU32(1); // AUTH_ERROR
    try w.writeU32(2); // AUTH_REJECTEDCRED
}

/// Parse RPC credential; returns caller UID when AUTH_SYS (flavor 1), else null.
fn readAuthCredUid(r: *XdrReader) !?u32 {
    const flavor = try r.readU32();
    const body = try r.readOpaque();
    if (flavor == 1) {
        // AUTH_SYS: stamp(u32) + machinename(opaque) + uid(u32) + gid(u32) + gids[]
        var cr = XdrReader{ .buf = body };
        _ = cr.readU32() catch return null;
        _ = cr.readOpaque() catch return null;
        const uid = cr.readU32() catch return null;
        return uid;
    }
    return null;
}

/// Pure RPC dispatcher: decodes one Sun RPC call packet, executes against `vfs`,
/// and returns the encoded Sun RPC reply body (without the 4-byte TCP record-mark).
pub fn dispatchRpcCall(allocator: std.mem.Allocator, vfs: *vfs_mod.Vfs, export_path: *const ExportPath, call_bytes: []const u8) ![]u8 {
    var r = XdrReader{ .buf = call_bytes };
    const xid = try r.readU32();
    const msg_type = try r.readU32();
    if (msg_type != 0) return error.InvalidRpc;
    _ = try r.readU32(); // rpcvers (2)
    const prog = try r.readU32();
    const vers = try r.readU32();
    const proc = try r.readU32();
    const cred_uid = try readAuthCredUid(&r);
    try r.skipAuth(); // verf

    var w = XdrWriter{ .allocator = allocator };
    errdefer w.deinit();

    // Only the owner may call, NULL pings aside. MOUNT also takes root, because macOS sends MNT
    // with the credential of whoever ran `mount_nfs`. MNT hands out a handle; it reads no file.
    if (vfs.expected_uid) |owner| {
        const allowed = if (cred_uid) |uid| uid == owner or (uid == 0 and prog == PROG_MOUNT) else false;
        if (proc != 0 and !allowed) {
            try writeRpcAuthDenied(&w, xid);
            return w.buf.toOwnedSlice(allocator);
        }
    }

    try writeRpcReplyHeader(&w, xid, 0);

    if (prog == PROG_MOUNT and vers == 3) {
        try handleMount3(vfs, export_path, proc, &r, &w);
        return w.buf.toOwnedSlice(allocator);
    }

    if (prog == PROG_NFS and vers == 3) {
        try handleNfs3(allocator, vfs, proc, &r, &w);
        return w.buf.toOwnedSlice(allocator);
    }

    // Program unavailable
    w.buf.clearRetainingCapacity();
    try writeRpcReplyHeader(&w, xid, 1); // PROG_UNAVAIL
    return w.buf.toOwnedSlice(allocator);
}

fn handleMount3(vfs: *vfs_mod.Vfs, export_path: *const ExportPath, proc: u32, r: *XdrReader, w: *XdrWriter) !void {
    switch (proc) {
        0 => {}, // MOUNTPROC3_NULL
        1 => {
            // MOUNTPROC3_MNT: this run's export path, or "<export path>/.views/<viewId>".
            const dirpath = try r.readOpaque();
            if (dirpath.len < export_path.len or
                !std.crypto.timing_safe.eql(ExportPath, dirpath[0..export_path.len].*, export_path.*))
            {
                try w.writeU32(NFS3ERR_NOENT);
                return;
            }
            const below = dirpath[export_path.len..];
            const views = "/.views/";
            if (below.len > 0) {
                const known = std.mem.startsWith(u8, below, views) and
                    manifest_mod.isSafeIdentifier(below[views.len..]) and vfs.getView(below[views.len..]) != null;
                if (!known) {
                    try w.writeU32(NFS3ERR_NOENT);
                    return;
                }
            }
            const ino = vfs.internInode(if (below.len > 0) below[1..] else "") catch {
                try w.writeU32(NFS3ERR_IO);
                return;
            };
            try w.writeU32(0); // MNT3_OK
            try w.writeFhInoFor(vfs.handle_key, ino);
            try w.writeU32(2); // 2 auth flavors: AUTH_SYS + AUTH_NONE
            try w.writeU32(1); // AUTH_SYS
            try w.writeU32(0); // AUTH_NONE
        },
        3, 4 => {}, // UMNT / UMNTALL
        5 => try w.writeU32(0), // EXPORT: an empty list. Naming the path here would publish it.
        else => {},
    }
}

fn handleNfs3(allocator: std.mem.Allocator, vfs: *vfs_mod.Vfs, proc: u32, r: *XdrReader, w: *XdrWriter) !void {
    switch (proc) {
        0 => {}, // NFSPROC3_NULL
        1 => {
            // GETATTR
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                return;
            };
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                return;
            };
            const attr = vfs.getattr(path) catch |err| {
                try w.writeU32(errToNfs3(err));
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writeFattr3(ino, attr, vfs.mutationClock(path));
        },
        2 => {
            // SETATTR
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            // Parse sattr3: mode, uid, gid, size, atime, mtime
            var set_mode: ?u32 = null;
            var set_size: ?u64 = null;
            if ((try r.readU32()) == 1) set_mode = try r.readU32();
            if ((try r.readU32()) == 1) _ = try r.readU32(); // uid
            if ((try r.readU32()) == 1) _ = try r.readU32(); // gid
            if ((try r.readU32()) == 1) set_size = try r.readU64();
            const atime_how = try r.readU32();
            if (atime_how == 2) {
                _ = try r.readU32();
                _ = try r.readU32();
            }
            const mtime_how = try r.readU32();
            if (mtime_how == 2) {
                _ = try r.readU32();
                _ = try r.readU32();
            }
            if ((try r.readU32()) == 1) {
                // guard.check == true: verify ctime matches current clock before mutating!
                const guard_sec = try r.readU32();
                _ = try r.readU32(); // guard_nsec
                const cur_ts: u32 = @intCast(1_760_000_000 + (vfs.mutationClock(path) & 0x0fff_ffff));
                if (guard_sec != cur_ts) {
                    try w.writeU32(NFS3ERR_NOT_SYNC);
                    try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                    return;
                }
            }

            if (set_size) |sz| {
                vfs.truncate(path, sz) catch |err| {
                    try w.writeU32(errToNfs3(err));
                    try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                    return;
                };
            }
            if (set_mode) |m| {
                vfs.chmod(path, m) catch |err| {
                    try w.writeU32(errToNfs3(err));
                    try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                    return;
                };
            }
            if (set_size != null or set_mode != null) {
                vfs.syncPathDurably(path) catch |err| {
                    try w.writeU32(errToNfs3(err));
                    try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                    return;
                };
            }
            try w.writeU32(NFS3_OK);
            try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
        },
        3 => {
            // LOOKUP
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const name = try r.readOpaque();
            const dir_path = vfs.pathForInode(dir_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const dir_attr = vfs.getattr(dir_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writePostOpAttr(dir_ino, null);
                return;
            };
            if (dir_attr.kind != .dir) {
                try w.writeU32(NFS3ERR_NOTDIR);
                try w.writePostOpAttrClock(dir_ino, dir_attr, vfs.mutationClock(dir_path));
                return;
            }
            if (!manifest_mod.validateComponentName(name, true)) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writePostOpAttrClock(dir_ino, dir_attr, vfs.mutationClock(dir_path));
                return;
            }
            const child_path = if (std.mem.eql(u8, name, "."))
                try allocator.dupe(u8, dir_path)
            else if (std.mem.eql(u8, name, ".."))
                try allocator.dupe(u8, manifest_mod.parentPath(dir_path))
            else
                try joinChildPath(allocator, dir_path, name);
            defer allocator.free(child_path);

            const attr = vfs.getattr(child_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writePostOpAttrClock(dir_ino, dir_attr, vfs.mutationClock(dir_path));
                return;
            };
            const child_ino = try vfs.internInode(child_path);
            try w.writeU32(NFS3_OK);
            try w.writeFhInoFor(vfs.handle_key, child_ino);
            try w.writePostOpAttrClock(child_ino, attr, vfs.mutationClock(child_path));
            try w.writePostOpAttrClock(dir_ino, dir_attr, vfs.mutationClock(dir_path));
        },
        4 => {
            // ACCESS
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const req_access = try r.readU32();
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const attr = vfs.getattr(path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writePostOpAttr(ino, null);
                return;
            };
            vfs.recordAccess(path, req_access);
            try w.writeU32(NFS3_OK);
            try w.writePostOpAttrClock(ino, attr, vfs.mutationClock(path));
            // ACCESS3_MODIFY(0x04) | ACCESS3_EXTEND(0x08) | ACCESS3_DELETE(0x10) only if writable!
            const granted = if (vfs.isPathWritable(path)) req_access else (req_access & ~@as(u32, 0x1c));
            try w.writeU32(granted);
        },
        5 => {
            // READLINK
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const target = vfs.readLink(allocator, path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writePostOpAttr(ino, vfs.getattr(path) catch null);
                return;
            };
            defer allocator.free(target);
            try w.writeU32(NFS3_OK);
            try w.writePostOpAttr(ino, vfs.getattr(path) catch null);
            try w.writeOpaque(target);
        },
        6 => {
            // READ
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const offset = try r.readU64();
            const count = try r.readU32();
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const data = vfs.readFile(allocator, path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writePostOpAttr(ino, vfs.getattr(path) catch null);
                return;
            };
            defer allocator.free(data);

            const start: usize = @min(@as(usize, @intCast(offset)), data.len);
            const end: usize = @min(start + count, data.len);
            const slice = data[start..end];
            const eof: u32 = if (end >= data.len) 1 else 0;

            try w.writeU32(NFS3_OK);
            try w.writePostOpAttr(ino, vfs.getattr(path) catch null);
            try w.writeU32(@intCast(slice.len));
            try w.writeU32(eof);
            try w.writeOpaque(slice);
        },
        7 => {
            // WRITE
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            const offset = try r.readU64();
            const count = try r.readU32();
            const req_stable = try r.readU32(); // 0=UNSTABLE, 1=DATA_SYNC, 2=FILE_SYNC
            const payload = try r.readOpaque();
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            if (count > payload.len) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                return;
            }
            const write_slice = payload[0..count];
            const written = vfs.writeAt(path, offset, write_slice) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                return;
            };
            var committed: u32 = 0; // UNSTABLE
            if (req_stable != 0) {
                vfs.syncPathDurably(path) catch |err| {
                    try w.writeU32(errToNfs3(err));
                    try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                    return;
                };
                committed = 2; // FILE_SYNC (WAL2 fsynced to local disk)
            }
            try w.writeU32(NFS3_OK);
            try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
            try w.writeU32(@intCast(written));
            try w.writeU32(committed);
            try w.writeU64(vfs.instance_id); // boot-unique writeverf
        },
        8 => {
            // CREATE: RFC 1813 §3.3.8 — UNCHECKED(0), GUARDED(1), EXCLUSIVE(2)
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            const name = try r.readOpaque();
            const how = try r.readU32();
            if (how > 2) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccData(dir_ino, null);
                return;
            }
            var mode: u32 = 0o644;
            var set_size: ?u64 = null;
            var exclusive_verf: u64 = 0;
            if (how == 0 or how == 1) {
                // Parse full sattr3 cleanly
                if ((try r.readU32()) == 1) mode = try r.readU32();
                if ((try r.readU32()) == 1) _ = try r.readU32(); // uid
                if ((try r.readU32()) == 1) _ = try r.readU32(); // gid
                if ((try r.readU32()) == 1) set_size = try r.readU64();
                if ((try r.readU32()) == 2) {
                    _ = try r.readU32();
                    _ = try r.readU32();
                }
                if ((try r.readU32()) == 2) {
                    _ = try r.readU32();
                    _ = try r.readU32();
                }
            } else {
                // EXCLUSIVE: 8-byte createverf3
                exclusive_verf = try r.readU64();
            }
            const dir_path = vfs.pathForInode(dir_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            if (!manifest_mod.validateComponentName(name, false)) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                return;
            }
            const child_path = try joinChildPath(allocator, dir_path, name);
            defer allocator.free(child_path);

            const existing_attr: ?overlay_mod.Attr = vfs.getattr(child_path) catch |err| switch (err) {
                error.NotFound => null,
                else => {
                    try w.writeU32(errToNfs3(err));
                    try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                    return;
                },
            };
            const exists = existing_attr != null;
            if (how == 1 and exists) {
                try w.writeU32(NFS3ERR_EXIST);
                try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                return;
            }
            if (how == 2 and exists) {
                // RFC 1813 §3.3.8: EXCLUSIVE on existing target MUST verify matching createverf3!
                if (!vfs.checkExclusiveCreateVerf(child_path, exclusive_verf)) {
                    try w.writeU32(NFS3ERR_EXIST);
                    try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                    return;
                }
            }
            if (!exists) {
                vfs.createFile(child_path, mode, "") catch |err| {
                    try w.writeU32(errToNfs3(err));
                    try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                    return;
                };
                if (how == 0) {
                    if (set_size) |sz| {
                        if (sz > 0) {
                            vfs.truncate(child_path, sz) catch |err| {
                                try w.writeU32(errToNfs3(err));
                                try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                                return;
                            };
                        }
                    }
                }
                if (how == 2) {
                    vfs.recordExclusiveCreateVerf(child_path, exclusive_verf) catch {};
                }
                // RFC 1813 §4.7: persist namespace creation before replying NFS3_OK
                vfs.syncPathDurably(child_path) catch |err| {
                    try w.writeU32(errToNfs3(err));
                    try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                    return;
                };
            } else if (how == 0) {
                if (existing_attr.?.kind == .dir) {
                    try w.writeU32(NFS3ERR_ISDIR);
                    try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                    return;
                }
                if (!vfs.isPathWritable(child_path)) {
                    try w.writeU32(NFS3ERR_ACCES);
                    try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                    return;
                }
                // UNCHECKED on existing file: preserve existing bytes UNLESS sattr3.size explicitly requested truncation!
                if (set_size) |sz| {
                    vfs.truncate(child_path, sz) catch |err| {
                        try w.writeU32(errToNfs3(err));
                        try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                        return;
                    };
                    vfs.syncPathDurably(child_path) catch |err| {
                        try w.writeU32(errToNfs3(err));
                        try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                        return;
                    };
                }
            }
            const child_ino = try vfs.internInode(child_path);
            try w.writeU32(NFS3_OK);
            try w.writeU32(1); // post_op_fh3 present
            try w.writeFhInoFor(vfs.handle_key, child_ino);
            try w.writePostOpAttrClock(child_ino, vfs.getattr(child_path) catch null, vfs.mutationClock(child_path));
            try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
        },
        9 => {
            // MKDIR
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            const name = try r.readOpaque();
            var mode: u32 = 0o755;
            if ((try r.readU32()) == 1) mode = try r.readU32();
            const dir_path = vfs.pathForInode(dir_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            if (!manifest_mod.validateComponentName(name, false)) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            }
            const child_path = try joinChildPath(allocator, dir_path, name);
            defer allocator.free(child_path);

            vfs.mkdir(child_path, mode) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            vfs.syncPathDurably(child_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            const child_ino = try vfs.internInode(child_path);
            try w.writeU32(NFS3_OK);
            try w.writeU32(1);
            try w.writeFhInoFor(vfs.handle_key, child_ino);
            try w.writePostOpAttrClock(child_ino, vfs.getattr(child_path) catch null, vfs.mutationClock(child_path));
            try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
        },
        10 => {
            // SYMLINK
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            const name = try r.readOpaque();
            // Skip sattr3
            if ((try r.readU32()) == 1) _ = try r.readU32();
            if ((try r.readU32()) == 1) _ = try r.readU32();
            if ((try r.readU32()) == 1) _ = try r.readU32();
            if ((try r.readU32()) == 1) _ = try r.readU64();
            if ((try r.readU32()) == 2) {
                _ = try r.readU32();
                _ = try r.readU32();
            }
            if ((try r.readU32()) == 2) {
                _ = try r.readU32();
                _ = try r.readU32();
            }
            const target = try r.readOpaque();
            const dir_path = vfs.pathForInode(dir_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            if (!manifest_mod.validateComponentName(name, false)) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            }
            const child_path = try joinChildPath(allocator, dir_path, name);
            defer allocator.free(child_path);
            vfs.symlink(child_path, target) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            vfs.syncPathDurably(child_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            const child_ino = try vfs.internInode(child_path);
            try w.writeU32(NFS3_OK);
            try w.writeU32(1);
            try w.writeFhInoFor(vfs.handle_key, child_ino);
            try w.writePostOpAttrClock(child_ino, vfs.getattr(child_path) catch null, vfs.mutationClock(child_path));
            try w.writeWccDataClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
        },
        12 => {
            // REMOVE
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            const name = try r.readOpaque();
            const dir_path = vfs.pathForInode(dir_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            if (!manifest_mod.validateComponentName(name, false)) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            }
            const child_path = try joinChildPath(allocator, dir_path, name);
            defer allocator.free(child_path);
            vfs.unlink(child_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            vfs.syncPathDurably(dir_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
        },
        13 => {
            // RMDIR
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            const name = try r.readOpaque();
            const dir_path = vfs.pathForInode(dir_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            if (!manifest_mod.validateComponentName(name, false)) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            }
            const child_path = try joinChildPath(allocator, dir_path, name);
            defer allocator.free(child_path);
            vfs.rmdir(child_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            vfs.syncPathDurably(dir_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writeWccData(dir_ino, vfs.getattr(dir_path) catch null);
        },
        14 => {
            // RENAME
            const from_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                try w.writeWccData(0, null);
                return;
            };
            const from_name = try r.readOpaque();
            const to_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                try w.writeWccData(0, null);
                return;
            };
            const to_name = try r.readOpaque();
            const from_dir = vfs.pathForInode(from_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                try w.writeWccData(0, null);
                return;
            };
            const to_dir = vfs.pathForInode(to_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                try w.writeWccData(0, null);
                return;
            };
            if (!manifest_mod.validateComponentName(from_name, false) or !manifest_mod.validateComponentName(to_name, false)) {
                try w.writeU32(NFS3ERR_INVAL);
                try w.writeWccData(from_ino, vfs.getattr(from_dir) catch null);
                try w.writeWccData(to_ino, vfs.getattr(to_dir) catch null);
                return;
            }
            const old_path = try joinChildPath(allocator, from_dir, from_name);
            defer allocator.free(old_path);
            const new_path = try joinChildPath(allocator, to_dir, to_name);
            defer allocator.free(new_path);

            vfs.rename(old_path, new_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(from_ino, vfs.getattr(from_dir) catch null);
                try w.writeWccData(to_ino, vfs.getattr(to_dir) catch null);
                return;
            };
            vfs.syncPathDurably(new_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccData(from_ino, vfs.getattr(from_dir) catch null);
                try w.writeWccData(to_ino, vfs.getattr(to_dir) catch null);
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writeWccData(from_ino, vfs.getattr(from_dir) catch null);
            try w.writeWccData(to_ino, vfs.getattr(to_dir) catch null);
        },
        15 => {
            // LINK is refused: the overlay has no hard links, and FSINFO and PATHCONF say so.
            // RFC 1813 §3.3.15: LINK3resfail is the file's post_op_attr, then the directory's
            // wcc_data. Without them the client cannot decode the refusal.
            const file_ino = r.readFhInoFor(vfs.handle_key) catch 0;
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch 0;
            const file_path = vfs.pathForInode(file_ino);
            const dir_path = vfs.pathForInode(dir_ino);
            try w.writeU32(if (file_path == null or dir_path == null) NFS3ERR_STALE else NFS3ERR_NOTSUPP);
            if (file_path) |path| {
                try w.writePostOpAttrClock(file_ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
            } else try w.writePostOpAttr(0, null);
            if (dir_path) |path| {
                try w.writeWccDataClock(dir_ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
            } else try w.writeWccData(0, null);
        },
        16, 17 => {
            // READDIR (16) and READDIRPLUS (17) with real `maxcount` pagination & continuation cookies
            const is_plus = proc == 17;
            const dir_ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const cookie = try r.readU64();
            const cookieverf = try r.readU64();
            const dircount = try r.readU32();
            const maxcount: usize = if (is_plus) @intCast(try r.readU32()) else @intCast(dircount);

            const dir_path = vfs.pathForInode(dir_ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            // RFC 1813 §3.3.16/17: validate cookieverf on non-zero continuation cookies!
            if (cookie != 0 and cookieverf != vfs.instance_id) {
                try w.writeU32(NFS3ERR_BAD_COOKIE);
                try w.writePostOpAttrClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                return;
            }
            const entries = vfs.readdir(allocator, dir_path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writePostOpAttrClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                return;
            };
            defer {
                for (entries) |e| allocator.free(e.name);
                allocator.free(entries);
            }

            const start_pos = w.buf.items.len;
            try w.writeU32(NFS3_OK);
            try w.writePostOpAttrClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
            try w.writeU64(vfs.instance_id); // cookieverf

            const start_idx: usize = @intCast(cookie);
            var reached_end = true;
            var emitted: usize = 0;
            for (entries, 0..) |e, idx| {
                if (idx < start_idx) continue;
                const est_entry_bytes: usize = 32 + ((e.name.len + 3) & ~@as(usize, 3)) + (if (is_plus) @as(usize, 128) else 0);
                if ((w.buf.items.len - start_pos) + est_entry_bytes + 8 > maxcount) {
                    if (emitted == 0) {
                        // RFC 1813: maxcount too small to hold even one entry!
                        w.buf.shrinkRetainingCapacity(start_pos);
                        try w.writeU32(NFS3ERR_TOOSMALL);
                        try w.writePostOpAttrClock(dir_ino, vfs.getattr(dir_path) catch null, vfs.mutationClock(dir_path));
                        return;
                    }
                    reached_end = false;
                    break;
                }
                const child_path = try joinChildPath(allocator, dir_path, e.name);
                defer allocator.free(child_path);
                const child_ino = try vfs.internInode(child_path);
                try w.writeU32(1); // entry follows
                try w.writeU64(child_ino);
                try w.writeOpaque(e.name);
                try w.writeU64(@intCast(idx + 1)); // next cookie
                if (is_plus) {
                    const attr = vfs.getattr(child_path) catch null;
                    try w.writePostOpAttrClock(child_ino, attr, vfs.mutationClock(child_path));
                    try w.writeU32(1); // fh present
                    try w.writeFhInoFor(vfs.handle_key, child_ino);
                }
                emitted += 1;
            }
            try w.writeU32(0); // end of list
            try w.writeU32(if (reached_end) 1 else 0); // eof
        },
        18 => {
            // FSSTAT — validate handle strictly (NO fallback to root!)
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writePostOpAttrClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
            try w.writeU64(1024 * 1024 * 1024 * 100); // tbytes
            try w.writeU64(1024 * 1024 * 1024 * 90); // fbytes
            try w.writeU64(1024 * 1024 * 1024 * 90); // abytes
            try w.writeU64(1_000_000); // tfiles
            try w.writeU64(900_000); // ffiles
            try w.writeU64(900_000); // afiles
            try w.writeU32(0); // invarsec
        },
        19 => {
            // FSINFO — validate handle strictly and advertise only implemented capabilities
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writePostOpAttrClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
            try w.writeU32(65536); // rtmax
            try w.writeU32(32768); // rtpref
            try w.writeU32(4096); // rtmult
            try w.writeU32(65536); // wtmax
            try w.writeU32(32768); // wtpref
            try w.writeU32(4096); // wtmult
            try w.writeU32(8192); // dtpref
            try w.writeU64(overlay_mod.max_file_size); // maxfilesize (matches Hub/overlay limit!)
            try w.writeU32(0); // time_delta.sec
            try w.writeU32(1000); // time_delta.nsec
            try w.writeU32(0x000a); // FSF3_SYMLINK|FSF3_HOMOGENEOUS (no FSF3_LINK, no FSF3_CANSETTIME!)
        },
        20 => {
            // PATHCONF — validate handle strictly
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writePostOpAttr(0, null);
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writePostOpAttrClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
            try w.writeU32(1); // linkmax (no hardlinks)
            try w.writeU32(255); // name_max
            try w.writeU32(1); // no_trunc
            try w.writeU32(1); // chown_restricted
            try w.writeU32(0); // case_insensitive
            try w.writeU32(1); // case_preserving
        },
        21 => {
            // COMMIT — validate handle strictly, parse RFC 1813 offset+count, fsync WAL2 durably, emit boot-unique verf!
            const ino = r.readFhInoFor(vfs.handle_key) catch {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            _ = try r.readU64(); // offset
            _ = try r.readU32(); // count
            const path = vfs.pathForInode(ino) orelse {
                try w.writeU32(NFS3ERR_STALE);
                try w.writeWccData(0, null);
                return;
            };
            vfs.syncPathDurably(path) catch |err| {
                try w.writeU32(errToNfs3(err));
                try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
                return;
            };
            try w.writeU32(NFS3_OK);
            try w.writeWccDataClock(ino, vfs.getattr(path) catch null, vfs.mutationClock(path));
            try w.writeU64(vfs.instance_id); // boot-unique verf
        },
        else => {
            try w.writeU32(NFS3ERR_NOTSUPP);
        },
    }
}

fn readExact(fd: posix.fd_t, dst: []u8) bool {
    var got: usize = 0;
    while (got < dst.len) {
        const n = c.read(fd, dst.ptr + got, dst.len - got);
        if (n <= 0) return false;
        got += @intCast(n);
    }
    return true;
}

fn writeExact(fd: posix.fd_t, src: []const u8) bool {
    var sent: usize = 0;
    while (sent < src.len) {
        const n = c.write(fd, src.ptr + sent, src.len - sent);
        if (n <= 0) return false;
        sent += @intCast(n);
    }
    return true;
}

/// Serve one TCP connection carrying Sun RPC record-marked NFSv3 / MOUNTv3 frames.
pub fn serveConnection(allocator: std.mem.Allocator, vfs: *vfs_mod.Vfs, export_path: *const ExportPath, client_fd: posix.fd_t) void {
    defer _ = c.close(client_fd);
    while (true) {
        var full_msg: std.ArrayListUnmanaged(u8) = .empty;
        defer full_msg.deinit(allocator);

        var last_frag = false;
        while (!last_frag) {
            var hdr: [4]u8 = undefined;
            if (!readExact(client_fd, &hdr)) return;
            const mark = std.mem.readInt(u32, &hdr, .big);
            last_frag = (mark & 0x8000_0000) != 0;
            const frag_len: usize = mark & 0x7fff_ffff;
            if (frag_len > 4 * 1024 * 1024) return;
            const old_len = full_msg.items.len;
            full_msg.resize(allocator, old_len + frag_len) catch return;
            if (!readExact(client_fd, full_msg.items[old_len .. old_len + frag_len])) return;
        }

        const reply = dispatchRpcCall(allocator, vfs, export_path, full_msg.items) catch return;
        defer allocator.free(reply);

        var rm: [4]u8 = undefined;
        std.mem.writeInt(u32, &rm, @as(u32, @intCast(reply.len)) | 0x8000_0000, .big);
        if (!writeExact(client_fd, &rm)) return;
        if (!writeExact(client_fd, reply)) return;
    }
}

pub fn bindLoopbackTcp(port: u16) !struct { fd: posix.fd_t, port: u16 } {
    const sock_raw = c.socket(c.AF.INET, c.SOCK.STREAM, 0);
    if (sock_raw < 0) return error.SocketFailed;
    const fd: posix.fd_t = @intCast(sock_raw);
    errdefer _ = c.close(fd);

    const one: c_int = 1;
    _ = c.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, @ptrCast(&one), @sizeOf(c_int));

    var addr: c.sockaddr.in = .{
        .family = c.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
        .zero = @splat(0),
    };
    if (c.bind(fd, @ptrCast(&addr), @sizeOf(c.sockaddr.in)) != 0) return error.BindFailed;
    if (c.listen(fd, 64) != 0) return error.ListenFailed;

    var actual: c.sockaddr.in = undefined;
    var actual_len: c.socklen_t = @sizeOf(c.sockaddr.in);
    if (c.getsockname(fd, @ptrCast(&actual), &actual_len) != 0) return error.GetSockNameFailed;
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, actual.port) };
}

test "NFSv3 + MOUNTv3 wire round-trip (MNT -> LOOKUP -> CREATE -> WRITE -> READ -> READDIR)" {
    const alloc = std.testing.allocator;

    const Dummy = struct {
        fn readBlob(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return a.dupe(u8, "base-bytes");
        }
        fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
            const sha = overlay_mod.computeSha256("base-bytes");
            const entries = [_]manifest_mod.Entry{
                .{ .kind = .file, .mode = 0o100644, .size = 10, .sha256 = sha, .path = "hello.txt", .target = "" },
            };
            const enc = manifest_mod.encode(a, &entries) catch return error.OutOfMemory;
            defer a.free(enc);
            return .{
                .manifest = manifest_mod.Manifest.decode(a, enc) catch return error.OutOfMemory,
                .base_commit_id = a.dupe(u8, "c0ffee") catch return error.OutOfMemory,
                .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
                .writable = true,
            };
        }
        fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
            return manifest_mod.Manifest.initEmpty(a);
        }
    };
    var dummy: u8 = 0;
    var vfs = try vfs_mod.Vfs.init(
        alloc,
        .{ .ctx = &dummy, .readFn = Dummy.readBlob },
        .{ .ctx = &dummy, .loadRepoFn = Dummy.loadRepo, .loadStoreFn = Dummy.loadStore },
    );
    defer vfs.deinit();

    // 1. MOUNT the export path
    var call = XdrWriter{ .allocator = alloc };
    defer call.deinit();
    try call.writeU32(1); // xid
    try call.writeU32(0); // CALL
    try call.writeU32(2); // rpcvers
    try call.writeU32(PROG_MOUNT);
    try call.writeU32(3);
    try call.writeU32(1); // MNT
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeOpaque(&test_export);

    const rep1 = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
    defer alloc.free(rep1);
    var rr1 = XdrReader{ .buf = rep1 };
    try std.testing.expectEqual(@as(u32, 1), try rr1.readU32()); // xid
    _ = try rr1.readU32(); // REPLY
    _ = try rr1.readU32(); // MSG_ACCEPTED
    try rr1.skipAuth();
    try std.testing.expectEqual(@as(u32, 0), try rr1.readU32()); // SUCCESS
    try std.testing.expectEqual(@as(u32, 0), try rr1.readU32()); // MNT3_OK
    const root_ino = try rr1.readFhIno();
    try std.testing.expectEqual(@as(u64, 1), root_ino);

    // 2. LOOKUP "smithersai" -> "demo" -> "hello.txt", then READ
    const org_ino = blk: {
        call.buf.clearRetainingCapacity();
        try call.writeU32(2);
        try call.writeU32(0);
        try call.writeU32(2);
        try call.writeU32(PROG_NFS);
        try call.writeU32(3);
        try call.writeU32(3); // LOOKUP
        try call.writeU32(0);
        try call.writeOpaque("");
        try call.writeU32(0);
        try call.writeOpaque("");
        try call.writeFhIno(root_ino);
        try call.writeOpaque("smithersai");
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3_OK, try rr.readU32());
        break :blk try rr.readFhIno();
    };
    const repo_ino = blk: {
        call.buf.clearRetainingCapacity();
        try call.writeU32(3);
        try call.writeU32(0);
        try call.writeU32(2);
        try call.writeU32(PROG_NFS);
        try call.writeU32(3);
        try call.writeU32(3);
        try call.writeU32(0);
        try call.writeOpaque("");
        try call.writeU32(0);
        try call.writeOpaque("");
        try call.writeFhIno(org_ino);
        try call.writeOpaque("demo");
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3_OK, try rr.readU32());
        break :blk try rr.readFhIno();
    };
    const file_ino = blk: {
        call.buf.clearRetainingCapacity();
        try call.writeU32(4);
        try call.writeU32(0);
        try call.writeU32(2);
        try call.writeU32(PROG_NFS);
        try call.writeU32(3);
        try call.writeU32(3);
        try call.writeU32(0);
        try call.writeOpaque("");
        try call.writeU32(0);
        try call.writeOpaque("");
        try call.writeFhIno(repo_ino);
        try call.writeOpaque("hello.txt");
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3_OK, try rr.readU32());
        break :blk try rr.readFhIno();
    };

    // READ hello.txt via NFSv3
    call.buf.clearRetainingCapacity();
    try call.writeU32(5);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(6); // READ
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhIno(file_ino);
    try call.writeU64(0);
    try call.writeU32(4096);
    const rep_read = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
    defer alloc.free(rep_read);
    var rr_read = XdrReader{ .buf = rep_read };
    for (0..3) |_| _ = try rr_read.readU32();
    try rr_read.skipAuth();
    _ = try rr_read.readU32();
    try std.testing.expectEqual(NFS3_OK, try rr_read.readU32());
    // Skip post_op_attr (1 + 21 u32s = 84 bytes when present)
    if ((try rr_read.readU32()) == 1) rr_read.pos += 84;
    const count = try rr_read.readU32();
    const eof = try rr_read.readU32();
    const got = try rr_read.readOpaque();
    try std.testing.expectEqual(@as(u32, 10), count);
    try std.testing.expectEqual(@as(u32, 1), eof);
    try std.testing.expectEqualStrings("base-bytes", got);

    // Pass 2 checks: CREATE EXCLUSIVE verifier mismatch, READDIR BAD_COOKIE & TOOSMALL, and AUTH_SYS UID guard!
    const SyncCounter = struct {
        count: usize = 0,
        fn syncRepo(ctx: *anyopaque, _: *const vfs_mod.MountedRepo) overlay_mod.FsError!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.count += 1;
        }
    };
    var sync_cnt = SyncCounter{};
    vfs.setWalHook(.{ .ctx = &sync_cnt, .syncRepoFn = SyncCounter.syncRepo });

    // CREATE EXCLUSIVE lock.pid with verifier 0x1111 -> NFS3_OK & synced durably!
    call.buf.clearRetainingCapacity();
    try call.writeU32(6);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(8); // CREATE
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhInoFor(vfs.handle_key, repo_ino);
    try call.writeOpaque("lock.pid");
    try call.writeU32(2); // EXCLUSIVE
    try call.writeU64(0x1111_2222_3333_4444);
    {
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3_OK, try rr.readU32());
        try std.testing.expectEqual(@as(usize, 1), sync_cnt.count);
    }

    // Second contender with DIFFERENT verifier -> MUST fail with NFS3ERR_EXIST!
    call.buf.clearRetainingCapacity();
    try call.writeU32(7);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(8); // CREATE
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhInoFor(vfs.handle_key, repo_ino);
    try call.writeOpaque("lock.pid");
    try call.writeU32(2); // EXCLUSIVE
    try call.writeU64(0x9999_8888_7777_6666);
    {
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3ERR_EXIST, try rr.readU32());
    }

    // READDIR with mismatched cookieverf on cookie != 0 -> NFS3ERR_BAD_COOKIE
    call.buf.clearRetainingCapacity();
    try call.writeU32(8);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(16); // READDIR
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhInoFor(vfs.handle_key, repo_ino);
    try call.writeU64(1); // non-zero cookie
    try call.writeU64(vfs.instance_id ^ 0xff); // wrong cookieverf
    try call.writeU32(4096);
    {
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3ERR_BAD_COOKIE, try rr.readU32());
    }

    // READDIR with tiny maxcount -> NFS3ERR_TOOSMALL
    call.buf.clearRetainingCapacity();
    try call.writeU32(9);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(16); // READDIR
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhInoFor(vfs.handle_key, repo_ino);
    try call.writeU64(0);
    try call.writeU64(0);
    try call.writeU32(32); // too small even for entry 0!
    {
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3ERR_TOOSMALL, try rr.readU32());
    }

    // AUTH_SYS UID guard rejects wrong local user with MSG_DENIED
    vfs.expected_uid = 501;
    call.buf.clearRetainingCapacity();
    try call.writeU32(10);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(1); // GETATTR
    // AUTH_SYS cred with wrong uid=502
    var auth_body = XdrWriter{ .allocator = alloc };
    defer auth_body.deinit();
    try auth_body.writeU32(0); // stamp
    try auth_body.writeOpaque("host");
    try auth_body.writeU32(502); // wrong uid!
    try auth_body.writeU32(20); // gid
    try auth_body.writeU32(0); // aux gids
    try call.writeU32(1); // AUTH_SYS
    try call.writeOpaque(auth_body.buf.items);
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhInoFor(vfs.handle_key, repo_ino);
    {
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        _ = try rr.readU32(); // xid
        _ = try rr.readU32(); // REPLY
        try std.testing.expectEqual(@as(u32, 1), try rr.readU32()); // MSG_DENIED!
    }

    // Neon audit fixes: XdrReader.readOpaque u32 overflow, slash in name, LOOKUP ".." on regular file!
    {
        const overflow_pkt = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0 };
        var xr = XdrReader{ .buf = &overflow_pkt };
        try std.testing.expectError(error.Truncated, xr.readOpaque());
    }
    vfs.expected_uid = null;
    // LOOKUP with slash in component name MUST return NFS3ERR_INVAL!
    call.buf.clearRetainingCapacity();
    try call.writeU32(11);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(3); // LOOKUP
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhInoFor(vfs.handle_key, root_ino);
    try call.writeOpaque("smithersai/demo/hello.txt");
    {
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3ERR_INVAL, try rr.readU32());
    }
    // LOOKUP ".." against a regular file handle MUST return NFS3ERR_NOTDIR!
    call.buf.clearRetainingCapacity();
    try call.writeU32(12);
    try call.writeU32(0);
    try call.writeU32(2);
    try call.writeU32(PROG_NFS);
    try call.writeU32(3);
    try call.writeU32(3); // LOOKUP
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.writeFhInoFor(vfs.handle_key, file_ino);
    try call.writeOpaque("..");
    {
        const rep = try dispatchRpcCall(alloc, &vfs, &test_export, call.buf.items);
        defer alloc.free(rep);
        var rr = XdrReader{ .buf = rep };
        for (0..3) |_| _ = try rr.readU32();
        try rr.skipAuth();
        _ = try rr.readU32();
        try std.testing.expectEqual(NFS3ERR_NOTDIR, try rr.readU32());
    }
}

const test_export: ExportPath = "/0123456789abcdef0123456789abcdef".*;

/// One call as `uid` (AUTH_SYS), or without a credential. Returns the reply after the xid.
fn testCall(vfs: *vfs_mod.Vfs, prog: u32, proc: u32, uid: ?u32, args: []const u8) !struct { denied: bool, status: u32, reply: []u8, rest: usize } {
    const alloc = std.testing.allocator;
    var cred = XdrWriter{ .allocator = alloc };
    defer cred.deinit();
    if (uid) |id| {
        try cred.writeU32(0); // stamp
        try cred.writeOpaque("host");
        for ([_]u32{ id, 20, 0 }) |v| try cred.writeU32(v); // uid, gid, no other groups
    }
    var call = XdrWriter{ .allocator = alloc };
    defer call.deinit();
    for ([_]u32{ 7, 0, 2, prog, 3, proc, @intFromBool(uid != null) }) |v| try call.writeU32(v);
    try call.writeOpaque(cred.buf.items);
    try call.writeU32(0);
    try call.writeOpaque("");
    try call.buf.appendSlice(alloc, args);
    const reply = try dispatchRpcCall(alloc, vfs, &test_export, call.buf.items);
    var r = XdrReader{ .buf = reply };
    _ = try r.readU32(); // xid
    _ = try r.readU32(); // REPLY
    if (try r.readU32() == 1) return .{ .denied = true, .status = 0, .reply = reply, .rest = reply.len };
    try r.skipAuth();
    try std.testing.expectEqual(@as(u32, 0), try r.readU32()); // SUCCESS
    const status = if (r.pos < reply.len) try r.readU32() else 0;
    return .{ .denied = false, .status = status, .reply = reply, .rest = r.pos };
}

const TestSource = struct {
    fn readBlob(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
        return a.dupe(u8, "base-bytes");
    }
    fn loadRepo(_: *anyopaque, a: std.mem.Allocator, _: []const u8, _: []const u8) overlay_mod.FsError!vfs_mod.LoadedRepo {
        const entries = [_]manifest_mod.Entry{
            .{ .kind = .file, .mode = 0o100644, .size = 10, .sha256 = overlay_mod.computeSha256("base-bytes"), .path = "hello.txt", .target = "" },
        };
        const bytes = manifest_mod.encode(a, &entries) catch return error.OutOfMemory;
        defer a.free(bytes);
        return .{
            .manifest = manifest_mod.Manifest.decode(a, bytes) catch return error.OutOfMemory,
            .base_commit_id = a.dupe(u8, "c0ffee") catch return error.OutOfMemory,
            .ref_name = a.dupe(u8, "main") catch return error.OutOfMemory,
            .writable = true,
        };
    }
    fn loadStore(_: *anyopaque, a: std.mem.Allocator, _: []const u8) overlay_mod.FsError!manifest_mod.Manifest {
        return manifest_mod.Manifest.initEmpty(a);
    }
    fn vfs(ctx: *u8) !vfs_mod.Vfs {
        return vfs_mod.Vfs.init(
            std.testing.allocator,
            .{ .ctx = ctx, .readFn = readBlob },
            .{ .ctx = ctx, .loadRepoFn = loadRepo, .loadStoreFn = loadStore },
        );
    }
};

test "root may call MOUNT and no NFS file procedure" {
    const alloc = std.testing.allocator;
    var ctx: u8 = 0;
    var vfs = try TestSource.vfs(&ctx);
    defer vfs.deinit();
    vfs.expected_uid = 501;
    var path = XdrWriter{ .allocator = alloc };
    defer path.deinit();
    try path.writeOpaque(&test_export);
    for ([_]struct { uid: ?u32, denied: bool }{
        .{ .uid = 0, .denied = false },
        .{ .uid = 501, .denied = false },
        .{ .uid = 502, .denied = true },
        .{ .uid = null, .denied = true },
    }) |case| {
        const got = try testCall(&vfs, PROG_MOUNT, 1, case.uid, path.buf.items);
        defer alloc.free(got.reply);
        try std.testing.expectEqual(case.denied, got.denied);
    }
    var root = XdrWriter{ .allocator = alloc };
    defer root.deinit();
    try root.writeFhInoFor(vfs.handle_key, 1);
    for (1..22) |proc| {
        const got = try testCall(&vfs, PROG_NFS, @intCast(proc), 0, root.buf.items);
        defer alloc.free(got.reply);
        try std.testing.expect(got.denied);
    }
    const owner = try testCall(&vfs, PROG_NFS, 1, 501, root.buf.items);
    defer alloc.free(owner.reply);
    try std.testing.expect(!owner.denied and owner.status == NFS3_OK);
}

test "LINK is refused with the attributes of the file, then of the directory" {
    const alloc = std.testing.allocator;
    var ctx: u8 = 0;
    var vfs = try TestSource.vfs(&ctx);
    defer vfs.deinit();
    const dir = try vfs.internInode("smithersai/demo");
    const file = try vfs.internInode("smithersai/demo/hello.txt");
    const gone: u64 = 999;
    for ([_]struct { file: u64, dir: u64, status: u32 }{
        .{ .file = file, .dir = dir, .status = NFS3ERR_NOTSUPP },
        .{ .file = gone, .dir = dir, .status = NFS3ERR_STALE },
        .{ .file = file, .dir = gone, .status = NFS3ERR_STALE },
    }) |case| {
        var args = XdrWriter{ .allocator = alloc };
        defer args.deinit();
        try args.writeFhInoFor(vfs.handle_key, case.file);
        try args.writeFhInoFor(vfs.handle_key, case.dir);
        try args.writeOpaque("again.txt");
        const got = try testCall(&vfs, PROG_NFS, 15, null, args.buf.items);
        defer alloc.free(got.reply);
        try std.testing.expectEqual(case.status, got.status);
        var r = XdrReader{ .buf = got.reply, .pos = got.rest };
        try expectPostOpAttr(&r, NF3REG, if (case.file == gone) null else file);
        try std.testing.expectEqual(@as(u32, 0), try r.readU32()); // wcc_data.before: not recorded
        try expectPostOpAttr(&r, NF3DIR, if (case.dir == gone) null else dir);
        try std.testing.expectEqual(got.reply.len, r.pos);
    }
}

/// Reads a post_op_attr. `ino` null means the attributes must be absent.
fn expectPostOpAttr(r: *XdrReader, kind: u32, ino: ?u64) !void {
    try std.testing.expectEqual(@as(u32, @intFromBool(ino != null)), try r.readU32());
    const expected = ino orelse return;
    const attr = r.pos;
    try std.testing.expectEqual(kind, try r.readU32()); // fattr3.type
    r.pos = attr + 52; // type, mode, nlink, uid, gid, size, used, rdev and fsid come first
    try std.testing.expectEqual(expected, try r.readU64()); // fattr3.fileid
    r.pos = attr + 84;
}

test "MNT answers this run's export path and its views, and EXPORT names nothing" {
    const alloc = std.testing.allocator;
    var ctx: u8 = 0;
    var vfs = try TestSource.vfs(&ctx);
    defer vfs.deinit();
    _ = try vfs.createView("job-1", manifest_mod.Manifest.initEmpty(alloc), manifest_mod.zero_sha256, null, .{});
    const root = test_export;
    var wrong = root;
    wrong[wrong.len - 1] ^= 1;
    for ([_]struct { path: []const u8, ok: bool }{
        .{ .path = &root, .ok = true },
        .{ .path = root ++ "/.views/job-1", .ok = true },
        .{ .path = root ++ "/.views/job-2", .ok = false },
        .{ .path = root ++ "/.views/../job-1", .ok = false },
        .{ .path = root ++ "/smithersai", .ok = false },
        .{ .path = root ++ "/", .ok = false },
        .{ .path = root ++ "0", .ok = false },
        .{ .path = root[0..32], .ok = false },
        .{ .path = &wrong, .ok = false },
        .{ .path = "/.views/job-1", .ok = false },
        .{ .path = "/s", .ok = false },
        .{ .path = "/", .ok = false },
        .{ .path = "", .ok = false },
    }) |case| {
        var args = XdrWriter{ .allocator = alloc };
        defer args.deinit();
        try args.writeOpaque(case.path);
        const got = try testCall(&vfs, PROG_MOUNT, 1, null, args.buf.items);
        defer alloc.free(got.reply);
        try std.testing.expectEqual(if (case.ok) 0 else NFS3ERR_NOENT, got.status);
        // A refusal carries no handle.
        try std.testing.expectEqual(!case.ok, got.rest == got.reply.len);
    }
    const listed = try testCall(&vfs, PROG_MOUNT, 5, null, "");
    defer alloc.free(listed.reply);
    try std.testing.expectEqual(@as(u32, 0), listed.status); // no entry follows
    try std.testing.expectEqual(listed.reply.len, listed.rest);

    const io = std.testing.io;
    const first = try randomExportPath(io);
    const second = try randomExportPath(io);
    try std.testing.expect(first[0] == '/' and !std.mem.eql(u8, &first, &second));
}

test "a file handle does not survive a rebind" {
    const alloc = std.testing.allocator;
    var ctx: u8 = 0;
    var vfs = try TestSource.vfs(&ctx);
    defer vfs.deinit();
    var root = XdrWriter{ .allocator = alloc };
    defer root.deinit();
    try root.writeFhInoFor(vfs.handle_key, 1);
    for ([_]u32{ NFS3_OK, NFS3ERR_STALE }) |status| {
        const got = try testCall(&vfs, PROG_NFS, 1, null, root.buf.items);
        defer alloc.free(got.reply);
        try std.testing.expectEqual(status, got.status);
        vfs.clearInodesExceptRoot();
    }
}
