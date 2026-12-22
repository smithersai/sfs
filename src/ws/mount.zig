//! Mounting without an administrator on macOS: `mount(2)` with the NFS client's own argument
//! format, a Unix socket for a server address and the root handle supplied directly.
//!
//! What another user can see: `mount` prints the socket's path and the folder. The socket cannot be
//! reached through its private directory, and knowing the path gives nothing.

const std = @import("std");
const sys = @import("sys.zig");

extern "c" fn mount(kind: [*:0]const u8, dir: [*:0]const u8, flags: c_int, data: *const anyopaque) c_int;
extern "c" fn unmount(dir: [*:0]const u8, flags: c_int) c_int;

const mnt_force = 0x80000;
const mnt_nosuid = 0x8;
const mnt_nodev = 0x10;
const mnt_nobrowse = 0x100000;
const mount_flags = mnt_nosuid | mnt_nodev;

pub const Options = struct {
    socket: []const u8,
    dir: [:0]const u8,
    handle: [16]u8,
    io_size: u32 = 256 << 10,
    readahead: u32 = 16,
    /// Seconds the kernel may trust attributes. Everything that changes a file goes through the
    /// kernel, and the daemon itself never changes what an attribute says.
    attr_min_s: u32 = 5,
    attr_max_s: u32 = 60,
    /// Keep the folder out of Finder's sidebar and off the desktop.
    hidden: bool = true,
};

const Xdr = struct {
    b: [4096]u8 = undefined,
    n: usize = 0,
    fn int(x: *Xdr, v: u32) void {
        std.mem.writeInt(u32, x.b[x.n..][0..4], v, .big);
        x.n += 4;
    }
    fn str(x: *Xdr, s: []const u8) void {
        x.int(@intCast(s.len));
        @memcpy(x.b[x.n..][0..s.len], s);
        x.n += s.len;
        while (x.n % 4 != 0) : (x.n += 1) x.b[x.n] = 0;
    }
};

pub fn attach(o: Options) sys.Error!void {
    if (o.socket.len > 103 or o.dir.len > 1023) return error.NameTooLong;
    const flags: u32 = mount_flags | if (o.hidden) @as(u32, mnt_nobrowse) else 0;
    var a = Xdr{};
    var mask = [2]u32{ 0, 0 };
    const attr = struct {
        fn set(m: *[2]u32, i: u5, word: u1) void {
            m[word] |= @as(u32, 1) << i;
        }
    }.set;
    // Ascending attribute number, as the format requires.
    attr(&mask, 0, 0); // flags: soft, interruptible, read directories with attributes; no reserved port
    a.int(1);
    a.int(1 << 0 | 1 << 1 | 1 << 2 | 1 << 6);
    a.int(1);
    a.int(1 << 0 | 1 << 1 | 1 << 6);
    attr(&mask, 1, 0);
    a.int(3);
    attr(&mask, 3, 0);
    a.int(o.io_size);
    attr(&mask, 4, 0);
    a.int(o.io_size);
    attr(&mask, 5, 0);
    a.int(1 << 16);
    attr(&mask, 6, 0);
    a.int(o.readahead);
    for ([_]u5{ 7, 8, 9, 10 }, [_]u32{ o.attr_min_s, o.attr_max_s, o.attr_min_s, o.attr_max_s }) |i, s| {
        attr(&mask, i, 0);
        a.int(s);
        a.int(0);
    }
    attr(&mask, 11, 0); // locks are kept by the kernel: there is no other client
    a.int(2);
    attr(&mask, 12, 0);
    a.int(1);
    a.int(1);
    attr(&mask, 14, 0);
    a.str("ticotsord");
    attr(&mask, 20, 0);
    a.str(&o.handle);
    attr(&mask, 21, 0);
    a.int(1);
    a.int(1);
    a.str("sfs");
    a.int(1);
    a.str(o.socket);
    a.int(0);
    a.int(1);
    a.str("s");
    a.int(0);
    attr(&mask, 22, 0);
    a.int(flags);
    attr(&mask, 29, 0);
    a.str(o.socket);

    var x = Xdr{};
    x.int(88); // argument version
    x.int(@intCast(a.n + 7 * 4));
    x.int(0); // attribute format version
    x.int(2);
    x.int(mask[0]);
    x.int(mask[1]);
    x.int(@intCast(a.n));
    @memcpy(x.b[x.n..][0..a.n], a.b[0..a.n]);
    const rc = mount("nfs", o.dir.ptr, @intCast(flags), &x.b);
    if (rc != 0) return sys.errnoError(std.posix.errno(rc));
}

pub fn detach(dir: [:0]const u8, force: bool) sys.Error!void {
    const rc = unmount(dir.ptr, if (force) mnt_force else 0);
    if (rc == 0) return;
    const e = std.posix.errno(rc);
    if (e == .INVAL) return error.NotFound; // nothing is mounted there
    return if (e == .BUSY) error.NotEmpty else sys.errnoError(e);
}

/// The socket behind a mount of ours at `dir`, or null. Reads the kernel's mount table only, so a
/// dead mount cannot block it.
pub fn socketAt(dir: []const u8, buf: *[1024]u8) ?[]const u8 {
    var list: [*]sys.Statfs = undefined;
    const n = sys.getmntinfo(&list, 2); // MNT_NOWAIT: do not ask any file system
    if (n <= 0) return null;
    defer std.c.free(@ptrCast(list));
    for (list[0..@intCast(n)]) |*m| {
        if (!std.mem.eql(u8, std.mem.sliceTo(&m.mounted_on, 0), dir)) continue;
        const from = std.mem.sliceTo(&m.mounted_from, 0);
        if (from.len < 6 or from[0] != '<' or !std.mem.endsWith(u8, from, ">:/s")) return null;
        const s = from[1 .. from.len - 4];
        @memcpy(buf[0..s.len], s);
        return buf[0..s.len];
    }
    return null;
}
