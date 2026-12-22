//! What a branch folder holds beyond a commit: edits a person would miss, copies the commit already
//! has, and folders a tool can make again.
//!
//! The folder is compared with a Git tree by walking only what differs from it. Everything below a
//! folder nobody touched is skipped by its tree ID, so the cost follows the edits, not the
//! repository. Contents are hashed afterwards, without the engine's lock.

const std = @import("std");
const c = std.c;
const core = @import("sfs_core");
const sys = @import("sys.zig");
const tree = @import("tree.zig");
const fs_mod = @import("fs.zig");
const Fs = fs_mod.Fs;
const Node = fs_mod.Node;
const Branch = fs_mod.Branch;
const Oid = tree.Oid;

/// Past this many edits the exact number stops mattering.
pub const max_edits = 10_000;

pub const Result = struct {
    arena: std.heap.ArenaAllocator,
    /// Paths that differ from the tree, are missing from it, or were removed.
    edits: std.ArrayListUnmanaged([]const u8) = .empty,
    /// Local files with exactly the contents and mode the tree has.
    copies: std.ArrayListUnmanaged(Fs.Same) = .empty,
    /// Names hidden in the folders that were walked; some may hide nothing any more.
    whites: std.ArrayListUnmanaged([]const u8) = .empty,
    /// Local files and folders Git ignores and no known tool makes, such as `.env`. They are nobody's
    /// edit, but they may exist nowhere else.
    ignored: std.ArrayListUnmanaged([]const u8) = .empty,
    /// Folders some tool can make again, and only those.
    rebuildable: std.ArrayListUnmanaged([]const u8) = .empty,
    /// The engine's change counter when the walk ended.
    clock: u64 = 0,

    pub fn deinit(self: *Result) void {
        self.arena.deinit();
    }
};

const Candidate = struct { path: []const u8, st: sys.Stat, want: Oid };

const Walk = struct {
    fs: *Fs,
    b: *Branch,
    a: std.mem.Allocator,
    r: *Result,
    ignore: core.ignore.Set,
    exclude: []const u8,
    check: std.ArrayListUnmanaged(Candidate) = .empty,

    fn path(w: *Walk, dir: *Node, name: []const u8) ![]const u8 {
        var pb: fs_mod.PathBuf = undefined;
        return w.a.dupe(u8, try Fs.childPath(dir, "", name, &pb));
    }

    fn walk(w: *Walk, dir: *Node, head: ?*tree.Tree) (fs_mod.Error || error{TooMany})!void {
        const fs = w.fs;
        try w.readIgnore(dir);
        if (dir.ds) |ds| {
            var it = ds.ctl.iterator();
            while (it.next()) |kv| if (kv.value_ptr.white) try w.r.whites.append(w.a, try w.path(dir, kv.key_ptr.*));
        }
        // The engine may rebuild the listing while children are visited, so keep the names.
        const items = try fs.list(dir);
        const names = try w.a.alloc([]const u8, items.len);
        for (names, items) |*n, i| n.* = try w.a.dupe(u8, i.name);
        // Track head entries already seen during the listing pass so we skip redundant `resolve`s.
        var seen_head: ?std.DynamicBitSetUnmanaged = if (head) |t| try std.DynamicBitSetUnmanaged.initEmpty(w.a, t.entries.len) else null;
        for (names) |name| {
            if (dir.kind == .branch and std.mem.eql(u8, name, ".git")) continue;
            const ch = try fs.resolve(dir, name);
            if (!ch.visible()) continue;
            const h = if (head) |t| t.get(name, false) else null;
            if (h) |he| if (seen_head) |*sh| {
                const idx: usize = (@intFromPtr(he) - @intFromPtr(head.?.entries.ptr)) / @sizeOf(tree.Entry);
                sh.set(idx);
            };
            if (h == null and fs_mod.isNoiseName(name)) continue;
            const p = try w.path(dir, name);
            if (ch.kind() == .dir) {
                if (h) |e| {
                    if (e.kind == .submodule) continue;
                    if (ch.up == null and ch.low.?.kind == .dir and std.mem.eql(u8, &ch.low.?.oid, &e.oid)) continue;
                } else if (w.ignore.isIgnored(p, true)) {
                    if (ch.up != null and ch.low == null and !ch.in_tree and try rebuildable(fs, dir, name)) try w.r.rebuildable.append(w.a, p) else if (ch.up != null and !fs_mod.isScratchName(name)) try w.r.ignored.append(w.a, p);
                    continue;
                } else if (!ch.in_tree and try rebuildable(fs, dir, name)) continue; // forgotten in .gitignore
                if (ch.up == null and ch.low.?.kind == .submodule) continue;
                try w.walk(try fs.lookup(dir, name), if (h) |e| if (e.kind == .dir) try fs.getTree(w.b.project, e.oid) else null else null);
                continue;
            }
            const e = h orelse {
                if (!w.ignore.isIgnored(p, false)) try w.edit(p) else if (ch.up != null) try w.r.ignored.append(w.a, p);
                continue;
            };
            if (e.kind != ch.kind()) {
                try w.edit(p);
                continue;
            }
            const mode = if (ch.up) |st| @as(u32, st.mode) else if (ch.low) |l| l.mode else 0;
            const mode_ok = e.kind == .symlink or (mode & 0o100 != 0) == (e.mode & 0o111 != 0);
            if (ch.up) |st| {
                if (!mode_ok or @as(u64, @intCast(@max(st.size, 0))) != e.size) try w.edit(p) else try w.check.append(w.a, .{ .path = p, .st = st, .want = e.oid });
            } else if (!mode_ok or !std.mem.eql(u8, &ch.low.?.oid, &e.oid)) try w.edit(p);
        }
        if (head) |t| for (t.entries, 0..) |e, idx| {
            if (e.kind == .submodule) continue;
            if (seen_head) |sh| if (sh.isSet(idx)) continue;
            if ((try fs.resolve(dir, e.name)).visible()) {
                // On a volume that ignores case, one of two such names always shows as the other.
                continue;
            }
            try w.edit(try w.path(dir, e.name));
        };
    }

    fn edit(w: *Walk, p: []const u8) !void {
        if (w.r.edits.items.len >= max_edits) return error.TooMany;
        try w.r.edits.append(w.a, p);
    }

    fn readIgnore(w: *Walk, dir: *Node) fs_mod.Error!void {
        var text: std.ArrayListUnmanaged(u8) = .empty;
        if (dir.kind == .branch and w.exclude.len > 0) {
            try text.appendSlice(w.a, w.exclude);
            try text.append(w.a, '\n');
        }
        const ch = try w.fs.resolve(dir, ".gitignore");
        if (ch.visible() and ch.kind() == .file and (ch.up != null or ch.low.?.size > 0)) {
            var pb: fs_mod.PathBuf = undefined;
            const fd = if (ch.up != null)
                try sys.open(w.b.upper, try Fs.childPath(dir, "", ".gitignore", &pb), .{ .ACCMODE = .RDONLY, .NOFOLLOW = true }, 0)
            else
                try w.fs.openBlob(dir, ch.low.?);
            defer sys.close(fd);
            const size: u64 = @intCast(@max(0, (try sys.fstat(fd)).size));
            const room = try text.addManyAsSlice(w.a, @intCast(@min(size, core.ignore.max_file_bytes + 1)));
            text.items.len -= room.len - try sys.preadAll(fd, room, 0);
        }
        if (text.items.len == 0) return;
        var db: fs_mod.PathBuf = undefined;
        try w.ignore.put(try Fs.relPath(dir, &db), text.items);
    }
};

/// True when `dir/name` is a folder a known tool makes from files beside it. The list is short on
/// purpose: a folder that is not recognised is never cleared.
pub fn rebuildable(fs: *Fs, dir: *Node, name: []const u8) fs_mod.Error!bool {
    const beside = struct {
        fn any(f: *Fs, d: *Node, names: []const []const u8) fs_mod.Error!bool {
            for (names) |n| {
                const ch = try f.resolve(d, n);
                if (ch.visible() and ch.kind() == .file) return true;
            }
            return false;
        }
    }.any;
    const eql = std.mem.eql;
    if (eql(u8, name, "node_modules") or eql(u8, name, ".next") or eql(u8, name, ".turbo") or eql(u8, name, ".parcel-cache")) return beside(fs, dir, &.{"package.json"});
    if (eql(u8, name, ".zig-cache") or eql(u8, name, "zig-cache") or eql(u8, name, "zig-out")) return beside(fs, dir, &.{"build.zig"});
    if (eql(u8, name, "__pycache__")) return true;
    // Many tools write to `target`. Cargo marks its own.
    if (eql(u8, name, "target")) return try beside(fs, dir, &.{"Cargo.toml"}) and try beside(fs, try fs.lookup(dir, name), &.{"CACHEDIR.TAG"});
    return false;
}

pub const Options = struct {
    /// Skip SHA-1 hashing of local files matching head size (used when only `rebuildable` is needed).
    skip_hash: bool = false,
};

/// Compare a branch folder with `head`, a tree. `slot` holds the branch while its folder exists and
/// is read under the engine's lock, which this takes itself. `exclude` is ignore rules that apply
/// to every project.
pub fn run(gpa: std.mem.Allocator, fs: *Fs, slot: *const ?*Branch, head: ?Oid, exclude: []const u8) (fs_mod.Error || error{Gone})!Result {
    return runWithOptions(gpa, fs, slot, head, exclude, .{});
}

pub fn runWithOptions(gpa: std.mem.Allocator, fs: *Fs, slot: *const ?*Branch, head: ?Oid, exclude: []const u8, opts: Options) (fs_mod.Error || error{Gone})!Result {
    while (true) {
        var r = Result{ .arena = std.heap.ArenaAllocator.init(gpa) };
        errdefer r.deinit();
        var w = Walk{ .fs = fs, .b = undefined, .a = r.arena.allocator(), .r = &r, .ignore = core.ignore.Set.init(gpa), .exclude = exclude };
        defer w.ignore.deinit();
        fs.mu.rlock();
        w.b = slot.* orelse {
            fs.mu.runlock();
            return error.Gone;
        };
        w.b.mu.lock();
        const err: ?(fs_mod.Error || error{TooMany}) = if (start(&w, head)) null else |e| e;
        r.clock = w.b.edit_clock;
        const need = fs.pendingNeed();
        // The folder may be removed while its files are hashed.
        const upper = c.dup(w.b.upper);
        w.b.mu.unlock();
        fs.mu.runlock();
        defer sys.close(upper);
        if (err) |e| switch (e) {
            error.TooMany => return r,
            error.Pending => {
                fs.fetcher.await(need) catch |f| return switch (f) {
                    error.OutOfMemory => error.OutOfMemory,
                    error.NotFound => error.NotFound,
                    else => error.Io,
                };
                r.deinit();
                continue;
            },
            else => |k| return @errorCast(k),
        };
        if (!opts.skip_hash) {
            for (w.check.items) |k| {
                const a = r.arena.allocator();
                if (holds(upper, k)) try r.copies.append(a, .{ .path = k.path, .st = k.st, .oid = k.want }) else try r.edits.append(a, k.path);
            }
        }
        return r;
    }
}

fn start(w: *Walk, head: ?Oid) (fs_mod.Error || error{TooMany})!void {
    try w.walk(w.b.node, if (head) |o| try w.fs.getTree(w.b.project, o) else null);
}

/// True when the local file still is the one that was seen and has the wanted contents.
fn holds(upper: sys.Fd, k: Candidate) bool {
    var pb: fs_mod.PathBuf = undefined;
    const path = std.fmt.bufPrintSentinel(&pb, "{s}", .{k.path}, 0) catch return false;
    var buf: [64 << 10]u8 = undefined;
    if (k.st.mode & c.S.IFMT == c.S.IFLNK) {
        const t = sys.readlink(upper, path, &buf) catch return false;
        return std.mem.eql(u8, &tree.hashObject("blob", t), &k.want);
    }
    const fd = sys.open(upper, path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true }, 0) catch return false;
    defer sys.close(fd);
    const size: u64 = @intCast(@max(k.st.size, 0));
    var h = std.crypto.hash.Sha1.init(.{});
    h.update(std.fmt.bufPrint(&buf, "blob {d}\x00", .{size}) catch return false);
    var off: u64 = 0;
    while (off < size) {
        const want: usize = @intCast(@min(buf.len, size - off));
        const n = sys.preadAll(fd, buf[0..want], off) catch return false;
        if (n == 0) break;
        h.update(buf[0..n]);
        off += n;
    }
    const now = sys.fstat(fd) catch return false;
    // Bytes added behind the ones just read, or written over them, make it another file.
    if (now.size != k.st.size or sys.specToNs(now.mtimespec) != sys.specToNs(k.st.mtimespec)) return false;
    return off == size and now.ino == k.st.ino and std.mem.eql(u8, &h.finalResult(), &k.want);
}

test "a file that grew since it was seen is not the one that was seen" {
    var nb: [64]u8 = undefined;
    const root = try std.fmt.bufPrintSentinel(&nb, "/private/tmp/sfs-scan-{d}", .{c.getpid()}, 0);
    try sys.mkdir(c.AT.FDCWD, root, 0o700);
    defer sys.removeTree(c.AT.FDCWD, root) catch {};
    const dir = try sys.openDir(c.AT.FDCWD, root);
    defer sys.close(dir);
    try sys.writeFileAtomic(dir, "f", "seen", 0o644, false);
    const k = Candidate{ .path = "f", .st = try sys.stat(dir, "f"), .want = tree.hashObject("blob", "seen") };
    try std.testing.expect(holds(dir, k));
    const fd = try sys.open(dir, "f", .{ .ACCMODE = .WRONLY, .APPEND = true }, 0);
    defer sys.close(fd);
    try sys.writeAll(fd, " and more");
    try std.testing.expect(!holds(dir, k));
}
