//! What a branch deleted, in order, so that `rm -rf` on its folder can be taken back.
//!
//! `rm -rf` unlinks children first, and an unlink says nothing about why. So the daemon never
//! guesses at the time: every deletion is recorded before it happens and the bytes of deleted local
//! files are moved aside, not dropped. When the branch folder itself is finally removed, the
//! deletion run that led there is known, and `undo` walks it backwards.
//!
//! Records are NUL-terminated: `<kind><ms> <n> <aux>\t<path>`. A torn last record is ignored.

const std = @import("std");
const c = std.c;
const sys = @import("sys.zig");

pub const Kind = enum(u8) {
    /// Local file moved to `removed/<n>`.
    file = 'U',
    /// Whiteout created at `path`.
    white = 'W',
    /// Metadata-only entry dropped; `aux` is its text.
    ref = 'R',
    /// Whiteout that vanished together with its directory.
    old_white = 'w',
    /// Local directory removed; `n` is its mode.
    dir = 'D',
    /// The kernel renamed an open file aside instead of unlinking it; `aux` is the new path.
    silly = 'N',
    /// Something other than a deletion happened. A run never extends across it.
    mark = 'M',
};

pub const Record = struct { kind: Kind, ms: i64, n: u64, aux: []const u8, path: []const u8 };

pub const white_prefix = ".sfs-w.";
pub const ref_prefix = ".sfs-r.";
/// Two deletions further apart than this belong to different runs, unless the earlier run was
/// itself a recursive removal that stopped half way.
pub const run_gap_ms: i64 = 10_000;

pub fn encode(buf: []u8, r: Record) ?[]const u8 {
    return std.fmt.bufPrint(buf, "{c}{d} {d} {s}\t{s}\x00", .{ @backingInt(r.kind), r.ms, r.n, r.aux, r.path }) catch null;
}

pub fn parse(line: []const u8) ?Record {
    if (line.len < 5) return null;
    const kind: Kind = switch (line[0]) {
        'U' => .file,
        'W' => .white,
        'R' => .ref,
        'w' => .old_white,
        'D' => .dir,
        'N' => .silly,
        'M' => .mark,
        else => return null,
    };
    const tab = std.mem.indexOfScalar(u8, line, '\t') orelse return null;
    const s1 = std.mem.indexOfScalar(u8, line[0..tab], ' ') orelse return null;
    const s2 = std.mem.indexOfScalarPos(u8, line[0..tab], s1 + 1, ' ') orelse return null;
    const path = line[tab + 1 ..];
    const aux = line[s2 + 1 .. tab];
    if (kind != .mark and !safePath(path)) return null;
    if (kind == .silly and !safePath(aux)) return null;
    return .{
        .kind = kind,
        .ms = std.fmt.parseInt(i64, line[1..s1], 10) catch return null,
        .n = std.fmt.parseInt(u64, line[s1 + 1 .. s2], 10) catch return null,
        .aux = aux,
        .path = path,
    };
}

/// The log is our own file, but a path from it is still never allowed to leave the branch.
fn safePath(p: []const u8) bool {
    if (p.len == 0 or p.len > 1023) return false;
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |s| if (s.len == 0 or std.mem.eql(u8, s, ".") or std.mem.eql(u8, s, "..")) return false;
    return true;
}

pub fn parseAll(gpa: std.mem.Allocator, bytes: []const u8) error{OutOfMemory}![]Record {
    var out: std.ArrayListUnmanaged(Record) = .empty;
    errdefer out.deinit(gpa);
    var rest = bytes;
    while (std.mem.indexOfScalar(u8, rest, 0)) |end| {
        if (parse(rest[0..end])) |r| try out.append(gpa, r);
        rest = rest[end + 1 ..];
    }
    return out.toOwnedSlice(gpa);
}

/// Index of the first record of the deletion run that ends the log.
///
/// Walking back, a non-deletion ends the run. So does a pause longer than `run_gap_ms`, unless what
/// lies before the pause was itself a recursive removal: that is an `rm -rf` someone interrupted and
/// ran again, and its deletions were no more meant as edits than the rest. A lone `rm file` before
/// the pause stays deleted.
pub fn runStart(records: []const Record) usize {
    var start = records.len;
    var newest: ?i64 = null;
    while (start > 0) {
        // One segment: deletions with no pause between them.
        var i = start;
        var recursive = false;
        while (i > 0) : (i -= 1) {
            const r = records[i - 1];
            if (r.kind == .mark) break;
            if (i < start and records[i].ms - r.ms > run_gap_ms) break;
            if (r.kind == .dir or (r.kind == .file and std.mem.eql(u8, r.path, ".git"))) recursive = true;
        }
        if (i == start) break;
        if (newest != null and !recursive and start - i < 20) break;
        newest = records[start - 1].ms;
        start = i;
        if (i > 0 and records[i - 1].kind == .mark) break;
    }
    return start;
}

pub const Prunable = struct { bytes: usize, records: []Record };

/// The part of the log no undo will ever read: everything before its final deletion run. Later
/// records cannot bring it back, because whether a run extends over a pause depends only on what
/// lies before the pause. The records borrow `log`.
pub fn prunable(gpa: std.mem.Allocator, log: []const u8) error{OutOfMemory}!Prunable {
    const all = try parseAll(gpa, log);
    const start = runStart(all);
    var bytes: usize = 0;
    var seen: usize = 0;
    while (seen < start) if (std.mem.indexOfScalarPos(u8, log, bytes, 0)) |end| {
        if (parse(log[bytes..end]) != null) seen += 1;
        bytes = end + 1;
    } else unreachable;
    return .{ .bytes = bytes, .records = try gpa.realloc(all, start) };
}

fn control(buf: []u8, prefix: []const u8, path: []const u8) ?[:0]const u8 {
    const slash = std.mem.lastIndexOfScalar(u8, path, '/');
    const dir = if (slash) |s| path[0 .. s + 1] else "";
    const name = if (slash) |s| path[s + 1 ..] else path;
    return std.fmt.bufPrintSentinel(buf, "{s}{s}{s}", .{ dir, prefix, name }, 0) catch null;
}

pub const Restored = struct { files: usize = 0, kept: usize = 0 };

/// Take back the final deletion run. `upper` is the branch's local files, `removed` the files moved
/// aside. Safe to repeat: a step that is already undone is skipped. A file whose place is taken is
/// left in `removed` and counted in `kept`; nothing is overwritten.
pub fn undo(records: []const Record, upper: sys.Fd, removed: sys.Fd) sys.Error!Restored {
    var out = Restored{};
    var i = records.len;
    const start = runStart(records);
    while (i > start) {
        i -= 1;
        const r = records[i];
        var a: [1200]u8 = undefined;
        var b: [1200]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&a, "{s}", .{r.path}, 0) catch continue;
        switch (r.kind) {
            .mark => {},
            .dir => sys.mkdir(upper, path, @intCast(r.n & 0o777 | 0o700)) catch |e| switch (e) {
                error.Exists => {},
                error.NotFound => sys.mkdirp(upper, r.path, 0o755) catch |e2| if (e2 != error.Exists) return e2,
                else => return e,
            },
            .file => {
                var nb: [32]u8 = undefined;
                const from = std.fmt.bufPrintSentinel(&nb, "{d}", .{r.n}, 0) catch unreachable;
                if (!sys.exists(removed, from)) continue;
                if (sys.exists(upper, path)) {
                    out.kept += 1;
                    continue;
                }
                sys.rename(removed, from, upper, path) catch |e| switch (e) {
                    error.NotFound => {
                        if (std.fs.path.dirnamePosix(r.path)) |d| try sys.mkdirp(upper, d, 0o755);
                        try sys.rename(removed, from, upper, path);
                    },
                    else => return e,
                };
                out.files += 1;
            },
            .white => if (control(&b, white_prefix, r.path)) |w| sys.unlink(upper, w) catch |e| if (e != error.NotFound) return e,
            .old_white => if (control(&b, white_prefix, r.path)) |w| {
                const fd = sys.open(upper, w, .{ .ACCMODE = .WRONLY, .CREAT = true }, 0o600) catch |e| if (e == error.NotFound) continue else return e;
                sys.close(fd);
            },
            .ref => if (control(&b, ref_prefix, r.path)) |w| {
                var t: [256]u8 = undefined;
                const target = std.fmt.bufPrintSentinel(&t, "{s}", .{r.aux}, 0) catch continue;
                sys.symlink(target, upper, w) catch |e| if (e != error.Exists and e != error.NotFound) return e;
            },
            .silly => {
                const now = std.fmt.bufPrintSentinel(&b, "{s}", .{r.aux}, 0) catch continue;
                if (sys.exists(upper, now) and !sys.exists(upper, path)) try sys.rename(upper, now, upper, path);
            },
        }
    }
    return out;
}

fn rec(kind: Kind, ms: i64, path: []const u8) Record {
    return .{ .kind = kind, .ms = ms, .n = 0, .aux = "", .path = path };
}

test "a run ends at an edit, at a pause after a lone deletion, and not at an interrupted removal" {
    const e = std.testing.expectEqual;
    try e(@as(usize, 0), runStart(&.{}));
    try e(@as(usize, 2), runStart(&.{ rec(.file, 0, "a"), rec(.mark, 1, ""), rec(.file, 2, "b"), rec(.file, 3, "c") }));
    // A lone `rm a`, a pause, then the folder: `a` stays deleted.
    try e(@as(usize, 1), runStart(&.{ rec(.file, 0, "a"), rec(.file, 60_000, "b"), rec(.dir, 60_001, "d") }));
    // An `rm -rf` stopped half way, then run again: both halves come back.
    try e(@as(usize, 0), runStart(&.{ rec(.file, 0, "d/a"), rec(.dir, 1, "d"), rec(.file, 60_000, "b") }));
    // The same, but the person edited in between: only the second half was a removal.
    try e(@as(usize, 3), runStart(&.{ rec(.file, 0, "d/a"), rec(.dir, 1, "d"), rec(.mark, 5, ""), rec(.file, 60_000, "b") }));
}

pub fn fuzzParse(gpa: std.mem.Allocator, rand: std.Random, rounds: usize) !void {
    for (0..rounds) |_| {
        var list: std.ArrayListUnmanaged(u8) = .empty;
        defer list.deinit(gpa);
        for (0..rand.uintLessThan(usize, 12)) |_| {
            var b: [256]u8 = undefined;
            const names = [_][]const u8{ "a", "d/a", "../x", "/etc", "d//e", ".git", "d", "ü\n", "" };
            const r = Record{ .kind = rand.enumValue(Kind), .ms = rand.int(i32), .n = rand.int(u8), .aux = names[rand.uintLessThan(usize, names.len)], .path = names[rand.uintLessThan(usize, names.len)] };
            try list.appendSlice(gpa, encode(&b, r).?);
            if (rand.uintLessThan(u8, 6) == 0 and list.items.len > 0) list.items[rand.uintLessThan(usize, list.items.len)] = rand.int(u8);
        }
        const rs = try parseAll(gpa, list.items);
        defer gpa.free(rs);
        for (rs) |r| if (r.kind != .mark and !safePath(r.path)) return error.UnsafePath;
        const s = runStart(rs);
        for (rs[s..]) |r| if (r.kind == .mark) return error.RunCrossesEdit;
    }
}

test "fuzz records" {
    var prng = std.Random.DefaultPrng.init(0xdead);
    try fuzzParse(std.testing.allocator, prng.random(), 5000);
}
