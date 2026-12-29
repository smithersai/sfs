//! One source file, two writable copies. Run the command in README.md.
const std = @import("std");
const sfs = @import("sfs");

const path = "message.txt";
const original = "hello";

fn read(ctx: *anyopaque, a: std.mem.Allocator, digest: [32]u8) sfs.overlay.FsError![]u8 {
    const reads: *usize = @ptrCast(@alignCast(ctx));
    reads.* += 1;
    if (!std.mem.eql(u8, &digest, &sfs.overlay.computeSha256(original))) return error.NotFound;
    return a.dupe(u8, original);
}

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const tree = try sfs.manifest.encode(a, &.{.{
        .path = path,
        .kind = .file,
        .size = original.len,
        .mode = 0o100644,
        .sha256 = sfs.overlay.computeSha256(original),
        .target = "",
    }});
    const base = try sfs.manifest.Manifest.decode(a, tree);
    var reads: usize = 0;
    var first = try sfs.copy.Copy.init(a, base, .{ .ctx = &reads, .readFn = read }, .{});
    defer first.deinit();
    var second = try first.fork();
    defer second.deinit();

    const left = try first.fs.readFile(a, path);
    const right = try second.fs.readFile(a, path);

    try second.fs.createFile(path, 0o644, "goodbye");
    const changes = try second.changes(a);
    defer sfs.overlay.RepoOverlay.freeDirtyDelta(a, changes);
    if (changes.len != 1) return error.UnexpectedExport;

    const report = try std.fmt.allocPrint(a,
        \\Before  {s} / {s}
        \\After   {s} / {s}
        \\Source reads  {d}
        \\Export  {s} = {s}
        \\
    , .{
        left,                           right,
        try first.fs.readFile(a, path), try second.fs.readFile(a, path),
        reads,                          changes[0].path,
        changes[0].bytes,
    });
    try std.Io.File.stdout().writeStreamingAll(init.io, report);
}
