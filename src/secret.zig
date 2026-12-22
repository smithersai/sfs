//! Secrets for the command line. They come from the environment or from a file that only its
//! owner can open, never from an argument: `ps` shows arguments to every user of the machine.

const std = @import("std");

pub const Error = error{
    /// The source exists and holds nothing. Running without a secret instead would hide a mistake.
    SecretEmpty,
    /// Not one line of printable ASCII without spaces, or longer than `max_len`.
    SecretMalformed,
    SecretFileUnreadable,
    /// The group or other users have some access to the file.
    SecretFileNotPrivate,
    OutOfMemory,
};

pub const max_len = 16 * 1024;

/// `file` is a path and wins over `env`, the value of an environment variable. Null when both are
/// null. The caller releases the result with `discard`.
pub fn load(allocator: std.mem.Allocator, io: std.Io, file: ?[]const u8, env: ?[]const u8) Error!?[]u8 {
    var buffer: [max_len + 3]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    const text = if (file) |path| try readPrivate(io, path, &buffer) else env orelse return null;
    const secret = std.mem.trimEnd(u8, text, "\r\n");
    if (secret.len == 0) return error.SecretEmpty;
    if (secret.len > max_len) return error.SecretMalformed;
    for (secret) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.SecretMalformed;
    return try allocator.dupe(u8, secret);
}

pub fn discard(allocator: std.mem.Allocator, secret: []u8) void {
    std.crypto.secureZero(u8, secret);
    allocator.free(secret);
}

fn readPrivate(io: std.Io, path: []const u8, buffer: []u8) Error![]const u8 {
    const file = std.Io.Dir.cwd().openFile(io, path, .{ .allow_directory = false }) catch return error.SecretFileUnreadable;
    defer file.close(io);
    // Ask the open file, so that what is checked is what is read.
    const info = file.stat(io) catch return error.SecretFileUnreadable;
    if (info.kind != .file) return error.SecretFileUnreadable;
    if (@backingInt(info.permissions) & 0o077 != 0) return error.SecretFileNotPrivate;
    const len = file.readPositionalAll(io, buffer, 0) catch return error.SecretFileUnreadable;
    return buffer[0..len];
}

test "a secret comes from the environment or a private file, and mistakes are errors" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = path_buffer[0..try tmp.dir.realPathFile(io, ".", &path_buffer)];
    const file = try std.fmt.allocPrint(allocator, "{s}/token", .{path});
    defer allocator.free(file);

    try std.testing.expectEqual(@as(?[]u8, null), try load(allocator, io, null, null));
    try std.testing.expectError(error.SecretFileUnreadable, load(allocator, io, file, "from-env"));
    try std.testing.expectError(error.SecretFileUnreadable, load(allocator, io, path, null));

    const long: [max_len + 1]u8 = @splat('a');
    for ([_]struct { text: []const u8, mode: std.posix.mode_t = 0o600, want: Error![]const u8 }{
        .{ .text = "from-file\n", .want = "from-file" },
        .{ .text = "from-file\r\n", .mode = 0o400, .want = "from-file" },
        .{ .text = long[0..max_len] ++ "\n", .want = long[0..max_len] },
        .{ .text = "from-file\n", .mode = 0o640, .want = error.SecretFileNotPrivate },
        .{ .text = "from-file\n", .mode = 0o604, .want = error.SecretFileNotPrivate },
        .{ .text = "\n", .want = error.SecretEmpty },
        .{ .text = "two\nlines\n", .want = error.SecretMalformed },
        .{ .text = "a b", .want = error.SecretMalformed },
        .{ .text = &long, .want = error.SecretMalformed },
    }) |case| {
        try tmp.dir.writeFile(io, .{ .sub_path = "token", .data = case.text });
        try tmp.dir.setFilePermissions(io, "token", @fromBackingInt(case.mode), .{});
        defer tmp.dir.deleteFile(io, "token") catch {};
        const got = load(allocator, io, file, "from-env");
        if (case.want) |want| {
            const secret = (try got).?;
            defer discard(allocator, secret);
            try std.testing.expectEqualStrings(want, secret);
        } else |want| try std.testing.expectError(want, got);
    }

    const from_env = (try load(allocator, io, null, "from-env")).?;
    defer discard(allocator, from_env);
    try std.testing.expectEqualStrings("from-env", from_env);
    try std.testing.expectError(error.SecretEmpty, load(allocator, io, null, ""));
}
