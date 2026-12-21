//! Prints `core.ignore` verdicts for `scripts/test-ignore-against-git.mjs`
//! (`zig build ignore-oracle`).
//!
//! stdin, until end of file (integers are little-endian u32, strings are length-prefixed):
//!   file count, then per ignore file: directory, contents
//!   path count, then per path: 1 for a directory or 0, path
//! stdout: one `1` (ignored) or `0` byte per path.

const std = @import("std");
const c = std.c;
const ignore = @import("sfs_core").ignore;

const Input = struct {
    rest: []const u8,

    fn int(self: *Input) !u32 {
        if (self.rest.len < 4) return error.TruncatedInput;
        defer self.rest = self.rest[4..];
        return std.mem.readInt(u32, self.rest[0..4], .little);
    }

    fn string(self: *Input) ![]const u8 {
        const len = try self.int();
        if (self.rest.len < len) return error.TruncatedInput;
        defer self.rest = self.rest[len..];
        return self.rest[0..len];
    }
};

pub fn main() !void {
    const allocator = std.heap.c_allocator;
    var bytes: std.ArrayListUnmanaged(u8) = .empty;
    defer bytes.deinit(allocator);
    while (true) {
        var chunk: [1 << 16]u8 = undefined;
        const n = c.read(0, &chunk, chunk.len);
        if (n < 0) return error.ReadFailed;
        if (n == 0) break;
        try bytes.appendSlice(allocator, chunk[0..@intCast(n)]);
    }

    var verdicts: std.ArrayListUnmanaged(u8) = .empty;
    defer verdicts.deinit(allocator);
    var input: Input = .{ .rest = bytes.items };
    while (input.rest.len > 0) {
        var set = ignore.Set.init(allocator);
        defer set.deinit();
        for (0..try input.int()) |_| {
            const dir = try input.string();
            try set.put(dir, try input.string());
        }
        for (0..try input.int()) |_| {
            const is_dir = try input.int() != 0;
            const path = try input.string();
            try verdicts.append(allocator, if (set.isIgnored(path, is_dir)) '1' else '0');
        }
    }

    var rest: []const u8 = verdicts.items;
    while (rest.len > 0) {
        const n = c.write(1, rest.ptr, rest.len);
        if (n <= 0) return error.WriteFailed;
        rest = rest[@intCast(n)..];
    }
}
