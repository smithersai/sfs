//! Compact binary SFS1 Tree Manifest codec & in-memory read-only directory tree.
//!
//! Wire-compatible byte-for-byte with `@smithers/hub` (`src/Manifest.ts`).
//! TigerStyle invariants: explicit upper bounds, zero hidden I/O, deterministic ordering.

const std = @import("std");
const assert = std.debug.assert;

pub const magic = "SFS1".*;
pub const version: u32 = 1;
pub const header_size: usize = 16;
pub const max_entries: u32 = 1_000_000;
pub const zero_sha256: [32]u8 = @splat(0);

pub const EntryKind = enum(u8) {
    file = 1,
    dir = 2,
    symlink = 3,

    pub fn fromByte(b: u8) error{InvalidKind}!EntryKind {
        return switch (b) {
            1 => .file,
            2 => .dir,
            3 => .symlink,
            else => error.InvalidKind,
        };
    }
};

pub const Entry = struct {
    kind: EntryKind,
    mode: u32,
    size: u64,
    sha256: [32]u8,
    path: []const u8,
    target: []const u8,
};

pub const DecodeError = error{
    TooShort,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedFlags,
    TooManyEntries,
    InvalidKind,
    InvalidPath,
    DuplicatePath,
    InvalidTarget,
    InvalidTreeStructure,
    Truncated,
    TrailingBytes,
    OutOfMemory,
};

pub fn validatePath(path: []const u8) bool {
    if (path.len == 0 or path.len > std.math.maxInt(u16)) return false;
    if (path[0] == '/' or path[path.len - 1] == '/') return false;
    if (!std.unicode.utf8ValidateSlice(path)) return false;
    for (path) |ch| {
        if (ch == 0) return false;
    }
    var it = std.mem.splitScalar(u8, path, '/');
    while (it.next()) |seg| {
        if (seg.len == 0) return false;
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    }
    return true;
}

pub fn validateTarget(target: []const u8) bool {
    if (target.len > std.math.maxInt(u16)) return false;
    if (!std.unicode.utf8ValidateSlice(target)) return false;
    for (target) |ch| {
        if (ch == 0) return false;
    }
    return true;
}

pub fn isSafeIdentifier(seg: []const u8) bool {
    if (seg.len == 0 or seg.len > 128) return false;
    if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) return false;
    for (seg) |ch| {
        const ok = (ch >= 'A' and ch <= 'Z') or
            (ch >= 'a' and ch <= 'z') or
            (ch >= '0' and ch <= '9') or
            ch == '.' or ch == '_' or ch == '-';
        if (!ok) return false;
    }
    return true;
}

pub fn validateComponentName(name: []const u8, allow_dots: bool) bool {
    if (name.len == 0 or name.len > 255) return false;
    if (!std.unicode.utf8ValidateSlice(name)) return false;
    for (name) |ch| {
        if (ch == 0 or ch == '/') return false;
    }
    if (!allow_dots and (std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, ".."))) return false;
    return true;
}

pub fn sha256ToHex(digest: [32]u8) [64]u8 {
    const hex_chars = "0123456789abcdef";
    var out: [64]u8 = undefined;
    for (digest, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out;
}

pub fn hexToSha256(hex: []const u8) error{InvalidHex}![32]u8 {
    if (hex.len != 64) return error.InvalidHex;
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        const hi = hexNibble(hex[i * 2]) orelse return error.InvalidHex;
        const lo = hexNibble(hex[i * 2 + 1]) orelse return error.InvalidHex;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

fn hexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        'A'...'F' => ch - 'A' + 10,
        else => null,
    };
}

/// Immutable in-memory manifest owned by an arena-like single-buffer layout.
pub const Manifest = struct {
    allocator: std.mem.Allocator,
    entries: []Entry,
    by_path: std.StringHashMapUnmanaged(usize),
    /// Map from parent dir path ("" for repo root) to list of direct child entry indices.
    children: std.StringHashMapUnmanaged(std.ArrayListUnmanaged(usize)),
    string_buf: []u8,

    pub fn initEmpty(allocator: std.mem.Allocator) Manifest {
        return .{
            .allocator = allocator,
            .entries = &.{},
            .by_path = .{},
            .children = .{},
            .string_buf = &.{},
        };
    }

    pub fn deinit(self: *Manifest) void {
        var it = self.children.iterator();
        while (it.next()) |kv| {
            kv.value_ptr.deinit(self.allocator);
        }
        self.children.deinit(self.allocator);
        self.by_path.deinit(self.allocator);
        if (self.entries.len > 0) self.allocator.free(self.entries);
        if (self.string_buf.len > 0) self.allocator.free(self.string_buf);
        self.* = undefined;
    }

    pub fn lookup(self: *const Manifest, path: []const u8) ?*const Entry {
        const idx = self.by_path.get(path) orelse return null;
        return &self.entries[idx];
    }

    pub fn listDir(self: *const Manifest, dir_path: []const u8) []const usize {
        if (self.children.getPtr(dir_path)) |list| {
            return list.items;
        }
        return &.{};
    }

    pub fn decode(allocator: std.mem.Allocator, buf: []const u8) DecodeError!Manifest {
        if (buf.len < header_size) return error.TooShort;
        if (!std.mem.eql(u8, buf[0..4], &magic)) return error.InvalidMagic;
        const ver = std.mem.readInt(u32, buf[4..8], .little);
        if (ver != version) return error.UnsupportedVersion;
        const count = std.mem.readInt(u32, buf[8..12], .little);
        if (count > max_entries) return error.TooManyEntries;
        const flags = std.mem.readInt(u32, buf[12..16], .little);
        if (flags != 0) return error.UnsupportedFlags;

        // Pass 1: validate framing & compute exact string storage size.
        var offset: usize = header_size;
        var total_str_bytes: usize = 0;
        for (0..count) |_| {
            if (offset + 49 > buf.len) return error.Truncated;
            const kind = try EntryKind.fromByte(buf[offset]);
            offset += 1 + 4 + 8 + 32;
            const path_len = std.mem.readInt(u16, buf[offset..][0..2], .little);
            offset += 2;
            if (offset + path_len + 2 > buf.len) return error.Truncated;
            const path = buf[offset .. offset + path_len];
            if (!validatePath(path)) return error.InvalidPath;
            offset += path_len;
            const target_len = std.mem.readInt(u16, buf[offset..][0..2], .little);
            offset += 2;
            if (offset + target_len > buf.len) return error.Truncated;
            if (kind != .symlink and target_len > 0) return error.InvalidTarget;
            if (kind == .symlink and !validateTarget(buf[offset .. offset + target_len])) return error.InvalidTarget;
            offset += target_len;
            total_str_bytes += path_len + target_len;
        }
        if (offset != buf.len) return error.TrailingBytes;

        if (count == 0) return Manifest.initEmpty(allocator);

        const entries = try allocator.alloc(Entry, count);
        errdefer allocator.free(entries);
        const string_buf = try allocator.alloc(u8, total_str_bytes);
        errdefer allocator.free(string_buf);

        var by_path: std.StringHashMapUnmanaged(usize) = .{};
        errdefer by_path.deinit(allocator);
        try by_path.ensureTotalCapacity(allocator, count);

        var children: std.StringHashMapUnmanaged(std.ArrayListUnmanaged(usize)) = .{};
        errdefer {
            var it = children.iterator();
            while (it.next()) |kv| kv.value_ptr.deinit(allocator);
            children.deinit(allocator);
        }

        // Pass 2: populate entries and parent-child directory index.
        offset = header_size;
        var str_off: usize = 0;
        for (0..count) |i| {
            const kind = try EntryKind.fromByte(buf[offset]);
            offset += 1;
            const mode = std.mem.readInt(u32, buf[offset..][0..4], .little);
            offset += 4;
            const size = std.mem.readInt(u64, buf[offset..][0..8], .little);
            offset += 8;
            var sha: [32]u8 = undefined;
            @memcpy(&sha, buf[offset .. offset + 32]);
            offset += 32;
            const path_len = std.mem.readInt(u16, buf[offset..][0..2], .little);
            offset += 2;
            const dst_path = string_buf[str_off .. str_off + path_len];
            @memcpy(dst_path, buf[offset .. offset + path_len]);
            str_off += path_len;
            offset += path_len;
            const target_len = std.mem.readInt(u16, buf[offset..][0..2], .little);
            offset += 2;
            const dst_target = string_buf[str_off .. str_off + target_len];
            @memcpy(dst_target, buf[offset .. offset + target_len]);
            str_off += target_len;
            offset += target_len;

            entries[i] = .{
                .kind = kind,
                .mode = mode,
                .size = size,
                .sha256 = sha,
                .path = dst_path,
                .target = dst_target,
            };
            if (by_path.contains(dst_path)) return error.DuplicatePath;
            by_path.putAssumeCapacity(dst_path, i);

            const parent = parentPath(dst_path);
            const gop = try children.getOrPut(allocator, parent);
            if (!gop.found_existing) {
                gop.value_ptr.* = .empty;
            }
            try gop.value_ptr.append(allocator, i);
        }

        // Validate tree structure: no non-directory entry may be an ancestor of another entry.
        for (entries) |e| {
            var anc = parentPath(e.path);
            while (anc.len > 0) : (anc = parentPath(anc)) {
                if (by_path.get(anc)) |aidx| {
                    if (entries[aidx].kind != .dir) return error.InvalidTreeStructure;
                }
            }
        }

        assert(str_off == total_str_bytes);
        assert(offset == buf.len);

        return .{
            .allocator = allocator,
            .entries = entries,
            .by_path = by_path,
            .children = children,
            .string_buf = string_buf,
        };
    }
};

pub fn parentPath(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |idx| {
        return path[0..idx];
    }
    return "";
}

pub fn baseName(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |idx| {
        return path[idx + 1 ..];
    }
    return path;
}

pub fn encode(allocator: std.mem.Allocator, entries: []const Entry) ![]u8 {
    assert(entries.len <= max_entries);
    var total: usize = header_size;
    for (entries) |e| {
        assert(validatePath(e.path));
        total += 1 + 4 + 8 + 32 + 2 + e.path.len + 2 + e.target.len;
    }
    const out = try allocator.alloc(u8, total);
    @memcpy(out[0..4], &magic);
    std.mem.writeInt(u32, out[4..8], version, .little);
    std.mem.writeInt(u32, out[8..12], @intCast(entries.len), .little);
    std.mem.writeInt(u32, out[12..16], 0, .little);

    var off: usize = header_size;
    for (entries) |e| {
        out[off] = @backingInt(e.kind);
        off += 1;
        std.mem.writeInt(u32, out[off..][0..4], e.mode, .little);
        off += 4;
        std.mem.writeInt(u64, out[off..][0..8], e.size, .little);
        off += 8;
        @memcpy(out[off .. off + 32], &e.sha256);
        off += 32;
        std.mem.writeInt(u16, out[off..][0..2], @intCast(e.path.len), .little);
        off += 2;
        @memcpy(out[off .. off + e.path.len], e.path);
        off += e.path.len;
        std.mem.writeInt(u16, out[off..][0..2], @intCast(e.target.len), .little);
        off += 2;
        @memcpy(out[off .. off + e.target.len], e.target);
        off += e.target.len;
    }
    assert(off == total);
    return out;
}

test "SFS1 manifest encode/decode round-trip and directory index" {
    const alloc = std.testing.allocator;
    const sha_hex: [64]u8 = @splat('a');
    const sha = try hexToSha256(&sha_hex);
    const input = [_]Entry{
        .{ .kind = .dir, .mode = 0o040755, .size = 0, .sha256 = zero_sha256, .path = "src", .target = "" },
        .{ .kind = .file, .mode = 0o100644, .size = 11, .sha256 = sha, .path = "src/main.ts", .target = "" },
        .{ .kind = .symlink, .mode = 0o120777, .size = 11, .sha256 = zero_sha256, .path = "link", .target = "src/main.ts" },
    };
    const encoded = try encode(alloc, &input);
    defer alloc.free(encoded);

    try std.testing.checkAllAllocationFailures(alloc, decodeForOom, .{encoded});
    var m = try Manifest.decode(alloc, encoded);
    defer m.deinit();

    const f = m.lookup("src/main.ts").?;
    try std.testing.expectEqual(EntryKind.file, f.kind);
    try std.testing.expectEqual(@as(u64, 11), f.size);
    try std.testing.expectEqualStrings("src/main.ts", m.lookup("link").?.target);
    try std.testing.expectEqual(@as(usize, 2), m.listDir("").len);
    try std.testing.expectEqual(@as(usize, 1), m.listDir("src").len);
}

fn decodeForOom(allocator: std.mem.Allocator, bytes: []const u8) !void {
    var m = try Manifest.decode(allocator, bytes);
    defer m.deinit();
}
