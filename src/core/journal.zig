//! Bounded, append-only, hash-chained shadow observation journal (wasm-clean).
//!
//! Records every VFS reply boundary event for an observed view in strict sequence
//! order. Hard capacity bounds mark the journal `incomplete` instead of silently
//! dropping events. Shadow evidence only until end-to-end differential coverage
//! is proven against kernel observation.

const std = @import("std");
const manifest_mod = @import("manifest.zig");

pub const format_version = "sfs-shadow-journal/1";
pub const default_max_entries: usize = 400_000;
pub const default_max_bytes: usize = 64 * 1024 * 1024;

pub const EventKind = enum(u8) {
    lookup_found = 1,
    lookup_missing = 2,
    getattr_found = 3,
    getattr_missing = 4,
    readlink = 5,
    open_read = 6,
    read_data = 7,
    readdir = 8,
    access = 9,
    mutation_preimage = 10,

    pub fn name(self: EventKind) []const u8 {
        return switch (self) {
            .lookup_found => "lookup_found",
            .lookup_missing => "lookup_missing",
            .getattr_found => "getattr_found",
            .getattr_missing => "getattr_missing",
            .readlink => "readlink",
            .open_read => "open_read",
            .read_data => "read_data",
            .readdir => "readdir",
            .access => "access",
            .mutation_preimage => "mutation_preimage",
        };
    }
};

pub const Entry = struct {
    seq: u64,
    kind: EventKind,
    path: []u8,
    entry_kind: ?manifest_mod.EntryKind,
    mode: u32,
    size: u64,
    sha256: [32]u8,
    detail: []u8,
};

pub const SealSummary = struct {
    view_id: []const u8,
    instance_id: u64,
    base_digest: [32]u8,
    entry_count: usize,
    total_bytes: usize,
    incomplete: bool,
    overflow_reason: ?[]const u8,
    receipt_sha256: [32]u8,
};

pub const ObservationJournal = struct {
    allocator: std.mem.Allocator,
    max_entries: usize = default_max_entries,
    max_bytes: usize = default_max_bytes,
    entries: std.ArrayListUnmanaged(Entry) = .empty,
    approx_bytes: usize = 0,
    next_seq: u64 = 1,
    chain_hash: [32]u8 = manifest_mod.zero_sha256,
    incomplete: bool = false,
    overflow_reason: ?[]const u8 = null,
    sealed: bool = false,
    receipt_sha256: [32]u8 = manifest_mod.zero_sha256,

    pub fn init(allocator: std.mem.Allocator) ObservationJournal {
        return .{ .allocator = allocator };
    }

    pub fn initBounded(allocator: std.mem.Allocator, max_entries: usize, max_bytes: usize) ObservationJournal {
        return .{
            .allocator = allocator,
            .max_entries = max_entries,
            .max_bytes = max_bytes,
        };
    }

    pub fn deinit(self: *ObservationJournal) void {
        for (self.entries.items) |e| {
            self.allocator.free(e.path);
            if (e.detail.len > 0) self.allocator.free(e.detail);
        }
        self.entries.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn markIncomplete(self: *ObservationJournal, reason: []const u8) void {
        self.incomplete = true;
        if (self.overflow_reason == null) {
            self.overflow_reason = reason;
        }
    }

    pub fn record(
        self: *ObservationJournal,
        kind: EventKind,
        path: []const u8,
        entry_kind: ?manifest_mod.EntryKind,
        mode: u32,
        size: u64,
        sha256: [32]u8,
        detail: []const u8,
    ) void {
        if (self.sealed) {
            self.markIncomplete("event_after_seal");
            return;
        }
        if (self.incomplete) return;

        const entry_cost = @sizeOf(Entry) + path.len + detail.len;
        if (self.entries.items.len >= self.max_entries or self.approx_bytes + entry_cost > self.max_bytes) {
            self.markIncomplete("capacity_exceeded");
            return;
        }

        const path_copy = self.allocator.dupe(u8, path) catch {
            self.markIncomplete("out_of_memory");
            return;
        };
        const detail_copy: []u8 = if (detail.len > 0)
            self.allocator.dupe(u8, detail) catch {
                self.allocator.free(path_copy);
                self.markIncomplete("out_of_memory");
                return;
            }
        else
            &.{};

        const seq = self.next_seq;
        self.entries.append(self.allocator, .{
            .seq = seq,
            .kind = kind,
            .path = path_copy,
            .entry_kind = entry_kind,
            .mode = mode,
            .size = size,
            .sha256 = sha256,
            .detail = detail_copy,
        }) catch {
            self.allocator.free(path_copy);
            if (detail_copy.len > 0) self.allocator.free(detail_copy);
            self.markIncomplete("out_of_memory");
            return;
        };

        self.next_seq += 1;
        self.approx_bytes += entry_cost;

        // Extend running SHA-256 chain over the event so tampering or truncation is detected.
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(&self.chain_hash);
        var seq_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_buf, seq, .little);
        h.update(&seq_buf);
        const k_byte = [_]u8{ @backingInt(kind), if (entry_kind) |ek| @backingInt(ek) else 0 };
        h.update(&k_byte);
        var mode_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &mode_buf, mode, .little);
        h.update(&mode_buf);
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, size, .little);
        h.update(&size_buf);
        h.update(&sha256);
        h.update(path);
        h.update("\x00");
        h.update(detail);
        h.final(&self.chain_hash);
    }

    pub fn recordDirListing(
        self: *ObservationJournal,
        dir_path: []const u8,
        names_and_kinds: []const struct { name: []const u8, kind: manifest_mod.EntryKind },
    ) void {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        for (names_and_kinds) |item| {
            const kb = [_]u8{@backingInt(item.kind)};
            h.update(&kb);
            h.update(item.name);
            h.update("\x00");
        }
        var digest: [32]u8 = undefined;
        h.final(&digest);
        const hex = manifest_mod.sha256ToHex(digest);
        self.record(.readdir, dir_path, .dir, 0o040755, names_and_kinds.len, digest, &hex);
    }

    pub fn seal(self: *ObservationJournal, view_id: []const u8, instance_id: u64, base_digest: [32]u8) SealSummary {
        if (!self.sealed) {
            self.sealed = true;
            var h = std.crypto.hash.sha2.Sha256.init(.{});
            h.update(format_version);
            h.update("\x00");
            h.update(view_id);
            h.update("\x00");
            var inst_buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &inst_buf, instance_id, .little);
            h.update(&inst_buf);
            h.update(&base_digest);
            var cnt_buf: [8]u8 = undefined;
            std.mem.writeInt(u64, &cnt_buf, self.entries.items.len, .little);
            h.update(&cnt_buf);
            const inc_b = [_]u8{if (self.incomplete) 1 else 0};
            h.update(&inc_b);
            h.update(&self.chain_hash);
            h.final(&self.receipt_sha256);
        }
        return .{
            .view_id = view_id,
            .instance_id = instance_id,
            .base_digest = base_digest,
            .entry_count = self.entries.items.len,
            .total_bytes = self.approx_bytes,
            .incomplete = self.incomplete,
            .overflow_reason = self.overflow_reason,
            .receipt_sha256 = self.receipt_sha256,
        };
    }

    pub fn appendJsonEscaped(allocator: std.mem.Allocator, buf: *std.ArrayListUnmanaged(u8), s: []const u8) !void {
        try buf.append(allocator, '"');
        for (s) |ch| {
            switch (ch) {
                '"' => try buf.appendSlice(allocator, "\\\""),
                '\\' => try buf.appendSlice(allocator, "\\\\"),
                '\n' => try buf.appendSlice(allocator, "\\n"),
                '\r' => try buf.appendSlice(allocator, "\\r"),
                '\t' => try buf.appendSlice(allocator, "\\t"),
                0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => {
                    var esc: [6]u8 = undefined;
                    const slice = std.fmt.bufPrint(&esc, "\\u{x:0>4}", .{ch}) catch unreachable;
                    try buf.appendSlice(allocator, slice);
                },
                else => try buf.append(allocator, ch),
            }
        }
        try buf.append(allocator, '"');
    }

    pub fn toJson(
        self: *const ObservationJournal,
        allocator: std.mem.Allocator,
        view_id: []const u8,
        instance_id: u64,
        base_digest: [32]u8,
    ) ![]u8 {
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(allocator);

        const base_hex = manifest_mod.sha256ToHex(base_digest);
        const receipt_hex = manifest_mod.sha256ToHex(self.receipt_sha256);
        const chain_hex = manifest_mod.sha256ToHex(self.chain_hash);

        try out.appendSlice(allocator, "{\"format\":\"");
        try out.appendSlice(allocator, format_version);
        try out.appendSlice(allocator, "\",\"authoritative\":false,\"viewId\":");
        try appendJsonEscaped(allocator, &out, view_id);
        const head = try std.fmt.allocPrint(
            allocator,
            ",\"instanceId\":{d},\"baseDigest\":\"{s}\",\"sealed\":{s},\"incomplete\":{s},\"entryCount\":{d},\"chainSha256\":\"{s}\",\"receiptSha256\":\"{s}\"",
            .{
                instance_id,
                &base_hex,
                if (self.sealed) "true" else "false",
                if (self.incomplete) "true" else "false",
                self.entries.items.len,
                &chain_hex,
                &receipt_hex,
            },
        );
        defer allocator.free(head);
        try out.appendSlice(allocator, head);
        if (self.overflow_reason) |reason| {
            try out.appendSlice(allocator, ",\"overflowReason\":");
            try appendJsonEscaped(allocator, &out, reason);
        }
        try out.appendSlice(allocator, ",\"events\":[");
        for (self.entries.items, 0..) |e, idx| {
            if (idx > 0) try out.append(allocator, ',');
            const sha_hex = manifest_mod.sha256ToHex(e.sha256);
            const ek_str: []const u8 = if (e.entry_kind) |ek| switch (ek) {
                .file => "\"file\"",
                .dir => "\"dir\"",
                .symlink => "\"symlink\"",
            } else "null";
            const prefix = try std.fmt.allocPrint(
                allocator,
                "{{\"seq\":{d},\"kind\":\"{s}\",\"path\":",
                .{ e.seq, e.kind.name() },
            );
            defer allocator.free(prefix);
            try out.appendSlice(allocator, prefix);
            try appendJsonEscaped(allocator, &out, e.path);
            const mid = try std.fmt.allocPrint(
                allocator,
                ",\"entryKind\":{s},\"mode\":{d},\"size\":{d},\"sha256\":\"{s}\",\"detail\":",
                .{ ek_str, e.mode, e.size, &sha_hex },
            );
            defer allocator.free(mid);
            try out.appendSlice(allocator, mid);
            try appendJsonEscaped(allocator, &out, e.detail);
            try out.append(allocator, '}');
        }
        try out.appendSlice(allocator, "]}");
        return out.toOwnedSlice(allocator);
    }
};

test "ObservationJournal records hash-chained events, marks overflow incomplete, and seals receipt" {
    const alloc = std.testing.allocator;
    var j = ObservationJournal.initBounded(alloc, 2, 1024);
    defer j.deinit();

    j.record(.lookup_found, "src/a.ts", .file, 0o100644, 10, manifest_mod.zero_sha256, "");
    j.record(.lookup_missing, "missing.txt", null, 0, 0, manifest_mod.zero_sha256, "ENOENT");
    try std.testing.expect(!j.incomplete);
    try std.testing.expectEqual(@as(usize, 2), j.entries.items.len);

    // Third entry hits capacity -> must set incomplete without silently dropping!
    j.record(.read_data, "src/a.ts", .file, 0o100644, 10, manifest_mod.zero_sha256, "");
    try std.testing.expect(j.incomplete);
    try std.testing.expectEqualStrings("capacity_exceeded", j.overflow_reason.?);
    try std.testing.expectEqual(@as(usize, 2), j.entries.items.len);

    const summary = j.seal("view-1", 42, manifest_mod.zero_sha256);
    try std.testing.expect(summary.incomplete);
    try std.testing.expect(!std.mem.eql(u8, &summary.receipt_sha256, &manifest_mod.zero_sha256));

    const json = try j.toJson(alloc, "view-1", 42, manifest_mod.zero_sha256);
    defer alloc.free(json);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"authoritative\":false") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"incomplete\":true") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"lookup_missing\"") != null);
}
