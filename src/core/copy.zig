//! A writable filesystem over pinned metadata and a caller-supplied blob reader.
//! A family of copies shares the immutable manifest, a verified read cache and
//! one payload per unique edit. Serialize access to a family, as for Vfs.

const std = @import("std");
const manifest = @import("manifest.zig");
const overlay = @import("overlay.zig");
const Allocator = std.mem.Allocator;
const FsError = overlay.FsError;
const RepoOverlay = overlay.RepoOverlay;
const Digest = [32]u8;

pub const Options = struct {
    /// Bounds for evictable payloads and their metadata.
    read_cache_bytes: usize = 16 * 1024 * 1024,
    read_cache_entries: usize = 4096,
    /// Includes staged writes until replacement is committed. On exhaustion,
    /// spill if possible, otherwise fail the write without losing prior data.
    max_dirty_bytes: usize = 256 * 1024 * 1024,
    spill_store: ?overlay.SpillStore = null,
    spill_threshold: usize = 4096,
};

pub const Copy = struct {
    /// Use the normal relative-path overlay operations. Ownership, the pinned
    /// base and both storage callbacks are managed by Copy.
    fs: RepoOverlay,
    state: State,

    /// Consumes base even on error. Reader and optional spill store must remain
    /// available until the last descendant is closed.
    pub fn init(allocator: Allocator, base: manifest.Manifest, reader: overlay.BlobSource, options: Options) FsError!Copy {
        var owned = base;
        errdefer owned.deinit();
        const shared = try allocator.create(Shared);
        shared.* = .{ .allocator = allocator, .base = owned, .reader = reader, .options = options };
        return shared.newCopy();
    }

    pub fn deinit(self: *Copy) void {
        self.state.deinit(&self.fs);
        self.* = undefined;
    }

    /// O(upper metadata), independent of file sizes and untouched tree size.
    pub fn fork(self: *const Copy) FsError!Copy {
        return self.state.fork(&self.fs);
    }

    /// Net edits since this copy was created, sorted by path. File bytes are
    /// owned, paths and link targets borrowed until the next mutation or close.
    /// Release with RepoOverlay.freeDirtyDelta.
    pub fn changes(self: *const Copy, allocator: Allocator) FsError![]overlay.DirtyDelta {
        return self.changesBounded(allocator, std.math.maxInt(usize));
    }

    /// Check the total raw bytes of paths, link targets and file contents
    /// before loading payloads. Encoders must also check their own framing.
    pub fn changesBounded(self: *const Copy, allocator: Allocator, max_bytes: usize) FsError![]overlay.DirtyDelta {
        return self.state.changes(&self.fs, allocator, max_bytes);
    }
};

/// Mounted copies keep the same state next to the VFS's existing overlay.
pub const State = struct {
    shared: *Shared,
    // Only the inherited upper needs a baseline. Keep identities, never old
    // file bytes, so overwriting the last reference releases storage promptly.
    initial: std.StringHashMapUnmanaged(Identity) = .{},

    pub fn deinit(self: *State, fs: *RepoOverlay) void {
        const a = self.shared.allocator;
        var paths = self.initial.keyIterator();
        while (paths.next()) |path| a.free(path.*);
        self.initial.deinit(a);
        fs.deinit();
        self.shared.release();
        self.* = undefined;
    }

    pub fn fork(self: *const State, fs: *const RepoOverlay) FsError!Copy {
        const a = self.shared.allocator;
        var child = self.shared.newCopy();
        errdefer child.deinit();
        try child.fs.upper.ensureTotalCapacity(a, fs.upper.count());
        try child.state.initial.ensureTotalCapacity(a, fs.upper.count());
        var it = fs.upper.iterator();
        while (it.next()) |kv| {
            const path = kv.key_ptr.*;
            var entry = kv.value_ptr.*;
            const before = try a.dupe(u8, path);
            child.state.initial.putAssumeCapacity(before, Identity.fromUpper(entry));
            const key = try a.dupe(u8, path);
            errdefer a.free(key);
            if (entry.op == .put) {
                // Every regular file uses the family's shared spill adapter.
                self.shared.slots.get(entry.disk_slot).?.refs += 1;
            } else if (entry.op == .symlink) {
                entry.data = try a.dupe(u8, entry.data);
            }
            child.fs.upper.putAssumeCapacity(key, entry);
        }
        return child;
    }

    pub fn changes(self: *const State, fs: *const RepoOverlay, allocator: Allocator, max_bytes: usize) FsError![]overlay.DirtyDelta {
        var list: std.ArrayListUnmanaged(overlay.DirtyDelta) = .empty;
        var remaining = max_bytes;
        errdefer {
            for (list.items) |d| allocator.free(d.bytes);
            list.deinit(allocator);
        }
        var it = fs.upper.iterator();
        while (it.next()) |kv| {
            const path = kv.key_ptr.*;
            const entry = kv.value_ptr.*;
            const prior = self.initial.get(path) orelse Identity.fromLower(fs.base.lookup(path));
            if (std.meta.eql(prior, Identity.fromUpper(entry))) continue;
            const delta = RepoOverlay.describeEntry(path, entry);
            if (path.len > remaining or delta.size > remaining - path.len) return error.FileTooBig;
            remaining -= path.len + @as(usize, @intCast(delta.size));
            try list.append(allocator, delta);
        }
        // RepoOverlay removes upper-only names entirely on unlink/rename.
        // A name inherited from a parent still needs a deletion in this copy.
        var old = self.initial.iterator();
        while (old.next()) |kv| {
            if (kv.value_ptr.op == .tombstone or fs.upper.contains(kv.key_ptr.*)) continue;
            if (kv.key_ptr.len > remaining) return error.FileTooBig;
            remaining -= kv.key_ptr.len;
            try list.append(allocator, .{
                .path = kv.key_ptr.*,
                .op = .tombstone,
                .mode = 0,
                .size = 0,
                .sha256 = manifest.zero_sha256,
                .bytes = "",
                .target = "",
            });
        }
        for (list.items) |*d| {
            if (d.op == .put) d.bytes = try fs.readFile(allocator, d.path);
        }
        const out = try list.toOwnedSlice(allocator);
        std.mem.sort(overlay.DirtyDelta, out, {}, struct {
            fn lessThan(_: void, x: overlay.DirtyDelta, y: overlay.DirtyDelta) bool {
                return std.mem.order(u8, x.path, y.path) == .lt;
            }
        }.lessThan);
        return out;
    }
};

const Identity = struct {
    op: overlay.OverlayOp = .tombstone,
    mode: u32 = 0,
    digest: Digest = manifest.zero_sha256,

    fn fromUpper(u: overlay.UpperEntry) Identity {
        return .{
            .op = u.op,
            .mode = u.mode,
            .digest = if (u.op == .symlink) overlay.computeSha256(u.data) else u.sha256,
        };
    }

    fn fromLower(lower: ?*const manifest.Entry) Identity {
        const e = lower orelse return .{};
        return switch (e.kind) {
            .file => .{ .op = .put, .mode = e.mode, .digest = e.sha256 },
            .dir => .{ .op = .mkdir, .mode = e.mode },
            .symlink => .{ .op = .symlink, .mode = e.mode, .digest = overlay.computeSha256(e.target) },
        };
    }
};

const Blob = struct {
    digest: Digest,
    bytes: []const u8,
    // Clean cache entries have no references and live on the LRU. A dirty
    // entry has one reference per live upper name and a stable overlay slot.
    refs: usize = 0,
    lru: std.DoublyLinkedList.Node = .{},
    slot: u64 = 0,
    backing_slot: u64 = 0,
};

const Shared = struct {
    allocator: Allocator,
    base: manifest.Manifest,
    reader: overlay.BlobSource,
    options: Options,
    copies: usize = 0,
    blobs: std.AutoHashMapUnmanaged(Digest, *Blob) = .{},
    slots: std.AutoHashMapUnmanaged(u64, *Blob) = .{},
    next_slot: u64 = 1,
    lru: std.DoublyLinkedList = .{},
    cached_bytes: usize = 0,
    dirty_bytes: usize = 0,

    fn newCopy(self: *Shared) Copy {
        self.copies += 1;
        var fs = RepoOverlay.init(self.allocator, self.base, true, .{ .ctx = self, .readFn = read });
        fs.setSpillStore(.{ .ctx = self, .spillFn = intern, .spillHashedFn = internHashed, .loadFn = load, .removeFn = remove }, 0);
        fs.shared_base = true;
        return .{ .fs = fs, .state = .{ .shared = self } };
    }

    fn release(self: *Shared) void {
        self.copies -= 1;
        if (self.copies > 0) return;
        std.debug.assert(self.slots.count() == 0 and self.dirty_bytes == 0);
        while (self.lru.first) |node| self.evict(@fieldParentPtr("lru", node));
        self.slots.deinit(self.allocator);
        self.blobs.deinit(self.allocator);
        self.base.deinit();
        self.allocator.destroy(self);
    }

    fn evict(self: *Shared, blob: *Blob) void {
        std.debug.assert(blob.refs == 0);
        self.lru.remove(&blob.lru);
        self.cached_bytes -= blob.bytes.len;
        _ = self.blobs.remove(blob.digest);
        self.allocator.free(blob.bytes);
        self.allocator.destroy(blob);
    }

    fn read(ctx: *anyopaque, a: Allocator, digest: Digest) FsError![]u8 {
        const self: *Shared = @ptrCast(@alignCast(ctx));
        const hit = self.blobs.get(digest);
        if (hit) |blob| {
            if (blob.refs == 0) {
                self.lru.remove(&blob.lru);
                self.lru.append(&blob.lru);
            }
            if (blob.backing_slot == 0) return a.dupe(u8, blob.bytes);
        }
        const bytes = if (hit) |blob|
            try self.options.spill_store.?.load(a, blob.backing_slot)
        else
            try self.reader.read(a, digest);
        errdefer a.free(bytes);
        if (bytes.len > overlay.max_file_size) return error.FileTooBig;
        if (!std.mem.eql(u8, &overlay.computeSha256(bytes), &digest)) return error.CorruptData;
        if (hit != null or self.options.read_cache_entries == 0 or self.options.read_cache_bytes == 0 or bytes.len > self.options.read_cache_bytes) return bytes;
        while (self.lru.first) |node| {
            if (self.blobs.count() - self.slots.count() < self.options.read_cache_entries and
                bytes.len <= self.options.read_cache_bytes - self.cached_bytes) break;
            self.evict(@fieldParentPtr("lru", node));
        }
        const blob = try self.allocator.create(Blob);
        errdefer self.allocator.destroy(blob);
        blob.* = .{ .digest = digest, .bytes = try self.allocator.dupe(u8, bytes) };
        errdefer self.allocator.free(blob.bytes);
        try self.blobs.put(self.allocator, digest, blob);
        self.lru.append(&blob.lru);
        self.cached_bytes += bytes.len;
        return bytes;
    }

    fn intern(ctx: *anyopaque, bytes: []const u8) FsError!u64 {
        return internHashed(ctx, bytes, overlay.computeSha256(bytes));
    }

    fn internHashed(ctx: *anyopaque, bytes: []const u8, digest: Digest) FsError!u64 {
        const self: *Shared = @ptrCast(@alignCast(ctx));
        if (bytes.len > overlay.max_file_size) return error.FileTooBig;
        const cached = self.blobs.get(digest);
        if (cached) |blob| {
            if (blob.refs > 0) {
                blob.refs += 1;
                return blob.slot;
            }
        }
        const fits = bytes.len <= self.options.max_dirty_bytes - self.dirty_bytes;
        if (!fits and self.options.spill_store == null) return error.OutOfMemory;
        const spill = self.options.spill_store != null and (!fits or bytes.len >= self.options.spill_threshold);
        const a = self.allocator;
        try self.slots.ensureUnusedCapacity(a, 1);
        try self.blobs.ensureUnusedCapacity(a, 1);
        const blob = cached orelse try a.create(Blob);
        errdefer if (cached == null) a.destroy(blob);
        const slot = self.next_slot;
        self.next_slot = std.math.add(u64, slot, 1) catch return error.OutOfMemory;
        const backing_slot = if (spill) try self.options.spill_store.?.spill(bytes) else 0;
        if (spill and backing_slot == 0) return error.CorruptData;
        const payload = if (spill) "" else if (cached) |c| c.bytes else try a.dupe(u8, bytes);
        if (cached) |c| {
            self.lru.remove(&c.lru);
            self.cached_bytes -= c.bytes.len;
            if (spill) a.free(c.bytes);
        }
        blob.* = .{ .digest = digest, .bytes = payload, .refs = 1, .slot = slot, .backing_slot = backing_slot };
        self.blobs.putAssumeCapacity(digest, blob);
        self.slots.putAssumeCapacity(slot, blob);
        self.dirty_bytes += payload.len;
        return slot;
    }

    fn load(ctx: *anyopaque, a: Allocator, slot: u64) FsError![]u8 {
        const self: *Shared = @ptrCast(@alignCast(ctx));
        const blob = self.slots.get(slot) orelse return error.BlobUnavailable;
        // RepoOverlay verifies the digest and length after loading a slot.
        if (blob.backing_slot != 0) return self.options.spill_store.?.load(a, blob.backing_slot);
        return a.dupe(u8, blob.bytes);
    }

    fn remove(ctx: *anyopaque, slot: u64) void {
        const self: *Shared = @ptrCast(@alignCast(ctx));
        const blob = self.slots.get(slot).?;
        blob.refs -= 1;
        if (blob.refs > 0) return;
        _ = self.slots.remove(slot);
        _ = self.blobs.remove(blob.digest);
        self.dirty_bytes -= blob.bytes.len;
        if (blob.backing_slot != 0) self.options.spill_store.?.remove(blob.backing_slot);
        self.allocator.free(blob.bytes);
        self.allocator.destroy(blob);
    }
};

const TestReader = struct {
    reads: usize = 0,
    corrupt: bool = false,

    fn source(self: *TestReader) overlay.BlobSource {
        return .{ .ctx = self, .readFn = read };
    }

    fn read(ctx: *anyopaque, a: Allocator, digest: Digest) FsError![]u8 {
        const self: *TestReader = @ptrCast(@alignCast(ctx));
        self.reads += 1;
        if (self.corrupt) return a.dupe(u8, "bad");
        for ([_][]const u8{ "one", "two" }) |bytes| {
            if (std.mem.eql(u8, &overlay.computeSha256(bytes), &digest)) return a.dupe(u8, bytes);
        }
        return error.NotFound;
    }

    fn base(a: Allocator) !manifest.Manifest {
        const one = overlay.computeSha256("one");
        const raw = try manifest.encode(a, &.{
            .{ .path = "a", .kind = .file, .size = 3, .mode = 0o100644, .sha256 = one, .target = "" },
            .{ .path = "alias", .kind = .file, .size = 3, .mode = 0o100644, .sha256 = one, .target = "" },
            .{ .path = "b", .kind = .file, .size = 3, .mode = 0o100644, .sha256 = overlay.computeSha256("two"), .target = "" },
            .{ .path = "link", .kind = .symlink, .size = 1, .mode = 0o120777, .sha256 = manifest.zero_sha256, .target = "a" },
            .{ .path = "missing", .kind = .file, .size = 7, .mode = 0o100644, .sha256 = overlay.computeSha256("missing"), .target = "" },
            .{ .path = "wrong-size", .kind = .file, .size = 4, .mode = 0o100644, .sha256 = one, .target = "" },
        });
        defer a.free(raw);
        return manifest.Manifest.decode(a, raw);
    }
};

fn expectFile(copy: *const Copy, path: []const u8, expected: []const u8) !void {
    const a = std.testing.allocator;
    const got = try copy.fs.readFile(a, path);
    defer a.free(got);
    try std.testing.expectEqualStrings(expected, got);
}

fn expectClean(copy: *const Copy) !void {
    const a = std.testing.allocator;
    const delta = try copy.changes(a);
    defer RepoOverlay.freeDirtyDelta(a, delta);
    try std.testing.expectEqual(0, delta.len);
}

test "copy inherits all current work and exports only edits after its own fork point" {
    const a = std.testing.allocator;
    var reader: TestReader = .{};
    var root = try Copy.init(a, try TestReader.base(a), reader.source(), .{});
    var root_alive = true;
    defer if (root_alive) root.deinit();
    try root.fs.createFile("a", 0o600, "dirty");
    try root.fs.unlink("b");
    try root.fs.mkdir("dist", 0o755);
    try root.fs.createFile("dist/out", 0o755, "dirty");
    try root.fs.createFile(".env", 0o600, "local");
    try root.fs.symlink("generated", "dist/out");
    var child = try root.fork();
    defer child.deinit();
    var sibling = try root.fork();
    defer sibling.deinit();
    try std.testing.expect(child.fs.base.entries.ptr == root.fs.base.entries.ptr);
    try std.testing.expectError(error.InvalidArgument, child.fs.advanceBase(manifest.Manifest.initEmpty(a), true));
    try std.testing.expectEqual(2, root.state.shared.slots.count());
    try std.testing.expectEqual(10, root.state.shared.dirty_bytes);
    try expectClean(&child);
    try std.testing.expectEqual(0, reader.reads);

    try root.fs.createFile("dist/out", 0o644, "later");
    try root.fs.createFile("b", 0o644, "new");
    try root.fs.unlink("generated");
    root.deinit();
    root_alive = false;
    try expectFile(&child, "dist/out", "dirty");
    try std.testing.expectError(error.NotFound, child.fs.getattr("b"));
    const target = try child.fs.readLink(a, "generated");
    defer a.free(target);
    try std.testing.expectEqualStrings("dist/out", target);
    try child.fs.unlink(".env");
    try child.fs.createFile("a", 0o644, "one");
    try child.fs.createFile("b", 0o644, "two");
    try child.fs.chmod("dist/out", 0o600);
    try child.fs.unlink("generated");
    try child.fs.symlink("generated", "b");
    try child.fs.mkdir("new", 0o750);
    {
        const delta = try child.changes(a);
        defer RepoOverlay.freeDirtyDelta(a, delta);
        try std.testing.expectEqual(6, delta.len);
        for (delta, [_][]const u8{ ".env", "a", "b", "dist/out", "generated", "new" }) |d, path| {
            try std.testing.expectEqualStrings(path, d.path);
        }
        try std.testing.expectEqual(.tombstone, delta[0].op);
        try std.testing.expectEqualStrings("one", delta[1].bytes);
        try std.testing.expectEqualStrings("two", delta[2].bytes);
        try std.testing.expectEqual(0o100600, delta[3].mode);
        try std.testing.expectEqualStrings("dirty", delta[3].bytes);
        try std.testing.expectEqual(.symlink, delta[4].op);
        try std.testing.expectEqualStrings("b", delta[4].target);
        try std.testing.expectEqual(.mkdir, delta[5].op);
        try std.testing.expectEqual(0o040750, delta[5].mode);
    }
    try expectClean(&sibling);
    try expectFile(&sibling, "a", "dirty");
    try expectFile(&sibling, ".env", "local");
    var grandchild = try child.fork();
    defer grandchild.deinit();
    try expectClean(&grandchild);
    try grandchild.fs.rename("dist", "target");
    const moved = try grandchild.changes(a);
    defer RepoOverlay.freeDirtyDelta(a, moved);
    try std.testing.expectEqual(4, moved.len);
    try std.testing.expectEqualStrings("dist", moved[0].path);
    try std.testing.expectEqual(.tombstone, moved[1].op);
    try std.testing.expectEqualStrings("target/out", moved[3].path);
    try std.testing.expectEqualStrings("dirty", moved[3].bytes);
    try expectFile(&child, "dist/out", "dirty");
    try std.testing.expectEqual(0, reader.reads);
}

test "copy verifies lazy reads and shares a bounded cache across names and descendants" {
    const a = std.testing.allocator;
    var reader: TestReader = .{ .corrupt = true };
    var root = try Copy.init(a, try TestReader.base(a), reader.source(), .{ .read_cache_bytes = 3 });
    defer root.deinit();
    var child = try root.fork();
    defer child.deinit();
    try std.testing.expectEqual(3, (try child.fs.getattr("a")).size);
    try std.testing.expectEqual(0, reader.reads);
    try std.testing.expectError(error.CorruptData, root.fs.readFile(a, "a"));
    reader.corrupt = false;
    try expectFile(&child, "alias", "one");
    try expectFile(&root, "a", "one");
    try std.testing.expectError(error.CorruptData, root.fs.readFile(a, "wrong-size"));
    try std.testing.expectEqual(2, reader.reads);
    try expectFile(&root, "b", "two");
    try expectFile(&child, "a", "one");
    try std.testing.expectEqual(4, reader.reads);
    try std.testing.expectEqual(3, root.state.shared.cached_bytes);
    try std.testing.expectError(error.BlobUnavailable, root.fs.readFile(a, "missing"));
    try root.fs.createFile("extra", 0o600, "one");
    try std.testing.expectEqual(1, root.state.shared.blobs.count());
    try expectFile(&child, "alias", "one");
    try std.testing.expectEqual(5, reader.reads);
}

test "copy excludes reverted edits and protects live data at the dirty memory limit" {
    const a = std.testing.allocator;
    var reader: TestReader = .{};
    var root = try Copy.init(a, try TestReader.base(a), reader.source(), .{ .max_dirty_bytes = 3 });
    defer root.deinit();
    try root.fs.createFile("a", 0o644, "one");
    try root.fs.unlink("link");
    try root.fs.symlink("link", "a");
    try expectClean(&root);
    try root.fs.createFile("temp", 0o600, "one");
    try std.testing.expectError(error.OutOfMemory, root.fs.createFile("temp", 0o600, "two"));
    try expectFile(&root, "temp", "one");
    try root.fs.unlink("temp");
    try expectClean(&root);
    var child = try root.fork();
    defer child.deinit();
    try child.fs.unlink("a");
    try child.fs.createFile("a", 0o644, "one");
    try expectClean(&child);
    try std.testing.expectEqual(0, reader.reads);
}

fn testAllocationFailures(a: Allocator) !void {
    var reader: TestReader = .{};
    var root = try Copy.init(a, try TestReader.base(a), reader.source(), .{});
    defer root.deinit();
    const bytes = try root.fs.readFile(a, "a");
    defer a.free(bytes);
    try root.fs.createFile("copy", 0o600, bytes);
    try root.fs.createFile("new", 0o600, "data");
    try root.fs.symlink("sym", "new");
    var child = try root.fork();
    defer child.deinit();
    try child.fs.unlink("new");
    try child.fs.createFile("copy", 0o755, "different");
    const delta = try child.changes(a);
    defer RepoOverlay.freeDirtyDelta(a, delta);
    try std.testing.expectEqual(2, delta.len);
}

test "copy cleanup at every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, testAllocationFailures, .{});
}
