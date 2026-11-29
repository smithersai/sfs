//! Reproducible Performance & Space-Efficiency Benchmark Suite (`zig build bench`).
//!
//! Measures:
//! 1. SFS1 manifest decode throughput (1k, 10k, 50k files) + encoded manifest byte size
//! 2. RAM `lookup` / `getattr` throughput on a 10,000-file repo
//! 3. O(dirty) `exportDirtyDelta` (`status`/`fsmonitor`) latency on a 10,000-file repo with 5 dirty files
//! 4. O(1) sandbox overlay clone latency (`cloneOverlayInto`) vs full copy
//! 5. WAL1 encode + replay latency (container sleep/wake recovery)

const std = @import("std");
const c = std.c;
const core = @import("sfs_core");

const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

fn nowNs() i128 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.MONOTONIC, &ts);
    return @as(i128, ts.sec) * 1_000_000_000 + @as(i128, ts.nsec);
}

fn writeStdout(msg: []const u8) void {
    _ = c.write(1, msg.ptr, msg.len);
}

fn buildSyntheticManifest(alloc: std.mem.Allocator, file_count: usize) ![]u8 {
    var entries: std.ArrayListUnmanaged(manifest_mod.Entry) = .empty;
    defer {
        for (entries.items) |e| alloc.free(e.path);
        entries.deinit(alloc);
    }

    const dir_count = @max(@as(usize, 1), file_count / 20);
    for (0..dir_count) |d| {
        const dp = try std.fmt.allocPrint(alloc, "pkg{d:0>4}", .{d});
        try entries.append(alloc, .{
            .kind = .dir,
            .mode = 0o040755,
            .size = 0,
            .sha256 = manifest_mod.zero_sha256,
            .path = dp,
            .target = "",
        });
    }
    const sha = overlay_mod.computeSha256("export const bench = 1\n");
    for (0..file_count) |i| {
        const fp = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ i % dir_count, i });
        try entries.append(alloc, .{
            .kind = .file,
            .mode = 0o100644,
            .size = 23,
            .sha256 = sha,
            .path = fp,
            .target = "",
        });
    }
    return manifest_mod.encode(alloc, entries.items);
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;

    const Dummy = struct {
        fn readBlob(_: *anyopaque, a: std.mem.Allocator, _: [32]u8) overlay_mod.FsError![]u8 {
            return a.dupe(u8, "export const bench = 1\n");
        }
    };
    var d: u8 = 0;
    const bs = overlay_mod.BlobSource{ .ctx = &d, .readFn = Dummy.readBlob };

    const m1k = try buildSyntheticManifest(alloc, 1_000);
    defer alloc.free(m1k);
    const m10k = try buildSyntheticManifest(alloc, 10_000);
    defer alloc.free(m10k);
    const m50k = try buildSyntheticManifest(alloc, 50_000);
    defer alloc.free(m50k);

    // 1. Decode benchmarks
    const t0 = nowNs();
    var dec1k = try manifest_mod.Manifest.decode(alloc, m1k);
    const dec1k_us: f64 = @as(f64, @floatFromInt(nowNs() - t0)) / 1000.0;
    dec1k.deinit();

    const t1 = nowNs();
    const dec10k = try manifest_mod.Manifest.decode(alloc, m10k);
    const dec10k_us: f64 = @as(f64, @floatFromInt(nowNs() - t1)) / 1000.0;

    const t2 = nowNs();
    var dec50k = try manifest_mod.Manifest.decode(alloc, m50k);
    const dec50k_us: f64 = @as(f64, @floatFromInt(nowNs() - t2)) / 1000.0;
    dec50k.deinit();

    // 2. Lookup / getattr on 10,000-file repo (100,000 lookups)
    var ov = overlay_mod.RepoOverlay.init(alloc, dec10k, true, bs);
    defer ov.deinit();

    const t3 = nowNs();
    for (0..100_000) |_| {
        const attr = try ov.getattr("pkg0010/file_00010.ts");
        std.mem.doNotOptimizeAway(attr);
    }
    const lookup_ns: f64 = @as(f64, @floatFromInt(nowNs() - t3)) / 100_000.0;

    // 3. Edit 5 files out of 10,000, measure O(dirty) status (`exportDirtyDelta`) over 10,000 iterations
    for (0..5) |i| {
        const p = try std.fmt.allocPrint(alloc, "pkg0000/file_{d:0>5}.ts", .{i * 500});
        defer alloc.free(p);
        _ = try ov.writeAt(p, 0, "export const edited = 2\n");
    }
    const t4 = nowNs();
    for (0..10_000) |_| {
        const delta = try ov.exportDirtyDelta(alloc);
        std.mem.doNotOptimizeAway(delta.len);
        overlay_mod.RepoOverlay.freeDirtyDelta(alloc, delta);
    }
    const status_us: f64 = @as(f64, @floatFromInt(nowNs() - t4)) / 10_000.0 / 1000.0;

    // 4. O(1) overlay clone (`cloneOverlayInto`, 1,000 forks)
    const t5 = nowNs();
    for (0..1_000) |_| {
        var child = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, bs);
        try ov.cloneOverlayInto(&child);
        child.deinit();
    }
    const fork_us: f64 = @as(f64, @floatFromInt(nowNs() - t5)) / 1_000.0 / 1000.0;

    // 5. WAL encode + replay round-trip (1,000 iterations)
    const t6 = nowNs();
    var wal_bytes: usize = 0;
    for (0..1_000) |_| {
        const wal = try ov.encodeWal(alloc);
        wal_bytes = wal.len;
        var rec = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, bs);
        try rec.replayWal(wal);
        rec.deinit();
        alloc.free(wal);
    }
    const wal_us: f64 = @as(f64, @floatFromInt(nowNs() - t6)) / 1_000.0 / 1000.0;

    const json = try std.fmt.allocPrint(
        alloc,
        "{{\"manifestBytes\":{{\"1k\":{d},\"10k\":{d},\"50k\":{d}}},\"decodeUs\":{{\"1k\":{d:.1},\"10k\":{d:.1},\"50k\":{d:.1}}},\"getattr10kNs\":{d:.1},\"dirtyStatus10k5FilesUs\":{d:.2},\"overlayFork5FilesUs\":{d:.2},\"walRoundtrip5FilesUs\":{d:.2},\"walBytes5Files\":{d}}}\n",
        .{ m1k.len, m10k.len, m50k.len, dec1k_us, dec10k_us, dec50k_us, lookup_ns, status_us, fork_us, wal_us, wal_bytes },
    );
    defer alloc.free(json);
    writeStdout(json);
}
