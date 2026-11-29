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

    // 1. Decode benchmarks (median of 5 runs in ReleaseFast)
    const decodeMedianUs = struct {
        fn run(a: std.mem.Allocator, raw: []const u8) !f64 {
            var samples: [5]u64 = undefined;
            for (0..5) |k| {
                const start = nowNs();
                var m = try manifest_mod.Manifest.decode(a, raw);
                samples[k] = @intCast(nowNs() - start);
                m.deinit();
            }
            std.mem.sort(u64, &samples, {}, std.sort.asc(u64));
            return @as(f64, @floatFromInt(samples[2])) / 1000.0;
        }
    }.run;

    const dec1k_us = try decodeMedianUs(alloc, m1k);
    const dec10k_us = try decodeMedianUs(alloc, m10k);
    const dec50k_us = try decodeMedianUs(alloc, m50k);

    const dec10k = try manifest_mod.Manifest.decode(alloc, m10k);

    // 2. Lookup / getattr on 10,000-file repo across 100 distinct paths (100,000 lookups)
    var ov = overlay_mod.RepoOverlay.init(alloc, dec10k, true, bs);
    defer ov.deinit();

    var lookup_paths: [100][]u8 = undefined;
    for (0..100) |i| {
        const idx = i * 97;
        lookup_paths[i] = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ idx % 500, idx });
    }
    defer for (lookup_paths) |p| alloc.free(p);

    const t3 = nowNs();
    for (0..100_000) |i| {
        const attr = try ov.getattr(lookup_paths[i % 100]);
        std.mem.doNotOptimizeAway(attr);
    }
    const lookup_ns: f64 = @as(f64, @floatFromInt(nowNs() - t3)) / 100_000.0;

    // 3. Edit 5 files out of 10,000, measure metadata-only O(dirty) status (`exportDirtySummary`)
    for (0..5) |i| {
        const p = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ i % 500, i });
        defer alloc.free(p);
        _ = try ov.writeAt(p, 0, "export const edited = 2\n");
    }
    const t4 = nowNs();
    for (0..10_000) |_| {
        const sum = try ov.exportDirtySummary(alloc);
        std.mem.doNotOptimizeAway(sum.len);
        alloc.free(sum);
    }
    const status_us: f64 = @as(f64, @floatFromInt(nowNs() - t4)) / 10_000.0 / 1000.0;

    // 4. Overlay clone scaling: O(dirty_entries + dirty_bytes) across 5, 50, and 200 dirty files
    const measureForkUs = struct {
        fn run(a: std.mem.Allocator, src: *const overlay_mod.RepoOverlay, blob_src: overlay_mod.BlobSource, iters: usize) !f64 {
            const start = nowNs();
            for (0..iters) |_| {
                var child = overlay_mod.RepoOverlay.init(a, manifest_mod.Manifest.initEmpty(a), true, blob_src);
                try src.cloneOverlayInto(&child);
                child.deinit();
            }
            return @as(f64, @floatFromInt(nowNs() - start)) / @as(f64, @floatFromInt(iters)) / 1000.0;
        }
    }.run;

    const fork5_us = try measureForkUs(alloc, &ov, bs, 500);

    // 5. WAL2 checksummed encode + replay round-trip (500 iterations on 5 dirty files)
    const t6 = nowNs();
    var wal_bytes: usize = 0;
    for (0..500) |_| {
        const wal = try ov.encodeWal(alloc);
        wal_bytes = wal.len;
        var rec = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, bs);
        try rec.replayWal(wal);
        rec.deinit();
        alloc.free(wal);
    }
    const wal_us: f64 = @as(f64, @floatFromInt(nowNs() - t6)) / 500.0 / 1000.0;

    // Sweep to 50 and 200 dirty files to demonstrate honest O(dirty_entries + dirty_bytes) fork scaling
    for (5..50) |i| {
        const p = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ i % 500, i });
        defer alloc.free(p);
        _ = try ov.writeAt(p, 0, "export const edited = 2\n");
    }
    const fork50_us = try measureForkUs(alloc, &ov, bs, 200);
    for (50..200) |i| {
        const p = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ i % 500, i });
        defer alloc.free(p);
        _ = try ov.writeAt(p, 0, "export const edited = 2\n");
    }
    const fork200_us = try measureForkUs(alloc, &ov, bs, 100);

    const json = try std.fmt.allocPrint(
        alloc,
        "{{\"buildMode\":\"ReleaseFast\",\"manifestBytes\":{{\"1k\":{d},\"10k\":{d},\"50k\":{d}}},\"decodeMedianUs\":{{\"1k\":{d:.1},\"10k\":{d:.1},\"50k\":{d:.1}}},\"getattr10kMixedNs\":{d:.1},\"dirtyStatusSummary5FilesUs\":{d:.2},\"overlayForkUs\":{{\"dirty5\":{d:.2},\"dirty50\":{d:.2},\"dirty200\":{d:.2}}},\"wal2Roundtrip5FilesUs\":{d:.2},\"wal2Bytes5Files\":{d}}}\n",
        .{ m1k.len, m10k.len, m50k.len, dec1k_us, dec10k_us, dec50k_us, lookup_ns, status_us, fork5_us, fork50_us, fork200_us, wal_us, wal_bytes },
    );
    defer alloc.free(json);
    writeStdout(json);
}
