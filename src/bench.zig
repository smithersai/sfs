//! Reproducible Performance & Space-Efficiency Benchmark Suite (`zig build bench`).
//!
//! Follows `evmts/benchmark-methodology`:
//!   - Explicit warmup phase before every timed measurement
//!   - Per-sample monotonic nanosecond timings (`CLOCK_MONOTONIC`)
//!   - Reports min, p50, p95, p99, mean latency and throughput (ops/sec)
//!
//! Measures:
//! 1. SFS1 manifest decode throughput (1k, 10k, 50k files) + encoded manifest byte size
//! 2. RAM `lookup` / `getattr` throughput on a 10,000-file repo
//! 3. O(dirty) `exportDirtySummary` (`status`/`fsmonitor`) latency on a 10,000-file repo with 5 dirty files
//! 4. Overlay clone scaling (`cloneOverlayInto`) across 5, 50, and 200 dirty files
//! 5. Checksummed `WAL2` encode + verify + atomic replay round-trip (container sleep/wake recovery)

const std = @import("std");
const c = std.c;
const core = @import("sfs_core");

const manifest_mod = core.manifest;
const overlay_mod = core.overlay;

const BenchStats = struct {
    name: []const u8,
    warmup: usize,
    samples: usize,
    batch_ops: usize,
    min_ns: f64,
    p50_ns: f64,
    p95_ns: f64,
    iqr_ns: f64,
    p99_ns: f64,
    mean_ns: f64,
    ops_per_sec: f64,
};

fn nowNs() i128 {
    var ts: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.MONOTONIC, &ts);
    return @as(i128, ts.sec) * 1_000_000_000 + @as(i128, ts.nsec);
}

fn writeStdout(msg: []const u8) void {
    _ = c.write(1, msg.ptr, msg.len);
}

fn percentileIdx(len: usize, pct: usize) usize {
    if (len == 0) return 0;
    const rank = (len * pct + 99) / 100;
    if (rank == 0) return 0;
    return @min(len - 1, rank - 1);
}

fn summarizeSamples(
    name: []const u8,
    warmup: usize,
    batch_ops: usize,
    samples: []u64,
) BenchStats {
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    var total_ns: u128 = 0;
    for (samples) |s| total_ns += s;
    const denom_ops: f64 = @floatFromInt(batch_ops);
    const total_ops: f64 = @as(f64, @floatFromInt(samples.len)) * denom_ops;
    const mean_ns: f64 = @as(f64, @floatFromInt(total_ns)) / total_ops;
    const ops_per_sec: f64 = if (total_ns > 0) (total_ops * 1_000_000_000.0) / @as(f64, @floatFromInt(total_ns)) else 0.0;
    return .{
        .name = name,
        .warmup = warmup,
        .samples = samples.len,
        .batch_ops = batch_ops,
        .min_ns = @as(f64, @floatFromInt(samples[0])) / denom_ops,
        .p50_ns = @as(f64, @floatFromInt(samples[percentileIdx(samples.len, 50)])) / denom_ops,
        .p95_ns = @as(f64, @floatFromInt(samples[percentileIdx(samples.len, 95)])) / denom_ops,
        .iqr_ns = @as(f64, @floatFromInt(samples[percentileIdx(samples.len, 75)] - samples[percentileIdx(samples.len, 25)])) / denom_ops,
        .p99_ns = @as(f64, @floatFromInt(samples[percentileIdx(samples.len, 99)])) / denom_ops,
        .mean_ns = mean_ns,
        .ops_per_sec = ops_per_sec,
    };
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

fn benchDecode(alloc: std.mem.Allocator, name: []const u8, raw: []const u8, warmup: usize, comptime sample_count: usize) !BenchStats {
    {
        var decoded = try manifest_mod.Manifest.decode(alloc, raw);
        defer decoded.deinit();
        const encoded = try manifest_mod.encode(alloc, decoded.entries);
        defer alloc.free(encoded);
        if (!std.mem.eql(u8, encoded, raw)) return error.ManifestParity;
    }
    for (0..warmup) |_| {
        var m = try manifest_mod.Manifest.decode(alloc, raw);
        std.mem.doNotOptimizeAway(m.entries.len);
        m.deinit();
    }
    var samples: [sample_count]u64 = undefined;
    for (0..sample_count) |k| {
        const start = nowNs();
        var m = try manifest_mod.Manifest.decode(alloc, raw);
        samples[k] = @intCast(nowNs() - start);
        std.mem.doNotOptimizeAway(m.entries.len);
        m.deinit();
    }
    return summarizeSamples(name, warmup, 1, &samples);
}

fn benchFork(
    alloc: std.mem.Allocator,
    name: []const u8,
    src: *const overlay_mod.RepoOverlay,
    blob_src: overlay_mod.BlobSource,
    warmup: usize,
    comptime sample_count: usize,
    batch_ops: usize,
) !BenchStats {
    for (0..warmup) |_| {
        var child = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, blob_src);
        try src.cloneOverlayInto(&child);
        child.deinit();
    }
    var samples: [sample_count]u64 = undefined;
    for (0..sample_count) |k| {
        const start = nowNs();
        for (0..batch_ops) |_| {
            var child = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, blob_src);
            try src.cloneOverlayInto(&child);
            child.deinit();
        }
        samples[k] = @intCast(nowNs() - start);
    }
    return summarizeSamples(name, warmup, batch_ops, &samples);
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

    // 1. SFS1 decode benchmarks (with explicit warmup + p50/p95/p99/ops/sec)
    const dec1k = try benchDecode(alloc, "sfs1_decode_1k", m1k, 5, 25);
    const dec10k = try benchDecode(alloc, "sfs1_decode_10k", m10k, 3, 15);
    const dec50k = try benchDecode(alloc, "sfs1_decode_50k", m50k, 2, 9);

    const dec10k_manifest = try manifest_mod.Manifest.decode(alloc, m10k);

    // 2. Lookup / getattr on 10,000-file repo across 100 distinct paths (warmup + 100 samples x 1,000 ops)
    var ov = overlay_mod.RepoOverlay.init(alloc, dec10k_manifest, true, bs);
    defer ov.deinit();

    var lookup_paths: [100][]u8 = undefined;
    for (0..100) |i| {
        const idx = i * 97;
        lookup_paths[i] = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ idx % 500, idx });
    }
    defer for (lookup_paths) |p| alloc.free(p);

    for (0..10_000) |i| {
        const attr = try ov.getattr(lookup_paths[i % 100]);
        std.mem.doNotOptimizeAway(attr);
    }
    var lookup_samples: [100]u64 = undefined;
    for (0..100) |k| {
        const start = nowNs();
        for (0..1_000) |i| {
            const attr = try ov.getattr(lookup_paths[(k * 13 + i) % 100]);
            std.mem.doNotOptimizeAway(attr);
        }
        lookup_samples[k] = @intCast(nowNs() - start);
    }
    const getattr_stats = summarizeSamples("getattr_10k_mixed", 10_000, 1_000, &lookup_samples);

    // 3. Edit 5 files out of 10,000, measure metadata-only O(dirty) status (`exportDirtySummary`)
    for (0..5) |i| {
        const p = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ i % 500, i });
        defer alloc.free(p);
        _ = try ov.writeAt(p, 0, "export const edited = 2\n");
    }
    for (0..1_000) |_| {
        const sum = try ov.exportDirtySummary(alloc);
        std.mem.doNotOptimizeAway(sum.len);
        alloc.free(sum);
    }
    var status_samples: [100]u64 = undefined;
    for (0..100) |k| {
        const start = nowNs();
        for (0..100) |_| {
            const sum = try ov.exportDirtySummary(alloc);
            std.mem.doNotOptimizeAway(sum.len);
            alloc.free(sum);
        }
        status_samples[k] = @intCast(nowNs() - start);
    }
    const status_stats = summarizeSamples("dirty_status_summary_5", 1_000, 100, &status_samples);

    // 4. Overlay clone scaling: O(dirty_entries + dirty_bytes) across 5, 50, and 200 dirty files
    const fork5 = try benchFork(alloc, "overlay_fork_dirty5", &ov, bs, 25, 50, 10);

    // 5. WAL2 checksummed encode + verify + replay round-trip (warmup + 50 samples x 10 ops)
    var wal_bytes: usize = 0;
    for (0..25) |_| {
        const wal = try ov.encodeWal(alloc);
        wal_bytes = wal.len;
        var rec = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, bs);
        try rec.replayWal(wal);
        rec.deinit();
        alloc.free(wal);
    }
    var wal_samples: [50]u64 = undefined;
    for (0..50) |k| {
        const start = nowNs();
        for (0..10) |_| {
            const wal = try ov.encodeWal(alloc);
            wal_bytes = wal.len;
            var rec = overlay_mod.RepoOverlay.init(alloc, manifest_mod.Manifest.initEmpty(alloc), true, bs);
            try rec.replayWal(wal);
            rec.deinit();
            alloc.free(wal);
        }
        wal_samples[k] = @intCast(nowNs() - start);
    }
    const wal_stats = summarizeSamples("wal2_roundtrip_5", 25, 10, &wal_samples);

    // Sweep to 50 and 200 dirty files to demonstrate honest O(dirty_entries + dirty_bytes) fork scaling
    for (5..50) |i| {
        const p = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ i % 500, i });
        defer alloc.free(p);
        _ = try ov.writeAt(p, 0, "export const edited = 2\n");
    }
    const fork50 = try benchFork(alloc, "overlay_fork_dirty50", &ov, bs, 15, 40, 5);
    for (50..200) |i| {
        const p = try std.fmt.allocPrint(alloc, "pkg{d:0>4}/file_{d:0>5}.ts", .{ i % 500, i });
        defer alloc.free(p);
        _ = try ov.writeAt(p, 0, "export const edited = 2\n");
    }
    const fork200 = try benchFork(alloc, "overlay_fork_dirty200", &ov, bs, 10, 25, 4);

    const all_stats = [_]BenchStats{
        dec1k,
        dec10k,
        dec50k,
        getattr_stats,
        status_stats,
        fork5,
        fork50,
        fork200,
        wal_stats,
    };

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(alloc);

    const header = try std.fmt.allocPrint(
        alloc,
        "{{\"buildMode\":\"ReleaseFast\",\"manifestBytes\":{{\"1k\":{d},\"10k\":{d},\"50k\":{d}}},\"decodeMedianUs\":{{\"1k\":{d:.1},\"10k\":{d:.1},\"50k\":{d:.1}}},\"getattr10kMixedNs\":{d:.1},\"dirtyStatusSummary5FilesUs\":{d:.2},\"overlayForkUs\":{{\"dirty5\":{d:.2},\"dirty50\":{d:.2},\"dirty200\":{d:.2}}},\"wal2Roundtrip5FilesUs\":{d:.2},\"wal2Bytes5Files\":{d},\"benchmarks\":[",
        .{
            m1k.len,
            m10k.len,
            m50k.len,
            dec1k.p50_ns / 1000.0,
            dec10k.p50_ns / 1000.0,
            dec50k.p50_ns / 1000.0,
            getattr_stats.p50_ns,
            status_stats.p50_ns / 1000.0,
            fork5.p50_ns / 1000.0,
            fork50.p50_ns / 1000.0,
            fork200.p50_ns / 1000.0,
            wal_stats.p50_ns / 1000.0,
            wal_bytes,
        },
    );
    defer alloc.free(header);
    try out.appendSlice(alloc, header);

    for (all_stats, 0..) |st, idx| {
        const entry = try std.fmt.allocPrint(
            alloc,
            "{s}{{\"name\":\"{s}\",\"warmup\":{d},\"samples\":{d},\"batchOps\":{d},\"minUs\":{d:.3},\"p50Us\":{d:.3},\"p95Us\":{d:.3},\"iqrUs\":{d:.3},\"p99Us\":{d:.3},\"meanUs\":{d:.3},\"opsPerSec\":{d:.1}}}",
            .{
                if (idx == 0) "" else ",",
                st.name,
                st.warmup,
                st.samples,
                st.batch_ops,
                st.min_ns / 1000.0,
                st.p50_ns / 1000.0,
                st.p95_ns / 1000.0,
                st.iqr_ns / 1000.0,
                st.p99_ns / 1000.0,
                st.mean_ns / 1000.0,
                st.ops_per_sec,
            },
        );
        defer alloc.free(entry);
        try out.appendSlice(alloc, entry);
    }
    try out.appendSlice(alloc, "]}\n");
    writeStdout(out.items);
}
