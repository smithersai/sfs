# `sfs` Core Benchmarks (`ReleaseFast`)

- **Repro command:** `zig build bench` (optionally redirect to `bench/results.json`: `zig build bench > bench/results.json`)
- **Artifact:** [`results.json`](results.json)
- **Compiler & build mode:** Zig `0.17.1`, both harness (`src/bench.zig`) and `sfs_core` compiled `-Doptimize=ReleaseFast` on Apple Silicon (macOS arm64).
- **Methodology & scope:** Follows `evmts/benchmark-methodology` — explicit warmup phase before every timed benchmark, monotonic nanosecond timing (`CLOCK_MONOTONIC`), reporting `min`, `p50`, `p95`, `p99`, `mean` latency and throughput (`ops/sec`). Covers `SFS1` manifest decoding (`1k` / `10k` / `50k` files), mixed-path `getattr` (`100` distinct paths across `100,000` ops), metadata-only `exportDirtySummary` (`10,000` ops), overlay clone scaling across `5` / `50` / `200` dirty files (independent of `10,000`-file base manifest), and checksummed `WAL2` encode + verify + atomic replay.
- **Limitations:** Synthetic uniform paths, in-memory core only (excludes network RTT to Layer 1 Hub, kernel FUSE/NFSv3 IPC overhead, and spilled-file disk I/O).

| Benchmark | Warmup | Samples × Batch | p50 | p95 | p99 | Throughput (ops/sec) | Complexity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `sfs1_decode_1k` (72.8 KB) | 5 | 25 × 1 | **165.0 µs** | 635.0 µs | 1,024.0 µs | 4,106 | O(total_entries) |
| `sfs1_decode_10k` (728.0 KB) | 3 | 15 × 1 | **1.74 ms** | 2.46 ms | 2.46 ms | 545 | O(total_entries) |
| `sfs1_decode_50k` (3.64 MB) | 2 | 9 × 1 | **11.76 ms** | 13.05 ms | 13.05 ms | 90 | O(total_entries) |
| `getattr_10k_mixed` (100 paths) | 10,000 | 100 × 1,000 | **94.0 ns** | 95.0 ns | 96.0 ns | 10,626,993 | O(1) hash lookup |
| `dirty_status_summary_5` (5 / 10k dirty) | 1,000 | 100 × 100 | **0.14 µs** | 0.15 µs | 0.15 µs | 6,978,367 | O(dirty_entries) |
| `overlay_fork_dirty5` (10k base) | 25 | 50 × 10 | **1.70 µs** | 1.80 µs | 2.10 µs | 576,701 | O(dirty_entries + dirty_bytes) |
| `overlay_fork_dirty50` (10k base) | 15 | 40 × 5 | **17.00 µs** | 18.40 µs | 19.00 µs | 57,670 | O(dirty_entries + dirty_bytes) |
| `overlay_fork_dirty200` (10k base) | 10 | 25 × 4 | **63.00 µs** | 71.25 µs | 445.00 µs | 12,700 | O(dirty_entries + dirty_bytes) |
| `wal2_roundtrip_5` (5 files, 480 B) | 25 | 50 × 10 | **4.00 µs** | 4.10 µs | 4.10 µs | 250,000 | O(dirty_entries + dirty_bytes) |
