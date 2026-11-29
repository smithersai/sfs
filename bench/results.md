# `sfs` Core Benchmarks (`ReleaseFast`)

- **Repro command:** `cd /Users/williamcory/sfs && ~/.zvm/0.17.1/zig build bench`
- **Artifact:** [`results.json`](file:///Users/williamcory/sfs/bench/results.json)
- **Compiler & build mode:** Zig `0.17.1`, both harness and `sfs_core` compiled `-Doptimize=ReleaseFast` on Apple Silicon (macOS arm64).
- **Methodology & scope:** Measures in-memory core manifest decoding (median of 5 runs), mixed-path `getattr` (100 distinct paths across 100,000 ops), metadata-only `exportDirtySummary` (10,000 ops), overlay clone scaling across `5` / `50` / `200` dirty files (independent of 10,000-file base manifest), and checksummed `WAL2` encode + verify + atomic replay.
- **Limitations:** Synthetic uniform paths, in-memory core only (excludes network RTT to Layer 1 Hub, kernel FUSE/NFSv3 IPC overhead, and spilled-file disk I/O).

| Benchmark | Result | Complexity |
|---|---|---|
| `SFS1` decode (1,000 files, 72.8 KB) | **143.0 µs** (median of 5) | O(total_entries) |
| `SFS1` decode (10,000 files, 728.0 KB) | **1.74 ms** (median of 5) | O(total_entries) |
| `SFS1` decode (50,000 files, 3.64 MB) | **9.05 ms** (median of 5) | O(total_entries) |
| Mixed `getattr` on 10k-file repo (100 paths) | **100.4 ns / op** | O(1) hash lookup |
| Metadata-only `status` (5 / 10k dirty) | **0.17 µs** | O(dirty_entries) |
| Overlay fork (`5` dirty files, 10k base) | **1.82 µs** | O(dirty_entries + dirty_bytes) |
| Overlay fork (`50` dirty files, 10k base) | **17.86 µs** | O(dirty_entries + dirty_bytes) |
| Overlay fork (`200` dirty files, 10k base) | **75.97 µs** | O(dirty_entries + dirty_bytes) |
| Checksummed `WAL2` encode + verify + replay (5 files, 480 B) | **4.40 µs** | O(dirty_entries + dirty_bytes) |
