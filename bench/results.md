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

# Three agents in one repository

`bench/three-agents.sh <repository> npm <scratch directory>` runs three agents at once, each in its own branch: `npm ci`, one edit, build, search the whole folder, type check and test. It does so in three workspace folders, then in three `git worktree` folders. Repository: hono. Package caches are warm for both.

To repeat it on a clean Mac: `gh workflow run macos.yml -f three-agents=true`. The job uploads one JSON object for each half.

Baseline of 2026-12-21, before any optimization. Apple Silicon, macOS 27.2, `ReleaseFast`, two runs. Load average before the workspace half was 2.4 in run 1 and 3.9 in run 2, where other tests ran on the machine.

| | `git worktree` | Workspace | Ratio |
| --- | ---: | ---: | ---: |
| Disk, all three | 3,413 MB | 1,013 MB | 0.30 |
| Install | 16.5 / 15.8 s | 47.5 / 52.5 s | 2.9 / 3.3 |
| Build | 3.4 / 3.1 s | 3.9 / 4.4 s | 1.2 / 1.5 |
| Search | 19.7 / 19.8 s | 26.8 / 32.0 s | 1.4 / 1.6 |
| Type check and test | 6.6 / 6.5 s | 6.6 / 8.2 s | 1.0 / 1.3 |
| Whole run | 46.1 / 45.2 s | 85.1 / 97.6 s | 1.8 / 2.2 |

Disk is the size of all distinct physical extents (`bench/disk-extents.c`). Run 1 measured 1,242 MB, because files with several names were not shared yet; the table shows run 2.

One install alone takes 24 s in the workspace. Three at once take 50 s each, so installs mostly wait for one another. A sample of the daemon during an install shows its threads waiting for `Fs.mu` or in `openat`, `clonefileat`, `fstatat`, `close`, `renameat`, `pwrite`, `fchmodat` and `setattrlistat`, most of them called with that lock held.

| Call | Work that may be avoidable |
| --- | --- |
| WRITE | Opens and closes the local file each time, and reads its attributes again for the reply. `wsize` is 64 KiB |
| CREATE | Looks for the name, opens, reads attributes, closes, reads the parent's attributes, and drops the parent's listing |
| LOOKUP of an absent name | Not remembered; each asks the volume |
| All | One lock for every folder, held during system calls, folder scans and the write of `branch.json` |
| COMMIT, REMOVE | `fsync` for each file outside tool folders; a deletion also writes a log record and renames |
| Sharing | Reads and hashes each file two seconds after its last write, while the install still runs |
| READDIRPLUS, SETATTR | Attributes for each entry under the lock; three or four SETATTR for each new file |

## After the optimizations

Same day, repository and machine. Old `main` (`1a358f01`) and the optimized build took turns three times, each with a fresh home. Three installs at once, three searches at once, one search, `git status`, then `rm -rf node_modules`. Load average was 3 to 7, from other work. Median, with the lowest and highest in brackets.

| | Before | After | Change |
| --- | ---: | ---: | ---: |
| Three installs | 53.5 s (48.4–58.5) | 37.1 s (35.4–38.2) | −31 % |
| Three searches | 31.4 s (28.2–33.0) | 25.6 s (25.6–26.0) | −18 % |
| One search | 21.8 s (21.6–22.1) | 23.7 s (23.7–23.9) | **+9 %** |
| `git status` | 0.08 s | 0.08 s | same |
| `rm -rf node_modules` | 16.9 s (15.8–18.7) | 15.7 s (15.5–16.5) | −7 % |

One search alone got slower. The cause is not known. It is not the larger transfer size: with 64 KiB instead of 256 KiB it takes 23.9 s.

Against `git worktree` above, three installs still take about twice as long, in exchange for 70 % less disk.
