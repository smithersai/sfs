# `sfs` Reproducible Benchmarks

## Environment & Reproduction

- **Command:** `cd /Users/williamcory/sfs && zig build bench` (Zig `0.17.1`, `-Doptimize=ReleaseFast`)
- **Raw artifact:** [results.json](file:///Users/williamcory/sfs/bench/results.json)
- **Workload:** Synthetic repositories with 1,000, 10,000, and 50,000 files (`20` files/dir), `SFS1` binary manifest decode into RAM inode/dir index, 100,000 `getattr()` lookups on the 10k-file repo, 10,000 `exportDirtyDelta()` calls with 5 dirty files, 1,000 `cloneOverlayInto()` forks, and 1,000 `WAL1` encode+replay round-trips.

## Results (Apple Silicon macOS, ReleaseFast)

| Metric | Measured Result |
|---|---|
| `SFS1` manifest size (1k / 10k / 50k files) | **72.8 KB** / **728 KB** / **3.64 MB** |
| `SFS1` decode into RAM index (1k / 10k / 50k files) | **173 µs** / **1.12 ms** / **10.56 ms** |
| `getattr` / `lookup` latency (10,000-file repo) | **57.3 ns** (~17.5M ops/sec) |
| O(dirty) `status` / `fsmonitor` (10,000-file repo, 5 dirty files) | **0.57 µs** |
| O(1) sandbox overlay fork (5 dirty files) | **1.26 µs** |
| `WAL1` encode + replay round-trip (5 dirty files) | **1.74 µs** (**448 bytes**) |

## Honest Limitations

- These microbenchmarks measure the **in-process `sfs_core` engine** (RAM tree, CoW overlay, WAL codec) and exclude kernel VFS syscall crossing (`/dev/fuse` or loopback NFSv3) and cold-miss network RTT to a remote Hub/R2.
- Cold blob fetch latency depends on network RTT to Layer 1; batch sibling prefetching (`POST /v1/blobs/batch`) amortizes RTT across directory reads.
- `bench.zig` uses inline 24-byte dirty payloads; multi-MB dirty files spill to local disk via `DiskOverlayStore` (`--overlay-dir`), bounded by local NVMe bandwidth.
