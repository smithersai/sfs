# `sfs` / `sfsd` — Smithers Virtual Monorepo Filesystem (Pure Zig + Lean 4 + Effect/VibeLang SDK)

Layers 2 & 3 (SrcFS + CitC) of the Smithers CitC Virtual Monorepo architecture.

- **Pure Zig `0.17.1` (TigerStyle):** Zero Rust, zero `libfuse3.so` C link dependency.
- **Layer 2 (SrcFS):** Compact binary `SFS1` tree manifests in RAM + bounded-capacity SHA-256 LRU disk cache with corruption detection (`src/disk_store.zig`) + `POST /v1/blobs/batch` sibling prefetching + non-enumerable `/s/` root with lazy automount on `/s/<org>/<repo>` and `/s/.stores/pnpm` / `/s/.stores/bun`.
- **Layer 3 (CitC Overlay):** Disk-spilled Copy-on-Write dirty files (`DiskOverlayStore`), directory renames over lower read-only trees, whiteout tombstones, per-repo write ACLs, scratch redirection (`node_modules`, `.git`, `.jj`, `target`, `dist`, `.zig-cache`), durable WAL/Hub flush across container sleep/wake, and live `rebind`.
- **Cross-platform mounts:**
  - **Linux / Cloudflare Containers:** Raw Linux `/dev/fuse` kernel ABI (`src/fuse/linux.zig`) mounting directly via `mount(2)` — cross-compiles to static `x86_64-linux-musl`.
  - **macOS:** Built-in localhost RFC 1813 NFSv3 + MOUNTv3 TCP server (`src/nfs/server.zig`) — zero kernel extensions.
  - **Browser:** **8.7 KB** `sfs_core.wasm` (`wasm32-freestanding`) wrapped by `@smithers/sfs`.
- **Formally verified in Lean 4 (`formal/SfsFormal/Overlay.lean`):** 11 machine-checked zero-`sorry` theorems verifying tombstone shadowing, read-your-writes, directory-recreate non-resurrection, read-only ACLs, scratch isolation, `advanceBase`, and WAL crash-recovery equivalence.
- **Verification suites:** `zig build test`, `zig build fuzz` (40,000-case state-machine + wire-protocol fuzzer), `zig build bench` ([results.md](bench/results.md)), macOS E2E (`sdk/effect`), and live Linux kernel `/dev/fuse` E2E (`scripts/e2e-linux-fuse.mjs`).
