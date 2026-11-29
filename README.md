# `sfs` / `sfsd` — Smithers Virtual Monorepo Filesystem (Pure Zig + Effect/VibeLang SDK)

Layers 2 & 3 (SrcFS + CitC) of the Smithers CitC Virtual Monorepo architecture.

- **Pure Zig (`0.17.1`, TigerStyle):** Zero Rust, zero `libfuse3.so` C link dependency.
- **Layer 2 (SrcFS):** Compact binary `SFS1` tree manifests in RAM + local disk SHA-256 LRU blob cache, non-enumerable `/s/` root with lazy automount on `/s/<org>/<repo>` and `/s/.stores/pnpm` / `/s/.stores/bun`.
- **Layer 3 (CitC Overlay):** Per-sandbox Copy-on-Write writes, directory renames over lower trees, whiteout tombstones, per-repo write ACLs, `.gitignore`/build-dir scratch redirection (`node_modules`, `.git`, `.jj`, `target`, `dist`, `.zig-cache`), and durable WAL/Hub flush across container sleep/wake.
- **Cross-platform mounts:**
  - **Linux / Cloudflare Containers:** Raw Linux `/dev/fuse` kernel ABI (`src/fuse/linux.zig`) — cross-compiles to static `x86_64-linux-musl`.
  - **macOS:** Built-in localhost RFC 1813 NFSv3 + MOUNTv3 TCP server (`src/nfs/server.zig`) — zero kernel extensions.
  - **Browser:** `sfs_core.wasm` (`wasm32-freestanding`) wrapped by `@smithers/sfs`.
- **Deterministic simulation tested:** `src/core/sim.zig` verifies 2,000+ randomized POSIX + rename + crash/WAL + ACL + scratch ops against an independent oracle with zero memory leaks.
