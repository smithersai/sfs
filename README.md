# `sfs` / `sfsd` — Smithers Virtual Monorepo Filesystem (Pure Zig + Lean 4 + Effect/VibeLang SDK)

Layers 2 & 3 (SrcFS + CitC) of the Smithers CitC Virtual Monorepo architecture.

## Architecture

- **Pure Zig `0.17.1` (TigerStyle):** Zero Rust, zero `libfuse3.so` C link dependency.
- **Layer 2 (SrcFS):** Compact binary `SFS1` tree manifests in RAM + bounded-capacity SHA-256 LRU disk cache with corruption detection (`src/disk_store.zig`) + `POST /v1/blobs/batch` sibling prefetching + non-enumerable `/s/` root with lazy automount on `/s/<org>/<repo>` and `/s/.stores/pnpm` / `/s/.stores/bun`.
- **Layer 3 (CitC Overlay):** Disk-spilled Copy-on-Write dirty files (`DiskOverlayStore`), directory renames over lower read-only trees, whiteout tombstones, per-repo write ACLs, scratch redirection (`node_modules`, `.git`, `.jj`, `.zig-cache`, `zig-out`, `target`, `dist`, `.next`, `.flows`), durable `WAL2`/Hub flush across container sleep/wake, and atomic live `rebind`.
- **Cross-platform mounts:**
  - **Linux / Cloudflare Containers:** Raw Linux `/dev/fuse` kernel ABI (`src/fuse/linux.zig`) mounting directly via `mount(2)` — cross-compiles to static `x86_64-linux-musl` and `aarch64-linux-musl`.
  - **macOS:** Built-in localhost RFC 1813 NFSv3 + MOUNTv3 TCP server (`src/nfs/server.zig`) — zero kernel extensions (`macFUSE` not required).
  - **Browser:** **~10.2 KB** `sfs_core.wasm` (`wasm32-freestanding`, `ReleaseSmall`) wrapped by `@smithers/sfs`.
- **Formally verified in Lean 4 (`formal/SfsFormal/Overlay.lean`):** 15 machine-checked zero-`sorry` theorems verifying tombstone shadowing, non-directory replacement ancestor shadowing, read-your-writes, directory-recreate non-resurrection, read-only ACLs (create, unlink, mkdir), scratch isolation, `advanceBase`, and WAL crash-recovery equivalence.

## Requirements

- Zig `0.17.1` (see [`build.zig.zon`](build.zig.zon))
- Node.js `>=22.19.0` + `pnpm` for [`sdk/effect`](sdk/effect) (`@smithers/sfs`)
- Lean 4 toolchain (`lake`) for formal proof verification (see [`formal/lean-toolchain`](formal/lean-toolchain))

## Build & Verification

```bash
# Build native `sfs` + `sfsd` binaries (zig-out/bin/)
zig build

# Build browser WASM core (zig-out/bin/sfs_core.wasm)
zig build wasm

# Cross-compile static Linux FUSE binary (for Cloudflare Containers / Linux hosts)
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe -p zig-out-linux

# Run core, simulation, NFSv3, Linux FUSE, disk store, HTTP, and control-plane tests
zig build test

# Run 45,000-case wire-protocol & stateful oracle fuzzer
zig build fuzz

# Run reproducible benchmarks (see bench/results.md)
zig build bench

# Machine-check all 15 Lean 4 theorems (0 sorry)
(cd formal && lake build)
```

### Effect SDK (`sdk/effect`)

```bash
cd sdk/effect
pnpm install
pnpm run build

# Standalone SDK + WASM unit tests (requires `zig build wasm`)
pnpm run check:unit && pnpm run test:unit

# Full CitC E2E suite (requires sibling `../hub` built with `pnpm run build`,
# native `zig build`, `zig build wasm`, and Linux `zig build -Dtarget=x86_64-linux-musl -p zig-out-linux`)
pnpm run check && pnpm test
```

For live Linux kernel `/dev/fuse` E2E verification on Linux hosts, see [`scripts/e2e-linux-fuse.mjs`](scripts/e2e-linux-fuse.mjs).

## CLI Usage

```bash
sfs daemon --hub <url> --actor <user> [--token <bearer>] [--ctl-token <secret>] \
           --sandbox <id> --cache <dir> [--cache-max-bytes <n>] [--overlay-dir <dir>] \
           [--mode nfs|fuse] [--mount <dir>] [--nfs-port <p>] [--ctl-port <p>]

sfs status    --ctl <url> [--ctl-token <secret>] <org/repo>
sfs commit    --ctl <url> [--ctl-token <secret>] <org/repo> -m <message>
sfs flush     --ctl <url> [--ctl-token <secret>]
sfs prefetch  --ctl <url> [--ctl-token <secret>] <org/repo> [dir]
sfs stats     --ctl <url> [--ctl-token <secret>]
sfs fsmonitor --ctl <url> [--ctl-token <secret>] <org/repo> <version> <token>
```

## License

MIT — see [`LICENSE`](LICENSE).
