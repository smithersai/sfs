# AGENTS.md — `sfs` / `sfsd`

Engineering rules, coding conventions, and required verification gates for contributors and coding agents working on `sfs` (Layers 2 & 3 of the Smithers CitC Virtual Monorepo).

## Version Control

- Use **Jujutsu (`jj`) ONLY** — never invoke `git` directly.
- Keep commits atomic, formatted (`zig fmt`), and verified before pushing to `main`.

## Language & Style Conventions

- **Pure Zig `0.17.1` (TigerStyle)** for the core VFS, overlay engine, LRU disk cache, NFSv3 server, raw Linux `/dev/fuse` protocol, control plane, and browser WASM core (`wasm32-freestanding`).
  - Zero Rust and zero `libfuse3.so` C link dependency.
  - Always pass `zig fmt --check src build.zig`.
  - Keep `src/core/` completely free of OS mount dependencies so it compiles cleanly to `wasm32-freestanding`.
  - Use explicit bounds, bounded HTTP framing outside the global VFS mutex, `O_NOFOLLOW` on cache/spill reads, and owner-only permissions (`0700`/`0600`).
- **Effect v4 + VibeLang** in `sdk/effect` (`@smithers/sfs`).
- **Lean 4** in `formal/SfsFormal/` (`leanprover/lean4:v4.35.0`) — **0 `sorry`, 0 `admit`, 0 custom axioms**.

## Critical Security & Correctness Invariants (Do Not Break)

1. **Lower shadowing (`isLowerShadowed`)**: Any tombstone, file, or symlink in the upper overlay MUST shadow every untouched lower descendant beneath that path; recreating a deleted directory (`mkdirClean`) must NEVER resurrect lower descendants.
2. **Scratch isolation**: `node_modules`, `.git`, `.jj`, `.zig-cache`, `zig-out`, `target`, `dist`, `.next`, and `.flows` are always excluded from `exportDirtyDelta`, Hub commits, and `WAL2` overlays, and are preserved across `advanceBase`.
3. **Fail-closed non-root Linux FUSE helper**: Fixed helper path `/usr/bin/fusermount3`, atomic `clone3(CLONE_PIDFD)` ownership, 5-second bounded handshake/exit deadlines, `CLOEXEC` on all `SCM_RIGHTS` FDs, and source-bound kernel mount ID verification via `O_PATH` + `statx(AT_EMPTY_PATH)` + `/proc/self/mountinfo`. Never blindly unmount an unproven target.
4. **Durable commits & flushes**: Checksummed `WAL2` with `fsync` + atomic rename; generation-guarded Hub flushes (`expectedGeneration` CAS); bounded 1 MiB checksummed `intent-*.commit` records (never storing bearer tokens) for `sandbox-generation-v1`; ambiguous flush mirroring to both `sandbox_generation` and `ambiguous_next_generation`.
5. **Bearer principal isolation**: In bearer-token mode, never fall back to an unverified `--actor` CLI flag for WAL keying (`walPrincipal()`).

## Required Verification Gates

Run every verification gate before landing changes. Linux compiles nothing under `src/ws`, so for that folder only a Mac or the `macOS workspace` workflow counts:

```bash
zig fmt --check src build.zig
zig build
zig build wasm
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe -p zig-out-linux
zig build test
zig build fuzz
zig build bench
node scripts/test-http-completion.mjs zig-out/bin/sfs
node scripts/test-verified-commit.mjs zig-out/bin/sfs
node scripts/test-workspace.mjs zig-out/bin/sfs   # macOS; add --hub ../hub/bin/hub-server.mjs
python3 scripts/stress-workspace.py zig-out/bin/sfs 30   # macOS; after any change to locks, caches or sharing in src/ws
node scripts/test-daemon.mjs zig-out/bin/sfs
(cd formal && lake build)
python3 scripts/check-memory-audit.py             # after a reviewed change, refresh MEMORY.md
python3 verify/smt/run_smt_suite.py               # needs z3; pins four modules
(cd sdk/effect && pnpm install --frozen-lockfile && pnpm run check:unit && pnpm run build && pnpm run test:unit)
```

## Key Paths

- `src/core/manifest.zig` — `SFS1` binary tree manifest codec
- `src/core/overlay.zig` — Layer 3 CitC Copy-on-Write overlay, shadowing, scratch paths, `WAL2`, `advanceBase`
- `src/core/ignore.zig` — `.gitignore` matcher; after a change run `node scripts/test-ignore-against-git.mjs`
- `src/core/vfs.zig` — Non-enumerable `/s/` VFS, lazy automount, inode table
- `src/disk_store.zig` — Bounded SHA-256 `LruBlobCache` & `DiskOverlayStore`
- `src/fuse/linux.zig` + `src/fuse/mount_helper.zig` — Pure Zig `/dev/fuse` v7.23+ ABI & non-root `fusermount3` helper
- `src/nfs/server.zig` — Localhost RFC 1813 NFSv3 + MOUNTv3 TCP server for macOS
- `src/ctl/server.zig` — Local HTTP/JSON control plane (`/ctl/status`, `/ctl/commit`, `/ctl/commit-verified`, `/ctl/flush`, `/ctl/rebind`, `/ctl/fsmonitor`)
- `src/ws/` — the `~/s` workspace (macOS): `fs.zig` engine, `nfs.zig` server, `workspace.zig` projects and branches, `daemon.zig`, `cli.zig`, `hubapi.zig`. Read `docs/workspace.md` first; its mount safety rules are binding
- `src/wasm.zig` — `wasm32-freestanding` browser core (`sfs_core.wasm`)
- `src/fuzz.zig` — path, wire-protocol & stateful oracle fuzzer
- `src/bench.zig` + `bench/` — Reproducible `ReleaseFast` benchmark suite
- `formal/SfsFormal/Overlay.lean` — 15 machine-checked Lean 4 theorems
- `formal/SfsFormal/Workspace.lean` — moving a branch folder's base is invisible
- `sdk/effect/` — `@smithers/sfs` Effect v4 / VibeLang SDK
