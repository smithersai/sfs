# Daily Gardening Prompt - `smithersai/sfs`

Run a thorough, maintainer-grade daily gardening pass on `smithersai/sfs`. Act as an owner of the repository: verify every claim against live code and tests, land small high-signal improvements cleanly on `main` via isolated `jj` clones/workspaces (never invoke `git` directly), and clearly flag blockers that need human judgment.

## 1. Dead Code, Stray Artifacts & Loose Ends
- Audit `src/`, `formal/`, `sdk/effect/`, `bench/`, and `scripts/` for dead code, unchecked POSIX/FUSE error paths, and stale temporary artifacts.
- Keep `zig fmt --check` clean and verify Linux FUSE (`FUSE_OPEN`, `FUSE_OPENDIR`, `FUSE_RENAME2`, `FUSE_FSYNC`) and control-plane (`ctl_token` bearer auth, strict `Content-Length`) security boundaries remain airtight.
- Track unmerged remote branch `codex/nonroot-linux-fuse@origin` (8 commits, no open PR) and flag for review/archival as appropriate.

## 2. Unblocked Open Issues & Pull Requests
- Triage open PRs and issues; close resolved items with exact commit SHAs.
- Track `effect` and `vibelang` version drift in `sdk/effect/package.json` (`effect@4.0.5`, `vibelang@0.0.3` vs newer releases) and verify standalone unit + WASM tests stay green.

## 3. Strict Docs & README Parity
- Keep `README.md` strictly accurate to actual `sfs_core.wasm` byte size, scratch segment layout, Lean theorem count, Zig fuzz case count, CLI flags, and `sdk/effect` test commands.

## 4. Formal Verification (Lean 4), Zig FUSE/WASM/Fuzz & SDK Tests
- Build `formal/` via `lake build` and enforce **0 `sorry`** across all `.lean` files (`formal/SfsFormal/Overlay.lean` and any added modules).
- Keep Lean overlay shadowing semantics (`isLowerShadowed` / `isNonDirUpper`) aligned with `src/overlay.zig` and add new zero-`sorry` theorems for any invariant change.
- Run Zig build & verification (`zig build`, `zig build wasm`, `zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe`, `zig build test`, `zig build fuzz`).
- Run standalone SDK verification in `sdk/effect/` (`pnpm run check:unit`, `pnpm run build`, `pnpm run test:unit`).

## 5. Graduated Deterministic Smithers Cloud Crons
The following recurring checks have already graduated into deterministic Smithers Cloud workflows in `.smithers/workflows/` (registered in `.smithers/factory.json`):
- **`gardening`** (`45 8 * * *` America/Los_Angeles + manual): Daily gardening verification (prompt check, Lean 0-`sorry` scan + `lake build`, Zig build/WASM/tests, and `@smithers/sfs` SDK unit & WASM tests).
- **`formal-verify`** (`40 4 * * *` America/Los_Angeles + manual): Strict Lean 4 `lake build` + 0-`sorry` gate, Zig FUSE/WASM/Linux cross-compile + 45,000-case fuzz suite, and `@smithers/sfs` SDK unit & WASM tests.

## 6. Report & Flag Blockers
End every gardening run with:
1. Exact pushed commit SHAs and verification summary (Lean 4, Zig, WASM, fuzz, SDK).
2. PRs/issues/branches triaged with evidence.
3. Major issues (such as `codex/nonroot-linux-fuse@origin` or `effect`/`vibelang` upgrade skew) clearly flagged for Will.
