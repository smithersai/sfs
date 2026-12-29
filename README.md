# `sfs` / `sfsd` — Smithers Virtual Monorepo Filesystem (Pure Zig + Lean 4 + Effect/VibeLang SDK)

[![CI](https://github.com/smithersai/sfs/actions/workflows/ci.yml/badge.svg)](https://github.com/smithersai/sfs/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Layers 2 & 3 (SrcFS + CitC) of the Smithers CitC Virtual Monorepo architecture.

See [`docs/architecture.md`](docs/architecture.md) for full overlay, FUSE/NFSv3, WASM, durability, and formal-proof design, and [`AGENTS.md`](AGENTS.md) for engineering rules and `jj` workflow.

## Architecture

- **Pure Zig `0.17.1` (TigerStyle):** Zero Rust, zero `libfuse3.so` C link dependency.
- **Layer 2 (SrcFS):** Compact binary `SFS1` tree manifests in RAM + bounded-capacity SHA-256 LRU disk cache with corruption detection (`src/disk_store.zig`) + `POST /v1/blobs/batch` sibling prefetching + non-enumerable `/s/` root with lazy automount on `/s/<org>/<repo>` and `/s/.stores/pnpm` / `/s/.stores/bun`.
- **Layer 3 (CitC Overlay):** Disk-spilled Copy-on-Write dirty files (`DiskOverlayStore`), directory renames over lower read-only trees, whiteout tombstones, per-repo write ACLs, scratch redirection (`node_modules`, `.git`, `.jj`, `.zig-cache`, `zig-out`, `target`, `dist`, `.next`, `.flows`), durable `WAL2`/Hub flush across container sleep/wake, and atomic live `rebind`.
- **Cross-platform mounts:**
  - **Linux / Cloudflare Containers:** Raw Linux `/dev/fuse` kernel ABI (`src/fuse/linux.zig`): direct `mount(2)` when permitted, otherwise the standard distro `/usr/bin/fusermount3` helper (`src/fuse/mount_helper.zig`). Install `fuse3` (Debian); `sfsd` remains non-root with no added effective capabilities, receiving the device descriptor via `SCM_RIGHTS` with `clone3(CLONE_PIDFD)` helper ownership and source-bound kernel mount identities. Zero `libfuse3.so` link dependency; cross-compiles to static `x86_64-linux-musl` and `aarch64-linux-musl`.
  - **macOS:** Built-in localhost RFC 1813 NFSv3 + MOUNTv3 TCP server (`src/nfs/server.zig`) — zero kernel extensions (`macFUSE` not required).
  - **Browser:** **~10.2 KB** `sfs_core.wasm` (`wasm32-freestanding`, `ReleaseSmall`) wrapped by `@smithers/sfs`.
- **Formally verified in Lean 4 (`formal/SfsFormal/Overlay.lean`):** 15 machine-checked zero-`sorry`, zero-custom-axiom theorems verifying tombstone shadowing, non-directory replacement ancestor shadowing, read-your-writes, directory-recreate non-resurrection, read-only ACLs (create, unlink, mkdir), scratch isolation, `advanceBase`, and WAL crash-recovery equivalence.

## Requirements

- Zig `0.17.1` (see [`build.zig.zon`](build.zig.zon))
- Node.js `>=22.19.0` + `pnpm` for [`sdk/effect`](sdk/effect) (`@smithers/sfs`)
- Lean 4 toolchain (`lake`) for formal proof verification (see [`formal/lean-toolchain`](formal/lean-toolchain))

## Build, Verification, Fuzzing, Benchmarks & Formal Proofs

The current Lean build covers 22 theorems across the overlay, path and
workspace modules. Run `python3 scripts/check-memory-audit.py` to check
the current ownership inventory against [MEMORY.md](MEMORY.md).
The CLI integration checks cover 15 HTTP cases, verified commits and
14 daemon tests. Run the SDK suite separately as described below.

Earlier Cloudflare results on four vCPUs are recorded here for comparison.
The counts describe that run.

| Check | Observed result |
| --- | --- |
| Lean | 17 theorems across the overlay and path modules |
| Z3 | 4 models, 4 production file pins, altered pin rejected |
| [Ownership audit](MEMORY.md) | 19 Zig files, no drift |
| Path oracle | 16,384 matching Zig and Lean verdicts, 10,000 traversal injections rejected |
| Stateful fuzzing | 20,000 operations, 1,358 content checks, 92 WAL round trips |
| Integration | 15 HTTP cases, verified commit checks, 2 SDK tests |
| ReleaseFast | 9 benchmarks with p50/p95/p99 and IQR. The 10k manifest decode median was 1,633.801 µs in one run. |

Run `bash scripts/quality.sh` with Python, Z3, Zig and Lean installed.
The SMT files model selected decisions. Their hashes require code review
when the implementation changes. The benchmark checks byte-for-byte SFS1
re-encoding before collecting timings. Latencies vary by host.

```bash
# Formatting check
zig fmt --check src build.zig

# Build native `sfs` + `sfsd` binaries (zig-out/bin/)
zig build

# Build browser WASM core (zig-out/bin/sfs_core.wasm)
zig build wasm

# Cross-compile static Linux FUSE binary (for Cloudflare Containers / Linux hosts)
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe -p zig-out-linux

# Run core, simulation, NFSv3, Linux FUSE, disk store, HTTP, and control-plane tests
zig build test

# Run path, manifest mutation, wire-protocol & stateful oracle fuzzer
zig build fuzz

# Run reproducible ReleaseFast benchmarks with warmup + p50/p95/ops/sec (see bench/results.md)
zig build bench

# Machine-check all 22 Lean 4 theorems (0 sorry, 0 admit, 0 custom axioms)
(cd formal && lake build)

# Native CLI framed HTTP completion & verified-commit tests
node scripts/test-http-completion.mjs zig-out/bin/sfs
node scripts/test-verified-commit.mjs zig-out/bin/sfs

# The real daemon against a fake Hub, spoken to in NFS over plain TCP (mounts nothing)
node scripts/test-daemon.mjs zig-out/bin/sfs
```

The [HTTP tests](scripts/test-http-completion.mjs) run the native CLI against local TCP
peers. A complete response with a content length or a final chunk and trailers
finishes even if the peer keeps the connection open.

For a verified commit, pass `--expected-git-tree-oid` with a 40-character lowercase
hexadecimal tree ID. The [commit tests](scripts/test-verified-commit.mjs) check
that a malformed ID exits with status 2 before sending a request. If an older
daemon returns 404, the CLI exits with status 1 and never retries the unguarded
route. Omitting the option selects the ordinary commit route.

The [daemon tests](scripts/test-daemon.mjs) use a local Hub fixture.
The SDK [control response tests](sdk/effect/test/control-responses.test.ts) reject
a string-valued generation in a stats response and preserve extra fields from
newer daemons. The [Wasm tests](sdk/effect/test/client-wasm.test.vibe) use the
compiled core. Update this page when any [linked test](.smithers/doc-tests.json) changes.

### Effect SDK (`sdk/effect`)

`SfsControlHttp` validates successful responses for each operation. Malformed
JSON, missing required fields and incorrect field types produce an
`SfsProtocolError` with the HTTP method and path. Extra fields are preserved.

```bash
cd sdk/effect
pnpm install --frozen-lockfile
pnpm run build

# Standalone SDK + WASM unit tests (requires `zig build wasm`)
pnpm run check:unit && pnpm run test:unit

# Full CitC E2E suite (requires sibling `../hub` built with `pnpm run build`,
# native `zig build`, `zig build wasm`, and Linux `zig build -Dtarget=x86_64-linux-musl -p zig-out-linux`)
pnpm run check && pnpm test
```

For live Linux kernel `/dev/fuse` E2E verification on Linux hosts, see [`scripts/e2e-linux-fuse.mjs`](scripts/e2e-linux-fuse.mjs).

## The `~/s` workspace (macOS)

Every branch as a folder, with edits kept locally and identical files stored once:

```bash
sfs add . --name app      # expose this checkout at ~/s/app
mkdir ~/s/app/fix-login   # a new branch from origin's newest main
sfs                       # unsaved work, disk used, issues
```

See [`docs/workspace.md`](docs/workspace.md).

## Daemon CLI usage

```bash
sfs daemon --hub <url> [--ca-file <pem>] --actor <user> [--token-file <path>] [--ctl-token-file <path>] \
           --sandbox <id> --cache <dir> [--cache-max-bytes <n>] [--overlay-dir <dir>] \
           [--mode nfs|fuse] [--mount <dir>] [--nfs-port <p>] [--ctl-port <p>]

sfs doctor              [--mount <dir>]
sfs status              --ctl <url> [--ctl-token-file <path>] <org/repo>
sfs commit              --ctl <url> [--ctl-token-file <path>] <org/repo> -m <message> [--expected-git-tree-oid <40-hex>]
sfs commit-capabilities
sfs flush               --ctl <url> [--ctl-token-file <path>]
sfs prefetch            --ctl <url> [--ctl-token-file <path>] <org/repo> [dir]
sfs stats               --ctl <url> [--ctl-token-file <path>]
sfs fsmonitor           --ctl <url> [--ctl-token-file <path>] <org/repo> <version> <token>
```

### Tokens

| Secret | Environment variable | File |
| --- | --- | --- |
| Bearer token for the Hub | `SFS_TOKEN` | `--token-file <path>` |
| Token of the control plane, for the daemon and its commands | `SFS_CTL_TOKEN` | `--ctl-token-file <path>` |

A file must be a regular file with no access for group or others (`chmod 600`). It wins over the
variable. An empty variable or file is an error, so a missing secret cannot start a daemon without
one. `--token` and `--ctl-token` are refused with exit status 2: `ps` shows arguments to every user
of the machine, and a warning would come after the secret was already visible.

### Hub address

`--hub` takes an `https` or `http` URL. Over `https` the Hub must speak TLS 1.3 and present a
certificate that chains to the system roots or to a certificate in `--ca-file`. The daemon refuses to
send a bearer token over `http` to any host but this one. A URL or a CA file it cannot use ends the
daemon with exit status 1.

### NFS export path

In NFS mode the ready line on standard output carries `nfsPort` and `nfsExport`, a path that is
random in each run. MOUNT answers that path only, and its export list is empty:

```bash
mount_nfs -o nolocks,vers=3,tcp,port=<nfsPort>,mountport=<nfsPort> 127.0.0.1:<nfsExport> <mountpoint>
```

NFS requests name a user without proving it, so the path is what keeps other users of the machine
out. It stops being a secret once something is mounted: `mount` prints it to everyone. Every NFS
file procedure refuses callers that do not name the daemon's owner. MOUNT also accepts root.

### Stopping

On SIGTERM or SIGINT the daemon takes no new request, sends the overlay to the Hub and exits. Clients
that stay connected do not delay it. Its limits:

| Step | Limit |
| --- | --- |
| Requests that are running finish | 2 s |
| Requests to the Hub are aborted and the rest return | 1 s |
| The overlay goes to the Hub | 4 s |

The daemon first saves the overlay in `--overlay-dir`, which takes as long as that disk needs, and
then sends it. If the Hub does not take it in time, the daemon says so on standard error; the next
daemon with that directory restores it. Exit status 0 means the overlay is in one of the two places.
Give the daemon 10 seconds before SIGKILL, and more if the overlay holds gigabytes. In FUSE mode unmounting comes on
top.

### Non-root Linux helper verification

The kernel must expose writable `/dev/fuse`, permit the packaged helper's normal
setuid operation (`NoNewPrivs=0`), and retain the necessary mount capability in
the helper's bounding policy. `sfsd` never changes its UID or capabilities. A
restricted host that forbids these standard helper operations fails closed;
there is no root-shell or custom privilege fallback.

The mount handshake and helper exit are each bounded to five seconds, with
bounded post-kill reaping. A received device descriptor proves this invocation
created a mount; if its helper then fails, standard caller-scoped unmount runs
before returning the error. No failed handshake blindly unmounts an unproven,
possibly live target. Every received FD is close-on-exec; malformed or multiple
rights close all received descriptors. Unmount uses the same standard helper
when direct unmount is denied.

`src/fuse/mount_helper.zig` tests actual Unix descriptor passing, truncation,
cleanup and helper deadlines on Linux. `scripts/fuse-helper-probe.zig` exercises
real kernel mount/read/write/unmount as UID1000 with `CapPrm=CapEff=0`, backed by a
literal SFS1 fixture.

The mountpoint must be a real, existing directory writable/searchable by the
`sfsd` user (the CLI may create its final component when the parent permits it).
A non-root process cannot create `/s` beneath `/`; provision and own that path
before launch. The helper path is fixed at `/usr/bin/fusermount3`, supplied by
the distro `fuse3` package. The Linux lifecycle uses `/proc/self/mountinfo`,
`statx`, `CLOCK_MONOTONIC`, and `close_range(..., CLOSE_RANGE_CLOEXEC)` (Linux 5.11+).
Helper process ownership is atomic via `clone3(CLONE_PIDFD)`, `pidfd_send_signal`,
and `waitid(P_PIDFD)`. Unsupported or blocked operations fail closed.

Mount roots (tmpfs, bind mounts, and provisioned volumes) are supported: the
visible mount is selected by kernel mount ID via `O_PATH` + `statx(AT_EMPTY_PATH)`
and bound to the filesystem/source hash so a reused numeric mount ID is never
confused with the original SFS instance. `openAndMountLinuxFuseTracked` returns
both device FD and mount identity, and `unmountLinuxFuseIdentityChecked` confirms
that exact SFS instance is gone without detaching foreign or underlying mounts.

Build a native Linux probe with `zig build kernel-probe -Dtarget=<arch>-linux-musl`
and run `zig build test-kernel` on a suitable native host. Set `SFS_RUN_KERNEL_TESTS=1`
when running the Linux test executable to include the real post-mount helper-failure
cleanup case. `scripts/fuse-mount-root-test.sh <probe> [unit-binary] <root|nonroot>`
runs the isolated tmpfs mount-root integration suite inside a disposable Linux mount namespace.

### Git post-commit interoperability

`sfs commit org/repo -m "subject" --expected-git-tree-oid <lowercase-40-hex>`
requests conditional publication of the entire publishable overlay only if its
canonical Git tree equals the supplied tree (`.git` and `.jj` remain scratch).
The CLI uses `/ctl/commit-verified/...`, and the daemon uses the Hub's
`/v1/repos/.../commits/verified-tree` route with fail-closed behavior against older peers.
`sfs commit-capabilities` prints `verified-git-tree-v1`.

For scoped Hubs advertising `commitProtocol: "sandbox-generation-v1"`, commits
first fsync a bounded (1 MiB), checksummed intent in `intent-*.commit` (never
containing bearer credentials), freeze repository/scratch mutations, flush, and
rebind while an outcome is unknown, refuse commits while a prior overlay flush
has an unresolved next-generation mirror (`FlushOutcomeUnknown`), and reconcile
live accepted receipts in-place preserving open handles and inode identities.

### Check publication recovery

Run `sfs stats --ctl <url>` with the daemon's control credentials or request
`GET /ctl/stats`. A hydrated daemon can still have work to recover. Check these
flags even when `hydratedOk` is true.

| Flag | Meaning when true | Operator action |
| --- | --- | --- |
| `publicationFrozen` | The daemon has frozen repository and scratch mutations. | Pause writers and check for a pending commit. |
| `commitPending` | A commit intent awaits reconciliation. Flush and rebind are blocked. | Restore Hub access and retry the original commit with the same repository, message and optional expected tree. Preserve the intent and local overlay. |
| `flushOutcomeUnknown` | The daemon still tracks a possible next generation. Scoped commits are blocked. | Retry the flush after restoring Hub access. If the generation conflicts, investigate the Hub state before publishing further changes. |

Check the flags again after recovery. Older daemons omit these fields. Treat
missing values as unknown. The Effect SDK exposes them as optional booleans.

## Documentation

- [`docs/workspace.md`](docs/workspace.md) — the `~/s` workspace: branch folders, saves, disk budget, limits
- [`docs/architecture.md`](docs/architecture.md) — FUSE/NFSv3 overlay semantics, lower shadowing, CitC flush/commit, static Linux-musl & WASM builds, and Lean 4 theorems
- [`AGENTS.md`](AGENTS.md) — TigerStyle Zig rules, security invariants, and verification gates
- [`bench/results.md`](bench/results.md) — Reproducible `ReleaseFast` benchmark methodology and results
- [`formal/SfsFormal/Overlay.lean`](formal/SfsFormal/Overlay.lean) — Lean 4 formal specification

## License

MIT — see [`LICENSE`](LICENSE).

## Experimental private CI views

Run `sfs doctor [--mount <dir>]` to check platform prerequisites. It prints JSON and mounts nothing. On macOS `nfsUsable` is `false` when something rules a mount out, such as a mount point that another user owns, and otherwise `null`: the security policy of the system also decides, and only a mount shows how. `nfsReason` says which. `recommendedBackend` therefore stays `clone-fallback` on macOS. A successful probe still requires a real mount and read test. Use a short-lived daemon per trusted session with its own cache directory and a fresh control token (`SFS_CTL_TOKEN` or `--ctl-token-file`). Keep controller access separate from the commands under test. These views isolate file changes. Untrusted processes also require a process sandbox.

1. With `daemon --local`, send an authenticated `POST /ctl/snapshots/local` with an absolute `sourceDir` pointing at a stable, staged directory. Capture eagerly reads regular files and pins their contents in the cache. A retry with the same snapshot ID must describe the same tree. HTTP 413 means the base could not be pinned. Size the cache for the session or use an isolated native checkout.
2. Send `POST /ctl/views` with a fresh `viewId` and the returned `snapshotId`. Alternatively fork a `parentViewId`, or use a mounted `repoId` on a Hub daemon. Use only one source. Linux exposes `/.views/<viewId>` under the FUSE mount. macOS can mount `<nfsExport>/.views/<viewId>`, with `nfsExport` from the ready line, where permitted.
3. For diagnostics, request `observed: true` at creation, stop all writers, then `POST /ctl/views/<viewId>/seal` and `GET /ctl/views/<viewId>/journal`. Kernel caching and reads outside the mount can hide dependencies. Never authorize a CI cache hit from this journal alone.
4. Export any wanted output with `GET /ctl/views/<viewId>/delta` before `DELETE /ctl/views/<viewId>`. Forked dirty blobs stay pinned until the last view is discarded. Local snapshot pins remain until daemon shutdown. Stop the daemon at session end. Private changes are ephemeral and do not participate in the normal repository recovery log.
