# `sfs` / `sfsd` — Smithers Virtual Monorepo Filesystem (Pure Zig + Lean 4 + Effect/VibeLang SDK)

Layers 2 & 3 (SrcFS + CitC) of the Smithers CitC Virtual Monorepo architecture.

- **Pure Zig `0.17.1` (TigerStyle):** Zero Rust, zero `libfuse3.so` C link dependency.
- **Layer 2 (SrcFS):** Compact binary `SFS1` tree manifests in RAM + bounded-capacity SHA-256 LRU disk cache with corruption detection (`src/disk_store.zig`) + `POST /v1/blobs/batch` sibling prefetching + non-enumerable `/s/` root with lazy automount on `/s/<org>/<repo>` and `/s/.stores/pnpm` / `/s/.stores/bun`.
- **Layer 3 (CitC Overlay):** Disk-spilled Copy-on-Write dirty files (`DiskOverlayStore`), directory renames over lower read-only trees, whiteout tombstones, per-repo write ACLs, scratch redirection (`node_modules`, `.git`, `.jj`, `target`, `dist`, `.zig-cache`), durable WAL/Hub flush across container sleep/wake, and live `rebind`.
- **Cross-platform mounts:**
  - **Linux / Cloudflare Containers:** Raw Linux `/dev/fuse` kernel ABI (`src/fuse/linux.zig`): direct `mount(2)` when permitted, otherwise the standard distro `/usr/bin/fusermount3` helper. Install `fuse3` (Debian); sfsd remains non-root with no added effective capabilities. The helper receives only its private `_FUSE_COMMFD`, PATH and LANG, and returns the device descriptor using `SCM_RIGHTS`. No `libfuse3.so` link dependency; both Linux architectures remain static-musl builds.
  - **macOS:** Built-in localhost RFC 1813 NFSv3 + MOUNTv3 TCP server (`src/nfs/server.zig`) — zero kernel extensions.
  - **Browser:** **8.7 KB** `sfs_core.wasm` (`wasm32-freestanding`) wrapped by `@smithers/sfs`.
- **Formally verified in Lean 4 (`formal/SfsFormal/Overlay.lean`):** 11 machine-checked zero-`sorry` theorems verifying tombstone shadowing, read-your-writes, directory-recreate non-resurrection, read-only ACLs, scratch isolation, `advanceBase`, and WAL crash-recovery equivalence.
- **Verification suites:** `zig build test`, `zig build fuzz` (40,000-case state-machine + wire-protocol fuzzer), `zig build bench` ([results.md](bench/results.md)), macOS E2E (`sdk/effect`), and live Linux kernel `/dev/fuse` E2E (`scripts/e2e-linux-fuse.mjs`).

### Non-root Linux helper verification

The kernel must expose writable `/dev/fuse`, permit the packaged helper's normal
setuid operation (`NoNewPrivs=0`), and retain the necessary mount capability in
the helper's bounding policy. sfsd never changes its UID or capabilities. A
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
real kernel mount/read/write/unmount as UID1000 with CapPrm=CapEff=0, backed by a
literal SFS1 fixture. The full hosted app separately verifies its actual Hub,
mount, browser writes and flush. No benchmark claim is made from these probes.

The mountpoint must be a real, existing directory writable/searchable by the
sfsd user (the CLI may create its final component when the parent permits it).
A non-root process cannot create `/s` beneath `/`; provision and own that path
before launch. The helper path is fixed at `/usr/bin/fusermount3`, supplied by
the distro `fuse3` package. The Linux lifecycle uses `/proc/self/mountinfo`,
`statx`, `CLOCK_MONOTONIC`, and `close_range(..., CLOSE_RANGE_CLOEXEC)`; the latter
requires Linux 5.11 or an equivalent backport. Unsupported or blocked operations
fail closed. No PATH-selected or custom privileged mount program is accepted.

A cached root inode can hide a recently dead FUSE connection, so restart checks
an uncached, metadata-only child lookup and recovers only disconnected `fuse.sfs`
mounts through the standard caller-scoped unmount path. A failed mount invocation
uses its unique source identity to clean up only the mount it created, including
failure after the descriptor was sent. It never blindly unmounts another source.

`unmountLinuxFuse` retains its original void API and reports cleanup failures;
`unmountLinuxFuseChecked` additionally returns errors and confirms absence from
the kernel mount table. Mounted daemon shutdown uses the checked boundary and
returns rather than bypassing defers on a failed durable flush. An idle FUSE
reader polls at 250 ms so shutdown is observed even when the signal runs on a
control thread. Inherited ignored SIGCHLD is preserved in the parent; only the
helper child resets it, and an auto-reaped helper is accepted only when a device
receipt or an independently confirmed unmount supplies the success evidence.

Build a native Linux probe with `zig build kernel-probe -Dtarget=<arch>-linux-musl`
and run `zig build test-kernel` on a suitable native host. The probe kills its
first real server and restarts on the same stale mountpoint, checks mount options
and kernel-enforced EACCES on a 0444 file, observes checked unmount refusal from
a child that restricted itself with no_new_privs, stops its idle serving thread,
then confirms unmount and successful rmdir before printing success. Linux unit
tests also cover interrupted monotonic deadlines and inherited-FD isolation.
Set `SFS_RUN_KERNEL_TESTS=1` when running the Linux test executable to include
the real post-mount helper-failure cleanup case; without that flag it is skipped.

Helper process ownership is atomic: Linux `clone3(CLONE_PIDFD)` supplies a stable
child handle, and all signaling/reaping uses `pidfd_send_signal` and
`waitid(P_PIDFD)`. There is no numeric-PID kill fallback after auto-reaping.
The host must allow these standard unprivileged process-lifecycle syscalls;
blocking them fails closed before a helper executes. Linux 5.11 also covers the
required pidfd/clone3/waitid versions. Automatic stale recovery requires both an
exact kernel mountpoint match and filesystem type `fuse.sfs`; a foreign dead
mount returning ENOTCONN is reported and preserved, never detached.
