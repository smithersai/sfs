# `sfs` / `sfsd` Architecture

`sfs` implements **Layers 2 & 3 (SrcFS + CitC)** of the Smithers Virtual Monorepo stack in pure **Zig 0.17.1**, paired with a **~10.2 KB browser WASM core**, an **Effect v4 / VibeLang SDK (`@smithers/sfs`)**, and a **multi-module zero-`sorry` Lean 4 formal specification**.

## 1. System Topology

```text
                       POSIX Syscalls / Browser OPFS
        +-------------------------+-------------------------+
        |                         |                         |
        v                         v                         v
+-------------------+   +-------------------+   +-----------------------+
| Linux /dev/fuse   |   | macOS NFSv3 TCP   |   | Browser WASM Core     |
| src/fuse/linux.zig|   | src/nfs/server.zig|   | src/wasm.zig (~10 KB) |
| + mount_helper.zig|   | (zero macFUSE!)   |   | wasm32-freestanding   |
+---------+---------+   +---------+---------+   +-----------+-----------+
          |                       |                         |
          +-----------+-----------+                         |
                      |                                     |
                      v                                     v
            +--------------------------------------------------+
            |  Portable Core (`sfs_core`, zero OS mount deps)  |
            |  - `vfs.zig`      : /s/<org>/<repo> & /.stores/  |
            |  - `overlay.zig`  : Layer 3 CitC CoW + WAL2      |
            |  - `manifest.zig` : SFS1 binary tree codec       |
            +-----------------+-------------------+------------+
                              |                   |
                              v                   v
            +------------------------+   +-----------------------------+
            | Local Disk Storage     |   | Control Plane & Hub Client  |
            | `src/disk_store.zig`   |   | `src/ctl/server.zig`        |
            | - LruBlobCache (SHA256)|   | `src/http_client.zig`       |
            | - DiskOverlayStore     |   | `src/hub_http.zig` (TLS 1.3)|
            |                        |   | -> Layer 1 `@smithers/hub`  |
            +------------------------+   +-----------------------------+
```

## 2. Layer 2 (SrcFS): Immutable Base Trees & Bounded LRU Cache

- **`SFS1` Binary Tree Manifest (`src/core/manifest.zig`)**: Compact little-endian binary format shared byte-for-byte with Layer 1 `@smithers/hub`. Decodes 10,000 files (~728 KB) in ~1 ms in `ReleaseFast` with O(1) hash lookup (`getattr` in ~56-100 ns/op).
- **Non-Enumerable `/s/` Namespace (`src/core/vfs.zig`)**: `/s/` does not list arbitrary tenants; repositories automount lazily at `/s/<org>/<repo>` and shared package stores mount at `/s/.stores/pnpm` and `/s/.stores/bun`.
- **Read-Through `LruBlobCache` (`src/disk_store.zig`)**:
  - Content-addressed SHA-256 disk cache with strict capacity eviction, startup reconciliation across daemon restarts, owner-only permissions (`0700`/`0600`), and `O_NOFOLLOW` reads.
  - Every read recomputes and checks the SHA-256 digest before serving bytes to the kernel or overlay, rejecting/evicting corrupted entries.
  - Sibling prefetch (`POST /v1/blobs/batch`, binary `BCH1` framing) amortizes network RTTs across directory reads.

## 3. Layer 3 (CitC): Copy-on-Write Overlay & Lower Shadowing Semantics

`src/core/overlay.zig` layers mutable per-sandbox edits on top of an immutable `Manifest`:

### Lookup & Lower Shadowing

Every path `p` resolves via:
1. If `upper[p]` holds `.put(entry)` -> return `entry`.
2. If `upper[p]` holds `.tombstone` -> return `NotFound`.
3. Otherwise check `isLowerShadowed(p)`: walk every strict ancestor `a` of `p`; if any `upper[a]` is a non-directory (`.tombstone`, `.put(file)`, or `.put(symlink)`) -> return `NotFound`.
4. Otherwise fall back to `base[p]` (0 bytes copied until written).

This guarantees zero "ghost" lower files can ever bleed through a deleted directory or a directory replaced by a file/symlink.

### Directory Recreate, Rename & Scratch Isolation

- **Recreating a deleted directory (`mkdirClean`)**: When creating a directory over a previously deleted lower directory, untouched lower descendants receive explicit tombstones so they never resurrect.
- **Directory renames over lower trees**: Materializes live descendants at the destination path and writes tombstones at the source paths, supporting `RENAME_NOREPLACE` and `RENAME_EXCHANGE`.
- **Scratch redirection (`isScratchPath`)**: Any path containing a segment in `{ node_modules, .git, .jj, .zig-cache, zig-out, target, dist, .next, .flows }` is tagged `is_scratch = true`:
  - Writable even on read-only repo mounts (`canWrite = writable || isScratchPath(p)`).
  - Strictly excluded from `exportDirtyDelta()`, `exportDirtySummary()`, Hub commits, and `WAL2` persistence.
  - Preserved untouched across `advanceBase()` (after commit or sandbox rebind).
- **Disk spill (`DiskOverlayStore`)**: Dirty file payloads can spill to local disk slots via `SpillStore`, keeping RAM bounded while `/ctl/status` reads metadata-only `exportDirtySummary` without loading spilled bytes.
- **O(dirty) `fsmonitor` clock**: Every mutation bumps `fsmonitor_clock` and appends changed paths for instant `git`/`jj` status integration.

## 4. CitC Flush, Verified Commit & Crash-Safe Durability

`src/ctl/server.zig` coordinates durable persistence between local `WAL2` files and Layer 1 `@smithers/hub`:

- **Bounded framing outside the VFS mutex**: Local control-plane HTTP requests are parsed completely before acquiring the global VFS lock so slow control clients never stall FUSE or NFSv3 I/O.
- **Checksummed `WAL2`**: Encodes all tracked upper mutations with integrity checksums, written via temp file + `fsync` + atomic `rename`. Replaying `WAL2` onto the base tree restores exact lookup semantics across container sleep/wake or crash recovery.
- **Generation-guarded Hub flush (`expectedGeneration` CAS)**:
  - Refuses to flush unhydrated state (`NotHydrated`).
  - Tracks `sandbox_generation` and, if a transport failure leaves Hub state ambiguous (`ambiguous_next_generation != 0`), mirrors local `WAL2` and mount-index writes to **both** generations until reconciled so an fsynced write is never stranded.
- **Verified Git-tree commits (`verified-git-tree-v1` / `sandbox-generation-v1`)**:
  - `sfs commit <org/repo> -m <msg> --expected-git-tree-oid <40-hex>` submits `/ctl/commit-verified/...` -> Hub `/v1/repos/.../commits/verified-tree` (fail-closed against older peers).
  - Under `sandbox-generation-v1`, commits first `fsync` a bounded (1 MiB) checksummed intent file (`intent-*.commit`, stripping bearer credentials), freeze repo/scratch mutations and rebind while the outcome is unknown, refuse commits if an earlier flush outcome is unresolved (`FlushOutcomeUnknown`), and reconcile accepted receipts in place without invalidating open handles or inode numbers.
- **Atomic `rebind`**: Stages the target sandbox completely before swapping active state; on any error the live sandbox remains untouched.

## 5. Cross-Platform Mounts, Static Musl Binaries & Browser WASM

### Linux Raw `/dev/fuse` & Non-Root Helper (`src/fuse/linux.zig`, `src/fuse/mount_helper.zig`)

- Talks directly to the Linux kernel FUSE ABI v7.23+ (`lookup`, `getattr`, `setattr`, `readlink`, `symlink`, `mkdir`, `unlink`, `rmdir`, `rename`, `rename2`, `open`, `read`, `write`, `create`, `readdir`, `readdirplus`, `flush`, `fsync`, `forget`, `batch_forget`, etc.) with **zero `libfuse3.so` link dependency**.
- Cross-compiles directly from macOS or Linux to static `x86_64-linux-musl` and `aarch64-linux-musl` binaries (`zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe`).
- **Non-root mount security**: Attempts direct `mount(2)` when permitted; otherwise invokes fixed `/usr/bin/fusermount3` via `clone3(CLONE_PIDFD)` with `pidfd_send_signal` / `waitid(P_PIDFD)`, 5-second handshake/exit deadlines, `CLOEXEC` enforcement on received `SCM_RIGHTS` FDs, and source-bound kernel mount identification via `O_PATH` + `statx(AT_EMPTY_PATH)` + `/proc/self/mountinfo` (`openAndMountLinuxFuseTracked` / `unmountLinuxFuseIdentityChecked`).

### macOS Zero-Kext NFSv3 (`src/nfs/server.zig`)

- Implements RFC 1813 NFSv3 + MOUNTv3 over localhost TCP, allowing native macOS mounting with zero kernel extensions (`macFUSE` not required).
- MOUNT answers one export path, made of 128 random bits in each run and named in the daemon's ready line (`nfsExport`). The export list is empty.
- The daemon's owner may call every procedure. Root may call MOUNT and nothing else.

### macOS `~/s` workspace (`src/ws/`)

- Branch folders over Git trees, on an unprivileged NFSv3 mount with a private Unix socket. It shares the ignore rules of the portable core and nothing else with the daemon above. See [`workspace.md`](workspace.md).

### Browser WASM (`src/wasm.zig` + `sdk/effect`)

- `zig build wasm` builds `zig-out/bin/sfs_core.wasm` targeting `wasm32-freestanding` with `-Doptimize=ReleaseSmall` (~10.2 KB), exporting `sfs_alloc`, `sfs_free`, and `sfs_manifest_count` for `@smithers/sfs` OPFS virtual trees.

## 6. Formal Specification (`formal/SfsFormal/Overlay.lean`)

Overlay module with 15 machine-checked zero-`sorry`, zero-custom-axiom Lean 4 theorems (`leanprover/lean4:v4.35.0`) verified via `(cd formal && lake build)`:

| # | Theorem | Verified Property |
| --- | --- | --- |
| 1 | `tombstone_shadows_lower` | Tombstone at `p` always hides `p` regardless of `base`. |
| 2 | `ancestor_tombstone_shadows_lower` | Tombstone at any strict ancestor hides untouched lower descendants. |
| 3 | `createFile_read_your_writes` | `createFile` at `p` immediately resolves `lookup ov' p = some e`. |
| 4 | `createFile_preserves_other` | `createFile` at `p` preserves `lookup` at unrelated paths `q`. |
| 5 | `unlink_hides_path` | `unlink` at `p` always yields `lookup ov' p = none`. |
| 6 | `mkdirClean_never_resurrects_lower_descendants` | Recreating a directory never resurrects untouched lower children. |
| 7 | `readonly_acl_blocks_tracked_create` | `writable = false` blocks tracked `createFile`. |
| 8 | `readonly_acl_blocks_tracked_unlink` | `writable = false` blocks tracked `unlink`. |
| 9 | `scratch_excluded_from_export` | Scratch paths never appear in `exportTrackedUpper`. |
| 10 | `advanceBase_clears_tracked` | `advanceBase` clears every tracked upper entry. |
| 11 | `advanceBase_preserves_scratch` | `advanceBase` preserves every scratch entry. |
| 12 | `wal_roundtrip_tracked_exact` | `WAL2` encode + replay preserves exact `lookup` on all tracked paths. |
| 13 | `replaced_ancestor_shadows_lower` | Replacing a lower dir with a file/symlink shadows all lower descendants. |
| 14 | `readonly_acl_blocks_tracked_mkdir` | `writable = false` blocks tracked `mkdirClean`. |
| 15 | `advanceBase_lookup_tracked` | After `advanceBase`, every tracked path resolves directly to `newBase`. |

The companion `SfsFormal.Path` module proves that a valid path contains
no parent component and checks an ordinary component. `formal/Oracle.lean`
enumerates the verdicts in the same order as the Zig fuzzer. This comparison
covers ASCII and NUL. Invalid UTF-8 remains a Zig-specific concern.
