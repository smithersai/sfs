# Writable copies

A copy starts with a pinned tree. Read and edit it through ordinary file operations,
fork its current contents at any time and export the net changes since its creation.
Each child has its own baseline. Deleting a copy leaves the source and its siblings
alone. Creating, exporting and discarding copies never create or delete Git branches,
publish commits or run dependency installs.

## Try two local copies

From the repository root, run `zig build`. This example uses Node to read the
daemon's ready line. Keep the control token and ready file private.

```sh
export SFS_CTL_TOKEN="$(openssl rand -hex 32)"
demo="$(mktemp -d)"
mkdir "$demo/seed"
printf 'hello\n' > "$demo/seed/message.txt"
sfs=./zig-out/bin/sfs
"$sfs" daemon --local --mode nfs --cache "$demo/cache" --overlay-dir "$demo/overlay" >"$demo/ready.json" &
daemon_pid=$!
for i in $(seq 1 100); do
  test -s "$demo/ready.json" && break
  sleep 0.05
done
ctl="http://127.0.0.1:$(node -p "require('$demo/ready.json').ctlPort")"
"$sfs" copy --ctl "$ctl" folder "$demo/seed" first
"$sfs" copy --ctl "$ctl" copy first second
"$sfs" changes --ctl "$ctl" second
```

The last command should return `{"id":"second","entries":[]}`.
On macOS, where local NFS mounts are permitted, mount just the second copy.

```sh
port="$(node -p "require('$demo/ready.json').nfsPort")"
path_on_server="$(node -p "require('$demo/ready.json').nfsExport")"
mkdir "$demo/work"
mount_nfs -o "nolocks,vers=3,tcp,port=$port,mountport=$port" \
  "127.0.0.1:$path_on_server/.views/second" "$demo/work"
printf 'new\n' > "$demo/work/message.txt"
"$sfs" changes --ctl "$ctl" second
"$sfs" changes --ctl "$ctl" first
umount "$demo/work"
```

Only the second copy should report an edit. On Linux use `--mode fuse --mount <empty-directory>`
in place of `--mode nfs`, then access `.views/second` under that mount.
Each view is a filesystem namespace. Use a separate sandbox to restrict a process's
access to other files, the network and credentials.

Export any work you want to keep **before** discarding a copy or stopping the daemon.
Copy metadata lasts for this daemon session. Spilled file contents alone cannot restore
a session. After unmounting, stop this example with `kill -TERM "$daemon_pid"`,
`wait "$daemon_pid"` and `unset SFS_CTL_TOKEN`. The temporary directory is safe to
remove once the mount and daemon are gone.

## Sources and export

Use `sfs copy --ctl <url> <kind> <source> <id>` with a fresh ID.

| Kind | Source | Work on creation |
| --- | --- | --- |
| `folder` | Absolute path to a stable directory on the local daemon's host | Capture file contents once and pin the snapshot in the cache. Includes untracked and ignored files. Keep the cache, spill area and mounts outside this directory. |
| `snapshot` | ID registered on the local daemon | Reuse pinned local contents. |
| `repo` | `org/repo` on a daemon with a repository reader | Load the tree metadata through the configured reader. Fetch regular file contents by digest on demand. The shipped network reader speaks Hub's snapshot protocol. |
| `copy` | ID of a live copy | Share immutable metadata and file bytes. Copy the paths, modes, identities and link targets of private edits. |

For stable capture, pause changes to the source directory during import.
The local daemon requires enough cache space for all pinned contents. Fork the
first copy to share its read cache and identical private writes, including generated files.
The number of edited paths determines fork cost. The original files' sizes do not.

The CLI sends `POST /ctl/copies` with `{"kind":"copy","source":"first","id":"second"}`.
The response gives the new ID and relative path. Use `GET /ctl/views/second/changes`
or `sfs changes --ctl <url> second` for a path-sorted JSON export. Each entry records
a relative path, numeric mode and one of the following operations.

| Operation | Payload |
| --- | --- |
| `put` | Entire file in `base64`, including mode-only changes |
| `symlink` | Link destination in `target` |
| `mkdir` | Directory and mode |
| `tombstone` | Removed path |

This is a net difference, so a rename can include both removals and additions.
When applying it, remove obsolete paths before installing their replacements.
It includes **all** changed paths, including ignored files and possible secrets.
Review or filter before sharing. The control API returns HTTP 413 when the export
exceeds 128 MiB with encoding. Use `DELETE /ctl/views/second` to drop the copy.
All three endpoints require a controller token. Set `SFS_CTL_TOKEN` or use
`--ctl-token-file` on both the daemon and CLI.

## Embed the core

Supply an immutable `core.manifest.Manifest` and a `core.overlay.BlobSource`
that returns allocator-owned bytes for a SHA-256 digest. The source may be local
or remote. It must keep the referenced versions available until the last copy closes.
The caller serializes access to the family. The reader and optional spill store are
borrowed. `Copy.init` consumes the manifest even on failure.

```zig
var first = try core.copy.Copy.init(allocator, manifest, reader, .{});
defer first.deinit();
var second = try first.fork();
defer second.deinit();
try second.fs.createFile("result.txt", 0o644, "ok\n");
const edits = try second.changes(allocator);
defer core.overlay.RepoOverlay.freeDirtyDelta(allocator, edits);
// Read paths and link targets before mutating or closing second.
```

Use `changesBounded` to limit raw path, target and file bytes. The verified read
cache is evictable. Private writes remain referenced until the last user replaces
or removes them. With no spill store, exceeding the private byte budget fails
the write and preserves the old contents. See [core tests](../src/core/copy.zig)
and [daemon tests](../scripts/test-daemon.mjs) for executable examples.
