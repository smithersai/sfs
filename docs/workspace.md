# The `~/s` workspace

`sfs` shows every branch of a repository as a folder, `~/s/<project>/<branch>`. A folder costs no disk until something is written in it, and identical files are stored once across all branches. macOS only.

```text
program ──▶ kernel NFS client ──▶ n.sock ──▶ nfs.zig ──▶ fs.zig ──┬─▶ upper/   edits, native files
git ──────▶ fsmonitor-query ────▶ ctl.sock ─▶ workspace.zig       ├─▶ cache/   contents by Git ID
sfs ──────▶ cli.zig ────────────▶ ctl.sock ─▶ daemon.zig          └─▶ git/     one bare repository
                                                  hubapi.zig ──▶ Hub
```

## Commands

| Command | Effect |
| --- | --- |
| `sfs` | Start if stopped, show unsaved work and issues |
| `sfs add <path or URL> [--name x]` | Show a repository. A checkout is only read |
| `sfs restore <project>/<branch>` | Bring back uncommitted edits of a removed folder |
| `sfs login --hub <address>` | Save commits to a Hub. Reads `SFS_TOKEN` or asks |
| `sfs logout`, `sfs stop` | Forget the sign-in; unmount |

In a terminal, `sfs add` offers to append [`src/ws/agents.md`](../src/ws/agents.md) to the repository's `AGENTS.md`, so that coding agents start in `~/s`. Without a terminal it asks nothing; append the file yourself.

`--json` prints `{"ok":true,"data":…}` or `{"ok":false,"error":{"code","message","fix"}}`. Exit codes: `0` done, `1` failed, `2` usage, `3` offline, `4` needs a person.

| Variable | Meaning | Default |
| --- | --- | --- |
| `SFS_HOME` | Private state | `~/.sfs` |
| `SFS_MOUNT` | The folder | `~/s` |
| `SFS_BUDGET` | Disk for what can be had again, such as `20G` | 1/20 of the volume, 5 to 50 GiB |
| `SFS_HUB`, `SFS_TOKEN` | For `sfs login` only | |

## What a branch folder is

A branch folder is a Git linked worktree of one bare repository in `SFS_HOME/projects/<project>/git`. Git's own programs work in it unchanged. The folder shows a commit's tree, the base, under a local directory, `upper/`.

| Action | Result |
| --- | --- |
| `mkdir ~/s/app/x` | New branch from the newest known `main`. `File exists` if the branch exists here or in the cloud |
| `cd ~/s/app/x` | Opens an existing branch: here, in the cloud, in the original checkout, or on `origin` |
| `ls ~/s/app` | Branches here and in the cloud. Opens nothing |
| `rm -rf ~/s/app/x` | Frees the space. Commits stay. Uncommitted and staged edits go to the trash for 7 days, and so do commits no branch holds. The disk budget clears it last |
| `git branch y` | Folder `y` appears |
| `git switch y` inside `x` | Allowed. `sfs` reports `branch_switched` with the command that goes back |

`/` in a branch name is `-` in the folder name. Use `mkdir`, not `git worktree add`: Git creates the branch first, the branch's folder then exists, and Git stops with `could not create leading directories`.

`git switch` is not refused because Git changes the files before it asks the hook that could refuse. A refusal would leave the other branch's files staged.

### Removing a folder

`rm -rf` deletes every file before it removes the folder, and a deletion does not say why it happens. Each deletion is therefore recorded first and the bytes move aside. The final `rmdir` marks the folder as removed: its state is renamed into the trash, the last run of deletions is undone there, and what differs from the commit is kept, with files Git ignores that no known tool makes, such as `.env`. A file deleted by hand less than 10 seconds before `rm -rf` comes back with the rest. If `rm -rf` is interrupted, the folder still exists and shows what is left.

What single deletions put aside is dropped within a minute once a later change shows that they were meant.

Files in the folders of tools, such as `node_modules`, are deleted for good. A folder counts as a tool's only when the base commit has nothing at that path. `target` counts only beside a committed `Cargo.toml`, `pom.xml` or `build.sbt`.

### `main/`

`main/` moves to `origin`'s newest `main` while it has no edits, nothing staged and no commits of its own. `origin` is fetched every 5 minutes with your own Git credentials and never prompts. `mkdir` waits up to 2 seconds for a fetch when the last is older than a minute.

## Saving to a Hub

After `sfs login`, every move of a branch is saved: commit, merge, pull, amend, rebase, cherry-pick. A new branch is saved with its first commit.

| Cloud's branch | Action |
| --- | --- |
| An ancestor of yours | Moves forward |
| Exactly what this machine saved or opened last | Replaced, as after an amend. The same rule as `git push --force-with-lease` |
| Anything else | Refused. Your commit stays, the cloud's arrives as `smithers/<branch>`, and `sfs` prints the merge command |
| Lacks a file over the Hub's limit | Refused before anything is sent |
| Belongs to another project of the same name | Refused as `project_name_taken`. Two projects are the same when they share a first commit |

Uploads ask the Hub what it lacks first, so an interrupted one continues. The token is in `SFS_HOME/token` (`0600`). Git receives it through its environment.

## Disk

Three things keep the size down:

1. **Same contents, same blocks.** Two seconds after its last write, a file is compared by SHA-256 with every other and becomes an APFS clone of it. This includes `node_modules`, and files with several names made by `link`.
2. **Committed files go.** When a folder has been quiet for 30 seconds, local files equal to its commit are dropped and the commit supplies them. Size, time and contents stay the same.
3. **The budget.** Every minute, if the state is over the budget or the volume has less than 10 GiB free, `sfs` clears in this order until it is not: cached contents, committed copies, then rebuildable folders of branches unused for 15 minutes, longest unused first. The trash follows, oldest first, only while the state itself is over the budget. Edits are not deleted because something else filled the disk.

A branch is in use while a program has a file open in it, runs from it or works in it. Rebuildable folders are exactly these, and only when Git ignores them and tracks nothing in them:

| Folder | Condition |
| --- | --- |
| `node_modules`, `.next`, `.turbo`, `.parcel-cache` | beside `package.json` |
| `.zig-cache`, `zig-cache`, `zig-out` | beside `build.zig` |
| `target` | beside `Cargo.toml`, with Cargo's `CACHEDIR.TAG` |
| `__pycache__` | anywhere |

`.env` and every folder not in the table are never cleared.

## How Git stays fast

The index is written by the daemon when a program first reads `.git`, with the sizes and times the folder reports, so the first `git status` reads no file. Later ones ask the daemon what changed, through `core.fsmonitor`. The daemon's answer may name a path that did not change. It never leaves one out. After a restart it cannot know what Git saw before, so the first `git status` in each folder looks at every file.

The kernel remembers names and attributes for 5 to 60 seconds. When the daemon changes a folder itself, a child process touches the changed paths so that the kernel asks again.

## Safety rules for the mount

- The daemon never calls `shutdown(2)` on the kernel's socket. The kernel's client can hold the socket's lock while it waits for a reply, and both then wait forever.
- `umount` runs in a child process with a time limit, because it needs the daemon to answer.
- The mount is soft. If the daemon dies, programs get an error, and the next `sfs` replaces the mount.
- The daemon never waits for its own mount while it holds something a request needs.
- The daemon answers a remove of a new `._name` file after that file's first contents arrive, or after half a second. macOS keeps an extended attribute in such a file, and another program's remove can reach it at the same moment. If the remove wins, the kernel refuses its own write and keeps one hold too many on the file (`default_setxattr_doubleagent` in xnu). From then on `umount` says the mount is busy and `umount -f` never returns, until the Mac restarts.
- A signal forces the unmount only while a program holds the folder. When only macOS holds it, a forced unmount can hang.

## Limits

- One user per machine. The sockets refuse every other user except root, which is the kernel.
- No Git LFS contents, no submodules, no names that are not UTF-8.
- An unchanged file whose name has accents is found only in the spelling Git stores, usually the composed one. Finder and other Cocoa programs ask in the decomposed one and do not find it.
- Opening a cloud branch fetches its history, not only its newest files. The Hub's Git endpoint has no partial clone.
- Automatic `git gc` keeps every object, because a folder may show contents no commit has. `git gc --prune=now` by hand does not know that; commit first.
- Hooks in the original checkout's `.git/hooks` are not copied. A relative `core.hooksPath` is.
- `jj` is not supported in a branch folder.

## Tests

| Command | Covers |
| --- | --- |
| `zig build test` | Engine against a model, crash at every step, hostile socket input, projects and folders with real Git |
| `zig build fuzz` | The same model and socket tests at length |
| `node scripts/test-workspace.mjs zig-out/bin/sfs` | A real mount and the real program |
| `… --hub <hub-server.mjs>` | Two machines and a real Hub |
| `cd formal && lake build` | `SfsFormal/Workspace.lean`: moving the base and dropping copies cannot be seen |
