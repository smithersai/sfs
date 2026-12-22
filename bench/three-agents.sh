#!/bin/sh
# Compare three agents on ~/s-style branch folders with the same three on `git worktree`.
#   bench/three-agents.sh <git repository> <npm|bun|pnpm> <scratch directory> [settle seconds]
# The repository must install, build and test with the commands in three-agents.mjs (hono does).
# Uses its own daemon, mount and caches under the scratch directory, and never touches ~/.sfs or ~/s.
# Measure on an otherwise idle machine: both halves run three installs at once.
set -eu
repo=$(cd "$1" && pwd) m=$2; mkdir -p "$3"; b=$(cd "$3" && pwd -P) settle=${4:-30}
here=$(cd "$(dirname "$0")/.." && pwd)
export SFS_HOME="$b/home" SFS_MOUNT="$b/s" SFS_DISK_EXTENTS="$b/disk-extents" CI=1
export BUN_INSTALL_CACHE_DIR="$b/caches/buncache" npm_config_cache="$b/caches/npmcache"
cc -O2 -o "$SFS_DISK_EXTENTS" "$here/bench/disk-extents.c"
(cd "$here" && zig build -Doptimize=ReleaseFast -p "$b/rel")
sfs="$b/rel/bin/sfs"
if [ ! -e "$b/warm.$m" ]; then # warm caches, once
  rm -rf "$b/warm"; git clone -q "$repo" "$b/warm"
  (cd "$b/warm" && case $m in
    npm) npm ci --no-audit --no-fund ;;
    bun) bun install --frozen-lockfile ;;
    pnpm) pnpm install --frozen-lockfile --store-dir "$b/caches/pnpmstore" ;;
  esac) > "$b/warm.log" 2>&1
  rm -rf "$b/warm"; : > "$b/warm.$m"
fi
# Start from nothing. The home may only go once its mount has.
if [ -e "$b/home" ]; then "$sfs" stop > /dev/null 2>&1 || true; mount | grep -q " on $b/s " && { echo "$b/s is still mounted" >&2; exit 1; }; rm -rf "$b/home"; fi
trap '"$sfs" stop > /dev/null 2>&1 || true' EXIT
"$sfs" add "$repo" --name bench > /dev/null
n=$(date +%s) dirs=
for i in 1 2 3; do mkdir "$b/s/bench/$m-$n-$i"; dirs="$dirs,$b/s/bench/$m-$n-$i"; done
node "$here/bench/three-agents.mjs" --system fs --dirs "${dirs#,}" --state "$b/home" --manager "$m" --caches "$b/caches" --settle "$settle"
"$sfs" stop > /dev/null
node "$here/bench/three-agents.mjs" --system worktree --repo "$repo" --work "$b/worktrees" --manager "$m" --caches "$b/caches" --settle 5
