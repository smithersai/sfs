#!/bin/sh
# Disposable Linux native regression. Run as namespace root with mount authority.
set -eu
probe=$1
units=${2:-}
role=${3:-nonroot}
[ "$(id -u)" = 0 ] || exit 80
root=$(mktemp -d /tmp/sfs-mount-root.XXXXXX)
mount -t tmpfs tmpfs "$root"
before=$(awk -v target="$root" '$5==target {print $1}' /proc/self/mountinfo)
cleanup() {
  current=$(awk -v target="$root" '$5==target {print $1}' /proc/self/mountinfo)
  if [ "$current" = "$before" ]; then umount "$root"; fi
  rmdir "$root" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM
chown 1000:1000 "$root"
run() {
  if [ "$role" = root ]; then "$@"
  else setpriv --reuid=1000 --regid=1000 --clear-groups --inh-caps=-all --ambient-caps=-all "$@"
  fi
}
printf 'native=%s role=%s underlying=%s\n' "$(uname -m)" "$role" "$before"
if [ -n "$units" ]; then run env SFS_RUN_KERNEL_TESTS=1 SFS_HELPER_FAILURE_MOUNT_ROOT="$root" timeout 40 "$units"; fi
if [ "$role" = root ]; then
  run env SFS_PROBE_ROOT=1 SFS_PROBE_MOUNT_ROOT="$root" timeout 30 "$probe"
else
  run env SFS_PROBE_MOUNT_ROOT="$root" timeout 30 "$probe"
fi
after=$(awk -v target="$root" '$5==target {print $1}' /proc/self/mountinfo)
[ "$before" = "$after" ] || exit 95
printf 'PASS: original tmpfs mount ID %s remains after SFS cleanup\n' "$after"
