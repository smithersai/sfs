#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 scripts/check-memory-audit.py
python3 verify/smt/run_smt_suite.py
mkdir -p "$tmp/verify"
cp -R verify/smt "$tmp/verify/"
ln -s "$PWD/src" "$tmp/src"
(
  cd "$tmp"
  echo '{}' > verify/smt/model_pins.json
  if python3 verify/smt/run_smt_suite.py --check 2>err; then exit 1; fi
  grep 'source or model drift' err
)
if grep -En '\b(sorry|admit|axiom)\b' formal/{*.lean,SfsFormal/*.lean}; then exit 1; fi
(cd formal && lake build && lake env lean --run Oracle.lean > "$tmp/oracle")
SFS_PATH_ORACLE=1 zig build fuzz > "$tmp/fuzz"
grep '^paths=' "$tmp/fuzz" | cut -d= -f2 | tr -d '\n' > "$tmp/zig"
test "$(wc -c < "$tmp/zig")" -eq 16384
cmp "$tmp/oracle" "$tmp/zig"
echo '16384 path verdicts matched'
tail -1 "$tmp/fuzz"
grep -h '^theorem ' formal/SfsFormal/*.lean | wc -l
