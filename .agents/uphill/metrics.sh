set -eu
metric() {
    name=$1
    shift
    if "$@"; then result=pass; else result=fail; fi
    echo "$name . $result" >> "$UPHILL_METRICS"
}
metric memory-review python3 scripts/check-memory-audit.py
metric model-review python3 verify/smt/run_smt_suite.py --check
