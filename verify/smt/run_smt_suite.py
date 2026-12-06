"""Check whole production modules and proof files before invoking Z3."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

root = Path("verify/smt")
sources = ["src/" + f + ".zig" for f in
           ("core/overlay", "core/manifest", "fuse/linux", "ctl/server")]
proofs = sorted((root / "proofs").glob("*.smt2"))
if {p.stem for p in proofs} != {"http", "whiteout", "tree", "fuse"}:
    raise SystemExit("unexpected proof set")
pins = {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in list(map(Path, sources)) + proofs}
parser = argparse.ArgumentParser()
parser.add_argument("--check", action="store_true", help="only validate pins")
args = parser.parse_args()
if json.loads((root / "model_pins.json").read_text()) != pins:
    raise SystemExit("source or model drift: review before updating SHA256 pins")
print(len(sources), "production pins")
if not args.check:
    for proof in proofs:
        result = subprocess.run(["z3", "-smt2", str(proof)], capture_output=True,
                                text=True, timeout=30, check=True)
        if result.stderr or result.stdout.split() != ["sat", "unsat"]:
            raise SystemExit(f"{proof}: {result.stdout} {result.stderr}")
        print(proof, "sat / unsat")
