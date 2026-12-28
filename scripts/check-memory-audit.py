"""Every Zig module is a review unit, including indirect resource calls."""
import hashlib
from pathlib import Path
import re
import sys

files = sorted([*Path("src").rglob("*.zig"), *Path("scripts").rglob("*.zig"), Path("build.zig")])
rows = []
current = {}
for path in files:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    rows.append(f"{path} {digest}")
    current[str(path)] = digest
inventory = "\n".join(rows)
if sys.argv[1:] == ["--inventory"]:
    print(inventory)
    sys.exit()
doc = Path("MEMORY.md").read_text()
recorded = doc.split("```text\n")[-1].split("\n```")[0]
if recorded != inventory:
    previous = dict(re.findall(r"^(.+\.zig) ([a-f0-9]{64})$", recorded, re.M))
    for name in sorted(previous.keys() | current.keys()):
        if previous.get(name) != current.get(name):
            reason = "added" if name not in previous else "removed" if name not in current else "changed"
            print(f"{reason} {name}", file=sys.stderr)
    raise SystemExit("Zig drift: review changed ownership paths and compare --inventory")
reviews = re.findall(r"^- \[(?:ARG|TEST|FUZZ|FV)\] `([^`]+)` .{40,}$", doc, re.M)
if sorted(reviews) != sorted(map(str, files)):
    raise SystemExit("missing or duplicate module review")
print(len(files), "audited modules, zero drift")
