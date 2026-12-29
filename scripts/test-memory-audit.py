"""Exercise ownership drift in an isolated tree. Never rewrite the live audit."""
from pathlib import Path
from shutil import copytree, copyfile
from subprocess import run
import sys
from tempfile import TemporaryDirectory


repo = Path(__file__).resolve().parents[1]
checker = repo / "scripts/check-memory-audit.py"
with TemporaryDirectory() as directory:
    root = Path(directory)
    for folder in ("src", "scripts"):
        copytree(repo / folder, root / folder)
    for file in ("build.zig", "MEMORY.md"):
        copyfile(repo / file, root / file)
    run([sys.executable, checker], cwd=root, check=True)
    with (root / "src/ws/cli.zig").open("a") as source:
        source.write("\n// unchecked change\n")
    (root / "src/added.zig").touch()
    (root / "src/core/manifest.zig").unlink()
    result = run([sys.executable, checker], cwd=root, text=True, capture_output=True)
    for message in ("changed src/ws/cli.zig", "added src/added.zig", "removed src/core/manifest.zig"):
        if result.returncode != 1 or message not in result.stderr:
            raise SystemExit(f"missing {message!r} in audit failure: {result}")
print("Ownership audit catches changed, new and removed Zig modules")
