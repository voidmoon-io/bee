"""Keep the README's Rust version table in sync with Cargo's resolved manifests."""
import json
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
metadata = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=root
))
packages = {pkg["name"]: pkg for pkg in metadata["packages"]}
rows = [
    "| Package | Declared minimum Rust |",
    "| --- | --- |",
]
for name, pkg in sorted(packages.items()):
    version = pkg["rust_version"]
    rows.append(f"| `{name}` | {version} |")
    # Check unconditional, non-optional dependencies within the workspace too.
    for dep in pkg["dependencies"]:
        if dep["optional"] or dep["kind"] == "dev" or dep["target"] or dep["name"] not in packages:
            continue
        required = packages[dep["name"]]["rust_version"]
        if tuple(map(int, version.split("."))) < tuple(map(int, required.split("."))):
            sys.exit(f"{name} declares {version} but {dep['name']} needs {required}")

table = "\n".join(rows)
start = "<!-- msrv:start -->"
end = "<!-- msrv:end -->"
readme = root / "README.md"
before, rest = readme.read_text().split(start)
actual, after = rest.split(end)
expected = f"\n{table}\n"
if sys.argv[1:] == ["--write"]:
    readme.write_text(before + start + expected + end + after)
elif actual != expected:
    sys.exit("Rust version table is stale. Run python3 test/check-msrv.py --write")
