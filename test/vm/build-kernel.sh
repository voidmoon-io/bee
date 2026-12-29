#!/usr/bin/env bash
# Build a matched VM-only Bee and kernel harness without modifying Cargo artifacts.
set -euo pipefail
stage=${1:?usage: build-kernel.sh STAGING_DIRECTORY HARNESS}
harness=${2:?missing kernel test target}
cd "$(dirname "$0")/../.."
cargo test --locked -p bee --features durable-sessions,enforce,acp --test "$harness" \
    --no-run --message-format=json-render-diagnostics > "$stage/build.jsonl"
python3 - "$stage" "$harness" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

stage = Path(sys.argv[1])
executables = {"bee": [], sys.argv[2]: []}
with (stage / "build.jsonl").open() as stream:
    for line in stream:
        event = json.loads(line)
        name = event.get("target", {}).get("name")
        if name in executables and event.get("executable"):
            executables[name].append(event["executable"])
for name, paths in executables.items():
    if len(paths) != 1:
        raise SystemExit(f"expected one {name} executable, got {paths}")
    subprocess.run(["strip", "-o", stage / name, paths[0]], check=True)
PY
