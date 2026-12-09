#!/usr/bin/env python3
"""One-command local retrain pipeline: ingest fresh bee telemetry + WSL logs -> refit -> export."""
from __future__ import annotations

import pathlib
import subprocess
import sys


def main() -> None:
    root = pathlib.Path(__file__).parent
    data_dir = root / "data"
    bootstrap_path = data_dir / "bootstrap_turns.jsonl"

    subprocess.run([sys.executable, str(root / "ingest.py")], check=True)
    if not bootstrap_path.exists():
        subprocess.run([sys.executable, str(root / "bootstrap.py")], check=True)
    subprocess.run([sys.executable, str(root / "train.py")], check=True)


if __name__ == "__main__":
    main()
