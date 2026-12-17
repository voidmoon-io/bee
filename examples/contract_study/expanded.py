"""Exploratory replay. Change only the number and distribution of feedback inputs."""

import argparse
import json
import random
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import study
from scoring import inputs
from tasks import TASKS


def expanded(name):
    probe, holdout = inputs(name)
    rng = random.Random("extra200/" + name)
    while len(probe) < 220:
        if TASKS[name] == "compat":
            xs = [
                {
                    k: rng.choice([None, -9, -1, 0, 1, 5, 10])
                    for k in ("new", "old", "v")
                    if rng.random() < 0.6
                }
                for _ in range(rng.randint(1, 20))
            ]
        else:
            xs = rng.choices(
                [0, 0, 1, 1, 2, 2, 3, 4, 5, -1, -1, -2, -3, -4], k=rng.randint(1, 48)
            )
        pair = (xs, rng.randint(1, 8))
        if pair not in probe and pair not in holdout:
            probe.append(pair)
    return probe, holdout


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", type=Path, required=True)
    args = parser.parse_args()
    if study.freeze() != json.loads((study.ROOT / "frozen.json").read_text()):
        raise ValueError("Original protocol changed")
    original = [
        json.loads(line)
        for line in (study.ROOT / "results.jsonl").read_text().splitlines()
    ]
    if [row["name"] for row in original] != list(TASKS):
        raise ValueError("Incomplete first run")
    for row in original:
        for usage in row["generation"].values():
            if not (args.live / usage["digest"]).exists():
                raise ValueError("Missing original response")
    provider = study.Provider(args.live)
    # Inject only the new input generator. Keep the frozen trial and scorer intact.
    with patch.object(study, "inputs", expanded), ThreadPoolExecutor(6) as pool:
        for old, result in zip(
            original,
            pool.map(lambda name: study.trial(name, provider), TASKS),
            strict=True,
        ):
            assert (
                old["generation"] == result["generation"]
                and old["first"] == result["first"]
            )
            print(json.dumps(result), flush=True)
