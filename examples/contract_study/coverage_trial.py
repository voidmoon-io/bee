"""Offline selection experiment. Only the scorer can supply expected answers."""

import argparse
import json
import random
from pathlib import Path

from expanded import expanded
from provider_trial import batches, replay
from report import read
from study import ROOT, run_worker, same

BUDGET = 5
SEEDS = 100


def select(candidate, peers, order, guided):
    """Prioritize disagreement, preserving the same random tie order in both arms."""
    if guided:
        order = sorted(
            order, key=lambda i: -sum(not same(candidate[i], p[i]) for p in peers)
        )
    return list(range(20)) + order[:BUDGET]


def load_peers():
    sources = json.loads((ROOT / "generators.json").read_text())
    peers = {}
    for row in read():
        name = row["name"]
        pool, _ = expanded(name)
        peers[name] = []
        for role in ("peer", "second"):
            source = sources[row["generation"][role]["digest"]]
            answers = run_worker(source, pool, row["family"] == "modules")
            if any(a is None for a in answers):
                raise ValueError(f"missing peer answer for {name}")
            peers[name].append(answers)
    return peers


def verify(binary, expected, actual, flagged):
    receipt = replay(binary, expected, actual, "--discover-checks=unittest,node")
    if receipt["decision"] != ("refused" if flagged else "accepted"):
        raise ValueError(receipt["decision"])
    for provider in ("unittest", "node"):
        cases = receipt["evidence"]["current"][provider]["cases"]
        observed = {}
        for key, status in cases.items():
            name = (
                key.split(".test_")[-1]
                if provider == "unittest"
                else json.loads(key)[-1]
            )
            observed[name] = status
        if observed != {
            name: "failed" if name in flagged else "passed" for name in expected
        }:
            raise ValueError(f"{provider} replay mismatch")


def run(binary):
    data = batches()
    peers = load_peers()
    truth = data["correct"]
    results = {}
    for label, batch in data.items():
        wrong = {k for k in batch if not same(batch[k][220:], truth[k][220:])}
        baseline = {k for k in batch if not same(batch[k][:20], truth[k][:20])}
        row = {"wrong": len(wrong), "baseline_misses": sorted(wrong - baseline)}
        for arm in ("random", "disagreement"):
            catches = dict.fromkeys(sorted(wrong - baseline), 0)
            false_alarms = 0
            for seed in range(SEEDS):
                expected, actual = {}, {}
                for k, values in batch.items():
                    order = list(range(20, 220))
                    random.Random(f"coverage/{seed}/{k}").shuffle(order)
                    indices = select(
                        values[:220], peers[k], order, arm == "disagreement"
                    )
                    expected[k] = [truth[k][i] for i in indices]
                    actual[k] = [values[i] for i in indices]
                flagged = {k for k in batch if not same(expected[k], actual[k])}
                false_alarms += len(flagged - wrong)
                for k in catches:
                    catches[k] += k in flagged
                if seed == 0:
                    verify(binary, expected, actual, flagged)
            row[arm] = {"additional_detections": catches, "false_alarms": false_alarms}
        results[label] = row
    return {"extra_cases": BUDGET, "seeds": SEEDS, "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    print(json.dumps(run(parser.parse_args().binary.resolve()), indent=2))
