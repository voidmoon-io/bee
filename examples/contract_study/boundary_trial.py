"""Replay boundary strategies with the frozen scorer and hosted response cache."""

import argparse
import json
import random
from pathlib import Path

from boundaries import features, generate, select_pool
from coverage_trial import BUDGET, SEEDS, load_peers, verify
from expanded import expanded
from provider_trial import batches
from report import read
from scoring import oracle
from study import ROOT, run_worker, same
from tasks import spec


def extend(data, row, source):
    name = row["name"]
    pool, held = expanded(name)
    sets = [features(xs, n) for xs, n in pool]
    fresh = []
    schedules = []
    for seed in range(SEEDS):
        order = list(range(20, 220))
        random.Random(f"coverage/{seed}/{name}").shuffle(order)
        cases = generate(
            spec(name), random.Random(f"boundary/{seed}/{name}"), pool + held
        )
        indices = []
        for pair in cases:
            if pair not in fresh:
                fresh.append(pair)
            indices.append(320 + fresh.index(pair))
        schedules.append((order, select_pool(sets, order), indices))
    first = run_worker(source, fresh, row["family"] == "modules")
    if any(y is None for y in first):
        raise ValueError(f"invalid boundary response for {name}")
    data["first"][name].extend(first)
    data["correct"][name].extend(oracle(name, x, n) for x, n in fresh)
    data["larger_n"][name].extend(oracle(name, x, n + 1) for x, n in fresh)
    data["lost_last"][name].extend(oracle(name, x[:-1], n) for x, n in fresh)
    data["reversed"][name].extend(oracle(name, x[::-1], n) for x, n in fresh)
    return schedules


def choose(arm, schedule, disagreement):
    order, boundary, fresh = schedule
    if arm == "pool":
        return boundary
    if arm == "generated":
        return fresh
    ranked = sorted(
        (i for i in order if disagreement[i]), key=lambda i: -disagreement[i]
    )
    if arm == "disagreement_then_pool":
        return list(dict.fromkeys(ranked + boundary))[:BUDGET]
    return (ranked[:2] + fresh)[:BUDGET]


def run(binary):
    data = batches()
    peers = load_peers()
    sources = json.loads((ROOT / "generators.json").read_text())
    schedules = {
        r["name"]: extend(data, r, sources[r["generation"]["first"]["digest"]])
        for r in read()
    }
    truth = data["correct"]
    results = {}
    for label, batch in data.items():
        diffs = {
            k: {
                i
                for i, (a, b) in enumerate(zip(v, truth[k], strict=True))
                if not same(a, b)
            }
            for k, v in batch.items()
        }
        wrong = {k for k in diffs if diffs[k].intersection(range(220, 320))}
        baseline = {k for k in diffs if diffs[k].intersection(range(20))}
        disagreement = {
            k: [sum(not same(a, p[i]) for p in peers[k]) for i, a in enumerate(v[:220])]
            for k, v in batch.items()
        }
        row = {"wrong": len(wrong), "baseline_misses": sorted(wrong - baseline)}
        for arm in ("pool", "generated", "hybrid", "disagreement_then_pool"):
            catches = dict.fromkeys(sorted(wrong - baseline), 0)
            alarms = {}
            for seed in range(SEEDS):
                indices = {
                    k: list(range(20))
                    + choose(arm, schedules[k][seed], disagreement[k])
                    for k in batch
                }
                flagged = {k for k in batch if diffs[k].intersection(indices[k])}
                for k in flagged - wrong:
                    alarms[k] = alarms.get(k, 0) + 1
                for k in catches:
                    catches[k] += k in flagged
                if seed == 0:
                    expected = {k: [truth[k][i] for i in indices[k]] for k in batch}
                    actual = {k: [batch[k][i] for i in indices[k]] for k in batch}
                    verify(binary, expected, actual, flagged)
            row[arm] = {
                "additional_detections": catches,
                "holdout_passes_flagged": alarms,
            }
        results[label] = row
    return {"extra_cases": BUDGET, "seeds": SEEDS, "results": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    print(
        json.dumps(run(parser.parse_args().binary.resolve()), indent=2, sort_keys=True)
    )
