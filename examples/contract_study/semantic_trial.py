"""Traverse abstract graphs as input generators. No inferred output is trusted."""

import argparse
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

from coverage_trial import verify
from expanded import expanded
from report import read
from scoring import oracle
from semantic_generate import error
from study import ROOT, run_worker, same
from tasks import STATE


def walk(graph, rng, excluded):
    edges = defaultdict(list)
    if graph:
        for src, command, dst in graph["edges"]:
            edges[src].append((command, dst))
    counts = Counter()
    cases = []
    for _ in range(100):
        state = graph["start"] if graph else None
        previous = None
        xs = []
        local = counts.copy()
        for _ in range(10):
            if graph:
                options = edges[state]

                ranks = {cmd: local[previous, state, cmd] for cmd, _ in options}
                best = min(ranks.values())
                cmd, dst = rng.choice(
                    [edge for edge in options if ranks[edge[0]] == best]
                )
                local[previous, state, cmd] += 1
                previous, state = (state, cmd), dst
            else:
                cmd = rng.randint(-4, 5)
            xs.append(cmd)
        if (xs, 2) not in excluded and xs not in cases:
            counts = local
            cases.append(xs)
        if len(cases) == 5:
            return cases
    raise ValueError("insufficient distinct paths")


def schedules(name, proposals):
    pool, held = expanded(name)
    excluded = pool + held
    graph = proposals[name, "graph"]
    sequences = proposals[name, "direct"]["cases"]
    if any((x, 2) in excluded for x in sequences):
        raise ValueError("direct proposal overlaps prior cases")
    result = {"direct": [sequences]}
    for arm in ("random", "graph"):
        result[arm] = [
            walk(
                graph if arm == "graph" else None,
                random.Random(f"semantic/{name}/{seed}"),
                excluded,
            )
            for seed in range(30)
        ]
    return result


def run(binary, path, schedule_fn=schedules, *, record_seeds=False):
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    proposals = {(r["task"], r["arm"]): r["response"] for r in rows}
    for (name, arm), proposal in proposals.items():
        if issue := error(arm, proposal):
            raise ValueError((name, arm, issue))
    sources = json.loads((ROOT / "generators.json").read_text())
    first = {r["name"]: sources[r["generation"]["first"]["digest"]] for r in read()}
    cli = defaultdict(dict)
    results = {}
    for name in STATE:
        sets = schedule_fn(name, proposals)
        pool, held = expanded(name)
        new = sorted(
            {tuple(xs) for runs in sets.values() for cases in runs for xs in cases}
        )
        pairs = pool[:20] + held + [(list(xs), 2) for xs in new]
        lookup = {xs: i for i, xs in enumerate(new, 120)}
        truth = [oracle(name, x, n) for x, n in pairs]
        batches = {
            "correct": truth,
            "first": run_worker(first[name], pairs, False),
            "larger_n": [oracle(name, x, n + 1) for x, n in pairs],
            "lost_last": [oracle(name, x[:-1], n) for x, n in pairs],
            "reversed": [oracle(name, x[::-1], n) for x, n in pairs],
        }
        if any(y is None for y in batches["first"]):
            raise ValueError(f"missing answers for {name}")
        results[name] = {}
        for label, values in batches.items():
            diff = {
                i
                for i, (y, t) in enumerate(zip(values, truth, strict=True))
                if not same(y, t)
            }
            row = {
                "baseline": bool(diff.intersection(range(20))),
                "holdout": bool(diff.intersection(range(20, 120))),
            }
            for arm, runs in sets.items():
                catches = []
                for seed, cases in enumerate(runs):
                    ids = list(range(20)) + [lookup[tuple(xs)] for xs in cases]
                    if diff.intersection(ids):
                        catches.append(seed)
                    if seed == 0:
                        cli[label, arm][name] = (
                            [truth[i] for i in ids],
                            [values[i] for i in ids],
                        )
                row[arm] = catches if record_seeds else len(catches)
            results[name][label] = row
    for table in cli.values():
        verify(
            binary,
            {k: v[0] for k, v in table.items()},
            {k: v[1] for k, v in table.items()},
            {k for k, v in table.items() if not same(*v)},
        )
    return {
        "calls": len(rows),
        "cost_usd": round(sum(r["usage"]["cost"] for r in rows), 10),
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument(
        "--proposals", type=Path, default=ROOT / "semantic-proposals.jsonl"
    )
    args = parser.parse_args()
    print(
        json.dumps(run(args.binary.resolve(), args.proposals), indent=2, sort_keys=True)
    )
