"""Offline staged allocation. Only an independent test failure can reject."""

import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

from adaptive_generate import add, prior
from coverage_trial import verify
from expanded import expanded
from path_trial import excursions
from report import read
from scoring import oracle
from semantic_generate import graph_error
from study import ROOT, run_worker, same
from tasks import STATE, TASKS

SEEDS = 30
FIRST = range(25)
EXTRA = range(25, 30)
HELD = range(30, 130)


def inputs(path):
    saved = prior()
    records = list(map(json.loads, path.read_text().splitlines()))
    if [r["task"] for r in records] != list(TASKS):
        raise ValueError("Incomplete generation")
    cases = {}
    usage = []
    for row in records:
        name = row["task"]
        pool, held = expanded(name)
        cases[name] = saved.get(name, [])
        for call in row["calls"]:
            usage.append(call["usage"])
            add(name, cases[name], call["response"], pool + held)
        if len(cases[name]) != 10 or any(p in pool + held for p in cases[name]):
            raise ValueError(f"invalid input set for {name}")
    return cases, usage


def build(row, cases, sources, graphs):
    name = row["name"]
    pool, held = expanded(name)
    pairs = pool[:20] + cases + held
    if name in STATE:
        graph = graphs[name]
        if issue := graph_error(graph):
            raise ValueError(issue)
        for seed in range(SEEDS):
            paths = excursions(
                graph,
                random.Random(f"paths/{name}/{seed}"),
                pool + held + cases,
                overflow=True,
            )
            pairs.extend((xs, 2) for xs in paths)

    def execute(role, xs):
        code = sources[row["generation"][role]["digest"]]
        answers = run_worker(code, xs, row["family"] == "modules")
        if any(a is None for a in answers):
            raise ValueError(f"invalid {role} for {name}")
        return answers

    truth = [oracle(name, x, n) for x, n in pairs]
    batches = {
        "correct": truth,
        "first": execute("first", pairs),
        "larger_n": [oracle(name, x, n + 1) for x, n in pairs],
        "lost_last": [oracle(name, x[:-1], n) for x, n in pairs],
        "reversed": [oracle(name, x[::-1], n) for x, n in pairs],
        "truncate12": [oracle(name, x[:12], n) for x, n in pairs],
        "clamp4": [oracle(name, x, min(n, 4)) for x, n in pairs],
    }
    if sum(not same(truth[i], batches["first"][i]) for i in HELD) != row["first"]:
        raise ValueError(f"unreproduced score for {name}")
    conflicts = False
    if TASKS[name] not in ("state", "compat"):
        peers = [execute(role, pairs[:25]) for role in ("peer", "second")]
        conflicts = any(
            not same(a, b)
            for peer in peers
            for a, b in zip(peer, truth[:25], strict=True)
        )
    return batches, conflicts


def allocate(clean, conflicts, seed):
    # Once stage one passes, candidate and trusted reference agree on those inputs.
    family = {k for k in clean if TASKS[k] in ("state", "compat")}
    adaptive = family | (clean & conflicts)
    matched = set(random.Random(f"budget/{seed}").sample(sorted(clean), len(adaptive)))
    return {
        "five": set(),
        "ten": clean,
        "family": family,
        "adaptive": adaptive,
        "matched_random": matched,
        "adaptive_graph": adaptive,
    }


def indices(arm, name, selected, seed):
    if name not in selected:
        return list(FIRST)
    start = 130 + seed * 5 if arm == "adaptive_graph" and name in STATE else EXTRA.start
    return [*FIRST, *range(start, start + 5)]


def range_extensions(pairs):
    """Add at most two cases that extend the original input range."""
    chosen = []
    for measure in (lambda pair: len(pair[0]), lambda pair: pair[1]):
        best = max(EXTRA, key=lambda i: measure(pairs[i]))
        if best not in chosen and measure(pairs[best]) > max(
            measure(pairs[i]) for i in FIRST
        ):
            chosen.append(best)
    return chosen


def evaluate(binary, table, conflicts, ranges):
    truth = {k: v["correct"] for k, v in table.items()}
    results = {}
    for label in next(iter(table.values())):
        values = {k: v[label] for k, v in table.items()}
        diffs = {
            k: {
                i
                for i, (a, b) in enumerate(zip(truth[k], v, strict=True))
                if not same(a, b)
            }
            for k, v in values.items()
        }
        clean = {k for k, d in diffs.items() if d.isdisjoint(FIRST)}
        wrong = {k for k, d in diffs.items() if not d.isdisjoint(HELD)}
        row = {
            "holdout_failures": sorted(wrong),
            "missed_after_five": sorted(clean & wrong),
            "policies": {},
        }
        counts = defaultdict(Counter)
        for seed in range(SEEDS):
            allocation = allocate(clean, conflicts, seed)
            allocation["range"] = {k for k in clean if ranges[k]}
            for arm, selected in allocation.items():
                if seed and arm not in ("matched_random", "adaptive_graph"):
                    continue
                if arm == "range":
                    ids = {
                        k: list(FIRST) + (ranges[k] if k in selected else [])
                        for k in table
                    }
                else:
                    ids = {k: indices(arm, k, selected, seed) for k in table}
                flagged = {k for k, d in diffs.items() if not d.isdisjoint(ids[k])}
                if seed == 0:
                    verify(
                        binary,
                        {k: [v[i] for i in ids[k]] for k, v in truth.items()},
                        {k: [v[i] for i in ids[k]] for k, v in values.items()},
                        flagged,
                    )
                    row["policies"][arm] = {
                        "extra_checks": sum(len(v) - 20 for v in ids.values()),
                        "extensions": len(selected),
                        "peer_outputs": 50
                        * sum(TASKS[k] not in ("state", "compat") for k in clean)
                        if arm in ("adaptive", "adaptive_graph")
                        else 0,
                    }
                counts[arm]["runs"] += 1
                counts[arm]["detected"] += len(flagged & wrong)
                counts[arm]["holdout_passes_flagged"] += len(flagged - wrong)
                counts[arm].update("miss:" + k for k in wrong - flagged)
                counts[arm].update("extra:" + k for k in flagged - wrong)
        for arm, counter in counts.items():
            row["policies"][arm].update(dict(sorted(counter.items())))
        results[label] = row
    return results


def run(binary):
    cases, usage = inputs(ROOT / "adaptive-inputs.jsonl")
    sources = json.loads((ROOT / "generators.json").read_text())
    graphs = {
        r["task"]: r["response"]
        for r in map(
            json.loads, (ROOT / "semantic-proposals.jsonl").read_text().splitlines()
        )
        if r["arm"] == "graph"
    }
    table = {}
    conflicts = set()
    ranges = {}
    for row in read():
        name = row["name"]
        ranges[name] = range_extensions(expanded(name)[0][:20] + cases[name])
        table[name], conflict = build(row, cases[name], sources, graphs)
        if conflict:
            conflicts.add(name)
    return {
        "calls": len(usage),
        "generation_usd": round(sum(u["cost"] for u in usage), 10),
        "peer_conflicts": sorted(conflicts),
        "results": evaluate(binary, table, conflicts, ranges),
    }


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]).resolve()), indent=2, sort_keys=True))
