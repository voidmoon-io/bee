"""Input-only exploration of longer transitions on the frozen semantic pilot."""

import json
import random
import sys
from collections import defaultdict, deque
from itertools import combinations
from pathlib import Path

from semantic_trial import ROOT, expanded, run, schedules


def routes(edges, start):
    """One shortest command sequence per reachable state."""
    paths = {start: ()}
    queue = deque([start])
    while queue:
        src = queue.popleft()
        for cmd, dst in edges[src]:
            if dst not in paths:
                paths[dst] = (*paths[src], cmd)
                queue.append(dst)
    return paths


def excursions(graph, rng, excluded, *, overflow=False):
    edges = defaultdict(list)
    for src, cmd, dst in graph["edges"]:
        edges[src].append((cmd, dst))
    for options in edges.values():
        rng.shuffle(options)
    start = graph["start"]
    paths = routes(edges, start)
    back = {s: routes(edges, s).get(start, ()) for s in paths}
    candidates = []
    for state, prefix in paths.items():
        repeat = ()
        if overflow and prefix and (prefix[-1], state) in edges[state]:
            repeat = (prefix[-1],)
        for action, mid in edges[state]:
            if repeat == (action,):
                continue
            for leave, dst in edges[mid]:
                if mid == dst:
                    continue
                commands = prefix + repeat + (action, leave) + back[dst]
                if len(commands) > 10:
                    continue
                # Prefer boundary actions that preserve the abstract state,
                # then leave via different transitions on successive probes.
                candidates.append(
                    (
                        state,
                        action,
                        leave,
                        commands,
                        start if back[dst] else dst,
                        mid == state,
                    )
                )
    rng.shuffle(candidates)
    used_actions, used_exits = set(), set()
    selected = []

    def priority(option):
        state, action, leave, _, _, loop = option
        return (
            len(paths[state]),
            loop,
            (state, action) not in used_actions,
            (state, leave) not in used_exits,
        )

    while candidates and len(selected) < 5:
        best = max(candidates, key=priority)
        candidates.remove(best)
        state, action, leave, commands, end, _ = best
        xs = list(commands)
        while len(xs) < 10:
            cmd, end = rng.choice(edges[end])
            xs.append(cmd)
        if (xs, 2) in excluded or xs in selected:
            continue
        selected.append(xs)
        used_actions.add((state, action))
        used_exits.add((state, leave))
    if len(selected) != 5:
        raise ValueError("not enough distinct paths")
    return selected


def diverse(cases, rng):
    """Retain three examples covering distinct normalized command triples."""
    triples = []
    for xs in cases:
        symbols = [min(x, 1) for x in xs]
        triples.append(set(zip(symbols, symbols[1:], symbols[2:], strict=False)))
    remaining = list(range(len(cases)))
    rng.shuffle(remaining)
    covered = set()
    selected = []
    for _ in range(3):
        best = max(remaining, key=lambda i: len(triples[i] - covered))
        covered.update(triples[best])
        remaining.remove(best)
        selected.append(cases[best])
    return selected


def path_schedules(name, proposals):
    old = schedules(name, proposals)
    direct = old["direct"][0]
    pool, held = expanded(name)
    excluded = pool + held + [(xs, 2) for xs in direct]
    subsets = list(combinations(direct, 3))
    result = {
        "direct": [direct],
        "pairs": old["graph"],
        "long": [],
        "mixed_pairs": [],
        "mixed_long": [],
        "diverse_long": [],
        "diverse_overflow": [],
    }
    for seed, pairs in enumerate(old["graph"]):
        paths = excursions(
            proposals[name, "graph"], random.Random(f"paths/{name}/{seed}"), excluded
        )
        result["long"].append(paths)
        kept = diverse(direct, random.Random(f"diverse/{name}/{seed}"))
        overflow = excursions(
            proposals[name, "graph"],
            random.Random(f"paths/{name}/{seed}"),
            excluded,
            overflow=True,
        )
        result["diverse_long"].append(kept + paths[:2])
        result["diverse_overflow"].append(kept + overflow[:2])
        base = list(subsets[seed % len(subsets)])
        for arm, extra in (("mixed_pairs", pairs), ("mixed_long", paths)):
            result[arm].append(base + [xs for xs in extra if xs not in base][:2])
    return result


def summarize(results):
    rows = [
        (f"{name}/{batch}", row)
        for name, task in results.items()
        for batch, row in task.items()
    ]
    misses = [(key, row) for key, row in rows if row["holdout"] and not row["baseline"]]
    report = {}
    for arm in (
        "direct",
        "pairs",
        "long",
        "mixed_pairs",
        "mixed_long",
        "diverse_long",
        "diverse_overflow",
    ):
        runs = 1 if arm == "direct" else 30
        joint = set(range(runs))
        for _, row in misses:
            joint.intersection_update(row[arm])
        report[arm] = {
            "runs": runs,
            "all_misses_caught": len(joint),
            "detections": {key: len(row[arm]) for key, row in misses},
            "holdout_passes_flagged": {
                key: len(row[arm])
                for key, row in rows
                if not row["holdout"] and row[arm]
            },
        }
    return report


if __name__ == "__main__":
    results = run(
        Path(sys.argv[1]).resolve(),
        ROOT / "semantic-proposals.jsonl",
        path_schedules,
        record_seeds=True,
    )["results"]
    print(json.dumps(summarize(results), indent=2, sort_keys=True))
