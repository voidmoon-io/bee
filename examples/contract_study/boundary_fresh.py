"""Post-hoc sensitivity check on new input pools for the two known model failures."""

import json
import random
from collections import Counter

from boundaries import features, select_pool
from boundary_trial import choose
from expanded import expanded
from report import read
from scoring import oracle
from study import ROOT, run_worker, same


def assess(row, sources):
    name = row["name"]
    pool, held = expanded(name)
    base = [features(*pair) for pair in pool[:20]]
    excluded = {(tuple(x), n) for x, n in pool + held}
    counts = Counter()
    for seed in range(30):
        rng = random.Random(f"fresh-boundary/{name}/{seed}")
        pairs = []
        while len(pairs) < 200:
            xs = rng.choices(
                [0, 0, 1, 1, 2, 2, 3, 4, 5, -1, -1, -2, -3, -4], k=rng.randint(1, 48)
            )
            n = rng.randint(1, 8)
            key = (tuple(xs), n)
            if key not in excluded:
                pairs.append((xs, n))
                excluded.add(key)
        answers = [
            run_worker(sources[row["generation"][role]["digest"]], pairs, False)
            for role in ("first", "peer", "second")
        ]
        if any(a is None for batch in answers for a in batch):
            raise ValueError("worker failed")
        first, *peers = answers
        disagreement = [0] * 20 + [
            sum(not same(a, peer[i]) for peer in peers) for i, a in enumerate(first)
        ]
        order = list(range(20, 220))
        boundary = select_pool(base + [features(*p) for p in pairs], order)
        chosen = {
            "random": order[:5],
            "pool": boundary,
            "disagreement": sorted(order, key=lambda i: -disagreement[i])[:5],
            "disagreement_then_pool": choose(
                "disagreement_then_pool", (order, boundary, []), disagreement
            ),
            "any_of_200": order,
        }
        failures = {
            i + 20 for i, p in enumerate(pairs) if not same(first[i], oracle(name, *p))
        }
        for arm, selection in chosen.items():
            counts[arm] += bool(failures.intersection(selection))
    return counts


if __name__ == "__main__":
    sources = json.loads((ROOT / "generators.json").read_text())
    print(
        json.dumps(
            {row["name"]: assess(row, sources) for row in read() if row["first"]},
            indent=2,
        )
    )
