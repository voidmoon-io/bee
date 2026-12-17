"""Retrospective signal detection on controlled good and wrong outputs, without repair."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from report import read
from scoring import inputs, oracle
from study import run_worker, same

ROOT = Path(__file__).resolve().parent


def assess(row, sources):
    name = row["name"]
    multi = row["family"] == "modules"
    _, holdout = inputs(name)

    def source(role):
        return sources[row["generation"][role]["digest"]]

    a, b = [run_worker(source(role), holdout, multi) for role in ("peer", "second")]
    truth = [oracle(name, x, n) for x, n in holdout]
    batches = {
        "correct": truth,
        "larger_n": [oracle(name, x, n + 1) for x, n in holdout],
        "lost_last": [oracle(name, x[:-1], n) for x, n in holdout],
        "reversed": [oracle(name, x[::-1], n) for x, n in holdout],
    }
    result = {}
    for label, batch in batches.items():
        prop = run_worker(
            source("property"),
            [[x, n, y] for (x, n), y in zip(holdout, batch, strict=True)],
            multi,
            True,
        )
        counts = {
            "total": 0,
            "peer": 0,
            "property": 0,
            "combined": 0,
            "consensus": 0,
            "unavailable": 0,
        }
        for i, y in enumerate(batch):
            if label != "correct" and same(y, truth[i]):
                continue
            counts["total"] += 1
            diff = a[i] is not None and not same(a[i], y)
            corroborated = diff and same(a[i], b[i])
            counts["peer"] += diff
            counts["property"] += prop[i] is False
            counts["combined"] += corroborated or prop[i] is False
            counts["consensus"] += corroborated
            counts["unavailable"] += prop[i] is None
        result[label] = counts
    return {"name": name, "counts": result}


def totals(rows):
    result = {}
    for row in rows:
        for label, batch in row["counts"].items():
            key = "correct" if label == "correct" else "wrong"
            counters = result.setdefault(key, {})
            for k, v in batch.items():
                counters[k] = counters.get(k, 0) + v
    return result


if __name__ == "__main__":
    sources = json.loads((ROOT / "generators.json").read_text())
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda r: assess(r, sources), read()))
    print(json.dumps(results, indent=2))
