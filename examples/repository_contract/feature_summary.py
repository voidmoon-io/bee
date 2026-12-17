"""Summarize generated oracle accuracy separately from implementation quality."""

import json
from pathlib import Path

from feature_audit import audit
from summarize import summarize


def load(name):
    return [
        json.loads(line)
        for line in Path(__file__)
        .with_name(f"feature-{name}.jsonl")
        .read_text()
        .splitlines()
    ]


def report():
    specs, rows, screens = map(load, ["contracts", "results", "screen"])
    errors = audit(specs)
    agreed = {s["name"]: set(s["agreed"]) for s in screens}
    totals = summarize(rows, specs)
    totals["audit"] = {
        "generated": sum(len(s["checks"]) for s in specs),
        "wrong": sum(map(len, errors.values())),
        "affected_tasks": [name for name, indices in errors.items() if indices],
        "agreed": sum(map(len, agreed.values())),
        "wrong_after_agreement": sum(
            len(agreed[name].intersection(indices)) for name, indices in errors.items()
        ),
    }
    totals["valid_but_blocked"] = []
    totals["regressed_after_feedback"] = []
    for row in rows:
        first = row["results"]["plain"]
        final = row["results"]["guided"]
        if not final["completed"] and not final["failures"]:
            totals["valid_but_blocked"].append(row["task"])
        if not first["failures"] and final["failures"]:
            totals["regressed_after_feedback"].append(row["task"])
    totals["including_generation_and_screen"] = round(
        totals["spend"] + sum(x["usage"]["cost"] for x in specs + screens), 9
    )
    return totals


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
