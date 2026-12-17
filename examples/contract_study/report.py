"""Paired success, regressions and cold-start costs including all required generators."""

import json
from pathlib import Path

from tasks import TASKS

NEEDS = {
    "first": ["first"],
    "review": ["first"],
    "differential": ["first", "peer"],
    "property": ["first", "property"],
    "combined": ["first", "peer", "second", "property"],
}


def read():
    rows = [
        json.loads(line)
        for line in Path(__file__).with_name("results.jsonl").read_text().splitlines()
    ]
    if [r["name"] for r in rows] != list(TASKS):
        raise ValueError("incomplete trial")
    return rows


def misses(row, arm):
    return row["first"] if arm == "first" else row["arms"][arm]["misses"]


def summarize(rows):
    result = {}
    unique = {}
    for arm, needs in NEEDS.items():
        retries = [u for r in rows if arm != "first" for u in r["arms"][arm]["retry"]]
        usage = [r["generation"][k] for r in rows for k in needs] + retries
        unique.update({u["digest"]: u for u in usage})
        result[arm] = {
            "solved": sum(misses(r, arm) == 0 for r in rows),
            "missed_cases": sum(misses(r, arm) for r in rows),
            "repairs": [r["name"] for r in rows if r["first"] and not misses(r, arm)],
            "regressions": [
                r["name"] for r in rows if not r["first"] and misses(r, arm)
            ],
            "retries": len(retries),
            "calls": len(usage),
            "tokens": sum(u["tokens"] for u in usage),
            "cost": round(sum(u["cost"] for u in usage), 9),
        }
    return {
        "arms": result,
        "unique_calls": len(unique),
        "cost": round(sum(u["cost"] for u in unique.values()), 9),
        "false_property_checks": sum(r["property_false"] for r in rows),
        "invalid_property_checks": sum(r["property_invalid"] for r in rows),
        "tasks_with_false_properties": [r["name"] for r in rows if r["property_false"]],
        "peer_errors": sum(r["peer_errors"] for r in rows),
        "peer_disagreements": sum(r["peer_disagree"] for r in rows),
    }


if __name__ == "__main__":
    print(json.dumps(summarize(read()), indent=2))
