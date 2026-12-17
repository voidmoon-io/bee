"""Compute paired results without charging the shared initial call three times."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def summarize(rows, contracts):
    expected = [contract["name"] for contract in contracts]
    if [row["task"] for row in rows] != expected:
        raise ValueError("incomplete or reordered results")
    for row in rows:
        arms = row["results"]
        for arm, data in arms.items():
            assert data["usage"][0] == arms["plain"]["usage"][0]
            assert len(data["usage"]) == data["turns"]
            assert (
                data["turns"]
                == {
                    "plain": 1,
                    "review": 2,
                    "guided": 1 + bool(arms["guided"]["checks"][0]),
                }[arm]
            )
        assert arms["guided"]["completed"] == (not arms["guided"]["checks"][-1])
    totals = {}
    for arm in ["plain", "review", "guided"]:
        runs = [r["results"][arm] for r in rows]
        calls = [call for run in runs for call in run["usage"]]
        totals[arm] = {
            "solved": sum(r["completed"] and not r["failures"] for r in runs),
            "false_completions": sum(
                r["completed"] and bool(r["failures"]) for r in runs
            ),
            "unfinished": sum(not r["completed"] for r in runs),
            "calls": len(calls),
            "tokens": sum(c["tokens"] for c in calls),
            "cost": round(sum(c["cost"] for c in calls), 9),
        }
    paired = []
    for row in rows:
        arms = row["results"]
        if arms["guided"]["turns"] == 2:
            paired.append(
                {
                    "task": row["task"],
                    "review_pass": not arms["review"]["failures"],
                    "guided_pass": not arms["guided"]["failures"],
                }
            )
    return {
        "arms": totals,
        "paired_retries": paired,
        "spend": round(sum(row["cost"] for row in rows), 9),
    }


if __name__ == "__main__":
    rows = [
        json.loads(line) for line in (ROOT / "results.jsonl").read_text().splitlines()
    ]
    contracts = json.loads((ROOT / "contracts.json").read_text())["contracts"]
    print(json.dumps(summarize(rows, contracts), indent=2))
