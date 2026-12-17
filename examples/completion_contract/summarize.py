"""Read live.py JSON lines from stdin and account for shared first calls."""
import json
import sys

from live import CASES, REPEATS

rows = [json.loads(line) for line in sys.stdin]
expected = {(case[0], r) for case in CASES for r in range(1, REPEATS + 1)}
if {(row["task"], row["repeat"]) for row in rows} != expected or len(rows) != len(expected):
    sys.exit("incomplete or duplicate trial data")
for arm in ("plain", "review", "guided"):
    calls = [c for row in rows for name, c in row["calls"].items() if name in ("plain", arm)]
    print(arm, dict(passed=sum(row[arm] for row in rows), calls=len(calls),
                    repairs=sum(not row["plain"] and row[arm] for row in rows),
                    regressions=sum(row["plain"] and not row[arm] for row in rows),
                    tokens=sum(c["tokens"] for c in calls),
                    seconds=round(sum(c["seconds"] for c in calls), 3),
                    cost=round(sum(c["cost"] for c in calls), 9)))
paired = [row for row in rows if "guided" in row["calls"]]
print("Paired retries", len(paired))
for a,b in [(True,True), (True,False), (False,True), (False,False)]:
    print("review", a, "guided", b, sum(r["review"] == a and r["guided"] == b for r in paired))
print("Guided acceptance and score disagree", sum(r["accepted"] != r["guided"] for r in rows))
print("Actual spend", rows[-1]["cost_to_date"])
