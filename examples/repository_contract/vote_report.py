"""Retrospective evaluation. No audit output is included in model prompts."""

import json
from collections import Counter

from feature_audit import expected
from feature_summary import load
from votes import HERE, fresh


def decide(outputs, threshold):
    counts = Counter(json.dumps(x) for x in outputs if x is not None)
    for value, count in counts.most_common(1):
        if count >= threshold:
            return json.loads(value)
    return None


def summarize():
    records = [
        json.loads(line) for line in (HERE / "votes.jsonl").read_text().splitlines()
    ]
    specs = load("contracts")
    if len(records) != len(specs) * 3:
        raise ValueError("incomplete run")
    counts = {}
    examples = {}
    for spec in specs:
        name = spec["name"]
        rows = [r for r in records if r["name"] == name]
        assert sorted(r["style"] for r in rows) == [0, 1, 2]
        old = [[xs, n] for xs, n, _ in spec["checks"]]
        new = fresh(name)
        inputs = old + new
        assert all(len(r["answers"]) == len(inputs) for r in rows)
        for i, (xs, n) in enumerate(inputs):
            cohort = "original" if i < len(old) else "additional"
            ref = expected(name, xs, n)
            answers = [r["answers"][i] for r in rows]
            policies = {
                "direct": answers[0],
                "majority": decide(answers, 2),
                "unanimous": decide(answers, 3),
            }
            if cohort == "original":
                proposed = spec["checks"][i][2]
                policies["original"] = proposed
                policies["filter"] = (
                    proposed if proposed == policies["unanimous"] else None
                )
            for policy, out in policies.items():
                key = f"{cohort}/{policy}"
                state = "abstain" if out is None else "right" if out == ref else "wrong"
                counts.setdefault(key, Counter())[state] += 1
                if state == "wrong":
                    examples.setdefault(key, {}).setdefault(name, [xs, n, out, ref])
    return {
        "cost": round(sum(r["usage"]["cost"] for r in records), 9),
        "distinct_responses": len({r["digest"] for r in records}),
        "counts": counts,
        "first_errors": examples,
    }


if __name__ == "__main__":
    print(json.dumps(summarize(), indent=2))
