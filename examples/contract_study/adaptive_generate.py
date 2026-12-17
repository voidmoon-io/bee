"""Paid only when invoked directly. Propose input data for the budget trial."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from expanded import expanded
from study import ROOT, ask
from tasks import TASKS, spec


def prior():
    return {
        r["task"]: [(xs, 2) for xs in r["response"]["cases"]]
        for r in map(
            json.loads, (ROOT / "semantic-proposals.jsonl").read_text().splitlines()
        )
        if r["arm"] == "direct"
    }


def valid(name, item):
    if not isinstance(item, list) or len(item) != 2:
        return False
    xs, n = item
    if (
        type(n) is not int
        or not 1 <= n <= 8
        or not isinstance(xs, list)
        or not 1 <= len(xs) <= 24
    ):
        return False

    def integer(x):
        return type(x) is int and -20 <= x <= 20

    if TASKS[name] == "compat":
        return all(
            isinstance(x, dict)
            and x.keys() <= {"new", "old", "v"}
            and all(v is None or integer(v) for v in x.values())
            for x in xs
        )
    return all(integer(x) for x in xs)


def add(name, cases, response, excluded):
    if isinstance(response, dict) and isinstance(response.get("inputs"), list):
        for item in response["inputs"]:
            if (
                valid(name, item)
                and tuple(item) not in excluded
                and tuple(item) not in cases
                and len(cases) < 10
            ):
                cases.append(tuple(item))


def generate(key, name, cases):
    pool, held = expanded(name)
    records = []
    for _ in range(3):
        count = 10 - len(cases)
        if not count:
            break
        prompt = (
            spec(name)
            + f"""
Propose {count} diverse additional test inputs as JSON {{"inputs":[[xs,n],...]}} only. No code, answers or explanations. Use n in 1..8. Each xs must contain 1 to 24 items with integer values from -20 to 20 inclusive, or null where allowed by the spec. Exercise realistic edge cases and interactions. Mix short and longer sequences. Avoid duplicates of these previously proposed inputs: {json.dumps(cases)}"""
        )
        response, _, usage = ask(
            key, [{"role": "user", "content": prompt}], max_tokens=2000
        )
        records.append({"response": response, "usage": usage})
        add(name, cases, response, pool + held)
    return {"task": name, "calls": records, "count": len(cases)}


if __name__ == "__main__":
    key = sys.stdin.readline().strip()
    if not key:
        raise ValueError("missing key")
    saved = prior()
    with Path(sys.argv[1]).open("x") as out, ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(generate, key, k, saved.get(k, [])) for k in TASKS]
        for job in jobs:
            print(json.dumps(job.result()), file=out, flush=True)
