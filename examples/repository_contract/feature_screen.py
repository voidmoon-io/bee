"""Blindly predict outputs for the frozen inputs. Do not send the proposed answers."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor

from feature_trial import HERE, ask, request


def prompt(spec):
    inputs = [[xs, n] for xs, n, _ in spec["checks"]]
    return (
        request(spec["name"])
        + " Compute the exact outputs for each [xs,n] input below. "
        'Return only JSON {"outputs":[...]} containing one output list per input in order. '
        "Check boundary conditions carefully. Inputs: " + json.dumps(inputs)
    )


def screen(key, spec):
    answer, _, usage = ask(
        key, [{"role": "user", "content": prompt(spec)}], max_tokens=1600
    )
    outputs = answer.get("outputs") if isinstance(answer, dict) else None
    if not isinstance(outputs, list) or len(outputs) != len(spec["checks"]):
        outputs = [None] * len(spec["checks"])
    agreed = [i for i, (_, _, v) in enumerate(spec["checks"]) if v == outputs[i]]
    return {"name": spec["name"], "outputs": outputs, "agreed": agreed, "usage": usage}


if __name__ == "__main__":
    if sys.argv[1:] != ["--live"]:
        raise SystemExit("pass --live and provide the key on stdin")
    key = sys.stdin.readline().strip()
    specs = [
        json.loads(line)
        for line in (HERE / "feature-contracts.jsonl").read_text().splitlines()
    ]
    with ThreadPoolExecutor(4) as pool:
        for row in pool.map(lambda spec: screen(key, spec), specs):
            print(json.dumps(row), flush=True)
