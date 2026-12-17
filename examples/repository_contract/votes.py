"""Execution agreement for candidate expectations. Only the isolated worker runs model code."""

import argparse
import hashlib
import json
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from textwrap import indent

from bench import HERE, ask, extract, isolated
from feature_trial import request

STYLES = [
    "Use a direct, readable implementation.",
    "Materialize the input and use indices and slices.",
    "Use a loop with explicit state and handle boundaries carefully.",
]
WORKER = """
import json, resource, sys
for kind, bound in [(resource.RLIMIT_CPU, 3), (resource.RLIMIT_AS, 128<<20),
                    (resource.RLIMIT_FSIZE, 2<<20), (resource.RLIMIT_NPROC, 1)]:
    resource.setrlimit(kind, (bound,bound))
body, inputs = json.load(sys.stdin)
namespace = {}
exec(body, namespace)
def run(xs,n):
    try:
        out = namespace['candidate'](iter(xs),n)
        if type(out) is list:
            return out
    except Exception:
        pass
    return None
print(json.dumps([run(xs,n) for xs,n in inputs],allow_nan=False))
"""


def fresh(name):
    rng = random.Random(1217)
    cases = []
    while len(cases) < 100:
        xs = [rng.randint(-2, 4) for _ in range(rng.randrange(1, 17))]
        if name == "gap_runs":
            xs = sorted(rng.sample(range(-10, 35), len(xs)))
        elif name == "budget_groups":
            xs = list(map(abs, xs))
        pair = [xs, rng.randint(1, 6)]
        if pair not in cases:
            cases.append(pair)
    return cases


def execute(name, text, inputs):
    try:
        body = extract(text, name)
        code = f"def {name}(xs,n):\n" + indent(body, "    ") + f"\ncandidate = {name}\n"
        answers = isolated(WORKER, [code, inputs], timeout=6)
        if isinstance(answers, list) and len(answers) == len(inputs):
            return answers
    except (SyntaxError, ValueError, RecursionError, subprocess.SubprocessError):
        pass
    return [None] * len(inputs)


def run(key, spec, style):
    name = spec["name"]
    inputs = [[xs, n] for xs, n, _ in spec["checks"]] + fresh(name)
    prompt = (
        request(name)
        + " Return only a single Python function. Put imports and helpers inside it. "
        + STYLES[style]
    )
    _, text, usage = ask(key, [{"role": "user", "content": prompt}], max_tokens=1600)
    return {
        "name": name,
        "style": style,
        "usage": usage,
        "digest": hashlib.sha256(text.encode()).hexdigest(),
        "answers": execute(name, text, inputs),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", required=True)
    parser.parse_args()
    key = sys.stdin.readline().strip()
    if not key:
        raise SystemExit("missing key")
    specs = [
        json.loads(line)
        for line in (HERE / "feature-contracts.jsonl").read_text().splitlines()
    ]
    with ThreadPoolExecutor(4) as pool:
        jobs = [(s, i) for s in specs for i in range(3)]
        for row in pool.map(lambda args: run(key, *args), jobs):
            print(json.dumps(row), flush=True)
