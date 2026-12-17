"""Compare generated contracts against independent tests for new package functions."""

import argparse
import ast
import json
import subprocess
import sys
import textwrap
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bench import HERE, MODULE, REVIEW, ask, episode, extract, source, suite
from features import FEATURES

BASE = json.loads((HERE / "contracts.json").read_text())["baseline"]
ACTIVE = [n for n in BASE["ids"] if n not in BASE["skipped"]]
COMMON = (
    "The function receives a finite one-shot iterable xs of integers and a positive integer n. "
    "Return a Python list (including lists for nested sequences). Use zero-based positions. "
    "For empty input return []."
)
GEN = (
    "Design six boundary-focused examples for this new feature before implementation. "
    'Return only a JSON object {"cases":[[xs,n,expected], ...]}. Use integer arrays of '
    "length at most 16 for xs and n from 1 to 10. Include overlapping cases and exact boundaries. "
    "Do not provide code.\n"
)


def request(name):
    return f"Add {name}(xs, n) to more_itertools.more. {COMMON} {FEATURES[name][0]}"


def generate(name, send):
    answer, raw, usage = send([{"role": "user", "content": GEN + request(name)}])
    if answer is None:
        answer = json.loads(raw.strip().removeprefix("```json").removesuffix("```"))
    cases = []
    for item in answer["cases"]:
        if not isinstance(item, list) or len(item) != 3:
            continue
        xs, n, expected = item
        if not (
            type(n) is int
            and 1 <= n <= 10
            and isinstance(xs, list)
            and len(xs) <= 16
            and all(type(x) is int for x in xs)
            and isinstance(expected, list)
        ):
            continue
        if name == "gap_runs" and xs != sorted(set(xs)):
            continue
        if name == "budget_groups" and any(x < 0 for x in xs):
            continue
        cases.append(item)
        if len(cases) == 6:
            break
    if not cases:
        raise ValueError(name)
    return {"name": name, "checks": cases, "usage": usage}


class Feature:
    def __init__(self, files, spec):
        self.name = spec["name"]
        self.checks = spec["checks"]
        self.hidden = FEATURES[self.name][1]
        self.files = files
        self.cache = {}
        if any(
            isinstance(f, ast.FunctionDef) and f.name == self.name
            for f in ast.parse(files[MODULE]).body
        ):
            raise ValueError("function already exists")

    def prompt(self):
        return request(self.name) + (
            " Return only one complete Python function. Use no dependencies "
            "outside the standard library. Place imports and any helpers inside the function."
        )

    def evaluate(self, response, tests):
        scoring = tests != self.checks
        cases = self.hidden if scoring else self.checks
        try:
            body = extract(response["source"], self.name)
        except (ValueError, SyntaxError, RecursionError) as exc:
            return [str(exc)]
        key = (body, scoring)
        if key not in self.cache:
            module = (
                self.files[MODULE]
                + f"\n\ndef {self.name}(xs, n):\n"
                + textwrap.indent(body, "    ")
                + "\n"
            )
            test = (
                "import unittest\nfrom more_itertools.more import "
                + self.name
                + "\nclass FeatureTests(unittest.TestCase):\n"
            )
            ids = []
            for i, (xs, n, expected) in enumerate(cases):
                test += (
                    f"    def test_{i}(self):\n"
                    f"        self.assertEqual({self.name}(iter({xs!r}), {n}), {expected!r})\n"
                )
                ids.append(f"test_new.FeatureTests.test_{i}")
            files = {**self.files, MODULE: module, "tests/test_new.py": test}
            try:
                result = suite(files, ids + (ACTIVE if scoring else []))
                errors = [f"{k}: {v}" for k, v in result["failures"].items()] + result[
                    "skipped"
                ]
            except (ValueError, subprocess.SubprocessError):
                errors = ["test process failed"]
            self.cache[key] = errors[:6]
        return self.cache[key]


def run(args):
    key = sys.stdin.readline().strip()
    if not key:
        raise SystemExit("missing key")

    def send(messages):
        return ask(key, messages, max_tokens=1600, max_bytes=32000)

    def code(messages):
        _, text, usage = send(messages)
        return {"source": text}, text, usage

    with ThreadPoolExecutor(4) as pool:
        if args.generate:
            for spec in pool.map(lambda name: generate(name, send), FEATURES):
                print(json.dumps(spec), flush=True)
            return
        files = source(args.archive)
        specs = [json.loads(line) for line in args.live.read_text().splitlines()]
        if [s["name"] for s in specs] != list(FEATURES):
            raise ValueError("incomplete specification set")

        def trial(index):
            task = Feature(files, specs[index])
            first = code([{"role": "user", "content": task.prompt()}])
            arms = (
                ["plain", "review", "guided"]
                if index % 2
                else ["plain", "guided", "review"]
            )
            results = {
                arm: episode(task, arm, first, code, task.evaluate, REVIEW)
                for arm in arms
            }
            cost = first[2]["cost"] + sum(
                u["cost"] for r in results.values() for u in r["usage"][1:]
            )
            return {"task": task.name, "results": results, "cost": round(cost, 10)}

        for row in pool.map(trial, range(len(specs))):
            print(json.dumps(row), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--generate", action="store_true")
    group.add_argument("--live", type=Path)
    parser.add_argument("--archive", type=Path)
    run(parser.parse_args())
