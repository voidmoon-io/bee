"""Seed deterministic boundary defects; only count defects with a witness."""

import json
from itertools import product

from feature_audit import expected
from feature_summary import load
from features import FEATURES
from vote_report import decide
from votes import HERE, fresh


def variants(name):
    def ref(xs, n):
        return expected(name, xs, n)

    return {
        "drop_first": lambda x, n: ref(x[1:], n),
        "drop_last": lambda x, n: ref(x[:-1], n),
        "n_plus_one": lambda x, n: ref(x, n + 1),
        "n_minus_one": lambda x, n: ref(x, max(1, n - 1)),
        "ignore_zero": lambda x, n: ref(list(filter(None, x)), n),
        "drop_last_result": lambda x, n: ref(x, n)[:-1],
        "empty_off_by_one": lambda x, n: ref(x, n) if x else [0],
        "single_item": lambda x, n: ref(x, n) if len(x) != 1 else [],
        "exact_length": lambda x, n: ref(x, n) if len(x) != n else [],
        "ignore_remainder": lambda x, n: ref(x[: len(x) // n * n], n),
    }


def witnesses(name):
    for length in range(6):
        for xs in product([0, 1, 3, 4], repeat=length):
            if name == "gap_runs" and list(xs) != sorted(set(xs)):
                continue
            for n in range(1, 5):
                yield list(xs), n


def run():
    votes = [
        json.loads(line) for line in (HERE / "votes.jsonl").read_text().splitlines()
    ]
    results = {}
    for spec, screen in zip(load("contracts"), load("screen"), strict=True):
        name = spec["name"]
        assert name == screen["name"]
        old = spec["checks"]
        inputs = [[xs, n] for xs, n, _ in old] + fresh(name)
        rows = [r["answers"] for r in votes if r["name"] == name]
        assert len(rows) == 3
        predicted = [decide(values, 3) for values in zip(*rows, strict=True)]
        assert len(predicted) == len(inputs)
        executed = [
            (x, n, y)
            for (x, n), y in zip(inputs, predicted, strict=True)
            if y is not None
        ]
        original = [
            (x, n, y)
            for (x, n), y in zip(inputs[: len(old)], predicted[: len(old)], strict=True)
            if y is not None
        ]
        suites = {
            "proposed": old,
            "blind_agreement": [old[i] for i in screen["agreed"]],
            "filter": [
                case
                for case, y in zip(old, predicted[: len(old)], strict=True)
                if case[2] == y
            ],
            "execution": original,
            "expanded": executed,
            "independent": FEATURES[name][1],
            "with_explicit_empty": executed + [([], 1, [])],
            "combined": executed + FEATURES[name][1],
        }
        grid = [(x, n, expected(name, x, n)) for x, n in witnesses(name)]
        defects = {
            k: fn
            for k, fn in variants(name).items()
            if any(fn(x, n) != y for x, n, y in grid)
        }
        results[name] = {"witnessed": list(defects), "suites": {}}
        for label, cases in suites.items():
            wrong = sum(expected(name, x, n) != y for x, n, y in cases)
            caught = [
                key
                for key, fn in defects.items()
                if any(fn(x, n) != y for x, n, y in cases)
            ]
            results[name]["suites"][label] = {
                "wrong": wrong,
                "caught": caught,
                "cases": len(cases),
            }
    return results


def summarize(results):
    print("Witnessed faults", sum(len(row["witnessed"]) for row in results.values()))
    for label in next(iter(results.values()))["suites"]:
        suites = [row["suites"][label] for row in results.values()]
        print(
            label,
            "wrong expectations",
            sum(s["wrong"] for s in suites),
            "false rejections",
            sum(bool(s["wrong"]) for s in suites),
            "faults caught on valid suites",
            sum(len(s["caught"]) for s in suites if not s["wrong"]),
            "eligible faults",
            sum(
                len(row["witnessed"])
                for row in results.values()
                if not row["suites"][label]["wrong"]
            ),
        )


if __name__ == "__main__":
    summarize(run())
