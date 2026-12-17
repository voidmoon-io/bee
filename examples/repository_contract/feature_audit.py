"""Post-generation audit only. These references are never imported by the live runner."""

import json
from itertools import groupby, pairwise
from pathlib import Path

from features import FEATURES


def expected(name, xs, n):
    if not xs:
        return []
    if name == "gap_runs":
        groups = [[xs[0]]]
        for a, b in pairwise(xs):
            if b - a > n + 1:
                groups.append([])
            groups[-1].append(b)
        return groups
    if name == "tail_windows":
        windows = [xs[i : i + n] for i in range(len(xs) - n + 1)]
        tail = xs[len(windows) :]
        return windows + ([tail] if tail else [])
    if name == "bounded_runs":
        result = []
        for value, run in groupby(xs):
            count = len(list(run))
            result.extend([value, min(n, count - i)] for i in range(0, count, n))
        return result
    if name == "repeat_distance":
        return [
            next((j for j in range(1, min(i, n) + 1) if xs[i - j] == x), 0)
            for i, x in enumerate(xs)
        ]
    if name == "balanced_blocks":
        blocks = (len(xs) + n - 1) // n
        size, extra = divmod(len(xs), blocks)
        starts = [size * i + min(i, extra) for i in range(blocks + 1)]
        return [xs[a:b] for a, b in pairwise(starts)]
    if name == "budget_groups":
        groups = []
        for x in xs:
            if not groups or sum(groups[-1]) + x > n:
                groups.append([])
            groups[-1].append(x)
        return groups
    if name == "zero_neighborhoods":
        intervals = []
        for i, x in enumerate(xs):
            if x == 0:
                start, end = max(0, i - n), min(len(xs) - 1, i + n)
                if intervals and start <= intervals[-1][1]:
                    intervals[-1][1] = end
                else:
                    intervals.append([start, end])
        return intervals
    if name == "every_nth_unique":
        return [x for i, x in enumerate(xs) if xs[: i + 1].count(x) % n == 0]
    if name == "circular_chunks":
        return [[xs[(i + j) % len(xs)] for j in range(n)] for i in range(0, len(xs), n)]
    if name == "trim_streaks":
        runs = [list(run) for _, run in groupby(xs)]
        return [
            x
            for i, run in enumerate(runs)
            if 0 < i < len(runs) - 1 or len(run) < n
            for x in run
        ]
    raise ValueError(name)


def audit(specs):
    for name, (_, cases) in FEATURES.items():
        for xs, n, value in cases:
            assert expected(name, xs, n) == value, (name, xs, n)
    return {
        s["name"]: [
            i
            for i, (xs, n, value) in enumerate(s["checks"])
            if expected(s["name"], xs, n) != value
        ]
        for s in specs
    }


if __name__ == "__main__":
    data = Path(__file__).with_name("feature-contracts.jsonl").read_text()
    specs = [json.loads(line) for line in data.splitlines()]
    errors = audit(specs)
    print(errors)
    print(
        sum(map(len, errors.values())),
        "incorrect out of",
        sum(len(s["checks"]) for s in specs),
    )
