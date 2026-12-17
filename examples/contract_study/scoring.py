"""Offline reference. Never included in the model or worker context."""

import random
from collections import Counter
from itertools import groupby
from math import gcd

from tasks import TASKS


def inputs(name):
    group = TASKS[name]
    rng = random.Random("bee32/" + name)
    if group == "compat":
        prefix = [
            [],
            [{}],
            [{"new": None, "old": 2}, {"new": 0, "old": -1, "v": 1}, {}],
            [{"v": 0}, {"old": None, "v": 3}, {"new": -2}],
        ]

        def draw():
            return [
                {
                    k: rng.choice([None, -3, -1, 0, 0, 1, 2, 7])
                    for k in ("new", "old", "v")
                    if rng.random() < 0.65
                }
                for _ in range(rng.randint(1, 14))
            ]
    else:
        prefix = [
            [],
            [0],
            [1, 1, 0, 1, -1, 1],
            [1, 2, 3, -1, 0, 2, -2, -3, 4],
            [0, 0, 0],
            [-1, -2, -3],
            [1, 2, 1, 2],
            [1, 1, 1, 2, 2, 1],
        ]

        def draw():
            return rng.choices(
                [0, 0, 1, 1, 1, 2, 2, 3, 4, 5, -1, -1, -2, -3, -4], k=rng.randint(1, 24)
            )

    pairs = [(x, n) for x in prefix for n in (1, 3)]
    while len(pairs) < 120:
        pair = (draw(), rng.randint(1, 8))
        if pair not in pairs:
            pairs.append(pair)
    return pairs[:20], pairs[20:]


def state(name, xs, n):
    a = []
    b = []
    times = {}
    out = []
    value = 0
    run = 0
    tokens = n
    for i, x in enumerate(xs):
        y = 0
        if name == "lru":
            if x == 0:
                a.clear()
            if abs(x) in a:
                a.remove(abs(x))
            if x > 0:
                a.append(x)
            if len(a) > n:
                y = a.pop(0)
        elif name == "undo":
            if x > 0:
                a = (a + [value])[-n:]
                b = []
                value += x
            elif x == -1 and a:
                b.append(value)
                value = a.pop()
            elif x == -2 and b:
                a.append(value)
                value = b.pop()
            elif x == 0:
                a = []
                b = []
            y = value
        elif name == "cooldown":
            if x == 0:
                times.clear()
            elif x < 0:
                times.pop(-x, None)
            elif x not in times or i - times[x] > n:
                times[x] = i
                y = 1
        elif name == "expiry":
            if x > 0:
                times[x] = i
            if x < 0:
                times.pop(-x, None)
            y = sum(i - t < n for t in times.values())
        elif name == "queue":
            if x > 0 and x not in a and len(a) < n:
                a.append(x)
            elif x < 0 and -x in a:
                a.remove(-x)
                a.insert(0, -x)
            elif x == 0 and a:
                a.pop(0)
            y = a[0] if a else 0
        elif name == "ledger":
            if x > 0:
                value += x
            elif x == -1 and len(a) < n:
                a.append(value)
            elif x == -2 and a:
                value = a.pop()
            elif x == -3 and a:
                a.pop()
            y = value
        elif name == "streak":
            if x < 0:
                run = value = 0
            elif x > 0:
                run = run + 1 if x == value else 1
                value = x
                y = int(run == n)
        elif name == "quota":
            tokens = min(n, tokens + 1)
            if x == 0:
                tokens = 0
            elif x <= tokens:
                tokens = min(n, tokens - x)
            y = tokens
        else:
            raise ValueError(name)
        out.append(y)
    return out


def transform(name, xs, n):
    if not xs:
        return []
    if name == "waterfill":
        weights = list(map(abs, xs)) if any(xs) else [1] * len(xs)
        shares = [divmod(w * n, sum(weights)) for w in weights]
        portions = [q for q, r in shares]
        for i in sorted(range(len(xs)), key=lambda i: -shares[i][1])[
            : n - sum(portions)
        ]:
            portions[i] += 1
        return portions
    if name == "spans":
        values = sorted({v for x in xs for v in range(x - n, x + n + 1)})
        return [
            [g[0], g[-1]]
            for g in (
                [p[1] for p in seq]
                for _, seq in groupby(enumerate(values), lambda p: p[1] - p[0])
            )
        ]
    if name == "zigzag":
        return max(
            [xs[i : i + n] for i in range(max(1, len(xs) - n + 1))],
            key=lambda a: (abs(sum(a)), -sum(a)),
        )
    if name == "cancellation":
        a = []
        for x in xs:
            a.append(x)
            if len(a) >= n and len(set(a[-n:])) == 1:
                del a[-n:]
        return a
    if name == "dense_rank":
        rank = {x: i for i, (x, _) in enumerate(Counter(xs).most_common(n), 1)}
        return [rank.get(x, 0) for x in xs]
    if name == "rotation":
        return min(xs[i:] + xs[:i] for i in range(0, len(xs), gcd(n, len(xs))))
    if name == "greedy":
        a = []
        for i in sorted(range(len(xs)), key=lambda i: -xs[i]):
            if all(abs(i - j) > 1 for j in a):
                a.append(i)
        return sorted(a[:n])
    if name == "local_extrema":
        return [
            i
            for i, x in enumerate(xs)
            if all(v < x for v in xs[max(0, i - n) : i])
            and all(v <= x for v in xs[i + 1 : i + n + 1])
        ]
    raise ValueError(name)


def compat(name, xs, n):
    y = n
    result = []
    for d in xs:
        present = next((k for k in ("new", "old", "v") if k in d), None)
        first = d.get(present)

        def get(k, default, d=d):
            return default if d.get(k) is None else d[k]

        if name == "aliases":
            y = get(present, n)
        elif name == "overlay":
            y = get(present, n) if present else y
        elif name == "limits":
            x = get("new", get("old", get("v", n)))
            y = -1 if x < 0 else min(x, n)
        elif name == "units":
            y = (
                n
                if first is None
                else max(0, first * {"new": 1, "old": 1000, "v": 60000}[present])
            )
        elif name == "flags":
            y = int(
                bool(
                    get(
                        "new", not d["old"] if d.get("old") is not None else get("v", n)
                    )
                )
            )
        elif name == "deltas":
            if "new" in d:
                y = get("new", n)
            else:
                y += get("old", -get("v", 0))
            y = max(y, 0)
        elif name == "versions":
            keys = ["new", "old"] if n % 2 == 0 else ["old", "new"]
            y = next(
                (
                    d[k] * (n if k == "old" else 1)
                    for k in keys + ["v"]
                    if d.get(k) is not None
                ),
                0,
            )
        elif name == "range":
            lo, hi = sorted([get("old", 0), get("v", 2 * n)])
            y = max(lo, min(hi, get("new", n)))
        else:
            raise ValueError(name)
        result.append(y)
    return result


def modules(name, xs, n):
    if name == "pages":
        a = [xs[i : i + n] for i in range(0, len(xs), n)]
        b = [p[-1] for p in a if sum(p) >= 0]
    elif name == "batch":
        a = [[v, len(list(g))] for v, g in groupby(xs)]
        b = [v for v, k in a if k >= n for _ in range(k)]
    elif name == "ranges":
        a = []
        for v in sorted(set(xs)):
            if not a or v - a[-1][-1] > n:
                a.append([])
            a[-1].append(v)
        b = [[g[0], g[-1], len(g)] for g in a]
    elif name == "diffs":
        a = [[i, xs[i] - xs[i - n]] for i in range(n, len(xs))]
        b = [i for i, _ in sorted(a, key=lambda p: -abs(p[1]))[:2]]
    elif name == "prefix":
        a = []
        s = 0
        for x in xs:
            s = 0 if x == n else s + x
            a.append(s)
        b = [i for i, x in enumerate(a) if x > max([0] + a[:i])]
    elif name == "buckets":
        a = [[x // n, x] for x in xs]
        b = [
            [k, sum(v for j, v in a if j == k)] for k in dict.fromkeys(k for k, v in a)
        ]
    elif name == "runs":
        a = [[]]
        for v in xs:
            if v:
                a[-1].append(v)
            else:
                a.append([])
        b = [sum(g) if len(g) >= n else None for g in a]
    elif name == "cycle":
        a = [[xs[(i + j) % len(xs)] for j in range(n)] for i in range(len(xs))]
        b = [i for i, g in enumerate(a) if g not in a[:i]]
    else:
        raise ValueError(name)
    return [a, b]


def oracle(name, xs, n):
    return {
        "state": state,
        "transform": transform,
        "compat": compat,
        "modules": modules,
    }[TASKS[name]](name, xs, n)
