"""Input-only strategies for the sequence and record domains in this study."""

import itertools
import re
from itertools import groupby

from coverage_trial import BUDGET


def features(xs, n):
    """Coarse boundaries and ordered transitions. Ignore absolute sequence positions."""
    seen = {("n", min(n, 3)), ("length", max(-2, min(2, len(xs) - n)))}
    if xs and isinstance(xs[0], dict):
        keys = sorted(set().union(*xs))
        for record in xs:
            for key in keys:
                if key not in record:
                    state = "absent"
                elif record[key] is None:
                    state = "null"
                else:
                    state = max(-1, min(1, record[key]))
                seen.add(("field", key, state))
        return seen
    for value, run in groupby(xs):
        length = sum(1 for _ in run)
        if abs(length - n) <= 1:
            seen.add(("run", min(1, value), length - n))
        if abs(value - n) <= 1:
            seen.add(("value", value - n))
    controls = [x for x in xs if x <= 0]
    seen.update(("transition", a, b) for a, b in itertools.pairwise(controls))
    return seen


def select_pool(feature_sets, order):
    covered = set().union(*feature_sets[:20])
    candidates = list(order)
    selected = []
    for _ in range(BUDGET):
        best = max(candidates, key=lambda i: len(feature_sets[i] - covered))
        covered.update(feature_sets[best])
        candidates.remove(best)
        selected.append(best)
    return selected


def proposals(description, rng):
    """Generate well-typed values for the two public input shapes."""
    codes = list(dict.fromkeys(map(int, re.findall(r"(?<!\w)-\d+\b", description))))
    if "list of dicts" in description:
        keys = re.search(r"subset of keys (.*?) each", description).group(1).split(", ")
        for key in keys:
            yield [{}, {key: None}, {key: 0}, {key: -1}, {key: 1}], rng.randint(2, 8)
        while True:
            n = rng.randint(2, 8)
            yield (
                [
                    dict(
                        zip(
                            keys,
                            rng.sample([None, -1, 0, n - 1, n, n + 1], len(keys)),
                            strict=True,
                        )
                    )
                    for _ in range(n + 1)
                ],
                n,
            )
    if "as commands" in description and codes:
        # Cover every ordering of three different controls around a payload
        # after reaching the smallest nontrivial nesting depth.
        orders = list(itertools.permutations(codes, 3))
        rng.shuffle(orders)
        for start, end, other in orders:
            yield [start, start, rng.randint(1, 5), end, other], 2
        for code in codes:
            n = rng.randint(2, 6)
            yield list(range(1, n + 2)) + [code] * (n + 1), n
            yield [code] * n + [1, 0] + codes[::-1], n
    while True:
        n = rng.randint(2, 8)
        for length in (n - 1, n, n + 1):
            yield [n] * length, n
        yield list(range(1, n + 2)) + [1, -1, 0], n
        yield [n - 1, n, n + 1, 0, -n, n, n], n


def generate(description, rng, excluded):
    cases = []
    for xs, n in itertools.islice(proposals(description, rng), 200):
        pair = (xs, n)
        if pair not in excluded and pair not in cases:
            cases.append(pair)
            if len(cases) == BUDGET:
                return cases
    raise ValueError("not enough unique boundary inputs")
