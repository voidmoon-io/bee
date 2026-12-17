import json
import unittest
from collections import Counter
from itertools import combinations

from path_trial import path_schedules, routes, summarize
from semantic_generate import error
from semantic_trial import ROOT, STATE, expanded


class Paths(unittest.TestCase):
    def test_shortest_paths_handle_cycles(self):
        edges = {"s": [(0, "s"), (1, "a"), (2, "b")], "a": [(3, "b")], "b": [(4, "s")]}
        self.assertEqual(routes(edges, "s"), {"s": (), "a": (1,), "b": (2,)})

    def test_frozen_inputs_preserve_budgets_and_graph_edges(self):
        proposals = {
            (r["task"], r["arm"]): r["response"]
            for r in map(
                json.loads, (ROOT / "semantic-proposals.jsonl").read_text().splitlines()
            )
        }
        for name in STATE:
            graph = proposals[name, "graph"]
            edges = {(src, cmd): dst for src, cmd, dst in graph["edges"]}
            runs = path_schedules(name, proposals)
            pool, held = expanded(name)
            for arm, groups in runs.items():
                self.assertEqual(len(groups), 1 if arm == "direct" else 30)
                for group in groups:
                    self.assertIsNone(error("direct", {"cases": group}))
                    for xs in group:
                        self.assertNotIn((xs, 2), pool + held)
                        if xs in runs["direct"][0]:
                            continue
                        state = graph["start"]
                        for cmd in xs:
                            state = edges[state, cmd]
            expected = Counter({subset: 3 for subset in combinations(range(5), 3)})
            for arm in ("mixed_long", "mixed_pairs"):
                observed = Counter(
                    tuple(runs["direct"][0].index(xs) for xs in group[:3])
                    for group in runs[arm]
                )
                self.assertEqual(observed, expected)
            for a, b in zip(
                runs["diverse_long"], runs["diverse_overflow"], strict=True
            ):
                self.assertEqual(a[:3], b[:3])

    def test_joint_catches_require_same_seed(self):
        results = {"fixture": {}}
        for key, seed in [("a", 0), ("b", 1)]:
            results["fixture"][key] = dict.fromkeys(
                [
                    "direct",
                    "pairs",
                    "long",
                    "mixed_pairs",
                    "mixed_long",
                    "diverse_long",
                    "diverse_overflow",
                ],
                (seed,),
            )
            results["fixture"][key].update(baseline=False, holdout=True)
        self.assertEqual(summarize(results)["long"]["all_misses_caught"], 0)
