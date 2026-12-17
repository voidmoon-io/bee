import unittest

from adaptive_trial import ROOT, allocate, indices, inputs, range_extensions
from expanded import expanded
from scoring import oracle
from tasks import TASKS


class Adaptive(unittest.TestCase):
    def test_proposals_are_unique_and_disjoint(self):
        cases, usage = inputs(ROOT / "adaptive-inputs.jsonl")
        self.assertEqual(set(cases), set(TASKS))
        self.assertTrue(usage)
        for k, items in cases.items():
            pool, held = expanded(k)
            self.assertEqual(len(items), 10)
            for i, p in enumerate(items):
                self.assertNotIn(p, pool + held + items[:i])

    def test_allocate_only_after_pass_and_match_random_budget(self):
        clean = {"lru", "aliases", "greedy", "runs", "prefix"}
        for seed in range(30):
            a = allocate(clean, {"greedy", "ledger"}, seed)
            self.assertEqual(a["family"], {"lru", "aliases"})
            self.assertEqual(a["adaptive"], {"lru", "aliases", "greedy"})
            self.assertEqual(len(a["matched_random"]), len(a["adaptive"]))
            for arm, selected in a.items():
                self.assertTrue(selected <= clean)
                for name in TASKS:
                    ids = indices(arm, name, selected, seed)
                    self.assertEqual(ids[:25], list(range(25)))
                    self.assertEqual(len(ids), 30 if name in selected else 25)
                    self.assertFalse(set(ids).intersection(range(30, 130)))

    def test_range_keeps_only_distinct_extensions(self):
        pairs = [([1], 2)] * 30
        self.assertEqual(range_extensions(pairs), [])
        pairs[27] = ([1, 2], 3)
        self.assertEqual(range_extensions(pairs), [27])
        pairs[28] = ([1], 4)
        self.assertEqual(range_extensions(pairs), [27, 28])

    def test_fresh_witnesses_for_holdout_disagreements(self):
        # A capacity of five fits all five keys, retains five undo entries,
        # and rejects a batch with only four copies of a value.
        fresh = {
            "lru": ([11, 12, 13, 14, 15], [0] * 5),
            "undo": ([2] * 5 + [-1] * 5, [2, 4, 6, 8, 10, 8, 6, 4, 2, 0]),
            "batch": ([7] * 4, [[[7, 4]], []]),
        }
        cases, _ = inputs(ROOT / "adaptive-inputs.jsonl")
        for name, (xs, expected) in fresh.items():
            pool, held = expanded(name)
            self.assertNotIn((xs, 5), pool + held + cases[name])
            self.assertEqual(oracle(name, xs, 5), expected)
            self.assertNotEqual(oracle(name, xs, 4), expected)
