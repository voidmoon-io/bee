import json
import unittest

from expanded import expanded
from report import read, summarize
from scoring import inputs, oracle
from stress import totals
from study import ROOT, feedback, freeze
from tasks import TASKS


class Study(unittest.TestCase):
    def test_frozen(self):
        self.assertEqual(freeze(), json.loads((ROOT / "frozen.json").read_text()))
        for name in TASKS:
            probe, hidden = inputs(name)
            more, unchanged = expanded(name)
            self.assertEqual(len(hidden), 100)
            self.assertEqual(more[:20], probe)
            self.assertEqual(hidden, unchanged)
            self.assertEqual(len({json.dumps(x) for x in more + hidden}), 320)

    def test_examples(self):
        self.assertEqual(oracle("ledger", [-1, -1, 5, -3, -2], 2), [0, 0, 5, 5, 0])
        self.assertEqual(oracle("greedy", [9, 1, 8, 0, 6], 3), [0, 2, 4])
        self.assertEqual(
            oracle("overlay", [{"new": 0, "old": 1}, {}, {"v": None}], 3), [0, 0, 3]
        )
        self.assertEqual(oracle("runs", [0, 1, 0], 1), [[[], [1], []], [None, 1, None]])
        self.assertEqual(oracle("waterfill", [0, 0, 0], 5), [2, 2, 1])
        self.assertEqual(oracle("undo", [1, 2, -1, -1, -2], 1), [1, 3, 1, 1, 3])
        self.assertEqual(oracle("cooldown", [1, 1, 1, 1], 2), [1, 0, 0, 1])

    def test_disagreement_and_abstention(self):
        args = ([([], 1)], [[1]], [[2]], [[3]], [None])
        self.assertTrue(feedback("differential", *args))
        self.assertFalse(feedback("property", *args))
        self.assertFalse(feedback("combined", *args))
        self.assertTrue(feedback("combined", *args[:3], [[2]], [None]))

    def test_results(self):
        original = read()
        more = [
            json.loads(line)
            for line in (ROOT / "expanded.jsonl").read_text().splitlines()
        ]
        for a, b in zip(original, more, strict=True):
            self.assertEqual(a["generation"], b["generation"])
            self.assertEqual(a["first"], b["first"])
        self.assertEqual(summarize(original)["arms"]["combined"]["solved"], 30)
        self.assertEqual(summarize(more)["arms"]["combined"]["repairs"], ["greedy"])
        counts = totals(json.loads((ROOT / "stress.json").read_text()))
        self.assertEqual(counts["correct"]["total"], 3200)
        self.assertEqual(counts["wrong"]["total"], 7007)
