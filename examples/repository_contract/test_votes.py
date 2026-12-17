import unittest

from mutation_trial import run
from vote_report import decide, summarize
from votes import execute


class Votes(unittest.TestCase):
    def test_abstain(self):
        self.assertIsNone(decide([None, None, []], 2))
        self.assertIsNone(decide([[1], [1], [2]], 3))
        self.assertEqual(decide([[1], [1], [2]], 2), [1])
        self.assertEqual(decide([[], [], []], 3), [])

    def test_worker_handles_bad_submissions(self):
        inputs = [([1], 2), ([], 1)]
        self.assertEqual(
            execute("f", "def f(xs,n): return list(xs)", inputs), [[1], []]
        )
        self.assertEqual(execute("f", "def f(xs,n): return 3", inputs), [None, None])
        self.assertEqual(execute("f", "syntax error", inputs), [None, None])

    def test_recorded_agreement(self):
        states = summarize()["counts"]
        self.assertEqual(states["original/unanimous"], {"right": 59})
        self.assertEqual(states["additional/unanimous"], {"right": 1000})
        self.assertEqual(states["original/filter"], {"right": 46, "abstain": 13})

    def test_detected_mutations(self):
        rows = run()
        self.assertEqual(sum(len(r["witnessed"]) for r in rows.values()), 100)
        counts = {
            k: sum(len(r["suites"][k]["caught"]) for r in rows.values())
            for k in ("filter", "execution", "expanded", "with_explicit_empty")
        }
        self.assertEqual(
            counts,
            {"filter": 64, "execution": 65, "expanded": 91, "with_explicit_empty": 100},
        )
