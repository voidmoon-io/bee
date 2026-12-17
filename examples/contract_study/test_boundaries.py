import random
import unittest

from boundaries import features, generate, select_pool
from boundary_trial import choose
from expanded import expanded
from tasks import TASKS, spec


class Boundaries(unittest.TestCase):
    def test_domain_and_disjointness(self):
        for name, family in TASKS.items():
            pool, held = expanded(name)
            excluded = pool + held
            for seed in range(3):
                cases = generate(spec(name), random.Random(seed), excluded)
                self.assertEqual(len(cases), 5)
                for i, (xs, n) in enumerate(cases):
                    self.assertNotIn((xs, n), excluded + cases[:i])
                    self.assertGreater(n, 0)
                    for x in xs:
                        if family == "compat":
                            self.assertLessEqual(x.keys(), {"new", "old", "v"})
                        else:
                            self.assertIsInstance(x, int)

    def test_unseen_control_values_are_extracted_from_prose(self):
        cases = generate("Use -7, -8 and -9 as commands.", random.Random(3), [])
        self.assertEqual(len({(x[0], x[-2], x[-1]) for x, _ in cases}), 5)
        for xs, n in cases:
            self.assertEqual(xs[0], xs[1])
            self.assertEqual(set(xs) - {xs[2]}, {-7, -8, -9})
            self.assertEqual(n, 2)

    def test_hybrid_has_no_random_fill_when_peers_agree(self):
        schedule = (list(range(20, 220)), list(range(20, 25)), list(range(320, 325)))
        counts = [0] * 220
        self.assertEqual(choose("hybrid", schedule, counts), schedule[2])
        counts[21:24] = [1, 2, 1]
        self.assertEqual(choose("hybrid", schedule, counts), [22, 21, 320, 321, 322])

    def test_followup_never_counts_a_shared_input_twice(self):
        schedule = (list(range(20, 220)), [21, 24, 26, 28, 30], [])
        counts = [0] * 220
        counts[21] = counts[23] = 2
        self.assertEqual(
            choose("disagreement_then_pool", schedule, counts), [21, 23, 24, 26, 28]
        )

    def test_select_pool_prefers_new_features(self):
        sets = [features([1], 1)] * 25 + [features([-1, -2], 2)]
        selected = select_pool(sets, range(20, 26))
        self.assertEqual(selected, [25, 20, 21, 22, 23])
