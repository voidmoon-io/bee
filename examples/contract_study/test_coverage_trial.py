"""Input ranking must not depend on scoring labels."""

import unittest

from coverage_trial import select


class Ranking(unittest.TestCase):
    def test_disagreement_and_control_have_the_same_budget(self):
        candidate = [0] * 220
        a, b = candidate.copy(), candidate.copy()
        a[51] = a[52] = b[52] = 1
        order = list(range(20, 220))
        random = select(candidate, [a, b], order, False)
        guided = select(candidate, [a, b], order, True)
        self.assertEqual(random, list(range(25)))
        self.assertEqual(guided, list(range(20)) + [52, 51, 20, 21, 22])

    def test_shared_mistakes_leave_random_order_unchanged(self):
        answers = [1] * 220
        order = list(reversed(range(20, 220)))
        self.assertEqual(
            select(answers, [answers, answers], order, True),
            select(answers, [answers, answers], order, False),
        )
