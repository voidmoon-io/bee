import json
import unittest

from live import CASES, REVIEW, task, trial


class Comparison(unittest.TestCase):
    def setUp(self):
        self.case = CASES[0]
        self.bad = task(self.case)[1]
        self.good = task(self.case)[1]
        self.good["request_timeout"] = self.good.pop("timeout")
        self.good["request_timeout"]["aliases"] = ["timeout"]
        self.requests = []

    def run_trial(self, replies, reverse=False):
        def send(messages):
            self.requests.append(messages)
            answer = replies.pop(0)
            return answer, json.dumps(answer), {}
        return trial(self.case, 1, reverse, send)

    def test_pass_only_reviews(self):
        row = self.run_trial([self.good, self.bad])
        self.assertTrue(row["plain"] and row["guided"])
        self.assertFalse(row["review"])
        self.assertNotIn("guided", row["calls"])

    def test_failure_branches_independently(self):
        row = self.run_trial([self.bad, self.good, self.bad], reverse=True)
        self.assertTrue(row["guided"] and row["accepted"])
        self.assertFalse(row["plain"] or row["review"])
        _, guided, review = self.requests
        self.assertEqual(guided[:-1], review[:-1])
        self.assertEqual(review[-1]["content"], REVIEW)
        self.assertIn("failed", guided[-1]["content"])

    def test_failed_repair_stops(self):
        row = self.run_trial([None, self.good, None])
        self.assertFalse(row["accepted"] or row["guided"])
        self.assertTrue(row["review"])
