import unittest
from unittest.mock import patch

from feature_screen import prompt
from feature_summary import report
from feature_trial import MODULE, Feature, generate


class FeatureChecks(unittest.TestCase):
    def test_generator_has_no_answer_key(self):
        def send(messages):
            self.assertNotIn("[-5", messages[0]["content"])
            return {"cases": [[[1, 1], 1, []], [[1], 1, [[99999]]]]}, "", {}

        spec = generate("gap_runs", send)
        self.assertEqual(spec["checks"], [[[1], 1, [[99999]]]])
        self.assertNotIn("99999", prompt(spec))

    def test_separate_scoring(self):
        task = Feature(
            {MODULE: ""}, {"name": "gap_runs", "checks": [[[1], 1, [[99999]]]]}
        )
        with patch(
            "feature_trial.suite", return_value={"failures": {}, "skipped": []}
        ) as suite:
            source = {"source": "def gap_runs(xs,n): return []"}
            task.evaluate(source, task.checks)
            task.evaluate(source, task.hidden + task.checks)
            gate, score = suite.call_args_list
            self.assertIn("99999", gate.args[0]["tests/test_new.py"])
            self.assertNotIn("99999", score.args[0]["tests/test_new.py"])
            self.assertGreater(len(score.args[1]), 825)

    def test_recorded_trial(self):
        results = report()
        self.assertEqual(results["audit"]["wrong"], 13)
        self.assertEqual(results["audit"]["wrong_after_agreement"], 7)
        self.assertEqual(results["arms"]["guided"]["unfinished"], 7)
