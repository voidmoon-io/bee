import json
import unittest
from unittest.mock import patch

from bench import HERE, MODULE, TARGETS, Task, extract, suite

FILES = {
    MODULE: 'def example(n):\n    """Return n plus one."""\n    return n + 1\n',
    "more_itertools/__init__.py": "",
    "tests/test_example.py": """import unittest
from more_itertools.more import example
class TestExample(unittest.TestCase):
    def test_positive(self):
        for i in range(3):
            with self.subTest(i=i):
                self.assertEqual(example(i), i + 1)
    def test_negative(self):
        self.assertEqual(example(-1), 0)
    def test_unrelated(self):
        self.assertTrue(True)
""",
}


class Contracts(unittest.TestCase):
    def test_inferred_checks_are_runnable_and_disjoint(self):
        baseline = suite(FILES)
        self.assertEqual(baseline["failures"], {})
        task = Task(FILES, "example")
        self.assertNotIn("return n + 1", task.prompt())
        task.infer(baseline["ids"])
        self.assertEqual(len(task.held), 1)
        self.assertEqual(len(task.checks), 1)
        self.assertFalse(set(task.held) & set(task.checks))
        self.assertNotIn(
            "test_example.TestExample.test_unrelated", task.checks + task.held
        )
        self.assertTrue(
            task.evaluate({"source": "def example(n): return n"}, task.checks)
        )
        self.assertFalse(
            task.evaluate(
                {"source": "def example(n): return n + 1"}, task.hidden + task.checks
            )
        )

    def test_no_false_success_on_missing_evidence(self):
        task = Task(FILES, "example")
        self.assertTrue(task.evaluate({}, ["test"]))
        with patch("bench.suite", side_effect=ValueError):
            self.assertTrue(task.evaluate({"source": "def example(n): pass"}, ["test"]))
        with (
            patch("bench.suite", return_value={"failures": {}}),
            self.assertRaises(ValueError),
        ):
            task.infer(["test"])

    def test_recorded_split(self):
        manifest = json.loads((HERE / "contracts.json").read_text())
        allowed = set(manifest["baseline"]["ids"]) - set(
            manifest["baseline"]["skipped"]
        )
        self.assertEqual(len(allowed), 825)
        self.assertEqual([c["name"] for c in manifest["contracts"]], TARGETS)
        for contract in manifest["contracts"]:
            checks, held = set(contract["checks"]), set(contract["held"])
            self.assertTrue(checks and held)
            self.assertFalse(checks & held)
            self.assertTrue(checks | held <= allowed)

    def test_complete_function_response(self):
        self.assertEqual(
            extract(
                '```python\ndef example(n):\n    "doc"\n    return n + 1\n```',
                "example",
            ),
            "return n + 1",
        )
        with self.assertRaises(ValueError):
            extract("def other(n): return n", "example")
        task = Task(FILES, "example")
        error = task.evaluate({"source": "def example(n) return n"}, ["test"])
        self.assertIn("Syntax error on line 1", error[0])
