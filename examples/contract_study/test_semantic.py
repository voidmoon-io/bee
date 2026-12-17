import json
import unittest

from semantic_generate import error
from semantic_trial import ROOT, STATE, expanded, schedules


class Semantic(unittest.TestCase):
    def test_invalid_proposals(self):
        self.assertTrue(error("direct", {"cases": [[1] * 10] * 5}))
        self.assertTrue(error("direct", {"cases": [[True] * 10] * 5}))
        edges = [[str(i % 3), i - 4, str((i + 1) % 3)] for i in range(10)]
        graph = {"start": "0", "edges": edges}
        self.assertIsNone(error("graph", graph))
        self.assertTrue(error("graph", dict(graph, edges=edges + [edges[0]])))
        self.assertTrue(
            error("graph", dict(graph, edges=edges + [["0", 1, "missing"]]))
        )

    def test_cached_schedules(self):
        proposals = {}
        for row in map(
            json.loads, (ROOT / "semantic-proposals.jsonl").read_text().splitlines()
        ):
            proposals[row["task"], row["arm"]] = row["response"]
        for name in STATE:
            for arm in ("graph", "direct"):
                self.assertIsNone(error(arm, proposals[name, arm]))
            pool, held = expanded(name)
            for arm, groups in schedules(name, proposals).items():
                self.assertEqual(len(groups), 1 if arm == "direct" else 30)
                for group in groups:
                    self.assertIsNone(error("direct", {"cases": group}))
                    for xs in group:
                        self.assertNotIn((xs, 2), pool + held)
