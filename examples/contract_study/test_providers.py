"""Negative controls for the Node provider, using only trusted offline fixtures."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from provider_trial import SCRIPT

BINARY = Path(__file__).resolve().parents[2] / "target/debug/bee"
SUITE = """const test = require('node:test');
const value = require('./actual.json').value;
test('test name / λ', {skip: value === 'skip'}, () => {
  require('node:assert/strict').notEqual(value, 'bad');
});
test('other', () => {});
"""


class NodeProvider(unittest.TestCase):
    def run_fixture(self, value, suite=SUITE, command="cp candidate.json actual.json"):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fixture.test.cjs").write_text(suite)
            (root / "actual.json").write_text('{"value":"initial"}')
            (root / "candidate.json").write_text(json.dumps({"value": value}))
            (root / "mock.toml").write_text(
                SCRIPT.replace("cp candidate.json actual.json", command)
            )
            proc = subprocess.run(
                [
                    BINARY,
                    "run",
                    "--host",
                    "--tools",
                    "bash",
                    "--task",
                    "Preserve behavior",
                    "--discover-checks=node",
                    "--provider",
                    "mock.toml",
                ],
                check=False,
                cwd=root,
                timeout=60,
                capture_output=True,
                text=True,
                env=dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, XDG_STATE_HOME=tmp),
            )
            result = json.loads(proc.stdout)
            if not result["turns"]:
                return result["status"]["status"]
            edit, finish = [t["calls"][0]["result"] for t in result["turns"][:2]]
            self.assertFalse(edit["is_error"], proc.stderr)
            return finish["data"]["decision"]

    def test_discovery_rejects_empty_or_duplicate_tests(self):
        for suite in (
            "// empty",
            "for(let i=0;i<2;i++) require('node:test')('a',()=>{})",
        ):
            with self.subTest(suite=suite):
                self.assertEqual(self.run_fixture("initial", suite), "infra_error")

    def test_rechecks_identity_and_outcome(self):
        self.assertEqual(self.run_fixture("green"), "accepted")
        self.assertEqual(self.run_fixture("bad"), "refused")
        self.assertEqual(self.run_fixture("skip"), "review_required")
        for command in ("rm fixture.test.cjs", "echo //edit >> fixture.test.cjs"):
            with self.subTest(command=command):
                self.assertEqual(
                    self.run_fixture("initial", command=command), "review_required"
                )
