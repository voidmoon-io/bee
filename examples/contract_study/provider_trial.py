"""Replay fixed answers as data through real Bee CLI sessions. No provider key."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from expanded import expanded
from report import read
from scoring import oracle
from study import ROOT, run_worker, same

PYTHON = """import json, unittest
from pathlib import Path
expected, actual = [json.loads(Path(p + '.json').read_text()) for p in ('expected', 'actual')]
class Replay(unittest.TestCase):
    pass
def check(self, k):
    for a, b in zip(expected[k], actual[k], strict=True):
        self.assertEqual(a, b)
for name in expected:
    setattr(Replay, 'test_' + name, lambda self, k=name: check(self, k))
"""
NODE = """const test = require('node:test');
const assert = require('node:assert/strict');
const expected = require('./expected.json');
const actual = require('./actual.json');
for (const name of Object.keys(expected)) {
  test(name, () => {
    assert.equal(actual[name].length, expected[name].length);
    expected[name].forEach((y, i) => assert.deepEqual(actual[name][i], y));
  });
}
"""
SCRIPT = """[provider]
provider = "mock"
[[provider.script]]
tool = "bash"
args = {command = "cp candidate.json actual.json"}
[[provider.script]]
tool = "finish"
args = {outcome = "completed", summary = "submitted"}
[[provider.script]]
tool = "finish"
args = {outcome = "blocked", summary = "replay stops after first verdict"}
"""


def batches():
    sources = json.loads((ROOT / "generators.json").read_text())
    batches = {k: {} for k in ("correct", "first", "larger_n", "lost_last", "reversed")}
    for row in read():
        name = row["name"]
        probe, holdout = expanded(name)
        pairs = probe + holdout
        code = sources[row["generation"]["first"]["digest"]]
        answers = run_worker(code, pairs, row["family"] == "modules")
        truth = [oracle(name, x, n) for x, n in pairs]
        misses = sum(
            not same(a, b) for a, b in zip(answers[220:], truth[220:], strict=True)
        )
        if misses != row["first"]:
            raise ValueError(f"worker failed to reproduce {name}")
        batches["first"][name] = answers
        batches["correct"][name] = truth
        batches["larger_n"][name] = [oracle(name, x, n + 1) for x, n in pairs]
        batches["lost_last"][name] = [oracle(name, x[:-1], n) for x, n in pairs]
        batches["reversed"][name] = [oracle(name, x[::-1], n) for x, n in pairs]
    return batches


def replay(binary, expected, candidate, providers):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for key, data in [
            ("expected", expected),
            ("actual", expected),
            ("candidate", candidate),
        ]:
            (root / f"{key}.json").write_text(json.dumps(data))
        (root / "test_replay.py").write_text(PYTHON)
        (root / "replay.test.cjs").write_text(NODE)
        (root / "mock.toml").write_text(SCRIPT)
        proc = subprocess.run(
            [
                binary,
                "run",
                "--host",
                "--tools",
                "bash",
                "--provider",
                "mock.toml",
                "--task",
                "Preserve behavior",
                providers,
            ],
            check=False,  # The scripted blocked outcome exits nonzero.
            cwd=root,
            capture_output=True,
            text=True,
            timeout=60,
            env=dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, XDG_STATE_HOME=tmp),
        )
        transcript = json.loads(proc.stdout)
        if len(transcript["turns"]) < 2:
            raise RuntimeError(proc.stderr)
        edit, finish = [t["calls"][0]["result"] for t in transcript["turns"][:2]]
        if (
            edit["is_error"]
            or json.loads((root / "actual.json").read_text()) != candidate
        ):
            raise RuntimeError("fixture edit failed")
        return finish["data"]


def score(binary, legacy=False):
    data = batches()
    results = {}
    for label, batch in data.items():
        failures = {
            k for k, v in batch.items() if not same(v[220:], data["correct"][k][220:])
        }
        for scope, selected in [
            ("probe", slice(20)),
            ("expanded", slice(220)),
            ("holdout", slice(220, None)),
        ]:
            expected = {k: v[selected] for k, v in data["correct"].items()}
            candidate = {k: v[selected] for k, v in batch.items()}
            visible = {k for k in expected if not same(expected[k], candidate[k])}
            receipt = replay(
                binary,
                expected,
                candidate,
                "--discover-checks" if legacy else "--discover-checks=unittest,node",
            )
            if receipt["decision"] != ("refused" if visible else "accepted"):
                raise RuntimeError(
                    (label, scope, receipt["decision"], receipt["review"][:2])
                )
            for provider in ["unittest"] if legacy else ["unittest", "node"]:
                observed = {}
                for key, check in receipt["checks"].items():
                    if key.startswith("test:") and provider == "unittest":
                        name = key.split(".test_")[-1]
                    elif key.startswith("node.case.") and provider == "node":
                        name = json.loads(receipt["evidence"]["ids"][key])[-1]
                    else:
                        continue
                    observed[name] = check["observation"]
                if observed != {
                    k: "failed" if k in visible else "passed" for k in expected
                }:
                    raise RuntimeError(
                        f"{provider} disagreed with visible oracle for {label}"
                    )
            results[f"{label}/{scope}"] = {
                "wrong": len(failures),
                "flagged": len(visible),
                "missed": sorted(failures - visible),
                "false_alarms": sorted(visible - failures),
            }
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--legacy", action="store_true")
    args = parser.parse_args()
    print(json.dumps(score(args.binary.resolve(), args.legacy), indent=2))
