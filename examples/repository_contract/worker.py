"""Run inside a fresh Bubblewrap namespace. No provider credentials or workspace mounts."""

import json
import random
import resource
import sys
import unittest
from pathlib import Path

for kind, value in [
    (resource.RLIMIT_CPU, 30),
    (resource.RLIMIT_AS, 384 << 20),
    (resource.RLIMIT_FSIZE, 1 << 20),
    (resource.RLIMIT_NPROC, 24),
]:
    resource.setrlimit(kind, (value, value))
files, selected = json.load(sys.stdin)
for path, text in files.items():
    path = Path(path)
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
sys.path.insert(0, "/work")
random.seed(1214)
suite = unittest.defaultTestLoader.discover("tests")


def flatten(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test


tests = {test.id(): test for test in flatten(suite)}
if selected is None:
    selected = list(tests)
result = unittest.TestResult()
unittest.TestSuite(tests[name] for name in selected).run(result)
print(
    json.dumps(
        {
            "ids": selected,
            "ran": result.testsRun,
            "skipped": [test.id() for test, _ in result.skipped],
            "failures": {
                getattr(test, "test_case", test).id(): msg.strip()[-500:]
                for test, msg in result.errors + result.failures
            },
        }
    )
)
