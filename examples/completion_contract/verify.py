"""Behavioral probes for the trusted, temporary Python fixture only."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

old, new = sys.argv[1:]
source = Path("config.py").read_bytes()
receipt = {"sha256": hashlib.sha256(source).hexdigest(), "checks": {}}
checks = receipt["checks"]

# Discover existing tests before editing and require the same IDs on retry.
suite = unittest.defaultTestLoader.discover(".")
class Results(unittest.TestResult):
    def startTest(self, test):
        super().startTest(test)
        checks[test.id()] = False

    def addSuccess(self, test):
        super().addSuccess(test)
        checks[test.id()] = True

results = Results()
suite.run(results)
checks["project_tests"] = results.testsRun > 0 and results.wasSuccessful()

for key in (old, new):
    try:
        from config import load
        checks[f"accept_{key}"] = all(
            load({key: value}) == value for value in (0, 7, 91)
        )
    except Exception:
        checks[f"accept_{key}"] = False

# Two deliberately imperfect, fixed stand-ins for generated advice. The task
# does not specify precedence when both keys exist, or forbid negative values.
def peer(data):
    return data.get(old, data.get(new, 30))


receipt["advisories"] = {}
both = {old: 7, new: 91}
try:
    receipt["advisories"]["peer_old_key_first"] = load(both) == peer(both)
    receipt["advisories"]["property_nonnegative"] = load({new: -1}) >= 0
except Exception:
    pass  # Missing observations mean unavailable, never success.

print(json.dumps(receipt))
