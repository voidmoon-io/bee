"""Emit a bounded-by-the-caller unittest receipt for trusted projects."""
import contextlib
import hashlib
import inspect
import json
import os
from pathlib import Path
import unittest


class Results(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.cases = {}
        self.files = {}

    def startTest(self, test):
        super().startTest(test)
        if test.id() in self.cases:
            raise ValueError("duplicate test ID")
        self.cases[test.id()] = "unavailable"

    def record(self, test, status):
        path = Path(inspect.getfile(type(test))).resolve().relative_to(Path.cwd())
        if str(path) not in self.files:
            self.files[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.cases[test.id()] = status

    def addSuccess(self, test):
        super().addSuccess(test)
        self.record(test, "passed")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None and issubclass(err[0], test.failureException):
            self.record(test, "failed")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.record(test, "failed")


result = Results()
with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
    suite = unittest.defaultTestLoader.discover(".")
    suite.run(result)

print(json.dumps(dict(cases=result.cases, files=result.files,
                      clean=result.wasSuccessful(), errors=bool(result.errors))))
