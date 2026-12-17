import json
import unittest

from run import CASES, check, episode

REFERENCE = [
    ("def load(d): return d.get('request_timeout', d.get('timeout',30))",
     """from core import load
def migrate(d):
    out = dict(d, request_timeout=load(d))
    out.pop('timeout',None)
    return out"""),
    ("""from itertools import islice
def take(items,n): return items[:n]
def chunks(items,n):
    if n <= 0: raise ValueError
    it = iter(items)
    while part := list(islice(it,n)): yield part""",
     "from core import chunks\ndef pages(items,n): return list(chunks(items,n))"),
    ("""from decimal import Decimal, ROUND_HALF_UP
def cents(x): return int((Decimal(str(x))*100).quantize(1,rounding=ROUND_HALF_UP))""",
     """from core import cents
def total(xs):
    n = sum(map(cents,xs))
    return ('-' if n<0 else '') + f'${abs(n)//100}.{abs(n)%100:02d}'"""),
    ("""def index(pairs):
    d = {}
    for k,v in pairs: d.setdefault(k.strip().casefold(),v)
    return d""",
     "from core import index\ndef lookup(pairs,name): return index(pairs).get(name.strip().casefold())"),
    ("""import csv, io
def split_row(s): return next(csv.reader(io.StringIO(s,newline='')))""",
     """import csv, io
def join_row(fields):
    buf = io.StringIO(newline='')
    csv.writer(buf).writerow(fields)
    return buf.getvalue()[:-2]"""),
]


class Fixtures(unittest.TestCase):
    def test_reference_and_starting_files(self):
        for case, (core, app) in zip(CASES, REFERENCE, strict=True):
            with self.subTest(case=case.name):
                self.assertTrue(check({"core.py":case.core,"app.py":case.app},case.checks))
                self.assertEqual(check({"core.py":core,"app.py":app},case.hidden + case.checks), [])

    def test_feedback_reaches_second_turn(self):
        case = CASES[0]
        def repair(messages):
            self.assertIn("Expected JSON", messages[-1]["content"])
            files = dict(zip(["core.py","app.py"], REFERENCE[0]))
            return files,json.dumps(files),{}
        result = episode(case, "guided", (None, "invalid", {}), repair)
        self.assertTrue(result["completed"])
        self.assertEqual(result["turns"],2)
        self.assertEqual(result["failures"],[])
