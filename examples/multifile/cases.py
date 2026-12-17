"""Each case contains starting modules, visible requirements, probes and withheld examples."""
from dataclasses import dataclass


@dataclass
class Case:
    name: str
    goal: str
    core: str
    app: str
    checks: list
    hidden: list

    def prompt(self):
        return (self.goal + " Keep all existing public functions. Return only a JSON object "
                "with keys core.py and app.py and complete Python source strings as values. "
                "No markdown. Use the Python standard library.\ncore.py:\n" +
                self.core + "\napp.py:\n" + self.app)


CASES = [
    Case("timeout",
         "Rename timeout to request_timeout for input and output. Accept legacy input. "
         "The new key wins even if zero. Keep default 30 and preserve other fields in migrate.",
         "def load(d): return d.get('timeout', 30)",
         "from core import load\ndef migrate(d): return {'timeout': load(d)}",
         [("core.load({'timeout': 7})", 7), ("core.load({'request_timeout': 0, 'timeout': 3})", 0),
          ("app.migrate({'timeout': 5, 'a': 1})", {"request_timeout": 5, "a": 1})],
         [("core.load({})", 30), ("app.migrate({'request_timeout': 0, 'timeout': 10, 'x': False})",
                                 {"request_timeout": 0, "x": False})]),
    Case("pages",
         "Refactor pages to use a new core.chunks(items, n) generator. Support one-shot iterators, "
         "keep order, emit only nonempty lists and reject nonpositive n with ValueError even on empty input. "
         "Keep pages returning a list.",
         "def take(items, n): return items[:n]",
         "from core import take\ndef pages(items,n): return [take(items[i:],n) for i in range(0,len(items),n)]",
         [("app.pages(iter(range(5)),2)", [[0,1],[2,3],[4]]),
          ("list(core.chunks([],0))", "!ValueError"), ("next(core.chunks([1,2],1))", [1])],
         [("app.pages(iter([]),3)", []), ("app.pages(range(4),2)", [[0,1],[2,3]]),
          ("app.pages([], -1)", "!ValueError"), ("core.take([1,2],1)", [1])]),
    Case("money",
         "Change core.cents to parse decimal amounts exactly and round half away from zero. "
         "Keep numeric inputs working. Format totals as signed dollars with two decimal places, "
         "a minus before the dollar sign for negatives and no plus. Round each line before summing.",
         "def cents(x): return int(float(x)*100)",
         "from core import cents\ndef total(xs): return '$'+str(sum(map(cents,xs))/100)",
         [("core.cents('1.005')",101), ("core.cents('-0.005')",-1),
          ("app.total(['-0.01'])","-$0.01"), ("app.total([])","$0.00")],
         [("app.total(['0.005','0.005'])","$0.02"), ("core.cents(2.675)",268),
          ("app.total(['100000000000000.01'])","$100000000000000.01")]),
    Case("aliases",
         "Add Unicode case-insensitive lookup using casefold and strip surrounding whitespace. "
         "Preserve the first value for duplicate normalized names. Unknown names return None. "
         "Keep core.index accepting any iterable of pairs and returning a normalized dict.",
         "def index(pairs): return dict(pairs)",
         "from core import index\ndef lookup(pairs,name): return index(pairs).get(name)",
         [("core.index([(' X',0),('x',1)])", {"x":0}),
          ("app.lookup([('Straße',3)],' STRASSE ')",3)],
         [("app.lookup(iter([('A',False),(' a ',9)]),'a')",False),
          ("app.lookup([], 'x')",None), ("core.index([('   ',4)])",{"":4})]),
    Case("csv",
         "Replace naive comma splitting and joining with standard CSV quoting. Keep split_row "
         "returning a list of strings and join_row returning one record with no trailing record separator. "
         "Round-trip strings including embedded commas, quotes, CR, LF and a single empty field.",
         "def split_row(s): return s.split(',')",
         "def join_row(fields): return ','.join(fields)",
         [("core.split_row(app.join_row(['a,b','c']))", ["a,b","c"]),
          ("core.split_row(app.join_row(['a\\nb']))", ["a\nb"]),
          ("app.join_row(['a','b'])", "a,b")],
         [("core.split_row(app.join_row(['']))", [""]),
          ("core.split_row(app.join_row(['a\\rb','c\"d']))", ["a\rb",'c"d']),
          ("core.split_row(app.join_row(['a\\r\\nb']))", ["a\r\nb"])])
]
