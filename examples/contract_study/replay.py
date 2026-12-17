"""Replay both studies through the Bee adapter from recorded responses without network calls."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import study
from expanded import expanded
from report import read, summarize
from study import ROOT


class Recorded:
    def __init__(self, rows):
        self.sources = json.loads((ROOT / "generators.json").read_text())
        self.sources.update(json.loads((ROOT / "revisions.json").read_text()))
        self.usage = {}
        for row in rows:
            for u in row["generation"].values():
                self.usage[u["digest"]] = u
            for arm in row["arms"].values():
                for u in arm["retry"]:
                    self.usage[u["digest"]] = u

    def query(self, messages):
        key = hashlib.sha256(json.dumps(messages).encode()).hexdigest()
        text = self.sources[key]
        return {"source": text}, text, self.usage[key]

    def initial(self, name, role):
        return self.query([{"role": "user", "content": study.question(name, role)}])


def replay(rows, generator):
    provider = Recorded(rows)
    with patch.object(study, "inputs", generator), ThreadPoolExecutor(5) as pool:
        for original, actual in zip(
            rows,
            pool.map(lambda name: study.trial(name, provider), study.TASKS),
            strict=True,
        ):
            if actual != original:
                raise ValueError(f"Replay mismatch: {actual['name']}")
    print(len(rows), "tasks matched", summarize(rows)["cost"])


if __name__ == "__main__":
    if study.freeze() != json.loads((ROOT / "frozen.json").read_text()):
        raise SystemExit("frozen files changed")
    replay(read(), study.inputs)
    replay(
        [
            json.loads(line)
            for line in (ROOT / "expanded.jsonl").read_text().splitlines()
        ],
        expanded,
    )
