"""Paired advisory verification. Run from this directory with the Bee multifile adapter built."""

import argparse
import hashlib
import json
import subprocess
import sys
import threading
import time
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from scoring import inputs, oracle
from tasks import TASKS, prompt, spec

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "repository_contract"))
from bench import ask, episode, isolated

REVIEW = "Review your submission against the request. Return the full corrected source in exactly the original format. Feedback is advisory and can be mistaken. Preserve correct behavior."
ROLES = {
    "first": "",
    "peer": " Use an independent simple implementation, preferring explicit loops and transparent boundary handling.",
    "second": " Prefer a different algorithm using slices, comprehensions or library helpers when practical. Prioritize correctness over efficiency.",
}
ARMS = ["review", "differential", "property", "combined"]


def question(name, role):
    if role != "property":
        return prompt(name) + ROLES[role]
    output = (
        "out=[core.process(xs,n),app.solve(xs,n)]"
        if TASKS[name] == "modules"
        else "out=solve(xs,n)"
    )
    return (
        spec(name)
        + f" Write a Python property checker check(xs,n,out) for {output}. Return True if necessary invariants are satisfied, False on a violation. Use structural, boundary, conservation, or ordering properties. Do not implement the target or predict the full exact answer. No external code available. Return only checker source."
    )


class Provider:
    def __init__(self, folder):
        self.folder = folder
        self.key = sys.stdin.readline().strip()
        if not self.key:
            raise ValueError("missing key")
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.calls = 0

    def query(self, messages):
        digest = hashlib.sha256(json.dumps(messages).encode()).hexdigest()
        path = self.folder / digest
        if path.exists():
            return json.loads(path.read_text())
        for attempt in range(3):
            with self.lock:
                if self.calls >= 300:
                    raise RuntimeError("batch cap")
                self.calls += 1
            try:
                _, text, usage = ask(
                    self.key, messages, max_tokens=1600, max_bytes=32000
                )
                break
            except (urllib.error.URLError, TimeoutError, KeyError, IndexError):
                if attempt == 2:
                    raise
                time.sleep(2**attempt)
        response = ({"source": text}, text, dict(usage, digest=digest))
        path.write_text(json.dumps(response))
        return response

    def initial(self, name, role):
        return self.query([{"role": "user", "content": question(name, role)}])


def freeze():
    return {
        p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
        for p in ("tasks.py", "scoring.py", "study.py", "worker.py")
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--live", type=Path, required=True, help="private response cache directory"
    )
    args = parser.parse_args()
    if freeze() != json.loads((ROOT / "frozen.json").read_text()):
        raise ValueError("study files changed")
    provider = Provider(args.live)
    with ThreadPoolExecutor(6) as pool:
        for result in pool.map(lambda name: trial(name, provider), TASKS):
            print(json.dumps(result), flush=True)


def run_worker(code, pairs, multi, check=False):
    try:
        result = isolated(
            (ROOT / "worker.py").read_text(), [code, pairs, multi, check], timeout=6
        )
        if isinstance(result, list) and len(result) == len(pairs):
            return result
    except (ValueError, subprocess.SubprocessError, RecursionError):
        pass
    return [None] * len(pairs)


def same(a, b):
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def feedback(arm, probe, answers, peer, second, properties):
    flags = []
    for (xs, n), a, p, s, ok in zip(
        probe, answers, peer, second, properties, strict=True
    ):
        msg = {}
        if a is None:
            msg["error"] = "invalid output or source"
        elif arm in ("property", "combined") and ok is False:
            msg["property"] = "possible invariant violation"
        if (
            arm in ("differential", "combined")
            and p is not None
            and not same(p, a)
            and (arm == "differential" or same(p, s))
        ):
            msg["alternative"] = p
        if msg:
            flags.append({"xs": xs, "n": n, "your_output": a, **msg})
    return flags


def trial(name, provider):
    multi = TASKS[name] == "modules"
    probe, hidden = inputs(name)
    expected = [oracle(name, x, n) for x, n in hidden]
    control = [oracle(name, x, n) for x, n in probe]
    initial = {role: provider.initial(name, role) for role in [*ROLES, "property"]}
    first = initial["first"]
    peer, second = [run_worker(initial[r][1], probe, multi) for r in ("peer", "second")]
    checker = initial["property"][1]
    cache = {}

    def execute(text):
        if text not in cache:
            cache[text] = run_worker(text, hidden, multi)
        return cache[text]

    def score(text):
        actual = execute(text)
        return sum(not same(a, b) for a, b in zip(actual, expected, strict=True))

    answers = run_worker(first[1], probe, multi)
    props = run_worker(
        checker, [[x, n, y] for (x, n), y in zip(probe, answers)], multi, True
    )

    class Task:
        checks = ("feedback",)
        hidden = ("score",)

        def prompt(self):
            return prompt(name)

    results = {}
    shift = list(TASKS).index(name) % 4
    for arm in ARMS[shift:] + ARMS[:shift]:
        flags = (
            feedback(arm, probe, answers, peer, second, props)
            if arm != "review"
            else []
        )

        def evaluate(response, tests, flags=flags):
            if tests == Task.checks:
                if response["source"] == first[1] and flags:
                    details = [json.dumps(flags[:2])[:1800]]
                    if any("property" in f for f in flags[:2]):
                        details.append("Unverified checker: " + checker[:1400])
                    return details
                return []
            return [score(response["source"])]

        # All feedback is advisory. A second submission always finishes.
        calls = []

        def send(messages, calls=calls):
            result = provider.query(messages)
            calls.append(result[1])
            return result

        def gate(response, tests, calls=calls, evaluate=evaluate):
            if tests == Task.checks and calls:
                return []
            return evaluate(response, tests)

        run = episode(
            Task(), "review" if arm == "review" else "guided", first, send, gate, REVIEW
        )
        assert run["completed"] and run["turns"] == 1 + int(
            arm == "review" or bool(flags)
        )
        results[arm] = {
            "misses": run["failures"][0],
            "signals": len(flags),
            "retry": run["usage"][1:],
        }
    audit = run_worker(
        checker, [[x, n, y] for (x, n), y in zip(probe, control)], multi, True
    )
    return {
        "name": name,
        "family": TASKS[name],
        "first": score(first[1]),
        "arms": results,
        "property_false": audit.count(False),
        "property_invalid": audit.count(None),
        "peer_errors": sum(not same(a, b) for a, b in zip(peer, control)),
        "peer_disagree": sum(not same(a, b) for a, b in zip(peer, second)),
        "generation": {k: v[2] for k, v in initial.items()},
    }


if __name__ == "__main__":
    main()
