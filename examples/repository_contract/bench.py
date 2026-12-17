"""Infer completion requirements by comparing intact and masked upstream code."""

import argparse
import ast
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Keep the older pilot's summarize.py from shadowing this directory's scorer.
original_path = sys.path.copy()
try:
    sys.path.insert(0, str(HERE.parent / "multifile"))
    from run import ask, episode
finally:
    sys.path[:] = original_path

URL = "https://files.pythonhosted.org/packages/88/3b/7fa1fe835e2e93fd6d7b52b2f95ae810cf5ba133e1845f726f5a992d62c2/more-itertools-10.6.0.tar.gz"
SHA = "2cd7fad1009c31cc9fb6a035108509e6547547a7a738374f10bd49a09eb3ee3b"
MODULE = "more_itertools/more.py"
TARGETS = [
    "windowed",
    "minmax",
    "zip_broadcast",
    "ichunked",
    "collapse",
    "replace",
    "chunked_even",
    "interleave_evenly",
    "sort_together",
    "distinct_permutations",
    "split_at",
    "set_partitions",
    "zip_offset",
    "adjacent",
    "constrained_batches",
    "unzip",
]
REVIEW = "Review the original request and your implementation. Return the entire corrected Python function."


def source(archive):
    data = (
        archive.read_bytes()
        if archive
        else urllib.request.urlopen(URL, timeout=30).read()
    )
    if hashlib.sha256(data).hexdigest() != SHA:
        raise ValueError("unexpected source digest")
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return {
            m.name.split("/", 1)[1]: tar.extractfile(m).read().decode()
            for m in tar
            if m.isfile()
            and m.name.endswith(".py")
            and m.name.split("/")[1] in {"more_itertools", "tests"}
        }


def isolated(worker, payload, timeout=60):
    command = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--size",
        "8388608",
        "--tmpfs",
        "/work",
        "--chdir",
        "/work",
        "--clearenv",
        "/usr/bin/python3",
        "-ISB",
        "-c",
        worker,
    ]
    with tempfile.TemporaryFile() as out:
        subprocess.run(
            command,
            input=json.dumps(payload).encode(),
            stdout=out,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=True,
        )
        out.seek(0)
        return json.load(out)


def suite(files, selected=None):
    result = isolated((HERE / "worker.py").read_text(), [files, selected])
    if result["ran"] != len(result["ids"]) or (selected and result["ids"] != selected):
        raise ValueError("test count mismatch")
    return result


def extract(source, name):
    source = source.strip()
    if source.startswith("```"):
        source = source.partition("\n")[2].removesuffix("```")
    tree = ast.parse(source)
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.FunctionDef):
        raise ValueError("one function required")
    fn = tree.body[0]
    if fn.name != name:
        raise ValueError("wrong name")
    if ast.get_docstring(fn) is not None:
        fn.body.pop(0)
    if not fn.body:
        raise ValueError("empty function")
    return "\n".join(ast.unparse(stmt) for stmt in fn.body)


class Task:
    def __init__(self, files, name):
        self.files = files
        self.name = name
        code = files[MODULE]
        lines = code.splitlines(keepends=True)
        tree = ast.parse(code)
        node = next(
            n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name
        )
        self.start = "".join(lines[: node.body[0].end_lineno])
        self.end = "".join(lines[node.end_lineno :])
        self.stub = self.start + "    raise NotImplementedError\n" + self.end
        imports = "\n".join(
            ast.unparse(n)
            for n in tree.body
            if isinstance(n, (ast.Import, ast.ImportFrom))
        )
        self.request = (
            "Restore the missing function in more_itertools/more.py. Preserve the documented "
            "behavior including iterator semantics and edge cases. Return only a complete Python "
            "function including the original signature. Omit the docstring. Put additional standard "
            "library imports and helper functions inside the function. Available imports:\n"
            + imports
            + "\n"
            + "".join(lines[node.lineno - 1 : node.body[0].end_lineno])
        )
        self.cache = {}

    def prompt(self):
        return self.request

    def infer(self, baseline):
        broken = suite({**self.files, MODULE: self.stub}, baseline)
        affected = sorted(
            broken["failures"], key=lambda s: hashlib.sha256(s.encode()).digest()
        )
        if not set(affected) <= set(baseline):
            raise ValueError("non-runnable test ID")
        if len(affected) < 2:
            raise ValueError(f"{self.name} has insufficient coverage")
        self.checks = affected[::2]
        self.held = affected[1::2]
        self.hidden = [name for name in baseline if name not in self.checks]

    def evaluate(self, response, tests):
        try:
            body = extract(response["source"], self.name)
        except SyntaxError as exc:
            return [f"Syntax error on line {exc.lineno}: {exc.msg}"]
        except (ValueError, TypeError, KeyError, RecursionError):
            return [f"Submit exactly one complete function called {self.name}"]
        key = (body, tuple(tests))
        if key not in self.cache:
            code = self.start + textwrap.indent(body, "    ") + "\n" + self.end
            try:
                result = suite({**self.files, MODULE: code}, tests)
                errors = [f"{k}: {v}" for k, v in result["failures"].items()] + result[
                    "skipped"
                ]
            except (ValueError, subprocess.SubprocessError):
                errors = ["Test process failed or exceeded limits"]
            self.cache[key] = errors[:5]
        return self.cache[key]


def discover(files, workers):
    baseline = suite(files)
    if baseline["failures"] or baseline["ran"] != 826:
        raise RuntimeError(baseline["failures"])
    active = [name for name in baseline["ids"] if name not in baseline["skipped"]]

    def infer(name):
        task = Task(files, name)
        task.infer(active)
        print(name, len(task.checks), len(task.held), file=sys.stderr, flush=True)
        return {"name": name, "checks": task.checks, "held": task.held}

    return {
        "source": SHA,
        "baseline": baseline,
        "contracts": list(workers.map(infer, TARGETS)),
    }


def compare(files, manifest, key, workers):
    from threading import Lock

    if (
        manifest["source"] != SHA
        or [x["name"] for x in manifest["contracts"]] != TARGETS
    ):
        raise ValueError("contract set does not match source or targets")
    baseline = manifest["baseline"]
    active = [n for n in baseline["ids"] if n not in baseline["skipped"]]
    lock = Lock()
    spent = 0

    def send(messages):
        nonlocal spent
        # Reserve for concurrent calls. The model price caps and request size
        # limit make this batch much smaller than the user's overall budget.
        with lock:
            if spent + 0.10 > 4.99:
                raise SystemExit("batch budget exhausted")
            spent += 0.10
        response = ask(key, messages, max_tokens=2048, max_bytes=32000)
        with lock:
            spent += response[2]["cost"] - 0.10
        return {"source": response[1]}, response[1], response[2]

    def trial(index):
        contract = manifest["contracts"][index]
        task = Task(files, contract["name"])
        task.checks = contract["checks"]
        task.hidden = [n for n in active if n not in task.checks]
        first = send([{"role": "user", "content": task.prompt()}])
        arms = (
            ["plain", "guided", "review"]
            if index % 2
            else ["plain", "review", "guided"]
        )
        results = {
            arm: episode(task, arm, first, send, task.evaluate, REVIEW) for arm in arms
        }
        cost = first[2]["cost"] + sum(
            u["cost"] for r in results.values() for u in r["usage"][1:]
        )
        return {"task": task.name, "results": results, "cost": round(cost, 10)}

    for row in workers.map(trial, range(len(TARGETS))):
        print(json.dumps(row), flush=True)


if __name__ == "__main__":
    from concurrent.futures import ThreadPoolExecutor

    parser = argparse.ArgumentParser()
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--live", type=Path, metavar="MANIFEST")
    args = parser.parse_args()
    files = source(args.archive)
    with ThreadPoolExecutor(4) as workers:
        if args.live:
            key = sys.stdin.readline().strip()
            if not key:
                raise SystemExit("missing key")
            compare(files, json.loads(args.live.read_text()), key, workers)
        else:
            print(json.dumps(discover(files, workers)))
