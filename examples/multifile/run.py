"""Live two-file submissions via Bee, with isolated Python checks."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from cases import CASES

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "completion_contract"))
from live import ask

BINARY = HERE.parents[1] / "target/debug/examples/multifile"
REVIEW = "Review your answer against the original request. Return only the complete corrected JSON object."
WORKER = """
import json, resource, sys
from pathlib import Path
for limit, bound in [(resource.RLIMIT_CPU, 2), (resource.RLIMIT_AS, 128 << 20),
                     (resource.RLIMIT_FSIZE, 65536), (resource.RLIMIT_NPROC, 1)]:
    resource.setrlimit(limit, (bound, bound))
files, probes = json.load(sys.stdin)
for name in ['app.py','core.py']:
    Path(name).write_text(files[name])
sys.path.insert(0, '/work')
import app, core
answers = []
for expr in probes:
    try:
        answers.append(eval(expr))
    except Exception as exc:
        answers.append('!' + type(exc).__name__)
print(json.dumps(answers, allow_nan=False))
"""


def check(files, probes):
    if not isinstance(files, dict) or set(files) != {"core.py", "app.py"} or not all(
            isinstance(v, str) for v in files.values()):
        return ["Expected JSON with core.py and app.py source strings"]
    cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
           "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
           "--symlink", "usr/lib64", "/lib64", "--size", "8388608", "--tmpfs", "/work",
           "--chdir", "/work", "--clearenv", "/usr/bin/python3", "-ISB", "-c", WORKER]
    data = json.dumps([files, [expr for expr, _ in probes]]).encode()
    with tempfile.TemporaryFile() as output:
        try:
            run = subprocess.run(cmd, input=data, stdout=output, stderr=subprocess.DEVNULL, timeout=5)
            output.seek(0)
            values = json.loads(output.read(65536))
            if run.returncode or not isinstance(values, list) or len(values) != len(probes):
                return ["Invalid check output"]
        except (ValueError, RecursionError, subprocess.TimeoutExpired):
            return ["Could not import modules or run checks"]
    return [f"{expr} expected {expected!r}" for (expr, expected), got in zip(probes, values)
            if json.dumps(got, sort_keys=True) != json.dumps(expected, sort_keys=True)]


def episode(case, arm, first, send, evaluate=check, review=REVIEW):
    prompt = [{"role": "user", "content": case.prompt()}]
    usage = []
    checks = []
    with subprocess.Popen([BINARY], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as bee:
        def reply(value):
            print(json.dumps(value), file=bee.stdin, flush=True)
        reply(case.prompt())
        for line in bee.stdout:
            event = json.loads(line)
            if "initial" in event:
                assert event["initial"] == case.prompt()
                files, text, cost = first
                usage.append(cost)
                reply(files)
            elif "feedback" in event:
                files, _, cost = send(prompt + [{"role":"assistant","content":text},
                                                {"role":"user","content":event["feedback"]}])
                usage.append(cost)
                reply(files)
            elif "check" in event:
                assert files == event["check"]
                errors = evaluate(files, case.checks) if arm == "guided" else []
                checks.append(errors)
                decision = {"accept": not errors}
                if len(usage) == 1 and (arm == "review" or errors):
                    decision["retry"] = review + (" " + json.dumps(errors) if errors else "")
                reply(decision)
            elif "completed" in event:
                if event["turns"] != len(usage) or not (event["completed"] or event["status"] == "Timeout"):
                    raise RuntimeError(event)
                return dict(event, usage=usage, checks=checks,
                            failures=evaluate(files, case.hidden + case.checks))
            else:
                raise RuntimeError("Unexpected Bee event")
    raise RuntimeError("Bee exited before reporting completion")


def main(live):
    key = sys.stdin.readline().strip() if live else None
    spent = 0

    def send(messages):
        nonlocal spent
        if spent + .20 > 4.99:
            raise SystemExit("Budget exhausted")
        if not live:
            return None, "invalid", {"cost":0}
        response = ask(key, messages)
        spent += response[2]["cost"]
        return response

    assert not check({"core.py":"x=1", "app.py":"from core import x"}, [("app.x", 1)])
    for i, case in enumerate(CASES):
        if not live:
            assert check({"core.py":case.core, "app.py":case.app}, case.checks)
        for repeat in range(2 if live else 1):
            first = send([{"role":"user", "content":case.prompt()}])
            arms = ["plain", "guided", "review"] if (repeat+i)%2 else ["plain","review","guided"]
            results = {arm: episode(case,arm,first,send) for arm in arms}
            if not live:
                assert results["plain"]["turns"] == 1 and results["review"]["turns"] == 2
                assert not results["guided"]["completed"]
            print(json.dumps(dict(task=case.name, repeat=repeat+1, results=results,
                                  spend=round(spent,9))), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true")
    main(parser.parse_args().live)
