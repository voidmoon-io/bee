"""Executed only inside a resource-limited Bubblewrap namespace."""

import json
import resource
import sys
from pathlib import Path

for kind, limit in [
    (resource.RLIMIT_CPU, 3),
    (resource.RLIMIT_AS, 128 << 20),
    (resource.RLIMIT_FSIZE, 2 << 20),
    (resource.RLIMIT_NPROC, 1),
]:
    resource.setrlimit(kind, (limit, limit))
code, inputs, multi, check = json.load(sys.stdin)
code = code.strip()
if code.startswith("```"):
    code = code.partition("\n")[2].removesuffix("```").strip()
sys.path.insert(0, "/work")
if multi and not check:
    core_source, app_source = code.split("# APP", 1)
    Path("core.py").write_text(core_source)
    Path("app.py").write_text(app_source)
    import app
    import core

    def target(xs, n):
        return [core.process(xs[:], n), app.solve(xs, n)]
else:
    namespace = {}
    exec(code, namespace)  # noqa: S102 - isolated worker only
    target = namespace["check" if check else "solve"]


def invoke(args):
    try:
        out = target(*args)
        if type(out) is (bool if check else list):
            return json.loads(json.dumps(out, allow_nan=False))
    except Exception:  # noqa: BLE001 - invalid submissions are missing data
        return None
    return None


print(json.dumps([invoke(item) for item in inputs]))
