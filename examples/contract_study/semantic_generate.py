"""Optional paid generation. Read the key only from standard input."""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from study import ask
from tasks import STATE, spec

GRAPH = """For n=2 infer a compact abstract state machine for testing this spec. Return only JSON {"start":"initial","edges":[["initial",1,"other"],...]} with 3 to 10 informative states and 10 to 32 transitions. Each transition is [source state string, concrete integer command, destination state string]. Use commands between -4 and 5 inclusive. A command at a source must have one destination. Every destination must have outgoing edges. Include normal paths, reversals, nested operations if relevant, invalid actions, and boundary transitions. Use state abstractions, do not emit outputs or code."""
DIRECT = """For n=2 generate exactly five diverse test inputs to exercise this spec. Each input must be a list of exactly 10 integer commands between -4 and 5 inclusive. Include normal paths, reversals, nested operations if relevant, invalid actions, and boundary transitions. Return only JSON {"cases":[[...],...]} with no expected outputs or code."""


def graph_error(graph):
    if not isinstance(graph, dict) or not isinstance(graph.get("edges"), list):
        return "Expected an object with edges."
    edges = graph["edges"]
    if not 10 <= len(edges) <= 32:
        return "Keep 10 to 32 edges. Use fewer states to stay within this limit."
    seen = set()
    states = set()
    for edge in edges:
        if not isinstance(edge, list) or len(edge) != 3:
            return "Each edge must have three elements."
        src, cmd, dst = edge
        if not all(isinstance(s, str) and 0 < len(s) <= 64 for s in (src, dst)):
            return "Invalid state name."
        if type(cmd) is not int or not -4 <= cmd <= 5 or (src, cmd) in seen:
            return "Commands must be unique per source and between -4 and 5."
        seen.add((src, cmd))
        states.add(src)
    if (
        not isinstance(graph.get("start"), str)
        or graph["start"] not in states
        or not 3 <= len(states) <= 10
    ):
        return "Use 3 to 10 states including the initial state."
    if any(dst not in states for _, _, dst in edges):
        return (
            "Dangling destination. Reuse existing source states for all destinations."
        )
    return None


def error(arm, proposal):
    if arm == "graph":
        return graph_error(proposal)
    cases = proposal.get("cases") if isinstance(proposal, dict) else None
    if (
        not isinstance(cases, list)
        or len(cases) != 5
        or not all(
            isinstance(xs, list)
            and len(xs) == 10
            and all(type(x) is int and -4 <= x <= 5 for x in xs)
            for xs in cases
        )
        or len(set(map(tuple, cases))) != 5
    ):
        return "Use five distinct 10-command lists. Do not use -5. Commands must be between -4 and 5."
    return None


def generate(key, name, arm, previous=None):
    prompt = spec(name) + "\n" + (GRAPH if arm == "graph" else DIRECT)
    messages = [{"role": "user", "content": prompt}]
    if previous is not None:
        messages.extend(
            [
                {"role": "assistant", "content": json.dumps(previous)},
                {
                    "role": "user",
                    "content": error(arm, previous)
                    + " Return corrected JSON only."
                    + (
                        " Use only states A,B,C,D for every source and destination, with 5 outgoing edges each."
                        if arm == "graph"
                        else ""
                    ),
                },
            ]
        )
    parsed, _, usage = ask(key, messages, max_tokens=1200)
    return {"task": name, "arm": arm, "response": parsed, "usage": usage}


if __name__ == "__main__":
    key = sys.stdin.readline().strip()
    if not key:
        raise ValueError("missing key")
    with Path(sys.argv[1]).open("x") as out, ThreadPoolExecutor(4) as pool:
        jobs = [
            pool.submit(generate, key, task, arm)
            for task in STATE
            for arm in ("graph", "direct")
        ]
        for job in jobs:
            row = job.result()
            print(json.dumps(row), file=out, flush=True)
            for _ in range(2):
                if not error(row["arm"], row["response"]):
                    break
                row = generate(key, row["task"], row["arm"], row["response"])
                print(json.dumps(row), file=out, flush=True)
