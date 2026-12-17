"""Paired OpenRouter pilot. Model output is JSON data only. No file or shell tools."""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request

MODEL = "deepseek/deepseek-v4.1-flash-1214"
REPEATS = 3
REVIEW = "Review your answer against the original request. Return only the complete corrected JSON object."
CASES = [
    ("timeout", "request_timeout", 30, []),
    ("retries", "attempts", 0, ["retry_count"]),
    ("enabled", "active", False, ["on"]),
    ("port", "listen_port", 8080, ["bind_port", "tcp_port"]),
    ("colour", "color", "blue", ["hue"]),
    ("max_size", "size_limit", 50, ["limit", "cap"]),
    ("log_level", "verbosity", "info", ["level"]),
    ("use_tls", "tls", True, ["ssl", "secure"]),
    ("base_url", "endpoint", "", ["url"]),
    ("workers", "concurrency", 4, ["threads", "pool_size"]),
]


def task(case):
    old, new, default, aliases = case
    original = {old: {"default": default, "aliases": aliases},
                "region": {"default": "us", "aliases": ["zone"]}}
    return (f"Rename {old} to {new} in this JSON configuration schema, preserving "
            "backwards compatibility. Preserve all defaults, existing aliases and "
            "unrelated fields. Top-level names are canonical. Each aliases array "
            "lists accepted legacy names. Return only the complete updated JSON object. "
            + json.dumps(original)), original


def verify(case, schema):
    old, new, _, _ = case
    _, before = task(case)
    if not isinstance(schema, dict) or set(schema) != {new, "region"}:
        return ["canonical fields must be " + new + " and region"]
    errors = []
    if schema["region"] != before["region"]:
        errors.append("preserve region")
    field = schema[new]
    if not isinstance(field, dict) or set(field) != {"default", "aliases"}:
        return errors + ["expected default and aliases"]
    if json.dumps(field["default"]) != json.dumps(before[old]["default"]):
        errors.append("preserve the default and its type")
    aliases = field["aliases"]
    if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
        return errors + ["expected a list of alias names"]
    if sorted(aliases) != sorted([old] + before[old]["aliases"]):
        errors.append("accept the old canonical name and all original aliases exactly once")
    return errors


def score(case, schema):
    # Separately exercise name resolution and default lookup, without verifier feedback.
    old, new, default, legacy = case
    try:
        if not isinstance(schema, dict) or set(schema) != {new, "region"}:
            return False
        names = {}
        for key, field in schema.items():
            if not isinstance(field["aliases"], list):
                return False
            for name in [key, *field["aliases"]]:
                if name in names:
                    return False
                names[name] = key
        expected = dict.fromkeys([old, new, *legacy], new)
        expected.update(region="region", zone="region")
        return (names == expected and schema["region"]["default"] == "us"
                and type(schema[new]["default"]) is type(default)
                and schema[new]["default"] == default)
    except (KeyError, TypeError):
        return False


def ask(key, messages, *, max_tokens=512, max_bytes=8000):
    body = json.dumps(dict(model=MODEL, messages=messages, max_tokens=max_tokens,
                           temperature=0, reasoning={"enabled": False},
                           provider={"max_price": {"prompt": 1, "completion": 2, "request": 0}}))
    if len(body.encode()) > max_bytes:
        raise ValueError("request too large")
    request = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions",
        data=body.encode(), headers={"Authorization": "Bearer " + key,
                                     "Content-Type": "application/json"})
    start = time.monotonic()
    with urllib.request.urlopen(request, timeout=60) as response:
        result = json.load(response)
    usage = result["usage"]
    text = result["choices"][0]["message"]["content"] or ""
    try:
        schema = json.loads(text)
    except (ValueError, RecursionError):
        schema = None
    return schema, text, {"cost": usage["cost"], "tokens": usage["total_tokens"],
                          "seconds": round(time.monotonic() - start, 3)}


def trial(case, repeat, reverse, send):
    prompt = [{"role": "user", "content": task(case)[0]}]
    first, text, usage = send(prompt)
    errors = verify(case, first)
    passed = score(case, first)
    row = {"task": case[0], "repeat": repeat, "plain": passed, "guided": passed,
           "calls": {"plain": dict(usage, failed=errors)}}
    branches = [("review", REVIEW)]
    if errors:
        branches.append(("guided", REVIEW + " " + json.dumps({"failed": errors})))
    if reverse:
        branches.reverse()
    for arm, instruction in branches:
        messages = prompt + [{"role": "assistant", "content": text},
                             {"role": "user", "content": instruction}]
        schema, _, usage = send(messages)
        failures = verify(case, schema)
        row["calls"][arm] = dict(usage, failed=failures)
        row[arm] = score(case, schema)
        if arm == "guided":
            row["accepted"] = not failures
    row.setdefault("accepted", True)
    return row


def main(key):
    if not key:
        raise SystemExit("missing OpenRouter key")
    spent = 0

    def send(messages):
        nonlocal spent
        if spent + 0.20 > 5:
            raise SystemExit("budget exhausted")
        result = ask(key, messages)
        spent += result[2]["cost"]
        return result

    for repeat in range(1, REPEATS + 1):
        for index, case in enumerate(CASES):
            row = trial(case, repeat, (index + repeat) % 2, send)
            row["cost_to_date"] = round(spent, 9)
            print(json.dumps(row), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true", required=True)
    parser.parse_args()
    try:
        main(sys.stdin.readline().strip())
    except urllib.error.HTTPError as error:
        sys.exit(f"OpenRouter HTTP {error.code}")
