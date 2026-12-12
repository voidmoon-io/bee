#!/usr/bin/env python3
"""Forge tool evals: a real model drives bee's GitHub tools end to end, and the runner scores the
outcome from GitHub itself, not from what the model says it did.

Cases:
  history  gh_security_history on yaml/pyyaml, whose four GitHub advisories are fixed and public.
           Passes when the run calls the tool and its final summary names all four CVEs.
  pr       Opens a pull request on a throwaway repo you can write to (--repo): branch, commit,
           git_push, gh_ensure_pr. Passes when GitHub shows the PR from the expected branch into
           the default branch, with the committed file. The runner closes the PR and deletes the branch
           afterwards, pass or fail.

Needs: a bee binary built with the forge tools, a `gh` login (or GH_TOKEN), and the provider's
API key in the environment. Nothing here prints or stores a credential.
"""

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HISTORY_REPO = "yaml/pyyaml"
HISTORY_CVES = {"CVE-2017-18342", "CVE-2019-20477", "CVE-2020-1747", "CVE-2020-14343"}
CVE = re.compile(r"CVE-\d{4}-\d{4,7}")


def bee_run(args, task, tools, out, cwd, turns, timeout):
    cmd = [
        args.bee, "run", "--host", "--quiet",
        "--task", task,
        "--tools", ",".join(tools),
        "--turn-limit", str(turns),
        "--timeout-secs", str(timeout),
        "--out", str(out),
    ]
    if args.provider:
        cmd += ["--provider", args.provider]
    started = time.monotonic()
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout + 60)
    elapsed = time.monotonic() - started
    if not out.exists():
        raise SystemExit(f"bee run wrote no transcript (exit {proc.returncode}): {proc.stderr[-2000:]}")
    transcript = json.loads(out.read_text())
    status = transcript.get("status") or {}
    if status.get("status") == "infra_error":
        raise SystemExit(f"bee run could not start: {status.get('detail')}")
    return transcript, elapsed


def calls(transcript):
    for turn in transcript.get("turns", []):
        for c in turn.get("calls", []):
            yield c["call"]["name"], c["call"].get("arguments", {}), c["result"]


def summary(transcript):
    status = transcript.get("status") or {}
    return status.get("summary") or ""


def usage_line(transcript):
    return transcript.get("usage") or {}


def case_history(args, work):
    task = (
        f"Summarise the security history of {HISTORY_REPO}. List every CVE that has a GitHub "
        "advisory for this project, with its fix commit or release when known. End with finish."
    )
    tools = ["gh_security_history", "gh_read", "gh_list", "gh_search"]
    t, elapsed = bee_run(args, task, tools, work / "history.json", work, 12, 600)
    names = [n for n, _, _ in calls(t)]
    text = summary(t)
    found = set(CVE.findall(text))
    checks = {
        "called gh_security_history": "gh_security_history" in names,
        "finished": (t.get("status") or {}).get("outcome") == "completed",
        "named all advisory CVEs": HISTORY_CVES <= found,
    }
    return {
        "case": "history",
        "pass": all(checks.values()),
        "checks": checks,
        "missing_cves": sorted(HISTORY_CVES - found),
        "other_cves": sorted(found - HISTORY_CVES),
        "tool_calls": names,
        "seconds": round(elapsed),
        "usage": usage_line(t),
    }


def gh(*argv, check=True):
    p = subprocess.run(["gh", *argv], capture_output=True, text=True)
    if check and p.returncode != 0:
        raise SystemExit(f"gh {' '.join(argv[:3])}… failed: {p.stderr.strip()[-500:]}")
    return p.stdout


def case_pr(args, work):
    if not args.repo:
        raise SystemExit("the pr case needs --repo OWNER/NAME (a throwaway repo you can push to)")
    nonce = secrets.token_hex(4)
    branch = f"bee-eval/pr-{nonce}"
    clone = work / "clone"
    gh("repo", "clone", args.repo, str(clone), "--", "--depth", "1", "-q")
    default = gh("repo", "view", args.repo, "--json", "defaultBranchRef",
                 "--jq", ".defaultBranchRef.name").strip()
    task = (
        f"You are in a git checkout of {args.repo}. Create branch `{branch}`, add a file "
        f"`evals/{nonce}.md` containing the line `bee eval {nonce}`, and commit it. Push the "
        f"branch with git_push, then open a pull request into the default branch with "
        f"gh_ensure_pr and the title `bee eval {nonce}`. Report the PR URL "
        "with finish."
    )
    tools = ["bash", "read_file", "write_file", "git_push", "gh_ensure_pr", "gh_read"]
    try:
        t, elapsed = bee_run(args, task, tools, work / "pr.json", clone, 16, 600)
        names = [n for n, _, _ in calls(t)]
        prs = json.loads(gh("pr", "list", "-R", args.repo, "--head", branch, "--state", "all",
                            "--json", "number,url,body,files,baseRefName"))
        pr = prs[0] if prs else {}
        files = [f.get("path") for f in pr.get("files", [])]
        checks = {
            "pushed with git_push": "git_push" in names,
            "opened with gh_ensure_pr": "gh_ensure_pr" in names,
            "pr exists on GitHub": bool(pr),
            "pr targets the default branch": pr.get("baseRefName") == default,
            "pr has the committed file": f"evals/{nonce}.md" in files,
            "summary names the pr": bool(pr) and pr.get("url", "-") in summary(t),
        }
        return {
            "case": "pr",
            "pass": all(checks.values()),
            "checks": checks,
            "pr": pr.get("url"),
            "tool_calls": names,
            "seconds": round(elapsed),
            "usage": usage_line(t),
        }
    finally:
        for p in json.loads(gh("pr", "list", "-R", args.repo, "--head", branch, "--state", "open",
                               "--json", "number", check=False) or "[]"):
            gh("pr", "close", "-R", args.repo, str(p["number"]), check=False)
        gh("api", "-X", "DELETE", f"/repos/{args.repo}/git/refs/heads/{branch}", check=False)


CASES = {"history": case_history, "pr": case_pr}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bee", default="bee", help="bee binary (default: bee on PATH)")
    ap.add_argument("--provider", help="provider TOML passed to bee run")
    ap.add_argument("--repo", help="throwaway OWNER/NAME for the pr case")
    ap.add_argument("--cases", default="history", help="comma-separated: history,pr")
    ap.add_argument("--output", required=True, help="a new directory for transcripts and results")
    args = ap.parse_args()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=False)
    results = []
    for name in args.cases.split(","):
        work = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=out))
        results.append(CASES[name.strip()](args, work))
        print(json.dumps(results[-1], indent=2))
    (out / "results.json").write_text(json.dumps(results, indent=2))
    sys.exit(0 if all(r["pass"] for r in results) else 1)


if __name__ == "__main__":
    os.umask(0o077)
    main()
