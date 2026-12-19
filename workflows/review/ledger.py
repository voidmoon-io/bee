"""Local, operator-controlled bridge between the finding ledger and combined.toml."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def redact(text):
    # Drafts still require human approval. Never send raw ledger records.
    text = re.sub(r"(?is)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)",
                  "[redacted key]", text)
    text = re.sub(r"(?im)\b(?:authorization|cookie|password|token|secret|api[_-]?key)\s*[:=].*$",
                  "[redacted credential]", text)
    text = re.sub(r"(?i)\b(?:bearer\s+|sk-|gh[pousr]_|AKIA)\S+", "[redacted token]", text)
    text = re.sub(r"\S+@\S+", "[redacted address]", text)
    return text[:2000]


def prepare(view):
    if view["skipped"]:
        raise ValueError("Partial ledger fold, refusing to review")
    drafts = {}
    for f in view["findings"]:
        if f.get("verdict"):
            continue
        # Sighting time and line movement alone do not change the evidence.
        drafts[f["id"]] = {
            "revision": digest({k: v for k, v in f.items() if k != "sightings"}),
            "claim": redact(f["title"]), "evidence": redact(f["evidence"]),
            "approved": False,
        }
    return drafts


def run(args):
    bee = os.environ.get("BEE", str(HERE.parents[1] / "target/debug/bee"))
    if not (args.ledger / "ledger.jsonl").is_file():
        raise ValueError("Missing ledger.jsonl")
    view = json.loads(subprocess.check_output(
        [bee, "findings", "list", "--json", "--dir", args.ledger]))
    drafts = prepare(view)
    if not args.approvals:
        return drafts
    approvals = json.loads(args.approvals.read_text())
    state = args.state.resolve()
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        raise ValueError("Use a private, operator-owned state directory (0700)")
    version = digest([args.provider.read_text(), str(args.ledger.resolve()),
                      (HERE / "combined.toml").read_text(),
                      *[p.read_text() for p in sorted(HERE.glob("*.ts"))]])
    rows, keys = [], {}
    for f in view["findings"]:
        fid = f["id"]
        row = {k: f[k] for k in ("id", "path", "impact") if k in f}
        rows.append(row)
        if f.get("verdict"):
            row["verdict"] = {"state": f["verdict"]["state"]}
            continue
        entry = approvals.get(fid, {})
        if entry.get("approved") is not True:
            continue
        if entry["revision"] != drafts[fid]["revision"]:
            raise ValueError("Evidence changed, regenerate and approve the draft")
        packet = {k: entry[k] for k in ("claim", "evidence")}
        if any(not isinstance(v, str) or not v.strip() or v != redact(v) for v in packet.values()):
            raise ValueError("Approved packet needs redaction or editing")
        key = digest([version, fid, entry["revision"], packet])
        cache = state / (key + ".json")
        if cache.exists():
            row["cached_advisory"] = json.loads(cache.read_text())["advisory"]
        else:
            row["approved"] = packet
            keys[fid] = cache

    snapshot = {"baseline": {"findings": []}, "current": {"findings": rows},
                "coverage_complete": True}
    with tempfile.TemporaryDirectory(dir=state) as tmp:
        path = Path(tmp) / "snapshot.json"
        path.write_text(json.dumps(snapshot))
        cmd = [bee, "workflow", "run", HERE / "combined.toml", "--provider", args.provider,
               "--input", f"snapshot={path}", "--checkpoint-dir", tmp, "--transcript-dir", tmp]
        cmd += ["--host"] if args.host else ["--policy", args.policy]
        result = json.loads(subprocess.check_output(cmd))
        if result["status"] != "completed":
            raise ValueError("Incomplete workflow")
        outputs = result["outputs"]
        report = outputs["report"]
        ids = outputs["queue"]["ids"]
        if set(ids) != set(keys):
            raise ValueError("Approved packet queue mismatch")
        for i, fid in enumerate(ids):
            record = dict(report["advisories"][i], review=outputs["review"][i],
                          revalidate=outputs["revalidate"][i], run_id=result["run_id"])
            if record["id"] != fid:
                raise ValueError("Assessment ID mismatch")
            temp = Path(tmp) / "record.json"
            temp.write_text(json.dumps(record))
            temp.replace(keys[fid])
        return dict(report, run_id=result["run_id"], model_calls=result["total_llm_calls"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", type=Path, default=Path(".bee/findings"))
    parser.add_argument("--approvals", type=Path)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--provider", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--host", action="store_true")
    mode.add_argument("--policy", type=Path)
    args = parser.parse_args()
    if args.approvals and not (args.provider and args.state and (args.host or args.policy)):
        parser.error("Review requires --provider, --state and either --policy or --host")
    os.umask(0o077)
    print(json.dumps(run(args), indent=2))
