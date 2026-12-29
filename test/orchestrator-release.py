"""Exercise a stopped install, a fresh install and recovery in isolated host mode."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
from contextlib import closing

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/orchestration"


def seed(run):
    directory = Path("state", f".run-{run}")
    directory.mkdir(mode=0o700, parents=True)
    path = directory / "journal.sqlite3"
    path.touch(mode=0o600, exist_ok=False)
    db = sqlite3.connect(path, isolation_level=None)
    db.execute("CREATE TABLE orch_stage_receipts(run TEXT NOT NULL, sequence INTEGER "
               "NOT NULL, body BLOB NOT NULL, PRIMARY KEY(run,sequence))")
    return closing(db)


def rehearse(bee, previous, demo):
    def workflow(*args, binary=bee, data=None, failure=None):
        result = subprocess.run(
            [binary, "workflow", *args], text=True, capture_output=True, timeout=30,
            input=json.dumps(data) if data is not None else "",
        )
        if failure:
            if result.returncode <= 0 or failure not in result.stderr:
                raise RuntimeError(result)
            return
        if result.returncode:
            raise RuntimeError(result.stderr)
        return json.loads(result.stdout)

    shutil.copyfile(FIXTURES / "write-once.toml", "stage.toml")
    run = ("run", "stage.toml", "--host", "--checkpoint-dir", "state")
    marker = Path("effects")
    if previous:
        prior = workflow(*run, "--run-id", "previous", binary=previous)
    else:
        rows = (FIXTURES / "phase24-stage.jsonl").read_bytes().splitlines()
        with seed("previous") as db:
            db.executemany("INSERT INTO orch_stage_receipts VALUES ('previous',?,?)",
                           enumerate(rows, 1))
        marker.write_bytes(b"x")
    assert marker.read_bytes() == b"x"
    if previous and Path("state/previous.json").exists():
        workflow(*run, "--resume", "previous", failure="retired JSON checkpoint")
        upgraded = prior
        print("Retired JSON resume refused without replaying the previous write")
    else:
        upgraded = workflow(*run, "--resume", "previous")
        assert upgraded["resumed_from_checkpoint"]
    assert marker.read_bytes() == b"x"
    fresh = workflow(*run, "--run-id", "fresh")
    for result in (fresh, upgraded, workflow(*run, "--resume", "fresh")):
        assert result["status"] == "completed" and result["total_tool_calls"] == 1
        assert result["outputs"] == fresh["outputs"]
    assert marker.read_bytes() == b"xx"
    print("Previous and fresh installs each wrote once")

    # Test-only fault. Preserve the tool result but lose the stage completion.
    with seed("interrupted") as db:
        db.execute("CREATE TRIGGER interrupt BEFORE INSERT ON orch_stage_receipts "
                   "WHEN NEW.sequence=3 BEGIN SELECT RAISE(ABORT,'lost stage receipt'); END")
    workflow(*run, "--run-id", "interrupted", failure="lost stage receipt")
    journal = "state/.run-interrupted/journal.sqlite3"
    with closing(sqlite3.connect(journal)) as db:
        db.execute("DROP TRIGGER interrupt")
        db.commit()
    assert marker.read_bytes() == b"xxx"
    if demo:
        print(f"Stopped after the tool write. Inspect the interrupted run in {Path.cwd()}")
        return
    # All writers have exited. Restore to the original path and keep effects external.
    shutil.copytree("state", "backup")
    Path("state").rename("offline")
    shutil.copytree("backup", "state")
    timeline = ("timeline", journal, "interrupted", "--stages")
    pending = workflow(*timeline)
    assert [s["sequence"] for s in pending["uncertain"]] == [2]
    assert pending["effects"][0]["settled"]
    tool = workflow("stage-result", journal, "interrupted", "2", "1")
    assert tool["exit_code"] == 0 and not tool["is_error"]
    reconcile = ("reconcile-stage", "--checkpoint-dir", "state", "interrupted", "2")
    workflow(*reconcile, "--no-effect", failure="control is not valid")
    workflow(*reconcile, data={
        "status": "completed", "output": {"content": tool["content"], "is_error": False},
        "tool_calls": 1, "llm_calls": 0, "duration_ms": 1, "spent_usd": 0.0,
        "unpriced_tokens": 0,
    })
    for _ in range(2):
        result = workflow(*run, "--resume", "interrupted")
        assert result["status"] == "completed" and marker.read_bytes() == b"xxx"
    assert workflow(*timeline)["uncertain"] == []
    print("Restored and reconciled the interrupted write without repeating it")

    dispatch = ("dispatch", ROOT / "crates/orchestrator/examples/external.toml",
                "--state-dir", "events", "--host", "--push", "inbox")
    request = {"id": "a", "topic": "received", "payload": {}}
    approval = {"id": "b", "topic": "approved", "payload": {"call_id": "a", "approved": True}}
    journal = "events/.events/journal.sqlite3"
    assert workflow(*dispatch, data=request)["runs"][0]["status"] == "waiting"
    assert workflow(*dispatch, data=approval)["runs"][0]["status"] == "completed"
    assert workflow("compact", journal, "--through", "1")["compacted"] == 1
    assert workflow(*dispatch, data=request)["admitted"] == [1]
    assert workflow("result", journal, "1") == {"approved": True}
    print("Restart, approval, compaction and redelivery preserved the original result")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without Python optimization to enable release checks")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bee", type=Path, required=True)
    parser.add_argument("--previous", type=Path, help="trusted previous Bee executable")
    parser.add_argument("--demo", type=Path, help="leave an interrupted sample in a new directory")
    args = parser.parse_args()
    current = args.bee.resolve(strict=True)
    old = args.previous.resolve(strict=True) if args.previous else None
    os.umask(0o077)
    if args.demo:
        args.demo.mkdir(mode=0o700)
    directory = contextlib.nullcontext(str(args.demo.resolve())) if args.demo else tempfile.TemporaryDirectory()
    with directory as home, contextlib.chdir(home):
        os.environ.clear()
        os.environ.update(HOME=home, PATH=os.defpath, XDG_CONFIG_HOME=home, XDG_STATE_HOME=home)
        rehearse(current, old, args.demo)
