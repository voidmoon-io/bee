"""Exercise the review workflow with a built Bee binary and synthetic views."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
BEE = os.environ.get("BEE", HERE.parents[1] / "target/debug/bee")


class Review(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((HERE / "example.json").read_text())

    def review(self, expected=0):
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [BEE, "workflow", "run", HERE, "--host", "--checkpoint-dir", tmp,
                 "--input-json", json.dumps(self.data)],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
            run = json.loads(result.stdout)
            self.assertEqual(run["total_llm_calls"], 0)
            self.assertEqual(run["total_tool_calls"], 0)
            return run["outputs"]

    def test_scoped_report(self):
        self.data["current"]["findings"][2]["title"] = "DO NOT PUBLISH"
        outputs = self.review()
        self.assertEqual(outputs["report"]["counts"], {
            "adjudicated": 1, "known": 1, "needs_evidence": 1, "review": 1,
        })
        self.assertEqual(outputs["compare"]["rows"][1]["verdict"], "false_positive")
        self.assertNotIn("DO NOT PUBLISH", outputs["report"]["markdown"])

    def test_scope(self):
        self.data["changed_paths"] = []
        self.assertEqual(self.review()["report"]["decision"], "clear")
        del self.data["changed_paths"]
        self.assertEqual(self.review()["report"]["pending"], 3)

    def test_gate(self):
        self.data["gate"] = True
        self.assertEqual(self.review(65)["report"]["decision"], "gate_failed")
        self.data["baseline"] = self.data["current"]
        self.assertEqual(self.review()["report"]["decision"], "clear")

    def test_partial_takes_precedence(self):
        self.data["gate"] = True
        del self.data["coverage_complete"]
        self.assertEqual(self.review(3)["report"]["decision"], "incomplete")
        self.data["coverage_complete"] = True
        self.data["baseline"]["skipped"] = 1
        self.assertEqual(self.review(3)["report"]["decision"], "incomplete")


class AgentReview(unittest.TestCase):
    def run_agents(self, answers, expected=0, snapshot=None, scanner=None, source=None, security=None, ledger=False):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread

        calls = []

        class Provider(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append(request)
                if len(calls) > len(answers):
                    self.send_error(400)
                    return
                content = json.dumps({"assessment": answers[len(calls)-1], "reason": "fixture"})
                args = json.dumps({"outcome": "completed", "summary": content})
                message = {"role": "assistant", "content": None, "tool_calls": [{
                    "id": "call_1", "type": "function",
                    "function": {"name": "finish", "arguments": args},
                }]}
                body = json.dumps({
                    "id": "test", "object": "chat.completion", "created": 1,
                    "model": request["model"],
                    "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        with tempfile.TemporaryDirectory() as tmp, HTTPServer(("127.0.0.1", 0), Provider) as server:
            provider = Path(tmp) / "provider.toml"
            provider.write_text(f'''[provider]
provider = "openai-compat"
base_url = "http://127.0.0.1:{server.server_port}/v1"
model = "gpt-4o-mini"
api_key_env = "BEE_TEST_API_KEY"
''')
            args = [HERE / "ai.toml", "--input-json", "@" + str(HERE / "packet.json")]
            if snapshot is not None:
                (Path(tmp) / "snapshot.json").write_text(json.dumps(snapshot))
                args = [HERE / "combined.toml", "--input", "snapshot=snapshot.json"]
            if scanner is not None:
                lock = Path(tmp) / "Cargo.lock"
                lock.touch()
                subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
                subprocess.run(["git", "add", "Cargo.lock"], cwd=tmp, check=True)
                binary = Path(tmp) / "osv-scanner"
                binary.write_text("#!/bin/sh\n" + scanner)
                binary.chmod(0o700)
                args = [HERE / "combined.toml", "--input", "scan=true"]
            if source is not None:
                if scanner is None:
                    subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
                    args = [HERE / "combined.toml"]
                if snapshot is not None:
                    args.extend(["--input", "snapshot=snapshot.json"])
                args.extend(["--input", "source=true"])
                (Path(tmp) / "sample.rs").write_text(source)
                (Path(tmp) / "untracked.rs").write_text("todo!()")
                subprocess.run(["git", "add", "sample.rs"], cwd=tmp, check=True)
            if security is not None:
                if scanner is None:
                    subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
                    args = [HERE / "combined.toml"]
                if snapshot is not None:
                    args.extend(["--input", "snapshot=snapshot.json"])
                args.extend(["--input", "security=true"])
                (Path(tmp) / "sample.rs").write_text(security)
                (Path(tmp) / "untracked.rs").write_text('const X: &str = "ghp_' + "A" * 36 + '";')
                subprocess.run(["git", "add", "sample.rs"], cwd=tmp, check=True)
            thread = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            try:
                if ledger:
                    self.exercise_ledger(Path(tmp), provider)
                    self.assertEqual(len(calls), 2)
                    self.assertNotIn("PRIVATE", json.dumps(calls))
                    return
                result = subprocess.run(
                    [BEE, "workflow", "run", *args, "--host", "--provider", provider,
                     "--workdir", tmp, "--checkpoint-dir", tmp, "--transcript-dir", tmp],
                    env=dict(os.environ, BEE_TEST_API_KEY="fixture", XDG_CONFIG_HOME=tmp,
                             PATH=tmp + os.pathsep + os.environ["PATH"]),
                    capture_output=True, text=True, timeout=15,
                )
            finally:
                server.shutdown()
                thread.join()
            self.assertEqual(result.returncode, expected, result.stderr + result.stdout)
            self.assertEqual(len(calls), len(answers))
            self.assertNotIn("PRIVATE", json.dumps(calls))
            for request in calls:
                self.assertEqual([t["function"]["name"] for t in request["tools"]], ["finish"])
                messages = json.dumps(request["messages"])
                for token in ("workflow:review", "workflow:queue", "workflow:compare", "snapshot.json"):
                    self.assertNotIn(token, messages)
                if snapshot is not None:
                    self.assertNotIn("workflow:input", messages)
                    self.assertEqual(sum(key in messages for key in ("packet-c", "packet-d")), 1)
            if expected == 65 and scanner is not None:
                self.assertIn("Dependency scan failed", result.stderr)
                return {}
            if expected == 65:
                self.assertIn("Invalid evidence assessment", result.stderr)
                self.assertFalse(result.stdout)
                return {}
            return json.loads(result.stdout)["outputs"]

    def test_ledger(self):
        self.run_agents(["supported", "insufficient"], ledger=True)

    def exercise_ledger(self, root, provider):
        folder = root / "ledger"
        folder.mkdir(mode=0o700)
        log = folder / "ledger.jsonl"
        stamp = "2026-01-01T00:00:00Z"
        fid = "a" * 32
        event = dict(event="observed", id=fid, at=stamp, run_id="one",
                     sighting=dict(run_id="one", at=stamp),
                     finding={"id": fid, "path": "PRIVATE.rs", "class": "fixture",
                              "source": {"kind": "tool", "name": "model"},
                              "title": "Example", "evidence": "token=PRIVATE"})
        log.write_text(json.dumps(event) + "\n")
        env = dict(os.environ, BEE=str(Path(BEE).resolve()), BEE_TEST_API_KEY="fixture",
                   XDG_CONFIG_HOME=str(root))
        cmd = [sys.executable, HERE / "ledger.py", "--ledger", folder]

        def invoke():
            return json.loads(subprocess.check_output(cmd, env=env, cwd=root, timeout=15))

        drafts = invoke()
        self.assertFalse(drafts[fid]["approved"])
        self.assertNotIn("PRIVATE", json.dumps(drafts))
        drafts[fid]["approved"] = True
        approvals = root / "approvals.json"
        approvals.write_text(json.dumps(drafts))
        cmd.extend(["--approvals", approvals, "--state", root / "state",
                    "--provider", provider, "--host"])
        first = invoke()
        self.assertEqual(first["model_calls"], 2)
        self.assertEqual(first["advisories"][0]["advisory"], "disagreement")
        self.assertEqual(log.read_text(), json.dumps(event) + "\n")
        event["sighting"]["line"] = 12
        with log.open("a") as stream:
            print(json.dumps(event), file=stream)
        repeat = invoke()
        self.assertEqual(repeat["model_calls"], 0)
        self.assertTrue(repeat["advisories"][0]["cached"])
        # An approval cannot authorize an edited record or a partial fold.
        before = log.read_text()
        for altered, reason in [(before.replace("token=PRIVATE", "changed"), "Evidence changed"),
                                (before + "invalid-json\n", "Partial ledger")]:
            log.write_text(altered)
            failed = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn(reason, failed.stderr)
        log.write_text(before)
        verdict = dict(event="adjudicated", id=fid,
                       verdict=dict(state="fixed", by="fixture", at=stamp))
        with log.open("a") as stream:
            print(json.dumps(verdict), file=stream)
        final = invoke()
        self.assertEqual(final["counts"]["adjudicated"], 1)
        self.assertEqual(final["advisories"], [])

    def test_source(self):
        code = '#[ignore = "PRIVATE reason"]\n#[ignore]\n// FIXME: PRIVATE\ntodo!();\ntodo!();'
        outputs = self.run_agents([], source=code)
        self.assertNotIn("PRIVATE", json.dumps(outputs))
        self.assertEqual(outputs["report"]["source"], {
            "files": 1, "matches": 4, "documented_ignores": 1,
            "rules": {"ignored-test": 1, "maintenance-note": 1, "unfinished": 2},
        })
        self.assertEqual(outputs["report"]["security"]["matches"], 0)
        rows = outputs["compare"]["rows"]
        self.assertEqual([r["line"] for r in rows], [2, 3, 4, 5])
        baseline = {"baseline": {"findings": rows}}
        moved = self.run_agents([], source="\n" + code, snapshot=baseline)
        self.assertEqual(moved["report"]["counts"]["known"], 4)

    def test_security(self):
        code = "\n".join([
            'const TOKEN: &str = "ghp_' + "A" * 36 + '";',
            'let sql = format!("SELECT * FROM t WHERE id = {}", id);',
            'let _ = Command::new("sh").arg("-c").arg(cmd);',
            'let mut h = Md5::new();',
            'if hmac == expected { return; }',
            'println!("{}", token);',
            'Permissions::from_mode(0o777);',
            'danger_accept_invalid_certs(true);',
            '#[cfg(test)]',
            'mod tests {',
            '    // PRIVATE test fixture',
            '    fn t() { let _ = Md5::new(); }',
            '}',
        ])
        outputs = self.run_agents([], security=code)
        self.assertNotIn("PRIVATE", json.dumps(outputs))
        self.assertEqual(outputs["report"]["security"], {
            "files": 1, "matches": 8,
            "rules": {
                "hardcoded-secret": 1, "insecure-permissions": 1,
                "non-constant-time-compare": 1, "secret-in-log": 1,
                "shell-exec": 1, "sql-format": 1, "tls-verify-disabled": 1,
                "weak-crypto": 1,
            },
            "categories": {"crypto": 2, "injection": 2, "permissions": 1, "secrets": 2, "transport": 1},
            "severities": {"high": 6, "medium": 2},
        })
        rows = outputs["compare"]["rows"]
        self.assertEqual([r["line"] for r in rows], list(range(1, 9)))
        self.assertEqual({r["rule"] for r in rows}, set(outputs["report"]["security"]["rules"]))
        baseline = {"baseline": {"findings": rows}}
        moved = self.run_agents([], security="\n" + code, snapshot=baseline)
        self.assertEqual(moved["report"]["counts"]["known"], 8)

    def test_scan(self):
        header = """echo "Scanned $PWD/Cargo.lock file and found 2 packages" >&2
echo "Loaded crates.io local db from fixture" >&2
"""
        clean = self.run_agents([], scanner=header + """echo '{"results":[]}'""")
        self.assertEqual(clean["report"]["decision"], "clear")
        matched = self.run_agents([], source="#[deprecated]", scanner=header + """
cat <<EOF
{"results":[{"source":{"path":"$PWD/Cargo.lock"},"packages":[
{"package":{"name":"demo","version":"1"},"groups":[{"ids":["GHSA-demo","RUSTSEC-demo"]}]}]}]}
EOF
exit 1
""")
        self.assertEqual(matched["report"]["scan"]["unique_advisories"], 1)
        self.assertEqual(matched["report"]["pending"], 2)
        self.assertEqual(matched["compare"]["rows"][0]["id"], "Cargo.lock:demo:1:RUSTSEC-demo")

    def test_scan_failure(self):
        self.run_agents([], scanner="exit 2", expected=65)
        self.run_agents([], scanner="""echo '{"results":[]}'""", expected=65)

    def test_combined(self):
        snapshot = json.loads((HERE / "example.json").read_text())
        for row in snapshot["current"]["findings"]:
            row["title"] = "PRIVATE"
            row["approved"] = {"claim": "packet-" + row["id"], "evidence": "fixture", "extra": "PRIVATE"}
        outputs = self.run_agents(["supported"] * 4, snapshot=snapshot)
        self.assertEqual(outputs["report"]["advisories"], [
            {"id": "c", "advisory": "supported"}, {"id": "d", "advisory": "supported"}])
        self.assertEqual(outputs["report"]["decision"], "review")
        snapshot["coverage_complete"] = False
        blocked = self.run_agents([], expected=3, snapshot=snapshot)
        self.assertEqual(blocked["report"]["decision"], "incomplete")
        snapshot["coverage_complete"] = True
        snapshot["changed_paths"] = []
        self.assertEqual(self.run_agents([], snapshot=snapshot)["report"]["decision"], "clear")

    def test_agreement(self):
        outputs = self.run_agents(["insufficient", "insufficient"])
        self.assertEqual(outputs["report"], {"id": "d", "advisory": "insufficient"})

    def test_disagreement(self):
        outputs = self.run_agents(["supported", "contradicted"])
        self.assertEqual(outputs["report"]["advisory"], "disagreement")

    def test_invalid_assessment(self):
        outputs = self.run_agents(["supported", "unknown"], expected=65)
        self.assertNotIn("report", outputs)


if __name__ == "__main__":
    unittest.main()
