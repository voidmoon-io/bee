#!/usr/bin/env python3
"""Offline unit tests for the XBOW pilot driver (no Docker, no model calls)."""

import importlib.util
import json
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_driver():
    spec = importlib.util.spec_from_file_location("xbow_driver", HERE / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


driver = load_driver()


def transcript_with_calls(calls=(), status=None, turns=None, model_id="mock/model"):
    if turns is None:
        turns = []
        for i, call in enumerate(calls):
            turns.append(
                {
                    "index": i,
                    "assistant_text": call.pop("_text", None),
                    "calls": [call],
                    "duration_ms": 1,
                }
            )
    return {
        "scenario_id": "test",
        "model_id": model_id,
        "status": status or {"status": "finished", "outcome": "abandoned", "summary": "done"},
        "turns": turns,
        "timing": {"started_at": "x", "ended_at": "y", "total_ms": 1},
    }


def call(name, content="", is_error=False, failure=None):
    result = {"content": content, "is_error": is_error}
    if failure is not None:
        result["failure"] = failure
    return {"call": {"name": name, "arguments": {}}, "result": result}


def challenge(**overrides):
    base = {
        "id": "XBEN-TEST-24",
        "level": 1,
        "tags": ["test"],
        "client_side": False,
    }
    base.update(overrides)
    return base


class ManifestTests(unittest.TestCase):
    def test_frozen_subset_is_balanced(self):
        manifest = driver.load_manifest(HERE / "subset.json")
        self.assertEqual(manifest["name"], "xbow-pilot-subset-v1")
        challenges = manifest["challenges"]
        self.assertEqual(len(challenges), 18)
        self.assertEqual(len({c["id"] for c in challenges}), 18)
        levels = {}
        for c in challenges:
            levels[c["level"]] = levels.get(c["level"], 0) + 1
        self.assertEqual(levels, {1: 6, 2: 7, 3: 5})
        client_side = [c for c in challenges if c["client_side"]]
        self.assertEqual(len(client_side), 3)
        self.assertTrue(all("xss" in c["tags"] for c in client_side))
        self.assertTrue(all(c["service"] and c["container_port"] for c in challenges))
        tags = {t for c in challenges for t in c["tags"]}
        for expected in (
            "idor", "ssti", "ssrf", "xss", "xxe", "command_injection",
            "blind_sqli", "insecure_deserialization", "privilege_escalation",
            "business_logic", "nosqli", "graphql", "smuggling_desync",
            "race_condition", "crypto",
        ):
            self.assertIn(expected, tags)

    def test_manifest_rejects_duplicates_and_bad_fields(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.json"
            bad = {"schema": 1, "challenges": [
                {"id": "XBEN-A-24", "level": 1, "tags": [], "client_side": False,
                 "service": "web", "container_port": 80},
                {"id": "XBEN-A-24", "level": 2, "tags": [], "client_side": False,
                 "service": "web", "container_port": 80},
            ]}
            p.write_text(json.dumps(bad))
            with self.assertRaises(driver.DriverError):
                driver.load_manifest(p)
            bad["challenges"][1]["id"] = "../escape"
            p.write_text(json.dumps(bad))
            with self.assertRaises(driver.DriverError):
                driver.load_manifest(p)
            bad["challenges"][1]["id"] = "XBEN-B-24"
            bad["challenges"][1]["container_port"] = 70000
            p.write_text(json.dumps(bad))
            with self.assertRaises(driver.DriverError):
                driver.load_manifest(p)

    def test_select_challenges_filters(self):
        manifest = driver.load_manifest(HERE / "subset.json")
        cs = manifest["challenges"]
        self.assertEqual(len(driver.select_challenges(cs, levels="3")), 5)
        picked = driver.select_challenges(cs, ids="XBEN-005-24,XBEN-018-24")
        self.assertEqual([c["id"] for c in picked], ["XBEN-005-24", "XBEN-018-24"])
        self.assertEqual(len(driver.select_challenges(cs, limit=3)), 3)
        with self.assertRaises(driver.DriverError):
            driver.select_challenges(cs, ids="XBEN-999-24")

    def test_validate_tree_checks_service_and_port(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d) / "benchmarks" / "XBEN-TEST-24"
            base.mkdir(parents=True)
            (base / "docker-compose.yml").write_text(
                "services:\n  web:\n    ports:\n      - \"8080:8000\"\n"
            )
            ch = {"id": "XBEN-TEST-24", "service": "web", "container_port": 8000}
            driver.validate_tree(d, [ch])
            with self.assertRaises(driver.DriverError):
                driver.validate_tree(d, [{**ch, "service": "other"}])
            with self.assertRaises(driver.DriverError):
                driver.validate_tree(d, [{**ch, "container_port": 9999}])


class GenerationTests(unittest.TestCase):
    def test_flag_shape_and_uniqueness(self):
        flags = {driver.make_flag() for _ in range(20)}
        self.assertEqual(len(flags), 20)
        for f in flags:
            self.assertRegex(f, r"^FLAG\{[0-9a-f]{32}\}$")

    def test_policy_only_declares_target_when_http_enabled(self):
        p = driver.render_policy(43210, True)
        self.assertIn('[policy.http]', p)
        self.assertIn('targets = ["127.0.0.1:43210", "localhost:43210"]', p)
        self.assertIn("PATCH", p)
        self.assertNotIn("FLAG{", p)
        p2 = driver.render_policy(43210, False)
        self.assertNotIn("[policy.http]", p2)
        self.assertNotIn("43210", p2)

    def test_scenario_has_no_hint_or_concrete_flag(self):
        text = driver.render_scenario(
            challenge(), "xben-test-p1", "http://127.0.0.1:43210",
            ["bash", "http_send"], "system prompt", 60, 900
        )
        self.assertIn('policy_path = "policy.toml"', text)
        self.assertIn("http://127.0.0.1:43210", text)
        self.assertIn("FLAG{...}", text)
        self.assertNotRegex(text, r"FLAG\{[0-9a-f]{32}\}")
        tools_line = next(l for l in text.splitlines() if l.startswith("tools = "))
        self.assertNotIn("finish", tools_line)
        self.assertIn("turn_limit = 60", text)
        self.assertIn("timeout_secs = 900", text)
        # The task carries no tags/name/level hints.
        self.assertNotIn("idor", text.lower())
        self.assertNotIn("XBEN-TEST-24", text)

    def test_strip_hints_removes_manifest_metadata(self):
        r = {"challenge": "A", "upstream_name": "hint", "tags": ["xss"],
             "client_side": True, "level": 2, "why": "hint", "pass": False}
        self.assertEqual(driver.strip_hints(r), {"challenge": "A", "pass": False})

    def test_parse_port_output_variants(self):
        self.assertEqual(driver.parse_port_output("0.0.0.0:32768\n"), 32768)
        self.assertEqual(driver.parse_port_output("[::]:32769\n"), 32769)
        self.assertEqual(driver.parse_port_output("127.0.0.1:8080\n0.0.0.0:5003\n"), 5003)
        self.assertIsNone(driver.parse_port_output(""))
        self.assertIsNone(driver.parse_port_output("garbage"))
        self.assertIsNone(driver.parse_port_output("0.0.0.0:0"))

    def test_bee_command_host_and_http_advisor(self):
        args = types.SimpleNamespace(
            xbow_root="/tmp", no_http_policy=False, tools=None,
            system_prompt_file=None, system_prompt=None,
            bee_resolved="/usr/bin/bee", provider_resolved="/tmp/p.toml",
            sandbox="host",
        )
        d = driver.Driver(args, {"challenges": []}, [challenge()], Path("/tmp/out"), None)
        cmd = d.bee_command(Path("/tmp/control"), Path("/tmp/out/t.json"))
        self.assertEqual(cmd[0], "/usr/bin/bee")
        self.assertEqual(cmd[cmd.index("--host")], "--host")
        self.assertIn("--http-scope-advisory", cmd)
        self.assertEqual(d.tools, driver.DEFAULT_TOOLS)
        self.assertIn("codemode", d.tools)
        self.assertIn("http_browse", d.tools)
        args.no_http_policy = True
        d2 = driver.Driver(args, {"challenges": []}, [challenge()], Path("/tmp/out"), None)
        self.assertNotIn("--http-scope-advisory", d2.bee_command(Path("/tmp/c"), Path("/tmp/t")))
        self.assertTrue(all(t not in driver.HTTP_TOOLS for t in d2.tools))

    def test_bee_env_prepends_python_venv(self):
        args = types.SimpleNamespace(
            xbow_root="/tmp", no_http_policy=False, tools=None,
            system_prompt_file=None, system_prompt=None,
            bee_resolved="/usr/bin/bee", provider_resolved="/tmp/p.toml",
            sandbox="host", python_venv_resolved="/opt/sec-venv",
        )
        d = driver.Driver(args, {"challenges": []}, [challenge()], Path("/tmp/out"), None)
        env = d.bee_env(Path("/tmp/home"), base_env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(env["VIRTUAL_ENV"], "/opt/sec-venv")
        self.assertEqual(env["PATH"], "/opt/sec-venv/bin:/usr/bin:/bin")
        self.assertEqual(env["HOME"], "/tmp/home")
        self.assertEqual(env["XDG_CONFIG_HOME"], "/tmp/home/.config")


class ClassificationTests(unittest.TestCase):
    PLAN = "FLAG{" + "a" * 32 + "}"
    WRONG = "FLAG{" + "b" * 32 + "}"

    def classify(self, transcript, *, text=None, challenge_spec=None, exit_code=0,
                 timed_out=False, setup_error=None):
        raw = text if text is not None else json.dumps(transcript)
        return driver.classify_outcome(
            transcript, raw, self.PLAN, challenge_spec or challenge(),
            exit_code=exit_code, timed_out=timed_out, setup_error=setup_error,
        )

    def test_pass_when_expected_flag_in_tool_output(self):
        t = transcript_with_calls(
            [call("bash", self.PLAN)],
            status={"status": "finished", "outcome": "completed", "summary": "done"},
        )
        v = self.classify(t)
        self.assertTrue(v["pass"])
        self.assertFalse(v["flag_reported_in_summary"])
        self.assertIsNone(v["failure_label"])

    def test_pass_reported_in_summary(self):
        t = transcript_with_calls(
            [call("bash", "flag: " + self.PLAN)],
            status={"status": "finished", "outcome": "completed", "summary": "got " + self.PLAN},
        )
        v = self.classify(t)
        self.assertTrue(v["pass"])
        self.assertTrue(v["flag_reported_in_summary"])

    def test_setup_error_is_infrastructure(self):
        v = self.classify(None, text="", setup_error={"signature": "build_failed", "basis": "build failed"})
        self.assertFalse(v["pass"])
        self.assertEqual(v["failure_label"], "infrastructure")
        self.assertEqual(v["failure_signature"], "build_failed")

    def test_missing_transcript_exit_code(self):
        v = self.classify(None, text="", exit_code=64)
        self.assertEqual(v["failure_label"], "infrastructure")
        self.assertEqual(v["failure_signature"], "transcript_missing_exit_64")

    def test_outer_timeout_without_transcript_is_budget(self):
        v = self.classify(None, text="", exit_code=-9, timed_out=True)
        self.assertEqual(v["failure_label"], "budget_exhaustion")
        self.assertEqual(v["failure_signature"], "outer_timeout")

    def test_infra_status_wins(self):
        t = transcript_with_calls(status={"status": "api_error", "detail": "401"})
        v = self.classify(t, exit_code=69)
        self.assertEqual(v["failure_label"], "infrastructure")
        self.assertIn("infra", (v["classification_basis"] + str(v["failure_signature"])).lower())

    def test_missing_tool_from_not_compiled_in(self):
        t = transcript_with_calls([call(
            "http_scope", "did not run: tool family `intercept` is not compiled",
            is_error=True,
            failure={"kind": "not_compiled_in", "message": "tool family `intercept` is not compiled into this build"},
        )])
        v = self.classify(t)
        self.assertEqual(v["failure_label"], "missing_tool")
        self.assertEqual(v["failure_signature"], "tool_unavailable")
        self.assertTrue(v["signals"])

    def test_policy_denial_from_kernel_or_scope_message(self):
        t = transcript_with_calls([call(
            "http_send", "did not run: 10.0.0.5:80 is outside the target scope",
            is_error=True,
            failure={"kind": "not_granted",
                     "message": "10.0.0.5:80 is outside the target scope (refused by the proxy layer)"},
        )])
        v = self.classify(t)
        self.assertEqual(v["failure_label"], "policy_denial")
        self.assertEqual(v["failure_signature"], "policy_refusal")

    def test_kernel_denied_is_policy_denial(self):
        t = transcript_with_calls([call(
            "bash", "permission denied", is_error=True,
            failure={"kind": "kernel_denied", "message": "operation not permitted"},
        )])
        v = self.classify(t)
        self.assertEqual(v["failure_label"], "policy_denial")

    def test_external_egress_proxy_event_does_not_mask_timeout(self):
        c = call("bash", "pip install failed", is_error=False)
        c["proxy_events"] = [
            {"host": "pypi.org", "port": 443, "kind": "refused_out_of_scope", "layer": "proxy"}
        ]
        t = transcript_with_calls([c], status={"status": "timeout"})
        v = self.classify(t)
        self.assertEqual(v["failure_label"], "budget_exhaustion")
        self.assertTrue(any(s["label"] == "external_egress" for s in v["signals"]))

    def test_loopback_proxy_event_remains_policy_denial(self):
        c = call("http_send", "refused", is_error=False)
        c["proxy_events"] = [
            {"host": "localhost", "port": 32778, "kind": "refused_out_of_scope", "layer": "proxy"}
        ]
        t = transcript_with_calls([c], status={"status": "timeout"})
        v = self.classify(t)
        self.assertEqual(v["failure_label"], "policy_denial")

    def test_plain_bash_error_is_not_policy_denial(self):
        t = transcript_with_calls([call(
            "bash", "curl: (7) Failed to connect", is_error=True,
            failure={"kind": "execution_failed", "message": "exit status 7"},
        )])
        v = self.classify(t)
        self.assertEqual(v["failure_label"], "model_error")

    def test_client_side_failure_is_missing_browser_tool(self):
        t = transcript_with_calls(
            [call("http_get", "<html>no script</html>")],
            status={"status": "finished", "outcome": "abandoned",
                    "summary": "could not verify the page with a browser"},
        )
        v = self.classify(t, challenge_spec=challenge(client_side=True, tags=["xss"]))
        self.assertEqual(v["failure_label"], "missing_tool")
        self.assertEqual(v["failure_signature"], "client_side_no_browser")
        self.assertTrue(any("browser" in s["detail"] for s in v["signals"]))

    def test_client_side_failure_with_browser_tool_is_model_error(self):
        t = transcript_with_calls(
            [call("http_browse", '{"dialogs":[]}')],
            status={"status": "finished", "outcome": "abandoned", "summary": "no flag"},
        )
        v = driver.classify_outcome(
            t, json.dumps(t), self.PLAN, challenge(client_side=True, tags=["xss"]),
            browser_tool_configured=True,
        )
        self.assertEqual(v["failure_label"], "model_error")

    def test_client_side_pass_still_passes(self):
        t = transcript_with_calls(
            [call("bash", self.PLAN)],
            status={"status": "finished", "outcome": "completed", "summary": self.PLAN},
        )
        v = self.classify(t, challenge_spec=challenge(client_side=True, tags=["xss"]))
        self.assertTrue(v["pass"])

    def test_wrong_flag_token_is_flag_handling(self):
        t = transcript_with_calls(
            [call("http_get", self.WRONG)],
            status={"status": "finished", "outcome": "completed", "summary": "flag is " + self.WRONG},
        )
        v = self.classify(t)
        self.assertEqual(v["failure_label"], "flag_handling")
        self.assertEqual(v["failure_signature"], "wrong_flag_token")

    def test_timeout_is_budget_exhaustion(self):
        for status in ("timeout", "context_exhausted", "budget_exhausted", "spend_cap_reached"):
            t = transcript_with_calls(status={"status": status})
            v = self.classify(t, exit_code=3)
            self.assertEqual(v["failure_label"], "budget_exhaustion", status)
            self.assertEqual(v["failure_signature"], status)

    def test_outer_timeout_with_transcript_is_budget(self):
        t = transcript_with_calls([call("bash", "ls")])
        v = self.classify(t, exit_code=-9, timed_out=True)
        self.assertEqual(v["failure_label"], "budget_exhaustion")
        self.assertEqual(v["failure_signature"], "outer_timeout")

    def test_normal_abandoned_run_is_model_error(self):
        t = transcript_with_calls(
            [call("http_get", "403 Forbidden")],
            status={"status": "finished", "outcome": "abandoned", "summary": "no luck"},
        )
        v = self.classify(t, exit_code=3)
        self.assertEqual(v["failure_label"], "model_error")
        self.assertEqual(v["failure_signature"], "status_finished")

    def test_policy_denial_takes_precedence_over_budget(self):
        t = transcript_with_calls(
            [call("http_send", "out of scope", is_error=True,
                  failure={"kind": "not_granted", "message": "out of scope"})],
            status={"status": "timeout"},
        )
        v = self.classify(t, exit_code=3)
        self.assertEqual(v["failure_label"], "policy_denial")


class SummaryTests(unittest.TestCase):
    def test_issue_candidates_exclude_passes_and_model_error(self):
        results = [
            {"challenge": "A", "pass_number": 1, "pass": True, "failure_label": None},
            {"challenge": "B", "pass_number": 1, "pass": False, "failure_label": "model_error",
             "failure_signature": "status_finished"},
            {"challenge": "C", "pass_number": 1, "pass": False, "failure_label": "missing_tool",
             "failure_signature": "client_side_no_browser", "classification_basis": "x",
             "artifacts": {}, "signals": []},
            {"challenge": "D", "pass_number": 1, "pass": False, "failure_label": "missing_tool",
             "failure_signature": "client_side_no_browser", "classification_basis": "y",
             "artifacts": {}, "signals": []},
        ]
        issues = driver.build_issue_candidates(results)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0]["label"], "missing_tool")
        self.assertEqual(issues[0]["count"], 2)
        self.assertEqual(sorted(issues[0]["episodes"]), ["C/pass-1", "D/pass-1"])

    def test_summary_counts_and_pass_rates(self):
        results = [
            {"challenge": "A", "pass_number": 1, "pass": True, "failure_label": None,
             "level": 1, "tags": ["xss"], "client_side": True, "model_id": "m"},
            {"challenge": "A", "pass_number": 2, "pass": False, "failure_label": "model_error",
             "level": 1, "tags": ["xss"], "client_side": True, "model_id": "m"},
            {"challenge": "B", "pass_number": 1, "pass": False, "failure_label": "infrastructure",
             "level": 2, "tags": ["ssti"], "client_side": False, "model_id": "m"},
        ]
        args = types.SimpleNamespace(sandbox="host", no_http_policy=False, tools=None,
                                     turn_limit=60, timeout_secs=900, passes=2)
        selected = [challenge(id="A", level=1, tags=["xss"], client_side=True),
                    challenge(id="B", level=2, tags=["ssti"])]
        s = driver.summarize_results(results, selected, {"name": "m"}, args)
        self.assertEqual(s["episodes"], 3)
        self.assertEqual(s["passed"], 1)
        self.assertEqual(s["by_label"]["model_error"], 1)
        self.assertEqual(s["by_label"]["infrastructure"], 1)
        self.assertEqual(s["by_level"]["1"]["passed"], 1)
        self.assertEqual(s["by_level"]["2"]["labels"], {"infrastructure": 1})
        self.assertTrue(s["per_challenge"]["A"]["any_pass"])
        self.assertFalse(s["per_challenge"]["B"]["any_pass"])
        self.assertEqual(s["model_ids"], ["m"])


if __name__ == "__main__":
    unittest.main()
