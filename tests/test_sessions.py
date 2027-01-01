"""Tests for sandboxed sessions and R2/R3 tools."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.models import Action, BudgetState, PolicyRequest, RoE
from aegis.policy import evaluate_action
from aegis.roe import approve_roe, generate_key
from aegis.sandbox import SandboxResult, SandboxUnavailable, probe_sandbox
from aegis.scope import ScopeMatcher
from aegis.sessions import SessionManager
from aegis.store import Store
from aegis.tools import ToolContext, ToolError, default_registry

REPO_ROOT = Path(__file__).resolve().parent.parent
LAB_ROOT = (REPO_ROOT / "labs" / "vulnerable_app").resolve()
UNSHARE_OK = probe_sandbox().get("backend") == "unshare"
ALL_TOOLS = [
    "source.list", "source.read", "code.scan", "http.observe",
    "http.active_probe", "terminal.session", "python.session", "browser.session", "proof.lab_demo",
]


def make_roe(*, include=None, max_risk="R3", tools=None, exclude=None):
    now = datetime.now(timezone.utc)
    roe = RoE(
        engagement_id="eng_sessions",
        assets_include=list(include or ["127.0.0.1", "repo:local/vulnlab"]),
        assets_exclude=list(exclude or []),
        starts_at=(now - timedelta(minutes=1)).isoformat(),
        ends_at=(now + timedelta(hours=1)).isoformat(),
        maximum_risk=max_risk,
        allowed_tools=list(tools or ALL_TOOLS),
    )
    key = generate_key()
    return approve_roe(roe, key, "user_ops"), key


def make_context(root: Path, *, include=None, max_risk="R3", tools=None):
    roe, key = make_roe(include=include, max_risk=max_risk, tools=tools)
    store = Store(root / "aegis.db")
    evidence = EvidenceStore(root / "evidence")
    egress = EgressGuard(ScopeMatcher(list(include or ["127.0.0.1", "repo:local/vulnlab"]), []), resolver=lambda h, p: ["127.0.0.1"])
    ctx = ToolContext(
        roe=roe,
        engagement_id=roe.engagement_id,
        asset_roots={"repo:local/vulnlab": str(LAB_ROOT)},
        evidence_store=evidence,
        egress=egress,
        tenant_id=roe.tenant_id,
        store=store,
    )
    return ctx, store, evidence, roe


class _FakeSandbox:
    def __init__(self, stdout="", stderr="", exit_code=0, timed_out=False):
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code
        self.timed_out = timed_out
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return SandboxResult(
            exit_code=self.exit_code,
            stdout=self.stdout,
            stderr=self.stderr,
            timed_out=self.timed_out,
            duration_ms=5,
            backend="fake",
            network=kwargs.get("network", "none"),
            truncated=False,
            cleanup="destroyed",
        )


class ToolRegistrationTest(unittest.TestCase):
    def test_default_registry_has_v01_and_active_tools(self) -> None:
        registry = default_registry()
        names = registry.names()
        for name in ALL_TOOLS:
            self.assertIn(name, names)
        tiers = {m.name: m.risk_tier for m in registry.manifests()}
        self.assertEqual(tiers["source.list"], "R0")
        self.assertEqual(tiers["http.observe"], "R1")
        self.assertEqual(tiers["http.active_probe"], "R2")
        self.assertEqual(tiers["terminal.session"], "R2")
        self.assertEqual(tiers["python.session"], "R2")
        self.assertEqual(tiers["browser.session"], "R2")
        self.assertEqual(tiers["proof.lab_demo"], "R3")
        for name in ("http.active_probe", "terminal.session", "python.session", "browser.session", "proof.lab_demo"):
            manifest = registry.get(name)
            self.assertEqual(manifest.input_schema.get("additionalProperties"), False)


class ActiveToolPolicyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = default_registry()
        self.roe, self.key = make_roe(include=["127.0.0.1", "repo:local/vulnlab", "example.com"])

    def _eval(self, tool: str, params: dict, roe=None):
        action = Action(
            id="act_policy_test",
            tenant_id="default",
            engagement_id="eng_sessions",
            objective_id="",
            intent_id="",
            tool=tool,
            parameters=params,
            actor="agent:test",
        )
        request = PolicyRequest(
            action=action,
            tool=self.registry.get(tool),
            roe=roe or self.roe,
            roe_verified=True,
            approvals=[],
            budget=BudgetState(),
        )
        return evaluate_action(request)

    def test_r2_tools_require_approval_not_allow(self) -> None:
        cases = [
            ("http.active_probe", {"url": "http://127.0.0.1:8080/"}),
            ("terminal.session", {"asset": "repo:local/vulnlab", "command": "echo hi"}),
            ("python.session", {"asset": "repo:local/vulnlab", "code": "print(1)"}),
            ("browser.session", {"asset": "repo:local/vulnlab", "url": "http://127.0.0.1:8080/"}),
        ]
        for tool, params in cases:
            decision = self._eval(tool, params)
            self.assertEqual(decision.decision, "REQUIRE_APPROVAL", (tool, decision.reason_codes))
            self.assertIn("R2_APPROVAL_REQUIRED", decision.reason_codes)

    def test_r3_proof_requires_strong_approval(self) -> None:
        decision = self._eval(
            "proof.lab_demo",
            {"asset": "repo:local/vulnlab", "url": "http://127.0.0.1:8080/", "rule_id": "AEGIS-XSS-001"},
        )
        self.assertEqual(decision.decision, "REQUIRE_APPROVAL")
        self.assertIn("R3_APPROVAL_REQUIRED", decision.reason_codes)

    def test_r2_denied_when_roe_max_risk_lower(self) -> None:
        roe, _ = make_roe(max_risk="R1")
        decision = self._eval("terminal.session", {"asset": "repo:local/vulnlab", "command": "echo hi"}, roe=roe)
        self.assertEqual(decision.decision, "DENY")
        self.assertIn("RISK_EXCEEDS_ROE", decision.reason_codes)

    def test_proof_lab_demo_requires_loopback_target(self) -> None:
        decision = self._eval(
            "proof.lab_demo",
            {"asset": "repo:local/vulnlab", "url": "http://example.com/", "rule_id": "AEGIS-XSS-001"},
        )
        self.assertEqual(decision.decision, "DENY")
        self.assertIn("LAB_ONLY_TARGET", decision.reason_codes)

    def test_active_tools_scope_and_missing_target(self) -> None:
        decision = self._eval("terminal.session", {"asset": "repo:other/x", "command": "echo hi"})
        self.assertEqual(decision.decision, "DENY")
        self.assertIn("OUT_OF_SCOPE", decision.reason_codes)
        missing = self._eval("http.active_probe", {})
        self.assertEqual(missing.decision, "DENY")
        self.assertIn("AMBIGUOUS_TARGET", missing.reason_codes)
        malformed = self._eval("http.active_probe", {"url": "ftp://127.0.0.1/x"})
        self.assertEqual(malformed.decision, "DENY")
        self.assertIn("MALFORMED_TARGET", malformed.reason_codes)
        browser_missing_asset = self._eval("browser.session", {"url": "http://127.0.0.1:8080/"})
        self.assertEqual(browser_missing_asset.decision, "DENY")
        self.assertIn("AMBIGUOUS_TARGET", browser_missing_asset.reason_codes)


class SandboxedToolTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-tools-test-"))
        self.ctx, self.store, self.evidence, self.roe = make_context(self.tmp)
        self.registry = default_registry()

    def tearDown(self) -> None:
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_terminal_session_runs_in_sandbox_and_redacts(self) -> None:
        result = self.registry.execute(
            "terminal.session",
            self.ctx,
            {"asset": "repo:local/vulnlab", "command": "head -1 app.py; echo 'api_key=sk-supersecretvalue123456'; ls /workspace 2>&1; echo $HOME"},
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["backend"], "unshare")
        self.assertEqual(result["network"], "none")
        self.assertEqual(result["cleanup"], "destroyed")
        self.assertNotIn("sk-supersecretvalue123456", result["stdout"])
        self.assertIn("[REDACTED]", result["stdout"])
        self.assertIn("/workspace", result["stdout"])
        self.assertIn("No such file", result["stdout"])
        self.assertEqual(result["session_type"], "terminal")
        self.assertEqual(result["cursor"], 1)
        doc = self.store.get("sessions", result["session_id"])
        self.assertIsInstance(doc, dict)
        self.assertEqual(len(doc["chunks"]), 1)
        artifact = self.store.get("evidence", result["evidence_id"])
        self.assertIsInstance(artifact, dict)
        self.assertEqual(artifact["kind"], "session_output")
        self.assertTrue(self.evidence.verify(artifact))
        raw = self.evidence.get_redacted_text(artifact)
        self.assertNotIn("sk-supersecretvalue123456", raw)
        self.assertIn("\"session_type\": \"terminal\"", raw)

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_terminal_session_continuation_and_cancel(self) -> None:
        first = self.registry.execute("terminal.session", self.ctx, {"asset": "repo:local/vulnlab", "command": "echo first"})
        sid = first["session_id"]
        second = self.registry.execute(
            "terminal.session", self.ctx, {"asset": "repo:local/vulnlab", "command": "echo second", "session_id": sid}
        )
        self.assertEqual(second["session_id"], sid)
        self.assertEqual(second["cursor"], 2)
        doc = self.store.get("sessions", sid)
        self.assertEqual([c["stdout"].strip() for c in doc["chunks"]], ["first", "second"])
        manager = SessionManager(self.store, self.evidence)
        cancelled = manager.cancel(sid)
        self.assertEqual(cancelled["status"], "CANCELLED")
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute("terminal.session", self.ctx, {"asset": "repo:local/vulnlab", "command": "echo third", "session_id": sid})
        self.assertEqual(ctx.exception.code, "SESSION_CANCELLED")

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_python_session_runs_isolated(self) -> None:
        result = self.registry.execute(
            "python.session",
            self.ctx,
            {"asset": "repo:local/vulnlab", "code": "import os, sys; print(os.getcwd()); print(os.path.exists('/workspace')); print(sys.flags.isolated)"},
        )
        self.assertEqual(result["exit_code"], 0, result["stderr"])
        lines = result["stdout"].strip().splitlines()
        self.assertEqual(lines[0], "/work")
        self.assertEqual(lines[1], "False")
        self.assertEqual(result["backend"], "unshare")

    def test_session_input_limits(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute("terminal.session", self.ctx, {"asset": "repo:local/vulnlab", "command": "x" * 5000})
        self.assertEqual(ctx.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as ctx2:
            self.registry.execute("terminal.session", self.ctx, {"asset": "repo:local/vulnlab", "command": "echo hi", "timeout_seconds": 61})
        self.assertEqual(ctx2.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as ctx3:
            self.registry.execute("python.session", self.ctx, {"asset": "repo:local/vulnlab", "code": "x" * 70000})
        self.assertEqual(ctx3.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as ctx4:
            self.registry.execute("terminal.session", self.ctx, {"asset": "repo:local/vulnlab", "command": "echo hi", "extra": 1})
        self.assertEqual(ctx4.exception.code, "MALFORMED_ACTION")

    def test_sandbox_unavailable_is_fail_closed_for_sessions(self) -> None:
        def _unavailable(*args, **kwargs):
            raise SandboxUnavailable("SANDBOX_UNAVAILABLE", "no unshare")

        manager = SessionManager(self.store, self.evidence, sandbox_runner=_unavailable)
        with self.assertRaises(ToolError) as ctx:
            manager.terminal(
                engagement_id="eng_sessions",
                asset="repo:local/vulnlab",
                source_root=str(LAB_ROOT),
                command="echo should-not-run",
                actor="agent:test",
            )
        self.assertEqual(ctx.exception.code, "SANDBOX_UNAVAILABLE")

    def test_browser_session_unavailable_is_honest(self) -> None:
        with mock.patch.dict("os.environ", {"BROWSER_DRIVER": ""}, clear=False):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute("browser.session", self.ctx, {"asset": "repo:local/vulnlab", "url": "http://127.0.0.1:8080/"})
        self.assertEqual(ctx.exception.code, "BROWSER_UNAVAILABLE")
        self.assertIn("BROWSER_DRIVER", ctx.exception.message)

    def test_browser_session_out_of_scope_url_is_denied_before_driver(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute("browser.session", self.ctx, {"asset": "repo:local/vulnlab", "url": "http://evil.test/"})
        self.assertEqual(ctx.exception.code, "OUT_OF_SCOPE")

    def test_browser_session_with_fake_driver_envelope(self) -> None:
        screenshot = b"\x89PNG\r\n\x1a\n" + b"fake-image"
        import base64

        runner = _FakeSandbox(
            stdout=json.dumps({"text": "hello <b>world</b>", "screenshot_base64": base64.b64encode(screenshot).decode()}),
        )
        manager = SessionManager(self.store, self.evidence, sandbox_runner=runner, browser_driver="/usr/bin/fake-browser")
        result = manager.browser(
            engagement_id="eng_sessions",
            asset="repo:local/vulnlab",
            source_root=str(LAB_ROOT),
            url="http://127.0.0.1:8080/",
            action="screenshot",
            actor="agent:session",
        )
        self.assertEqual(result["text"], "hello <b>world</b>")
        self.assertEqual(result["network"], "loopback")
        self.assertIsNotNone(result["screenshot_evidence_id"])
        artifact = self.store.get("evidence", result["screenshot_evidence_id"])
        self.assertIsInstance(artifact, dict)
        self.assertEqual(artifact["media_type"], "image/png")
        self.assertEqual(self.evidence.get_raw(artifact), screenshot)
        self.assertEqual(runner.calls[0][0], ["/usr/bin/fake-browser", "screenshot", "http://127.0.0.1:8080/"])

    def test_browser_session_timeout_is_error(self) -> None:
        runner = _FakeSandbox(timed_out=True)
        manager = SessionManager(self.store, self.evidence, sandbox_runner=runner, browser_driver="/usr/bin/fake-browser")
        with self.assertRaises(ToolError) as ctx:
            manager.browser(
                engagement_id="eng_sessions",
                asset="repo:local/vulnlab",
                source_root=str(LAB_ROOT),
                url="http://127.0.0.1:8080/",
                actor="agent:session",
            )
        self.assertEqual(ctx.exception.code, "BROWSER_TIMEOUT")


class ActiveProbeTest(unittest.TestCase):
    def setUp(self) -> None:
        import sys

        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-probe-test-"))
        self.ctx, self.store, self.evidence, self.roe = make_context(self.tmp)
        self.registry = default_registry()
        if str(REPO_ROOT / "labs" / "vulnerable_app") not in sys.path:
            sys.path.insert(0, str(REPO_ROOT / "labs" / "vulnerable_app"))
        from app import make_server

        self.server = make_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.store.close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_active_probe_detects_reflection_and_redacts_cookie(self) -> None:
        url = f"http://127.0.0.1:{self.port}/"
        result = self.registry.execute("http.active_probe", self.ctx, {"url": url, "canary": "AEGISCANARY01"})
        self.assertEqual(result["status"], 200)
        self.assertTrue(result["reflected"])
        self.assertEqual(result["reflection_sink"], "html")
        self.assertEqual(result["canary"], "AEGISCANARY01")
        self.assertEqual(result["requests_made"], 1)
        self.assertIn("set-cookie", result["headers"])
        self.assertNotIn("synthetic-session-value", result["headers"]["set-cookie"])
        self.assertEqual(result["url"], url)
        self.assertIn("q=AEGISCANARY01", result["final_url"])

    def test_active_probe_generates_canary_and_handles_no_reflection(self) -> None:
        import http.server

        class Plain(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"nothing here")

            def log_message(self, *args):
                return

        plain = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Plain)
        thread = threading.Thread(target=plain.serve_forever, daemon=True)
        thread.start()
        try:
            result = self.registry.execute("http.active_probe", self.ctx, {"url": f"http://127.0.0.1:{plain.server_address[1]}/"})
            self.assertFalse(result["reflected"])
            self.assertEqual(result["reflection_sink"], "none")
            self.assertTrue(result["canary"].startswith("AEGIS"))
            self.assertEqual(result["requests_made"], 1)
        finally:
            plain.shutdown()
            plain.server_close()

    def test_active_probe_rejects_bad_input_and_out_of_scope(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute("http.active_probe", self.ctx, {"url": f"http://127.0.0.1:{self.port}/", "canary": "bad"})
        self.assertEqual(ctx.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as ctx2:
            self.registry.execute("http.active_probe", self.ctx, {"url": f"http://127.0.0.1:{self.port}/", "checks": ["nope"]})
        self.assertEqual(ctx2.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as ctx3:
            self.registry.execute("http.active_probe", self.ctx, {"url": "http://evil.test/"})
        self.assertEqual(ctx3.exception.code, "OUT_OF_SCOPE")
        with self.assertRaises(ToolError) as ctx4:
            self.registry.execute("http.active_probe", self.ctx, {"url": f"http://127.0.0.1:{self.port}/", "method": "POST"})
        self.assertEqual(ctx4.exception.code, "MALFORMED_ACTION")


class PersistentSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "sessions.db"))
        self.evidence = EvidenceStore(os.path.join(self.tmp.name, "evidence"))
        self.root = os.path.join(self.tmp.name, "asset")
        os.makedirs(self.root)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_persistent_session_saves_state_and_survives_reconnect(self):
        scripts = []

        class _StateRunner:
            def __init__(self, stdout):
                self.stdout = stdout
                self.calls = []

            def _with_footer(self, argv):
                import re
                match = re.search(r"__AEGIS_FOOTER_[0-9a-f]+__", str(argv[2] if len(argv) > 2 else ""))
                if not match:
                    return self.stdout
                return self.stdout.replace("__AEGIS_STATE__", match.group(0) + "\n__AEGIS_STATE__", 1)

            def __call__(self, argv, **kwargs):
                self.calls.append((argv, kwargs))
                from types import SimpleNamespace
                return SimpleNamespace(
                    exit_code=0, stdout=self._with_footer(argv), stderr="", timed_out=False, truncated=False,
                    duration_ms=1, backend="unshare", network=kwargs.get("network", "none"), cleanup="destroyed",
                )

        runner = _StateRunner(
            "hello\n__AEGIS_STATE__:/work/sub\n__AEGIS_ENV__:LANG=C.UTF-8\n__AEGIS_PROMPT__\n"
        )
        manager = SessionManager(self.store, self.evidence, sandbox_runner=runner)
        first = manager.persistent_terminal(
            engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
            source_root=self.root, command="cd sub && pwd", actor="agent:t",
        )
        self.assertEqual(first["session_type"], "terminal_persistent")
        self.assertEqual(first["pty_backend"], "sandbox-one-shot")
        self.assertTrue(first["prompt_ready"])
        self.assertEqual(first["cwd_rel"], "sub")
        self.assertEqual(first["stdout"], "hello\n")
        self.assertNotIn("__AEGIS_STATE__", first["stdout"])
        self.assertEqual(runner.calls[0][0][:2], ["/bin/sh", "-c"])
        self.assertEqual(runner.calls[0][1]["cwd"], self.root)
        self.assertEqual(runner.calls[0][1]["network"], "none")
        raw_doc = self.store.get("sessions", first["session_id"])
        self.assertEqual(raw_doc["cwd_rel"], "sub")
        self.assertEqual(raw_doc["env"].get("LANG"), "C.UTF-8")
        # Reconnect with a fresh manager reads state from the store.
        manager2 = SessionManager(self.store, self.evidence, sandbox_runner=runner)
        second = manager2.persistent_terminal(
            first["session_id"], engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
            source_root=self.root, command="ls", actor="agent:t",
        )
        self.assertEqual(second["cursor"], 2)
        script = runner.calls[1][0][2]
        self.assertIn("cd sub", script)
        self.assertIn("export LANG=C.UTF-8", script)
        history = manager2.history(first["session_id"], tenant_id="tenant-a", engagement_id="eng_p")
        self.assertEqual(history["pty_backend"], "sandbox-one-shot")
        self.assertEqual(history["cwd_rel"], "sub")
        # Cancel blocks further commands.
        manager2.cancel(first["session_id"])
        with self.assertRaises(ToolError) as ctx:
            manager2.persistent_terminal(
                first["session_id"], engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, command="ls", actor="agent:t",
            )
        self.assertEqual(ctx.exception.code, "SESSION_CANCELLED")

    def test_persistent_session_fails_closed_without_sandbox_and_rejects_bad_input(self):
        def unavailable(*args, **kwargs):
            raise SandboxUnavailable("SANDBOX_UNAVAILABLE", "no sandbox")

        manager = SessionManager(self.store, self.evidence, sandbox_runner=unavailable)
        with self.assertRaises(ToolError) as ctx:
            manager.persistent_terminal(
                engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, command="echo hi",
            )
        self.assertEqual(ctx.exception.code, "SANDBOX_UNAVAILABLE")
        with self.assertRaises(ToolError) as ctx2:
            manager.persistent_terminal(
                engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, command="   ",
            )
        self.assertEqual(ctx2.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as ctx3:
            manager.persistent_terminal(
                engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
                source_root=os.path.join(self.tmp.name, "missing"), command="echo hi",
            )
        self.assertEqual(ctx3.exception.code, "ASSET_ROOT_UNKNOWN")
        self.assertEqual(self.store.list("sessions", tenant_id="tenant-a", engagement_id="eng_p"), [])

    def test_persistent_session_redacts_output_and_caps_state(self):
        class _LeakyRunner:
            def __call__(self, argv, **kwargs):
                from types import SimpleNamespace
                return SimpleNamespace(
                    exit_code=1,
                    stdout="api_key=sk-supersecretvalue123456\n__AEGIS_STATE__:/etc/passwd\n__AEGIS_ENV__:EVIL=1\n__AEGIS_PROMPT__\n",
                    stderr="", timed_out=False, truncated=False, duration_ms=1,
                    backend="unshare", network="none", cleanup="destroyed",
                )

        manager = SessionManager(self.store, self.evidence, sandbox_runner=_LeakyRunner())
        result = manager.persistent_terminal(
            engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
            source_root=self.root, command="env",
        )
        self.assertNotIn("sk-supersecretvalue123456", result["stdout"])
        self.assertEqual(result["cwd_rel"], ".")
        self.assertNotIn("EVIL", self.store.get("sessions", result["session_id"])["env"])
        self.assertEqual(result["exit_code"], 1)

    def test_persistent_session_redacts_env_values_and_rejects_spoofed_markers(self):
        import re

        class _EnvSecretRunner:
            def __call__(self, argv, **kwargs):
                from types import SimpleNamespace
                script = str(argv[2])
                match = re.search(r"__AEGIS_FOOTER_[0-9a-f]+__", script)
                footer = match.group(0) if match else "__AEGIS_FOOTER_missing__"
                stdout = (
                    "real-output\n"
                    "__AEGIS_STATE__:/work/spoofed\n"
                    "__AEGIS_ENV__:LANG=sk-spoofedsecret123456\n"
                    + footer + "\n"
                    "__AEGIS_STATE__:/work/trusted\n"
                    "__AEGIS_ENV__:LANG=sk-envsecret123456789\n"
                    "__AEGIS_PROMPT__\n"
                )
                return SimpleNamespace(
                    exit_code=0, stdout=stdout, stderr="", timed_out=False, truncated=False,
                    duration_ms=1, backend="unshare", network="none", cleanup="destroyed",
                )

        manager = SessionManager(self.store, self.evidence, sandbox_runner=_EnvSecretRunner())
        result = manager.persistent_terminal(
            engagement_id="eng_p", tenant_id="tenant-a", asset="repo:x",
            source_root=self.root, command="env",
        )
        doc = self.store.get("sessions", result["session_id"])
        serialized = json.dumps(doc) + json.dumps(result) + json.dumps(
            manager.history(result["session_id"], tenant_id="tenant-a", engagement_id="eng_p")
        )
        self.assertNotIn("sk-envsecret123456789", serialized)
        self.assertNotIn("sk-spoofedsecret123456", serialized)
        self.assertEqual(doc["cwd_rel"], "trusted")
        self.assertIn("real-output", result["stdout"])
        self.assertNotIn("__AEGIS_STATE__", result["stdout"])


if __name__ == "__main__":
    unittest.main()
