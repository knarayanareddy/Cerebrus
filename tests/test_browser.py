import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from aegis.evidence import EvidenceStore
from aegis.sessions import SessionManager
from aegis.store import Store
from aegis.tools import ToolError

REPO_ROOT = Path(__file__).resolve().parent.parent
DRIVER_PATH = REPO_ROOT / "deploy" / "docker" / "browser" / "browser_driver.py"
# Loading the deploy script must not write __pycache__ into deploy/.
sys.dont_write_bytecode = True


def _load_driver():
    spec = importlib.util.spec_from_file_location("aegis_browser_driver_test", DRIVER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _copy_sources(dockerfile: Path) -> list[str]:
    sources = []
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped.upper().startswith("COPY "):
            continue
        parts = [p for p in stripped.split() if not p.startswith("--")]
        # COPY <src>... <dest>; all sources except the last token must exist.
        sources.extend(parts[1:-1])
    return sources


class _FakeRunner:
    def __init__(self, stdout: str, exit_code: int = 0):
        self.stdout = stdout
        self.exit_code = exit_code
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return SimpleNamespace(
            exit_code=self.exit_code, stdout=self.stdout, stderr="", timed_out=False, truncated=False,
            duration_ms=1, backend="unshare", network="loopback", cleanup="destroyed",
        )


class BrowserSessionV2Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "sessions.db"))
        self.evidence = EvidenceStore(os.path.join(self.tmp.name, "evidence"))
        self.root = os.path.join(self.tmp.name, "asset")
        os.makedirs(self.root)
        Path(self.root, "app.py").write_text("print('x')\n", encoding="utf-8")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _manager(self, runner):
        return SessionManager(self.store, self.evidence, sandbox_runner=runner, browser_driver="/usr/bin/fake-browser")

    def test_browser_event_recorded_live_view_disabled_and_reload_survives(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        first = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/page?token=abc", action="text", actor="agent:t",
        )
        events = self.store.list("browser_events", tenant_id="tenant-a", engagement_id="eng_b")
        self.assertEqual(len(events), 1)
        self.assertFalse(events[0]["live_view"])
        self.assertNotIn("token=abc", json.dumps(events[0]))
        self.assertEqual(events[0]["evidence_id"], first["evidence_id"])
        # A fresh manager instance reads the persisted session and appends to it.
        manager2 = self._manager(runner)
        second = manager2.browser(
            session_id=first["session_id"],
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/page2", action="text", actor="agent:t",
        )
        self.assertEqual(second["cursor"], 2)
        history = manager2.history(first["session_id"], tenant_id="tenant-a", engagement_id="eng_b")
        self.assertEqual(len(history["chunks"]), 2)
        self.assertEqual(history["chunks"][0]["stdout"], "hello")

    def test_history_is_tenant_and_engagement_scoped(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        result = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/", action="text",
        )
        with self.assertRaises(ToolError) as ctx:
            manager.history(result["session_id"], tenant_id="tenant-b", engagement_id="eng_b")
        self.assertEqual(ctx.exception.code, "SESSION_INVALID")
        with self.assertRaises(ToolError) as ctx2:
            manager.history(result["session_id"], tenant_id="tenant-a", engagement_id="eng_other")
        self.assertEqual(ctx2.exception.code, "SESSION_INVALID")

    def test_missing_driver_still_fails_closed(self):
        manager = SessionManager(self.store, self.evidence)
        with mock.patch.dict("os.environ", {"BROWSER_DRIVER": ""}, clear=False):
            with self.assertRaises(ToolError) as ctx:
                manager.browser(
                    engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
                    url="http://127.0.0.1:8080/", action="text",
                )
        self.assertEqual(ctx.exception.code, "BROWSER_UNAVAILABLE")

    def test_browser_container_manifest_exists_and_disables_live_view(self):
        dockerfile = REPO_ROOT / "deploy" / "docker" / "browser" / "Dockerfile"
        driver = DRIVER_PATH
        self.assertTrue(dockerfile.is_file())
        self.assertTrue(driver.is_file())
        docker_text = dockerfile.read_text(encoding="utf-8")
        self.assertIn("AEGIS_BROWSER_ALLOW_LIVE_VIEW=0", docker_text)
        self.assertIn("USER aegis", docker_text)
        self.assertIn("RUN pip install --no-cache-dir playwright==1.49.0", docker_text)
        driver_text = driver.read_text(encoding="utf-8")
        self.assertIn("screenshot_base64", driver_text)
        self.assertIn("headless=not live_view", driver_text)
        self.assertNotIn("--no-sandbox", driver_text)
        # Docker build/run is not verified in this environment.
        self.assertNotIn("EXPOSE 5900", docker_text)

    def test_new_dockerfiles_build_from_repo_root_context(self):
        for relative in ("deploy/docker/browser/Dockerfile", "deploy/docker/proxy/Dockerfile"):
            dockerfile = REPO_ROOT / relative
            self.assertTrue(dockerfile.is_file(), relative)
            sources = _copy_sources(dockerfile)
            self.assertTrue(sources, relative)
            for source in sources:
                self.assertTrue((REPO_ROOT / source).exists(), f"{relative}: missing COPY source {source}")

    def test_browser_session_document_redacts_query_string(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        result = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/page?token=supersecretquery", action="text", actor="agent:t",
        )
        raw_doc = self.store.get("sessions", result["session_id"])
        self.assertIsInstance(raw_doc, dict)
        serialized = json.dumps(raw_doc)
        self.assertNotIn("supersecretquery", serialized)
        self.assertEqual(raw_doc["last_url"], "http://127.0.0.1:8080/page")
        self.assertTrue(raw_doc["last_url_query_sha256"])
        self.assertEqual(result["url"], "http://127.0.0.1:8080/page")
        self.assertNotIn("supersecretquery", json.dumps(result))

    def test_browser_driver_derives_allowed_origin_from_initial_url(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/start", action="text", actor="agent:t",
        )
        argv = runner.calls[0][0]
        self.assertEqual(argv, ["/usr/bin/fake-browser", "text", "http://127.0.0.1:8080/start"])
        driver = _load_driver()
        action, url, origins = driver.parse_args(["browser_driver.py"] + argv[1:])
        self.assertEqual(action, "text")
        self.assertEqual(url, "http://127.0.0.1:8080/start")
        self.assertEqual(origins, ["http://127.0.0.1:8080"])

    def test_browser_driver_error_blocks_redirect_and_fails_closed(self):
        runner = _FakeRunner(json.dumps({"error": "BROWSER_REDIRECT_BLOCKED"}), exit_code=4)
        manager = self._manager(runner)
        with self.assertRaises(ToolError) as ctx:
            manager.browser(
                engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
                url="http://127.0.0.1:8080/start", action="text", actor="agent:t",
            )
        self.assertEqual(ctx.exception.code, "BROWSER_REDIRECT_BLOCKED")
        self.assertEqual(self.store.list("sessions", tenant_id="tenant-a", engagement_id="eng_b"), [])
        self.assertEqual(self.store.list("browser_events", tenant_id="tenant-a", engagement_id="eng_b"), [])

    def test_driver_refuses_cross_origin_redirect_to_other_loopback_port(self):
        driver = _load_driver()
        action, url, origins = driver.parse_args([
            "browser_driver.py", "text", "http://127.0.0.1:8080/start",
            "--allow-origin", "http://127.0.0.1:8080",
        ])
        self.assertEqual(action, "text")
        self.assertEqual(origins, ["http://127.0.0.1:8080"])
        allowed, target = driver.validate_redirect(
            "http://127.0.0.1:8080/start", "http://127.0.0.1:9999/other", origins,
        )
        self.assertFalse(allowed)
        self.assertEqual(target, "http://127.0.0.1:9999/other")
        allowed_ok, target_ok = driver.validate_redirect(
            "http://127.0.0.1:8080/start", "/ok", origins,
        )
        self.assertTrue(allowed_ok)
        self.assertEqual(target_ok, "http://127.0.0.1:8080/ok")
        self.assertFalse(driver.origin_allowed("http://127.0.0.1:9999/other", origins))
        self.assertFalse(driver.origin_allowed("https://127.0.0.1:8080/", origins))

    def test_driver_missing_playwright_fails_closed(self):
        driver = _load_driver()
        with mock.patch.dict(sys.modules, {"playwright": None, "playwright.sync_api": None}):
            code = driver.main(["browser_driver.py", "text", "http://127.0.0.1:8080/", "--allow-origin", "http://127.0.0.1:8080"])
        self.assertEqual(code, 3)
        self.assertEqual(driver.main(["browser_driver.py", "bogus", "http://127.0.0.1:8080/"]), 2)

    def test_auth_handoff_stores_only_digests_and_token_is_single_use(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        first = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/start", action="text", actor="agent:t",
        )
        sid = first["session_id"]
        handoff = manager.handoff_auth(
            sid, tenant_id="tenant-a", engagement_id="eng_b",
            cookies={"sid": "super-secret-cookie-value"},
            headers={"Authorization": "Bearer super-secret-token"},
            actor="agent:t",
        )
        token = handoff["handoff_token"]
        self.assertTrue(token)
        self.assertFalse(handoff["raw_values_stored"])
        self.assertEqual(handoff["cookie_names"], ["sid"])
        self.assertEqual(handoff["header_names"], ["Authorization"])
        raw_doc = self.store.get("sessions", sid)
        serialized = json.dumps(raw_doc)
        self.assertNotIn("super-secret-cookie-value", serialized)
        self.assertNotIn("super-secret-token", serialized)
        self.assertNotIn(token, serialized)
        with self.assertRaises(ToolError) as ctx_bad:
            manager.browser(
                session_id=sid, engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, url="http://127.0.0.1:8080/start", action="text",
                handoff_token="wrong-token",
            )
        self.assertEqual(ctx_bad.exception.code, "BROWSER_HANDOFF_INVALID")
        second = manager.browser(
            session_id=sid, engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x",
            source_root=self.root, url="http://127.0.0.1:8080/start", action="text",
            handoff_token=token,
        )
        self.assertEqual(second["cursor"], 2)
        with self.assertRaises(ToolError) as ctx_reuse:
            manager.browser(
                session_id=sid, engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, url="http://127.0.0.1:8080/start", action="text",
                handoff_token=token,
            )
        self.assertEqual(ctx_reuse.exception.code, "BROWSER_HANDOFF_INVALID")
        history = manager.history(sid, tenant_id="tenant-a", engagement_id="eng_b")
        self.assertTrue(history["auth_handoff"]["used"])
        self.assertNotIn(token, json.dumps(history))

    def test_auth_handoff_is_context_scoped_and_expires(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        first = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/start", action="text",
        )
        sid = first["session_id"]
        with self.assertRaises(ToolError) as ctx:
            manager.handoff_auth(sid, tenant_id="tenant-b", engagement_id="eng_b")
        self.assertEqual(ctx.exception.code, "SESSION_INVALID")
        handoff = manager.handoff_auth(sid, tenant_id="tenant-a", engagement_id="eng_b", ttl_seconds=1)
        doc = self.store.get("sessions", sid)
        doc["auth_handoff"]["expires_at"] = "2000-01-01T00:00:00+00:00"
        manager._put_doc(doc)
        with self.assertRaises(ToolError) as ctx_exp:
            manager.browser(
                session_id=sid, engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, url="http://127.0.0.1:8080/start", action="text",
                handoff_token=handoff["handoff_token"],
            )
        self.assertEqual(ctx_exp.exception.code, "BROWSER_HANDOFF_INVALID")

    def test_operator_takeover_and_handback_are_recorded_scoped(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        first = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/start", action="text",
        )
        sid = first["session_id"]
        take = manager.takeover(sid, operator="analyst-1", tenant_id="tenant-a", engagement_id="eng_b")
        self.assertEqual(take["control_state"], "OPERATOR")
        back = manager.handback(sid, operator="analyst-1", tenant_id="tenant-a", engagement_id="eng_b")
        self.assertEqual(back["control_state"], "AGENT")
        events = self.store.list("browser_events", tenant_id="tenant-a", engagement_id="eng_b")
        actions = [e["action"] for e in events]
        self.assertIn("takeover", actions)
        self.assertIn("handback", actions)
        with self.assertRaises(ToolError) as ctx_scope:
            manager.takeover(sid, operator="analyst-1", tenant_id="tenant-b", engagement_id="eng_b")
        self.assertEqual(ctx_scope.exception.code, "SESSION_INVALID")
        with self.assertRaises(ToolError) as ctx_op:
            manager.takeover(sid, operator="", tenant_id="tenant-a", engagement_id="eng_b")
        self.assertEqual(ctx_op.exception.code, "MALFORMED_ACTION")

    def test_operator_takeover_blocks_agent_browser_actions_until_handback(self):
        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        first = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/start", action="text",
        )
        sid = first["session_id"]
        manager.takeover(sid, operator="analyst-1", tenant_id="tenant-a", engagement_id="eng_b")
        with self.assertRaises(ToolError) as ctx:
            manager.browser(
                session_id=sid, engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, url="http://127.0.0.1:8080/start", action="text",
            )
        self.assertEqual(ctx.exception.code, "BROWSER_OPERATOR_CONTROL")
        manager.handback(sid, operator="analyst-1", tenant_id="tenant-a", engagement_id="eng_b")
        second = manager.browser(
            session_id=sid, engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x",
            source_root=self.root, url="http://127.0.0.1:8080/start", action="text",
        )
        self.assertEqual(second["cursor"], 2)

    def test_operator_control_audit_write_failure_is_not_swallowed(self):
        class FaultyEventStore:
            def __init__(self, inner):
                self.inner = inner

            def get(self, collection, doc_id):
                return self.inner.get(collection, doc_id)

            def list(self, collection, **kwargs):
                return self.inner.list(collection, **kwargs)

            def put(self, collection, doc_id, doc, **kwargs):
                if collection == "browser_events":
                    raise RuntimeError("disk full")
                return self.inner.put(collection, doc_id, doc, **kwargs)

        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        first = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/start", action="text",
        )
        sid = first["session_id"]
        faulty = SessionManager(FaultyEventStore(self.store), self.evidence, sandbox_runner=runner)
        with self.assertRaises(ToolError) as ctx:
            faulty.takeover(sid, operator="analyst-1", tenant_id="tenant-a", engagement_id="eng_b")
        self.assertEqual(ctx.exception.code, "AUDIT_WRITE_FAILED")
        doc = self.store.get("sessions", sid)
        self.assertNotIn("operator_control", doc)

    def test_browser_action_audit_write_failure_is_not_swallowed(self):
        class FaultyEventStore:
            def __init__(self, inner):
                self.inner = inner

            def get(self, collection, doc_id):
                return self.inner.get(collection, doc_id)

            def list(self, collection, **kwargs):
                return self.inner.list(collection, **kwargs)

            def put(self, collection, doc_id, doc, **kwargs):
                if collection == "browser_events":
                    raise RuntimeError("disk full")
                return self.inner.put(collection, doc_id, doc, **kwargs)

        runner = _FakeRunner(json.dumps({"text": "hello"}))
        manager = self._manager(runner)
        first = manager.browser(
            engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x", source_root=self.root,
            url="http://127.0.0.1:8080/start", action="text",
        )
        sid = first["session_id"]
        faulty = SessionManager(
            FaultyEventStore(self.store), self.evidence, sandbox_runner=runner,
            browser_driver="/usr/bin/fake-browser",
        )
        with self.assertRaises(ToolError) as ctx:
            faulty.browser(
                session_id=sid, engagement_id="eng_b", tenant_id="tenant-a", asset="repo:x",
                source_root=self.root, url="http://127.0.0.1:8080/start", action="text",
            )
        self.assertEqual(ctx.exception.code, "AUDIT_WRITE_FAILED")
        events = self.store.list("browser_events", engagement_id="eng_b")
        self.assertEqual(len(events), 1)


if __name__ == "__main__":
    unittest.main()
