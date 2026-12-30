import http.client
import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.proxy import ProxyError, RecordingProxy
from aegis.scope import ScopeMatcher
from aegis.store import Store

REPO_ROOT = Path(__file__).resolve().parent.parent
PROXY_ENTRY_PATH = REPO_ROOT / "deploy" / "docker" / "proxy" / "proxy_entry.py"
# Loading the deploy script must not write __pycache__ into deploy/.
sys.dont_write_bytecode = True


def _load_proxy_entry():
    spec = importlib.util.spec_from_file_location("aegis_proxy_entry_test", PROXY_ENTRY_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class _TargetHandler(BaseHTTPRequestHandler):
    hits: list = []

    def log_message(self, fmt, *args):
        return

    def _send(self, status, body, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/redir":
            self._send(302, b"redirect", {"Location": "http://out-of-scope.invalid/x"})
            return
        if parsed.path == "/redir-ok":
            self._send(302, b"redirect", {"Location": "/ok"})
            return
        body = json.dumps({"path": parsed.path, "q": parse_qs(parsed.query)}).encode()
        self._send(200, body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        self._send(200, b"echo:" + body)

    do_HEAD = do_GET


class RecordingProxyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "proxy.db"))
        self.evidence = EvidenceStore(os.path.join(self.tmp.name, "evidence"))
        self.target = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        self.target.daemon_threads = True
        self.target_thread = threading.Thread(target=self.target.serve_forever, daemon=True)
        self.target_thread.start()
        self.target_port = self.target.server_address[1]
        self.guard = EgressGuard(
            ScopeMatcher(["127.0.0.1", f"127.0.0.1:{self.target_port}"], []),
            resolver=lambda host, port: ["127.0.0.1"],
        )
        self.proxy = RecordingProxy(
            self.guard,
            engagement_id="eng_proxy",
            tenant_id="tenant-a",
            store=self.store,
            evidence_store=self.evidence,
            max_request_bytes=1024,
            max_response_bytes=4096,
        ).start()

    def tearDown(self):
        self.proxy.stop()
        self.target.shutdown()
        self.target.server_close()
        self.store.close()
        self.tmp.cleanup()

    def _request(self, method, target, body=None, headers=None):
        conn = http.client.HTTPConnection(self.proxy.host, self.proxy.port, timeout=5)
        try:
            conn.request(method, target, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, dict(resp.getheaders()), data
        finally:
            conn.close()

    def _receipts(self):
        return self.store.list("proxy_receipts", tenant_id="tenant-a", engagement_id="eng_proxy")

    def test_allowed_get_returns_response_and_records_redacted_receipt(self):
        url = f"http://127.0.0.1:{self.target_port}/hello?token=supersecretquery"
        status, _headers, body = self._request("GET", url, headers={"Authorization": "Bearer topsecret123"})
        self.assertEqual(status, 200)
        self.assertIn(b'"path": "/hello"', body)
        receipts = self._receipts()
        self.assertEqual(len(receipts), 1)
        receipt = receipts[0]
        self.assertFalse(receipt["blocked"])
        self.assertTrue(receipt["redacted"])
        self.assertEqual(receipt["method"], "GET")
        self.assertEqual(receipt["host"], "127.0.0.1")
        self.assertEqual(receipt["path"], "/hello")
        self.assertEqual(receipt["request_headers"].get("authorization"), "[REDACTED]")
        self.assertNotIn("topsecret123", json.dumps(receipt))
        self.assertNotIn("supersecretquery", json.dumps(receipt))
        self.assertTrue(receipt["evidence_id"])
        self.assertEqual(receipt["query_sha256"] != "", True)
        stored = self.store.get("evidence", receipt["evidence_id"])
        self.assertIsInstance(stored, dict)
        self.assertEqual(stored["kind"], "proxy_receipt")

    def test_out_of_scope_host_is_blocked_and_recorded(self):
        status, _headers, body = self._request("GET", "http://example.com/secret")
        self.assertEqual(status, 403)
        self.assertIn(b"blocked", body)
        receipts = self._receipts()
        self.assertEqual(len(receipts), 1)
        self.assertTrue(receipts[0]["blocked"])
        self.assertEqual(receipts[0]["reason_code"], "OUT_OF_SCOPE")

    def test_redirect_to_out_of_scope_target_is_blocked(self):
        url = f"http://127.0.0.1:{self.target_port}/redir"
        status, _headers, body = self._request("GET", url)
        self.assertEqual(status, 502)
        self.assertIn(b"blocked", body)
        receipts = self._receipts()
        self.assertEqual(receipts[-1]["reason_code"], "OUT_OF_SCOPE")
        self.assertTrue(receipts[-1]["blocked"])

    def test_in_scope_relative_redirect_is_forwarded(self):
        url = f"http://127.0.0.1:{self.target_port}/redir-ok"
        status, headers, _body = self._request("GET", url)
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("Location"), "/ok")

    def test_post_body_is_forwarded_and_hashed(self):
        url = f"http://127.0.0.1:{self.target_port}/submit"
        status, _headers, body = self._request("POST", url, body=b"hello=world")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"echo:hello=world")
        receipt = self._receipts()[-1]
        self.assertEqual(receipt["request_body_bytes"], len(b"hello=world"))
        self.assertEqual(len(receipt["request_body_sha256"]), 64)

    def test_connect_tunnel_is_refused(self):
        status, _headers, body = self._request("CONNECT", "example.com:443")
        self.assertEqual(status, 405)
        self.assertIn(b"PROXY_CONNECT_UNSUPPORTED", body)
        self.assertEqual(self._receipts()[-1]["reason_code"], "PROXY_CONNECT_UNSUPPORTED")

    def test_oversized_request_body_is_rejected(self):
        url = f"http://127.0.0.1:{self.target_port}/submit"
        conn = http.client.HTTPConnection(self.proxy.host, self.proxy.port, timeout=5)
        try:
            conn.putrequest("POST", url)
            conn.putheader("Content-Length", "5000")
            conn.endheaders()
            resp = conn.getresponse()
            data = resp.read()
            status = resp.status
        finally:
            conn.close()
        self.assertEqual(status, 413)
        self.assertIn(b"PROXY_BODY_TOO_LARGE", data)
        self.assertTrue(self._receipts()[-1]["blocked"])

    def test_non_loopback_bind_is_denied(self):
        with self.assertRaises(ProxyError) as ctx:
            RecordingProxy(self.guard, engagement_id="eng", host="0.0.0.0")
        self.assertEqual(ctx.exception.code, "PROXY_BIND_DENIED")

    def test_malformed_target_is_blocked(self):
        status, _headers, _body = self._request("GET", "/relative-without-host")
        self.assertEqual(status, 400)
        self.assertTrue(self._receipts()[-1]["blocked"])

    def test_in_memory_receipt_list_is_bounded_while_store_keeps_all(self):
        proxy = RecordingProxy(
            self.guard,
            engagement_id="eng_proxy",
            tenant_id="tenant-a",
            store=self.store,
            evidence_store=self.evidence,
            max_in_memory_receipts=2,
        ).start()
        try:
            for _ in range(3):
                conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
                try:
                    conn.request("GET", f"http://127.0.0.1:{self.target_port}/bounded")
                    resp = conn.getresponse()
                    resp.read()
                    self.assertEqual(resp.status, 200)
                finally:
                    conn.close()
            self.assertEqual(len(proxy.receipts), 2)
            self.assertEqual(len(self._receipts()), 3)
        finally:
            proxy.stop()

    def test_blocked_receipt_write_failure_is_surfaced(self):
        class _FailingStore:
            def put(self, *args, **kwargs):
                raise RuntimeError("disk full")

        proxy = RecordingProxy(
            self.guard, engagement_id="eng_proxy", tenant_id="tenant-a",
            store=_FailingStore(), evidence_store=None,
        ).start()
        try:
            conn = http.client.HTTPConnection(proxy.host, proxy.port, timeout=5)
            try:
                conn.request("GET", "http://example.com/secret")
                resp = conn.getresponse()
                body = resp.read()
                status = resp.status
            finally:
                conn.close()
        finally:
            proxy.stop()
        self.assertEqual(status, 502)
        payload = json.loads(body.decode("utf-8"))
        self.assertTrue(payload["blocked"])
        self.assertEqual(payload["error"], "RECEIPT_WRITE_FAILED")
        self.assertEqual(payload["reason_code"], "OUT_OF_SCOPE")

    def test_container_entrypoint_requires_persistence_config_and_wires_stores(self):
        entry = _load_proxy_entry()
        with self.assertRaises(ValueError) as ctx:
            entry.build_proxy({})
        self.assertIn("AEGIS_STORE_PATH", str(ctx.exception))
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "AEGIS_PROXY_SCOPE_INCLUDE": "127.0.0.1",
                "AEGIS_STORE_PATH": os.path.join(tmp, "proxy.db"),
                "AEGIS_EVIDENCE_DIR": os.path.join(tmp, "evidence"),
                "AEGIS_TENANT_ID": "tenant-a",
                "AEGIS_ENGAGEMENT_ID": "eng_proxy",
            }
            proxy = entry.build_proxy(env)
            try:
                self.assertIsNotNone(proxy.store)
                self.assertIsNotNone(proxy.evidence_store)
                self.assertEqual(proxy.tenant_id, "tenant-a")
                self.assertEqual(proxy.engagement_id, "eng_proxy")
                self.assertEqual(proxy.host, "127.0.0.1")
            finally:
                proxy.store.close()
            with self.assertRaises(ValueError):
                entry.build_proxy(dict(env, AEGIS_PROXY_PORT="not-a-port"))


if __name__ == "__main__":
    unittest.main()
