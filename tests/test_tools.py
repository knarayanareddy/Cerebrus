"""Tests for tool registry, static rules, path containment, and http.observe."""
from __future__ import annotations

import os
import stat
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.models import RoE
from aegis.redaction import redact_text
from aegis.scope import ScopeMatcher
from aegis.tools import (
    ToolContext,
    ToolError,
    default_registry,
    scan_text,
)

SECRET = "sk-lab-not-a-real-key-0123456789"


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_roe(include: list[str], exclude: list[str] | None = None) -> RoE:
    now = datetime.now(timezone.utc)
    return RoE(
        engagement_id="eng_test",
        tenant_id="default",
        assets_include=list(include),
        assets_exclude=list(exclude or []),
        starts_at=iso(now - timedelta(minutes=5)),
        ends_at=iso(now + timedelta(hours=2)),
        maximum_risk="R1",
        allowed_tools=["source.list", "source.read", "code.scan", "http.observe"],
    )


class _Workdir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "lab"
        self.root.mkdir()
        self.evidence = EvidenceStore(Path(self.tmp.name) / "evidence")
        self.registry = default_registry()

    def context(self, include=None, exclude=None, asset_roots=None, resolver=None, roe=None):
        roe = roe or make_roe(include or ["repo:local/lab"], exclude or [])
        scope = ScopeMatcher(roe.assets_include, roe.assets_exclude)
        egress = EgressGuard(scope, resolver=resolver)
        return ToolContext(
            roe=roe,
            engagement_id=roe.engagement_id,
            asset_roots=asset_roots if asset_roots is not None else {"repo:local/lab": str(self.root)},
            evidence_store=self.evidence,
            egress=egress,
        )


class SourceToolTests(_Workdir):
    def test_source_list_filters_dirs_symlinks_and_big_files(self):
        (self.root / "a.py").write_text("print('a')")
        (self.root / "sub").mkdir()
        (self.root / "sub" / "b.py").write_text("print('b')")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "config").write_text("x")
        (self.root / "node_modules").mkdir()
        (self.root / "node_modules" / "pkg.js").write_text("x")
        (self.root / "my_node_modules").mkdir()
        (self.root / "my_node_modules" / "ok.py").write_text("x")
        (self.root / "big.bin").write_bytes(b"0" * 1_100_000)
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("outside")
        os.symlink(outside, self.root / "linked_dir")
        os.symlink(outside / "secret.txt", self.root / "linked_file.txt")
        ctx = self.context()
        out = self.registry.execute("source.list", ctx, {"asset": "repo:local/lab"})
        self.assertEqual(out["files"], ["a.py", "my_node_modules/ok.py", "sub/b.py"])
        self.assertFalse(out["truncated"])

    def test_source_read_and_truncation(self):
        (self.root / "app.py").write_text("x = 1\n" * 100)
        ctx = self.context()
        out = self.registry.execute("source.read", ctx, {"asset": "repo:local/lab", "path": "app.py", "max_bytes": 10})
        self.assertEqual(out["bytes"], 10)
        self.assertTrue(out["truncated"])
        with self.assertRaises(ToolError) as err:
            self.registry.execute("source.read", ctx, {"asset": "repo:local/lab", "path": "app.py", "max_bytes": 10_000_000})
        self.assertEqual(err.exception.code, "MALFORMED_ACTION")

    def test_path_escape_is_rejected(self):
        outside = Path(self.tmp.name) / "secret.txt"
        outside.write_text("top secret")
        (self.root / "link.py").symlink_to(outside)
        ctx = self.context()
        for bad in ("../secret.txt", "/etc/passwd", "a/../../b", "a\\b", "C:\\x", "sub/../../../secret.txt", ""):
            with self.assertRaises(ToolError) as err:
                self.registry.execute("source.read", ctx, {"asset": "repo:local/lab", "path": bad})
            self.assertIn(err.exception.code, ("MALFORMED_PATH", "MALFORMED_ACTION"), bad)
        with self.assertRaises(ToolError) as err:
            self.registry.execute("source.read", ctx, {"asset": "repo:local/lab", "path": "link.py"})
        self.assertEqual(err.exception.code, "MALFORMED_PATH")
        with self.assertRaises(ToolError) as err:
            self.registry.execute("source.read", ctx, {"asset": "repo:local/lab", "path": "missing.py"})
        self.assertEqual(err.exception.code, "FILE_NOT_FOUND")

    def test_unknown_parameters_and_unknown_asset(self):
        (self.root / "app.py").write_text("x = 1")
        ctx = self.context()
        with self.assertRaises(ToolError) as err:
            self.registry.execute("source.read", ctx, {"asset": "repo:local/lab", "path": "app.py", "extra": True})
        self.assertEqual(err.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as err:
            self.registry.execute("source.list", ctx, {"asset": "repo:local/lab", "depth": 3})
        self.assertEqual(err.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as err:
            self.registry.execute("source.list", ctx, {"asset": "repo:other/x"})
        self.assertEqual(err.exception.code, "ASSET_ROOT_UNKNOWN")


class StaticRuleTests(_Workdir):
    POSITIVE = {
        "AEGIS-CMD-001": "def f(x):\n    return eval(x)\n",
        "AEGIS-SQL-001": "cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n",
        "AEGIS-SECRET-001": f'API_KEY = "{SECRET}"\n',
        "AEGIS-DEBUG-001": "app.run(debug=True)\n",
        "AEGIS-SHELL-001": "subprocess.run(cmd, shell=True)\n",
        "AEGIS-PATH-001": 'open(os.path.join(BASE, request.args.get("f")))\n',
        "AEGIS-XSS-001": '<div>{{ q|safe }}</div>\n',
        "AEGIS-TLS-001": "requests.get(url, verify=False)\n",
        "AEGIS-PICKLE-001": "data = pickle.loads(blob)\n",
    }
    NEGATIVE = {
        "AEGIS-CMD-001": "def f(x):\n    return int(x)\n",
        "AEGIS-SQL-001": 'cursor.execute("SELECT * FROM users WHERE name = %s", (name,))\n',
        "AEGIS-SECRET-001": 'password = os.environ["APP_PASSWORD"]\n',
        "AEGIS-DEBUG-001": "app.run(debug=False)\n",
        "AEGIS-SHELL-001": 'subprocess.run(["ls", "-la"])\n',
        "AEGIS-PATH-001": 'open(os.path.join(BASE, "fixed.txt"))\n',
        "AEGIS-XSS-001": "<div>{{ q }}</div>\n",
        "AEGIS-TLS-001": "requests.get(url, verify=True)\n",
        "AEGIS-PICKLE-001": "data = yaml.load(blob, Loader=yaml.SafeLoader)\n",
    }

    def test_each_rule_true_positive_and_clean_negative(self):
        for rule_id, text in self.POSITIVE.items():
            hits = scan_text(text)
            self.assertIn(rule_id, [h["rule_id"] for h in hits], f"positive fixture missed {rule_id}")
        for rule_id, text in self.NEGATIVE.items():
            hits = [h for h in scan_text(text) if h["rule_id"] == rule_id]
            self.assertEqual(hits, [], f"negative fixture hit {rule_id}")

    def test_xss_rule_ignores_definitions_imports_comments_and_literal_only_calls(self):
        negatives = [
            "def render_template_string(template, **values):\n",
            "class render_template_string: pass\n",
            "from flask import render_template_string\n",
            "import render_template_string\n",
            "# render_template_string(user_input)\n",
            "// document.write(input_value)\n",
            'return render_template_string("static literal")\n',
            'document.write("hello")\n',
            "el.innerHTML = 'fixed text';\n",
        ]
        for text in negatives:
            hits = [h for h in scan_text(text) if h["rule_id"] == "AEGIS-XSS-001"]
            self.assertEqual(hits, [], f"negative fixture hit AEGIS-XSS-001: {text!r}")

        positives = [
            "return render_template_string(TEMPLATE, q=q)\n",
            'el.innerHTML = "<b>" + userInput + "</b>";\n',
            "document.write(input_value)\n",
            "<div>{{ q|safe }}</div>\n",
        ]
        for text in positives:
            hits = [h for h in scan_text(text) if h["rule_id"] == "AEGIS-XSS-001"]
            self.assertTrue(hits, f"positive fixture missed AEGIS-XSS-001: {text!r}")

    def test_hit_shape_occurrence_and_secret_redaction(self):
        source = f'API_KEY = "{SECRET}"\nreturn eval(x)\nreturn eval(x)\n'
        hits = scan_text(source)
        cmd = [h for h in hits if h["rule_id"] == "AEGIS-CMD-001"]
        self.assertEqual([h["occurrence"] for h in cmd], [0, 1])
        self.assertEqual(cmd[0]["sink_fingerprint"], cmd[1]["sink_fingerprint"])
        self.assertEqual([h["line"] for h in cmd], [2, 3])
        secret = [h for h in hits if h["rule_id"] == "AEGIS-SECRET-001"][0]
        self.assertNotIn(SECRET, secret["snippet"])
        self.assertIn("[REDACTED]", secret["snippet"])
        self.assertEqual(secret["proof_level"], "OBSERVED")
        self.assertEqual(secret["sink_fingerprint"], "api_key=[secret]")
        for hit in hits:
            self.assertTrue(all(k in hit for k in ("rule_id", "title", "severity", "vulnerability_class", "line", "snippet", "occurrence", "description", "remediation")))

    def test_code_scan_tool_and_binary_skip(self):
        (self.root / "app.py").write_text(self.POSITIVE["AEGIS-CMD-001"])
        (self.root / "blob.bin").write_bytes(b"\x00\x01eval(x)")
        ctx = self.context()
        out = self.registry.execute("code.scan", ctx, {"asset": "repo:local/lab", "path": "app.py"})
        self.assertEqual(
            [h["rule_id"] for h in out["findings"]],
            ["AEGIS-CMD-001", "AEGIS-AST-EVAL-001"],
        )
        self.assertEqual(out["ruleset_version"], "1.1")
        binary = self.registry.execute("code.scan", ctx, {"asset": "repo:local/lab", "path": "blob.bin"})
        self.assertEqual(binary["findings"], [])
        self.assertTrue(binary["binary"])


class _Server:
    """Tiny loopback server with route table and request counters."""

    def __init__(self, routes: dict):
        self.routes = routes  # path -> callable(handler) or tuple(status, headers, body)
        self.hits: list[str] = []

    def start(self):
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                server_self.hits.append(self.path)
                route = server_self.routes.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"not found")
                    return
                if callable(route):
                    route(self)
                    return
                status, headers, body = route
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_HEAD(self):
                self.do_GET()

            def do_POST(self):
                server_self.hits.append("POST " + self.path)
                self.send_response(405)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"


class HttpObserveTests(_Workdir):
    def setUp(self):
        super().setUp()
        cookie_headers = [
            ("Content-Type", "text/html"),
            ("Server", "lab-server/1.0"),
            ("Set-Cookie", "session=SUPERSECRETCOOKIE; HttpOnly; Path=/"),
            ("X-Powered-By", "TestLang"),
        ]

        def big(handler):
            body = b"A" * 2000
            handler.send_response(200)
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        self.server = _Server(
            {
                "/": (200, dict(cookie_headers), b"<html>hello token=abcdef1234567890</html>"),
                "/redir": (302, {"Location": "/"}, b""),
                "/evil": (302, {"Location": "http://169.254.169.254/latest/meta-data/"}, b""),
                "/file": (302, {"Location": "file:///etc/passwd"}, b""),
                "/loop": (302, {"Location": "/loop"}, b""),
                "/excluded": (302, {"Location": "http://excluded.test/"}, b""),
                "/big": big,
            }
        )
        self.server.start()
        self.addCleanup(self.server.stop)

    def ctx(self, include=None, exclude=None, resolver=None):
        roe = make_roe(include or ["127.0.0.1"], exclude or [])
        return self.context(roe=roe, resolver=resolver)

    def test_observe_loopback_redacts_cookie_and_body(self):
        ctx = self.ctx()
        out = self.registry.execute("http.observe", ctx, {"url": self.server.url("/")})
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["resolved_ip"], "127.0.0.1")
        self.assertIn("[REDACTED]", out["headers"]["set-cookie"])
        self.assertNotIn("SUPERSECRETCOOKIE", out["headers"]["set-cookie"])
        self.assertIn("HttpOnly", out["headers"]["set-cookie"])
        self.assertEqual(out["headers"]["x-powered-by"], "TestLang")
        self.assertNotIn("abcdef1234567890", out["body_text"])
        self.assertEqual(out["final_url"], self.server.url("/"))

    def test_scope_denial_sends_zero_requests(self):
        ctx = self.ctx(include=["example.test"])
        before = len(self.server.hits)
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/")})
        self.assertEqual(err.exception.code, "OUT_OF_SCOPE")
        self.assertEqual(len(self.server.hits), before)

    def test_redirect_to_metadata_ip_is_blocked(self):
        ctx = self.ctx()
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/evil")})
        self.assertEqual(err.exception.code, "PROHIBITED_TARGET")
        self.assertIn("/evil", self.server.hits)

    def test_redirect_to_file_scheme_is_blocked(self):
        ctx = self.ctx()
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/file")})
        self.assertEqual(err.exception.code, "MALFORMED_TARGET")

    def test_redirect_to_excluded_host_is_blocked(self):
        def resolver(host, port):
            return ["10.0.0.9"] if host == "excluded.test" else ["127.0.0.1"]

        ctx = self.ctx(include=["127.0.0.1", "*.test"], exclude=["excluded.test"], resolver=resolver)
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/excluded")})
        self.assertEqual(err.exception.code, "ASSET_EXCLUDED")

    def test_redirect_loop_limit(self):
        ctx = self.ctx()
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/loop")})
        self.assertEqual(err.exception.code, "TOO_MANY_REDIRECTS")
        self.assertEqual(self.server.hits.count("/loop"), 4)

    def test_relative_redirect_is_followed_and_recorded(self):
        ctx = self.ctx()
        out = self.registry.execute("http.observe", ctx, {"url": self.server.url("/redir")})
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["final_url"], self.server.url("/"))
        self.assertEqual(out["redirects"], [self.server.url("/")])
        self.assertEqual(out["url"], self.server.url("/redir"))

    def _recording_ctx(self, include, exclude=None):
        base = self.ctx(include=include, exclude=exclude)
        guard = base.egress
        calls = []

        class RecordingEgress:
            def check_url(self, url, method=None):
                calls.append(("url", url, method))
                return guard.check_url(url, method=method)

            def check_redirect(self, from_url, to_url, method=None):
                calls.append(("redirect", from_url, to_url, method))
                return guard.check_redirect(from_url, to_url, method=method)

        base.egress = RecordingEgress()
        return base, calls

    def test_connection_time_method_scope_matches_handler_method(self):
        url = self.server.url("/")
        base = f"http://127.0.0.1:{self.server.port}"
        ctx, calls = self._recording_ctx([base, "method:HEAD"])
        before = len(self.server.hits)
        head = self.registry.execute("http.observe", ctx, {"url": url, "method": "HEAD"})
        self.assertEqual(head["status"], 200)
        self.assertEqual(head["body_text"], "")
        self.assertEqual(calls[0], ("url", url, "HEAD"))
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": url, "method": "GET"})
        self.assertEqual(err.exception.code, "METHOD_NOT_ALLOWED")
        self.assertEqual(len(self.server.hits), before + 1)

        ctx_get, calls_get = self._recording_ctx([base, "method:GET"])
        get = self.registry.execute("http.observe", ctx_get, {"url": url})
        self.assertEqual(get["status"], 200)
        self.assertEqual(calls_get[0], ("url", url, "GET"))
        with self.assertRaises(ToolError) as err2:
            self.registry.execute("http.observe", ctx_get, {"url": url, "method": "HEAD"})
        self.assertEqual(err2.exception.code, "METHOD_NOT_ALLOWED")

        # Redirect checks carry the same effective method as the request.
        ctx_redir, calls_redir = self._recording_ctx([base, "method:GET"])
        redir = self.registry.execute("http.observe", ctx_redir, {"url": self.server.url("/redir")})
        self.assertEqual(redir["status"], 200)
        self.assertEqual(calls_redir[0], ("url", self.server.url("/redir"), "GET"))
        self.assertEqual(calls_redir[1][0], "redirect")
        self.assertEqual(calls_redir[1][3], "GET")

    def test_max_bytes_truncation_and_method_rules(self):
        ctx = self.ctx()
        out = self.registry.execute("http.observe", ctx, {"url": self.server.url("/big"), "max_bytes": 100})
        self.assertTrue(out["truncated"])
        self.assertLessEqual(len(out["body_text"]), 100)
        head = self.registry.execute("http.observe", ctx, {"url": self.server.url("/"), "method": "HEAD"})
        self.assertEqual(head["status"], 200)
        self.assertEqual(head["body_text"], "")
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/"), "method": "POST"})
        self.assertEqual(err.exception.code, "METHOD_NOT_ALLOWED")
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/"), "max_bytes": 999999})
        self.assertEqual(err.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": self.server.url("/"), "headers": {"X": "y"}})
        self.assertEqual(err.exception.code, "MALFORMED_ACTION")
        self.assertNotIn("POST /", self.server.hits)

    def test_dns_with_forbidden_or_excluded_answer_is_denied(self):
        def resolver(host, port):
            return ["127.0.0.1", "169.254.169.254"] if host == "mixed.test" else ["127.0.0.1"]

        ctx = self.ctx(include=["127.0.0.1", "mixed.test"], resolver=resolver)
        with self.assertRaises(ToolError) as err:
            self.registry.execute("http.observe", ctx, {"url": f"http://mixed.test:{self.server.port}/"})
        self.assertEqual(err.exception.code, "PROHIBITED_TARGET")

    def test_redact_text_removes_set_cookie_values(self):
        text, changed = redact_text("Set-Cookie: session=SECRETVALUE; HttpOnly")
        self.assertTrue(changed)
        self.assertNotIn("SECRETVALUE", text)


if __name__ == "__main__":
    unittest.main()
