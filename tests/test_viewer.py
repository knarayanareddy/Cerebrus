"""Tests for the loopback viewer (impl D)."""
from __future__ import annotations

import http.client
import json
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode

from aegis.viewer import VIEWER_HEADERS, render_login_html, render_run_html, start_viewer


def _write_run_dir(root: Path) -> None:
    (root / "run-manifest.json").write_text(
        json.dumps({"run_id": "run_1", "status": "COMPLETED", "exit_code": 2, "counts": {"confirmed": 1}}),
        encoding="utf-8",
    )
    (root / "findings.json").write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "finding_id": "fnd_1",
                        "title": "<script>alert('xss')</script>",
                        "severity": "high",
                        "status": "VALIDATED",
                        "proof_level": "REPRODUCED",
                        "asset": "repo:local/vulnlab",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (root / "report.md").write_text("# Report\n<script>alert('report')</script>\n", encoding="utf-8")
    # A decoy raw evidence file that must never be served.
    (root / "raw-secret.txt").write_text("TOP-SECRET-RAW-CONTENT", encoding="utf-8")


def _request(
    port: int,
    path: str,
    *,
    host: str | None = None,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> tuple[int, dict, list[tuple[str, str]], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    req_headers = dict(headers or {})
    if host is not None:
        req_headers["Host"] = host
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.getheaders(), raw
    finally:
        conn.close()


def _login(port: int, token: str) -> str:
    status, headers, _raw_headers, _body = _request(
        port,
        "/login",
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        body=urlencode({"token": token}),
    )
    if status != 303 or "set-cookie" not in headers:
        raise AssertionError(f"login failed: {status} {headers}")
    return headers["set-cookie"].split(";", 1)[0]


class ViewerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.tmp.name)
        _write_run_dir(self.run_dir)
        self.handle = start_viewer(self.run_dir, port=0)

    def tearDown(self) -> None:
        self.handle.stop()
        self.tmp.cleanup()

    def test_binds_loopback_only_and_url_has_no_token(self) -> None:
        self.assertEqual(self.handle.server.server_address[0], "127.0.0.1")
        self.assertIn("127.0.0.1", self.handle.url)
        self.assertNotIn("?token=", self.handle.url)
        self.assertNotIn(self.handle.token, self.handle.url)
        self.assertNotIn("token=", self.handle.url)

    def test_login_cookie_returns_escaped_html_with_security_headers(self) -> None:
        cookie = _login(self.handle.port, self.handle.token)
        self.assertIn("HttpOnly", _request(
            self.handle.port, "/login", method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode({"token": self.handle.token}),
        )[1]["set-cookie"])
        self.assertIn("SameSite=Strict", _request(
            self.handle.port, "/login", method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=urlencode({"token": self.handle.token}),
        )[1]["set-cookie"])
        status, headers, _raw, body = _request(self.handle.port, "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-security-policy"), VIEWER_HEADERS["Content-Security-Policy"])
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertNotIn("<script>alert", body)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", body)
        self.assertIn("run_1", body)
        self.assertNotIn("TOP-SECRET-RAW-CONTENT", body)

    def test_bearer_header_authenticates_without_url_token(self) -> None:
        status, _headers, _raw, body = _request(
            self.handle.port, "/", headers={"Authorization": f"Bearer {self.handle.token}"}
        )
        self.assertEqual(status, 200)
        self.assertIn("run_1", body)

    def test_missing_or_wrong_token_is_not_authenticated(self) -> None:
        status, _headers, _raw, body = _request(self.handle.port, "/")
        self.assertEqual(status, 200)
        self.assertIn("Access token", body)
        self.assertNotIn("run_1", body)
        # A query-string token is ignored and never authenticates.
        status, _headers, _raw, body = _request(self.handle.port, f"/?token={self.handle.token}")
        self.assertEqual(status, 200)
        self.assertIn("Access token", body)
        self.assertNotIn("run_1", body)
        for bad in ("wrong", self.handle.token + "x"):
            status, _headers, _raw, _body = _request(
                self.handle.port,
                "/login",
                method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=urlencode({"token": bad}),
            )
            self.assertEqual(status, 403)

    def test_wrong_host_header_is_forbidden(self) -> None:
        status, _headers, _raw, _body = _request(
            self.handle.port, "/", host=f"evil.example:{self.handle.port}",
            headers={"Authorization": f"Bearer {self.handle.token}"},
        )
        self.assertEqual(status, 403)
        status, _headers, _raw, _body = _request(
            self.handle.port, "/", host=f"localhost:{self.handle.port}",
            headers={"Authorization": f"Bearer {self.handle.token}"},
        )
        self.assertEqual(status, 200)

    def test_no_arbitrary_file_access(self) -> None:
        cookie = _login(self.handle.port, self.handle.token)
        for path in ("/raw-secret.txt", "/run-manifest.json", "/../raw-secret.txt"):
            status, _headers, _raw, body = _request(self.handle.port, path, headers={"Cookie": cookie})
            self.assertEqual(status, 404)
            self.assertNotIn("TOP-SECRET-RAW-CONTENT", body)

    def test_render_escapes_everything(self) -> None:
        html_doc = render_run_html(self.run_dir)
        self.assertNotIn("<script>alert", html_doc)
        self.assertNotIn("TOP-SECRET-RAW-CONTENT", html_doc)
        login_doc = render_login_html()
        self.assertIn("method=\"post\"", login_doc)
        self.assertNotIn("<script", login_doc)

    def test_missing_run_dir_rejected(self) -> None:
        with self.assertRaises(ValueError):
            start_viewer(Path(self.tmp.name) / "nope", port=0)


if __name__ == "__main__":
    unittest.main()
