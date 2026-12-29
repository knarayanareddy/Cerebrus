"""Tests for the loopback viewer (impl D)."""
from __future__ import annotations

import http.client
import json
import tempfile
import unittest
from pathlib import Path

from aegis.viewer import VIEWER_HEADERS, render_run_html, start_viewer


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


def _request(port: int, path: str, *, host: str | None = None) -> tuple[int, dict, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {}
    if host is not None:
        headers["Host"] = host
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        conn.close()


class ViewerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.tmp.name)
        _write_run_dir(self.run_dir)
        self.handle = start_viewer(self.run_dir, port=0)

    def tearDown(self) -> None:
        self.handle.stop()
        self.tmp.cleanup()

    def test_binds_loopback_only(self) -> None:
        self.assertEqual(self.handle.server.server_address[0], "127.0.0.1")
        self.assertIn("127.0.0.1", self.handle.url)
        self.assertIn("?token=", self.handle.url)

    def test_valid_token_returns_escaped_html_with_security_headers(self) -> None:
        status, headers, body = _request(self.handle.port, f"/?token={self.handle.token}")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-security-policy"), VIEWER_HEADERS["Content-Security-Policy"])
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertNotIn("<script>alert", body)
        self.assertIn("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;", body)
        self.assertIn("run_1", body)
        self.assertNotIn("TOP-SECRET-RAW-CONTENT", body)

    def test_missing_or_wrong_token_is_forbidden(self) -> None:
        status, _headers, _body = _request(self.handle.port, "/")
        self.assertEqual(status, 403)
        status, _headers, _body = _request(self.handle.port, "/?token=wrong")
        self.assertEqual(status, 403)
        status, _headers, _body = _request(self.handle.port, "/?token=" + self.handle.token + "x")
        self.assertEqual(status, 403)

    def test_wrong_host_header_is_forbidden(self) -> None:
        status, _headers, _body = _request(
            self.handle.port, f"/?token={self.handle.token}", host=f"evil.example:{self.handle.port}"
        )
        self.assertEqual(status, 403)
        status, _headers, _body = _request(
            self.handle.port, f"/?token={self.handle.token}", host=f"localhost:{self.handle.port}"
        )
        self.assertEqual(status, 200)

    def test_no_arbitrary_file_access(self) -> None:
        for path in ("/raw-secret.txt?token=" + self.handle.token, "/run-manifest.json?token=" + self.handle.token, "/../raw-secret.txt?token=" + self.handle.token):
            status, _headers, body = _request(self.handle.port, path)
            self.assertEqual(status, 404)
            self.assertNotIn("TOP-SECRET-RAW-CONTENT", body)

    def test_render_escapes_everything(self) -> None:
        html_doc = render_run_html(self.run_dir)
        self.assertNotIn("<script>alert", html_doc)
        self.assertNotIn("TOP-SECRET-RAW-CONTENT", html_doc)

    def test_missing_run_dir_rejected(self) -> None:
        with self.assertRaises(ValueError):
            start_viewer(Path(self.tmp.name) / "nope", port=0)


if __name__ == "__main__":
    unittest.main()
