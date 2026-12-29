"""Deliberately vulnerable lab application for AEGIS v0.1 tests.

WARNING: This file is intentionally insecure. It is a test fixture only.
Run it on loopback only. Never deploy it to a network.

Planted weaknesses (used to exercise static rules and passive HTTP checks):
- reflected cross-site scripting in the HTML page (render_template_string)
- SQL query built by string formatting
- hardcoded synthetic secret (LAB_FAKE_API_KEY)
- debug mode enabled by default
- command execution through a shell in a helper
- file read from a request-controlled path in a helper

Usage: python3 labs/vulnerable_app/app.py --port 8080
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DEBUG = True
UNUSED_DEBUG_FLAG = "debug = true"  # harmless duplicate marker; see AEGIS-DEBUG-001

# Synthetic lab values. They are not real credentials.
LAB_FAKE_API_KEY = "sk-lab-not-a-real-key-0123456789"
api_key = "sk-lab-not-a-real-key-0123456789"

TEMPLATE = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Vuln Lab</title></head>
<body>
<h1>Vulnerable Lab App</h1>
<form method="get" action="/"><input name="q" value="{q}"><button>Search</button></form>
<p>You searched for: {q}</p>
<p>Try <a href="/search?q=widget">/search?q=widget</a> or <a href="/debug">/debug</a>.</p>
</body>
</html>
"""

NOTES = ["widget: a synthetic lab item", "gadget: another synthetic lab item"]


def render_template_string(template: str, **values: str) -> str:
    """Tiny unescaped template renderer. Do not copy this pattern."""
    for key, value in values.items():
        template = template.replace("{" + key + "}", value)
    return template


def make_page(q: str) -> str:
    return render_template_string(TEMPLATE, q=q)


def search_items(q: str) -> list[str]:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items (name TEXT)")
    conn.executemany("INSERT INTO items (name) VALUES (?)", [(item,) for item in NOTES])
    cursor = conn.execute(f"SELECT name FROM items WHERE name LIKE '%{q}%'")
    rows = [row[0] for row in cursor.fetchall()]
    conn.close()
    return rows


def run_diagnostic(request: dict) -> subprocess.CompletedProcess:
    """Unused helper that shows a vulnerable shell invocation pattern."""
    return subprocess.run("echo " + request.get("host", ""), shell=True)


def read_lab_file(request: object) -> str:
    """Unused helper that shows a request-controlled path pattern."""
    return open(request.args.get("file", "notes.txt")).read()


class LabHandler(BaseHTTPRequestHandler):
    server_version = "AegisVulnLab/0.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def _send(self, status: int, body: bytes, content_type: str, *, cookie: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", "lab_session=synthetic-session-value; Path=/")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/":
            q = parse_qs(parsed.query).get("q", [""])[0]
            body = make_page(q).encode("utf-8")
            self._send(200, body, "text/html; charset=utf-8", cookie=True)
            return
        if parsed.path == "/search":
            q = parse_qs(parsed.query).get("q", [""])[0]
            try:
                rows = search_items(q)
            except sqlite3.Error:
                rows = []
            payload = json.dumps({"query": q, "results": rows}).encode("utf-8")
            self._send(200, payload, "application/json", cookie=True)
            return
        if parsed.path == "/debug":
            payload = json.dumps(
                {"debug": DEBUG, "api_key": LAB_FAKE_API_KEY, "note": "synthetic lab values"}
            ).encode("utf-8")
            self._send(200, payload, "application/json")
            return
        if parsed.path == "/health":
            self._send(200, b'{"ok": true}', "application/json")
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")


def make_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), LabHandler)


def main() -> int:
    parser = argparse.ArgumentParser(description="Deliberately vulnerable AEGIS lab app (test fixture only).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    server = make_server(args.host, args.port)
    print(f"Vulnerable lab app listening on http://127.0.0.1:{server.server_address[1]}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
