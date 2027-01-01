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
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse, urlsplit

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

# Synthetic identities and objects for reversible proof-class fixtures.  All
# accounts share the same non-admin "member" role; the admin object must stay
# unreadable to every member so negative controls can prove access checks work.
LAB_ACCOUNTS = frozenset({"alice", "bob", "carol", "admin"})
LAB_OBJECTS = {
    "obj-alice-1": {"owner": "alice", "label": "synthetic alice object"},
    "obj-bob-1": {"owner": "bob", "label": "synthetic bob object"},
    "obj-carol-1": {"owner": "carol", "label": "synthetic carol object"},
    "obj-private-1": {"owner": "admin", "label": "synthetic admin object"},
}
LAB_SSRF_EVENTS: list[str] = []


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

    def _session_user(self) -> str:
        cookie = self.headers.get("Cookie") or ""
        for part in cookie.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name == "lab_session" and value in LAB_ACCOUNTS:
                return value
        return ""

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self._send(status, body, "application/json")

    def _lab_object(self, parsed: object) -> bool:
        path = getattr(parsed, "path", "")
        object_id = unquote(path[len("/lab/objects/"):])
        user = self._session_user()
        if not user:
            self._json(401, {"error": "unauthenticated"})
            return True
        obj = LAB_OBJECTS.get(object_id)
        if obj is None:
            self._json(404, {"error": "not_found"})
            return True
        # Vulnerable ownership check: same-role members can read each other's
        # objects; only the admin-owned object is denied.  Deliberately wrong.
        if obj["owner"] == "admin" and user != "admin":
            self._json(403, {"error": "forbidden"})
            return True
        self._json(200, {"object_id": object_id, "owner": obj["owner"], "label": obj["label"]})
        return True

    def _lab_ssrf(self, parsed: object) -> bool:
        path = getattr(parsed, "path", "")
        query = parse_qs(getattr(parsed, "query", ""))
        if path == "/lab/ssrf/callback":
            token = query.get("token", [""])[0]
            if token and len(token) <= 64:
                LAB_SSRF_EVENTS.append(token)
            self._json(200, {"recorded": bool(token)})
            return True
        if path == "/lab/ssrf/events":
            token = query.get("token", [""])[0]
            hits = sum(1 for item in LAB_SSRF_EVENTS if item == token)
            self._json(200, {"hits": hits})
            return True
        if path == "/lab/ssrf/fetch":
            target = query.get("url", [""])[0]
            parts = urlsplit(target)
            own_port = self.server.server_address[1]
            # Fixture guard: fetch only loopback URLs on this lab server.
            if (
                parts.scheme != "http"
                or parts.hostname not in ("127.0.0.1", "localhost")
                or parts.port != own_port
                or parts.path != "/lab/ssrf/callback"
            ):
                self._json(400, {"error": "blocked"})
                return True
            try:
                req = urllib.request.Request(target, method="GET")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    body = resp.read(4096).decode("utf-8", errors="replace")
                    status = int(resp.status)
            except urllib.error.HTTPError as exc:
                status = int(exc.code)
                body = ""
            except Exception:
                status = 0
                body = ""
            self._json(200, {"status": status, "body": body[:200]})
            return True
        return False

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/lab/echo-json":
            length = int(self.headers.get("Content-Length") or 0)
            if length < 0 or length > 4096:
                self._json(413, {"error": "too_large"})
                return
            raw = self.rfile.read(length) if length else b""
            try:
                received = json.loads(raw.decode("utf-8"))
            except Exception:
                self._json(400, {"error": "invalid_json"})
                return
            self._json(200, {"received": received})
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.startswith("/lab/objects/"):
            self._lab_object(parsed)
            return
        if self._lab_ssrf(parsed):
            return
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
