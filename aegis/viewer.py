"""Loopback-only, token-protected run viewer for AEGIS v1.0.

Security properties:
- binds 127.0.0.1 only (never a public interface)
- requires a random token in the query string (constant-time compare)
- rejects requests whose Host header is not 127.0.0.1:<port> or localhost:<port>
- escapes every dynamic value, sends a strict Content-Security-Policy
- serves only run-manifest.json, findings.json, and report.md from the run
  directory; never serves raw evidence or files named in the request
"""
from __future__ import annotations

import hmac
import html
import json
import secrets
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

VIEWER_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

_STYLE = (
    "body{font-family:system-ui,sans-serif;margin:2rem;max-width:1100px;color:#111;background:#f7f7f5}"
    "h1,h2{font-weight:600}table{border-collapse:collapse;width:100%;margin:1rem 0}"
    "th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top;font-size:.9rem}"
    "pre{background:#fff;border:1px solid #ddd;padding:1rem;overflow:auto;white-space:pre-wrap;word-break:break-word}"
    ".muted{color:#555}"
)


def _escape(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


@dataclass
class ViewerHandle:
    server: ThreadingHTTPServer
    thread: threading.Thread
    port: int
    token: str
    url: str

    def stop(self) -> None:
        try:
            self.server.shutdown()
        finally:
            self.server.server_close()


def render_run_html(run_dir: Path) -> str:
    """Build the viewer HTML from files in the run directory (escaped)."""
    manifest: dict = {}
    findings_doc: dict = {}
    report_text = ""
    manifest_path = run_dir / "run-manifest.json"
    if manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                manifest = loaded
        except (OSError, ValueError):
            manifest = {}
    findings_path = run_dir / "findings.json"
    if findings_path.is_file():
        try:
            loaded = json.loads(findings_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                findings_doc = loaded
        except (OSError, ValueError):
            findings_doc = {}
    report_path = run_dir / "report.md"
    if report_path.is_file():
        try:
            report_text = report_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            report_text = ""

    parts: list[str] = []
    parts.append("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    parts.append("<title>AEGIS run viewer</title>")
    parts.append(f"<style>{_STYLE}</style></head><body>")
    parts.append("<h1>AEGIS run viewer</h1>")
    parts.append("<p class=\"muted\">Local loopback view. Redacted data only. Raw evidence is never shown here.</p>")

    parts.append("<h2>Run manifest</h2>")
    if manifest:
        keys = [
            "run_id", "engagement_id", "status", "exit_code", "started_at", "finished_at",
            "roe_revision", "roe_hash", "parameters", "incomplete_reasons",
            "coverage_unaccounted", "limitations",
        ]
        parts.append("<table><tbody>")
        for key in keys:
            value = manifest.get(key)
            if isinstance(value, (dict, list)):
                rendered = json.dumps(value, indent=2, ensure_ascii=False)
            else:
                rendered = "" if value is None else str(value)
            parts.append(f"<tr><th>{_escape(key)}</th><td><pre>{_escape(rendered)}</pre></td></tr>")
        counts = manifest.get("counts")
        if isinstance(counts, dict):
            parts.append(f"<tr><th>counts</th><td><pre>{_escape(json.dumps(counts, indent=2))}</pre></td></tr>")
        parts.append("</tbody></table>")
    else:
        parts.append("<p>No run manifest found in this directory.</p>")

    parts.append("<h2>Findings</h2>")
    findings = findings_doc.get("findings") if isinstance(findings_doc, dict) else None
    if isinstance(findings, list) and findings:
        parts.append("<table><thead><tr><th>Severity</th><th>Status</th><th>Proof</th><th>Title</th><th>Asset</th><th>ID</th></tr></thead><tbody>")
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            parts.append(
                "<tr>"
                f"<td>{_escape(finding.get('severity'))}</td>"
                f"<td>{_escape(finding.get('status'))}</td>"
                f"<td>{_escape(finding.get('proof_level'))}</td>"
                f"<td>{_escape(finding.get('title'))}</td>"
                f"<td>{_escape(finding.get('asset'))}</td>"
                f"<td>{_escape(finding.get('finding_id'))}</td>"
                "</tr>"
            )
        parts.append("</tbody></table>")
    else:
        parts.append("<p>No findings recorded.</p>")

    parts.append("<h2>Report</h2>")
    if report_text:
        parts.append(f"<pre>{_escape(report_text)}</pre>")
    else:
        parts.append("<p>No report.md found.</p>")
    parts.append("</body></html>")
    return "".join(parts)


def _make_handler(run_dir: Path, token: str, bound_port_holder: dict):
    class ViewerHandler(BaseHTTPRequestHandler):
        server_version = "AegisViewer/0.1"

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _respond(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8") -> None:
            self.send_response(status)
            for key, value in VIEWER_HEADERS.items():
                if key == "Content-Type":
                    self.send_header(key, content_type)
                else:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _reject(self, status: int, text: str) -> None:
            self._respond(status, text.encode("utf-8"), "text/plain; charset=utf-8")

        def _check_host(self) -> bool:
            port = bound_port_holder.get("port")
            host = (self.headers.get("Host") or "").strip().lower()
            allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
            return host in allowed

        def _handle(self) -> None:
            if not self._check_host():
                self._reject(403, "forbidden: bad Host header")
                return
            parsed = urlparse(self.path)
            if parsed.path != "/":
                self._reject(404, "not found")
                return
            supplied = (parse_qs(parsed.query).get("token") or [""])[0]
            if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8")):
                self._reject(403, "forbidden: missing or invalid token")
                return
            try:
                body = render_run_html(run_dir).encode("utf-8")
            except Exception:
                self._reject(500, "viewer error")
                return
            self._respond(200, body)

        def do_GET(self) -> None:  # noqa: N802
            self._handle()

        def do_HEAD(self) -> None:  # noqa: N802
            self._handle()

    return ViewerHandler


def start_viewer(run_dir: str | Path, *, port: int = 8765, token: str | None = None) -> ViewerHandle:
    """Start the loopback viewer.  Port 0 picks an ephemeral port (for tests)."""
    run_path = Path(run_dir)
    if not run_path.is_dir():
        raise ValueError("RUN_DIR_NOT_FOUND")
    chosen_token = token or secrets.token_urlsafe(24)
    holder: dict = {"port": port}
    handler = _make_handler(run_path, chosen_token, holder)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    bound_port = int(server.server_address[1])
    holder["port"] = bound_port
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{bound_port}/?token={chosen_token}"
    return ViewerHandle(server=server, thread=thread, port=bound_port, token=chosen_token, url=url)


__all__ = ["VIEWER_HEADERS", "ViewerHandle", "render_run_html", "start_viewer"]
