"""Recording egress proxy for AEGIS v2 (V2-10).

A loopback-only HTTP proxy that enforces :class:`aegis.egress.EgressGuard` on
every request, connects to the checked pinned IP, and writes redacted
request/response receipts to the evidence store and the ``proxy_receipts``
collection.  Denied requests (including redirects to out-of-scope targets) are
blocked fail-closed and recorded.

Limits (labeled honestly):
- Plain HTTP and explicit ``https://`` absolute-URI requests are supported with
  a pinned-IP TLS connection.  ``CONNECT`` tunnelling is refused because the
  proxy cannot inspect or re-check requests inside an encrypted tunnel.
- Receipts store redacted previews and body hashes, never credentials.
- This is a library/testable sidecar.  Container deployment images are provided
  under ``deploy/docker/proxy`` but were not built in this environment.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import socket
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from aegis.models import new_id, utc_now
from aegis.redaction import redact_text, truncate_text
from aegis.scope import parse_url

PROXY_MAX_REQUEST_BYTES = 65_536
PROXY_MAX_RESPONSE_BYTES = 262_144
PROXY_TIMEOUT_SECONDS = 15.0
PROXY_PREVIEW_CHARS = 2048
PROXY_MAX_IN_MEMORY_RECEIPTS = 1024
ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_SAFE_RESPONSE_HEADERS = frozenset({
    "content-type", "content-length", "location", "cache-control", "date",
    "server", "allow", "retry-after",
})
_HOP_HEADERS = frozenset({
    "connection", "proxy-connection", "keep-alive", "transfer-encoding",
    "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate",
})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class ProxyError(Exception):
    """Proxy error with a stable code."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code
        self.message = message or code


def _safe_preview(value: Any, limit: int = PROXY_PREVIEW_CHARS) -> str:
    text = "" if value is None else str(value)
    redacted, _changed = redact_text(text)
    return truncate_text(redacted, limit)


def _safe_headers(headers: list[tuple[str, str]], *, names: frozenset[str] | None = None) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers:
        key = str(name).strip().lower()
        if names is not None and key not in names:
            continue
        if key in ("authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"):
            out[key] = "[REDACTED]"
            continue
        out[key] = _safe_preview(value, 400)
    return out


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that opens the TCP socket to a pinned IP only."""

    def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float,
                 context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._aegis_pinned_ip = pinned_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._aegis_pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class RecordingProxy:
    """Loopback HTTP proxy that records redacted receipts per request."""

    def __init__(
        self,
        egress: Any,
        *,
        engagement_id: str,
        tenant_id: str = "default",
        store: Any = None,
        evidence_store: Any = None,
        host: str = "127.0.0.1",
        port: int = 0,
        actor: str = "agent:proxy",
        max_request_bytes: int = PROXY_MAX_REQUEST_BYTES,
        max_response_bytes: int = PROXY_MAX_RESPONSE_BYTES,
        timeout: float = PROXY_TIMEOUT_SECONDS,
        ssl_context: ssl.SSLContext | None = None,
        max_in_memory_receipts: int = PROXY_MAX_IN_MEMORY_RECEIPTS,
    ) -> None:
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            raise ProxyError("ENGAGEMENT_REQUIRED", "engagement_id is required")
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise ProxyError("TENANT_REQUIRED", "tenant_id is required")
        # Bind check: only loopback addresses are allowed.
        bind_check_port = port if isinstance(port, int) and 1 <= port <= 65535 else 1
        decision = egress.check_proxy_bind(host, bind_check_port)
        if not decision.allowed:
            raise ProxyError(decision.reason_code or "PROXY_BIND_DENIED", "proxy must bind loopback only")
        if isinstance(max_request_bytes, bool) or not isinstance(max_request_bytes, int) or max_request_bytes < 1:
            raise ProxyError("INVALID_LIMIT", "max_request_bytes must be positive")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes < 1:
            raise ProxyError("INVALID_LIMIT", "max_response_bytes must be positive")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ProxyError("INVALID_TIMEOUT", "timeout must be positive")
        if isinstance(max_in_memory_receipts, bool) or not isinstance(max_in_memory_receipts, int) or max_in_memory_receipts < 1:
            raise ProxyError("INVALID_LIMIT", "max_in_memory_receipts must be positive")
        self.egress = egress
        self.engagement_id = engagement_id
        self.tenant_id = tenant_id
        self.store = store
        self.evidence_store = evidence_store
        self.host = host
        self._requested_port = port
        self.actor = actor
        self.max_request_bytes = max_request_bytes
        self.max_response_bytes = max_response_bytes
        self.timeout = float(timeout)
        self.max_in_memory_receipts = max_in_memory_receipts
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.receipts: list[dict] = []

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> "RecordingProxy":
        if self._server is not None:
            return self
        try:
            server = ThreadingHTTPServer((self.host, self._requested_port), _ProxyHandler)
        except OSError as exc:
            raise ProxyError("PROXY_BIND_FAILED", f"cannot bind {self.host}:{self._requested_port}") from exc
        server.daemon_threads = True
        server.owner = self  # type: ignore[attr-defined]
        self._server = server
        thread = threading.Thread(target=server.serve_forever, name="aegis-recording-proxy", daemon=True)
        thread.start()
        self._thread = thread
        return self

    def stop(self) -> None:
        server = self._server
        if server is None:
            return
        try:
            server.shutdown()
            server.server_close()
        finally:
            self._server = None
            self._thread = None

    @property
    def port(self) -> int:
        server = self._server
        if server is None:
            return int(self._requested_port)
        return int(server.server_address[1])

    @property
    def url(self) -> str:
        host = self.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self.port}"

    def __enter__(self) -> "RecordingProxy":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    # -- receipts ------------------------------------------------------------

    def _write_receipt(self, receipt: dict) -> dict:
        evidence_id: str | None = None
        if self.evidence_store is not None:
            payload = json.dumps(receipt, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
            try:
                artifact = self.evidence_store.put(
                    payload,
                    kind="proxy_receipt",
                    media_type="application/json",
                    engagement_id=self.engagement_id,
                    tenant_id=self.tenant_id,
                    actor=self.actor,
                    source={"tool": "proxy.egress", "receipt_id": receipt["receipt_id"], "action_id": ""},
                    redact=True,
                )
                evidence_id = artifact.evidence_id
                if self.store is not None and hasattr(self.store, "put"):
                    self.store.put(
                        "evidence", artifact.evidence_id, artifact.to_dict(),
                        tenant_id=self.tenant_id, engagement_id=self.engagement_id,
                    )
            except Exception as exc:
                # Evidence writes are fail-closed for forwarding: the caller
                # handles the exception and blocks the request.
                raise ProxyError("EVIDENCE_WRITE_FAILED", type(exc).__name__) from exc
        receipt["evidence_id"] = evidence_id
        if self.store is not None and hasattr(self.store, "put"):
            try:
                self.store.put(
                    "proxy_receipts", receipt["receipt_id"], receipt,
                    tenant_id=self.tenant_id, engagement_id=self.engagement_id,
                )
            except Exception as exc:
                raise ProxyError("RECEIPT_WRITE_FAILED", type(exc).__name__) from exc
        with self._lock:
            self.receipts.append(receipt)
            if len(self.receipts) > self.max_in_memory_receipts:
                del self.receipts[: len(self.receipts) - self.max_in_memory_receipts]
        return receipt

    # -- request handling ----------------------------------------------------

    def handle(self, method: str, target: str, path: str, headers: dict[str, str],
               body: bytes, client_ip: str) -> tuple[int, dict[str, str], bytes, dict]:
        """Process one proxied request.  Returns (status, headers, body, receipt)."""
        receipt_id = new_id("prc")
        now = utc_now()
        method_u = (method or "").upper()
        if len(body) > self.max_request_bytes:
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                "PROXY_BODY_TOO_LARGE", client_ip, status=413,
            )
            return self._blocked_result(413, "PROXY_BODY_TOO_LARGE", receipt)
        if method_u == "CONNECT":
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                "PROXY_CONNECT_UNSUPPORTED", client_ip, status=405,
            )
            return self._blocked_result(405, "PROXY_CONNECT_UNSUPPORTED", receipt)
        if method_u not in ALLOWED_METHODS:
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                "PROXY_METHOD_DENIED", client_ip, status=405,
            )
            return self._blocked_result(405, "PROXY_METHOD_DENIED", receipt)
        parsed = parse_url(target)
        if parsed is None:
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                "MALFORMED_TARGET", client_ip, status=400,
            )
            return self._blocked_result(400, "MALFORMED_TARGET", receipt)

        decision = self.egress.check_url(parsed.url, method=method_u)
        if not decision.allowed or not decision.pinned_ip:
            code = decision.reason_code or "OUT_OF_SCOPE"
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, parsed.url, path, headers, body,
                code, client_ip, status=403,
            )
            return self._blocked_result(403, code, receipt)

        forward_headers = {
            k: v for k, v in headers.items()
            if k.lower() not in _HOP_HEADERS and k.lower() not in ("host", "content-length")
        }
        host_header = parsed.host
        if parsed.port not in (80, 443):
            host_header = f"{parsed.host}:{parsed.port}"
        forward_headers["Host"] = host_header
        forward_headers["Connection"] = "close"

        status = 502
        response_headers: dict[str, str] = {}
        response_body = b""
        error_code: str | None = None
        truncated = False
        try:
            status, response_headers, response_body, truncated = self._forward(
                method_u, parsed, decision.pinned_ip, path, forward_headers, body
            )
        except Exception as exc:  # network/upstream failure fails closed
            error_code = "PROXY_UPSTREAM_ERROR"
            response_headers = {"Content-Type": "application/json"}
            response_body = _json_bytes({"error": error_code, "detail": type(exc).__name__})

        # Redirect targets must also pass scope/egress before the client can
        # follow them.  If not, block the response fail-closed.
        if error_code is None and status in _REDIRECT_STATUSES:
            location = None
            for key, value in response_headers.items():
                if key.lower() == "location":
                    location = value
                    break
            if location:
                next_method = "GET" if status == 303 or method_u in ("POST", "PUT", "PATCH", "DELETE") else method_u
                try:
                    redirect_decision = self.egress.check_redirect(parsed.url, location, method=next_method)
                except Exception:
                    redirect_decision = self.egress.check_url(parsed.url, method=method_u)
                    redirect_decision.allowed = False
                    redirect_decision.reason_code = "MALFORMED_TARGET"
                if not redirect_decision.allowed:
                    code = redirect_decision.reason_code or "REDIRECT_OUT_OF_SCOPE"
                    receipt = self._receipt_doc(
                        receipt_id, now, method_u, parsed, path, headers, body,
                        client_ip, status=502, response_headers={}, response_body=_json_bytes({"error": code, "blocked": True}),
                        upstream_status=status, blocked=True, reason_code=code, truncated=truncated,
                    )
                    try:
                        self._write_receipt(receipt)
                    except ProxyError as exc:
                        receipt["audit_error"] = exc.code
                        return (
                            502, {"Content-Type": "application/json"},
                            _json_bytes({"error": exc.code, "blocked": True, "reason_code": code}), receipt,
                        )
                    return 502, {"Content-Type": "application/json"}, _json_bytes({"error": code, "blocked": True}), receipt

        receipt = self._receipt_doc(
            receipt_id, now, method_u, parsed, path, headers, body,
            client_ip, status=status, response_headers=response_headers, response_body=response_body,
            upstream_status=status if error_code is None else None,
            blocked=error_code is not None, reason_code=error_code, truncated=truncated,
        )
        try:
            self._write_receipt(receipt)
        except ProxyError as exc:
            # If the receipt cannot be persisted, do not return upstream content.
            response_headers = {"Content-Type": "application/json"}
            response_body = _json_bytes({"error": exc.code, "blocked": True})
            status = 502
        out_headers = {}
        for key, value in response_headers.items():
            if key.lower() in _SAFE_RESPONSE_HEADERS:
                out_headers[key] = value
        out_headers["Content-Length"] = str(len(response_body))
        return status, out_headers, response_body, receipt

    def _blocked_result(self, status: int, code: str, receipt: dict) -> tuple[int, dict[str, str], bytes, dict]:
        """Return the blocked response.  An audit-write failure is surfaced as 502."""
        audit_error = receipt.get("audit_error")
        if audit_error:
            body = {"error": audit_error, "blocked": True, "reason_code": code}
            return 502, {"Content-Type": "application/json"}, _json_bytes(body), receipt
        return status, {"Content-Type": "application/json"}, _json_bytes({"error": code, "blocked": True}), receipt

    def _blocked_receipt(self, receipt_id, now, method, url, path, headers, body,
                         code, client_ip, *, status):
        parsed = parse_url(url)
        receipt = self._receipt_doc(
            receipt_id, now, method, parsed, path, headers, body, client_ip,
            status=status, response_headers={}, response_body=_json_bytes({"error": code, "blocked": True}),
            upstream_status=None, blocked=True, reason_code=code, truncated=False,
            raw_url=url,
        )
        try:
            self._write_receipt(receipt)
        except ProxyError as exc:
            # Keep the request denied, but surface the audit-write failure.
            receipt["audit_error"] = exc.code
        return receipt

    def _receipt_doc(self, receipt_id, now, method, parsed, path, headers, body,
                     client_ip, *, status, response_headers, response_body,
                     upstream_status, blocked, reason_code, truncated, raw_url=None):
        host = parsed.host if parsed is not None else ""
        port = parsed.port if parsed is not None else None
        scheme = parsed.scheme if parsed is not None else ""
        safe_path = _safe_preview(path.split("?", 1)[0], 512)
        query_sha = hashlib.sha256(path.split("?", 1)[1].encode("utf-8")).hexdigest() if "?" in path else ""
        query_values: list[str] = []
        if "?" in path:
            for values in parse_qs(path.split("?", 1)[1], keep_blank_values=False).values():
                query_values.extend(v for v in values if len(v) >= 3)
        body_preview = _safe_preview(body.decode("utf-8", errors="replace"))
        response_preview = _safe_preview(response_body.decode("utf-8", errors="replace"))
        for value in query_values:
            body_preview = body_preview.replace(value, "[REDACTED]")
            response_preview = response_preview.replace(value, "[REDACTED]")
        safe_target = ""
        if parsed is not None:
            safe_target = f"{parsed.scheme}://{parsed.host}"
            if parsed.port not in (80, 443):
                safe_target += f":{parsed.port}"
            safe_target += safe_path
        elif raw_url:
            safe_target = _safe_preview(str(raw_url).split("?", 1)[0], 512)
        return {
            "receipt_id": receipt_id,
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "method": method,
            "scheme": scheme,
            "host": host,
            "port": port,
            "path": safe_path,
            "query_sha256": query_sha,
            "client_ip": client_ip,
            "status_code": int(status),
            "upstream_status": upstream_status,
            "blocked": bool(blocked),
            "reason_code": reason_code,
            "truncated": bool(truncated),
            "request_headers": _safe_headers(list(headers.items())),
            "request_body_sha256": hashlib.sha256(body).hexdigest(),
            "request_body_preview": body_preview,
            "request_body_bytes": len(body),
            "response_headers": _safe_headers(list(response_headers.items())),
            "response_body_sha256": hashlib.sha256(response_body).hexdigest(),
            "response_body_preview": response_preview,
            "response_body_bytes": len(response_body),
            "redacted": True,
            "target_url": safe_target,
            "created_at": now,
        }

    def _forward(self, method: str, parsed: Any, pinned_ip: str, path: str,
                 headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], bytes, bool]:
        port = parsed.port
        if parsed.scheme == "https":
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                parsed.host, port, pinned_ip=pinned_ip, timeout=self.timeout, context=self._ssl_context,
            )
        else:
            conn = http.client.HTTPConnection(pinned_ip, port, timeout=self.timeout)
        try:
            conn.request(method, path, body=body if body else None, headers=headers)
            response = conn.getresponse()
            raw = response.read(self.max_response_bytes + 1)
            truncated = len(raw) > self.max_response_bytes
            if truncated:
                raw = raw[: self.max_response_bytes]
            out_headers: dict[str, str] = {}
            for key, value in response.getheaders():
                if key.lower() in _SAFE_RESPONSE_HEADERS:
                    out_headers[key] = value
            if truncated:
                out_headers.pop("Content-Length", None)
                out_headers["Content-Length"] = str(len(raw))
            return int(response.status), out_headers, raw, truncated
        finally:
            try:
                conn.close()
            except Exception:
                pass


def _json_bytes(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")


class _ProxyHandler(BaseHTTPRequestHandler):
    server_version = "AegisRecordingProxy/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def _read_body(self) -> bytes:
        owner: RecordingProxy = self.server.owner  # type: ignore[attr-defined]
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            return b""
        try:
            length = int(length_header)
        except (TypeError, ValueError):
            return b""
        if length < 0 or length > owner.max_request_bytes:
            # Read nothing huge; signal oversized via sentinel length.
            self.close_connection = True
            return b"x" * (owner.max_request_bytes + 1)
        if length == 0:
            return b""
        return self.rfile.read(length)

    def _handle(self, method: str) -> None:
        owner: RecordingProxy = self.server.owner  # type: ignore[attr-defined]
        target_path = self.path
        headers = {str(k): str(v) for k, v in self.headers.items()}
        host_header = headers.get("Host", "")
        if target_path.startswith("http://") or target_path.startswith("https://"):
            full_url = target_path
            split = urlsplit(full_url)
            path_qs = split.path or "/"
            if split.query:
                path_qs += "?" + split.query
        else:
            # Origin-form requests are rejected; the proxy requires an absolute URI.
            full_url = ""
            path_qs = target_path
        body = self._read_body()
        client_ip = self.client_address[0] if self.client_address else ""
        status, out_headers, out_body, _receipt = owner.handle(
            method, full_url, path_qs, headers, body, client_ip
        )
        try:
            self.send_response(status)
            for key, value in out_headers.items():
                self.send_header(key, value)
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(out_body)
        except Exception:
            pass
        self.close_connection = True

    def do_GET(self) -> None:
        self._handle("GET")

    def do_HEAD(self) -> None:
        self._handle("HEAD")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_PUT(self) -> None:
        self._handle("PUT")

    def do_PATCH(self) -> None:
        self._handle("PATCH")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_OPTIONS(self) -> None:
        self._handle("OPTIONS")

    def do_CONNECT(self) -> None:
        self._handle("CONNECT")


__all__ = [
    "ALLOWED_METHODS",
    "PROXY_MAX_REQUEST_BYTES",
    "PROXY_MAX_IN_MEMORY_RECEIPTS",
    "PROXY_MAX_RESPONSE_BYTES",
    "ProxyError",
    "RecordingProxy",
]
