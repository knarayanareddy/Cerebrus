"""Recording egress proxy for AEGIS v2 (V2-10).

A loopback-only HTTP proxy that enforces :class:`aegis.egress.EgressGuard` on
every request, connects to the checked pinned IP, and writes redacted
request/response receipts to the evidence store and the ``proxy_receipts``
collection.  Denied requests (including redirects to out-of-scope targets) are
blocked fail-closed and recorded.

CONNECT tunnel handling (V3-04):
- ``connect_mode="mitm"`` (default) terminates ``CONNECT`` tunnels with a
  per-proxy ephemeral CA (in-memory only) and re-checks pinned-IP egress plus
  host/port/scheme/method scope on every decrypted inner request and redirect.
  The optional ``cryptography`` adapter is imported lazily; when it is absent or
  certificate generation fails the tunnel is refused fail-closed
  (``MITM_CRYPTO_UNAVAILABLE`` / ``MITM_CERT_FAILED``) and a blocked receipt is
  written.  ``connect_mode="refuse"`` keeps the historical 405 refusal.
- Inner requests must target the CONNECT authority (no domain fronting); a
  Host mismatch is blocked fail-closed as ``PROXY_TUNNEL_HOST_MISMATCH``.

Limits (labeled honestly):
- Plain HTTP and explicit ``https://`` absolute-URI requests are supported with
  a pinned-IP TLS connection.
- Receipts store redacted previews and body hashes, never credentials.
- This is a library/testable sidecar.  Container deployment images are provided
  under ``deploy/docker/proxy`` but were not built in this environment.  The
  TLS MITM path was not exercised against real certificates in this VM (no
  ``cryptography`` package); it is covered by fail-closed tests and a
  conditional loopback test when ``cryptography`` is installed.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import socket
import ssl
import tempfile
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
CONNECT_MODES = ("mitm", "refuse")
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


def _parse_authority(authority: str) -> tuple[str, int] | None:
    """Parse a CONNECT authority (``host:port`` / ``[v6]:port``)."""
    if not isinstance(authority, str):
        return None
    value = authority.strip()
    if not value or any(ch.isspace() or ch in "/\\@?#" for ch in value):
        return None
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return None
        host = value[1:end]
        rest = value[end + 1 :]
        if not rest.startswith(":"):
            return None
        port_text = rest[1:]
    else:
        if value.count(":") != 1:
            return None
        host, port_text = value.split(":", 1)
    if not host or not port_text.isdigit():
        return None
    port = int(port_text)
    if not (1 <= port <= 65535):
        return None
    return host, port


class EphemeralCA:
    """Per-proxy in-memory CA that issues leaf certificates for CONNECT hosts.

    Requires the optional ``cryptography`` adapter (lazy import).  Keys are
    never written to persistent storage; missing crypto fails closed with
    ``MITM_CRYPTO_UNAVAILABLE``.
    """

    VALIDITY_HOURS = 24

    def __init__(self) -> None:
        try:
            import datetime as _dt
            import ipaddress as _ipaddress
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
        except Exception as exc:  # optional adapter missing -> fail closed
            raise ProxyError(
                "MITM_CRYPTO_UNAVAILABLE",
                "TLS MITM requires the optional cryptography package",
            ) from exc
        self._x509 = x509
        self._hashes = hashes
        self._serialization = serialization
        self._ec = ec
        self._NameOID = NameOID
        self._EKU = ExtendedKeyUsageOID
        self._dt = _dt
        self._ipaddress = _ipaddress
        now = _dt.datetime.now(_dt.timezone.utc)
        self._key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AEGIS Ephemeral Proxy CA"),
                x509.NameAttribute(NameOID.COMMON_NAME, "AEGIS Ephemeral Proxy CA"),
            ]
        )
        self._cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(self._key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(hours=self.VALIDITY_HOURS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(self._key, hashes.SHA256())
        )
        self._cert_pem = self._cert.public_bytes(serialization.Encoding.PEM)

    @property
    def cert_pem(self) -> bytes:
        return self._cert_pem

    def issue_host_context(self, host: str) -> ssl.SSLContext:
        """Build a server SSLContext with a freshly issued leaf for ``host``."""
        if not isinstance(host, str) or not host.strip():
            raise ProxyError("MALFORMED_TARGET", "host is required")
        x509 = self._x509
        clean = host.strip().strip("[]").lower()
        try:
            try:
                san = x509.SubjectAlternativeName(
                    [x509.IPAddress(self._ipaddress.ip_address(clean))]
                )
            except ValueError:
                san = x509.SubjectAlternativeName([x509.DNSName(clean)])
            now = self._dt.datetime.now(self._dt.timezone.utc)
            leaf_key = self._ec.generate_private_key(self._ec.SECP256R1())
            leaf = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(self._NameOID.COMMON_NAME, clean)]))
                .issuer_name(self._cert.subject)
                .public_key(leaf_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - self._dt.timedelta(minutes=5))
                .not_valid_after(now + self._dt.timedelta(hours=self.VALIDITY_HOURS))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.ExtendedKeyUsage([self._EKU.SERVER_AUTH]), critical=False,
                )
                .add_extension(san, critical=False)
                .sign(self._key, self._hashes.SHA256())
            )
            cert_pem = leaf.public_bytes(self._serialization.Encoding.PEM)
            key_pem = leaf_key.private_bytes(
                self._serialization.Encoding.PEM,
                self._serialization.PrivateFormat.PKCS8,
                self._serialization.NoEncryption(),
            )
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            with tempfile.TemporaryDirectory(prefix="aegis-mitm-") as tmp:
                cert_path = os.path.join(tmp, "leaf.pem")
                key_path = os.path.join(tmp, "leaf.key")
                with open(cert_path, "wb") as handle:
                    handle.write(cert_pem)
                fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(key_pem)
                ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
            return ctx
        except ProxyError:
            raise
        except Exception as exc:
            raise ProxyError("MITM_CERT_FAILED", type(exc).__name__) from exc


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
        connect_mode: str = "mitm",
        ca: Any = None,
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
        if connect_mode not in CONNECT_MODES:
            raise ProxyError("INVALID_CONNECT_MODE", "connect_mode must be 'mitm' or 'refuse'")
        self.connect_mode = connect_mode
        self._ca = ca
        self._ca_lock = threading.Lock()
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

    @property
    def ca_pem(self) -> bytes:
        """PEM encoding of the ephemeral CA certificate (fail closed if no crypto)."""
        return self._get_ca().cert_pem

    def _get_ca(self) -> Any:
        with self._ca_lock:
            if self._ca is None:
                self._ca = EphemeralCA()
            return self._ca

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
               body: bytes, client_ip: str, *, extra: dict | None = None) -> tuple[int, dict[str, str], bytes, dict]:
        """Process one proxied request.  Returns (status, headers, body, receipt)."""
        receipt_id = new_id("prc")
        now = utc_now()
        method_u = (method or "").upper()
        if len(body) > self.max_request_bytes:
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                "PROXY_BODY_TOO_LARGE", client_ip, status=413, extra=extra,
            )
            return self._blocked_result(413, "PROXY_BODY_TOO_LARGE", receipt)
        if method_u == "CONNECT":
            code = "PROXY_CONNECT_UNSUPPORTED" if self.connect_mode == "refuse" else "MALFORMED_TARGET"
            status = 405 if self.connect_mode == "refuse" else 400
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                code, client_ip, status=status, extra=extra,
            )
            return self._blocked_result(status, code, receipt)
        if method_u not in ALLOWED_METHODS:
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                "PROXY_METHOD_DENIED", client_ip, status=405, extra=extra,
            )
            return self._blocked_result(405, "PROXY_METHOD_DENIED", receipt)
        parsed = parse_url(target)
        if parsed is None:
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, target, path, headers, body,
                "MALFORMED_TARGET", client_ip, status=400, extra=extra,
            )
            return self._blocked_result(400, "MALFORMED_TARGET", receipt)

        decision = self.egress.check_url(parsed.url, method=method_u)
        if not decision.allowed or not decision.pinned_ip:
            code = decision.reason_code or "OUT_OF_SCOPE"
            receipt = self._blocked_receipt(
                receipt_id, now, method_u, parsed.url, path, headers, body,
                code, client_ip, status=403, extra=extra,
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
                        extra=extra,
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
            extra=extra,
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
                         code, client_ip, *, status, extra=None):
        parsed = parse_url(url)
        receipt = self._receipt_doc(
            receipt_id, now, method, parsed, path, headers, body, client_ip,
            status=status, response_headers={}, response_body=_json_bytes({"error": code, "blocked": True}),
            upstream_status=None, blocked=True, reason_code=code, truncated=False,
            raw_url=url, extra=extra,
        )
        try:
            self._write_receipt(receipt)
        except ProxyError as exc:
            # Keep the request denied, but surface the audit-write failure.
            receipt["audit_error"] = exc.code
        return receipt

    def _receipt_doc(self, receipt_id, now, method, parsed, path, headers, body,
                     client_ip, *, status, response_headers, response_body,
                     upstream_status, blocked, reason_code, truncated, raw_url=None, extra=None):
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
        doc = {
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
        if extra:
            doc.update({str(k): v for k, v in extra.items() if str(k) not in doc or str(k).startswith("tunnel") or str(k) == "via_tunnel"})
        return doc

    # -- CONNECT MITM --------------------------------------------------------

    def prepare_connect(self, authority: str, client_ip: str) -> tuple[ssl.SSLContext | None, int, str, dict]:
        """Validate a CONNECT request and return (ssl_context, status, code, receipt).

        Fail closed on malformed authority, out-of-scope host/port, missing
        crypto, or receipt/evidence write failure.  ``ssl_context`` is None
        whenever the tunnel must not be established.
        """
        receipt_id = new_id("prc")
        now = utc_now()
        headers: dict[str, str] = {}
        body = b""
        if self.connect_mode == "refuse":
            receipt = self._blocked_receipt(
                receipt_id, now, "CONNECT", authority, "", headers, body,
                "PROXY_CONNECT_UNSUPPORTED", client_ip, status=405,
                extra={"tunnel": True},
            )
            return None, 405, "PROXY_CONNECT_UNSUPPORTED", receipt
        parsed_authority = _parse_authority(authority)
        if parsed_authority is None:
            receipt = self._blocked_receipt(
                receipt_id, now, "CONNECT", authority, "", headers, body,
                "MALFORMED_TARGET", client_ip, status=400,
                extra={"tunnel": True},
            )
            return None, 400, "MALFORMED_TARGET", receipt
        host, port = parsed_authority
        tunnel_url = f"https://{('[' + host + ']') if ':' in host else host}:{port}/"
        decision = self.egress.check_url(tunnel_url, method="GET")
        if not decision.allowed or not decision.pinned_ip:
            code = decision.reason_code or "OUT_OF_SCOPE"
            receipt = self._blocked_receipt(
                receipt_id, now, "CONNECT", tunnel_url, "", headers, body,
                code, client_ip, status=403, extra={"tunnel": True},
            )
            return None, 403, code, receipt
        try:
            ca = self._get_ca()
            ctx = ca.issue_host_context(host)
        except ProxyError as exc:
            status = 503 if exc.code == "MITM_CRYPTO_UNAVAILABLE" else 502
            receipt = self._blocked_receipt(
                receipt_id, now, "CONNECT", tunnel_url, "", headers, body,
                exc.code, client_ip, status=status, extra={"tunnel": True},
            )
            return None, status, exc.code, receipt
        parsed = parse_url(tunnel_url)
        receipt = self._receipt_doc(
            receipt_id, now, "CONNECT", parsed, "", headers, body, client_ip,
            status=200, response_headers={}, response_body=b"", upstream_status=None,
            blocked=False, reason_code=None, truncated=False,
            extra={"tunnel": True, "tunnel_host": host, "tunnel_port": port, "tunnel_mitm": True},
        )
        try:
            self._write_receipt(receipt)
        except ProxyError as exc:
            receipt["audit_error"] = exc.code
            return None, 502, exc.code, receipt
        return ctx, 200, "", receipt

    def handle_tunnel_request(self, authority: str, method: str, target: str,
                              headers: dict[str, str], body: bytes, client_ip: str) -> tuple[int, dict[str, str], bytes, dict]:
        """Handle one decrypted inner request from a CONNECT tunnel.

        Re-checks the CONNECT authority, inner Host header match, pinned-IP
        egress scope, method and redirects through :meth:`handle`; every inner
        request gets its own receipt with ``via_tunnel: true``.
        """
        parsed_authority = _parse_authority(authority)
        extra = {"via_tunnel": True, "tunnel_host": _safe_preview(authority, 300)}
        if parsed_authority is None:
            receipt = self._blocked_receipt(
                new_id("prc"), utc_now(), (method or "").upper(), target, "", headers, body,
                "MALFORMED_TARGET", client_ip, status=400, extra=extra,
            )
            return self._blocked_result(400, "MALFORMED_TARGET", receipt)
        host, port = parsed_authority
        if isinstance(target, str) and target.startswith("/"):
            host_display = f"[{host}]" if ":" in host else host
            port_part = "" if port == 443 else f":{port}"
            full_url = f"https://{host_display}{port_part}{target}"
            path_qs = target
        else:
            full_url = target if isinstance(target, str) else ""
            path_qs = target if isinstance(target, str) else ""
        parsed_target = parse_url(full_url)
        if parsed_target is None or parsed_target.scheme != "https":
            receipt = self._blocked_receipt(
                new_id("prc"), utc_now(), (method or "").upper(), full_url or str(target), "", headers, body,
                "MALFORMED_TARGET", client_ip, status=400, extra=extra,
            )
            return self._blocked_result(400, "MALFORMED_TARGET", receipt)
        expected_host = host.strip("[]").lower()
        if parsed_target.host != expected_host or parsed_target.port != port:
            receipt = self._blocked_receipt(
                new_id("prc"), utc_now(), (method or "").upper(), parsed_target.url, "", headers, body,
                "PROXY_TUNNEL_HOST_MISMATCH", client_ip, status=403, extra=extra,
            )
            return self._blocked_result(403, "PROXY_TUNNEL_HOST_MISMATCH", receipt)
        host_header = None
        for key, value in headers.items():
            if str(key).strip().lower() == "host":
                host_header = str(value).strip()
                break
        if host_header:
            try:
                header_url = parse_url("https://" + host_header + "/")
            except Exception:
                header_url = None
            if (
                header_url is None
                or header_url.host != expected_host
                or header_url.port != port
            ):
                receipt = self._blocked_receipt(
                    new_id("prc"), utc_now(), (method or "").upper(), parsed_target.url, "", headers, body,
                    "PROXY_TUNNEL_HOST_MISMATCH", client_ip, status=403, extra=extra,
                )
                return self._blocked_result(403, "PROXY_TUNNEL_HOST_MISMATCH", receipt)
        split = urlsplit(parsed_target.url)
        inner_path = split.path or "/"
        if split.query:
            inner_path += "?" + split.query
        return self.handle(method, parsed_target.url, inner_path, headers, body, client_ip, extra=extra)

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
        owner: RecordingProxy = self.server.owner  # type: ignore[attr-defined]
        authority = self.path
        client_ip = self.client_address[0] if self.client_address else ""
        ctx, status, code, _receipt = owner.prepare_connect(authority, client_ip)
        if ctx is None:
            body = _json_bytes({"error": code, "blocked": True})
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception:
                pass
            self.close_connection = True
            return
        try:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
        except Exception:
            self.close_connection = True
            return
        tls_sock = None
        try:
            self.connection.settimeout(15)
            tls_sock = ctx.wrap_socket(self.connection, server_side=True)
            _serve_tunnel(owner, tls_sock, authority, client_ip)
        except Exception:
            pass
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except Exception:
                    pass
            self.close_connection = True


def _serve_tunnel(owner: RecordingProxy, tls_sock: ssl.SSLSocket, authority: str, client_ip: str) -> None:
    """Read one decrypted HTTP request from a TLS tunnel and write the response."""
    tls_sock.settimeout(15)
    rfile = tls_sock.makefile("rb")
    wfile = tls_sock.makefile("wb")
    def _reject(status: int, code: str) -> None:
        payload = _json_bytes({"error": code, "blocked": True})
        reason = {400: "Bad Request", 431: "Request Header Fields Too Large"}.get(status, "Bad Request")
        wfile.write(
            f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n".encode("ascii")
            + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
            + payload
        )
        wfile.flush()
    try:
        request_line = rfile.readline(8192)
        if not request_line:
            return
        try:
            line = request_line.decode("iso-8859-1").rstrip("\r\n")
            method, target, version = line.split(" ", 2)
        except (UnicodeDecodeError, ValueError):
            payload = _json_bytes({"error": "MALFORMED_TARGET", "blocked": True})
            wfile.write(
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + payload
            )
            wfile.flush()
            return
        headers: dict[str, str] = {}
        header_bytes = 0
        while True:
            raw = rfile.readline(8192)
            if not raw:
                _reject(400, "PROXY_TUNNEL_MALFORMED_FRAMING")
                return
            if raw in (b"\r\n", b"\n"):
                break
            header_bytes += len(raw)
            if header_bytes > PROXY_MAX_REQUEST_BYTES:
                _reject(431, "PROXY_TUNNEL_HEADERS_TOO_LARGE")
                return
            text = raw.decode("iso-8859-1").rstrip("\r\n")
            if ":" in text:
                key, value = text.split(":", 1)
                headers[key.strip()] = value.strip()
        lower_headers = {k.lower(): v for k, v in headers.items()}
        if "transfer-encoding" in lower_headers:
            _reject(400, "PROXY_TUNNEL_FRAMING_UNSUPPORTED")
            return
        length_text = headers.get("Content-Length", lower_headers.get("content-length", "0")) or "0"
        try:
            length = int(length_text)
        except (TypeError, ValueError):
            _reject(400, "PROXY_TUNNEL_MALFORMED_LENGTH")
            return
        if length < 0:
            _reject(400, "PROXY_TUNNEL_MALFORMED_LENGTH")
            return
        if length > owner.max_request_bytes:
            body = b"x" * (owner.max_request_bytes + 1)
        else:
            body = rfile.read(length) if length else b""
        status, out_headers, out_body, _receipt = owner.handle_tunnel_request(
            authority, method, target, headers, body, client_ip
        )
        reason = {200: "OK", 302: "Found", 400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed", 413: "Payload Too Large", 502: "Bad Gateway", 503: "Service Unavailable"}.get(status, "Response")
        head = [f"HTTP/1.1 {int(status)} {reason}"]
        for key, value in out_headers.items():
            head.append(f"{key}: {value}")
        head.append("Connection: close")
        payload = ("\r\n".join(head) + "\r\n\r\n").encode("iso-8859-1")
        wfile.write(payload)
        if method.upper() != "HEAD":
            wfile.write(out_body)
        wfile.flush()
    finally:
        for stream in (rfile, wfile):
            try:
                stream.close()
            except Exception:
                pass


__all__ = [
    "ALLOWED_METHODS",
    "CONNECT_MODES",
    "EphemeralCA",
    "PROXY_MAX_REQUEST_BYTES",
    "PROXY_MAX_IN_MEMORY_RECEIPTS",
    "PROXY_MAX_RESPONSE_BYTES",
    "ProxyError",
    "RecordingProxy",
]
