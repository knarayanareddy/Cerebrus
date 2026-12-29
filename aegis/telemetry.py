"""Minimal OpenTelemetry OTLP/HTTP JSON exporter (stdlib only).

Disabled by default.  When an endpoint is configured, spans and metrics are
buffered and sent with ``flush()`` to ``<endpoint>/v1/traces`` and
``<endpoint>/v1/metrics`` using ``Content-Type: application/json``.

Redaction is mandatory: attribute keys that look like credentials are replaced,
string values pass the shared redactor, long values are truncated, and network
export errors never raise to the caller.
"""
from __future__ import annotations

import contextlib
import json
import os
import secrets
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Iterator

from aegis import __version__
from aegis.redaction import redact_text

_SECRET_KEY_PARTS = (
    "authorization",
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "cookie",
    "set-cookie",
    "credential",
    "private_key",
)
_MAX_ATTR_STR = 512


def _now_ns() -> int:
    return time.time_ns()


def _rand_hex(nbytes: int) -> str:
    return secrets.token_hex(nbytes)


def traceparent(trace_id: str, span_id: str, *, flags: str = "01") -> str:
    """W3C traceparent header value for a trace/span id pair."""
    if not isinstance(trace_id, str) or len(trace_id) != 32 or any(c not in "0123456789abcdef" for c in trace_id):
        raise ValueError("trace_id must be 32 lowercase hex characters")
    if not isinstance(span_id, str) or len(span_id) != 16 or any(c not in "0123456789abcdef" for c in span_id):
        raise ValueError("span_id must be 16 lowercase hex characters")
    if not isinstance(flags, str) or len(flags) != 2 or any(c not in "0123456789abcdef" for c in flags):
        raise ValueError("flags must be 2 lowercase hex characters")
    return f"00-{trace_id}-{span_id}-{flags}"


def _is_secret_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return any(part in lowered for part in _SECRET_KEY_PARTS)


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return value
    if value is None:
        return ""
    text = str(value)
    redacted, _changed = redact_text(text)
    if len(redacted) > _MAX_ATTR_STR:
        marker = "...[truncated]"
        redacted = redacted[: max(0, _MAX_ATTR_STR - len(marker))] + marker
    return redacted


def sanitize_attributes(attributes: dict | None) -> dict:
    """Return attributes with secret keys and secret-like values redacted."""
    clean: dict[str, Any] = {}
    if not isinstance(attributes, dict):
        return clean
    for raw_key, raw_value in attributes.items():
        key = str(raw_key)[:128]
        if _is_secret_key(key):
            clean[key] = "[REDACTED]"
        else:
            clean[key] = _sanitize_value(raw_value)
    return clean


def _otlp_value(value: Any) -> dict:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": str(value)}


def _otlp_attributes(attributes: dict) -> list[dict]:
    return [{"key": key, "value": _otlp_value(value)} for key, value in sorted(attributes.items())]


class Telemetry:
    """Small buffered OTLP exporter.  No-op when ``endpoint`` is None/disabled."""

    def __init__(
        self,
        endpoint: str | None = None,
        *,
        service_name: str = "aegis",
        headers: dict[str, str] | None = None,
        timeout: float = 2.0,
        opener: Any = None,
        enabled: bool | None = None,
    ) -> None:
        if enabled is None:
            enabled = bool(endpoint)
        self.endpoint = str(endpoint).rstrip("/") if endpoint else None
        self.service_name = service_name or "aegis"
        self.headers = {str(k): str(v) for k, v in (headers or {}).items()}
        self.timeout = float(timeout)
        self.opener = opener
        self.enabled = bool(enabled and self.endpoint)
        self.export_errors: list[str] = []
        self._spans: list[dict] = []
        self._metrics: list[dict] = []
        self._last_trace_id: str | None = None
        self._last_span_id: str | None = None

    # -- construction helpers ------------------------------------------------

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Telemetry":
        values = os.environ if env is None else env
        endpoint = values.get("OTEL_EXPORTER_OTLP_ENDPOINT") or None
        service = values.get("OTEL_SERVICE_NAME") or "aegis"
        headers: dict[str, str] = {}
        raw_headers = values.get("OTEL_EXPORTER_OTLP_HEADERS") or ""
        for pair in raw_headers.split(","):
            if "=" in pair:
                key, value = pair.split("=", 1)
                if key.strip():
                    headers[key.strip()] = value.strip()
        return cls(endpoint, service_name=service, headers=headers, enabled=bool(endpoint))

    @property
    def last_traceparent(self) -> str | None:
        if self._last_trace_id and self._last_span_id:
            return traceparent(self._last_trace_id, self._last_span_id)
        return None

    # -- spans / metrics -----------------------------------------------------

    @contextlib.contextmanager
    def span(
        self,
        name: str,
        *,
        attributes: dict | None = None,
        trace_id: str | None = None,
        parent_span_id: str | None = None,
    ) -> Iterator[dict]:
        """Context manager yielding a span dict.  No-op recording when disabled."""
        span_trace = trace_id or self._last_trace_id or _rand_hex(16)
        span_id = _rand_hex(8)
        parent = parent_span_id if parent_span_id is not None else (
            self._last_span_id if trace_id is None or trace_id == self._last_trace_id else None
        )
        span: dict[str, Any] = {
            "trace_id": span_trace,
            "span_id": span_id,
            "parent_span_id": parent,
            "name": str(name)[:200],
            "start_time_unix_nano": _now_ns(),
            "end_time_unix_nano": None,
            "attributes": sanitize_attributes(attributes),
            "status": {"code": "OK"},
        }
        previous = (self._last_trace_id, self._last_span_id)
        self._last_trace_id, self._last_span_id = span_trace, span_id
        try:
            yield span
        except BaseException as exc:
            span["status"] = {"code": "ERROR", "message": type(exc).__name__[:120]}
            raise
        finally:
            span["end_time_unix_nano"] = _now_ns()
            self._last_trace_id, self._last_span_id = previous
            if self.enabled:
                self._spans.append(span)

    def record_metric(self, name: str, value: float, *, unit: str = "1", attributes: dict | None = None) -> None:
        if not self.enabled:
            return
        try:
            numeric = float(value)
        except (TypeError, ValueError):
            return
        self._metrics.append(
            {
                "name": str(name)[:200],
                "unit": str(unit or "1")[:32],
                "value": numeric,
                "attributes": sanitize_attributes(attributes),
                "time_unix_nano": _now_ns(),
            }
        )

    # -- export --------------------------------------------------------------

    def _resource(self) -> dict:
        return {
            "attributes": _otlp_attributes(
                {"service.name": self.service_name, "service.version": __version__}
            )
        }

    def traces_payload(self) -> dict:
        spans = []
        for span in self._spans:
            item: dict[str, Any] = {
                "traceId": span["trace_id"],
                "spanId": span["span_id"],
                "name": span["name"],
                "kind": 1,
                "startTimeUnixNano": str(span["start_time_unix_nano"]),
                "endTimeUnixNano": str(span["end_time_unix_nano"] or span["start_time_unix_nano"]),
                "attributes": _otlp_attributes(span.get("attributes") or {}),
                "status": {"code": 2 if (span.get("status") or {}).get("code") == "ERROR" else 1},
            }
            if span.get("parent_span_id"):
                item["parentSpanId"] = span["parent_span_id"]
            spans.append(item)
        return {
            "resourceSpans": [
                {
                    "resource": self._resource(),
                    "scopeSpans": [
                        {
                            "scope": {"name": "aegis", "version": __version__},
                            "spans": spans,
                        }
                    ],
                }
            ]
        }

    def metrics_payload(self) -> dict:
        metrics = []
        for metric in self._metrics:
            metrics.append(
                {
                    "name": metric["name"],
                    "unit": metric["unit"],
                    "gauge": {
                        "dataPoints": [
                            {
                                "asDouble": metric["value"],
                                "timeUnixNano": str(metric["time_unix_nano"]),
                                "attributes": _otlp_attributes(metric.get("attributes") or {}),
                            }
                        ]
                    },
                }
            )
        return {
            "resourceMetrics": [
                {
                    "resource": self._resource(),
                    "scopeMetrics": [
                        {
                            "scope": {"name": "aegis", "version": __version__},
                            "metrics": metrics,
                        }
                    ],
                }
            ]
        }

    def _post(self, url: str, payload: dict) -> bool:
        data = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8")
        headers = {"Content-Type": "application/json", "User-Agent": "aegis-telemetry"}
        headers.update(self.headers)
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            if self.opener is None:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    response.read(4096)
            else:
                response = self.opener.open(request, timeout=self.timeout)
                try:
                    response.read(4096)
                finally:
                    close = getattr(response, "close", None)
                    if callable(close):
                        close()
            return True
        except Exception as exc:
            self.export_errors.append(f"{type(exc).__name__}: {getattr(exc, 'code', '')}")
            return False

    def flush(self) -> dict:
        """Send buffered spans and metrics.  Never raises."""
        if not self.enabled or not self.endpoint:
            return {"enabled": False, "spans": 0, "metrics": 0, "errors": 0}
        sent_spans = 0
        sent_metrics = 0
        errors_before = len(self.export_errors)
        try:
            if self._spans:
                payload = self.traces_payload()
                if self._post(f"{self.endpoint}/v1/traces", payload):
                    sent_spans = len(self._spans)
                self._spans = []
            if self._metrics:
                payload = self.metrics_payload()
                if self._post(f"{self.endpoint}/v1/metrics", payload):
                    sent_metrics = len(self._metrics)
                self._metrics = []
        except Exception as exc:  # never raise to caller
            self.export_errors.append(type(exc).__name__)
        return {
            "enabled": True,
            "spans": sent_spans,
            "metrics": sent_metrics,
            "errors": len(self.export_errors) - errors_before,
        }


__all__ = [
    "Telemetry",
    "sanitize_attributes",
    "traceparent",
]
