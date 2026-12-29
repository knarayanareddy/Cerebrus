"""OpenTelemetry OTLP/HTTP JSON exporter tests with a local fake collector."""
from __future__ import annotations

import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis.telemetry import Telemetry, sanitize_attributes, traceparent


class _Collector:
    def __init__(self) -> None:
        self.requests: list[tuple[str, dict, dict]] = []
        collector = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw.decode("utf-8"))
                except ValueError:
                    body = {}
                collector.requests.append((self.path, dict(self.headers), body))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _free_port() -> int:
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


class TelemetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.collector = _Collector()
        self.addCleanup(self.collector.close)

    def test_noop_mode_sends_nothing(self) -> None:
        tel = Telemetry(None)
        with tel.span("ignored", attributes={"x": 1}) as span:
            self.assertEqual(span["name"], "ignored")
        tel.record_metric("ignored_metric", 1)
        result = tel.flush()
        self.assertFalse(result["enabled"])
        self.assertEqual(self.collector.requests, [])

    def test_spans_have_trace_parent_child_and_export_otlp_json(self) -> None:
        tel = Telemetry(self.collector.endpoint, service_name="aegis-test", headers={"X-Test": "1"})
        with tel.span("parent", attributes={"run_id": "run_1", "api_key": "sk-secretvalue1234567890"}) as parent:
            with tel.span("child", attributes={"note": "Authorization: Bearer abcdef1234567890"}) as child:
                tp = tel.last_traceparent
        self.assertEqual(parent["trace_id"], child["trace_id"])
        self.assertEqual(child["parent_span_id"], parent["span_id"])
        self.assertNotEqual(parent["span_id"], child["span_id"])
        self.assertIsNotNone(tp)
        self.assertRegex(tp, r"^00-[0-9a-f]{32}-[0-9a-f]{16}-01$")
        self.assertEqual(tp.split("-")[1], parent["trace_id"])
        tel.record_metric("aegis.run.exit_code", 2.0, unit="1", attributes={"status": "COMPLETED"})
        result = tel.flush()
        self.assertEqual(result["spans"], 2)
        self.assertEqual(result["metrics"], 1)
        self.assertEqual(result["errors"], 0)
        paths = [path for path, _headers, _body in self.collector.requests]
        self.assertIn("/v1/traces", paths)
        self.assertIn("/v1/metrics", paths)
        trace_body = next(body for path, _h, body in self.collector.requests if path == "/v1/traces")
        spans = trace_body["resourceSpans"][0]["scopeSpans"][0]["spans"]
        self.assertEqual({s["name"] for s in spans}, {"parent", "child"})
        for span in spans:
            self.assertRegex(span["traceId"], r"^[0-9a-f]{32}$")
            self.assertRegex(span["spanId"], r"^[0-9a-f]{16}$")
            self.assertNotIn("sk-secret", json.dumps(span))
            self.assertNotIn("abcdef1234567890", json.dumps(span))
        metric_body = next(body for path, _h, body in self.collector.requests if path == "/v1/metrics")
        metrics = metric_body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
        self.assertEqual(metrics[0]["name"], "aegis.run.exit_code")
        self.assertEqual(metrics[0]["gauge"]["dataPoints"][0]["asDouble"], 2.0)
        headers = next(h for path, h, _b in self.collector.requests if path == "/v1/traces")
        self.assertEqual(headers.get("X-Test"), "1")
        self.assertEqual(headers.get("Content-Type"), "application/json")

    def test_exception_marks_span_error_and_reraises(self) -> None:
        tel = Telemetry(self.collector.endpoint)
        with self.assertRaises(RuntimeError):
            with tel.span("failing") as span:
                raise RuntimeError("boom")
        self.assertEqual(span["status"]["code"], "ERROR")
        self.assertEqual(span["status"]["message"], "RuntimeError")
        tel.flush()
        body = next(b for p, _h, b in self.collector.requests if p == "/v1/traces")
        exported = body["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
        self.assertEqual(exported["status"]["code"], 2)

    def test_redaction_and_truncation_of_attributes(self) -> None:
        attrs = sanitize_attributes({
            "authorization": "Bearer abc",
            "token": "t",
            "password": "p",
            "api_key": "k",
            "Cookie": "session=x",
            "set-cookie": "sid=y",
            "safe": "value",
            "nested": "Authorization: Bearer supersecrettoken12345",
            "long": "x" * 2000,
            "number": 3,
        })
        for key in ("authorization", "token", "password", "api_key", "Cookie", "set-cookie"):
            self.assertEqual(attrs[key], "[REDACTED]")
        self.assertNotIn("supersecrettoken12345", attrs["nested"])
        self.assertLessEqual(len(attrs["long"]), 520)
        self.assertEqual(attrs["number"], 3)
        self.assertEqual(attrs["safe"], "value")

    def test_flush_failure_never_raises(self) -> None:
        tel = Telemetry(f"http://127.0.0.1:{_free_port()}", timeout=0.2)
        with tel.span("x"):
            pass
        result = tel.flush()
        self.assertTrue(result["enabled"])
        self.assertEqual(result["spans"], 0)
        self.assertGreaterEqual(result["errors"], 1)
        self.assertTrue(tel.export_errors)

    def test_from_env_respects_endpoint_and_headers(self) -> None:
        disabled = Telemetry.from_env({})
        self.assertFalse(disabled.enabled)
        env = {
            "OTEL_EXPORTER_OTLP_ENDPOINT": self.collector.endpoint,
            "OTEL_SERVICE_NAME": "svc",
            "OTEL_EXPORTER_OTLP_HEADERS": "X-Api=abc, malformed",
        }
        tel = Telemetry.from_env(env)
        self.assertTrue(tel.enabled)
        self.assertEqual(tel.service_name, "svc")
        self.assertEqual(tel.headers.get("X-Api"), "abc")

    def test_traceparent_helper(self) -> None:
        self.assertEqual(
            traceparent("0" * 32, "1" * 16),
            "00-" + "0" * 32 + "-" + "1" * 16 + "-01",
        )
        with self.assertRaises(ValueError):
            traceparent("bad", "1" * 16)


if __name__ == "__main__":
    unittest.main()
