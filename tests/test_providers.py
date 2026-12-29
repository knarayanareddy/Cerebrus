"""Tests for the real HTTP model providers (loopback servers only)."""
from __future__ import annotations

import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis.providers import (
    AnthropicProvider,
    OllamaProvider,
    OpenAICompatibleProvider,
    ProviderError,
    StaticProvider,
)

SECRET_KEY = "sk-test-openai-secret-0123456789"
ANTHROPIC_KEY = "sk-ant-test-secret-0123456789"


class _Recorder:
    def __init__(self) -> None:
        self.requests: list[dict] = []


def _make_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class _Handler(BaseHTTPRequestHandler):
    recorder: _Recorder = _Recorder()

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send(self, status: int, payload: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = None
        self.recorder.requests.append({
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        })
        if self.path == "/v1/chat/completions":
            if self.headers.get("Authorization") != f"Bearer {SECRET_KEY}":
                self._send(401, b'{"error": "bad key"}')
                return
            self._send(200, json.dumps({
                "choices": [{"message": {"role": "assistant", "content": "hello from openai"}}]
            }).encode("utf-8"))
            return
        if self.path == "/v1/messages":
            if self.headers.get("x-api-key") != ANTHROPIC_KEY:
                self._send(403, b'{"error": "bad key"}')
                return
            if self.headers.get("anthropic-version") != "2023-06-01":
                self._send(400, b'{"error": "missing version"}')
                return
            self._send(200, json.dumps({
                "content": [{"type": "text", "text": "hello "}, {"type": "text", "text": "anthropic"}]
            }).encode("utf-8"))
            return
        if self.path == "/api/chat":
            self._send(200, json.dumps({
                "message": {"role": "assistant", "content": "hello from ollama"}
            }).encode("utf-8"))
            return
        if self.path == "/slow/v1/chat/completions":
            time.sleep(0.6)
            self._send(200, b'{"choices":[{"message":{"content":"late"}}]}')
            return
        if self.path == "/badjson/v1/chat/completions":
            self._send(200, b"this is not json", "text/plain")
            return
        if self.path == "/missing/v1/chat/completions":
            self._send(200, b'{"choices": []}')
            return
        self._send(404, b'{"error": "not found"}')


class _FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        return self._body if size < 0 else self._body[:size]

    def close(self) -> None:
        self.closed = True


class ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _Handler.recorder = _Recorder()
        cls.server = _make_server(_Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Handler.recorder.requests.clear()

    def test_openai_success_and_request_shape(self):
        provider = OpenAICompatibleProvider(model="gpt-test", api_key=SECRET_KEY, base_url=f"{self.base}/v1")
        text = provider.complete([{"role": "user", "content": "hi"}], max_tokens=64)
        self.assertEqual(text, "hello from openai")
        req = _Handler.recorder.requests[-1]
        self.assertEqual(req["path"], "/v1/chat/completions")
        self.assertEqual(req["headers"]["authorization"], f"Bearer {SECRET_KEY}")
        self.assertEqual(req["body"]["model"], "gpt-test")
        self.assertEqual(req["body"]["max_tokens"], 64)
        self.assertEqual(req["body"]["messages"], [{"role": "user", "content": "hi"}])
        # Model pin overrides the configured model for one call.
        provider.complete([{"role": "user", "content": "hi"}], max_tokens=8, model="gpt-pin")
        self.assertEqual(_Handler.recorder.requests[-1]["body"]["model"], "gpt-pin")

    def test_openai_env_key_read_at_call_time(self):
        old = os.environ.pop("AEGIS_TEST_OPENAI_KEY", None)
        try:
            provider = OpenAICompatibleProvider(
                model="gpt-test", api_key=None, api_key_env="AEGIS_TEST_OPENAI_KEY",
                base_url=f"{self.base}/v1",
            )
            with self.assertRaises(ProviderError) as ctx:
                provider.complete([{"role": "user", "content": "hi"}], max_tokens=8)
            self.assertEqual(ctx.exception.code, "API_KEY_MISSING")
            os.environ["AEGIS_TEST_OPENAI_KEY"] = SECRET_KEY
            self.assertEqual(provider.complete([{"role": "user", "content": "hi"}], max_tokens=8),
                             "hello from openai")
        finally:
            os.environ.pop("AEGIS_TEST_OPENAI_KEY", None)
            if old is not None:
                os.environ["AEGIS_TEST_OPENAI_KEY"] = old

    def test_openai_http_error_does_not_leak_key_or_body(self):
        provider = OpenAICompatibleProvider(model="gpt-test", api_key="wrong-key-1234567890",
                                            base_url=f"{self.base}/v1")
        with self.assertRaises(ProviderError) as ctx:
            provider.complete([{"role": "user", "content": "hi"}], max_tokens=8)
        self.assertEqual(ctx.exception.code, "HTTP_ERROR")
        text = str(ctx.exception)
        self.assertNotIn("wrong-key-1234567890", text)
        self.assertNotIn("bad key", text)

    def test_openai_bad_json_and_missing_content(self):
        provider = OpenAICompatibleProvider(model="gpt-test", api_key=SECRET_KEY,
                                            base_url=f"{self.base}/badjson/v1")
        with self.assertRaises(ProviderError) as ctx:
            provider.complete([{"role": "user", "content": "hi"}], max_tokens=8)
        self.assertEqual(ctx.exception.code, "PROVIDER_BAD_RESPONSE")
        provider = OpenAICompatibleProvider(model="gpt-test", api_key=SECRET_KEY,
                                            base_url=f"{self.base}/missing/v1")
        with self.assertRaises(ProviderError) as ctx:
            provider.complete([{"role": "user", "content": "hi"}], max_tokens=8)
        self.assertEqual(ctx.exception.code, "PROVIDER_BAD_RESPONSE")

    def test_openai_timeout(self):
        provider = OpenAICompatibleProvider(model="gpt-test", api_key=SECRET_KEY,
                                            base_url=f"{self.base}/slow/v1", timeout=0.1)
        with self.assertRaises(ProviderError) as ctx:
            provider.complete([{"role": "user", "content": "hi"}], max_tokens=8)
        self.assertEqual(ctx.exception.code, "PROVIDER_TIMEOUT")

    def test_anthropic_success_splits_system_messages(self):
        provider = AnthropicProvider(model="claude-test", api_key=ANTHROPIC_KEY, base_url=self.base)
        text = provider.complete(
            [
                {"role": "system", "content": "be careful"},
                {"role": "user", "content": "hello"},
                {"role": "assistant", "content": "hi"},
            ],
            max_tokens=100,
        )
        self.assertEqual(text, "hello anthropic")
        req = _Handler.recorder.requests[-1]
        self.assertEqual(req["path"], "/v1/messages")
        self.assertEqual(req["headers"]["x-api-key"], ANTHROPIC_KEY)
        self.assertEqual(req["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual(req["body"]["model"], "claude-test")
        self.assertEqual(req["body"]["system"], "be careful")
        self.assertEqual(req["body"]["messages"], [
            {"role": "user", "content": "hello"},
            {"role": "assistant", "content": "hi"},
        ])

    def test_anthropic_missing_key_and_bad_key(self):
        old = os.environ.pop("ANTHROPIC_API_KEY", None)
        try:
            provider = AnthropicProvider(model="claude-test", api_key=None, base_url=self.base)
            with self.assertRaises(ProviderError) as ctx:
                provider.complete([{"role": "user", "content": "x"}], max_tokens=8)
            self.assertEqual(ctx.exception.code, "API_KEY_MISSING")
        finally:
            if old is not None:
                os.environ["ANTHROPIC_API_KEY"] = old
        provider = AnthropicProvider(model="claude-test", api_key="bad-ant-key-123456", base_url=self.base)
        with self.assertRaises(ProviderError) as ctx:
            provider.complete([{"role": "user", "content": "x"}], max_tokens=8)
        self.assertEqual(ctx.exception.code, "HTTP_ERROR")
        self.assertNotIn("bad-ant-key-123456", str(ctx.exception))

    def test_ollama_success_and_request_shape(self):
        provider = OllamaProvider(model="llama-test", base_url=self.base)
        text = provider.complete([{"role": "user", "content": "hi"}], max_tokens=32)
        self.assertEqual(text, "hello from ollama")
        req = _Handler.recorder.requests[-1]
        self.assertEqual(req["path"], "/api/chat")
        self.assertEqual(req["body"]["model"], "llama-test")
        self.assertIs(req["body"]["stream"], False)
        self.assertEqual(req["body"]["messages"], [{"role": "user", "content": "hi"}])
        self.assertNotIn("authorization", req["headers"])

    def test_invalid_base_url_and_repr_hide_key(self):
        with self.assertRaises(ProviderError) as ctx:
            OpenAICompatibleProvider(model="m", api_key="k", base_url="ftp://example.com")
        self.assertEqual(ctx.exception.code, "INVALID_BASE_URL")
        with self.assertRaises(ProviderError) as ctx:
            OpenAICompatibleProvider(model="m", api_key="k", base_url="http://user:pass@127.0.0.1:1/v1")
        self.assertEqual(ctx.exception.code, "INVALID_BASE_URL")
        provider = OpenAICompatibleProvider(model="m", api_key=SECRET_KEY, base_url=self.base)
        self.assertNotIn(SECRET_KEY, repr(provider))
        self.assertNotIn(SECRET_KEY, str(provider))

    def test_injectable_opener_and_unreachable(self):
        captured: dict = {}

        def opener(request, timeout=30.0):
            captured["url"] = request.full_url
            captured["auth"] = request.get_header("Authorization")
            captured["body"] = json.loads(request.data.decode("utf-8"))
            captured["timeout"] = timeout
            return _FakeResponse(200, json.dumps(
                {"choices": [{"message": {"content": "fake"}}]}).encode("utf-8"))

        provider = OpenAICompatibleProvider(model="m", api_key=SECRET_KEY,
                                            base_url="http://127.0.0.1:9/v1", timeout=3.0, opener=opener)
        self.assertEqual(provider.complete([{"role": "user", "content": "x"}], max_tokens=5), "fake")
        self.assertEqual(captured["url"], "http://127.0.0.1:9/v1/chat/completions")
        self.assertEqual(captured["auth"], f"Bearer {SECRET_KEY}")
        self.assertEqual(captured["timeout"], 3.0)
        # Unreachable port is reported as a safe error.
        unreachable = OpenAICompatibleProvider(model="m", api_key=SECRET_KEY,
                                               base_url="http://127.0.0.1:9/v1", timeout=1.0)
        with self.assertRaises(ProviderError) as ctx:
            unreachable.complete([{"role": "user", "content": "x"}], max_tokens=5)
        self.assertIn(ctx.exception.code, ("PROVIDER_UNREACHABLE", "PROVIDER_ERROR"))

    def test_invalid_messages_and_max_tokens(self):
        provider = OpenAICompatibleProvider(model="m", api_key=SECRET_KEY, base_url=f"{self.base}/v1")
        with self.assertRaises(ProviderError) as ctx:
            provider.complete([], max_tokens=8)
        self.assertEqual(ctx.exception.code, "INVALID_MESSAGES")
        with self.assertRaises(ProviderError) as ctx:
            provider.complete([{"role": "user", "content": "x"}], max_tokens=0)
        self.assertEqual(ctx.exception.code, "INVALID_MAX_TOKENS")

    def test_static_provider(self):
        provider = StaticProvider("s", "reply", model="m")
        self.assertEqual(provider.complete([{"role": "user", "content": "q"}], max_tokens=4), "reply")
        self.assertEqual(provider.calls[-1]["model"], "m")

    def test_external_classification(self):
        self.assertIs(OpenAICompatibleProvider(model="m", api_key=SECRET_KEY).external, True)
        self.assertIs(AnthropicProvider(model="m", api_key=ANTHROPIC_KEY).external, True)
        self.assertIs(OllamaProvider(model="m").external, False)
        self.assertIs(StaticProvider().external, False)


if __name__ == "__main__":
    unittest.main()
