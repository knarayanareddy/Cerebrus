"""Tests for the extended model gateway (v1.0 additions)."""
from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis.gateway import ModelGateway, ProviderUnavailable, gateway_from_env
from aegis.providers import OpenAICompatibleProvider, ProviderError


class _FakeProvider:
    def __init__(self, name="fake", replies=None, fail_exc=None, model="m-default"):
        self.name = name
        self.replies = list(replies) if replies is not None else ["ok"]
        self.fail_exc = fail_exc
        self.model = model
        self.calls: list[dict] = []

    def complete(self, messages, *, max_tokens, model=None):
        self.calls.append({"messages": [dict(m) for m in messages], "max_tokens": max_tokens,
                           "model": model})
        if self.fail_exc is not None:
            exc = self.fail_exc() if callable(self.fail_exc) else self.fail_exc
            raise exc
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        return reply


class _LegacyProvider:
    """Provider with the old signature (no model keyword)."""

    def __init__(self, name="legacy", reply="legacy-ok"):
        self.name = name
        self.reply = reply
        self.calls = []

    def complete(self, messages, *, max_tokens):
        self.calls.append((messages, max_tokens))
        return self.reply


class GatewayV2Tests(unittest.TestCase):
    def test_redacts_messages_without_mutating_caller(self):
        provider = _FakeProvider("p", replies=["ok"])
        gw = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider})
        original = [
            {"role": "system", "content": "keep secrets out"},
            {"role": "user", "content": "password=hunter2-super-secret-token"},
        ]
        snapshot = [dict(m) for m in original]
        self.assertEqual(gw.complete("mid", original, max_tokens=10), "ok")
        self.assertEqual(original, snapshot)  # caller list untouched
        sent = provider.calls[-1]["messages"][1]["content"]
        self.assertNotIn("hunter2-super-secret-token", sent)
        self.assertIn("[REDACTED]", sent)
        self.assertTrue(gw.usage[-1]["redacted"])

    def test_allow_unredacted_and_redact_false(self):
        provider = _FakeProvider("p", replies=["ok"])
        gw = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider},
                          redact=True, allow_unredacted=True)
        gw.complete("mid", [{"role": "user", "content": "password=rawsecret123"}], max_tokens=5)
        self.assertIn("rawsecret123", provider.calls[-1]["messages"][0]["content"])
        provider2 = _FakeProvider("p", replies=["ok"])
        gw2 = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider2}, redact=False)
        gw2.complete("mid", [{"role": "user", "content": "password=rawsecret123"}], max_tokens=5)
        self.assertIn("rawsecret123", provider2.calls[-1]["messages"][0]["content"])

    def test_audit_callback_metadata_only(self):
        entries: list[dict] = []
        provider = _FakeProvider("p", replies=["x" * 40])
        gw = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider},
                          audit=entries.append, cost_per_1k_tokens={"p": 2.0})
        gw.complete("mid", [{"role": "user", "content": "password=topsecret999"}], max_tokens=5)
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertTrue(entry["ok"])
        self.assertEqual(entry["provider"], "p")
        self.assertEqual(entry["tier"], "MID")
        self.assertGreater(entry["tokens_estimated"], 0)
        self.assertGreater(entry["cost_usd"], 0)
        blob = json.dumps(entries)
        self.assertNotIn("topsecret999", blob)
        self.assertNotIn("password", blob)
        self.assertIn("at", entry)

        # Failing provider records a safe error code and never the secret.
        failing = _FakeProvider("bad", fail_exc=ProviderError("HTTP_ERROR", "key sk-secret-abc123 failed"))
        entries.clear()
        gw2 = ModelGateway(tier_map={"HIGH": ["bad"]}, providers={"bad": failing}, audit=entries.append)
        with self.assertRaises(ProviderUnavailable):
            gw2.complete("high", [{"role": "user", "content": "hi"}], max_tokens=5)
        blob = json.dumps(entries)
        self.assertNotIn("sk-secret-abc123", blob)
        self.assertTrue(any(e["ok"] is False and e["error"] == "HTTP_ERROR" for e in entries))
        # A broken audit callback must not break routing.
        def bad_audit(_entry):
            raise RuntimeError("audit down")
        gw3 = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": _FakeProvider("p")}, audit=bad_audit)
        self.assertEqual(gw3.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5), "ok")

    def test_token_budget_caps(self):
        provider = _FakeProvider("p", replies=["hello world " * 100])
        gw = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider}, max_tokens_total=10)
        with self.assertRaises(ProviderUnavailable) as ctx:
            gw.complete("mid", [{"role": "user", "content": "hello world " * 100}], max_tokens=10)
        self.assertEqual(str(ctx.exception), "BUDGET_EXCEEDED")
        self.assertGreaterEqual(gw.tokens_used, 10)
        # Subsequent call fails before any provider call.
        calls_before = len(provider.calls)
        with self.assertRaises(ProviderUnavailable) as ctx:
            gw.complete("mid", [{"role": "user", "content": "again"}], max_tokens=5)
        self.assertEqual(str(ctx.exception), "BUDGET_EXCEEDED")
        self.assertEqual(len(provider.calls), calls_before)

    def test_cost_budget_caps(self):
        provider = _FakeProvider("p", replies=["x" * 400])
        gw = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider},
                          cost_per_1k_tokens={"p": 1000.0}, max_cost_usd=0.1)
        with self.assertRaises(ProviderUnavailable) as ctx:
            gw.complete("mid", [{"role": "user", "content": "x" * 400}], max_tokens=5)
        self.assertEqual(str(ctx.exception), "BUDGET_EXCEEDED")
        self.assertGreater(gw.cost_usd, 0.1)
        with self.assertRaises(ProviderUnavailable):
            gw.complete("mid", [{"role": "user", "content": "x"}], max_tokens=5)

    def test_zero_budget_fails_before_call(self):
        provider = _FakeProvider("p")
        gw = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider}, max_tokens_total=0)
        with self.assertRaises(ProviderUnavailable):
            gw.complete("mid", [{"role": "user", "content": "x"}], max_tokens=5)
        self.assertEqual(provider.calls, [])

    def test_provider_model_pins_and_legacy_provider(self):
        pinned = _FakeProvider("p", replies=["ok"])
        gw = ModelGateway(tier_map={"HIGH": ["p:model-x"]}, providers={"p": pinned})
        gw.complete("high", [{"role": "user", "content": "hi"}], max_tokens=5)
        self.assertEqual(pinned.calls[-1]["model"], "model-x")
        self.assertEqual(gw.usage[-1]["model"], "model-x")
        # Explicit model argument overrides the pin.
        gw.complete("high", [{"role": "user", "content": "hi"}], max_tokens=5, model="model-y")
        self.assertEqual(pinned.calls[-1]["model"], "model-y")
        # Legacy providers without a model keyword still work.
        legacy = _LegacyProvider("legacy", "legacy-ok")
        gw2 = ModelGateway(tier_map={"LOW": ["legacy"]}, providers={"legacy": legacy})
        self.assertEqual(gw2.complete("low", [{"role": "user", "content": "hi"}], max_tokens=5), "legacy-ok")

    def test_failover_circuit_breaker_and_reset(self):
        bad = _FakeProvider("bad", fail_exc=ProviderError("HTTP_ERROR", "down"))
        good = _FakeProvider("good", replies=["fine"])
        gw = ModelGateway(tier_map={"HIGH": ["bad", "good"]}, providers={"bad": bad, "good": good},
                          max_failures=2)
        self.assertEqual(gw.complete("high", [{"role": "user", "content": "hi"}], max_tokens=5), "fine")
        self.assertEqual(gw.complete("high", [{"role": "user", "content": "hi"}], max_tokens=5), "fine")
        self.assertTrue(gw.is_open("bad"))
        self.assertEqual(len(bad.calls), 2)
        self.assertEqual(gw.complete("high", [{"role": "user", "content": "hi"}], max_tokens=5), "fine")
        self.assertEqual(len(bad.calls), 2)
        gw.reset_breakers()
        self.assertFalse(gw.is_open("bad"))
        self.assertEqual(gw.failures("bad"), 0)
        gw.complete("high", [{"role": "user", "content": "hi"}], max_tokens=5)
        self.assertEqual(len(bad.calls), 3)

    def test_gateway_from_env(self):
        self.assertIsNone(gateway_from_env({}))
        self.assertIsNone(gateway_from_env({"AEGIS_PROVIDER_HIGH": "openai"}))
        env = {
            "OPENAI_API_KEY": "sk-env-test-1",
            "OPENAI_MODEL": "gpt-env",
            "ANTHROPIC_API_KEY": "sk-ant-env-test-2",
            "ANTHROPIC_MODEL": "claude-env",
            "OLLAMA_MODEL": "llama-env",
            "AEGIS_PROVIDER_HIGH": "anthropic:claude-pin,openai",
            "AEGIS_PROVIDER_LOW": "ollama",
        }
        gw = gateway_from_env(env)
        self.assertIsNotNone(gw)
        self.assertEqual(set(gw.providers), {"openai", "anthropic", "ollama"})
        self.assertEqual(gw.tier_map["HIGH"], ["anthropic:claude-pin", "openai"])
        self.assertEqual(gw.tier_map["LOW"], ["ollama"])
        self.assertEqual(gw.tier_map["MID"], ["openai", "anthropic", "ollama"])
        # No secrets are stored in observable gateway attributes.
        self.assertNotIn("sk-env-test-1", repr(gw))
        self.assertNotIn("sk-ant-env-test-2", repr(gw))
        ollama_only = gateway_from_env({"OLLAMA_MODEL": "llama-env"})
        self.assertEqual(set(ollama_only.providers), {"ollama"})
        # Explicit tier config with only unknown names fails closed for that tier.
        gw2 = gateway_from_env({"OPENAI_API_KEY": "sk-x", "AEGIS_PROVIDER_HIGH": "unknown:model"})
        self.assertEqual(gw2.tier_map["HIGH"], [])
        self.assertEqual(set(gw2.providers), {"openai"})

    def test_real_provider_sees_redacted_content(self):
        captured: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                captured.append({"headers": {k.lower(): v for k, v in self.headers.items()},
                                 "body": body})
                out = json.dumps({"choices": [{"message": {"content": "done"}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            provider = OpenAICompatibleProvider(
                model="m", api_key="sk-loopback-secret-123456789",
                base_url=f"http://127.0.0.1:{server.server_address[1]}/v1",
            )
            gw = ModelGateway(tier_map={"MID": ["p"]}, providers={"p": provider},
                              audit=lambda _entry: None)
            text = gw.complete("mid", [{"role": "user", "content": "api_key=sk-live-secret-abcdef123456"}],
                               max_tokens=10)
            self.assertEqual(text, "done")
            sent = json.dumps(captured[-1]["body"])
            self.assertNotIn("sk-live-secret-abcdef123456", sent)
            self.assertIn("[REDACTED]", sent)
            self.assertEqual(captured[-1]["headers"]["authorization"], "Bearer sk-loopback-secret-123456789")
        finally:
            server.shutdown()
            server.server_close()


class _ClassifiedProvider(_FakeProvider):
    """Fake provider with an explicit external/local classification."""

    def __init__(self, name="fake", replies=None, fail_exc=None, model="m-default", external=True):
        super().__init__(name, replies, fail_exc, model)
        self.external = external


class _PolicyRoe:
    def __init__(self, external_model_content):
        self.external_model_content = external_model_content


class GatewayPolicyTests(unittest.TestCase):
    def test_policy_none_denies_external_without_calling(self):
        ext = _ClassifiedProvider("ext", replies=["should-not-run"], external=True)
        gw = ModelGateway(tier_map={"MID": ["ext"]}, providers={"ext": ext},
                          external_model_content="none")
        with self.assertRaises(ProviderUnavailable) as ctx:
            gw.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5)
        self.assertEqual(str(ctx.exception), "MODEL_CONTENT_POLICY_DENIED")
        self.assertEqual(ext.calls, [])
        self.assertEqual(gw.usage, [])

    def test_policy_none_allows_local_and_still_redacts(self):
        ext = _ClassifiedProvider("ext", replies=["ext"], external=True)
        local = _ClassifiedProvider("local", replies=["local-ok"], external=False)
        gw = ModelGateway(tier_map={"MID": ["ext", "local"]},
                          providers={"ext": ext, "local": local},
                          external_model_content="none", allow_unredacted=True)
        text = gw.complete("mid", [{"role": "user", "content": "password=topsecret-local"}], max_tokens=5)
        self.assertEqual(text, "local-ok")
        self.assertEqual(ext.calls, [])
        self.assertEqual(len(local.calls), 1)
        sent = local.calls[0]["messages"][0]["content"]
        self.assertNotIn("topsecret-local", sent)
        self.assertIn("[REDACTED]", sent)
        self.assertEqual(gw.usage[-1]["provider"], "local")
        self.assertTrue(gw.usage[-1]["redacted"])

    def test_policy_none_denies_custom_fake_without_external_attribute(self):
        fake = _FakeProvider("fake", replies=["nope"])
        self.assertFalse(hasattr(fake, "external"))
        gw = ModelGateway(tier_map={"MID": ["fake"]}, providers={"fake": fake},
                          external_model_content="none")
        with self.assertRaises(ProviderUnavailable) as ctx:
            gw.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5)
        self.assertEqual(str(ctx.exception), "MODEL_CONTENT_POLICY_DENIED")
        self.assertEqual(fake.calls, [])

    def test_policy_redacted_forces_redaction_even_with_allow_unredacted(self):
        for kwargs in ({"allow_unredacted": True}, {"redact": False}):
            with self.subTest(kwargs=kwargs):
                ext = _ClassifiedProvider("ext", replies=["ok"], external=True)
                gw = ModelGateway(tier_map={"MID": ["ext"]}, providers={"ext": ext},
                                  external_model_content="redacted", **kwargs)
                text = gw.complete("mid", [{"role": "user", "content": "api_key=rawsecret123456"}],
                                   max_tokens=5)
                self.assertEqual(text, "ok")
                sent = ext.calls[-1]["messages"][0]["content"]
                self.assertNotIn("rawsecret123456", sent)
                self.assertIn("[REDACTED]", sent)
                self.assertTrue(gw.usage[-1]["redacted"])

    def test_invalid_or_missing_policy_denies_all(self):
        for policy in ("", "bogus", "public", "local-only"):
            with self.subTest(policy=policy):
                ext = _ClassifiedProvider("ext", replies=["e"], external=True)
                local = _ClassifiedProvider("local", replies=["l"], external=False)
                gw = ModelGateway(tier_map={"MID": ["ext", "local"]},
                                  providers={"ext": ext, "local": local},
                                  external_model_content=policy)
                with self.assertRaises(ProviderUnavailable) as ctx:
                    gw.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5)
                self.assertEqual(str(ctx.exception), "MODEL_CONTENT_POLICY_DENIED")
                self.assertEqual(ext.calls, [])
                self.assertEqual(local.calls, [])

    def test_apply_roe_and_gateway_from_env_policy(self):
        ext = _ClassifiedProvider("ext", replies=["e"], external=True)
        gw = ModelGateway(tier_map={"MID": ["ext"]}, providers={"ext": ext})
        self.assertIsNone(gw.external_model_content)
        self.assertIs(gw.apply_roe(_PolicyRoe("none")), gw)
        self.assertEqual(gw.external_model_content, "none")
        with self.assertRaises(ProviderUnavailable):
            gw.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5)
        self.assertEqual(ext.calls, [])
        gw.apply_roe({"external_model_content": "redacted"})
        self.assertEqual(gw.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5), "e")
        self.assertEqual(len(ext.calls), 1)
        # A RoE without the field (or an unknown object) is fail-closed.
        gw.apply_roe(object())
        with self.assertRaises(ProviderUnavailable) as ctx:
            gw.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5)
        self.assertEqual(str(ctx.exception), "MODEL_CONTENT_POLICY_DENIED")
        gw.apply_roe("bogus")
        with self.assertRaises(ProviderUnavailable):
            gw.complete("mid", [{"role": "user", "content": "hi"}], max_tokens=5)

        env = {"OPENAI_API_KEY": "sk-env", "OLLAMA_MODEL": "llama-env"}
        from_env = gateway_from_env(env, external_model_content="none")
        self.assertIsNotNone(from_env)
        self.assertEqual(from_env.external_model_content, "none")
        self.assertIs(from_env.providers["openai"].external, True)
        self.assertIs(from_env.providers["ollama"].external, False)
        legacy = gateway_from_env(env)
        self.assertIsNone(legacy.external_model_content)

    def test_policy_denial_audit_has_no_content(self):
        entries: list[dict] = []
        ext = _ClassifiedProvider("ext", replies=["e"], external=True)
        gw = ModelGateway(tier_map={"MID": ["ext"]}, providers={"ext": ext},
                          audit=entries.append, external_model_content="none")
        with self.assertRaises(ProviderUnavailable):
            gw.complete("mid", [{"role": "user", "content": "password=auditsecret999"}], max_tokens=5)
        self.assertTrue(entries)
        self.assertEqual(entries[-1]["error"], "MODEL_CONTENT_POLICY_DENIED")
        blob = json.dumps(entries)
        self.assertNotIn("auditsecret999", blob)
        self.assertNotIn("password", blob)


if __name__ == "__main__":
    unittest.main()
