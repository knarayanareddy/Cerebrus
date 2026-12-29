"""Tests for secret redaction and truncation."""
from __future__ import annotations

import unittest

from aegis.redaction import (
    REDACTED,
    redact_structure,
    redact_structure_with_flag,
    redact_text,
    truncate_text,
)

LAB_KEY = "sk-lab-not-a-real-key-0123456789"


class RedactTextTests(unittest.TestCase):
    def assert_redacted(self, text: str, secret: str, expected_fragment: str | None = None) -> str:
        out, changed = redact_text(text)
        self.assertTrue(changed, f"expected change for {text!r}")
        self.assertNotIn(secret, out, f"secret leaked in {out!r}")
        if expected_fragment is not None:
            self.assertIn(expected_fragment, out)
        return out

    def test_clean_text_is_unchanged(self):
        text = "status=200 ok\nfunction greet(name) { return name; }\n"
        out, changed = redact_text(text)
        self.assertFalse(changed)
        self.assertEqual(out, text)

    def test_openai_style_lab_key(self):
        out = self.assert_redacted(f'API_KEY = "{LAB_KEY}"', LAB_KEY)
        self.assertIn(REDACTED, out)

    def test_aws_access_key(self):
        self.assert_redacted("aws id AKIAIOSFODNN7EXAMPLE here", "AKIAIOSFODNN7EXAMPLE", "REDACTED_AWS_KEY")

    def test_github_token(self):
        token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        self.assert_redacted(f"leaked {token} in log", token, "REDACTED_GITHUB_TOKEN")

    def test_slack_token(self):
        token = "xoxb-1234567890-abcdefghij"
        self.assert_redacted(f"slack {token}", token, "REDACTED_SLACK_TOKEN")

    def test_jwt(self):
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        self.assert_redacted(f"Bearer header value {token}", token, "REDACTED_JWT")

    def test_private_key_block(self):
        block = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEA1234567890abcdef\n"
            "-----END RSA PRIVATE KEY-----"
        )
        out = self.assert_redacted(f"key is:\n{block}\nafter", "MIIEowIBAAKCAQEA1234567890abcdef", "REDACTED PRIVATE KEY")
        self.assertIn("after", out)

    def test_authorization_bearer(self):
        self.assert_redacted("Authorization: Bearer abcdef1234567890", "abcdef1234567890", "Bearer [REDACTED]")

    def test_plain_bearer(self):
        self.assert_redacted("sent bearer abcdefgh12345 header", "abcdefgh12345")

    def test_url_credentials(self):
        out = self.assert_redacted("https://user:s3cr3tPw@example.test/path", "s3cr3tPw")
        self.assertIn("https://[REDACTED]@example.test/path", out)

    def test_password_equals(self):
        out = self.assert_redacted('password = "hunter2"', "hunter2")
        self.assertIn('password = "[REDACTED]"', out)

    def test_password_unquoted(self):
        out = self.assert_redacted("password=supersecret\nuser=bob", "supersecret", "password=[REDACTED]")
        self.assertIn("user=bob", out)

    def test_yaml_api_key(self):
        self.assert_redacted("api_key: abcd1234efgh", "abcd1234efgh", "api_key: [REDACTED]")

    def test_json_password(self):
        out = self.assert_redacted('{"user": "bob", "password": "hunter2", "ok": true}', "hunter2")
        self.assertIn('"password": "[REDACTED]"', out)
        self.assertIn('"user": "bob"', out)

    def test_escaped_json_password(self):
        raw = 'body=\\"{\\\\\\"password\\\\\\": \\\\\\"hunter2\\\\\\"}\\"'
        # Simpler literal escaped form:  \"password\": \"hunter2\"
        text = 'payload {\\"password\\": \\"hunter2\\", \\"user\\": \\"bob\\"}'
        out = self.assert_redacted(text, "hunter2")
        self.assertIn('\\"password\\": \\"[REDACTED]\\"', out)
        self.assertIn('\\"user\\": \\"bob\\"', out)
        self.assertIsInstance(raw, str)

    def test_set_cookie_header_hides_value_keeps_flags(self):
        line = "Set-Cookie: session=SUPERSECRET; HttpOnly; Secure; Path=/"
        out = self.assert_redacted(line, "SUPERSECRET")
        self.assertEqual(out, "Set-Cookie: session=[REDACTED]; HttpOnly; Secure; Path=/")

    def test_cookie_request_header_redacts_each_value(self):
        line = "Cookie: a=first; b=second"
        out = self.assert_redacted(line, "second")
        self.assertNotIn("first", out)
        self.assertIn("a=[REDACTED]", out)
        self.assertIn("b=[REDACTED]", out)

    def test_json_cookie_and_authorization(self):
        out = self.assert_redacted('{"set-cookie": "session=abc123; HttpOnly", "Authorization": "Bearer xyz987654"}', "abc123")
        self.assertIn('"set-cookie": "[REDACTED]"', out)
        self.assertIn('"Authorization": "[REDACTED]"', out)

    def test_redaction_is_idempotent(self):
        text = f'password = "hunter2"\nAPI_KEY = "{LAB_KEY}"\nAuthorization: Bearer abcdef1234567890'
        once, changed1 = redact_text(text)
        twice, changed2 = redact_text(once)
        self.assertTrue(changed1)
        self.assertFalse(changed2)
        self.assertEqual(once, twice)

    def test_redaction_hides_secret_even_with_escaped_quotes(self):
        text = f'log: \\"api_key\\": \\"{LAB_KEY}\\" done'
        out, changed = redact_text(text)
        self.assertTrue(changed)
        self.assertNotIn(LAB_KEY, out)


class TruncateTests(unittest.TestCase):
    def test_short_text_unchanged(self):
        self.assertEqual(truncate_text("hello", 10), "hello")

    def test_truncates_cleanly_with_marker(self):
        text = "a" * 100
        out = truncate_text(text, 30)
        self.assertTrue(out.endswith("\n[truncated]"))
        self.assertLessEqual(len(out.encode("utf-8")), 30)

    def test_utf8_boundary_not_split(self):
        text = "é" * 20  # 40 bytes
        out = truncate_text(text, 25)
        self.assertLessEqual(len(out.encode("utf-8")), 25)
        self.assertTrue(out.endswith("\n[truncated]"))
        out.encode("utf-8")  # must not raise

    def test_emoji_multibyte(self):
        text = "🙂" * 10  # 40 bytes
        out = truncate_text(text, 20)
        self.assertLessEqual(len(out.encode("utf-8")), 20)
        self.assertNotIn("\ufffd", out)

    def test_non_positive_limit(self):
        self.assertEqual(truncate_text("abc", 0), "")
        self.assertEqual(truncate_text("abc", -5), "")


class RedactStructureTests(unittest.TestCase):
    def test_nested_strings_and_keys(self):
        data = {
            "password": "hunter2",
            "nested": {"note": "Bearer abcdef1234567890", "list": [f"key {LAB_KEY}"]},
            "count": 3,
            "flag": True,
            "empty": "",
        }
        out = redact_structure(data)
        self.assertEqual(out["password"], REDACTED)
        self.assertNotIn("abcdef1234567890", out["nested"]["note"])
        self.assertNotIn(LAB_KEY, out["nested"]["list"][0])
        self.assertEqual(out["count"], 3)
        self.assertIs(out["flag"], True)
        self.assertEqual(out["empty"], "")

    def test_original_not_mutated(self):
        data = {"password": "hunter2", "nested": {"token": "t"}}
        _ = redact_structure_with_flag(data)
        self.assertEqual(data["password"], "hunter2")
        self.assertEqual(data["nested"]["token"], "t")

    def test_flag_reports_change(self):
        _, changed = redact_structure_with_flag({"api_key": "abc"})
        self.assertTrue(changed)
        _, changed_clean = redact_structure_with_flag({"host": "example.test"})
        self.assertFalse(changed_clean)


if __name__ == "__main__":
    unittest.main()
