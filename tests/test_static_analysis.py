"""Tests for V2-11 AST-based static rules."""
from __future__ import annotations

import unittest
from pathlib import Path

from aegis.static_analysis import AST_RULE_META, scan_python_ast
from aegis.tools import scan_text

LAB = Path(__file__).resolve().parent.parent / "labs" / "vulnerable_app" / "app.py"


class AstRuleTests(unittest.TestCase):
    def _rules(self, text: str) -> list[str]:
        return [hit["rule_id"] for hit in scan_python_ast(text)]

    def test_eval_and_exec_non_literal(self) -> None:
        for text in ("result = eval(user_input)\n", "exec(code)\n"):
            self.assertIn("AEGIS-AST-EVAL-001", self._rules(text), text)
        for text in ('eval("1 + 1")\n', 'exec("x = 1")\n', "eval(1)\n"):
            self.assertNotIn("AEGIS-AST-EVAL-001", self._rules(text), text)

    def test_unsafe_deserialization(self) -> None:
        positives = [
            "data = pickle.loads(blob)\n",
            "data = pickle.load(fh)\n",
            "data = yaml.load(blob)\n",
        ]
        for text in positives:
            self.assertIn("AEGIS-AST-DESER-001", self._rules(text), text)
        negatives = [
            "data = json.loads(blob)\n",
            "data = yaml.safe_load(blob)\n",
            "data = yaml.load(blob, Loader=yaml.SafeLoader)\n",
        ]
        for text in negatives:
            self.assertNotIn("AEGIS-AST-DESER-001", self._rules(text), text)

    def test_weak_hash_requires_security_use(self) -> None:
        self.assertIn("AEGIS-AST-WEAK-HASH-001", self._rules("digest = hashlib.md5(data)\n"))
        self.assertIn("AEGIS-AST-WEAK-HASH-001", self._rules("digest = hashlib.sha1(data)\n"))
        negatives = [
            "digest = hashlib.sha256(data)\n",
            "digest = hashlib.md5(data, usedforsecurity=False)\n",
        ]
        for text in negatives:
            self.assertNotIn("AEGIS-AST-WEAK-HASH-001", self._rules(text), text)

    def test_unverified_tls_context(self) -> None:
        positives = [
            "ctx = ssl._create_unverified_context()\n",
            "ctx.verify_mode = ssl.CERT_NONE\n",
            "ctx.check_hostname = False\n",
        ]
        for text in positives:
            self.assertIn("AEGIS-AST-TLS-001", self._rules(text), text)
        negatives = [
            "ctx = ssl.create_default_context()\n",
            "ctx.verify_mode = ssl.CERT_REQUIRED\n",
            "ctx.check_hostname = True\n",
        ]
        for text in negatives:
            self.assertNotIn("AEGIS-AST-TLS-001", self._rules(text), text)

    def test_syntax_error_fails_closed_but_regex_rules_still_run(self) -> None:
        broken = "def broken(:\n    return eval(x)\n"
        self.assertEqual(scan_python_ast(broken), [])
        rule_ids = [hit["rule_id"] for hit in scan_text(broken)]
        self.assertIn("AEGIS-CMD-001", rule_ids)

    def test_hits_keep_shape_redaction_and_occurrences(self) -> None:
        secret = "sk-real-secret-value-1234567890"
        source = (
            f'api_key = "{secret}"\n'
            "a = eval(x)\n"
            "b = eval(y)\n"
        )
        hits = [hit for hit in scan_text(source) if hit["rule_id"] == "AEGIS-AST-EVAL-001"]
        self.assertEqual([hit["occurrence"] for hit in hits], [0, 1])
        self.assertEqual([hit["line"] for hit in hits], [2, 3])
        self.assertEqual(hits[0]["sink_fingerprint"], hits[1]["sink_fingerprint"])
        for hit in hits:
            self.assertEqual(hit["proof_level"], "OBSERVED")
            self.assertNotIn(secret, hit["snippet"])
            for key in ("title", "severity", "vulnerability_class", "snippet",
                        "sink_fingerprint", "description", "remediation"):
                self.assertTrue(hit.get(key), key)
        for rule_id in AST_RULE_META:
            self.assertTrue(rule_id.startswith("AEGIS-AST-"))

    def test_lab_fixture_counts_unchanged_and_has_no_ast_hits(self) -> None:
        hits = scan_text(LAB.read_text(encoding="utf-8"))
        self.assertFalse([hit for hit in hits if hit["rule_id"].startswith("AEGIS-AST-")])
        self.assertEqual(len(hits), 7)


if __name__ == "__main__":
    unittest.main()
