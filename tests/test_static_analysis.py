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
        # Line/regex rule hits are unchanged. V3-05 adds bounded taint findings
        # on the lab fixture; they use distinct AEGIS-TAINT-* IDs and are
        # explicitly expected and checked below (the fixture is vulnerable).
        non_taint = [hit for hit in hits if not hit["rule_id"].startswith("AEGIS-TAINT-")]
        self.assertEqual(len(non_taint), 7)
        taint = [hit for hit in hits if hit["rule_id"].startswith("AEGIS-TAINT-")]
        self.assertTrue(taint)
        for hit in taint:
            self.assertEqual(hit["proof_level"], "OBSERVED")


class TaintRuleTests(unittest.TestCase):
    def _rules(self, text: str) -> list[str]:
        return [h["rule_id"] for h in scan_python_ast(text)]

    def test_sql_taint_positive_and_parameterized_negative(self) -> None:
        self.assertIn(
            "AEGIS-TAINT-SQL-001",
            self._rules("def search(q):\n    return cursor.execute(f\"SELECT * FROM t WHERE n = '{q}'\")\n"),
        )
        for text in (
            'cursor.execute("SELECT * FROM users WHERE name = %s", (name,))\n',
            'cursor.execute("SELECT 1")\n',
        ):
            self.assertNotIn("AEGIS-TAINT-SQL-001", self._rules(text), text)

    def test_command_taint_positive_and_sanitized_negative(self) -> None:
        self.assertIn(
            "AEGIS-TAINT-CMD-001",
            self._rules('subprocess.run("echo " + request.get("host", ""), shell=True)\n'),
        )
        self.assertIn(
            "AEGIS-TAINT-CMD-001",
            self._rules("def f(cmd):\n    return subprocess.run(cmd, shell=True)\n"),
        )
        self.assertNotIn(
            "AEGIS-TAINT-CMD-001",
            self._rules('def f(cmd):\n    return subprocess.run(["ls", cmd], shell=False)\n'),
        )
        self.assertNotIn(
            "AEGIS-TAINT-CMD-001",
            self._rules('def f(cmd):\n    return subprocess.run(shlex.quote(cmd), shell=True)\n'),
        )

    def test_path_and_xss_and_ssrf_taint(self) -> None:
        self.assertIn("AEGIS-TAINT-PATH-001", self._rules("def f(p):\n    return open(p).read()\n"))
        self.assertNotIn("AEGIS-TAINT-PATH-001", self._rules('def f(p):\n    return open("fixed.txt")\n'))
        self.assertIn(
            "AEGIS-TAINT-XSS-001",
            self._rules("def page(q):\n    return render_template_string(TEMPLATE, q=q)\n"),
        )
        self.assertNotIn(
            "AEGIS-TAINT-XSS-001",
            self._rules('return render_template_string("static literal")\n'),
        )
        self.assertIn("AEGIS-TAINT-SSRF-001", self._rules("def f(url):\n    return requests.get(url)\n"))
        self.assertNotIn("AEGIS-TAINT-SSRF-001", self._rules('requests.get("http://127.0.0.1/")\n'))

    def test_taint_hits_keep_observed_shape_and_syntax_error_fails_closed(self) -> None:
        hits = [h for h in scan_python_ast("def f(p):\n    return open(p).read()\n")
                if h["rule_id"] == "AEGIS-TAINT-PATH-001"]
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["proof_level"], "OBSERVED")
        self.assertEqual(hit["ruleset_provenance"]["engine"], "python-ast-taint")
        self.assertEqual(hit["ruleset_provenance"]["external_semgrep"], "not-run")
        for key in ("title", "severity", "vulnerability_class", "snippet", "sink_fingerprint",
                    "description", "remediation"):
            self.assertTrue(hit.get(key), key)
        self.assertEqual(scan_python_ast("def broken(:\n    open(p)\n"), [])

    def test_taint_does_not_emit_ast_rule_ids(self) -> None:
        for rule_id in scan_python_ast("def f(p):\n    return open(p).read()\n"):
            if rule_id["rule_id"].startswith("AEGIS-TAINT-"):
                self.assertNotIn(rule_id["rule_id"], AST_RULE_META)


if __name__ == "__main__":
    unittest.main()
