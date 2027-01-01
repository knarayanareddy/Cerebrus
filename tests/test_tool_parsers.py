"""V3-05 versioned tool output parser tests (golden, malformed, partial, timeout)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from aegis.coverage import scan_accounting, truncation_reasons
from aegis.store import Store
from aegis.tool_parsers import (
    PARSER_CONTRACT_VERSION,
    TOOL_PARSERS,
    dedupe_findings,
    parse_nmap_xml,
    parse_nuclei_jsonl,
    parse_semgrep_json,
    parse_sqlmap_json,
    parse_tool_output,
    record_tool_coverage,
)

NUCLEI_GOLDEN = "\n".join([
    json.dumps({
        "template-id": "CVE-2024-0001",
        "info": {"name": "Example template", "severity": "high", "tags": ["cve", "xss"]},
        "matched-at": "http://127.0.0.1:8080/search?q=x",
        "matcher-name": "body",
        "type": "http",
        "extracted-results": ["token=abc"],
    }),
    json.dumps({
        "template-id": "tech-detect",
        "info": {"name": "Tech detect", "severity": "info", "tags": ["tech"]},
        "matched-at": "http://127.0.0.1:8080/",
        "type": "http",
    }),
]) + "\n"

SQLMAP_GOLDEN = json.dumps({
    "data": [
        {
            "type": "boolean-based blind",
            "parameter": "q",
            "payload": "q=1' AND 1=1--",
            "dbms": "SQLite",
            "target": {"url": "http://127.0.0.1:8080/search?q=1"},
            "technique": "AND boolean-based blind",
        }
    ]
})

SEMGREP_GOLDEN = json.dumps({
    "version": "1.95.0",
    "results": [
        {
            "check_id": "aegis.taint.sql-format",
            "path": "app.py",
            "start": {"line": 12, "col": 5},
            "end": {"line": 12, "col": 30},
            "extra": {
                "severity": "ERROR",
                "message": "Untrusted data reaches SQL sink",
                "lines": "cursor.execute(f\"SELECT ... {q}\")",
                "fingerprint": "abc123",
                "metadata": {"tags": ["taint"], "title": "SQL taint flow"},
            },
        }
    ],
    "errors": [],
})

NMAP_GOLDEN = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -Pn -n -T4 --top-ports 100 -- 127.0.0.1">
  <host>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http" product="AEGIS lab"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


class ParserContractTests(unittest.TestCase):
    def test_registry_and_contract_version(self) -> None:
        self.assertEqual(PARSER_CONTRACT_VERSION, "aegis-tool-parser-v1")
        self.assertEqual(
            set(TOOL_PARSERS),
            {"nuclei.scan", "sqlmap.test", "semgrep.scan", "nmap.scan"},
        )
        with self.assertRaises(ValueError):
            parse_tool_output("unknown.tool", "{}")

    def test_nuclei_golden_normalizes_findings_and_marks_clean(self) -> None:
        doc = parse_tool_output("nuclei.scan", NUCLEI_GOLDEN)
        self.assertEqual(doc["status"], "ok")
        self.assertTrue(doc["coverage"]["complete"])
        self.assertEqual(len(doc["findings"]), 2)
        high = next(f for f in doc["findings"] if f["rule_id"] == "NUCLEI-CVE-2024-0001")
        self.assertEqual(high["severity"], "high")
        self.assertEqual(high["proof_level"], "OBSERVED")
        self.assertEqual(high["asset"], "http://127.0.0.1:8080")
        self.assertEqual(high["source"]["parser_version"], "nuclei-jsonl-1")
        self.assertTrue(high["dedup_key"].startswith("sha256:"))
        self.assertEqual(doc["facts"][0]["kind"], "nuclei_match")

    def test_sqlmap_golden(self) -> None:
        doc = parse_sqlmap_json(SQLMAP_GOLDEN, asset="repo:local/test")
        self.assertEqual(doc["status"], "ok")
        self.assertFalse(doc["coverage"]["incomplete"])
        finding = doc["findings"][0]
        self.assertEqual(finding["rule_id"], "SQLMAP-BOOLEAN-BASED BLIND")
        self.assertEqual(finding["vulnerability_class"], "sql_injection")
        self.assertEqual(finding["proof_level"], "OBSERVED")
        self.assertEqual(finding["asset"], "repo:local/test")
        self.assertIn("q=1", finding["location"]["url"])

    def test_semgrep_golden_carries_taint_provenance(self) -> None:
        doc = parse_tool_output("semgrep.scan", SEMGREP_GOLDEN, asset="repo:local/test")
        self.assertEqual(doc["status"], "ok")
        finding = doc["findings"][0]
        self.assertEqual(finding["rule_id"], "aegis.taint.sql-format")
        self.assertEqual(finding["vulnerability_class"], "taint_flow")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(finding["location"]["file"], "app.py")
        self.assertEqual(finding["location"]["line"], 12)
        self.assertEqual(finding["source"]["ruleset_version"], "unpinned")
        self.assertEqual(finding["proof_level"], "OBSERVED")

    def test_nmap_multihost_with_explicit_asset_counts_hosts(self) -> None:
        xml = (
            "<nmaprun><host><address addr=\"10.0.0.1\"/><ports>"
            "<port protocol=\"tcp\" portid=\"22\"><state state=\"open\"/><service name=\"ssh\"/></port>"
            "</ports></host><host><address addr=\"10.0.0.2\"/><ports>"
            "<port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/><service name=\"http\"/></port>"
            "</ports></host></nmaprun>"
        )
        doc = parse_tool_output("nmap.scan", xml, asset="host:range")
        self.assertEqual(doc["status"], "ok")
        self.assertTrue(doc["coverage"]["complete"])
        self.assertEqual(doc["coverage"]["record_count"], 2)
        self.assertEqual(len(doc["facts"]), 2)

    def test_nmap_golden_emits_facts_only(self) -> None:
        doc = parse_tool_output("nmap.scan", NMAP_GOLDEN, asset="repo:local/test")
        self.assertEqual(doc["status"], "ok")
        self.assertEqual(doc["findings"], [])
        self.assertEqual(len(doc["facts"]), 1)
        self.assertEqual(doc["facts"][0]["port"], 8080)
        self.assertEqual(doc["facts"][0]["service"], "http")

    def test_dedupe_keys_are_stable_across_runs(self) -> None:
        first = parse_nuclei_jsonl(NUCLEI_GOLDEN)
        second = parse_nuclei_jsonl(NUCLEI_GOLDEN)
        self.assertEqual(
            [f["dedup_key"] for f in first["findings"]],
            [f["dedup_key"] for f in second["findings"]],
        )
        merged = dedupe_findings(first["findings"] + second["findings"])
        self.assertEqual(len(merged), 2)

    def test_secrets_in_output_are_redacted(self) -> None:
        secret = "sk-real-secret-value-1234567890"
        line = json.dumps({
            "template-id": "t1",
            "info": {"name": f"secret {secret}", "severity": "low"},
            "matched-at": "http://127.0.0.1/",
            "extracted-results": [f"api_key={secret}"],
        })
        doc = parse_nuclei_jsonl(line)
        blob = json.dumps(doc)
        self.assertNotIn(secret, blob)
        self.assertIn("[REDACTED]", blob)

    def test_never_emits_validated_or_impact_findings(self) -> None:
        for doc in (
            parse_nuclei_jsonl(NUCLEI_GOLDEN),
            parse_sqlmap_json(SQLMAP_GOLDEN),
            parse_semgrep_json(SEMGREP_GOLDEN),
            parse_nmap_xml(NMAP_GOLDEN),
        ):
            for finding in doc["findings"]:
                self.assertEqual(finding["proof_level"], "OBSERVED")
                self.assertNotIn(finding.get("status"), ("VALIDATED", "IMPACT_DEMONSTRATED"))


class ParserFailureTests(unittest.TestCase):
    def test_malformed_json_fails_closed_without_findings(self) -> None:
        for tool, payload in (
            ("nuclei.scan", "{not json\n"),
            ("sqlmap.test", "{not json"),
            ("semgrep.scan", "{not json"),
            ("nmap.scan", "<nmaprun><host>"),
        ):
            with self.subTest(tool=tool):
                doc = parse_tool_output(tool, payload)
                self.assertEqual(doc["status"], "malformed")
                self.assertFalse(doc["coverage"]["complete"])
                self.assertEqual(doc["findings"], [])
                self.assertTrue(doc["coverage"]["reasons"])

    def test_partial_jsonl_keeps_valid_records_and_marks_partial(self) -> None:
        text = NUCLEI_GOLDEN + "{broken\n\n" + json.dumps({"no_template": True}) + "\n"
        doc = parse_nuclei_jsonl(text)
        self.assertEqual(doc["status"], "partial")
        self.assertTrue(doc["coverage"]["incomplete"])
        self.assertEqual(doc["coverage"]["dropped_records"], 2)
        self.assertEqual(len(doc["findings"]), 2)
        self.assertTrue(any("malformed_records:2" in reason for reason in doc["coverage"]["reasons"]))

    def test_semgrep_parser_errors_mark_incomplete(self) -> None:
        payload = json.loads(SEMGREP_GOLDEN)
        payload["errors"] = [{"type": "PartialParsing", "path": "broken.py"}]
        doc = parse_semgrep_json(json.dumps(payload))
        self.assertEqual(doc["status"], "partial")
        self.assertTrue(doc["coverage"]["incomplete"])
        self.assertTrue(any("parser_errors:1" in reason for reason in doc["coverage"]["reasons"]))
        self.assertEqual(len(doc["findings"]), 1)

    def test_timeout_and_truncation_mark_incomplete_even_for_clean_output(self) -> None:
        clean = parse_tool_output("nuclei.scan", NUCLEI_GOLDEN, timed_out=True)
        self.assertFalse(clean["coverage"]["complete"])
        self.assertIn("parser:timed_out", clean["coverage"]["reasons"])
        truncated = parse_tool_output("semgrep.scan", SEMGREP_GOLDEN, truncated=True)
        self.assertFalse(truncated["coverage"]["complete"])
        self.assertIn("parser:truncated", truncated["coverage"]["reasons"])

    def test_empty_output_is_explicit_not_clean(self) -> None:
        doc = parse_tool_output("nuclei.scan", "")
        self.assertEqual(doc["status"], "empty")
        self.assertTrue(doc["coverage"]["incomplete"])
        self.assertIn("nuclei:empty_output", doc["coverage"]["reasons"])

    def test_coverage_ledger_surfaces_parser_incompleteness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(os.path.join(tmp, "t.db"))
            try:
                doc = parse_tool_output("semgrep.scan", "{broken")
                record_tool_coverage(
                    store,
                    engagement_id="eng_p",
                    tenant_id="default",
                    run_id="run_1",
                    asset="repo:local/test",
                    parsed=doc,
                )
                accounting = scan_accounting(store, "eng_p", run_id="run_1")
                self.assertEqual(len(accounting), 1)
                self.assertTrue(accounting[0]["incomplete"])
                reasons = truncation_reasons(accounting)
                self.assertTrue(any("semgrep.scan:semgrep:malformed_json" in r for r in reasons))

                clean = parse_tool_output("nuclei.scan", NUCLEI_GOLDEN, asset="repo:local/test")
                record_tool_coverage(
                    store,
                    engagement_id="eng_p",
                    tenant_id="default",
                    run_id="run_2",
                    asset="repo:local/test",
                    parsed=clean,
                )
                clean_docs = scan_accounting(store, "eng_p", run_id="run_2")
                self.assertFalse(clean_docs[0]["incomplete"])
                self.assertEqual(truncation_reasons(clean_docs), [])
            finally:
                store.close()


class ParserRedactionAndRobustnessTests(unittest.TestCase):
    def test_nuclei_template_id_and_semgrep_check_id_facts_hide_secrets(self) -> None:
        secret = "sk-real-secret-value-1234567890"
        nuclei = json.dumps({
            "template-id": "tpl-" + secret,
            "info": {"name": "test", "severity": "low"},
            "matched-at": "http://127.0.0.1:8080/",
        })
        nuclei_doc = parse_nuclei_jsonl(nuclei)
        self.assertNotIn(secret, json.dumps(nuclei_doc))
        self.assertIn("[REDACTED", json.dumps(nuclei_doc["facts"]))
        semgrep = json.dumps({
            "results": [{
                "check_id": "rule." + secret,
                "path": "app.py",
                "start": {"line": 1},
                "extra": {"message": "matched"},
            }],
            "errors": [],
        })
        semgrep_doc = parse_semgrep_json(semgrep)
        self.assertNotIn(secret, json.dumps(semgrep_doc))
        self.assertIn("[REDACTED", json.dumps(semgrep_doc["facts"]))

    def test_sqlmap_and_semgrep_redact_location_and_facts(self) -> None:
        secret = "sk-real-secret-value-1234567890"
        sqlmap = json.dumps([{
            "type": "boolean-based blind",
            "target": {"url": f"http://127.0.0.1:8080/item?id=1&token={secret}", "parameter": f"id&{secret}"},
            "payload": f"{secret}",
            "dbms": secret,
        }])
        doc = parse_sqlmap_json(sqlmap)
        blob = json.dumps(doc)
        self.assertNotIn(secret, blob)
        self.assertIn("[REDACTED]", blob)
        semgrep = json.dumps({
            "results": [{
                "check_id": "aegis.taint.sql-format",
                "path": f"app/{secret}.py",
                "start": {"line": 1},
                "extra": {"message": f"flow {secret}", "fingerprint": secret},
            }],
            "errors": [],
        })
        doc2 = parse_semgrep_json(semgrep)
        blob2 = json.dumps(doc2)
        self.assertNotIn(secret, blob2)
        self.assertIn("[REDACTED", blob2)

    def test_nmap_rejects_dtd_and_malformed_ports_without_raising(self) -> None:
        dtd = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><nmaprun><host><address addr="127.0.0.1"/></host></nmaprun>'
        doc = parse_nmap_xml(dtd)
        self.assertEqual(doc["status"], "malformed")
        self.assertIn("nmap:dtd_forbidden", doc["coverage"]["reasons"])
        bad_port = (
            '<nmaprun><host><address addr="127.0.0.1"/><ports>'
            '<port portid="not-a-number"><state state="open"/><service name="http"/></port>'
            '</ports></host></nmaprun>'
        )
        doc2 = parse_nmap_xml(bad_port)
        self.assertEqual(doc2["status"], "partial")
        self.assertFalse(doc2["coverage"]["complete"])
        self.assertTrue(any("nmap:malformed_ports" in r for r in doc2["coverage"]["reasons"]))
        self.assertEqual(doc2["facts"], [])


if __name__ == "__main__":
    unittest.main()
