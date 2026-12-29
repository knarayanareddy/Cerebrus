"""Tests for report builders (impl D)."""
from __future__ import annotations

import json
import unittest

from aegis.models import Finding, FindingStatus, ProofLevel, canonical_json
from aegis.report import (
    HONESTY_BLOCK,
    build_findings_json,
    build_report_md,
    build_sarif,
    confirmed_findings,
    count_findings,
    finding_belongs_to_run,
    md_code,
    md_inline,
)
from aegis.store import Store


def make_finding(**overrides) -> Finding:
    base = dict(
        finding_id="fnd_1",
        tenant_id="default",
        engagement_id="eng_1",
        title="SQL injection",
        severity="high",
        status=FindingStatus.VALIDATED.value,
        vulnerability_class="sql_injection",
        asset="repo:local/vulnlab",
        description="Statement built by formatting.",
        evidence_refs=["ev_1", "ev_2"],
        proof_level=ProofLevel.REPRODUCED.value,
        created_by="agent:code_auditor",
        location={"file": "app.py", "line": 12, "rule_id": "AEGIS-SQL-001", "sink_fingerprint": "execute(f'select')"},
        remediation="Use parameters.",
        dedup_key="sha256:" + "a" * 64,
        discovered_run_id="run_1",
        validated_run_id="run_1",
        validated_by="agent:verify",
    )
    base.update(overrides)
    return Finding(**base)


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.confirmed = make_finding()
        self.http = make_finding(
            finding_id="fnd_2",
            title="Missing CSP",
            severity="medium",
            vulnerability_class="security_misconfiguration",
            asset="127.0.0.1",
            proof_level=ProofLevel.REPRODUCED.value,
            location={"url": "http://127.0.0.1:8080/", "condition": "header:content-security-policy", "rule_id": "AEGIS-HDR-001", "occurrence": 0},
            dedup_key="sha256:" + "b" * 64,
        )
        self.draft = make_finding(
            finding_id="fnd_3",
            title="Unverified thing",
            status=FindingStatus.DRAFT.value,
            proof_level=ProofLevel.OBSERVED.value,
            evidence_refs=["ev_3"],
        )
        self.unconfirmed = make_finding(
            finding_id="fnd_4",
            title="Cannot confirm",
            status=FindingStatus.CANNOT_CONFIRM.value,
            proof_level=ProofLevel.OBSERVED.value,
            evidence_refs=["ev_4"],
        )

    def test_only_confirmed_in_sarif_and_counts(self) -> None:
        items = [self.confirmed, self.http, self.draft, self.unconfirmed]
        counts = count_findings(items)
        self.assertEqual(counts["confirmed"], 2)
        self.assertEqual(counts["unconfirmed"], 2)
        self.assertEqual(counts["by_severity_confirmed"], {"high": 1, "medium": 1})
        sarif = build_sarif(items, run_id="run_1")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "aegis")
        results = run["results"]
        self.assertEqual(len(results), 2)
        ids = {r["properties"]["finding_id"] for r in results}
        self.assertEqual(ids, {"fnd_1", "fnd_2"})
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        for result in results:
            self.assertIn(result["ruleId"], rule_ids)
            self.assertIsNotNone(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            self.assertIn("aegisDedupKey", result["partialFingerprints"])
            self.assertIn(result["level"], {"error", "warning", "note"})
        by_id = {r["properties"]["finding_id"]: r for r in results}
        self.assertEqual(by_id["fnd_1"]["level"], "error")
        self.assertEqual(by_id["fnd_1"]["partialFingerprints"]["aegisDedupKey"], "sha256:" + "a" * 64)
        self.assertEqual(by_id["fnd_2"]["level"], "warning")
        self.assertEqual(by_id["fnd_2"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "http://127.0.0.1:8080/")
        self.assertEqual(by_id["fnd_1"]["locations"][0]["physicalLocation"]["region"]["startLine"], 12)

    def test_findings_json_includes_all(self) -> None:
        items = [self.confirmed, self.draft, self.unconfirmed]
        doc = build_findings_json(items, engagement_id="eng_1", run_id="run_1")
        self.assertEqual(doc["schema_version"], "1.0")
        self.assertEqual(doc["counts"]["total"], 3)
        self.assertEqual({f["status"] for f in doc["findings"]}, {"VALIDATED", "DRAFT", "CANNOT_CONFIRM"})
        self.assertNotIn(HONESTY_BLOCK, canonical_json(doc))

    def test_report_md_has_honesty_block_and_escapes(self) -> None:
        store = Store(":memory:")
        malicious_title = "XSS <script>alert(1)</script> `tick` | pipe"
        tricky = make_finding(
            finding_id="fnd_x",
            title=malicious_title,
            description="desc <img src=x onerror=alert(1)> with ``` fences and ```` more",
            location={"file": "app.py", "line": 1, "rule_id": "AEGIS-XSS-001", "sink_fingerprint": "run ````` broken fence"},
        )
        doc = tricky.to_dict()
        store.put("findings", doc["finding_id"], doc, tenant_id="default", engagement_id="eng_1")
        manifest = {
            "status": "COMPLETED",
            "exit_code": 2,
            "roe_revision": 1,
            "roe_hash": "sha256:" + "c" * 64,
            "expected_coverage": {"repo:local/vulnlab": ["source_review"]},
            "coverage": {"repo:local/vulnlab": {"source_review": "covered"}},
            "coverage_unaccounted": [],
            "incomplete_reasons": [],
            "denied_actions": [{"action_id": "act_1", "tool": "code.scan", "reason_codes": ["OUT_OF_SCOPE"]}],
            "pending_approvals": [],
            "limitations": ["no automated fix; remediation is manual"],
        }
        text = build_report_md(store, "eng_1", "run_1", manifest=manifest)
        store.close()
        self.assertIn(HONESTY_BLOCK, text)
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;script&gt;", text)
        self.assertNotIn("<img", text)
        self.assertIn("Unverified hypotheses", text)
        self.assertIn("Denied actions: 1", text)
        self.assertIn("no automated fix; remediation is manual", text)
        # fenced code block must be longer than any backtick run inside the snippet
        self.assertIn("``````\nrun ````` broken fence\n``````", text)

    def test_md_helpers(self) -> None:
        self.assertEqual(md_inline("a<b>c|d"), "a&lt;b&gt;c\\|d")
        fenced = md_code("x ``` y")
        self.assertTrue(fenced.startswith("````\n"))
        self.assertTrue(fenced.endswith("\n````"))
        self.assertNotIn("<script>", md_inline("<script>\x07"))

    def test_confirmed_filter(self) -> None:
        items = [self.confirmed, self.draft]
        self.assertEqual([f.finding_id for f in confirmed_findings(items)], ["fnd_1"])

    def test_http_finding_without_rule_id_uses_class(self) -> None:
        f = make_finding(finding_id="fnd_9", location={"url": "http://127.0.0.1/", "condition": "x"}, vulnerability_class="security_misconfiguration")
        sarif = build_sarif([f])
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "SECURITY_MISCONFIGURATION")
        self.assertTrue(sarif["runs"][0]["results"][0]["properties"]["verified"])

    def test_finding_belongs_to_run(self) -> None:
        own = make_finding(discovered_run_id="run_2", validated_run_id="run_2")
        old = make_finding(finding_id="fnd_old", discovered_run_id="run_1", validated_run_id="run_1")
        self.assertTrue(finding_belongs_to_run(own, "run_2"))
        self.assertFalse(finding_belongs_to_run(old, "run_2"))
        via_history = make_finding(
            finding_id="fnd_hist", discovered_run_id="run_1", validated_run_id="run_1",
            history=[{"event": "rediscovered", "run_id": "run_2", "actor": "agent:code_auditor"}],
        )
        self.assertTrue(finding_belongs_to_run(via_history, "run_2"))
        self.assertFalse(finding_belongs_to_run(own, ""))

    def test_carried_over_findings_are_separate_and_uncounted(self) -> None:
        old = make_finding(
            finding_id="fnd_old", title="Earlier SQLi", discovered_run_id="run_1", validated_run_id="run_1"
        )
        current = make_finding(
            finding_id="fnd_new", title="Current CSP", severity="medium", discovered_run_id="run_2", validated_run_id="run_2"
        )
        doc = build_findings_json([current], engagement_id="eng_1", run_id="run_2", carried_over=[old])
        self.assertEqual(doc["counts"]["confirmed"], 1)
        self.assertEqual([f["finding_id"] for f in doc["findings"]], ["fnd_new"])
        self.assertEqual(len(doc["carried_over"]), 1)
        self.assertEqual(doc["carried_over"][0]["finding_id"], "fnd_old")
        self.assertEqual(doc["carried_over"][0]["validated_run_id"], "run_1")

        store = Store(":memory:")
        for item in (old, current):
            payload = item.to_dict()
            store.put("findings", payload["finding_id"], payload, tenant_id="default", engagement_id="eng_1")
        manifest = {
            "status": "COMPLETED",
            "exit_code": 0,
            "expected_coverage": {"repo:local/vulnlab": ["source_review"]},
            "coverage": {"repo:local/vulnlab": {"source_review": "covered"}},
            "coverage_unaccounted": [],
            "incomplete_reasons": [],
        }
        text = build_report_md(store, "eng_1", "run_2", manifest=manifest, tenant_id="default")
        store.close()
        self.assertIn("Carried over from earlier runs", text)
        self.assertIn("Earlier SQLi", text)
        self.assertRegex(text, r"validated in run `run\\_1`")
        self.assertIn("Confirmed findings: **1**", text)
        self.assertIn("Current CSP", text)
        # Old finding's title must not appear in the confirmed table or unverified list.
        confirmed_section = text.split("## Carried over from earlier runs")[0]
        self.assertNotIn("Earlier SQLi", confirmed_section)

    def test_report_filters_by_tenant(self) -> None:
        store = Store(":memory:")
        t1 = make_finding(finding_id="fnd_t1", title="Tenant one finding", tenant_id="t1", discovered_run_id="run_1", validated_run_id="run_1")
        t2 = make_finding(finding_id="fnd_t2", title="Tenant two finding", tenant_id="t2", discovered_run_id="run_1", validated_run_id="run_1")
        for item in (t1, t2):
            payload = item.to_dict()
            store.put("findings", payload["finding_id"], payload, tenant_id=payload["tenant_id"], engagement_id="eng_1")
        manifest = {"status": "COMPLETED", "exit_code": 2, "expected_coverage": {}, "coverage": {}}
        t1_report = build_report_md(store, "eng_1", "run_1", manifest=manifest, tenant_id="t1")
        t2_report = build_report_md(store, "eng_1", "run_1", manifest=manifest, tenant_id="t2")
        store.close()
        self.assertIn("Tenant one finding", t1_report)
        self.assertNotIn("Tenant two finding", t1_report)
        self.assertIn("Tenant two finding", t2_report)
        self.assertNotIn("Tenant one finding", t2_report)

    def test_empty_expected_coverage_is_not_reported_as_accounted(self) -> None:
        store = Store(":memory:")
        manifest = {"status": "COMPLETED", "exit_code": 0, "expected_coverage": {}, "coverage": {}, "incomplete_reasons": []}
        text = build_report_md(store, "eng_1", "run_1", manifest=manifest)
        store.close()
        self.assertNotIn("Coverage is fully accounted for", text)
        self.assertIn("No expected coverage recorded for this run.", text)


if __name__ == "__main__":
    unittest.main()
