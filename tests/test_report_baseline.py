"""Baseline suppression and report integration tests."""
from __future__ import annotations

import copy
import unittest

from aegis.baseline import (
    BaselineError,
    apply_baseline_to_sarif,
    baseline_from_sarif,
    create_baseline,
    sign_baseline,
    split_by_baseline,
    validate_baseline,
    verify_baseline,
)
from aegis.models import Finding, ProofLevel, canonical_json, utc_now
from aegis.report import build_report_md, build_sarif
from aegis.roe import generate_key


def _finding(status: str, dedup_key: str, finding_id: str, severity: str = "high", title: str = "Title") -> dict:
    return {
        "finding_id": finding_id,
        "tenant_id": "default",
        "engagement_id": "eng_b",
        "title": title,
        "severity": severity,
        "status": status,
        "vulnerability_class": "xss",
        "asset": "repo:local/vulnlab",
        "description": "desc",
        "evidence_refs": ["ev_1"],
        "proof_level": "REPRODUCED",
        "created_by": "agent:code_auditor",
        "created_at": utc_now(),
        "updated_at": utc_now(),
        "location": {"rule_id": "AEGIS-XSS-001", "file": "app.py", "line": 10},
        "dedup_key": dedup_key,
        "schema_version": "1.0",
    }


def _model_finding(status: str, dedup_key: str, finding_id: str, severity: str = "high") -> Finding:
    return Finding(
        finding_id=finding_id,
        tenant_id="default",
        engagement_id="eng_b",
        title=f"Finding {finding_id}",
        severity=severity,
        status=status,
        vulnerability_class="xss",
        asset="repo:local/vulnlab",
        description="desc",
        evidence_refs=["ev_1"],
        proof_level=ProofLevel.REPRODUCED.value,
        created_by="agent:code_auditor",
        location={"rule_id": "AEGIS-XSS-001", "file": "app.py", "line": 10},
        dedup_key=dedup_key,
    )


class CreateBaselineTests(unittest.TestCase):
    def test_only_triaged_statuses_are_included(self) -> None:
        doc = {
            "engagement_id": "eng_b",
            "findings": [
                _finding("FALSE_POSITIVE", "sha256:a", "f1"),
                _finding("VALIDATED", "sha256:b", "f2"),
                _finding("ACCEPTED_RISK", "sha256:c", "f3"),
                _finding("FIX_READY", "sha256:d", "f4"),
            ],
        }
        baseline = create_baseline(doc)
        keys = [entry["dedup_key"] for entry in baseline["entries"]]
        self.assertEqual(keys, ["sha256:a", "sha256:c"])
        self.assertEqual(baseline["engagement_id"], "eng_b")
        self.assertEqual(baseline["entries"][0]["status"], "FALSE_POSITIVE")

    def test_strict_mode_rejects_untriaged_findings(self) -> None:
        doc = {"findings": [_finding("VALIDATED", "sha256:b", "f2")]}
        with self.assertRaises(BaselineError) as ctx:
            create_baseline(doc, strict=True)
        self.assertEqual(ctx.exception.code, "UNTRIAGED_BASELINE_ENTRIES")

    def test_missing_and_duplicate_keys_are_rejected(self) -> None:
        with self.assertRaises(BaselineError) as ctx:
            create_baseline({"findings": [_finding("FALSE_POSITIVE", "", "f1")]})
        self.assertEqual(ctx.exception.code, "MISSING_DEDUP_KEY")
        with self.assertRaises(BaselineError) as ctx:
            create_baseline({"findings": [
                _finding("FALSE_POSITIVE", "sha256:a", "f1"),
                _finding("ACCEPTED_RISK", "sha256:a", "f2"),
            ]})
        self.assertEqual(ctx.exception.code, "DUPLICATE_DEDUP_KEY")

    def test_list_input_is_accepted(self) -> None:
        baseline = create_baseline([_finding("FALSE_POSITIVE", "sha256:a", "f1")], engagement_id="eng_x")
        self.assertEqual(baseline["engagement_id"], "eng_x")
        self.assertEqual(len(baseline["entries"]), 1)


class BaselineSignatureTests(unittest.TestCase):
    def test_sign_and_verify_hmac_and_ed25519(self) -> None:
        from aegis.crypto import generate_signing_key

        baseline = create_baseline([_finding("FALSE_POSITIVE", "sha256:a", "f1")])
        for key in (generate_key(), generate_signing_key("ed25519")):
            signed = sign_baseline(baseline, key)
            self.assertTrue(signed["signature"].startswith(("hmac-sha256:", "ed25519:")))
            self.assertTrue(verify_baseline(signed, key))
            self.assertFalse(verify_baseline(baseline, key))
            other = generate_signing_key("ed25519") if not isinstance(key, bytes) else generate_key()
            self.assertFalse(verify_baseline(signed, other))
            tampered = copy.deepcopy(signed)
            tampered["entries"][0]["status"] = "ACCEPTED_RISK"
            self.assertFalse(verify_baseline(tampered, key))

    def test_verify_never_raises_on_garbage(self) -> None:
        self.assertFalse(verify_baseline("not-a-dict", generate_key()))  # type: ignore[arg-type]
        self.assertFalse(verify_baseline({"entries": []}, generate_key()))
        self.assertFalse(verify_baseline({"signature": "ed25519:zz"}, generate_key()))


class BaselineValidationTests(unittest.TestCase):
    def test_untriaged_status_is_rejected(self) -> None:
        baseline = {"entries": [{"dedup_key": "sha256:a", "status": "VALIDATED", "finding_id": "f1"}]}
        with self.assertRaises(BaselineError) as ctx:
            validate_baseline(baseline)
        self.assertEqual(ctx.exception.code, "UNTRIAGED_BASELINE_ENTRY")

    def test_missing_key_or_duplicate_is_rejected(self) -> None:
        with self.assertRaises(BaselineError):
            validate_baseline({"entries": [{"dedup_key": "", "status": "FALSE_POSITIVE"}]})
        with self.assertRaises(BaselineError):
            validate_baseline({"entries": [
                {"dedup_key": "sha256:a", "status": "FALSE_POSITIVE"},
                {"dedup_key": "sha256:a", "status": "ACCEPTED_RISK"},
            ]})


class SarifBaselineTests(unittest.TestCase):
    def test_apply_matches_by_dedup_key_and_never_by_title(self) -> None:
        baseline = create_baseline([
            _finding("FALSE_POSITIVE", "sha256:suppressed", "f1", title="Same title"),
        ])
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "results": [
                    {
                        "ruleId": "AEGIS-XSS-001",
                        "message": {"text": "Same title"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "other.py"}}}],
                        "partialFingerprints": {"aegisDedupKey": "sha256:other"},
                    },
                    {
                        "ruleId": "AEGIS-XSS-001",
                        "message": {"text": "Different title"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app.py"}}}],
                        "partialFingerprints": {"aegisDedupKey": "sha256:suppressed"},
                    },
                ]
            }],
        }
        out, summary = apply_baseline_to_sarif(sarif, baseline)
        results = out["runs"][0]["results"]
        self.assertNotIn("suppressions", results[0])  # title match is not enough
        self.assertIn("suppressions", results[1])
        suppression = results[1]["suppressions"][0]
        self.assertEqual(suppression["kind"], "external")
        self.assertEqual(suppression["status"], "accepted")
        self.assertEqual(suppression["baselineEntry"]["dedup_key"], "sha256:suppressed")
        self.assertEqual(summary["suppressed"], 1)
        self.assertEqual(summary["suppressed_dedup_keys"], ["sha256:suppressed"])
        # Input document is not mutated.
        self.assertNotIn("suppressions", sarif["runs"][0]["results"][1])

    def test_baseline_from_sarif_accepts_only_explicit_suppressions(self) -> None:
        sarif = {
            "runs": [{"results": [
                {
                    "ruleId": "AEGIS-XSS-001",
                    "partialFingerprints": {"aegisDedupKey": "sha256:a"},
                    "suppressions": [{"kind": "external", "status": "accepted"}],
                },
                {
                    "ruleId": "AEGIS-XSS-001",
                    "partialFingerprints": {"aegisDedupKey": "sha256:b"},
                },
                {
                    "ruleId": "AEGIS-XSS-001",
                    "message": {"text": "sha256:c"},
                    "suppressions": [{"kind": "external", "status": "accepted"}],
                },
            ]}],
        }
        baseline = baseline_from_sarif(sarif)
        self.assertEqual([e["dedup_key"] for e in baseline["entries"]], ["sha256:a"])

    def test_build_sarif_marks_suppressed_results_and_keeps_others(self) -> None:
        keep = _model_finding("VALIDATED", "sha256:keep", "f_keep")
        drop = _model_finding("VALIDATED", "sha256:drop", "f_drop")
        baseline = create_baseline([_finding("FALSE_POSITIVE", "sha256:drop", "f_drop")])
        doc = build_sarif([keep, drop], tool_version="0.1.0", run_id="run_1", baseline=baseline)
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 2)
        by_key = {r["partialFingerprints"]["aegisDedupKey"]: r for r in results}
        self.assertNotIn("suppressions", by_key["sha256:keep"])
        self.assertIn("suppressions", by_key["sha256:drop"])
        plain = build_sarif([keep, drop], tool_version="0.1.0", run_id="run_1")
        for result in plain["runs"][0]["results"]:
            self.assertNotIn("suppressions", result)

    def test_split_by_baseline_returns_kept_suppressed_and_summary(self) -> None:
        keep = _finding("VALIDATED", "sha256:keep", "f_keep")
        drop = _finding("VALIDATED", "sha256:drop", "f_drop")
        baseline = create_baseline([_finding("ACCEPTED_RISK", "sha256:drop", "f_drop")])
        kept, suppressed, summary = split_by_baseline([keep, drop], baseline)
        self.assertEqual([f["finding_id"] for f in kept], ["f_keep"])
        self.assertEqual([f["finding_id"] for f in suppressed], ["f_drop"])
        self.assertEqual(summary["suppressed"], 1)
        self.assertEqual(summary["suppressed_finding_ids"], ["f_drop"])
        kept_all, suppressed_none, summary_none = split_by_baseline([keep, drop], None)
        self.assertEqual(len(kept_all), 2)
        self.assertEqual(suppressed_none, [])
        self.assertEqual(summary_none["suppressed"], 0)


class _FakeStore:
    def __init__(self, findings: list[dict]) -> None:
        self._findings = findings

    def list(self, collection: str, **kwargs) -> list[dict]:
        if collection == "findings":
            return list(self._findings)
        return []


class ReportBaselineTests(unittest.TestCase):
    def test_report_md_excludes_suppressed_from_confirmed_counts(self) -> None:
        keep = _finding("VALIDATED", "sha256:keep", "f_keep", title="Kept finding")
        drop = _finding("VALIDATED", "sha256:drop", "f_drop", title="Suppressed finding")
        baseline = create_baseline([_finding("FALSE_POSITIVE", "sha256:drop", "f_drop")])
        store = _FakeStore([
            {**keep, "discovered_run_id": "run_1", "validated_run_id": "run_1"},
            {**drop, "discovered_run_id": "run_1", "validated_run_id": "run_1"},
        ])
        manifest = {"status": "COMPLETED", "exit_code": 0, "limitations": ["test limitation"]}
        text = build_report_md(store, "eng_b", "run_1", manifest=manifest, baseline=baseline)
        self.assertIn("Confirmed findings: **1**", text)
        self.assertIn("Kept finding", text)
        self.assertIn("Baseline", text)
        self.assertIn("Suppressed finding", text)

    def test_report_md_without_baseline_unchanged(self) -> None:
        drop = _finding("VALIDATED", "sha256:drop", "f_drop", title="Finding one")
        store = _FakeStore([{**drop, "discovered_run_id": "run_1", "validated_run_id": "run_1"}])
        manifest = {"status": "COMPLETED", "exit_code": 2, "limitations": ["test limitation"]}
        text = build_report_md(store, "eng_b", "run_1", manifest=manifest)
        self.assertIn("Confirmed findings: **1**", text)
        self.assertNotIn("Baselined findings", text)


if __name__ == "__main__":
    unittest.main()
