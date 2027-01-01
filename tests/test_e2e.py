"""End-to-end lab test for the single-agent vertical slice (impl D)."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from aegis.evidence import EvidenceStore
from aegis.models import EXIT_FINDINGS, EXIT_INVALID, Finding, FindingStatus, ProofLevel, SEVERITY_ORDER
from aegis.roe import generate_key, roe_hash
from aegis.runner import run_scan
from aegis.store import Store
from tests.test_runner import ALL_TOOLS, LabServer, SOURCE_ASSET, SOURCE_ROOT, make_roe

LAB_FAKE_KEY = "sk-lab-not-a-real-key-0123456789"


class E2ELabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.key = generate_key()
        cls._lab = LabServer().__enter__()
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out = Path(cls._tmp.name) / "run"
        cls.roe = make_roe(cls.key, engagement_id="eng_lab_e2e", include=[SOURCE_ASSET, "127.0.0.1"])
        cls.result = run_scan(
            roe=cls.roe,
            signing_key=cls.key,
            store_path=None,
            out_dir=cls.out,
            source_asset=SOURCE_ASSET,
            source_root=SOURCE_ROOT,
            target_url=cls._lab.url,
            fail_on="high",
        )
        cls.manifest = json.loads((cls.out / "run-manifest.json").read_text(encoding="utf-8"))
        cls.findings_doc = json.loads((cls.out / "findings.json").read_text(encoding="utf-8"))
        cls.sarif = json.loads((cls.out / "findings.sarif").read_text(encoding="utf-8"))
        cls.report = (cls.out / "report.md").read_text(encoding="utf-8")

    @classmethod
    def tearDownClass(cls) -> None:
        cls._lab.__exit__(None, None, None)
        cls._tmp.cleanup()

    def test_exit_and_status(self) -> None:
        self.assertEqual(self.result.exit_code, EXIT_FINDINGS)
        self.assertEqual(self.result.status, "COMPLETED")
        self.assertEqual(self.manifest["exit_code"], EXIT_FINDINGS)
        self.assertEqual(self.manifest["incomplete_reasons"], [])
        self.assertEqual(self.manifest["coverage_unaccounted"], [])

    def test_planted_rules_are_confirmed_or_honestly_corroborated(self) -> None:
        findings = [Finding.from_dict(item) for item in self.findings_doc["findings"]]
        self.assertGreaterEqual(len(findings), 8)
        rule_ids = {f.location.get("rule_id") for f in findings}
        for expected in ("AEGIS-SQL-001", "AEGIS-SECRET-001", "AEGIS-XSS-001", "AEGIS-DEBUG-001",
                         "AEGIS-PATH-001", "AEGIS-SHELL-001", "AEGIS-HDR-001", "AEGIS-COOKIE-001"):
            self.assertIn(expected, rule_ids)
        validated_rules = {f.location.get("rule_id") for f in findings if f.status == FindingStatus.VALIDATED.value}
        corroborated_rules = {f.location.get("rule_id") for f in findings if f.status == FindingStatus.TRIAGE.value}
        for expected in ("AEGIS-HDR-001", "AEGIS-COOKIE-001"):
            self.assertIn(expected, validated_rules)
        for expected in ("AEGIS-SQL-001", "AEGIS-XSS-001", "AEGIS-PATH-001", "AEGIS-SHELL-001",
                         "AEGIS-SECRET-001", "AEGIS-DEBUG-001"):
            self.assertIn(expected, corroborated_rules)
        evidence_store = EvidenceStore(self.out / "evidence-store")
        store = Store(self.out / "aegis.db")
        try:
            for finding in findings:
                if finding.status == FindingStatus.VALIDATED.value:
                    self.assertEqual(finding.proof_level, ProofLevel.REPRODUCED.value)
                    self.assertEqual(finding.validated_run_id, self.result.run_id)
                    self.assertNotEqual(finding.validated_by, finding.created_by)
                    discovery = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
                    self.assertTrue(discovery, "discovery evidence must remain")
                    self.assertTrue(finding.verification_evidence_refs)
                else:
                    # Static-only reconfirmation must never claim VALIDATED/REPRODUCED.
                    self.assertEqual(finding.status, FindingStatus.TRIAGE.value, finding.title)
                    self.assertEqual(finding.proof_level, ProofLevel.CORROBORATED.value, finding.title)
                    self.assertTrue(any(
                        entry.get("basis") == "RULE_RECONFIRMED"
                        for entry in finding.history
                        if isinstance(entry, dict)
                    ))
                for ref in finding.evidence_refs:
                    artifact = store.get("evidence", ref)
                    self.assertIsInstance(artifact, dict)
                    self.assertTrue(evidence_store.verify(artifact), ref)
                    self.assertEqual(artifact["engagement_id"], "eng_lab_e2e")
                discovery = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
                discovery_action_ids = {
                    (store.get("evidence", ref) or {}).get("source", {}).get("action_id") for ref in discovery
                }
                verification_action_ids = {
                    (store.get("evidence", ref) or {}).get("source", {}).get("action_id")
                    for ref in finding.verification_evidence_refs
                }
                self.assertTrue(discovery_action_ids.isdisjoint(verification_action_ids))
        finally:
            store.close()

    def test_outputs_exist_and_are_owner_only(self) -> None:
        for name in ("run-manifest.json", "report.md", "findings.json", "findings.sarif", "evidence-bundle/manifest.json"):
            path = self.out / name
            self.assertTrue(path.is_file(), name)
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode & 0o077, 0, f"{name} must be owner-only, got {oct(mode)}")
        dir_mode = stat.S_IMODE(os.stat(self.out).st_mode)
        self.assertEqual(dir_mode & 0o077, 0)

    def test_manifest_contract_fields(self) -> None:
        required = {
            "schema_version", "run_id", "engagement_id", "tenant_id", "roe_revision", "roe_hash",
            "status", "exit_code", "started_at", "finished_at", "versions", "parameters", "tools",
            "budgets", "counts", "expected_coverage", "coverage", "coverage_unaccounted",
            "incomplete_reasons", "denied_actions", "pending_approvals", "limitations",
        }
        self.assertTrue(required.issubset(self.manifest.keys()), required - set(self.manifest.keys()))
        self.assertEqual(self.manifest["roe_hash"], roe_hash(self.roe))
        self.assertEqual(self.manifest["parameters"]["fail_on"], "high")
        self.assertEqual(self.manifest["expected_coverage"], {
            SOURCE_ASSET: ["source_review"], "127.0.0.1": ["passive_http"],
        })
        self.assertEqual(self.manifest["coverage"], {
            SOURCE_ASSET: {"source_review": "covered"}, "127.0.0.1": {"passive_http": "covered"},
        })
        limitations = " | ".join(self.manifest["limitations"])
        for phrase in (
            "R0/R1 tools run in-process",
            "OS namespace sandbox",
            "IMPACT_DEMONSTRATED",
            "optional signed-RoE entries add port, protocol and HTTP-method limits",
        ):
            self.assertIn(phrase, limitations)
        tool_names = {tool["name"] for tool in self.manifest["tools"]}
        self.assertEqual(tool_names, set(ALL_TOOLS))

    def test_sarif_structure_and_scope(self) -> None:
        self.assertEqual(self.sarif["version"], "2.1.0")
        self.assertIn("$schema", self.sarif)
        run = self.sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "aegis")
        self.assertEqual(len(run["results"]), self.findings_doc["counts"]["total"])
        rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        findings_by_id = {f["finding_id"]: f for f in self.findings_doc["findings"]}
        for result in run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            finding = findings_by_id[result["properties"]["finding_id"]]
            self.assertIn(finding["status"], ("VALIDATED", "FIX_READY", "RETEST_REQUIRED", "FIXED", "TRIAGE"))
            self.assertEqual(result["properties"]["verified"], finding["status"] in ("VALIDATED", "FIX_READY", "RETEST_REQUIRED", "FIXED"))
            self.assertEqual(result["properties"]["corroborated"], finding["status"] == "TRIAGE")
            self.assertEqual(result["partialFingerprints"]["aegisDedupKey"], finding["dedup_key"])
            self.assertEqual(result["level"], {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}[finding["severity"]])
            self.assertIsNotNone(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])

    def test_evidence_bundle_verifies_and_is_signed(self) -> None:
        result = EvidenceStore.verify_bundle(self.out / "evidence-bundle", key=self.key)
        self.assertTrue(result["valid"], result["errors"])
        self.assertTrue(result["signature_valid"])
        self.assertGreater(result["checked"], 0)
        unsigned = EvidenceStore.verify_bundle(self.out / "evidence-bundle")
        self.assertTrue(unsigned["valid"])
        self.assertIsNone(unsigned["signature_valid"])
        bundle_result = EvidenceStore.verify_bundle(self.out / "evidence-bundle", key=generate_key())
        self.assertFalse(bundle_result["valid"])
        self.assertFalse(bundle_result["signature_valid"])

    def test_tampered_bundle_fails_verification(self) -> None:
        import shutil

        with tempfile.TemporaryDirectory() as tmp:
            copy_dir = Path(tmp) / "bundle"
            shutil.copytree(self.out / "evidence-bundle", copy_dir)
            manifest = json.loads((copy_dir / "manifest.json").read_text(encoding="utf-8"))
            raw_rel = next(path for path in manifest["files"] if path.startswith("artifacts/raw/"))
            target = copy_dir / raw_rel
            data = bytearray(target.read_bytes())
            data[0] = (data[0] + 1) % 256
            target.write_bytes(bytes(data))
            result = EvidenceStore.verify_bundle(copy_dir, key=self.key)
            self.assertFalse(result["valid"])
            self.assertTrue(result["errors"])

    def test_report_is_honest(self) -> None:
        self.assertIn("Deterministic static rules and passive HTTP checks", self.report)
        self.assertIn("does not fix code automatically", self.report)
        self.assertIn("needs human triage", self.report)
        self.assertIn("Validated", self.report.replace("VALIDATED", "Validated"))
        self.assertNotIn("autonomous hacking", self.report.lower())

    def test_raw_lab_secret_never_leaks_into_outputs(self) -> None:
        leaked: list[str] = []
        for path in self.out.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix in (".db", ".sqlite", ".sqlite3"):
                continue
            if "raw" in path.parts:
                # Raw tool output is hashed/sealed; the lab secret is only in
                # source text and is redacted before evidence is written.
                pass
            try:
                text = path.read_bytes().decode("utf-8", errors="ignore")
            except OSError:
                continue
            if LAB_FAKE_KEY in text:
                leaked.append(str(path.relative_to(self.out)))
        self.assertEqual(leaked, [], f"lab secret leaked into: {leaked}")
        self.assertNotIn(LAB_FAKE_KEY, self.report)
        self.assertNotIn(LAB_FAKE_KEY, (self.out / "findings.json").read_text(encoding="utf-8"))
        self.assertNotIn(LAB_FAKE_KEY, (self.out / "findings.sarif").read_text(encoding="utf-8"))
        store = Store(self.out / "aegis.db")
        try:
            for collection in ("observations", "findings", "evidence"):
                for item in store.list(collection):
                    self.assertNotIn(LAB_FAKE_KEY, json.dumps(item), collection)
        finally:
            store.close()

    def test_evidence_redaction_marker_is_stored(self) -> None:
        store = Store(self.out / "aegis.db")
        try:
            artifacts = store.list("evidence", engagement_id="eng_lab_e2e")
        finally:
            store.close()
        secret_artifacts = [a for a in artifacts if "AEGIS-SECRET-001" in json.dumps(a.get("source", {})) or "code.scan" in json.dumps(a.get("source", {}))]
        self.assertTrue(secret_artifacts)
        evidence_store = EvidenceStore(self.out / "evidence-store")
        redacted_texts = [evidence_store.get_redacted_text(a) for a in secret_artifacts]
        self.assertTrue(any("[REDACTED]" in text for text in redacted_texts))


class E2EValidationTests(unittest.TestCase):
    def test_fail_on_high_exits_2_critical_exits_0(self) -> None:
        key = generate_key()
        with LabServer() as lab, tempfile.TemporaryDirectory() as out:
            roe = make_roe(key, engagement_id="eng_failon")
            result = run_scan(roe=roe, signing_key=key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                              fail_on="high")
            self.assertEqual(result.exit_code, EXIT_FINDINGS)
            self.assertEqual(result.exit_code, 2)
            self.assertGreater(SEVERITY_ORDER["high"], SEVERITY_ORDER["medium"])
            findings_doc = json.loads(Path(out, "findings.json").read_text(encoding="utf-8"))
            corroborated_high = [
                f for f in findings_doc["findings"]
                if f["severity"] == "high"
                and f["status"] == FindingStatus.TRIAGE.value
                and f["proof_level"] == ProofLevel.CORROBORATED.value
            ]
            self.assertTrue(corroborated_high)
            sev = result.manifest["counts"]["by_severity_confirmed"]
            self.assertEqual(sev.get("critical", 0), 0)
            critical = run_scan(roe=roe, signing_key=key, store_path=None, out_dir=Path(out) / "critical",
                                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                                fail_on="critical")
            self.assertEqual(critical.exit_code, 0)
            self.assertEqual(critical.manifest["exit_code"], 0)
            self.assertGreater(critical.confirmed_findings, 0)


if __name__ == "__main__":
    unittest.main()
