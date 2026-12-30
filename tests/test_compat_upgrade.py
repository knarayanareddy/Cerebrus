"""V2-14 upgrade compatibility tests for old signed evidence and stored state."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from aegis.evidence import EvidenceStore
from aegis.models import Finding, SCHEMA_VERSION
from aegis.proof_harnesses import verify_harness_payload
from aegis.store import Store

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures_compat"
COMPAT_HMAC_KEY = bytes([0x01]) * 32  # synthetic test-only key, not a secret


class LegacyBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = FIXTURES / "v1_signed_bundle"
        self.assertTrue((self.bundle / "manifest.json").is_file())

    def test_fixture_manifest_is_v1_format(self) -> None:
        manifest = json.loads((self.bundle / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "1.0")
        self.assertEqual(manifest["engagement_id"], "eng_compat")
        self.assertEqual(manifest["tenant_id"], "t1")
        self.assertTrue(manifest["signature"].startswith("hmac-sha256:"))

    def test_old_signed_bundle_verifies_with_legacy_key(self) -> None:
        result = EvidenceStore.verify_bundle(self.bundle, key=COMPAT_HMAC_KEY)
        self.assertTrue(result["valid"], result["errors"])
        self.assertTrue(result["signature_valid"])
        self.assertGreater(result["checked"], 0)
        # Without a key the files still verify as self-consistent, with no
        # signature claim.
        unsigned = EvidenceStore.verify_bundle(self.bundle)
        self.assertTrue(unsigned["valid"], unsigned["errors"])
        self.assertIsNone(unsigned["signature_valid"])

    def test_wrong_key_is_rejected(self) -> None:
        result = EvidenceStore.verify_bundle(self.bundle, key=b"\x02" * 32)
        self.assertFalse(result["valid"])
        self.assertFalse(result["signature_valid"])
        self.assertIn("SIGNATURE_INVALID", result["errors"])

    def test_tampered_copy_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "bundle"
            shutil.copytree(self.bundle, copy)
            raw_dir = copy / "artifacts" / "raw"
            raw_files = sorted(p for p in raw_dir.iterdir() if p.is_file())
            self.assertTrue(raw_files)
            raw_files[0].write_bytes(raw_files[0].read_bytes() + b"tamper")
            result = EvidenceStore.verify_bundle(copy, key=COMPAT_HMAC_KEY)
            self.assertFalse(result["valid"])
            self.assertTrue(any("HASH_MISMATCH" in e for e in result["errors"]), result["errors"])

    def test_original_fixture_is_not_modified_by_verification(self) -> None:
        before = (self.bundle / "manifest.json").read_bytes()
        EvidenceStore.verify_bundle(self.bundle, key=COMPAT_HMAC_KEY)
        self.assertEqual((self.bundle / "manifest.json").read_bytes(), before)


class LegacyStateTests(unittest.TestCase):
    def test_v1_finding_fixture_loads_with_current_model(self) -> None:
        data = json.loads((FIXTURES / "v1_state" / "finding.json").read_text(encoding="utf-8"))
        self.assertEqual(data["schema_version"], "1.0")
        finding = Finding.from_dict(data)
        self.assertEqual(finding.finding_id, "fnd_compat_v1")
        self.assertEqual(finding.status, "VALIDATED")
        self.assertEqual(finding.proof_level, "REPRODUCED")
        self.assertEqual(finding.schema_version, "1.0")
        self.assertEqual(Finding.from_dict(finding.to_dict()).to_dict(), finding.to_dict())

    def test_v1_documents_round_trip_in_current_store(self) -> None:
        store = Store(":memory:")
        self.addCleanup(store.close)
        for collection, name in (("findings", "finding.json"), ("runs", "run.json")):
            doc = json.loads((FIXTURES / "v1_state" / name).read_text(encoding="utf-8"))
            doc_id = doc["finding_id"] if collection == "findings" else doc["run_id"]
            store.put(
                collection,
                doc_id,
                doc,
                tenant_id=doc.get("tenant_id", "default"),
                engagement_id=doc["engagement_id"],
            )
            loaded = store.get(collection, doc_id)
            self.assertIsInstance(loaded, dict)
            self.assertEqual(loaded["schema_version"], "1.0")
            self.assertEqual(loaded["engagement_id"], "eng_compat")
        listed = store.list("findings", engagement_id="eng_compat")
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0]["finding_id"], "fnd_compat_v1")

    def test_current_schema_version_is_still_v1_compatible(self) -> None:
        # A future schema version bump must keep this suite and add a new
        # fixture instead of editing the old one.
        self.assertEqual(SCHEMA_VERSION, "1.0")


class LegacyProofHarnessTests(unittest.TestCase):
    def test_pre_wave4_harness_payload_fails_closed_with_version_error(self) -> None:
        fixture = FIXTURES / "wave3_proof_harness.json"
        payload = json.loads(fixture.read_text(encoding="utf-8"))
        self.assertNotIn("contract_version", payload)
        valid, code = verify_harness_payload(payload)
        self.assertFalse(valid)
        self.assertEqual(code, "PROOF_CONTRACT_VERSION_INVALID")


class UpgradePolicyDocumentTests(unittest.TestCase):
    def test_supply_chain_doc_records_upgrade_policy(self) -> None:
        text = (ROOT / "docs" / "SUPPLY_CHAIN.md").read_text(encoding="utf-8")
        self.assertIn("tests/fixtures_compat", text)
        self.assertIn("tests/test_compat_upgrade.py", text)
        self.assertIn("unverified", text.lower())
        self.assertIn("PROOF_CONTRACT_VERSION_INVALID", text)
        self.assertIn("wave3_proof_harness.json", text)


if __name__ == "__main__":
    unittest.main()
