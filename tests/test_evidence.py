"""Tests for the content-addressed evidence store and bundle verification."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from aegis.evidence import (
    BUNDLE_NOTE,
    EvidenceError,
    EvidenceIntegrityError,
    EvidenceStore,
    save_artifact,
)
from aegis.store import Store

LAB_KEY = "sk-lab-not-a-real-key-0123456789"


class EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "evidence"
        self.store = EvidenceStore(self.root)
        self.db = Store(":memory:")
        self.addCleanup(self.db.close)

    def put_text(self, text: str = "hello", *, engagement: str = "eng_1", tenant: str = "t1", actor: str = "agent:recon", source: dict | None = None):
        return self.store.put(
            text,
            kind="tool_output",
            media_type="application/json",
            engagement_id=engagement,
            tenant_id=tenant,
            actor=actor,
            source=source,
        )

    # -- put/get -------------------------------------------------------------

    def test_redacts_secret_and_keeps_raw(self):
        art = self.put_text(f'{{"api_key": "{LAB_KEY}"}}')
        raw = self.store.get_raw(art)
        redacted_text = self.store.get_redacted_text(art)
        self.assertIn(LAB_KEY.encode(), raw)
        self.assertNotIn(LAB_KEY, redacted_text)
        self.assertIn("[REDACTED]", redacted_text)
        self.assertTrue(art.redacted)
        self.assertNotEqual(art.sha256, art.redacted_sha256)
        self.assertTrue(self.store.verify(art))

    def test_clean_text_not_marked_redacted(self):
        art = self.put_text('{"status": "ok"}')
        self.assertFalse(art.redacted)
        self.assertEqual(art.sha256, art.redacted_sha256)
        self.assertEqual(self.store.get_raw(art), self.store.get_redacted(art))

    def test_binary_stored_as_is(self):
        data = b"\x89PNG\r\n\x1a\n" + bytes(range(256))
        art = self.store.put(
            data,
            kind="screenshot",
            media_type="image/png",
            engagement_id="eng_1",
            actor="agent:web",
        )
        self.assertFalse(art.redacted)
        self.assertEqual(art.sha256, art.redacted_sha256)
        self.assertEqual(self.store.get_raw(art), data)
        self.assertTrue(self.store.verify(art))

    def test_text_with_media_json_redacts(self):
        art = self.store.put(
            b'{"password": "hunter2"}',
            kind="http_response",
            media_type="text/plain",
            engagement_id="eng_1",
            actor="agent:web",
        )
        self.assertTrue(art.redacted)
        self.assertNotIn(b"hunter2", self.store.get_redacted(art))
        self.assertIn(b"hunter2", self.store.get_raw(art))

    def test_redact_false_skips_redaction(self):
        art = self.store.put(
            b'{"password": "hunter2"}',
            kind="raw_dump",
            media_type="text/plain",
            engagement_id="eng_1",
            actor="agent:web",
            redact=False,
        )
        self.assertFalse(art.redacted)
        self.assertEqual(self.store.get_raw(art), self.store.get_redacted(art))

    def test_source_metadata_is_redacted(self):
        art = self.put_text("ok", source={"url": "http://user:pw@host.test/", "api_key": "supersecret", "note": "Bearer abcdef1234567890"})
        self.assertNotIn("supersecret", json.dumps(art.source))
        self.assertNotIn("abcdef1234567890", json.dumps(art.source))
        self.assertNotIn(":pw@", json.dumps(art.source))

    def test_oversized_evidence_rejected(self):
        small = EvidenceStore(self.root / "small", max_bytes=10)
        with self.assertRaises(EvidenceError) as ctx:
            small.put(b"x" * 11, kind="tool_output", media_type="text/plain", engagement_id="eng_1", actor="a")
        self.assertEqual(ctx.exception.code, "EVIDENCE_TOO_LARGE")

    def test_missing_evidence_raises(self):
        art = self.put_text("x")
        os.unlink(self.store.raw_path("eng_1", art.sha256))
        with self.assertRaises(EvidenceError):
            self.store.get_raw(art)

    def test_file_and_dir_permissions(self):
        art = self.put_text("perm check")
        raw_file = self.store.raw_path("eng_1", art.sha256)
        meta_file = self.store.meta_path("eng_1", art.evidence_id)
        self.assertEqual(stat.S_IMODE(raw_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(meta_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(raw_file.parent.parent.stat().st_mode), 0o700)

    # -- verify --------------------------------------------------------------

    def test_verify_detects_raw_tamper(self):
        art = self.put_text(f'{{"api_key": "{LAB_KEY}"}}')
        raw_file = self.store.raw_path("eng_1", art.sha256)
        os.chmod(raw_file, 0o600)
        raw_file.write_bytes(raw_file.read_bytes() + b" ")
        self.assertFalse(self.store.verify(art))

    def test_verify_detects_redacted_tamper(self):
        art = self.put_text(f'{{"api_key": "{LAB_KEY}"}}')
        red_file = self.store.redacted_path("eng_1", art.redacted_sha256)
        os.chmod(red_file, 0o600)
        red_file.write_bytes(b"tampered")
        self.assertFalse(self.store.verify(art))

    def test_verify_detects_missing_redacted_file(self):
        art = self.put_text(f'{{"api_key": "{LAB_KEY}"}}')
        os.unlink(self.store.redacted_path("eng_1", art.redacted_sha256))
        self.assertFalse(self.store.verify(art))

    def test_verify_detects_meta_tamper(self):
        art = self.put_text("clean text")
        meta_file = self.store.meta_path("eng_1", art.evidence_id)
        meta = json.loads(meta_file.read_text())
        meta["sha256"] = "0" * 64
        os.chmod(meta_file, 0o600)
        meta_file.write_text(json.dumps(meta))
        self.assertFalse(self.store.verify(art))

    def test_verify_detects_forged_metadata_record(self):
        art = self.put_text(f'{{"api_key": "{LAB_KEY}"}}')
        forged = art.to_dict()
        forged["redacted_sha256"] = forged["sha256"]  # pretend nothing was redacted
        self.assertFalse(self.store.verify(forged))

    def test_verify_never_raises_on_garbage(self):
        self.assertFalse(self.store.verify({"bad": "shape"}))

    def test_save_artifact_persists_to_store(self):
        art = self.put_text("saved")
        save_artifact(self.db, art)
        row = self.db.get("evidence", art.evidence_id)
        self.assertIsNotNone(row)
        self.assertEqual(row["engagement_id"], "eng_1")
        self.assertEqual(self.db.list("evidence", tenant_id="t1", engagement_id="eng_1")[0]["evidence_id"], art.evidence_id)
        self.assertEqual(self.db.list("evidence", tenant_id="other"), [])


class EvidenceBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.store = EvidenceStore(self.base / "evidence")
        self.key = b"k" * 32

    def make(self, text="clean text", engagement="eng_1", tenant="t1"):
        return self.store.put(
            text,
            kind="tool_output",
            media_type="application/json",
            engagement_id=engagement,
            tenant_id=tenant,
            actor="agent:code_auditor",
            source={"tool": "code.scan", "action_id": "act_1"},
        )

    def export(self, artifacts, *, key="default", engagement="eng_1", tenant="t1", dest="bundle"):
        use_key = self.key if key == "default" else key
        return self.store.export_bundle(
            self.base / dest,
            engagement,
            artifacts,
            key=use_key,
            roe_hash="sha256:roe",
            run_id="run_1",
            tenant_id=tenant,
        )

    def test_export_and_verify_clean_bundle(self):
        art = self.make(f'{{"api_key": "{LAB_KEY}"}}')
        bundle = self.export([art])
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertEqual(manifest["engagement_id"], "eng_1")
        self.assertEqual(manifest["run_id"], "run_1")
        self.assertEqual(manifest["roe_hash"], "sha256:roe")
        self.assertEqual(manifest["note"], BUNDLE_NOTE)
        self.assertIn("signature", manifest)
        self.assertNotIn(LAB_KEY, json.dumps({k: v for k, v in manifest.items() if k != "files"}))
        raw_rel = f"artifacts/raw/{art.sha256}"
        red_rel = f"artifacts/redacted/{art.redacted_sha256}"
        self.assertEqual(manifest["files"][raw_rel], art.sha256)
        self.assertEqual(manifest["files"][red_rel], art.redacted_sha256)
        self.assertNotIn(LAB_KEY, (bundle / red_rel).read_text())

        result = EvidenceStore.verify_bundle(bundle)
        self.assertTrue(result["valid"], result["errors"])
        self.assertIsNone(result["signature_valid"])
        self.assertGreater(result["checked"], 0)

        signed = EvidenceStore.verify_bundle(bundle, key=self.key)
        self.assertTrue(signed["valid"], signed["errors"])
        self.assertTrue(signed["signature_valid"])

    def test_wrong_key_fails_signature(self):
        art = self.make()
        bundle = self.export([art])
        result = EvidenceStore.verify_bundle(bundle, key=b"x" * 32)
        self.assertFalse(result["valid"])
        self.assertFalse(result["signature_valid"])
        self.assertIn("SIGNATURE_INVALID", result["errors"])

    def test_unsigned_bundle_with_key_fails_signature(self):
        art = self.make()
        bundle = self.export([art], key=None)
        self.assertIsNone(EvidenceStore.verify_bundle(bundle)["signature_valid"])
        result = EvidenceStore.verify_bundle(bundle, key=self.key)
        self.assertFalse(result["valid"])
        self.assertFalse(result["signature_valid"])

    def test_tampered_bundle_file_is_invalid(self):
        art = self.make(f'{{"api_key": "{LAB_KEY}"}}')
        bundle = self.export([art])
        target = bundle / "artifacts" / "redacted" / art.redacted_sha256
        os.chmod(target, 0o600)
        data = bytearray(target.read_bytes())
        data[0] ^= 0x01
        target.write_bytes(bytes(data))
        result = EvidenceStore.verify_bundle(bundle)
        self.assertFalse(result["valid"])
        self.assertTrue(any("HASH_MISMATCH" in e or "REDACTED_HASH_MISMATCH" in e for e in result["errors"]))

    def test_deleted_bundle_file_is_invalid(self):
        art = self.make()
        bundle = self.export([art])
        os.unlink(bundle / "artifacts" / "raw" / art.sha256)
        result = EvidenceStore.verify_bundle(bundle)
        self.assertFalse(result["valid"])
        self.assertTrue(any("MISSING" in e for e in result["errors"]))

    def test_manifest_path_traversal_rejected(self):
        art = self.make()
        bundle = self.export([art])
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"]["../outside.txt"] = "0" * 64
        manifest_path.write_text(json.dumps(manifest))
        result = EvidenceStore.verify_bundle(bundle)
        self.assertFalse(result["valid"])
        self.assertTrue(any("UNSAFE_PATH" in e for e in result["errors"]))

    def test_tampered_manifest_with_resigned_hashes_caught_with_key(self):
        art = self.make()
        bundle = self.export([art])
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["roe_hash"] = "sha256:forged"
        manifest_path.write_text(json.dumps(manifest))
        self.assertFalse(EvidenceStore.verify_bundle(bundle, key=self.key)["signature_valid"])

    def test_meta_mismatch_in_bundle_detected(self):
        art = self.make(f'{{"api_key": "{LAB_KEY}"}}')
        bundle = self.export([art])
        meta_path = bundle / "meta" / f"{art.evidence_id}.json"
        meta = json.loads(meta_path.read_text())
        meta["redacted_sha256"] = "f" * 64
        meta_path.write_text(json.dumps(meta))
        result = EvidenceStore.verify_bundle(bundle)
        self.assertFalse(result["valid"])
        self.assertTrue(any("META_MISMATCH" in e for e in result["errors"]))

    def test_redacted_flag_without_change_detected(self):
        art = self.make()
        bundle = self.export([art])
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"][0]["redacted"] = True  # but sha256 == redacted_sha256
        manifest_path.write_text(json.dumps(manifest))
        result = EvidenceStore.verify_bundle(bundle)
        self.assertFalse(result["valid"])
        self.assertTrue(any("REDACTION_NOT_APPLIED" in e for e in result["errors"]))

    def test_malformed_or_missing_manifest_never_raises(self):
        bad = self.base / "bad_bundle"
        bad.mkdir()
        result = EvidenceStore.verify_bundle(bad)
        self.assertFalse(result["valid"])
        (bad / "manifest.json").write_text("{not json")
        result = EvidenceStore.verify_bundle(bad)
        self.assertFalse(result["valid"])
        (bad / "manifest.json").write_text("[1, 2, 3]")
        result = EvidenceStore.verify_bundle(bad)
        self.assertFalse(result["valid"])

    def test_export_rejects_cross_engagement_artifact(self):
        foreign = self.make("x", engagement="eng_2")
        with self.assertRaises(EvidenceError) as ctx:
            self.export([foreign], engagement="eng_1")
        self.assertEqual(ctx.exception.code, "CROSS_ENGAGEMENT_EVIDENCE")

    def test_export_rejects_cross_tenant_artifact(self):
        foreign = self.make("x", tenant="t2")
        with self.assertRaises(EvidenceError) as ctx:
            self.export([foreign], tenant="t1")
        self.assertEqual(ctx.exception.code, "CROSS_TENANT_EVIDENCE")

    def test_export_rejects_tampered_artifact(self):
        art = self.make("clean")
        os.unlink(self.store.redacted_path("eng_1", art.redacted_sha256))
        with self.assertRaises(EvidenceIntegrityError):
            self.export([art])


if __name__ == "__main__":
    unittest.main()
