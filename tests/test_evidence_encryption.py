"""Encryption-at-rest tests for EvidenceStore and encrypted bundles."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import (
    AEAD_LABEL_LEGACY,
    AEAD_LABEL_V2_NATIVE,
    AEAD_LABEL_V2_PURE,
    aead_decrypt,
    aead_encrypt,
    crypto_info,
    derive_key,
    generate_signing_key,
    is_encrypted,
)
from aegis.evidence import (
    DATA_CLASS_RETENTION_DAYS,
    ENCRYPTION_DEFAULT,
    EvidenceArtifact,
    EvidenceError,
    EvidenceIntegrityError,
    EvidenceStore,
)

LAB_KEY = "sk-lab-not-a-real-key-0123456789"
ACTIVE_AEAD_LABEL = crypto_info()["aead"]["active_label"]


def _other_aead_label(label: str) -> str:
    return AEAD_LABEL_V2_PURE if label == AEAD_LABEL_V2_NATIVE else AEAD_LABEL_V2_NATIVE


class EncryptedEvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.cipher_key = derive_key(b"operator-secret", "aegis-evidence-v1")
        self.store = EvidenceStore(self.base / "evidence", cipher_key=self.cipher_key)

    def put(self, text=None, *, engagement="eng_enc", tenant="t1", source=None):
        payload = text if text is not None else f'{{"api_key": "{LAB_KEY}"}}'
        return self.store.put(
            payload,
            kind="tool_output",
            media_type="application/json",
            engagement_id=engagement,
            tenant_id=tenant,
            actor="agent:code_auditor",
            source=source,
        )

    def test_put_encrypts_files_and_keeps_plaintext_hashes(self):
        art = self.put()
        self.assertTrue(art.encrypted)
        self.assertEqual(art.encryption, ACTIVE_AEAD_LABEL)
        raw_file = self.store.raw_path("eng_enc", art.sha256)
        red_file = self.store.redacted_path("eng_enc", art.redacted_sha256)
        raw_stored = raw_file.read_bytes()
        red_stored = red_file.read_bytes()
        self.assertTrue(raw_stored.startswith(b"AEGIS2"))
        self.assertTrue(red_stored.startswith(b"AEGIS2"))
        self.assertTrue(is_encrypted(raw_stored))
        self.assertTrue(is_encrypted(red_stored))
        self.assertNotIn(LAB_KEY.encode(), raw_stored)
        self.assertNotIn(LAB_KEY.encode(), red_stored)
        self.assertNotIn(b"api_key", raw_stored)
        # The recorded hashes are over plaintext bytes.
        import hashlib

        plain = f'{{"api_key": "{LAB_KEY}"}}'.encode()
        self.assertEqual(art.sha256, hashlib.sha256(plain).hexdigest())
        self.assertEqual(self.store.get_raw(art), plain)
        redacted_text = self.store.get_redacted_text(art)
        self.assertNotIn(LAB_KEY, redacted_text)
        self.assertIn("[REDACTED]", redacted_text)
        self.assertTrue(self.store.verify(art))
        # Metadata copy records encryption, never the plaintext secret.
        meta_text = self.store.meta_path("eng_enc", art.evidence_id).read_text()
        self.assertNotIn(LAB_KEY, meta_text)
        meta = json.loads(meta_text)
        self.assertTrue(meta["encrypted"])
        self.assertEqual(meta["encryption"], ACTIVE_AEAD_LABEL)

    def test_legacy_aegis1_artifact_still_reads_and_verifies(self):
        from aegis.evidence import _aad

        art = self.put('{"status": "legacy"}')
        plain_raw = self.store.get_raw(art)
        plain_red = self.store.get_redacted(art)
        raw_file = self.store.raw_path("eng_enc", art.sha256)
        red_file = self.store.redacted_path("eng_enc", art.redacted_sha256)
        os.chmod(raw_file, 0o600)
        os.chmod(red_file, 0o600)
        raw_file.write_bytes(
            aead_encrypt(self.cipher_key, plain_raw, aad=_aad("raw"), algorithm=AEAD_LABEL_LEGACY)
        )
        red_file.write_bytes(
            aead_encrypt(self.cipher_key, plain_red, aad=_aad("redacted"), algorithm=AEAD_LABEL_LEGACY)
        )
        self.assertTrue(raw_file.read_bytes().startswith(b"AEGIS1"))
        meta_file = self.store.meta_path("eng_enc", art.evidence_id)
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        meta["encryption"] = AEAD_LABEL_LEGACY
        meta_file.write_text(json.dumps(meta), encoding="utf-8")
        legacy_art = EvidenceArtifact.from_dict(dict(art.to_dict(), encryption=AEAD_LABEL_LEGACY))
        self.assertEqual(self.store.get_raw(legacy_art), plain_raw)
        self.assertTrue(self.store.verify(legacy_art))
        # A record that claims the new label rejects the legacy blob.
        self.assertFalse(self.store.verify(art))

    def test_duplicate_content_across_artifacts_still_decrypts(self):
        first = self.put('{"status": "ok"}')
        second = self.put('{"status": "ok"}')
        self.assertNotEqual(first.evidence_id, second.evidence_id)
        self.assertEqual(first.sha256, second.sha256)
        self.assertEqual(self.store.get_raw(first), self.store.get_raw(second))
        self.assertTrue(self.store.verify(first))
        self.assertTrue(self.store.verify(second))

    def test_tampered_ciphertext_fails_verify_and_decrypt(self):
        art = self.put()
        raw_file = self.store.raw_path("eng_enc", art.sha256)
        original = raw_file.read_bytes()
        os.chmod(raw_file, 0o600)
        tampered = bytearray(original)
        tampered[-1] ^= 0x01
        raw_file.write_bytes(bytes(tampered))
        self.assertFalse(self.store.verify(art))
        with self.assertRaises(EvidenceIntegrityError) as ctx:
            self.store.get_raw(art)
        self.assertEqual(ctx.exception.code, "DECRYPT_FAILED")
        # Swapping the raw ciphertext into the redacted path is also rejected
        # because associated data binds the stream type.
        raw_file.write_bytes(original)
        red_file = self.store.redacted_path("eng_enc", art.redacted_sha256)
        os.chmod(red_file, 0o600)
        red_file.write_bytes(original)
        self.assertFalse(self.store.verify(art))

    def test_wrong_cipher_key_store_cannot_read_or_verify(self):
        art = self.put()
        wrong = EvidenceStore(self.base / "evidence", cipher_key=b"w" * 32)
        with self.assertRaises(EvidenceIntegrityError) as ctx:
            wrong.get_raw(art)
        self.assertEqual(ctx.exception.code, "DECRYPT_FAILED")
        self.assertFalse(wrong.verify(art))
        plain_store = EvidenceStore(self.base / "evidence")
        with self.assertRaises(EvidenceIntegrityError):
            plain_store.get_raw(art)

    def test_invalid_cipher_key_rejected(self):
        for bad in (b"short", b"k" * 31, b"k" * 33, "text"):
            with self.assertRaises(EvidenceError) as ctx:
                EvidenceStore(self.base / "bad", cipher_key=bad)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "INVALID_CIPHER_KEY")

    def test_meta_tamper_detected(self):
        art = self.put()
        meta_file = self.store.meta_path("eng_enc", art.evidence_id)
        meta = json.loads(meta_file.read_text())
        meta["encrypted"] = False
        os.chmod(meta_file, 0o600)
        meta_file.write_text(json.dumps(meta))
        self.assertFalse(self.store.verify(art))


class EncryptedBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.cipher_key = derive_key(b"operator-secret", "aegis-evidence-v1")
        self.store = EvidenceStore(self.base / "evidence", cipher_key=self.cipher_key)
        self.signing_key = generate_signing_key("ed25519")
        self.hmac_key = bytes(range(32))

    def make(self):
        return self.store.put(
            f'{{"api_key": "{LAB_KEY}"}}',
            kind="tool_output",
            media_type="application/json",
            engagement_id="eng_enc",
            tenant_id="t1",
            actor="agent:code_auditor",
            source={"tool": "code.scan", "action_id": "act_1"},
        )

    def export(self, art, key="ed25519", dest="bundle"):
        use_key = self.signing_key if key == "ed25519" else key
        return self.store.export_bundle(
            self.base / dest,
            "eng_enc",
            [art],
            key=use_key,
            roe_hash="sha256:roe",
            run_id="run_1",
            tenant_id="t1",
        )

    def test_bundle_contains_ciphertext_and_verifies(self):
        art = self.make()
        bundle = self.export(art)
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertTrue(manifest["encrypted"])
        self.assertRegex(manifest["signature"], r"^ed25519:[0-9a-f]{128}$")
        raw_rel = f"artifacts/raw/{art.sha256}"
        red_rel = f"artifacts/redacted/{art.redacted_sha256}"
        raw_stored = (bundle / raw_rel).read_bytes()
        red_stored = (bundle / red_rel).read_bytes()
        self.assertTrue(is_encrypted(raw_stored))
        self.assertTrue(is_encrypted(red_stored))
        self.assertNotIn(LAB_KEY.encode(), raw_stored)
        self.assertNotIn(LAB_KEY.encode(), red_stored)
        self.assertNotEqual(manifest["files"][raw_rel], art.sha256)
        self.assertEqual(manifest["files"][raw_rel], __import__("hashlib").sha256(raw_stored).hexdigest())
        # Integrity without a cipher key.
        result = EvidenceStore.verify_bundle(bundle)
        self.assertTrue(result["valid"], result["errors"])
        self.assertIsNone(result["signature_valid"])
        self.assertEqual(result["encrypted_artifacts"], 1)
        # Signatures.
        signed = EvidenceStore.verify_bundle(bundle, key=self.signing_key)
        self.assertTrue(signed["valid"], signed["errors"])
        self.assertTrue(signed["signature_valid"])
        self.assertEqual(signed["encrypted_artifacts"], 1)
        self.assertFalse(EvidenceStore.verify_bundle(bundle, key=generate_signing_key("ed25519"))["signature_valid"])
        self.assertFalse(EvidenceStore.verify_bundle(bundle, key=self.hmac_key)["signature_valid"])
        # Decryption with the right key.
        decrypted = EvidenceStore.verify_bundle(bundle, key=self.signing_key, cipher_key=self.cipher_key)
        self.assertTrue(decrypted["valid"], decrypted["errors"])
        self.assertEqual(decrypted["encrypted_artifacts"], 1)
        # Wrong or missing cipher key cannot prove plaintext hashes.
        wrong = EvidenceStore.verify_bundle(bundle, cipher_key=b"w" * 32)
        self.assertFalse(wrong["valid"])
        self.assertTrue(any(e.startswith("DECRYPT_FAILED") for e in wrong["errors"]))
        missing = EvidenceStore.verify_bundle(bundle, cipher_key=b"short")
        self.assertFalse(missing["valid"])
        self.assertIn("INVALID_CIPHER_KEY", missing["errors"])

    def test_tampered_bundle_ciphertext_is_invalid(self):
        art = self.make()
        bundle = self.export(art)
        target = bundle / "artifacts" / "raw" / art.sha256
        os.chmod(target, 0o600)
        data = bytearray(target.read_bytes())
        data[-1] ^= 0x01
        target.write_bytes(bytes(data))
        result = EvidenceStore.verify_bundle(bundle, cipher_key=self.cipher_key)
        self.assertFalse(result["valid"])
        self.assertTrue(any("HASH_MISMATCH" in e or "DECRYPT_FAILED" in e or "RAW_HASH_MISMATCH" in e for e in result["errors"]))

    def test_manifest_encrypted_flag_cannot_be_flipped(self):
        art = self.make()
        bundle = self.export(art)
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"][0]["encrypted"] = False
        manifest_path.write_text(json.dumps(manifest))
        result = EvidenceStore.verify_bundle(bundle)
        self.assertFalse(result["valid"])
        self.assertTrue(any("META_MISMATCH" in e or "HASH_MISMATCH" in e for e in result["errors"]))

    def test_hmac_signed_encrypted_bundle_keeps_old_signature_format(self):
        art = self.make()
        bundle = self.export(art, key=self.hmac_key, dest="hmac_bundle")
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertRegex(manifest["signature"], r"^hmac-sha256:[0-9a-f]{64}$")
        result = EvidenceStore.verify_bundle(bundle, key=self.hmac_key, cipher_key=self.cipher_key)
        self.assertTrue(result["valid"], result["errors"])
        self.assertTrue(result["signature_valid"])
        self.assertFalse(EvidenceStore.verify_bundle(bundle, key=self.signing_key)["signature_valid"])

    def test_unencrypted_bundle_has_zero_encrypted_artifacts(self):
        plain = EvidenceStore(self.base / "plain")
        art = plain.put(
            "clean text",
            kind="tool_output",
            media_type="application/json",
            engagement_id="eng_enc",
            tenant_id="t1",
            actor="agent",
        )
        bundle = plain.export_bundle(self.base / "plain_bundle", "eng_enc", [art], key=self.hmac_key)
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertNotIn("encrypted", manifest)
        result = EvidenceStore.verify_bundle(bundle, key=self.hmac_key)
        self.assertTrue(result["valid"], result["errors"])
        self.assertEqual(result["encrypted_artifacts"], 0)
        self.assertEqual(manifest["files"][f"artifacts/raw/{art.sha256}"], art.sha256)


class KeyRotationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.old_key = derive_key(b"old-operator-secret", "aegis-evidence-v1")
        self.new_key = derive_key(b"new-operator-secret", "aegis-evidence-v1")
        self.store = EvidenceStore(self.base / "evidence", cipher_key=self.old_key)
        self.hmac_key = bytes(range(32))

    def make(self, label="secret"):
        return self.store.put(
            f'{{"api_key": "{LAB_KEY}-{label}"}}',
            kind="tool_output",
            media_type="application/json",
            engagement_id="eng_rot",
            tenant_id="t1",
            actor="agent:code_auditor",
        )

    def test_rotation_defaults_are_documented(self):
        self.assertFalse(ENCRYPTION_DEFAULT)
        self.assertEqual(DATA_CLASS_RETENTION_DAYS, {"raw": 30, "redacted": 90, "meta": 365})

    def test_previous_keys_validate(self):
        for bad in ([b"short"], ("text",), [b"k" * 33]):
            with self.assertRaises(EvidenceError) as ctx:
                EvidenceStore(self.base / "bad", cipher_key=self.old_key, previous_cipher_keys=bad)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "INVALID_PREVIOUS_CIPHER_KEYS")
        with self.assertRaises(EvidenceError) as ctx:
            EvidenceStore(self.base / "bad2", previous_cipher_keys=[b"k" * 32] * 9)
        self.assertEqual(ctx.exception.code, "INVALID_PREVIOUS_CIPHER_KEYS")

    def test_store_reads_with_previous_key_during_migration(self):
        art = self.make()
        migrated = EvidenceStore(
            self.base / "evidence", cipher_key=self.new_key, previous_cipher_keys=[self.old_key]
        )
        self.assertTrue(migrated.verify(art))
        self.assertEqual(migrated.get_raw(art), self.store.get_raw(art))
        # A store that only knows the new key cannot read the old artifact.
        only_new = EvidenceStore(self.base / "evidence", cipher_key=self.new_key)
        with self.assertRaises(EvidenceIntegrityError) as ctx:
            only_new.get_raw(art)
        self.assertEqual(ctx.exception.code, "DECRYPT_FAILED")
        self.assertFalse(only_new.verify(art))

    def test_rekey_rewrites_files_and_updates_meta(self):
        first = self.make("one")
        second = self.make("two")
        # Duplicate content shares a content-addressed file and must rotate once.
        duplicate = self.make("one")
        updated = self.store.rekey([first, second, duplicate], self.new_key)
        self.assertEqual(len(updated), 3)
        for old_art, new_art in zip([first, second, duplicate], updated):
            self.assertTrue(new_art.encrypted)
            self.assertEqual(new_art.encryption, ACTIVE_AEAD_LABEL)
            self.assertEqual(new_art.sha256, old_art.sha256)
            meta = json.loads(self.store.meta_path("eng_rot", new_art.evidence_id).read_text())
            self.assertEqual(meta["encryption"], new_art.encryption)
        # Old-key-only store can no longer decrypt the rotated files.
        with self.assertRaises(EvidenceIntegrityError):
            self.store.get_raw(updated[0])
        # New key alone reads and verifies the rotated artifacts.
        new_store = EvidenceStore(self.base / "evidence", cipher_key=self.new_key)
        for art in updated:
            self.assertTrue(new_store.verify(art))
            self.assertIn("[REDACTED]", new_store.get_redacted_text(art))
        self.assertEqual(new_store.get_raw(updated[0]), f'{{"api_key": "{LAB_KEY}-one"}}'.encode())
        self.assertEqual(new_store.get_raw(updated[1]), f'{{"api_key": "{LAB_KEY}-two"}}'.encode())
        self.assertEqual(new_store.get_raw(updated[2]), f'{{"api_key": "{LAB_KEY}-one"}}'.encode())
        # New key with the old key as previous still reads both generations.
        mixed = EvidenceStore(
            self.base / "evidence", cipher_key=self.new_key, previous_cipher_keys=[self.old_key]
        )
        self.assertTrue(mixed.verify(updated[1]))
        # Rekeying plaintext evidence encrypts it.
        plain_store = EvidenceStore(self.base / "plain")
        plain_art = plain_store.put(
            "plain text",
            kind="tool_output",
            media_type="text/plain",
            engagement_id="eng_rot",
            tenant_id="t1",
            actor="agent",
        )
        rotated_plain = plain_store.rekey([plain_art], self.new_key)[0]
        self.assertTrue(rotated_plain.encrypted)
        self.assertEqual(rotated_plain.encryption, ACTIVE_AEAD_LABEL)
        self.assertEqual(EvidenceStore(self.base / "plain", cipher_key=self.new_key).get_raw(rotated_plain), b"plain text")

    def test_rekey_rejects_bad_new_key(self):
        art = self.make()
        with self.assertRaises(EvidenceError) as ctx:
            self.store.rekey([art], b"short")
        self.assertEqual(ctx.exception.code, "INVALID_CIPHER_KEY")

    def _make_legacy_record(self, label="legacy"):
        """Create an artifact whose files, meta and label are legacy AEGIS1."""
        from aegis.evidence import _aad

        art = self.make(label)
        plain_raw = self.store.get_raw(art)
        plain_red = self.store.get_redacted(art)
        raw_file = self.store.raw_path("eng_rot", art.sha256)
        red_file = self.store.redacted_path("eng_rot", art.redacted_sha256)
        os.chmod(raw_file, 0o600)
        os.chmod(red_file, 0o600)
        raw_file.write_bytes(
            aead_encrypt(self.old_key, plain_raw, aad=_aad("raw"), algorithm=AEAD_LABEL_LEGACY)
        )
        red_file.write_bytes(
            aead_encrypt(self.old_key, plain_red, aad=_aad("redacted"), algorithm=AEAD_LABEL_LEGACY)
        )
        legacy = EvidenceArtifact.from_dict(dict(art.to_dict(), encryption=AEAD_LABEL_LEGACY))
        meta_file = self.store.meta_path("eng_rot", legacy.evidence_id)
        os.chmod(meta_file, 0o600)
        meta_file.write_text(json.dumps(legacy.to_dict()), encoding="utf-8")
        self.assertTrue(raw_file.read_bytes().startswith(b"AEGIS1"))
        self.assertTrue(self.store.verify(legacy))
        return legacy, plain_raw

    def test_rekey_updates_persisted_legacy_artifact_record_in_store(self):
        from aegis.evidence import save_artifact
        from aegis.store import Store

        db = Store(self.base / "run.db")
        self.addCleanup(db.close)
        legacy, plain_raw = self._make_legacy_record()
        save_artifact(db, legacy)
        persisted = db.get("evidence", legacy.evidence_id)
        self.assertEqual(persisted["encryption"], AEAD_LABEL_LEGACY)
        self.assertTrue(self.store.verify(persisted))

        updated = self.store.rekey([legacy], self.new_key, store=db)
        self.assertEqual(updated[0].encryption, ACTIVE_AEAD_LABEL)
        updated_doc = db.get("evidence", legacy.evidence_id)
        self.assertEqual(updated_doc["encryption"], ACTIVE_AEAD_LABEL)
        new_store = EvidenceStore(self.base / "evidence", cipher_key=self.new_key)
        self.assertTrue(new_store.verify(updated_doc))
        self.assertEqual(new_store.get_raw(updated_doc), plain_raw)
        # Old-key-only store cannot read the rotated ciphertext.
        with self.assertRaises(EvidenceIntegrityError):
            self.store.get_raw(updated_doc)
        # The stale legacy record still fails closed (label mismatch), not silently accepted.
        with self.assertRaises(EvidenceIntegrityError) as ctx:
            new_store.get_raw(legacy)
        self.assertEqual(ctx.exception.code, "ENCRYPTION_LABEL_MISMATCH")
        self.assertFalse(new_store.verify(legacy))
        # Meta tampering after rotation still fails verification.
        meta_file = self.store.meta_path("eng_rot", legacy.evidence_id)
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        meta["encryption"] = AEAD_LABEL_LEGACY
        os.chmod(meta_file, 0o600)
        meta_file.write_text(json.dumps(meta), encoding="utf-8")
        self.assertFalse(new_store.verify(updated_doc))

    def test_rekey_refuses_to_overwrite_mismatched_store_record(self):
        from aegis.store import Store

        db = Store(self.base / "run.db")
        self.addCleanup(db.close)
        legacy, _plain = self._make_legacy_record()
        other = dict(legacy.to_dict(), tenant_id="other-tenant")
        db.put("evidence", legacy.evidence_id, other, tenant_id="other-tenant", engagement_id="eng_rot")
        with self.assertRaises(EvidenceError) as ctx:
            self.store.rekey([legacy], self.new_key, store=db)
        self.assertEqual(ctx.exception.code, "REKEY_STORE_RECORD_MISMATCH")
        # Untouched record remains under the other tenant.
        self.assertEqual(db.get("evidence", legacy.evidence_id)["tenant_id"], "other-tenant")

    def test_rekey_without_store_reports_unpersisted_record_stays_legacy(self):
        from aegis.evidence import save_artifact
        from aegis.store import Store

        db = Store(self.base / "run.db")
        self.addCleanup(db.close)
        legacy, _plain = self._make_legacy_record()
        save_artifact(db, legacy)
        updated = self.store.rekey([legacy], self.new_key)
        self.assertEqual(updated[0].encryption, ACTIVE_AEAD_LABEL)
        # Without store=, the persisted record keeps the legacy label and fails closed.
        self.assertEqual(db.get("evidence", legacy.evidence_id)["encryption"], AEAD_LABEL_LEGACY)
        new_store = EvidenceStore(self.base / "evidence", cipher_key=self.new_key)
        self.assertFalse(new_store.verify(db.get("evidence", legacy.evidence_id)))

    def test_encryption_label_mismatch_fails_closed(self):
        art = self.make()
        tampered = dict(art.to_dict())
        tampered["encryption"] = _other_aead_label(art.encryption)
        with self.assertRaises(EvidenceIntegrityError) as ctx:
            self.store.get_raw(tampered)
        self.assertEqual(ctx.exception.code, "ENCRYPTION_LABEL_MISMATCH")
        self.assertFalse(self.store.verify(tampered))
        unsupported = dict(art.to_dict())
        unsupported["encryption"] = "rot13"
        with self.assertRaises(EvidenceIntegrityError) as ctx2:
            self.store.get_raw(unsupported)
        self.assertEqual(ctx2.exception.code, "ENCRYPTION_LABEL_MISMATCH")

    def test_verify_bundle_with_previous_keys(self):
        art = self.make()
        updated = self.store.rekey([art], self.new_key)
        new_store = EvidenceStore(self.base / "evidence", cipher_key=self.new_key)
        bundle = new_store.export_bundle(self.base / "rot_bundle", "eng_rot", updated, key=self.hmac_key)
        # Bundle stores ciphertext; decrypting checks artifact hashes.
        result = EvidenceStore.verify_bundle(bundle, key=self.hmac_key, cipher_key=self.new_key)
        self.assertTrue(result["valid"], result["errors"])
        wrong = EvidenceStore.verify_bundle(bundle, cipher_key=b"z" * 32, previous_cipher_keys=[self.old_key])
        self.assertFalse(wrong["valid"])
        self.assertTrue(any(e.startswith("DECRYPT_FAILED") for e in wrong["errors"]))
        invalid_prev = EvidenceStore.verify_bundle(bundle, cipher_key=self.new_key, previous_cipher_keys=[b"bad"])
        self.assertFalse(invalid_prev["valid"])
        self.assertIn("INVALID_PREVIOUS_CIPHER_KEYS", invalid_prev["errors"])
        # Label tamper in the bundle manifest is rejected.
        manifest_path = bundle / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"][0]["encryption"] = _other_aead_label(manifest["artifacts"][0]["encryption"])
        manifest_path.write_text(json.dumps(manifest))
        tampered = EvidenceStore.verify_bundle(bundle, cipher_key=self.new_key)
        self.assertFalse(tampered["valid"])
        self.assertTrue(any("ENCRYPTION_LABEL_MISMATCH" in e for e in tampered["errors"]))

if __name__ == "__main__":
    unittest.main()
