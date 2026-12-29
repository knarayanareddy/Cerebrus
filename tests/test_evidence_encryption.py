"""Encryption-at-rest tests for EvidenceStore and encrypted bundles."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import (
    aead_decrypt,
    derive_key,
    generate_signing_key,
    is_encrypted,
)
from aegis.evidence import EvidenceError, EvidenceIntegrityError, EvidenceStore

LAB_KEY = "sk-lab-not-a-real-key-0123456789"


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
        self.assertEqual(art.encryption, "chacha20-poly1305")
        raw_file = self.store.raw_path("eng_enc", art.sha256)
        red_file = self.store.redacted_path("eng_enc", art.redacted_sha256)
        raw_stored = raw_file.read_bytes()
        red_stored = red_file.read_bytes()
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
        self.assertEqual(meta["encryption"], "chacha20-poly1305")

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


if __name__ == "__main__":
    unittest.main()
