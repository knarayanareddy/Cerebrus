"""Tests for versioned crypto labels, optional native backend and fail-closed paths."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import (
    AEAD_LABEL_LEGACY,
    AEAD_LABEL_V2_NATIVE,
    AEAD_LABEL_V2_PURE,
    ED25519_LABEL_NATIVE,
    ED25519_LABEL_PURE,
    CryptoError,
    SigningKey,
    aead_algorithm_label,
    aead_decrypt,
    aead_encrypt,
    crypto_info,
    ed25519_generate,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    generate_signing_key,
    is_encrypted,
    load_signing_key,
    native_available,
    save_signing_key,
)

RFC8032_VECTORS = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
]

AEAD_KEY = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
AEAD_NONCE = bytes.fromhex("070000004041424344454647")
AEAD_AAD = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
AEAD_PLAINTEXT = (
    b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip "
    b"for the future, sunscreen would be it."
)
AEAD_CIPHERTEXT = bytes.fromhex(
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116"
)
AEAD_TAG = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")


class BackendSelectionTests(unittest.TestCase):
    def test_info_reports_labels_and_backends(self):
        info = crypto_info()
        self.assertEqual(info["hkdf"]["label"], "hkdf-sha256")
        self.assertEqual(info["hmac"]["label"], "hmac-sha256")
        self.assertEqual(info["ed25519"]["wire_format"], "ed25519:<hex>")
        self.assertIn(ED25519_LABEL_PURE, info["ed25519"]["labels"])
        self.assertIn(ED25519_LABEL_NATIVE, info["ed25519"]["labels"])
        self.assertIn(AEAD_LABEL_LEGACY, info["aead"]["labels"])
        self.assertIn(AEAD_LABEL_V2_PURE, info["aead"]["labels"])
        self.assertIn(AEAD_LABEL_V2_NATIVE, info["aead"]["labels"])
        self.assertEqual(info["ed25519"]["native_available"], native_available("ed25519"))
        self.assertEqual(info["aead"]["native_available"], native_available("aead"))

    def test_unknown_backend_and_native_unavailable_fail_closed(self):
        with self.assertRaises(CryptoError) as ctx:
            ed25519_sign(os.urandom(32), b"msg", backend="quantum")
        self.assertEqual(ctx.exception.code, "UNKNOWN_BACKEND")
        with self.assertRaises(CryptoError) as ctx:
            aead_encrypt(b"k" * 32, b"data", backend="quantum")
        self.assertEqual(ctx.exception.code, "UNKNOWN_BACKEND")
        with self.assertRaises(CryptoError) as ctx:
            generate_signing_key("ed25519", backend="quantum")
        self.assertEqual(ctx.exception.code, "UNKNOWN_BACKEND")
        if not native_available("ed25519"):
            with self.assertRaises(CryptoError) as ctx:
                generate_signing_key("ed25519", backend="native")
            self.assertEqual(ctx.exception.code, "NATIVE_BACKEND_UNAVAILABLE")
            with self.assertRaises(CryptoError) as ctx:
                aead_encrypt(b"k" * 32, b"data", backend="native")
            self.assertEqual(ctx.exception.code, "NATIVE_BACKEND_UNAVAILABLE")
            with self.assertRaises(CryptoError) as ctx:
                SigningKey("ed25519", os.urandom(32), None, algorithm=ED25519_LABEL_NATIVE)
            self.assertEqual(ctx.exception.code, "NATIVE_BACKEND_UNAVAILABLE")

    def test_unknown_aead_algorithm_label_fails_closed(self):
        with self.assertRaises(CryptoError) as ctx:
            aead_encrypt(b"k" * 32, b"data", algorithm="chacha20-poly1305:v9:quantum")
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_ALGORITHM")
        label = b"chacha20-poly1305:v9:quantum"
        blob = b"AEGIS2" + bytes([len(label)]) + label + b"\x00" * 28
        with self.assertRaises(CryptoError) as ctx:
            aead_decrypt(b"k" * 32, blob)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_ALGORITHM")
        with self.assertRaises(CryptoError) as ctx:
            aead_algorithm_label(blob)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_ALGORITHM")
        # Unknown AEGIS2 label in a blob with unknown name.
        bad = b"AEGIS2" + bytes([5]) + b"rot13" + b"\x00" * 28
        with self.assertRaises(CryptoError) as ctx:
            aead_decrypt(b"k" * 32, bad)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_ALGORITHM")

    def test_ed25519_pure_rfc_vectors_and_cross_verification(self):
        for seed_hex, public_hex, message_hex, signature_hex in RFC8032_VECTORS:
            seed = bytes.fromhex(seed_hex)
            message = bytes.fromhex(message_hex)
            self.assertEqual(ed25519_public_key(seed, backend="pure").hex(), public_hex)
            signature = ed25519_sign(seed, message, backend="pure")
            self.assertEqual(signature.hex(), signature_hex)
            self.assertTrue(ed25519_verify(bytes.fromhex(public_hex), message, signature, backend="pure"))
            self.assertTrue(ed25519_verify(bytes.fromhex(public_hex), message, signature, backend="auto"))
            if native_available("ed25519"):
                self.assertTrue(ed25519_verify(bytes.fromhex(public_hex), message, signature, backend="native"))
                native_sig = ed25519_sign(seed, message, backend="native")
                self.assertEqual(native_sig, signature)
                self.assertTrue(ed25519_verify(bytes.fromhex(public_hex), message, native_sig, backend="pure"))
        self.assertFalse(ed25519_verify(b"\x00" * 32, b"msg", b"\x00" * 64, backend="unknown"))


class VersionedAeadTests(unittest.TestCase):
    def test_default_output_is_versioned_and_legacy_still_verifies(self):
        blob = aead_encrypt(b"k" * 32, b"payload", aad=b"a")
        self.assertTrue(blob.startswith(b"AEGIS2"))
        expected = crypto_info()["aead"]["active_label"]
        self.assertIn(expected, (AEAD_LABEL_V2_NATIVE, AEAD_LABEL_V2_PURE))
        self.assertEqual(aead_algorithm_label(blob), expected)
        self.assertTrue(is_encrypted(blob))
        self.assertEqual(aead_decrypt(b"k" * 32, blob, aad=b"a"), b"payload")
        # Legacy AEGIS1 blobs are only emitted on explicit request and still verify.
        legacy = aead_encrypt(b"k" * 32, b"payload", aad=b"a", algorithm=AEAD_LABEL_LEGACY)
        self.assertTrue(legacy.startswith(b"AEGIS1"))
        self.assertEqual(aead_algorithm_label(legacy), AEAD_LABEL_LEGACY)
        self.assertEqual(aead_decrypt(b"k" * 32, legacy, aad=b"a"), b"payload")

    def test_aegis2_pure_label_round_trip_and_tamper(self):
        blob = aead_encrypt(b"k" * 32, b"payload", aad=b"a", algorithm=AEAD_LABEL_V2_PURE)
        self.assertTrue(blob.startswith(b"AEGIS2"))
        self.assertTrue(is_encrypted(blob))
        self.assertEqual(aead_algorithm_label(blob), AEAD_LABEL_V2_PURE)
        self.assertEqual(aead_decrypt(b"k" * 32, blob, aad=b"a"), b"payload")
        for index in (0, 5, 6, 10, len(blob) // 2, -1):
            tampered = bytearray(blob)
            tampered[index] ^= 0x01
            with self.assertRaises(CryptoError):
                aead_decrypt(b"k" * 32, bytes(tampered), aad=b"a")
        with self.assertRaises(CryptoError):
            aead_decrypt(b"k" * 32, blob, aad=b"other")
        with self.assertRaises(CryptoError):
            aead_decrypt(b"x" * 32, blob, aad=b"a")
        # Truncated header/label.
        for cut in (b"AEGIS2", b"AEGIS2\x03ab", b"AEGIS2\x00"):
            with self.assertRaises(CryptoError):
                aead_decrypt(b"k" * 32, cut)
        self.assertTrue(is_encrypted(b"AEGIS2\x00"))

    def test_v2_blob_does_not_decrypt_as_wrong_key(self):
        blob = aead_encrypt(b"k" * 32, b"secret", algorithm=AEAD_LABEL_V2_PURE)
        with self.assertRaises(CryptoError) as ctx:
            aead_decrypt(b"z" * 32, blob)
        self.assertEqual(ctx.exception.code, "DECRYPT_FAILED")


class SigningKeyLabelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_pure_key_records_versioned_label_and_verifies_legacy_text(self):
        key = generate_signing_key("ed25519", backend="pure")
        self.assertEqual(key.algorithm, ED25519_LABEL_PURE)
        self.assertEqual(key.scheme, "ed25519")
        self.assertRegex(key.key_id(), r"^ed25519:[0-9a-f]{8}$")
        signature = key.sign(b"message")
        self.assertRegex(signature, r"^ed25519:[0-9a-f]{128}$")
        self.assertTrue(key.verify(b"message", signature))
        # A legacy verifier that knows nothing about labels accepts it.
        legacy = SigningKey("ed25519", key.material, key.public)
        self.assertTrue(legacy.verify(b"message", signature))
        self.assertFalse(key.verify(b"other", signature))

    def test_unknown_key_algorithm_rejected(self):
        with self.assertRaises(CryptoError) as ctx:
            SigningKey("ed25519", os.urandom(32), None, algorithm="ed25519:v9:quantum")
        self.assertEqual(ctx.exception.code, "UNKNOWN_ALGORITHM")
        with self.assertRaises(CryptoError) as ctx:
            SigningKey("hmac-sha256", b"k" * 32, None, algorithm="hmac-sha512")
        self.assertEqual(ctx.exception.code, "UNKNOWN_ALGORITHM")

    def test_key_file_records_algorithm_and_loads_legacy_file(self):
        key = generate_signing_key("ed25519", backend="pure")
        path = self.base / "operator.key"
        save_signing_key(path, key)
        document = json.loads(path.read_text())
        self.assertEqual(document["algorithm"], ED25519_LABEL_PURE)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        loaded = load_signing_key(path)
        self.assertEqual(loaded.algorithm, ED25519_LABEL_PURE)
        self.assertEqual(loaded.key_id(), key.key_id())
        # Legacy key file without the algorithm field still loads.
        legacy_doc = {k: v for k, v in document.items() if k != "algorithm"}
        legacy_path = self.base / "legacy.key"
        legacy_path.write_text(json.dumps(legacy_doc))
        os.chmod(legacy_path, 0o600)
        legacy_loaded = load_signing_key(legacy_path)
        self.assertEqual(legacy_loaded.public_key(), key.public_key())
        self.assertIn(legacy_loaded.algorithm, (ED25519_LABEL_PURE, ED25519_LABEL_NATIVE))
        # Unknown algorithm in the file fails closed.
        bad_doc = dict(document, algorithm="ed25519:v9:quantum")
        bad_path = self.base / "bad.key"
        bad_path.write_text(json.dumps(bad_doc))
        os.chmod(bad_path, 0o600)
        with self.assertRaises(ValueError):
            load_signing_key(bad_path)

    @unittest.skipUnless(native_available("ed25519"), "cryptography package not installed")
    def test_native_key_matches_pure_signatures(self):
        pure = generate_signing_key("ed25519", backend="pure")
        native = generate_signing_key("ed25519", backend="native")
        self.assertEqual(native.algorithm, ED25519_LABEL_NATIVE)
        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        message = b"cross-backend message"
        self.assertEqual(
            ed25519_sign(seed, message, backend="pure"),
            ed25519_sign(seed, message, backend="native"),
        )
        native_seed_key = SigningKey("ed25519", seed, None, algorithm=ED25519_LABEL_NATIVE)
        pure_seed_key = SigningKey("ed25519", seed, None, algorithm=ED25519_LABEL_PURE)
        self.assertEqual(native_seed_key.sign(message), pure_seed_key.sign(message))
        self.assertTrue(pure_seed_key.verify(message, native_seed_key.sign(message)))
        self.assertTrue(native_seed_key.verify(message, pure_seed_key.sign(message)))
        path = self.base / "native.key"
        save_signing_key(path, native)
        self.assertEqual(load_signing_key(path).algorithm, ED25519_LABEL_NATIVE)

    @unittest.skipUnless(native_available("aead"), "cryptography package not installed")
    def test_native_aead_parity_and_versioned_label(self):
        key = bytes(range(32))
        auto_blob = aead_encrypt(key, b"native payload", aad=b"a")
        self.assertTrue(auto_blob.startswith(b"AEGIS2"))
        self.assertEqual(aead_algorithm_label(auto_blob), AEAD_LABEL_V2_NATIVE)
        self.assertEqual(aead_decrypt(key, auto_blob, aad=b"a"), b"native payload")
        pure_blob = aead_encrypt(key, b"native payload", aad=b"a", algorithm=AEAD_LABEL_V2_PURE)
        self.assertEqual(aead_decrypt(key, pure_blob, aad=b"a"), b"native payload")
        # Cross-backend decrypt (RFC 8439 bytes are identical).
        native_blob = aead_encrypt(key, b"native payload", aad=b"a", algorithm=AEAD_LABEL_V2_NATIVE)
        self.assertEqual(aead_decrypt(key, native_blob, aad=b"a"), b"native payload")
        with self.assertRaises(CryptoError):
            aead_decrypt(b"z" * 32, native_blob, aad=b"a")
        self.assertTrue(crypto_info()["aead"]["native_available"])
        # RFC 8439 vector through the native backend via deterministic seal is
        # checked in tests.test_crypto; here verify round-trip only.


if __name__ == "__main__":
    unittest.main()
