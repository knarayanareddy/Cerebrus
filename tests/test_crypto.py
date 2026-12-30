"""Tests for aegis.crypto: Ed25519, ChaCha20-Poly1305, HKDF and key files."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import (
    CryptoError,
    SigningKey,
    _aead_open_with_nonce,
    _aead_seal_with_nonce,
    aead_decrypt,
    aead_encrypt,
    coerce_signing_key,
    derive_key,
    ed25519_generate,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    generate_signing_key,
    is_encrypted,
    load_signing_key,
    save_signing_key,
)
from aegis.roe import load_key, save_key

# RFC 8032 section 7.1, test vectors 1-3 (Ed25519, SHA-512, no prehash).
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
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]

# RFC 8439 section 2.8.2 AEAD test vector.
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


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vectors(self):
        for seed_hex, public_hex, message_hex, signature_hex in RFC8032_VECTORS:
            seed = bytes.fromhex(seed_hex)
            message = bytes.fromhex(message_hex)
            public = ed25519_public_key(seed)
            signature = ed25519_sign(seed, message)
            self.assertEqual(public.hex(), public_hex)
            self.assertEqual(signature.hex(), signature_hex)
            self.assertTrue(ed25519_verify(public, message, signature))
            self.assertTrue(ed25519_verify(bytes.fromhex(public_hex), message, bytes.fromhex(signature_hex)))

    def test_generated_key_round_trip(self):
        seed, public = ed25519_generate()
        self.assertEqual(len(seed), 32)
        self.assertEqual(len(public), 32)
        self.assertEqual(ed25519_public_key(seed), public)
        signature = ed25519_sign(seed, b"hello")
        self.assertTrue(ed25519_verify(public, b"hello", signature))
        self.assertFalse(ed25519_verify(public, b"hello!", signature))

    def test_tampered_signature_and_message_rejected(self):
        seed, public = ed25519_generate()
        message = b"authorized scope"
        signature = bytearray(ed25519_sign(seed, message))
        self.assertTrue(ed25519_verify(public, message, bytes(signature)))
        signature[0] ^= 0x01
        self.assertFalse(ed25519_verify(public, message, bytes(signature)))
        self.assertFalse(ed25519_verify(public, b"other scope", ed25519_sign(seed, message)))

    def test_rejects_non_canonical_s(self):
        seed, public = ed25519_generate()
        message = b"x"
        signature = ed25519_sign(seed, message)
        # Encoding S = L (the group order) is never canonical.
        s_bytes = (2**252 + 27742317777372353535851937790883648493).to_bytes(32, "little")
        forged = signature[:32] + s_bytes
        self.assertFalse(ed25519_verify(public, message, forged))
        # S with the high bit set is also out of range.
        self.assertFalse(ed25519_verify(public, message, signature[:32] + b"\xff" * 32))

    def test_rejects_non_canonical_and_small_order_points(self):
        seed, public = ed25519_generate()
        message = b"x"
        signature = ed25519_sign(seed, message)
        # Public key with y >= p (p little-endian, sign bit clear).
        p_bytes = (2**255 - 19).to_bytes(32, "little")
        self.assertFalse(ed25519_verify(p_bytes, message, signature))
        # Identity point (y=1, x=0) is small order: reject.
        identity = b"\x01" + b"\x00" * 31
        self.assertFalse(ed25519_verify(identity, message, signature))
        # Non-canonical sign bit for x=0 point (identity with sign bit set).
        bad_sign = bytearray(identity)
        bad_sign[31] |= 0x80
        self.assertFalse(ed25519_verify(bytes(bad_sign), message, signature))

    def test_verify_never_raises_on_garbage(self):
        for bad_key in (b"", b"k" * 31, b"k" * 33, None, "not-bytes"):
            self.assertFalse(ed25519_verify(bad_key, b"msg", b"\x00" * 64))
        for bad_sig in (b"", b"\x00" * 63, b"\x00" * 65, None, 123):
            self.assertFalse(ed25519_verify(b"\x00" * 32, b"msg", bad_sig))
        self.assertFalse(ed25519_verify(b"\x00" * 32, None, b"\x00" * 64))


class AeadTests(unittest.TestCase):
    def test_rfc8439_vector(self):
        ciphertext, tag = _aead_seal_with_nonce(AEAD_KEY, AEAD_NONCE, AEAD_PLAINTEXT, AEAD_AAD)
        self.assertEqual(ciphertext, AEAD_CIPHERTEXT)
        self.assertEqual(tag, AEAD_TAG)
        plain = _aead_open_with_nonce(AEAD_KEY, AEAD_NONCE, ciphertext, tag, AEAD_AAD)
        self.assertEqual(plain, AEAD_PLAINTEXT)

    def test_round_trip_and_fresh_nonce(self):
        key = b"k" * 32
        first = aead_encrypt(key, b"secret payload", aad=b"ctx")
        second = aead_encrypt(key, b"secret payload", aad=b"ctx")
        self.assertNotEqual(first, second)
        self.assertTrue(is_encrypted(first))
        self.assertEqual(aead_decrypt(key, first, aad=b"ctx"), b"secret payload")
        self.assertEqual(aead_decrypt(key, second, aad=b"ctx"), b"secret payload")
        self.assertEqual(aead_decrypt(key, aead_encrypt(key, b""), aad=b""), b"")

    def test_tamper_and_wrong_context_fail(self):
        key = b"k" * 32
        blob = bytearray(aead_encrypt(key, b"secret payload", aad=b"ctx"))
        for index in (-1, -17, 5, 12, 20):
            tampered = bytearray(blob)
            tampered[index] ^= 0x01
            with self.assertRaises(CryptoError) as ctx:
                aead_decrypt(key, bytes(tampered), aad=b"ctx")
            # Flipping a label byte fails closed as UNSUPPORTED_ALGORITHM; all
            # other tampering fails authentication as DECRYPT_FAILED.
            self.assertIn(ctx.exception.code, ("DECRYPT_FAILED", "UNSUPPORTED_ALGORITHM"))
        with self.assertRaises(CryptoError):
            aead_decrypt(key, bytes(blob), aad=b"other")
        with self.assertRaises(CryptoError):
            aead_decrypt(b"x" * 32, bytes(blob), aad=b"ctx")
        with self.assertRaises(CryptoError):
            aead_decrypt(key, b"not-a-blob", aad=b"ctx")
        with self.assertRaises(CryptoError):
            aead_decrypt(key, b"AEGIS1" + b"\x00" * 10, aad=b"ctx")

    def test_key_length_enforced(self):
        for bad in (b"short", b"k" * 31, b"k" * 33):
            with self.assertRaises(CryptoError) as ctx:
                aead_encrypt(bad, b"data")
            self.assertEqual(ctx.exception.code, "INVALID_KEY_LENGTH")
            with self.assertRaises(CryptoError) as ctx:
                aead_decrypt(bad, b"AEGIS1" + b"\x00" * 28)
            self.assertEqual(ctx.exception.code, "INVALID_KEY_LENGTH")


class HkdfTests(unittest.TestCase):
    def test_rfc5869_case_3(self):
        # RFC 5869 test case 3: zero-length salt and info.
        ikm = bytes.fromhex("0b" * 22)
        okm = derive_key(ikm, "", length=42)
        expected = bytes.fromhex(
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
            "9d201395faa4b61a96c8"
        )
        self.assertEqual(okm, expected)

    def test_deterministic_and_length_bounded(self):
        key = derive_key(b"secret", "aegis-evidence-v1")
        self.assertEqual(len(key), 32)
        self.assertEqual(key, derive_key(b"secret", "aegis-evidence-v1"))
        self.assertNotEqual(key, derive_key(b"secret", "other-info"))
        self.assertEqual(len(derive_key(b"secret", "x", length=64)), 64)
        self.assertEqual(len(derive_key(b"secret", "", length=42, salt=b"\x00" * 32)), 42)
        for bad in (0, -1, 255 * 32 + 1):
            with self.assertRaises(CryptoError):
                derive_key(b"secret", "x", length=bad)


class SigningKeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_hmac_signing_key_matches_bytes_format(self):
        raw = bytes(range(32))
        key = generate_signing_key("hmac-sha256")
        self.assertEqual(key.scheme, "hmac-sha256")
        self.assertEqual(len(key.material), 32)
        self.assertRegex(key.key_id(), r"^hmac-sha256:[0-9a-f]{8}$")
        signature = key.sign(b"message")
        self.assertRegex(signature, r"^hmac-sha256:[0-9a-f]{64}$")
        self.assertTrue(key.verify(b"message", signature))
        self.assertFalse(key.verify(b"other", signature))
        coerced = coerce_signing_key(raw)
        self.assertEqual(coerced.scheme, "hmac-sha256")
        self.assertEqual(coerced.key_id(), coerce_signing_key(raw).key_id())
        self.assertNotEqual(coerced.key_id(), key.key_id())

    def test_ed25519_signing_key(self):
        key = generate_signing_key()
        self.assertEqual(key.scheme, "ed25519")
        self.assertEqual(len(key.material), 32)
        self.assertEqual(len(key.public_key()), 32)
        self.assertRegex(key.key_id(), r"^ed25519:[0-9a-f]{8}$")
        signature = key.sign(b"message")
        self.assertRegex(signature, r"^ed25519:[0-9a-f]{128}$")
        self.assertTrue(key.verify(b"message", signature))
        self.assertFalse(key.verify(b"other", signature))
        tampered = signature[:-2] + ("00" if signature[-2:] != "00" else "01")
        self.assertFalse(key.verify(b"message", tampered))
        self.assertFalse(key.verify(b"message", "hmac-sha256:" + "0" * 64))
        self.assertFalse(key.verify(b"message", None))
        self.assertFalse(key.verify("not-bytes", signature))

    def test_unknown_scheme_and_short_bytes_rejected(self):
        with self.assertRaises(CryptoError):
            generate_signing_key("rsa")
        for bad in (b"", b"short", None, "text"):
            with self.assertRaises(ValueError):
                coerce_signing_key(bad)

    def test_ed25519_key_file_round_trip_and_permissions(self):
        key = generate_signing_key("ed25519")
        path = self.base / "sub" / "operator.key"
        save_signing_key(path, key)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        document = json.loads(path.read_text())
        self.assertEqual(document["scheme"], "ed25519")
        self.assertEqual(document["version"], 1)
        self.assertEqual(len(document["private_key"]), 64)
        self.assertEqual(len(document["public_key"]), 64)
        loaded = load_signing_key(path)
        self.assertEqual(loaded.scheme, "ed25519")
        self.assertEqual(loaded.material, key.material)
        self.assertEqual(loaded.public_key(), key.public_key())
        self.assertEqual(loaded.key_id(), key.key_id())

    def test_hmac_key_file_compatible_with_roe_hex_format(self):
        key = generate_signing_key("hmac-sha256")
        path = self.base / "hmac.key"
        save_signing_key(path, key)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(path.read_text(), key.material.hex() + "\n")
        self.assertEqual(load_key(path), key.material)
        loaded = load_signing_key(path)
        self.assertEqual(loaded.scheme, "hmac-sha256")
        self.assertEqual(loaded.material, key.material)
        # And the reverse: a file written by roe.save_key loads here.
        other = self.base / "other.key"
        raw = os.urandom(32)
        save_key(other, raw)
        self.assertEqual(load_signing_key(other).material, raw)

    def test_key_file_permission_and_content_checks(self):
        key = generate_signing_key("ed25519")
        path = self.base / "open.key"
        save_signing_key(path, key)
        os.chmod(path, 0o644)
        with self.assertRaises(ValueError) as ctx:
            load_signing_key(path)
        self.assertIn("KEY_PERMISSIONS_TOO_OPEN", str(ctx.exception))
        os.chmod(path, 0o600)
        document = json.loads(path.read_text())
        document["public_key"] = "00" * 32
        path.write_text(json.dumps(document))
        with self.assertRaises(ValueError) as ctx:
            load_signing_key(path)
        self.assertIn("KEY_INVALID", str(ctx.exception))
        path.write_text("{not json")
        with self.assertRaises(ValueError):
            load_signing_key(path)
        path.write_text("00" * 16 + "\n")
        with self.assertRaises(ValueError):
            load_signing_key(path)

    def test_signing_key_rejects_bad_construction(self):
        with self.assertRaises(CryptoError):
            SigningKey("ed25519", b"short")
        seed, public = ed25519_generate()
        with self.assertRaises(CryptoError):
            SigningKey("ed25519", seed, b"\x00" * 32)
        with self.assertRaises(CryptoError):
            SigningKey("hmac-sha256", b"short")
        with self.assertRaises(CryptoError):
            SigningKey("unknown", b"x" * 32)


if __name__ == "__main__":
    unittest.main()
