"""Cryptography for AEGIS: Ed25519, ChaCha20-Poly1305 and HKDF-SHA256.

The core is standard library only.  Pure-Python implementations follow RFC 8032
(Ed25519), RFC 8439 (ChaCha20-Poly1305 AEAD) and RFC 5869 (HKDF-SHA256).  They
exist so the operator key can be asymmetric and evidence can be encrypted at
rest without dependencies.  They are small, audited-by-test implementations,
not a replacement for a vetted native library in high-assurance deployments.

Optional native backend: when the ``cryptography`` package is installed, the
same functions can use its Ed25519 and ChaCha20-Poly1305 implementations.  The
backend is selected by trusted local code (``backend="auto"`` prefers native,
``backend="pure"`` forces the stdlib path, ``backend="native"`` fails closed
when the package is absent).  Job payloads, model output, and tool parameters
never select the backend.  Algorithm labels are versioned:

- Ed25519 signatures keep the wire format ``ed25519:<hex>`` because the RFC
  8032 bytes are identical for both backends.  The versioned label is recorded
  on ``SigningKey.algorithm`` and in new key files:
  ``ed25519:v1:pure`` or ``ed25519:v1:native``.
- AEAD blobs: new encryptions write ``AEGIS2`` with an explicit
  length-prefixed label (``chacha20-poly1305:v2:pure`` or
  ``chacha20-poly1305:v2:native``) followed by the 12-byte nonce, ciphertext
  and 16-byte tag.  ``AEGIS1`` is the legacy header with implicit label
  ``chacha20-poly1305``: it is still read and verified, and is written only
  when a caller explicitly asks for ``algorithm="chacha20-poly1305"``.
  Decryption dispatches on the header and label and fails closed on unknown
  labels.  Legacy ``AEGIS1`` data and signatures produced before labels
  existed still verify.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "AEAD_LABEL_LEGACY",
    "AEAD_LABEL_V2_NATIVE",
    "AEAD_LABEL_V2_PURE",
    "CryptoError",
    "ED25519_LABEL_NATIVE",
    "ED25519_LABEL_PURE",
    "SigningKey",
    "aead_algorithm_label",
    "aead_decrypt",
    "aead_encrypt",
    "coerce_signing_key",
    "crypto_info",
    "derive_key",
    "ed25519_generate",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "generate_signing_key",
    "is_encrypted",
    "load_signing_key",
    "native_available",
    "require_native_crypto",
    "ensure_native_crypto_ready",
    "crypto_mode",
    "REQUIRE_NATIVE_CRYPTO_ENV",
    "save_signing_key",
]

AEAD_MAGIC = b"AEGIS1"
AEAD_MAGIC_V2 = b"AEGIS2"
ENC_SCHEME = "chacha20-poly1305"
AEAD_LABEL_LEGACY = "chacha20-poly1305"
AEAD_LABEL_V2_PURE = "chacha20-poly1305:v2:pure"
AEAD_LABEL_V2_NATIVE = "chacha20-poly1305:v2:native"
ED25519_LABEL_PURE = "ed25519:v1:pure"
ED25519_LABEL_NATIVE = "ed25519:v1:native"
SUPPORTED_AEAD_LABELS = frozenset({AEAD_LABEL_LEGACY, AEAD_LABEL_V2_PURE, AEAD_LABEL_V2_NATIVE})
SUPPORTED_ED25519_LABELS = frozenset({ED25519_LABEL_PURE, ED25519_LABEL_NATIVE})
SUPPORTED_BACKENDS = ("auto", "pure", "native")
# Production/worker images set this env var.  When enabled, auto selection must
# use the native ``cryptography`` backend and the pure-Python backend is
# refused for signing and AEAD.  It is trusted local configuration: job
# payloads, model output and tool parameters cannot select the backend.
REQUIRE_NATIVE_CRYPTO_ENV = "AEGIS_REQUIRE_NATIVE_CRYPTO"
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"", "0", "false", "no", "off"})


def crypto_mode() -> str:
    """Return ``"production"`` when native crypto is required, else ``"development"``.

    Unknown values fail closed with ``CRYPTO_MODE_INVALID`` instead of silently
    selecting the pure-Python development backend.
    """
    value = os.environ.get(REQUIRE_NATIVE_CRYPTO_ENV, "").strip().lower()
    if value in _TRUTHY:
        return "production"
    if value in _FALSY:
        return "development"
    raise CryptoError("CRYPTO_MODE_INVALID", value)


def require_native_crypto() -> bool:
    """True when the trusted local configuration requires the native backend."""
    return crypto_mode() == "production"


def ensure_native_crypto_ready() -> None:
    """Fail closed at process startup when production mode lacks native crypto.

    Development/test mode is a no-op.  In production mode
    (``AEGIS_REQUIRE_NATIVE_CRYPTO=1``) both Ed25519 and AEAD must come from the
    native ``cryptography`` backend; otherwise startup raises
    ``NATIVE_BACKEND_REQUIRED`` before any key/evidence operation can fall back.
    """
    if not require_native_crypto():
        return
    missing = [kind for kind in ("ed25519", "aead") if not native_available(kind)]
    if missing:
        raise CryptoError(
            "NATIVE_BACKEND_REQUIRED",
            "cryptography backend missing for: " + ",".join(missing),
        )


# ---------------------------------------------------------------------------
# Optional native backend (lazy import; never required)
# ---------------------------------------------------------------------------

_NATIVE_CACHE: dict[str, Any] = {}


def _load_native_ed25519():
    """Import the optional cryptography Ed25519 primitives, or return None."""
    if "ed25519" in _NATIVE_CACHE:
        return _NATIVE_CACHE["ed25519"]
    loaded = None
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )

        loaded = (Ed25519PrivateKey, Ed25519PublicKey, serialization)
    except Exception:
        loaded = None
    _NATIVE_CACHE["ed25519"] = loaded
    return loaded


def _load_native_aead():
    """Import the optional cryptography ChaCha20Poly1305 class, or return None."""
    if "aead" in _NATIVE_CACHE:
        return _NATIVE_CACHE["aead"]
    loaded = None
    try:
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

        loaded = ChaCha20Poly1305
    except Exception:
        loaded = None
    _NATIVE_CACHE["aead"] = loaded
    return loaded


def native_available(kind: str | None = None) -> bool:
    """True when the optional ``cryptography`` backend can be used.

    ``kind`` is ``"ed25519"``, ``"aead"`` or None (both available).
    """
    if kind == "ed25519":
        return _load_native_ed25519() is not None
    if kind == "aead":
        return _load_native_aead() is not None
    if kind is None:
        return _load_native_ed25519() is not None and _load_native_aead() is not None
    raise CryptoError("UNKNOWN_BACKEND", "kind must be ed25519, aead or None")


def _resolve_backend(backend: str, kind: str) -> str:
    """Resolve ``auto``/``pure``/``native`` for one primitive.  Fail closed.

    In production mode (``AEGIS_REQUIRE_NATIVE_CRYPTO=1``) the pure backend is
    refused for signing and AEAD, and a missing native package fails closed
    with ``NATIVE_BACKEND_REQUIRED``.  Explicit ``backend="pure"`` stays usable
    only in development/test mode.
    """
    if backend not in SUPPORTED_BACKENDS:
        raise CryptoError("UNKNOWN_BACKEND", str(backend))
    production = require_native_crypto()
    available = _load_native_ed25519() is not None if kind == "ed25519" else _load_native_aead() is not None
    if production:
        if backend == "pure":
            raise CryptoError("PURE_BACKEND_FORBIDDEN", kind)
        if not available:
            raise CryptoError("NATIVE_BACKEND_REQUIRED", kind)
        return "native"
    if backend == "pure":
        return "pure"
    if backend == "native":
        if not available:
            raise CryptoError("NATIVE_BACKEND_UNAVAILABLE", kind)
        return "native"
    return "native" if available else "pure"


def crypto_info() -> dict:
    """Report backend availability and versioned algorithm labels (no secrets)."""
    mode = crypto_mode()
    ed_native = _load_native_ed25519() is not None
    aead_native = _load_native_aead() is not None
    if mode == "production":
        ed_backend = "native" if ed_native else "unavailable"
        aead_backend = "native" if aead_native else "unavailable"
    else:
        ed_backend = "native" if ed_native else "pure"
        aead_backend = "native" if aead_native else "pure"
    def _label(backend: str, native_label: str, pure_label: str) -> str:
        if backend == "native":
            return native_label
        if backend == "unavailable":
            return "unavailable"
        return pure_label
    return {
        "mode": mode,
        "require_native": mode == "production",
        "ed25519": {
            "active_backend": ed_backend,
            "native_available": ed_native,
            "active_label": _label(ed_backend, ED25519_LABEL_NATIVE, ED25519_LABEL_PURE),
            "labels": sorted(SUPPORTED_ED25519_LABELS),
            "wire_format": "ed25519:<hex>",
        },
        "aead": {
            "active_backend": aead_backend,
            "native_available": aead_native,
            "active_label": _label(aead_backend, AEAD_LABEL_V2_NATIVE, AEAD_LABEL_V2_PURE),
            "labels": sorted(SUPPORTED_AEAD_LABELS),
            "legacy_header": "AEGIS1",
            "versioned_header": "AEGIS2",
        },
        "hkdf": {"label": "hkdf-sha256"},
        "hmac": {"label": "hmac-sha256"},
    }


class CryptoError(ValueError):
    """Raised for invalid keys, malformed inputs and failed decryption."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032)
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)

_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_BASE = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = p
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    xy = (x1 + y1) % _P
    e = (h - xy * xy) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalar_mult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_double(addend)
        k >>= 1
    return result


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _P - 2, _P)
    x = (x * zinv) % _P
    y = (y * zinv) % _P
    encoded = bytearray(y.to_bytes(32, "little"))
    encoded[31] |= (x & 1) << 7
    return bytes(encoded)


def _decode_point(data: bytes) -> tuple[int, int, int, int] | None:
    """Strict point decoding: rejects y >= p and non-canonical sign bits."""
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        return None
    raw = bytes(data)
    sign = raw[31] >> 7
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    if v % _P == 0:
        return None
    x2 = (u * pow(v, _P - 2, _P)) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _point_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p
    x2, y2, z2, _ = q
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _is_small_order(point: tuple[int, int, int, int]) -> bool:
    return _point_equal(_scalar_mult(point, 8), _IDENTITY)


def _secret_expand(seed: bytes) -> tuple[int, bytes]:
    digest = hashlib.sha512(seed).digest()
    scalar_bytes = bytearray(digest[:32])
    scalar_bytes[0] &= 248
    scalar_bytes[31] &= 63
    scalar_bytes[31] |= 64
    scalar = int.from_bytes(scalar_bytes, "little")
    prefix = digest[32:]
    return scalar, prefix


def _validate_seed(seed: bytes) -> bytes:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise CryptoError("INVALID_SEED")
    return bytes(seed)


def ed25519_generate(backend: str = "auto") -> tuple[bytes, bytes]:
    """Return a fresh ``(seed, public_key)`` pair (32 bytes each)."""
    seed = os.urandom(32)
    return seed, ed25519_public_key(seed, backend=backend)


def ed25519_public_key(seed: bytes, backend: str = "auto") -> bytes:
    """Derive the 32-byte public key from a 32-byte seed."""
    seed = _validate_seed(seed)
    resolved = _resolve_backend(backend, "ed25519")
    if resolved == "native":
        native = _load_native_ed25519()
        if native is None:  # pragma: no cover - guarded by _resolve_backend
            raise CryptoError("NATIVE_BACKEND_UNAVAILABLE", "ed25519")
        Ed25519PrivateKey, _Ed25519PublicKey, serialization = native
        try:
            key = Ed25519PrivateKey.from_private_bytes(seed)
            return key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        except Exception as exc:
            raise CryptoError("KEY_INVALID") from exc
    scalar, _ = _secret_expand(seed)
    return _encode_point(_scalar_mult(_BASE, scalar))


def ed25519_sign(seed: bytes, message: bytes, backend: str = "auto") -> bytes:
    """Return a 64-byte Ed25519 signature over ``message``."""
    seed = _validate_seed(seed)
    if not isinstance(message, (bytes, bytearray)):
        raise CryptoError("INVALID_MESSAGE")
    message = bytes(message)
    resolved = _resolve_backend(backend, "ed25519")
    if resolved == "native":
        native = _load_native_ed25519()
        if native is None:  # pragma: no cover - guarded by _resolve_backend
            raise CryptoError("NATIVE_BACKEND_UNAVAILABLE", "ed25519")
        Ed25519PrivateKey, _Ed25519PublicKey, _serialization = native
        try:
            key = Ed25519PrivateKey.from_private_bytes(seed)
            signature = key.sign(message)
        except Exception as exc:
            raise CryptoError("SIGNING_FAILED") from exc
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            raise CryptoError("SIGNING_FAILED")
        return bytes(signature)
    scalar, prefix = _secret_expand(seed)
    public = ed25519_public_key(seed, backend="pure")
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _encode_point(_scalar_mult(_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_encoded + public + message).digest(), "little") % _L
    s = (r + k * scalar) % _L
    return r_encoded + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes, backend: str = "auto") -> bool:
    """Strict Ed25519 verification.  Never raises; False on any problem."""
    try:
        if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        if backend not in ("auto", "native"):
            # Explicit pure verification uses the pure path below; anything else
            # is an unknown backend and fails closed.
            if backend != "pure":
                return False
        # In production mode a missing native backend fails closed: do not fall
        # back to the pure verifier.
        if require_native_crypto():
            if backend == "pure":
                return False
            if _load_native_ed25519() is None:
                return False
        message = bytes(message)
        sig = bytes(signature)
        r_bytes = sig[:32]
        s = int.from_bytes(sig[32:], "little")
        if s >= _L:
            return False
        if backend != "pure" and _load_native_ed25519() is not None:
            native = _load_native_ed25519()
            if native is None:  # pragma: no cover
                return False
            _Ed25519PrivateKey, Ed25519PublicKey, _serialization = native
            try:
                verifier = Ed25519PublicKey.from_public_bytes(bytes(public_key))
                verifier.verify(sig, message)
                return True
            except Exception:
                return False
        a_point = _decode_point(bytes(public_key))
        r_point = _decode_point(r_bytes)
        if a_point is None or r_point is None:
            return False
        if _is_small_order(a_point) or _is_small_order(r_point):
            return False
        k = int.from_bytes(hashlib.sha512(r_bytes + bytes(public_key) + message).digest(), "little") % _L
        left = _scalar_mult(_BASE, s)
        right = _point_add(r_point, _scalar_mult(a_point, k))
        return _point_equal(left, right)
    except Exception:
        return False


# ---------------------------------------------------------------------------
# ChaCha20-Poly1305 (RFC 8439)
# ---------------------------------------------------------------------------

_MASK32 = 0xFFFFFFFF


def _rotl32(value: int, count: int) -> int:
    return ((value << count) & _MASK32) | (value >> (32 - count))


def _quarter_round(state: list[int], a: int, b: int, c: int, d: int) -> None:
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 12)
    state[a] = (state[a] + state[b]) & _MASK32
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = struct.unpack("<4I", b"expand 32-byte k")
    key_words = struct.unpack("<8I", key)
    nonce_words = struct.unpack("<3I", nonce)
    state = list(constants) + list(key_words) + [counter & _MASK32] + list(nonce_words)
    working = state[:]
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & _MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    result = bytearray()
    block_counter = counter
    for offset in range(0, len(data), 64):
        block = _chacha20_block(key, block_counter, nonce)
        chunk = data[offset : offset + 64]
        result.extend(a ^ b for a, b in zip(chunk, block))
        block_counter += 1
    return bytes(result)


def _poly1305_mac(message: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    modulus = (1 << 130) - 5
    accumulator = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset : offset + 16]
        number = int.from_bytes(chunk + b"\x01", "little")
        accumulator = ((accumulator + number) * r) % modulus
    accumulator = (accumulator + s) % (1 << 128)
    return accumulator.to_bytes(16, "little")


def _pad16(data: bytes) -> bytes:
    remainder = len(data) % 16
    return b"" if remainder == 0 else b"\x00" * (16 - remainder)


def _validate_aead_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise CryptoError("INVALID_KEY_LENGTH")
    return bytes(key)


def _validate_nonce(nonce: bytes) -> bytes:
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 12:
        raise CryptoError("INVALID_NONCE")
    return bytes(nonce)


def _aead_seal_with_nonce(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    key = _validate_aead_key(key)
    nonce = _validate_nonce(nonce)
    if not isinstance(plaintext, (bytes, bytearray)) or not isinstance(aad, (bytes, bytearray)):
        raise CryptoError("INVALID_INPUT")
    plaintext = bytes(plaintext)
    aad = bytes(aad)
    one_time_key = _chacha20_block(key, 0, nonce)[:32]
    ciphertext = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<Q", len(aad))
        + struct.pack("<Q", len(ciphertext))
    )
    tag = _poly1305_mac(mac_data, one_time_key)
    return ciphertext, tag


def _aead_open_with_nonce(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    key = _validate_aead_key(key)
    nonce = _validate_nonce(nonce)
    if not isinstance(ciphertext, (bytes, bytearray)) or not isinstance(tag, (bytes, bytearray)):
        raise CryptoError("DECRYPT_FAILED")
    if not isinstance(aad, (bytes, bytearray)) or len(tag) != 16:
        raise CryptoError("DECRYPT_FAILED")
    ciphertext = bytes(ciphertext)
    aad = bytes(aad)
    one_time_key = _chacha20_block(key, 0, nonce)[:32]
    mac_data = (
        aad
        + _pad16(aad)
        + ciphertext
        + _pad16(ciphertext)
        + struct.pack("<Q", len(aad))
        + struct.pack("<Q", len(ciphertext))
    )
    expected = _poly1305_mac(mac_data, one_time_key)
    if not hmac.compare_digest(expected, bytes(tag)):
        raise CryptoError("DECRYPT_FAILED")
    return _chacha20_xor(key, 1, nonce, ciphertext)


def _aead_label_for(backend: str, legacy: bool) -> str:
    if legacy:
        return AEAD_LABEL_LEGACY
    return AEAD_LABEL_V2_NATIVE if backend == "native" else AEAD_LABEL_V2_PURE


def _aead_encrypt_v2_native(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    native = _load_native_aead()
    if native is None:
        raise CryptoError("NATIVE_BACKEND_UNAVAILABLE", "aead")
    if not isinstance(plaintext, (bytes, bytearray)) or not isinstance(aad, (bytes, bytearray)):
        raise CryptoError("INVALID_INPUT")
    try:
        sealed = native(key).encrypt(nonce, bytes(plaintext), bytes(aad))
    except Exception as exc:
        raise CryptoError("ENCRYPT_FAILED") from exc
    if not isinstance(sealed, (bytes, bytearray)) or len(sealed) < 16:
        raise CryptoError("ENCRYPT_FAILED")
    raw = bytes(sealed)
    return raw[:-16], raw[-16:]


def _aead_open_v2_native(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes | None:
    """Native decrypt when available; None means the caller may use pure."""
    native = _load_native_aead()
    if native is None:
        return None
    try:
        return native(key).decrypt(nonce, ciphertext + tag, aad)
    except Exception as exc:
        raise CryptoError("DECRYPT_FAILED") from exc


def _encode_aegis2(label: str, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    label_bytes = label.encode("ascii")
    if len(label_bytes) == 0 or len(label_bytes) > 255:  # pragma: no cover - labels are constants
        raise CryptoError("UNSUPPORTED_ALGORITHM", label)
    return AEAD_MAGIC_V2 + bytes([len(label_bytes)]) + label_bytes + nonce + ciphertext + tag


def _parse_aead_blob(raw: bytes) -> tuple[str, bytes, bytes, bytes]:
    """Return ``(label, nonce, ciphertext, tag)``; fail closed on bad input."""
    if raw.startswith(AEAD_MAGIC):
        if len(raw) < len(AEAD_MAGIC) + 12 + 16:
            raise CryptoError("DECRYPT_FAILED")
        start = len(AEAD_MAGIC)
        return AEAD_LABEL_LEGACY, raw[start : start + 12], raw[start + 12 : -16], raw[-16:]
    if raw.startswith(AEAD_MAGIC_V2):
        if len(raw) < len(AEAD_MAGIC_V2) + 1:
            raise CryptoError("DECRYPT_FAILED")
        label_len = raw[len(AEAD_MAGIC_V2)]
        header = len(AEAD_MAGIC_V2) + 1 + label_len
        if label_len == 0 or len(raw) < header + 12 + 16:
            raise CryptoError("DECRYPT_FAILED")
        try:
            label = raw[len(AEAD_MAGIC_V2) + 1 : header].decode("ascii")
        except UnicodeDecodeError as exc:
            raise CryptoError("UNSUPPORTED_ALGORITHM") from exc
        if label not in SUPPORTED_AEAD_LABELS:
            raise CryptoError("UNSUPPORTED_ALGORITHM", label)
        return label, raw[header : header + 12], raw[header + 12 : -16], raw[-16:]
    raise CryptoError("DECRYPT_FAILED")


def aead_encrypt(
    key: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    *,
    backend: str = "auto",
    algorithm: str | None = None,
) -> bytes:
    """Encrypt with ChaCha20-Poly1305 using a random 12-byte nonce.

    New encryptions always write the versioned ``AEGIS2`` header: label
    ``chacha20-poly1305:v2:native`` when the optional native backend is active,
    otherwise ``chacha20-poly1305:v2:pure``.  ``algorithm`` may name an explicit
    supported label; ``algorithm="chacha20-poly1305"`` emits the legacy
    ``b"AEGIS1" + nonce(12) + ciphertext + tag(16)`` format only when a caller
    explicitly needs it.  Unknown backends or labels fail closed.
    """
    key = _validate_aead_key(key)
    if not isinstance(plaintext, (bytes, bytearray)) or not isinstance(aad, (bytes, bytearray)):
        raise CryptoError("INVALID_INPUT")
    nonce = os.urandom(12)
    if algorithm is not None:
        if algorithm not in SUPPORTED_AEAD_LABELS:
            raise CryptoError("UNSUPPORTED_ALGORITHM", str(algorithm))
        if require_native_crypto():
            if algorithm != AEAD_LABEL_V2_NATIVE:
                raise CryptoError("PURE_BACKEND_FORBIDDEN", "aead")
            if _load_native_aead() is None:
                raise CryptoError("NATIVE_BACKEND_REQUIRED", "aead")
        if algorithm == AEAD_LABEL_LEGACY:
            ciphertext, tag = _aead_seal_with_nonce(key, nonce, plaintext, aad)
            return AEAD_MAGIC + nonce + ciphertext + tag
        if algorithm == AEAD_LABEL_V2_PURE:
            ciphertext, tag = _aead_seal_with_nonce(key, nonce, plaintext, aad)
            return _encode_aegis2(algorithm, nonce, ciphertext, tag)
        ciphertext, tag = _aead_encrypt_v2_native(key, nonce, plaintext, aad)
        return _encode_aegis2(algorithm, nonce, ciphertext, tag)
    resolved = _resolve_backend(backend, "aead")
    if resolved == "native":
        ciphertext, tag = _aead_encrypt_v2_native(key, nonce, plaintext, aad)
        return _encode_aegis2(AEAD_LABEL_V2_NATIVE, nonce, ciphertext, tag)
    ciphertext, tag = _aead_seal_with_nonce(key, nonce, plaintext, aad)
    return _encode_aegis2(AEAD_LABEL_V2_PURE, nonce, ciphertext, tag)


def aead_algorithm_label(blob: bytes) -> str:
    """Return the versioned algorithm label of an encrypted blob.

    Raises ``CryptoError("DECRYPT_FAILED")`` for non-AEGIS input and
    ``CryptoError("UNSUPPORTED_ALGORITHM")`` for an unknown label.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise CryptoError("DECRYPT_FAILED")
    label, _nonce, _ciphertext, _tag = _parse_aead_blob(bytes(blob))
    return label


def aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a blob produced by :func:`aead_encrypt`.  Fail closed."""
    try:
        key = _validate_aead_key(key)
        if not isinstance(blob, (bytes, bytearray)):
            raise CryptoError("DECRYPT_FAILED")
        raw = bytes(blob)
        label, nonce, ciphertext, tag = _parse_aead_blob(raw)
        if require_native_crypto():
            if _load_native_aead() is None:
                raise CryptoError("NATIVE_BACKEND_REQUIRED", "aead")
            if label != AEAD_LABEL_V2_NATIVE:
                raise CryptoError("PURE_BACKEND_FORBIDDEN", "aead")
        if label == AEAD_LABEL_V2_NATIVE:
            # RFC 8439 ciphertext is backend-independent: prefer the native
            # open when present, otherwise verify with the pure implementation
            # so offline bundle checks work without the optional package.
            opened = _aead_open_v2_native(key, nonce, ciphertext, tag, aad)
            if opened is not None:
                return opened
            return _aead_open_with_nonce(key, nonce, ciphertext, tag, aad)
        return _aead_open_with_nonce(key, nonce, ciphertext, tag, aad)
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("DECRYPT_FAILED") from exc


def is_encrypted(blob: bytes) -> bool:
    """Return True when ``blob`` carries a supported AEGIS AEAD header."""
    return isinstance(blob, (bytes, bytearray)) and (
        bytes(blob).startswith(AEAD_MAGIC) or bytes(blob).startswith(AEAD_MAGIC_V2)
    )


# ---------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869)
# ---------------------------------------------------------------------------


def derive_key(secret: bytes, info: str, length: int = 32, salt: bytes = b"") -> bytes:
    """HKDF-SHA256 extract-and-expand."""
    if not isinstance(secret, (bytes, bytearray)):
        raise CryptoError("INVALID_INPUT")
    if not isinstance(info, str):
        raise CryptoError("INVALID_INPUT")
    if not isinstance(salt, (bytes, bytearray)):
        raise CryptoError("INVALID_INPUT")
    if not isinstance(length, int) or isinstance(length, bool) or length <= 0 or length > 255 * 32:
        raise CryptoError("INVALID_LENGTH")
    salt_bytes = bytes(salt) if salt else b"\x00" * 32
    prk = hmac.new(salt_bytes, bytes(secret), hashlib.sha256).digest()
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(prk, previous + info.encode("utf-8") + bytes([counter]), hashlib.sha256).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


# ---------------------------------------------------------------------------
# SigningKey abstraction and key files
# ---------------------------------------------------------------------------

HMAC_SCHEME = "hmac-sha256"
ED25519_SCHEME = "ed25519"


def _hex_lower(value: str, expected_bytes: int | None = None) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    if any(ch not in "0123456789abcdef" for ch in value):
        return None
    if len(value) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    if expected_bytes is not None and len(raw) != expected_bytes:
        return None
    return raw


HMAC_ALGORITHM_LABEL = "hmac-sha256:v1"


@dataclass(frozen=True)
class SigningKey:
    """A signing key with scheme-tagged signatures (HMAC or Ed25519).

    ``algorithm`` records the versioned label used to create the key
    (``ed25519:v1:pure`` or ``ed25519:v1:native``).  It can be set explicitly to
    force one backend; an unavailable native backend fails closed.  Wire
    signatures stay ``ed25519:<hex>`` because RFC 8032 bytes are identical.
    """

    scheme: str
    material: bytes
    public: bytes | None = None
    algorithm: str = ""

    def __post_init__(self) -> None:
        if self.scheme not in (HMAC_SCHEME, ED25519_SCHEME):
            raise CryptoError("UNKNOWN_SCHEME")
        if not isinstance(self.material, (bytes, bytearray)):
            raise CryptoError("KEY_INVALID")
        material = bytes(self.material)
        object.__setattr__(self, "material", material)
        if self.scheme == HMAC_SCHEME:
            if len(material) < 32:
                raise CryptoError("KEY_INVALID")
            if self.public is not None:
                raise CryptoError("KEY_INVALID")
            if self.algorithm not in ("", HMAC_ALGORITHM_LABEL):
                raise CryptoError("UNKNOWN_ALGORITHM", str(self.algorithm))
            object.__setattr__(self, "algorithm", HMAC_ALGORITHM_LABEL)
        else:
            if len(material) != 32:
                raise CryptoError("KEY_INVALID")
            if self.algorithm == "":
                resolved = _resolve_backend("auto", "ed25519")
                label = ED25519_LABEL_NATIVE if resolved == "native" else ED25519_LABEL_PURE
                object.__setattr__(self, "algorithm", label)
            elif self.algorithm == ED25519_LABEL_NATIVE and _load_native_ed25519() is None:
                raise CryptoError("NATIVE_BACKEND_UNAVAILABLE", "ed25519")
            elif self.algorithm not in SUPPORTED_ED25519_LABELS:
                raise CryptoError("UNKNOWN_ALGORITHM", str(self.algorithm))
            backend = "native" if self.algorithm == ED25519_LABEL_NATIVE else "pure"
            derived = ed25519_public_key(material, backend=backend)
            if self.public is None:
                object.__setattr__(self, "public", derived)
            else:
                if not isinstance(self.public, (bytes, bytearray)) or bytes(self.public) != derived:
                    raise CryptoError("KEY_INVALID")

    def public_key(self) -> bytes | None:
        """Return the 32-byte Ed25519 public key, or None for HMAC keys."""
        if self.scheme == ED25519_SCHEME:
            return self.public or ed25519_public_key(self.material)
        return None

    def key_id(self) -> str:
        """Short, non-secret key identifier (scheme prefix + 8 hex chars)."""
        if self.scheme == HMAC_SCHEME:
            return HMAC_SCHEME + ":" + hashlib.sha256(self.material).hexdigest()[:8]
        return ED25519_SCHEME + ":" + hashlib.sha256(self.public_key() or b"").hexdigest()[:8]

    def sign(self, message: bytes) -> str:
        """Return ``"<scheme>:<hex>"`` signature text for ``message``."""
        if not isinstance(message, (bytes, bytearray)):
            raise CryptoError("INVALID_MESSAGE")
        message = bytes(message)
        if self.scheme == HMAC_SCHEME:
            return HMAC_SCHEME + ":" + hmac.new(self.material, message, hashlib.sha256).hexdigest()
        if require_native_crypto():
            # Production mode refuses pure-Python Ed25519 signing.  A key that
            # was created with the pure label must be re-created or loaded with
            # the native backend; callers may not silently downgrade.
            if self.algorithm == ED25519_LABEL_PURE:
                raise CryptoError("PURE_BACKEND_FORBIDDEN", "ed25519")
            backend = "native"
        else:
            backend = "native" if self.algorithm == ED25519_LABEL_NATIVE else "pure"
        return ED25519_SCHEME + ":" + ed25519_sign(self.material, message, backend=backend).hex()

    def verify(self, message: bytes, signature: object) -> bool:
        """Verify a scheme-tagged signature.  Never raises."""
        try:
            if not isinstance(message, (bytes, bytearray)):
                return False
            if not isinstance(signature, str) or ":" not in signature:
                return False
            scheme, hex_part = signature.split(":", 1)
            if scheme != self.scheme:
                return False
            if self.scheme == HMAC_SCHEME:
                if _hex_lower(hex_part, 32) is None:
                    return False
                expected = hmac.new(self.material, bytes(message), hashlib.sha256).hexdigest()
                return hmac.compare_digest(expected, hex_part)
            sig_bytes = _hex_lower(hex_part, 64)
            if sig_bytes is None:
                return False
            return ed25519_verify(self.public_key() or b"", bytes(message), sig_bytes)
        except Exception:
            return False


def coerce_signing_key(key: bytes | bytearray | SigningKey) -> SigningKey:
    """Return a SigningKey for raw HMAC bytes or an existing SigningKey."""
    if isinstance(key, SigningKey):
        return key
    if isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
        if len(raw) < 32:
            raise ValueError("KEY_INVALID")
        return SigningKey(HMAC_SCHEME, raw)
    raise ValueError("KEY_INVALID")


def generate_signing_key(scheme: str = ED25519_SCHEME, backend: str = "auto") -> SigningKey:
    """Create a new signing key.  Default scheme is Ed25519.

    ``backend`` selects the local crypto backend; it is not accepted from job
    payloads or model output.  ``backend="native"`` fails closed when the
    optional package is absent.
    """
    if scheme == HMAC_SCHEME:
        return SigningKey(HMAC_SCHEME, os.urandom(32))
    if scheme == ED25519_SCHEME:
        resolved = _resolve_backend(backend, "ed25519")
        label = ED25519_LABEL_NATIVE if resolved == "native" else ED25519_LABEL_PURE
        seed, public = ed25519_generate(backend=resolved)
        return SigningKey(ED25519_SCHEME, seed, public, algorithm=label)
    raise CryptoError("UNKNOWN_SCHEME")


def save_signing_key(path: str | Path, key: SigningKey | bytes) -> None:
    """Write a key file with owner-only permissions (0600)."""
    signing = coerce_signing_key(key)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if signing.scheme == HMAC_SCHEME:
        payload = signing.material.hex().encode("ascii") + b"\n"
    else:
        document = {
            "scheme": ED25519_SCHEME,
            "private_key": signing.material.hex(),
            "public_key": (signing.public_key() or b"").hex(),
            "algorithm": signing.algorithm,
            "version": 1,
        }
        payload = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass


def load_signing_key(path: str | Path) -> SigningKey:
    """Load an HMAC hex key file or an Ed25519 JSON key file (0600 enforced)."""
    target = Path(path)
    mode = stat.S_IMODE(target.stat().st_mode)
    if mode & 0o077:
        raise ValueError("KEY_PERMISSIONS_TOO_OPEN")
    try:
        text = target.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError("KEY_INVALID") from exc
    if not text:
        raise ValueError("KEY_INVALID")
    if text.startswith("{"):
        try:
            document = json.loads(text)
        except ValueError as exc:
            raise ValueError("KEY_INVALID") from exc
        if not isinstance(document, dict):
            raise ValueError("KEY_INVALID")
        if document.get("scheme") != ED25519_SCHEME or document.get("version") != 1:
            raise ValueError("KEY_INVALID")
        private = _hex_lower(document.get("private_key"), 32)
        public = _hex_lower(document.get("public_key"), 32)
        if private is None or public is None:
            raise ValueError("KEY_INVALID")
        try:
            derived = ed25519_public_key(private)
        except CryptoError as exc:
            raise ValueError("KEY_INVALID") from exc
        if derived != public:
            raise ValueError("KEY_INVALID")
        algorithm = document.get("algorithm", "")
        if not isinstance(algorithm, str):
            raise ValueError("KEY_INVALID")
        if algorithm == ED25519_LABEL_NATIVE and _load_native_ed25519() is None:
            # A key created with the native backend still loads on a pure-only
            # host: the RFC 8032 key material is identical.  Record the pure
            # label when the native backend is not available here.
            algorithm = ED25519_LABEL_PURE
        elif algorithm not in ("",) + tuple(SUPPORTED_ED25519_LABELS):
            raise ValueError("KEY_INVALID")
        try:
            return SigningKey(ED25519_SCHEME, private, public, algorithm=algorithm)
        except CryptoError as exc:
            raise ValueError("KEY_INVALID") from exc
    raw = _hex_lower(text)
    if raw is None or len(raw) < 32:
        raise ValueError("KEY_INVALID")
    return SigningKey(HMAC_SCHEME, raw)
