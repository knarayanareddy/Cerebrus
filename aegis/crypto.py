"""Pure-Python cryptography for AEGIS: Ed25519, ChaCha20-Poly1305 and HKDF-SHA256.

Standard library only.  The primitives follow RFC 8032 (Ed25519), RFC 8439
(ChaCha20-Poly1305 AEAD) and RFC 5869 (HKDF-SHA256).  They exist so the
operator key can be asymmetric and evidence can be encrypted at rest without
adding dependencies.  They are small, audited-by-test implementations, not a
replacement for a vetted native library in high-assurance deployments.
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

__all__ = [
    "CryptoError",
    "SigningKey",
    "aead_decrypt",
    "aead_encrypt",
    "coerce_signing_key",
    "derive_key",
    "ed25519_generate",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "generate_signing_key",
    "is_encrypted",
    "load_signing_key",
    "save_signing_key",
]

AEAD_MAGIC = b"AEGIS1"
ENC_SCHEME = "chacha20-poly1305"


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


def ed25519_generate() -> tuple[bytes, bytes]:
    """Return a fresh ``(seed, public_key)`` pair (32 bytes each)."""
    seed = os.urandom(32)
    return seed, ed25519_public_key(seed)


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive the 32-byte public key from a 32-byte seed."""
    seed = _validate_seed(seed)
    scalar, _ = _secret_expand(seed)
    return _encode_point(_scalar_mult(_BASE, scalar))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Return a 64-byte Ed25519 signature over ``message``."""
    seed = _validate_seed(seed)
    if not isinstance(message, (bytes, bytearray)):
        raise CryptoError("INVALID_MESSAGE")
    message = bytes(message)
    scalar, prefix = _secret_expand(seed)
    public = ed25519_public_key(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_encoded = _encode_point(_scalar_mult(_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_encoded + public + message).digest(), "little") % _L
    s = (r + k * scalar) % _L
    return r_encoded + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict Ed25519 verification.  Never raises; False on any problem."""
    try:
        if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        message = bytes(message)
        sig = bytes(signature)
        r_bytes = sig[:32]
        s = int.from_bytes(sig[32:], "little")
        if s >= _L:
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


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt with ChaCha20-Poly1305 using a random 12-byte nonce.

    Output: ``b"AEGIS1" + nonce(12) + ciphertext + tag(16)``.
    """
    key = _validate_aead_key(key)
    nonce = os.urandom(12)
    ciphertext, tag = _aead_seal_with_nonce(key, nonce, plaintext, aad)
    return AEAD_MAGIC + nonce + ciphertext + tag


def aead_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a blob produced by :func:`aead_encrypt`.  Fail closed."""
    try:
        key = _validate_aead_key(key)
        if not isinstance(blob, (bytes, bytearray)):
            raise CryptoError("DECRYPT_FAILED")
        raw = bytes(blob)
        if len(raw) < len(AEAD_MAGIC) + 12 + 16 or not raw.startswith(AEAD_MAGIC):
            raise CryptoError("DECRYPT_FAILED")
        nonce = raw[len(AEAD_MAGIC) : len(AEAD_MAGIC) + 12]
        tag = raw[-16:]
        ciphertext = raw[len(AEAD_MAGIC) + 12 : -16]
        return _aead_open_with_nonce(key, nonce, ciphertext, tag, aad)
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError("DECRYPT_FAILED") from exc


def is_encrypted(blob: bytes) -> bool:
    """Return True when ``blob`` carries the AEGIS AEAD magic prefix."""
    return isinstance(blob, (bytes, bytearray)) and bytes(blob).startswith(AEAD_MAGIC)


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


@dataclass(frozen=True)
class SigningKey:
    """A signing key with scheme-tagged signatures (HMAC or Ed25519)."""

    scheme: str
    material: bytes
    public: bytes | None = None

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
        else:
            if len(material) != 32:
                raise CryptoError("KEY_INVALID")
            derived = ed25519_public_key(material)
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
        return ED25519_SCHEME + ":" + ed25519_sign(self.material, message).hex()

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


def generate_signing_key(scheme: str = ED25519_SCHEME) -> SigningKey:
    """Create a new signing key.  Default scheme is Ed25519."""
    if scheme == HMAC_SCHEME:
        return SigningKey(HMAC_SCHEME, os.urandom(32))
    if scheme == ED25519_SCHEME:
        seed, public = ed25519_generate()
        return SigningKey(ED25519_SCHEME, seed, public)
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
        return SigningKey(ED25519_SCHEME, private, public)
    raw = _hex_lower(text)
    if raw is None or len(raw) < 32:
        raise ValueError("KEY_INVALID")
    return SigningKey(HMAC_SCHEME, raw)
