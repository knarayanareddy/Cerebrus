"""Signed Rules of Engagement (RoE) and signed approvals (Ed25519 or HMAC-SHA256).

New keys default to Ed25519 (RFC 8032, pure Python; see docs/adr/0011).
HMAC-SHA256 remains supported for compatibility.  HMAC is a shared-key MAC:
it authenticates records against tampering by anyone without the key, but it
does not give non-repudiation.  The pure-Python crypto is not constant-time.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import stat
from dataclasses import replace
from pathlib import Path

from .crypto import SigningKey, coerce_signing_key
from .models import Approval, RoE, canonical_json, parse_ts, sha256_hex, utc_now

SIGNATURE_PREFIX = "hmac-sha256:"
SIG_HEX_LEN = 64
_SIG_CHARS = set("0123456789abcdef")

KeyLike = bytes | SigningKey

_REVISE_FORBIDDEN = frozenset(
    {
        "engagement_id",
        "tenant_id",
        "schema_version",
        "revision",
        "status",
        "signature",
        "approved_by",
        "approved_at",
        "revoked_by",
        "revoked_at",
    }
)


class KeyError_(ValueError):
    """Raised for an invalid signing key (short or bad permissions)."""


def _validate_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)):
        raise ValueError("KEY_INVALID")
    if len(key) < 32:
        raise ValueError("KEY_TOO_SHORT")


def generate_key() -> bytes:
    """Create a 32-byte random operator key."""
    import secrets

    return secrets.token_bytes(32)


def save_key(path: str | Path, key: bytes) -> None:
    """Write a hex-encoded key with owner-only permissions (0600)."""
    _validate_key(key)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = key.hex().encode("ascii") + b"\n"
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass


def load_key(path: str | Path) -> bytes:
    """Load a hex-encoded key.  Refuses files readable by group or others."""
    target = Path(path)
    mode = stat.S_IMODE(target.stat().st_mode)
    if mode & 0o077:
        raise ValueError("KEY_PERMISSIONS_TOO_OPEN")
    try:
        raw = bytes.fromhex(target.read_text(encoding="ascii").strip())
    except ValueError as exc:
        raise ValueError("KEY_INVALID") from exc
    _validate_key(raw)
    return raw


def _hmac_hex(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def _valid_signature_format(signature: object, prefix: str = SIGNATURE_PREFIX) -> bool:
    if not isinstance(signature, str) or not signature.startswith(prefix):
        return False
    hex_part = signature[len(prefix) :]
    return len(hex_part) == SIG_HEX_LEN and all(ch in _SIG_CHARS for ch in hex_part)


# ---------------------------------------------------------------------------
# RoE
# ---------------------------------------------------------------------------


def canonical_roe_body(roe: RoE) -> dict:
    """Signed RoE body: the full document without approval.signature."""
    body = roe.to_dict()
    approval = dict(body.get("approval") or {})
    approval.pop("signature", None)
    body["approval"] = approval
    return body


def roe_hash(roe: RoE) -> str:
    """Stable hash of the signed RoE body."""
    return "sha256:" + sha256_hex(canonical_json(canonical_roe_body(roe)))


def sign_roe(roe: RoE, key: KeyLike) -> RoE:
    """Return a copy of the RoE signed with the operator key (HMAC or Ed25519)."""
    signing = coerce_signing_key(key)
    signature = signing.sign(roe_hash(roe).encode("utf-8"))
    return replace(roe, signature=signature)


def verify_roe(roe: RoE, key: KeyLike) -> bool:
    """Constant-time signature check.  Never raises; False on any problem."""
    try:
        if not isinstance(roe, RoE):
            return False
        signing = coerce_signing_key(key)
        if not isinstance(roe.signature, str):
            return False
        return signing.verify(roe_hash(roe).encode("utf-8"), roe.signature)
    except Exception:
        return False


def approve_roe(roe: RoE, key: KeyLike, approved_by: str, now: str | None = None) -> RoE:
    """Approve a RoE: set status/approver/time, clear revocation, and sign."""
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise ValueError("APPROVER_REQUIRED")
    approved_at = now or utc_now()
    parse_ts(approved_at)
    approved = replace(
        roe,
        status="APPROVED",
        approved_by=approved_by.strip(),
        approved_at=approved_at,
        revoked_by=None,
        revoked_at=None,
        signature=None,
    )
    return sign_roe(approved, key)


def revoke_roe(roe: RoE, key: KeyLike, revoked_by: str, now: str | None = None) -> RoE:
    """Revoke a RoE and re-sign it so the revocation cannot be stripped silently."""
    if not isinstance(revoked_by, str) or not revoked_by.strip():
        raise ValueError("REVOKER_REQUIRED")
    revoked_at = now or utc_now()
    parse_ts(revoked_at)
    revoked = replace(
        roe,
        status="REVOKED",
        revoked_by=revoked_by.strip(),
        revoked_at=revoked_at,
        signature=None,
    )
    return sign_roe(revoked, key)


def revise_roe(roe: RoE, **changes) -> RoE:
    """Create a new DRAFT revision with a fresh revision number and no signature."""
    for key_name in changes:
        if key_name in _REVISE_FORBIDDEN:
            raise ValueError(f"ROE_FIELD_IMMUTABLE:{key_name}")
        if key_name not in RoE.__dataclass_fields__:  # type: ignore[attr-defined]
            raise ValueError(f"ROE_FIELD_UNKNOWN:{key_name}")
    return replace(
        roe,
        **changes,
        revision=roe.revision + 1,
        status="DRAFT",
        approved_by=None,
        approved_at=None,
        signature=None,
        revoked_by=None,
        revoked_at=None,
    )


# ---------------------------------------------------------------------------
# Approvals
# ---------------------------------------------------------------------------


def approval_key_id(key: KeyLike) -> str:
    """Short, non-secret identifier of the signing key."""
    return coerce_signing_key(key).key_id()


def approval_hash(approval: Approval) -> str:
    """Hash of the canonical approval body (excludes signature and consumption)."""
    return "sha256:" + sha256_hex(canonical_json(approval.body_dict()))


def sign_approval(approval: Approval, key: KeyLike) -> Approval:
    """Return a copy of the approval signed with the operator key."""
    signing = coerce_signing_key(key)
    unsigned = replace(approval, key_id=signing.key_id(), signature=None)
    signature = signing.sign(approval_hash(unsigned).encode("utf-8"))
    return replace(unsigned, signature=signature)


def verify_approval(approval: Approval, key: KeyLike) -> bool:
    """Constant-time approval signature check.  False on any problem."""
    try:
        if not isinstance(approval, Approval):
            return False
        signing = coerce_signing_key(key)
        if approval.key_id != signing.key_id():
            return False
        if not isinstance(approval.signature, str):
            return False
        return signing.verify(approval_hash(approval).encode("utf-8"), approval.signature)
    except Exception:
        return False
