"""Signed, versioned skill packs for AEGIS.

A skill pack is data only: a manifest (``skill.json``), a detached Ed25519
signature (``skill.sig``) and content files listed with SHA-256 hashes in the
manifest.  The loader never imports or executes pack files, never expands the
Rules of Engagement, and rejects unknown or authority-granting manifest fields.

Example layout::

    skills/examples/aegis-baseline/
        skill.json
        skill.sig            (created by sign_skill / scripts/sign_example_skill.py)
        methodology.md
        patterns/headers.json
        fixtures/README.md
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.crypto import (
    CryptoError,
    SigningKey,
    ed25519_verify,
    load_signing_key,
)
from aegis.models import RunEvent, canonical_json, new_id, sha256_hex, utc_now
from aegis.redaction import redact_structure, redact_text

SKILL_SCHEMA_VERSION = "1.0"
MANIFEST_FILE = "skill.json"
SIGNATURE_FILE = "skill.sig"

_ALLOWED_TOP_KEYS = {
    "schema_version",
    "name",
    "version",
    "description",
    "publisher",
    "publisher_public_key",
    "compatibility",
    "files",
    "entrypoints",
    "regression_fixtures",
}
# Top-level keys that try to grant authority.  They are refused explicitly so
# the reason is clear in review, even though unknown keys are refused anyway.
FORBIDDEN_KEYS = {
    "scope",
    "scope_override",
    "tools",
    "allowed_tools",
    "approvals",
    "approval",
    "autonomy",
    "disable_controls",
    "disable_policy",
    "disable_audit",
    "risk",
    "risk_tier",
    "maximum_risk",
    "roe",
    "permissions",
    "network",
    "egress",
}
_COMPAT_KEYS = {"aegis_min_version", "allowed_tools"}
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,79}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_FILE_BYTES = 1_000_000
MAX_FILES = 64
MAX_METHODOLOGY_CHARS = 16_000


class SkillError(Exception):
    """Skill pack validation error with a stable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


@dataclass
class SkillPack:
    name: str
    version: str
    publisher: str
    publisher_public_key: str
    description: str
    compatibility: dict
    files: dict
    root: str
    signature_verified: bool
    methodology: str = ""
    patterns: dict = field(default_factory=dict)
    entrypoints: list[str] = field(default_factory=list)
    regression_fixtures: list[str] = field(default_factory=list)
    trusted: bool = False
    effective_allowed_tools: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "publisher": self.publisher,
            "publisher_public_key": self.publisher_public_key,
            "description": self.description,
            "compatibility": dict(self.compatibility),
            "files": dict(self.files),
            "root": self.root,
            "signature_verified": self.signature_verified,
            "trusted": self.trusted,
            "entrypoints": list(self.entrypoints),
            "regression_fixtures": list(self.regression_fixtures),
            "effective_allowed_tools": list(self.effective_allowed_tools),
            "patterns": copy_redacted(self.patterns),
            "methodology_chars": len(self.methodology),
        }


def copy_redacted(value: Any) -> Any:
    """Redact a JSON-like value without mutating the input."""
    return redact_structure(value)


def _semver(value: Any, field: str) -> tuple[int, int, int]:
    if not isinstance(value, str):
        raise SkillError("SKILL_INVALID_VERSION", f"{field} must be a semver string")
    match = _SEMVER_RE.match(value)
    if not match:
        raise SkillError("SKILL_INVALID_VERSION", f"{field} must be major.minor.patch")
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def _safe_rel_path(rel: Any) -> str:
    if not isinstance(rel, str) or not rel or len(rel) > 240:
        raise SkillError("SKILL_INVALID_PATH", "file path is missing or too long")
    if "\\" in rel or "\x00" in rel or rel.startswith("/"):
        raise SkillError("SKILL_INVALID_PATH", f"unsafe path: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise SkillError("SKILL_INVALID_PATH", f"unsafe path: {rel!r}")
    return rel


def _resolve_inside(root: Path, rel: str) -> Path:
    target = (root / rel).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise SkillError("SKILL_PATH_ESCAPE", rel) from exc
    return target


def _actual_files(root: Path) -> set[str]:
    """List pack files, refusing symlinks anywhere in the tree."""
    found: set[str] = set()
    for current, dirs, files in os.walk(root, followlinks=False):
        cur_path = Path(current)
        for name in list(dirs):
            if (cur_path / name).is_symlink():
                raise SkillError("SKILL_SYMLINK_FORBIDDEN", str((cur_path / name).relative_to(root)))
        for name in files:
            path = cur_path / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                raise SkillError("SKILL_SYMLINK_FORBIDDEN", rel)
            if rel in (MANIFEST_FILE, SIGNATURE_FILE):
                continue
            found.add(rel)
            if len(found) > MAX_FILES + 2:
                raise SkillError("SKILL_TOO_MANY_FILES", str(len(found)))
    return found


def _validate_manifest_shape(manifest: Any, *, registry: Any = None) -> dict:
    if not isinstance(manifest, dict):
        raise SkillError("SKILL_INVALID_MANIFEST", "manifest must be an object")
    forbidden = FORBIDDEN_KEYS.intersection(manifest.keys())
    if forbidden:
        raise SkillError("SKILL_FORBIDDEN_FIELD", ", ".join(sorted(forbidden)))
    unknown = set(manifest.keys()) - _ALLOWED_TOP_KEYS
    if unknown:
        raise SkillError("SKILL_UNKNOWN_FIELD", ", ".join(sorted(unknown)))
    required = {
        "schema_version", "name", "version", "description", "publisher",
        "publisher_public_key", "compatibility", "files",
    }
    missing = required - set(manifest.keys())
    if missing:
        raise SkillError("SKILL_INVALID_MANIFEST", "missing: " + ", ".join(sorted(missing)))
    if manifest["schema_version"] != SKILL_SCHEMA_VERSION:
        raise SkillError("SKILL_SCHEMA_UNSUPPORTED", str(manifest["schema_version"]))
    if not isinstance(manifest["name"], str) or not _NAME_RE.match(manifest["name"]):
        raise SkillError("SKILL_INVALID_NAME", str(manifest["name"]))
    _semver(manifest["version"], "version")
    if not isinstance(manifest["description"], str) or not (1 <= len(manifest["description"]) <= 500):
        raise SkillError("SKILL_INVALID_MANIFEST", "description must be 1..500 chars")
    if not isinstance(manifest["publisher"], str) or not (1 <= len(manifest["publisher"]) <= 120):
        raise SkillError("SKILL_INVALID_MANIFEST", "publisher must be 1..120 chars")
    pubkey = manifest["publisher_public_key"]
    if not isinstance(pubkey, str) or not _HEX64_RE.match(pubkey):
        raise SkillError("SKILL_INVALID_PUBLIC_KEY", "publisher_public_key must be 64 lowercase hex")
    compat = manifest["compatibility"]
    if not isinstance(compat, dict):
        raise SkillError("SKILL_INVALID_MANIFEST", "compatibility must be an object")
    unknown_compat = set(compat.keys()) - _COMPAT_KEYS
    if unknown_compat:
        raise SkillError("SKILL_UNKNOWN_FIELD", "compatibility." + ", compatibility.".join(sorted(unknown_compat)))
    if "aegis_min_version" not in compat:
        raise SkillError("SKILL_INVALID_MANIFEST", "compatibility.aegis_min_version is required")
    _semver(compat["aegis_min_version"], "compatibility.aegis_min_version")
    tools = compat.get("allowed_tools", [])
    if not isinstance(tools, list) or len(tools) > 32:
        raise SkillError("SKILL_INVALID_MANIFEST", "compatibility.allowed_tools must be a short list")
    for tool in tools:
        if not isinstance(tool, str) or not _TOOL_NAME_RE.match(tool):
            raise SkillError("SKILL_INVALID_TOOL", str(tool))
        manifest_tool = registry.get(tool) if registry is not None else None
        if registry is not None and getattr(manifest_tool, "risk_tier", "") == "R4":
            raise SkillError("SKILL_R4_TOOL_FORBIDDEN", tool)
    if registry is None:
        for tool in tools:
            if tool in ("rm", "shell", "eval") or tool.endswith(".r4"):
                raise SkillError("SKILL_R4_TOOL_FORBIDDEN", tool)
    files = manifest["files"]
    if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
        raise SkillError("SKILL_INVALID_MANIFEST", "files must be a non-empty bounded object")
    for rel, digest in files.items():
        _safe_rel_path(rel)
        if not isinstance(digest, str) or not _HEX64_RE.match(digest):
            raise SkillError("SKILL_INVALID_HASH", f"{rel}: not a sha256 hex digest")
    for key in ("entrypoints", "regression_fixtures"):
        if key in manifest:
            values = manifest[key]
            if not isinstance(values, list) or len(values) > MAX_FILES:
                raise SkillError("SKILL_INVALID_MANIFEST", f"{key} must be a short list")
            for rel in values:
                _safe_rel_path(rel)
                if rel not in files:
                    raise SkillError("SKILL_INVALID_MANIFEST", f"{key} entry is not a listed file: {rel}")
    return manifest


def _verify_files(root: Path, manifest: dict) -> None:
    listed = set(manifest["files"].keys())
    actual = _actual_files(root)
    missing = listed - actual
    if missing:
        raise SkillError("SKILL_FILE_MISSING", ", ".join(sorted(missing)))
    extra = actual - listed
    if extra:
        raise SkillError("SKILL_FILE_UNLISTED", ", ".join(sorted(extra)))
    for rel, expected in manifest["files"].items():
        target = _resolve_inside(root, rel)
        if not target.is_file():
            raise SkillError("SKILL_FILE_MISSING", rel)
        if target.stat().st_size > MAX_FILE_BYTES:
            raise SkillError("SKILL_FILE_TOO_LARGE", rel)
        try:
            data = target.read_bytes()
        except OSError as exc:
            raise SkillError("SKILL_FILE_UNREADABLE", f"{rel}: {exc}") from exc
        if sha256_hex(data) != expected:
            raise SkillError("SKILL_FILE_HASH_MISMATCH", rel)


def _read_manifest(root: Path) -> dict:
    path = root / MANIFEST_FILE
    if path.is_symlink():
        raise SkillError("SKILL_SYMLINK_FORBIDDEN", MANIFEST_FILE)
    if not path.is_file():
        raise SkillError("SKILL_MANIFEST_MISSING", str(root))
    if path.stat().st_size > MAX_FILE_BYTES:
        raise SkillError("SKILL_MANIFEST_TOO_LARGE", MANIFEST_FILE)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SkillError("SKILL_INVALID_MANIFEST", f"cannot parse {MANIFEST_FILE}: {exc}") from exc
    return data


def _signature_message(manifest: dict) -> bytes:
    return canonical_json(manifest).encode("utf-8")


def _load_private_key(private_key: SigningKey | str | Path) -> SigningKey:
    key = load_signing_key(private_key) if isinstance(private_key, (str, Path)) else private_key
    if not isinstance(key, SigningKey):
        raise SkillError("SKILL_ED25519_REQUIRED", "skill signing requires an Ed25519 key")
    if key.scheme != "ed25519":
        raise SkillError("SKILL_ED25519_REQUIRED", "skill signing requires Ed25519, not HMAC")
    return key


def sign_skill(skill_dir: str | Path, private_key: SigningKey | str | Path) -> dict:
    """Validate a skill pack and write its detached Ed25519 ``skill.sig``."""
    root = Path(skill_dir).resolve()
    if not root.is_dir():
        raise SkillError("SKILL_DIR_NOT_FOUND", str(root))
    key = _load_private_key(private_key)
    manifest = _validate_manifest_shape(_read_manifest(root))
    public_hex = key.public.hex() if key.public is not None else ""
    if manifest["publisher_public_key"] != public_hex:
        raise SkillError(
            "SKILL_KEY_MISMATCH",
            "manifest publisher_public_key does not match the signing key",
        )
    _verify_files(root, manifest)
    signature = key.sign(_signature_message(manifest))
    target = root / SIGNATURE_FILE
    tmp = root / f".{SIGNATURE_FILE}.tmp-{os.getpid()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        os.write(fd, (signature + "\n").encode("ascii"))
    finally:
        os.close(fd)
    try:
        os.chmod(tmp, 0o644)
    except OSError:
        pass
    os.replace(tmp, target)
    return {
        "dir": str(root),
        "name": manifest["name"],
        "version": manifest["version"],
        "publisher_public_key": public_hex,
        "signature": signature,
        "signature_file": str(target),
        "files": len(manifest["files"]),
    }


def _normalize_trusted(trusted_keys: Any) -> set[str] | None:
    if trusted_keys is None:
        return None
    normalized: set[str] = set()
    if isinstance(trusted_keys, (str, bytes)):
        trusted_keys = [trusted_keys]
    for item in trusted_keys:
        if isinstance(item, bytes):
            normalized.add(item.hex().lower())
        elif isinstance(item, str):
            value = item.strip().lower()
            if value.startswith("ed25519:"):
                value = value[len("ed25519:"):]
            if _HEX64_RE.match(value):
                normalized.add(value)
            else:
                raise SkillError("SKILL_INVALID_TRUST_KEY", "trusted key must be 32-byte hex")
        else:
            raise SkillError("SKILL_INVALID_TRUST_KEY", "trusted key must be bytes or hex")
    return normalized


def load_trust_keys(path: str | Path) -> set[str]:
    """Load trusted Ed25519 public keys from a JSON file or a single hex line."""
    target = Path(path)
    try:
        raw = target.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SkillError("SKILL_TRUST_FILE_UNREADABLE", str(exc)) from exc
    values: list[str] = []
    if raw.startswith(("{", "[")):
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise SkillError("SKILL_TRUST_FILE_INVALID", str(exc)) from exc
        if isinstance(data, list):
            values = [str(item) for item in data]
        elif isinstance(data, dict):
            entries = data.get("trusted_keys", data.get("keys", []))
            if not isinstance(entries, list):
                raise SkillError("SKILL_TRUST_FILE_INVALID", "trusted_keys must be a list")
            for item in entries:
                if isinstance(item, str):
                    values.append(item)
                elif isinstance(item, dict) and isinstance(item.get("public_key"), str):
                    values.append(item["public_key"])
                else:
                    raise SkillError("SKILL_TRUST_FILE_INVALID", "unsupported key entry")
        else:
            raise SkillError("SKILL_TRUST_FILE_INVALID", "unsupported trust file")
    else:
        values = [raw] if raw else []
    normalized = _normalize_trusted(values)
    return normalized or set()


def _version_tuple(value: str) -> tuple[int, int, int]:
    match = _SEMVER_RE.match(value)
    if not match:
        return (0, 0, 0)
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def load_skill(
    skill_dir: str | Path,
    *,
    trusted_keys: Any = None,
    aegis_version: str | None = None,
    registry: Any = None,
    roe: Any = None,
    store: Any = None,
    actor: str = "system",
) -> SkillPack:
    """Verify and load a skill pack.  Never imports or executes pack content."""
    root = Path(skill_dir).resolve()
    if not root.is_dir():
        raise SkillError("SKILL_DIR_NOT_FOUND", str(root))
    manifest = _validate_manifest_shape(_read_manifest(root), registry=registry)
    _verify_files(root, manifest)

    sig_path = root / SIGNATURE_FILE
    if sig_path.is_symlink():
        raise SkillError("SKILL_SYMLINK_FORBIDDEN", SIGNATURE_FILE)
    if not sig_path.is_file():
        raise SkillError("SKILL_SIGNATURE_MISSING", SIGNATURE_FILE)
    try:
        signature = sig_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise SkillError("SKILL_SIGNATURE_INVALID", str(exc)) from exc
    if not signature.startswith("ed25519:"):
        raise SkillError("SKILL_SIGNATURE_INVALID", "signature must be ed25519")
    hex_sig = signature[len("ed25519:"):]
    try:
        signature_bytes = bytes.fromhex(hex_sig)
        public_bytes = bytes.fromhex(manifest["publisher_public_key"])
    except ValueError as exc:
        raise SkillError("SKILL_SIGNATURE_INVALID", "signature or key is not hex") from exc
    if len(public_bytes) != 32 or len(signature_bytes) != 64:
        raise SkillError("SKILL_SIGNATURE_INVALID", "wrong key or signature length")
    try:
        valid = ed25519_verify(public_bytes, _signature_message(manifest), signature_bytes)
    except CryptoError:
        valid = False
    if not valid:
        raise SkillError("SKILL_SIGNATURE_INVALID", "signature does not verify")

    trusted = False
    normalized = _normalize_trusted(trusted_keys)
    if normalized is not None:
        if manifest["publisher_public_key"] not in normalized:
            raise SkillError("SKILL_UNTRUSTED_PUBLISHER", manifest["publisher_public_key"])
        trusted = True

    version = aegis_version or __version__
    minimum = manifest["compatibility"]["aegis_min_version"]
    if _version_tuple(version) < _version_tuple(minimum):
        raise SkillError("SKILL_INCOMPATIBLE", f"needs AEGIS >= {minimum}, running {version}")

    available_tools: list[str] = list(manifest["compatibility"].get("allowed_tools", []))
    if registry is not None:
        available_tools = [t for t in available_tools if registry.get(t) is not None]
    if roe is not None:
        allowed_by_roe = set(getattr(roe, "allowed_tools", []) or [])
        available_tools = [t for t in available_tools if t in allowed_by_roe]

    methodology = ""
    patterns: dict = {}
    for rel in sorted(manifest["files"].keys()):
        target = _resolve_inside(root, rel)
        if target.is_symlink() or not target.is_file():
            raise SkillError("SKILL_FILE_MISSING", rel)
        try:
            data = target.read_bytes()
        except OSError as exc:
            raise SkillError("SKILL_FILE_UNREADABLE", f"{rel}: {exc}") from exc
        if rel.lower().endswith((".md", ".txt")):
            text, _changed = redact_text(data.decode("utf-8", errors="replace"))
            if rel == "methodology.md":
                methodology = text[:MAX_METHODOLOGY_CHARS]
        elif rel.startswith("patterns/") and rel.lower().endswith(".json"):
            try:
                parsed = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise SkillError("SKILL_PATTERN_INVALID", f"{rel}: {exc}") from exc
            if not isinstance(parsed, (dict, list)):
                raise SkillError("SKILL_PATTERN_INVALID", f"{rel}: must be an object or list")
            patterns[rel] = redact_structure(parsed)

    pack = SkillPack(
        name=manifest["name"],
        version=manifest["version"],
        publisher=manifest["publisher"],
        publisher_public_key=manifest["publisher_public_key"],
        description=redact_text(manifest["description"])[0],
        compatibility={
            "aegis_min_version": minimum,
            "allowed_tools": available_tools,
        },
        files=dict(manifest["files"]),
        root=str(root),
        signature_verified=True,
        methodology=methodology,
        patterns=patterns,
        entrypoints=list(manifest.get("entrypoints", [])),
        regression_fixtures=list(manifest.get("regression_fixtures", [])),
        trusted=trusted,
        effective_allowed_tools=available_tools,
    )
    if store is not None:
        try:
            store.append_event(
                RunEvent(
                    event_id=new_id("evt"),
                    tenant_id=str(getattr(roe, "tenant_id", "default") if roe is not None else "default"),
                    engagement_id=str(getattr(roe, "engagement_id", "") if roe is not None else ""),
                    type="skill.loaded",
                    actor={"kind": "system", "id": actor},
                    payload={
                        "name": pack.name,
                        "version": pack.version,
                        "publisher": pack.publisher,
                        "trusted": pack.trusted,
                        "files": len(pack.files),
                        "loaded_at": utc_now(),
                    },
                )
            )
        except Exception:
            pass
    return pack


def file_sha256(path: str | Path) -> str:
    """Small helper for pack authors and scripts."""
    return sha256_hex(Path(path).read_bytes())


__all__ = [
    "FORBIDDEN_KEYS",
    "MANIFEST_FILE",
    "SIGNATURE_FILE",
    "SkillError",
    "SkillPack",
    "load_skill",
    "load_trust_keys",
    "sign_skill",
]
