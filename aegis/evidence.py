"""Content-addressed evidence store with redaction, verification and bundles.

Layout under ``root``::

    <engagement_id>/raw/<sha256>          sealed original bytes
    <engagement_id>/redacted/<sha256>     redacted copy used by agents/reports
    <engagement_id>/meta/<evidence_id>.json

The raw area may hold secrets; nothing outside this module should read it
except the verifier and the bundle exporter.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .crypto import CryptoError, SigningKey, aead_decrypt, aead_encrypt, coerce_signing_key
from .models import (
    SCHEMA_VERSION,
    EvidenceArtifact,
    canonical_json,
    new_id,
    sha256_hex,
    utc_now,
)
from .redaction import redact_structure, redact_text

BUNDLE_NOTE = (
    "Integrity relative to this manifest; authenticity requires a signed "
    "manifest and a trusted key."
)
ENC_SCHEME = "chacha20-poly1305"
_TEXT_MEDIA_PREFIXES = ("text/",)
_TEXT_MEDIA_EXACT = ("application/json", "application/x-ndjson")


class EvidenceError(Exception):
    """Raised for evidence storage and export errors."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


class EvidenceIntegrityError(EvidenceError):
    """Raised when stored evidence does not match its recorded hashes."""


def _chmod(path: Path, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _chmod(path, 0o700)


def _write_private(path: Path, data: bytes) -> None:
    """Write bytes atomically with owner-only permissions."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    _chmod(path, 0o600)


def _aad(part: str) -> bytes:
    """AEAD associated data.

    Binds the raw/redacted stream type (domain separation).  It intentionally
    does not bind the evidence id: blobs are content-addressed and shared by
    several evidence records with the same plaintext hash.
    """
    return f"aegis-evidence:{part}".encode("ascii")


def _is_text_media(media_type: str) -> bool:
    lowered = (media_type or "").split(";")[0].strip().lower()
    return lowered in _TEXT_MEDIA_EXACT or lowered.startswith(_TEXT_MEDIA_PREFIXES)


def _coerce_artifact(artifact: EvidenceArtifact | dict) -> EvidenceArtifact:
    if isinstance(artifact, EvidenceArtifact):
        return artifact
    if isinstance(artifact, dict):
        return EvidenceArtifact.from_dict(artifact)
    raise EvidenceError("EVIDENCE_ARTIFACT_INVALID", "artifact must be EvidenceArtifact or dict")


def _safe_rel_path(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return False
    if "\x00" in rel:
        return False
    parts = rel.split("/")
    return all(part not in ("", ".", "..") for part in parts)


class EvidenceStore:
    """Hash-addressed evidence store rooted at ``root``."""

    def __init__(self, root: str | Path, *, max_bytes: int = 5_000_000, cipher_key: bytes | None = None):
        self.root = Path(root)
        self.max_bytes = max_bytes
        if cipher_key is not None:
            if not isinstance(cipher_key, (bytes, bytearray)) or len(cipher_key) != 32:
                raise EvidenceError("INVALID_CIPHER_KEY", "cipher_key must be 32 bytes")
            cipher_key = bytes(cipher_key)
        self.cipher_key = cipher_key
        _mkdir(self.root)

    # -- paths ---------------------------------------------------------------

    def _eng_dir(self, engagement_id: str) -> Path:
        if not engagement_id or "/" in engagement_id or "\\" in engagement_id or ".." in engagement_id:
            raise EvidenceError("INVALID_ENGAGEMENT_ID", engagement_id)
        return self.root / engagement_id

    def raw_path(self, engagement_id: str, sha256: str) -> Path:
        return self._eng_dir(engagement_id) / "raw" / sha256

    def redacted_path(self, engagement_id: str, sha256: str) -> Path:
        return self._eng_dir(engagement_id) / "redacted" / sha256

    def meta_path(self, engagement_id: str, evidence_id: str) -> Path:
        return self._eng_dir(engagement_id) / "meta" / f"{evidence_id}.json"

    # -- write ---------------------------------------------------------------

    def put(
        self,
        data: bytes | str,
        *,
        kind: str,
        media_type: str,
        engagement_id: str,
        actor: str,
        tenant_id: str = "default",
        source: dict | None = None,
        redact: bool = True,
    ) -> EvidenceArtifact:
        """Store raw and redacted copies of ``data`` and return the artifact."""
        if isinstance(data, str):
            data = data.encode("utf-8")
        if not isinstance(data, (bytes, bytearray)):
            raise EvidenceError("EVIDENCE_DATA_INVALID", "data must be bytes")
        data = bytes(data)
        if len(data) > self.max_bytes:
            raise EvidenceError("EVIDENCE_TOO_LARGE", f"{len(data)} > {self.max_bytes}")

        raw_sha = sha256_hex(data)
        redacted_bytes = data
        is_redacted = False

        if redact and _is_text_media(media_type):
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = None
            if text is not None:
                redacted_text, changed = redact_text(text)
                if changed:
                    redacted_bytes = redacted_text.encode("utf-8")
                    is_redacted = True

        redacted_sha = sha256_hex(redacted_bytes)
        safe_source = redact_structure(dict(source)) if source else {}
        encrypted = self.cipher_key is not None

        eng_dir = self._eng_dir(engagement_id)
        _mkdir(eng_dir)
        for sub in ("raw", "redacted", "meta"):
            _mkdir(eng_dir / sub)

        raw_stored = aead_encrypt(self.cipher_key, data, aad=_aad("raw")) if encrypted else data
        red_stored = aead_encrypt(self.cipher_key, redacted_bytes, aad=_aad("redacted")) if encrypted else redacted_bytes

        raw_file = eng_dir / "raw" / raw_sha
        if not raw_file.exists():
            _write_private(raw_file, raw_stored)
        red_file = eng_dir / "redacted" / redacted_sha
        if not red_file.exists():
            _write_private(red_file, red_stored)

        artifact = EvidenceArtifact(
            evidence_id=new_id("ev"),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            kind=kind,
            media_type=media_type,
            size_bytes=len(data),
            sha256=raw_sha,
            redacted_sha256=redacted_sha,
            redacted=is_redacted,
            actor=actor,
            created_at=utc_now(),
            source=safe_source,
            encrypted=encrypted,
            encryption=ENC_SCHEME if encrypted else "",
        )
        meta_file = eng_dir / "meta" / f"{artifact.evidence_id}.json"
        _write_private(meta_file, json.dumps(artifact.to_dict(), ensure_ascii=False, indent=2).encode("utf-8"))
        return artifact

    # -- read ----------------------------------------------------------------

    def _get_stored_by_sha(self, sub: str, artifact: EvidenceArtifact | dict, sha: str) -> bytes:
        art = _coerce_artifact(artifact)
        path = self._eng_dir(art.engagement_id) / sub / sha
        try:
            return path.read_bytes()
        except OSError as exc:
            raise EvidenceError("EVIDENCE_NOT_FOUND", str(path)) from exc

    def _read_by_sha(self, sub: str, artifact: EvidenceArtifact | dict, sha: str) -> bytes:
        art = _coerce_artifact(artifact)
        stored = self._get_stored_by_sha(sub, art, sha)
        if art.encrypted:
            if self.cipher_key is None:
                raise EvidenceIntegrityError("DECRYPT_FAILED", "no cipher key configured")
            try:
                return aead_decrypt(self.cipher_key, stored, aad=_aad(sub))
            except CryptoError as exc:
                raise EvidenceIntegrityError("DECRYPT_FAILED", art.evidence_id) from exc
        return stored

    def get_raw(self, artifact: EvidenceArtifact | dict) -> bytes:
        art = _coerce_artifact(artifact)
        return self._read_by_sha("raw", art, art.sha256)

    def get_redacted(self, artifact: EvidenceArtifact | dict) -> bytes:
        art = _coerce_artifact(artifact)
        return self._read_by_sha("redacted", art, art.redacted_sha256)

    def get_redacted_text(self, artifact: EvidenceArtifact | dict) -> str:
        return self.get_redacted(artifact).decode("utf-8", errors="replace")

    # -- verification --------------------------------------------------------

    def _verify_meta(self, art: EvidenceArtifact) -> bool:
        meta_file = self.meta_path(art.engagement_id, art.evidence_id)
        if not meta_file.exists():
            return True
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(meta, dict):
            return False
        return (
            meta.get("sha256") == art.sha256
            and meta.get("redacted_sha256") == art.redacted_sha256
            and meta.get("engagement_id") == art.engagement_id
            and bool(meta.get("encrypted", False)) == art.encrypted
        )

    def verify(self, artifact: EvidenceArtifact | dict) -> bool:
        """Return True only if both stored files and the meta copy agree."""
        try:
            art = _coerce_artifact(artifact)
            if not self._verify_meta(art):
                return False
            raw = self.get_raw(art)
            redacted = self.get_redacted(art)
            if sha256_hex(raw) != art.sha256:
                return False
            if sha256_hex(redacted) != art.redacted_sha256:
                return False
            if art.redacted and art.sha256 == art.redacted_sha256:
                return False
            return True
        except Exception:
            return False

    # -- bundles -------------------------------------------------------------

    def export_bundle(
        self,
        dest: str | Path,
        engagement_id: str,
        artifacts: list[EvidenceArtifact],
        *,
        key: bytes | SigningKey | None = None,
        roe_hash: str = "",
        run_id: str = "",
        tenant_id: str | None = None,
    ) -> Path:
        """Copy artifacts into a self-describing, optionally signed bundle."""
        dest_path = Path(dest)
        _mkdir(dest_path / "artifacts" / "raw")
        _mkdir(dest_path / "artifacts" / "redacted")
        _mkdir(dest_path / "meta")

        coerce = [_coerce_artifact(a) for a in artifacts]
        for art in coerce:
            if art.engagement_id != engagement_id:
                raise EvidenceError("CROSS_ENGAGEMENT_EVIDENCE", art.evidence_id)
            if tenant_id is not None and art.tenant_id != tenant_id:
                raise EvidenceError("CROSS_TENANT_EVIDENCE", art.evidence_id)
            if not self.verify(art):
                raise EvidenceIntegrityError("EVIDENCE_INVALID", art.evidence_id)

        files: dict[str, str] = {}
        records: list[dict] = []
        any_encrypted = False
        for art in coerce:
            # Copy stored bytes (ciphertext for encrypted artifacts).
            raw = self._get_stored_by_sha("raw", art, art.sha256)
            redacted = self._get_stored_by_sha("redacted", art, art.redacted_sha256)
            any_encrypted = any_encrypted or art.encrypted
            raw_rel = f"artifacts/raw/{art.sha256}"
            red_rel = f"artifacts/redacted/{art.redacted_sha256}"
            _write_private(dest_path / raw_rel, raw)
            _write_private(dest_path / red_rel, redacted)
            files[raw_rel] = sha256_hex(raw)
            files[red_rel] = sha256_hex(redacted)
            meta_rel = f"meta/{art.evidence_id}.json"
            meta_bytes = json.dumps(art.to_dict(), ensure_ascii=False, indent=2).encode("utf-8")
            _write_private(dest_path / meta_rel, meta_bytes)
            files[meta_rel] = sha256_hex(meta_bytes)
            records.append(art.to_dict())

        manifest: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "engagement_id": engagement_id,
            "tenant_id": tenant_id if tenant_id is not None else (coerce[0].tenant_id if coerce else "default"),
            "run_id": run_id,
            "roe_hash": roe_hash,
            "created_at": utc_now(),
            "note": BUNDLE_NOTE,
            "artifacts": records,
            "files": files,
        }
        if any_encrypted:
            manifest["encrypted"] = True
        if key is not None:
            signing = coerce_signing_key(key)
            manifest["signature"] = signing.sign(canonical_json(manifest).encode("utf-8"))
        manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2).encode("utf-8")
        _write_private(dest_path / "manifest.json", manifest_bytes)
        return dest_path

    @staticmethod
    def verify_bundle(
        bundle_dir: str | Path,
        *,
        key: bytes | SigningKey | None = None,
        cipher_key: bytes | None = None,
    ) -> dict:
        """Verify a bundle offline. Never raises."""
        errors: list[str] = []
        checked = 0
        signature_valid: bool | None = None
        encrypted_artifacts = 0

        def _result() -> dict:
            return {
                "valid": len(errors) == 0,
                "errors": errors,
                "checked": checked,
                "signature_valid": signature_valid,
                "encrypted_artifacts": encrypted_artifacts,
            }

        try:
            root = Path(bundle_dir)
            manifest_path = root / "manifest.json"
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                return {
                    "valid": False,
                    "errors": [f"MANIFEST_UNREADABLE: {exc}"],
                    "checked": 0,
                    "signature_valid": None,
                    "encrypted_artifacts": 0,
                }
            if not isinstance(manifest, dict):
                return {
                    "valid": False,
                    "errors": ["MANIFEST_INVALID: not an object"],
                    "checked": 0,
                    "signature_valid": None,
                    "encrypted_artifacts": 0,
                }

            # Signature (HMAC or Ed25519, scheme must match the supplied key).
            if key is not None:
                body = {k: v for k, v in manifest.items() if k != "signature"}
                actual = manifest.get("signature")
                try:
                    signing = coerce_signing_key(key)
                    signature_valid = signing.verify(canonical_json(body).encode("utf-8"), actual)
                except Exception:
                    signature_valid = False
                if not signature_valid:
                    errors.append("SIGNATURE_INVALID")

            # Optional evidence decryption key.
            usable_cipher_key: bytes | None = None
            if cipher_key is not None:
                if isinstance(cipher_key, (bytes, bytearray)) and len(cipher_key) == 32:
                    usable_cipher_key = bytes(cipher_key)
                else:
                    errors.append("INVALID_CIPHER_KEY")

            # Files map.
            files = manifest.get("files")
            if not isinstance(files, dict):
                errors.append("MANIFEST_INVALID: files must be an object")
                files = {}
            for rel, expected_sha in files.items():
                if not _safe_rel_path(rel):
                    errors.append(f"UNSAFE_PATH: {rel}")
                    continue
                target = root / rel
                try:
                    if not target.is_file():
                        errors.append(f"FILE_MISSING: {rel}")
                        continue
                    actual_sha = sha256_hex(target.read_bytes())
                except OSError as exc:
                    errors.append(f"FILE_UNREADABLE: {rel}: {exc}")
                    continue
                checked += 1
                if actual_sha != expected_sha:
                    errors.append(f"HASH_MISMATCH: {rel}")

            # Artifacts.
            artifacts = manifest.get("artifacts")
            if not isinstance(artifacts, list):
                errors.append("MANIFEST_INVALID: artifacts must be a list")
                artifacts = []
            manifest_engagement = manifest.get("engagement_id")
            manifest_tenant = manifest.get("tenant_id")
            for art in artifacts:
                if not isinstance(art, dict):
                    errors.append("ARTIFACT_INVALID: not an object")
                    continue
                evidence_id = art.get("evidence_id")
                raw_sha = art.get("sha256")
                red_sha = art.get("redacted_sha256")
                if not evidence_id or not raw_sha or not red_sha:
                    errors.append(f"ARTIFACT_INVALID: missing required fields ({evidence_id!r})")
                    continue
                if manifest_engagement is not None and art.get("engagement_id") != manifest_engagement:
                    errors.append(f"ENGAGEMENT_MISMATCH: {evidence_id}")
                if manifest_tenant is not None and art.get("tenant_id") not in (None, manifest_tenant):
                    errors.append(f"TENANT_MISMATCH: {evidence_id}")
                is_encrypted_art = bool(art.get("encrypted", False))
                if is_encrypted_art:
                    encrypted_artifacts += 1
                if not is_encrypted_art:
                    # v0.1 plaintext layout: stored bytes hash to the artifact hash.
                    raw_rel = f"artifacts/raw/{raw_sha}"
                    raw_path = root / raw_rel
                    try:
                        if not raw_path.is_file():
                            errors.append(f"RAW_MISSING: {evidence_id}")
                        else:
                            checked += 1
                            if sha256_hex(raw_path.read_bytes()) != raw_sha:
                                errors.append(f"RAW_HASH_MISMATCH: {evidence_id}")
                    except OSError as exc:
                        errors.append(f"RAW_UNREADABLE: {evidence_id}: {exc}")
                    is_redacted = bool(art.get("redacted", False))
                    red_rel = f"artifacts/redacted/{red_sha}"
                    red_path = root / red_rel
                    try:
                        if not red_path.is_file():
                            errors.append(f"REDACTED_MISSING: {evidence_id}")
                        else:
                            checked += 1
                            if sha256_hex(red_path.read_bytes()) != red_sha:
                                errors.append(f"REDACTED_HASH_MISMATCH: {evidence_id}")
                    except OSError as exc:
                        errors.append(f"REDACTED_UNREADABLE: {evidence_id}: {exc}")
                else:
                    # Encrypted layout: stored bytes are ciphertext; the files map
                    # binds them, and artifact hashes are over plaintext.
                    for part, plain_sha, label in (
                        ("raw", raw_sha, "RAW"),
                        ("redacted", red_sha, "REDACTED"),
                    ):
                        rel = f"artifacts/{part}/{plain_sha}"
                        target = root / rel
                        try:
                            if not target.is_file():
                                errors.append(f"{label}_MISSING: {evidence_id}")
                                continue
                            stored = target.read_bytes()
                        except OSError as exc:
                            errors.append(f"{label}_UNREADABLE: {evidence_id}: {exc}")
                            continue
                        expected_stored = files.get(rel)
                        if expected_stored is None:
                            errors.append(f"{label}_NOT_IN_MANIFEST: {evidence_id}")
                        elif sha256_hex(stored) != expected_stored:
                            errors.append(f"{label}_HASH_MISMATCH: {evidence_id}")
                        else:
                            checked += 1
                        if usable_cipher_key is not None:
                            try:
                                plain = aead_decrypt(usable_cipher_key, stored, aad=_aad(part))
                            except CryptoError:
                                errors.append(f"DECRYPT_FAILED: {evidence_id}")
                                continue
                            if sha256_hex(plain) != plain_sha:
                                errors.append(f"{label}_HASH_MISMATCH: {evidence_id}")
                is_redacted = bool(art.get("redacted", False))
                if is_redacted and raw_sha == red_sha:
                    errors.append(f"REDACTION_NOT_APPLIED: {evidence_id}")
                meta_file = root / "meta" / f"{evidence_id}.json"
                if meta_file.exists():
                    try:
                        meta = json.loads(meta_file.read_text(encoding="utf-8"))
                        if not isinstance(meta, dict):
                            raise ValueError("not an object")
                        if (
                            meta.get("sha256") != raw_sha
                            or meta.get("redacted_sha256") != red_sha
                            or bool(meta.get("encrypted", False)) != is_encrypted_art
                        ):
                            errors.append(f"META_MISMATCH: {evidence_id}")
                    except (OSError, ValueError) as exc:
                        errors.append(f"META_INVALID: {evidence_id}: {exc}")

            return _result()
        except Exception as exc:  # verify never raises
            errors.append(f"VERIFY_ERROR: {exc}")
            return _result()


def save_artifact(store: Any, artifact: EvidenceArtifact) -> None:
    """Persist artifact metadata in the store's ``evidence`` collection."""
    store.put(
        "evidence",
        artifact.evidence_id,
        artifact.to_dict(),
        tenant_id=artifact.tenant_id,
        engagement_id=artifact.engagement_id,
    )
