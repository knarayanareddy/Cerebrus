"""Content-addressed evidence store with redaction, verification and bundles.

Layout under ``root``::

    <engagement_id>/raw/<sha256>          sealed original bytes
    <engagement_id>/redacted/<sha256>     redacted copy used by agents/reports
    <engagement_id>/meta/<evidence_id>.json

The raw area may hold secrets; nothing outside this module should read it
except the verifier and the bundle exporter.

Encryption, key rotation and retention defaults:

- Encryption at rest is opt-in per operator decision (``--encrypt-evidence`` or
  ``EvidenceStore(..., cipher_key=...)``).  Metadata is always plaintext and
  never contains raw secrets.  An artifact's ``encryption`` field records the
  versioned AEAD label of the stored blob (legacy ``chacha20-poly1305`` for the
  ``AEGIS1`` header, or a ``chacha20-poly1305:v2:*`` label for ``AEGIS2``).
- Key rotation: pass the new key as ``cipher_key`` and the old keys as
  ``previous_cipher_keys`` to read old artifacts during a migration, then call
  :meth:`EvidenceStore.rekey` to re-encrypt stored files, update the metadata
  copies and return updated artifact records.  Pass ``store=`` to also update
  persisted ``evidence`` records in the run store (the CLI does this with
  ``evidence rekey --store``/``--store-dsn``).  Without ``store=``, persisted
  records keep the old label and fail closed until they are rewritten.
  ``verify_bundle`` accepts the same previous keys.  Rotation is a per-artifact
  file rewrite, not a database transaction.
- Retention by data class (defaults; the signed RoE
  ``raw_evidence_retention_days`` overrides ``raw``): ``raw`` 30 days,
  ``redacted`` 90 days, ``meta`` 365 days.  Enforcement of retention/deletion
  jobs is an operator task; this module does not delete files automatically.
"""
from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

from .crypto import (
    CryptoError,
    SigningKey,
    aead_algorithm_label,
    aead_decrypt,
    aead_encrypt,
    coerce_signing_key,
    is_encrypted,
)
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
ENCRYPTION_DEFAULT = False
DATA_CLASS_RETENTION_DAYS = {"raw": 30, "redacted": 90, "meta": 365}
MAX_PREVIOUS_KEYS = 8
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

    def __init__(
        self,
        root: str | Path,
        *,
        max_bytes: int = 5_000_000,
        cipher_key: bytes | None = None,
        previous_cipher_keys: list[bytes] | tuple[bytes, ...] | None = None,
    ):
        self.root = Path(root)
        self.max_bytes = max_bytes
        self.cipher_key = self._validate_key(cipher_key, "INVALID_CIPHER_KEY") if cipher_key is not None else None
        previous: list[bytes] = []
        if previous_cipher_keys is not None:
            if not isinstance(previous_cipher_keys, (list, tuple)) or len(previous_cipher_keys) > MAX_PREVIOUS_KEYS:
                raise EvidenceError("INVALID_PREVIOUS_CIPHER_KEYS", "expected at most 8 previous keys")
            for key in previous_cipher_keys:
                validated = self._validate_key(key, "INVALID_PREVIOUS_CIPHER_KEYS")
                if validated not in previous and validated != self.cipher_key:
                    previous.append(validated)
        self.previous_cipher_keys = tuple(previous)
        _mkdir(self.root)

    @staticmethod
    def _validate_key(key: object, code: str) -> bytes:
        if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
            raise EvidenceError(code, "cipher keys must be 32 bytes")
        return bytes(key)

    def _decrypt_keys(self) -> list[bytes]:
        keys: list[bytes] = []
        if self.cipher_key is not None:
            keys.append(self.cipher_key)
        keys.extend(self.previous_cipher_keys)
        return keys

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
        encryption_label = ""
        if encrypted:
            raw_label = aead_algorithm_label(raw_stored)
            red_label = aead_algorithm_label(red_stored)
            if raw_label != red_label:
                raise EvidenceError("MIXED_ENCRYPTION_LABELS", raw_label)
            encryption_label = raw_label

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
            encryption=encryption_label,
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
            keys = self._decrypt_keys()
            if not keys:
                raise EvidenceIntegrityError("DECRYPT_FAILED", "no cipher key configured")
            try:
                stored_label = aead_algorithm_label(stored)
            except CryptoError as exc:
                raise EvidenceIntegrityError(exc.code, art.evidence_id) from exc
            if art.encryption and art.encryption != stored_label:
                raise EvidenceIntegrityError("ENCRYPTION_LABEL_MISMATCH", art.evidence_id)
            last_error: CryptoError | None = None
            for key in keys:
                try:
                    return aead_decrypt(key, stored, aad=_aad(sub))
                except CryptoError as exc:
                    if exc.code != "DECRYPT_FAILED":
                        raise EvidenceIntegrityError(exc.code, art.evidence_id) from exc
                    last_error = exc
            raise EvidenceIntegrityError("DECRYPT_FAILED", art.evidence_id) from last_error
        if is_encrypted(stored):
            # A plaintext artifact record must not point at ciphertext.
            raise EvidenceIntegrityError("ENCRYPTION_LABEL_MISMATCH", art.evidence_id)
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
            and (meta.get("encryption") or "") == (art.encryption or "")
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

    # -- key rotation --------------------------------------------------------

    def rekey(
        self,
        artifacts: list[EvidenceArtifact | dict],
        new_cipher_key: bytes,
        *,
        store: Any | None = None,
    ) -> list[EvidenceArtifact]:
        """Re-encrypt stored artifacts under ``new_cipher_key``.

        Reads plaintext through the current/previous keys, encrypts with the
        new key, rewrites the content-addressed files atomically and updates
        the metadata copies.  Returns updated artifact records; the caller is
        responsible for switching the store to the new key (with old keys as
        ``previous_cipher_keys``).  When ``store`` is given, persisted
        ``evidence`` records in that run store are updated too; an existing
        record with different tenant/engagement/hashes is refused instead of
        overwritten.  A failure part-way leaves already-rotated files readable
        through ``previous_cipher_keys`` but is not atomic across artifacts.
        """
        new_key = self._validate_key(new_cipher_key, "INVALID_CIPHER_KEY")
        coerced = [_coerce_artifact(art) for art in artifacts]
        labels: dict[tuple[str, str, str], str] = {}
        for art in coerced:
            for sub, sha in (("raw", art.sha256), ("redacted", art.redacted_sha256)):
                cache_key = (art.engagement_id, sub, sha)
                if cache_key in labels:
                    continue
                plaintext = self._read_by_sha(sub, art, sha)
                blob = aead_encrypt(new_key, plaintext, aad=_aad(sub))
                label = aead_algorithm_label(blob)
                target = self._eng_dir(art.engagement_id) / sub / sha
                _write_private(target, blob)
                labels[cache_key] = label
        updated: list[EvidenceArtifact] = []
        for art in coerced:
            raw_label = labels[(art.engagement_id, "raw", art.sha256)]
            red_label = labels[(art.engagement_id, "redacted", art.redacted_sha256)]
            if raw_label != red_label:
                raise EvidenceError("MIXED_ENCRYPTION_LABELS", art.evidence_id)
            new_art = replace(art, encrypted=True, encryption=raw_label)
            meta_file = self.meta_path(art.engagement_id, art.evidence_id)
            if meta_file.exists():
                _write_private(
                    meta_file,
                    json.dumps(new_art.to_dict(), ensure_ascii=False, indent=2).encode("utf-8"),
                )
            if store is not None:
                self._persist_rekeyed(store, art, new_art)
            updated.append(new_art)
        return updated

    @staticmethod
    def _persist_rekeyed(store: Any, old_art: EvidenceArtifact, new_art: EvidenceArtifact) -> None:
        """Update the persisted ``evidence`` record without crossing tenants."""
        getter = getattr(store, "get", None)
        existing = getter("evidence", old_art.evidence_id) if callable(getter) else None
        if isinstance(existing, dict):
            if (
                existing.get("tenant_id") != old_art.tenant_id
                or existing.get("engagement_id") != old_art.engagement_id
                or existing.get("sha256") != old_art.sha256
                or existing.get("redacted_sha256") != old_art.redacted_sha256
            ):
                raise EvidenceError("REKEY_STORE_RECORD_MISMATCH", old_art.evidence_id)
        try:
            save_artifact(store, new_art)
        except EvidenceError:
            raise
        except Exception as exc:
            raise EvidenceError(
                "REKEY_STORE_UPDATE_FAILED", f"{old_art.evidence_id}: {type(exc).__name__}"
            ) from exc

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
        previous_cipher_keys: list[bytes] | tuple[bytes, ...] | None = None,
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

            # Optional evidence decryption keys (current first, then previous).
            usable_cipher_keys: list[bytes] = []
            if cipher_key is not None:
                if isinstance(cipher_key, (bytes, bytearray)) and len(cipher_key) == 32:
                    usable_cipher_keys.append(bytes(cipher_key))
                else:
                    errors.append("INVALID_CIPHER_KEY")
            if previous_cipher_keys is not None:
                if not isinstance(previous_cipher_keys, (list, tuple)):
                    errors.append("INVALID_PREVIOUS_CIPHER_KEYS")
                else:
                    for old_key in previous_cipher_keys:
                        if isinstance(old_key, (bytes, bytearray)) and len(old_key) == 32:
                            if bytes(old_key) not in usable_cipher_keys:
                                usable_cipher_keys.append(bytes(old_key))
                        else:
                            errors.append("INVALID_PREVIOUS_CIPHER_KEYS")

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
                        try:
                            stored_label = aead_algorithm_label(stored)
                        except CryptoError as exc:
                            if exc.code == "UNSUPPORTED_ALGORITHM":
                                errors.append(f"UNSUPPORTED_ENCRYPTION: {evidence_id}")
                            else:
                                errors.append(f"{label}_INVALID_CIPHERTEXT: {evidence_id}")
                            continue
                        artifact_label = art.get("encryption") or ""
                        if artifact_label != stored_label:
                            errors.append(f"ENCRYPTION_LABEL_MISMATCH: {evidence_id}")
                            continue
                        if usable_cipher_keys:
                            plain: bytes | None = None
                            for candidate in usable_cipher_keys:
                                try:
                                    plain = aead_decrypt(candidate, stored, aad=_aad(part))
                                    break
                                except CryptoError:
                                    plain = None
                            if plain is None:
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
                            or (meta.get("encryption") or "") != (art.get("encryption") or "")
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
