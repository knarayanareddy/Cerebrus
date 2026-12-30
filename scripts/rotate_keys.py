#!/usr/bin/env python3
"""Safe operator wrapper around EvidenceStore.rekey (Wave 4, V2-13).

Rotates the evidence encryption key: reads artifacts with the old/previous
operator key file(s), re-encrypts stored files with the new key and updates
metadata (and optionally the SQLite run store). Dry-run by default; pass
`--apply` to mutate. Key file values are never printed, and key files readable
by group/other are refused. No secrets are written to stdout or logs.

Usage:
    python3 scripts/rotate_keys.py --dir /data/evidence-store \
        --key old-operator.key --new-key new-operator.key
    python3 scripts/rotate_keys.py --dir /data/evidence-store \
        --key old-operator.key --new-key new-operator.key \
        --store /data/run/aegis.db --apply
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.crypto import CryptoError, derive_key, load_signing_key  # noqa: E402
from aegis.evidence import EvidenceArtifact, EvidenceError, EvidenceStore  # noqa: E402

KEY_DERIVE_LABEL = "aegis-evidence-v1"


def _cipher_key(path: str) -> bytes:
    key_path = Path(path)
    if key_path.is_symlink() or not key_path.is_file():
        raise EvidenceError("KEY_FILE_INVALID", f"key file not found or is a symlink: {path}")
    mode = stat.S_IMODE(key_path.stat().st_mode)
    if mode & 0o077:
        raise EvidenceError("KEY_FILE_PERMISSIONS", "key file must not be readable by group or others (use mode 0600)")
    signing_key = load_signing_key(key_path)
    return derive_key(signing_key.material, KEY_DERIVE_LABEL)


def _load_artifacts(root: Path) -> list[EvidenceArtifact]:
    artifacts: list[EvidenceArtifact] = []
    for meta_file in sorted(root.glob("*/meta/*.json")):
        if meta_file.is_symlink() or meta_file.parent.is_symlink():
            raise EvidenceError("SYMLINK_REFUSED", f"symlink refused: {meta_file.name}")
        try:
            resolved = meta_file.resolve(strict=True)
        except OSError as exc:
            raise EvidenceError("META_UNREADABLE", meta_file.name) from exc
        if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
            raise EvidenceError("META_OUTSIDE_ROOT", meta_file.name)
        try:
            data = json.loads(resolved.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("meta is not an object")
            artifacts.append(EvidenceArtifact.from_dict(data))
        except (OSError, ValueError, KeyError) as exc:
            raise EvidenceError("META_UNREADABLE", f"{meta_file.name}: {type(exc).__name__}") from exc
    return artifacts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rotate evidence encryption keys safely (dry-run default).")
    parser.add_argument("--dir", required=True, help="evidence store directory")
    parser.add_argument("--key", required=True, help="operator key file that decrypts current evidence")
    parser.add_argument("--new-key", required=True, help="operator key file for the new encryption key")
    parser.add_argument("--previous-key", action="append", default=[], dest="previous_keys",
                        help="earlier operator key file(s), repeatable")
    parser.add_argument("--store", default=None, help="SQLite run-store path to update evidence records")
    parser.add_argument("--store-dsn", default=None, help="PostgreSQL run-store DSN (needs psycopg)")
    parser.add_argument("--apply", action="store_true", help="rewrite stored evidence (default is dry-run)")
    args = parser.parse_args(argv)

    root = Path(args.dir)
    if root.is_symlink() or not root.is_dir():
        print(json.dumps({"ok": False, "error": "evidence store directory not found or is a symlink"}), file=sys.stderr)
        return 2
    try:
        old_cipher = _cipher_key(args.key)
        new_cipher = _cipher_key(args.new_key)
        if old_cipher == new_cipher:
            raise EvidenceError("SAME_KEY", "new key derives the same cipher key as the old key")
        previous = [_cipher_key(path) for path in args.previous_keys]
        artifacts = _load_artifacts(root)
        if not artifacts:
            raise EvidenceError("NO_ARTIFACTS", "no evidence artifacts found in store")
        summary: dict[str, Any] = {
            "dir": str(root),
            "artifacts": len(artifacts),
            "dry_run": not args.apply,
            "applied": False,
        }
        if not args.apply:
            summary["encryption_labels"] = sorted({a.encryption for a in artifacts})
            print(json.dumps({"ok": True, **summary}, sort_keys=True))
            return 0
        run_store: Any = None
        opened_local = False
        if args.store_dsn:
            try:
                from aegis.pgstore import PostgresStore  # lazy optional dependency

                run_store = PostgresStore(args.store_dsn)
            except Exception as exc:
                raise EvidenceError("POSTGRES_STORE_UNAVAILABLE", type(exc).__name__) from exc
        elif args.store:
            from aegis.store import Store

            run_store = Store(args.store)
            opened_local = True
        try:
            store = EvidenceStore(root, cipher_key=old_cipher, previous_cipher_keys=previous or None)
            updated = store.rekey(artifacts, new_cipher, store=run_store)
        finally:
            if run_store is not None and (opened_local or not args.store_dsn):
                try:
                    run_store.close()
                except Exception:
                    pass
        summary.update({
            "applied": True,
            "rekeyed": len(updated),
            "store_updated": run_store is not None,
            "encryption_labels": sorted({a.encryption for a in updated}),
        })
    except (EvidenceError, CryptoError, OSError, ValueError, KeyError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)[:300]}), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, **summary}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
