#!/usr/bin/env python3
"""Operator-driven evidence retention/deletion job (Wave 4, V2-13).

Dry-run by default: reads evidence metadata, applies data-class retention
defaults (`raw` 30 days, `redacted` 90 days, `meta` 365 days) and an optional
signed-RoE `raw_evidence_retention_days` override, then prints the expired
candidates as JSON. Deletion happens only with BOTH `--apply` and `--yes`.
Symlinks and paths outside the evidence store root are refused. No secrets or
raw evidence bytes are printed.

Usage:
    python3 scripts/retention_job.py --root /data/evidence-store
    python3 scripts/retention_job.py --root /data/evidence-store --roe roe.json --key operator.key
    python3 scripts/retention_job.py --root /data/evidence-store --apply --yes
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.evidence import EvidenceError, EvidenceStore  # noqa: E402


def _load_roe(path: str, key_path: str | None):
    if not key_path:
        raise EvidenceError("ROE_KEY_REQUIRED", "--roe requires --key to verify the signed RoE")
    from aegis.crypto import load_signing_key
    from aegis.models import RoE
    from aegis.roe import verify_roe

    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise EvidenceError("INVALID_ROE", "RoE file must contain a JSON object")
    roe = RoE.from_dict(raw)
    key = load_signing_key(key_path)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        raise EvidenceError("ROE_NOT_VERIFIED", "RoE is not approved or its signature is invalid for --key")
    return roe


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Plan or apply evidence retention/deletion (dry-run default).")
    parser.add_argument("--root", required=True, help="evidence store directory (<engagement>/raw,redacted,meta)")
    parser.add_argument("--now", default=None, help="ISO timestamp for deterministic planning (tests/ops)")
    parser.add_argument("--roe", default=None, help="signed approved RoE JSON for raw_evidence_retention_days override")
    parser.add_argument("--key", default=None, help="operator key file that verifies --roe")
    parser.add_argument("--engagement-id", default=None, help="limit planning to one engagement")
    parser.add_argument("--tenant-id", default=None, help="limit planning to one tenant")
    parser.add_argument("--apply", action="store_true", help="delete planned expired files (requires --yes)")
    parser.add_argument("--yes", action="store_true", help="confirm deletion when --apply is used")
    args = parser.parse_args(argv)

    if args.apply and not args.yes:
        print(json.dumps({"ok": False, "error": "--apply requires --yes"}), file=sys.stderr)
        return 2
    root = Path(args.root)
    if root.is_symlink() or not root.is_dir():
        print(json.dumps({"ok": False, "error": "evidence store directory not found or is a symlink"}), file=sys.stderr)
        return 2
    try:
        roe = _load_roe(args.roe, args.key) if args.roe else None
        store = EvidenceStore(root)
        plan = store.retention_plan(
            now=args.now, roe=roe, engagement_id=args.engagement_id, tenant_id=args.tenant_id
        )
        blocked = bool(
            plan.get("blocked_engagements")
            or plan.get("skipped_invalid")
            or plan.get("skipped_symlinks")
        )
        if args.apply and blocked:
            print(json.dumps({
                "ok": False,
                "error": "RETENTION_PLAN_BLOCKED",
                "blocked_engagements": plan.get("blocked_engagements", []),
                "skipped": plan.get("skipped", []),
            }, sort_keys=True), file=sys.stderr)
            return 2
        if args.apply:
            result = store.apply_retention(plan["candidates"])
            plan.update({"applied": True, "result": result})
        else:
            plan.update({"applied": False, "dry_run": True, "blocked": blocked})
    except (EvidenceError, OSError, ValueError, KeyError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)[:300]}), file=sys.stderr)
        return 2
    print(json.dumps({"ok": True, **plan}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
