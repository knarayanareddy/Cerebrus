"""SARIF baseline suppression for AEGIS.

A baseline may only suppress findings that a human already triaged as
``FALSE_POSITIVE`` or ``ACCEPTED_RISK``.  Matching is always by the trusted
``dedup_key`` (SARIF ``partialFingerprints.aegisDedupKey``), never by title
similarity.  Baselines can be signed with the operator key (HMAC or Ed25519).
"""
from __future__ import annotations

import copy
from typing import Any

from aegis.crypto import SigningKey, coerce_signing_key
from aegis.models import canonical_json, utc_now

BASELINE_SCHEMA_VERSION = "1.0"
BASELINE_STATUSES = ("FALSE_POSITIVE", "ACCEPTED_RISK")


class BaselineError(Exception):
    """Baseline input error with a stable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


def _findings_list(findings_doc: Any) -> tuple[list[dict], str | None]:
    if isinstance(findings_doc, list):
        items = findings_doc
        engagement_id = None
    elif isinstance(findings_doc, dict):
        items = findings_doc.get("findings")
        engagement_id = findings_doc.get("engagement_id")
        if not isinstance(items, list):
            raise BaselineError("INVALID_FINDINGS_DOC", "findings must be a list")
    else:
        raise BaselineError("INVALID_FINDINGS_DOC", "expected a findings.json object or a list")
    out: list[dict] = []
    for item in items:
        if not isinstance(item, dict):
            raise BaselineError("INVALID_FINDINGS_DOC", "each finding must be an object")
        out.append(item)
    return out, engagement_id if isinstance(engagement_id, str) else None


def create_baseline(
    findings_doc: Any,
    *,
    engagement_id: str | None = None,
    strict: bool = False,
    generated_at: str | None = None,
) -> dict:
    """Build a baseline from triaged FALSE_POSITIVE / ACCEPTED_RISK findings.

    Findings in any other status are skipped unless ``strict`` is True.
    Duplicate or missing dedup keys are rejected.
    """
    items, doc_engagement = _findings_list(findings_doc)
    if engagement_id is None:
        engagement_id = doc_engagement
    entries: list[dict] = []
    seen: set[str] = set()
    untriaged: list[str] = []
    for item in items:
        status = str(item.get("status") or "")
        finding_id = str(item.get("finding_id") or "")
        dedup_key = str(item.get("dedup_key") or "")
        if status not in BASELINE_STATUSES:
            untriaged.append(finding_id or "<unknown>")
            continue
        if not dedup_key:
            raise BaselineError("MISSING_DEDUP_KEY", finding_id or "<unknown>")
        if dedup_key in seen:
            raise BaselineError("DUPLICATE_DEDUP_KEY", dedup_key)
        seen.add(dedup_key)
        entries.append(
            {
                "dedup_key": dedup_key,
                "finding_id": finding_id,
                "status": status,
                "reason": str(item.get("reason") or item.get("remediation") or "")[:500],
            }
        )
    if strict and untriaged:
        raise BaselineError("UNTRIAGED_BASELINE_ENTRIES", ", ".join(untriaged[:20]))
    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "engagement_id": engagement_id or "",
        "created_at": generated_at or utc_now(),
        "entries": entries,
    }


def _baseline_body(baseline: dict) -> dict:
    return {key: value for key, value in baseline.items() if key != "signature"}


def sign_baseline(baseline: dict, key: bytes | SigningKey) -> dict:
    """Return a copy of the baseline with an operator signature."""
    signing = coerce_signing_key(key)
    signed = copy.deepcopy(baseline)
    body = _baseline_body(signed)
    signed["signature"] = signing.sign(canonical_json(body).encode("utf-8"))
    return signed


def verify_baseline(baseline: dict, key: bytes | SigningKey) -> bool:
    """Check a baseline signature.  Never raises."""
    try:
        if not isinstance(baseline, dict):
            return False
        signature = baseline.get("signature")
        if not isinstance(signature, str) or not signature:
            return False
        signing = coerce_signing_key(key)
        return bool(signing.verify(canonical_json(_baseline_body(baseline)).encode("utf-8"), signature))
    except Exception:
        return False


def validate_baseline(baseline: Any) -> tuple[dict[str, dict], str]:
    """Validate a baseline document and return its entries by dedup key."""
    if not isinstance(baseline, dict):
        raise BaselineError("INVALID_BASELINE", "baseline must be an object")
    entries = baseline.get("entries")
    if not isinstance(entries, list):
        raise BaselineError("INVALID_BASELINE", "entries must be a list")
    by_key: dict[str, dict] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise BaselineError("INVALID_BASELINE", "entry must be an object")
        dedup_key = entry.get("dedup_key")
        status = entry.get("status")
        if not isinstance(dedup_key, str) or not dedup_key:
            raise BaselineError("MISSING_DEDUP_KEY", "entry has no dedup_key")
        if status not in BASELINE_STATUSES:
            raise BaselineError("UNTRIAGED_BASELINE_ENTRY", f"{dedup_key}: {status!r}")
        if dedup_key in by_key:
            raise BaselineError("DUPLICATE_DEDUP_KEY", dedup_key)
        by_key[dedup_key] = entry
    engagement_id = baseline.get("engagement_id")
    return by_key, engagement_id if isinstance(engagement_id, str) else ""


def baseline_from_sarif(sarif_doc: dict, *, generated_at: str | None = None) -> dict:
    """Convert previously suppressed SARIF results into baseline entries.

    Only results that already carry an external suppression and a trusted
    ``partialFingerprints.aegisDedupKey`` are accepted.
    """
    if not isinstance(sarif_doc, dict):
        raise BaselineError("INVALID_SARIF", "SARIF document must be an object")
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list):
        raise BaselineError("INVALID_SARIF", "runs must be a list")
    entries: list[dict] = []
    seen: set[str] = set()
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            fingerprints = result.get("partialFingerprints")
            dedup_key = fingerprints.get("aegisDedupKey") if isinstance(fingerprints, dict) else None
            if not isinstance(dedup_key, str) or not dedup_key:
                continue
            suppressions = result.get("suppressions")
            suppressed = False
            reason = ""
            if isinstance(suppressions, list):
                for suppression in suppressions:
                    if isinstance(suppression, dict) and suppression.get("kind") == "external":
                        suppressed = True
                        reason = str(suppression.get("justification") or "")[:500]
                        break
            if not suppressed:
                continue
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
            entries.append(
                {
                    "dedup_key": dedup_key,
                    "finding_id": str(props.get("finding_id") or ""),
                    "status": "ACCEPTED_RISK",
                    "reason": reason or "Previously suppressed in SARIF",
                }
            )
    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "engagement_id": "",
        "created_at": generated_at or utc_now(),
        "entries": entries,
    }


def apply_baseline_to_sarif(sarif: dict, baseline: dict) -> tuple[dict, dict]:
    """Mark matching SARIF results with an external suppression.

    Results are kept in the SARIF file with ``suppressions`` so reviewers can
    see what was suppressed.  Matching is by dedup key only.
    """
    by_key, _engagement = validate_baseline(baseline)
    out = copy.deepcopy(sarif)
    suppressed_keys: list[str] = []
    applied: list[dict] = []
    runs = out.get("runs") if isinstance(out, dict) else None
    if not isinstance(runs, list):
        raise BaselineError("INVALID_SARIF", "runs must be a list")
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            fingerprints = result.get("partialFingerprints")
            dedup_key = fingerprints.get("aegisDedupKey") if isinstance(fingerprints, dict) else None
            if not isinstance(dedup_key, str) or dedup_key not in by_key:
                continue
            entry = by_key[dedup_key]
            suppression = {
                "kind": "external",
                "status": "accepted",
                "justification": (
                    f"Baselined: {entry.get('status', '')} (finding {entry.get('finding_id') or 'unknown'})"
                ),
                "baselineEntry": copy.deepcopy(entry),
            }
            existing = result.get("suppressions")
            if not isinstance(existing, list):
                existing = []
            # Avoid duplicate suppression entries for the same baseline key.
            existing = [
                item for item in existing
                if not (
                    isinstance(item, dict)
                    and item.get("kind") == "external"
                    and item.get("baselineEntry", {}).get("dedup_key") == dedup_key
                )
            ]
            existing.append(suppression)
            result["suppressions"] = existing
            if dedup_key not in suppressed_keys:
                suppressed_keys.append(dedup_key)
                applied.append(
                    {
                        "dedup_key": dedup_key,
                        "finding_id": entry.get("finding_id", ""),
                        "status": entry.get("status", ""),
                    }
                )
    summary = {
        "suppressed": len(suppressed_keys),
        "suppressed_dedup_keys": suppressed_keys,
        "suppressed_finding_ids": [item["finding_id"] for item in applied if item.get("finding_id")],
        "applied": applied,
    }
    return out, summary


def finding_dedup_key(finding: Any) -> str:
    if isinstance(finding, dict):
        return str(finding.get("dedup_key") or "")
    return str(getattr(finding, "dedup_key", "") or "")


def split_by_baseline(findings: list[Any], baseline: dict | None) -> tuple[list[Any], list[Any], dict]:
    """Split findings into (kept, suppressed) using only trusted dedup keys."""
    if baseline is None:
        return list(findings), [], {
            "suppressed": 0,
            "suppressed_dedup_keys": [],
            "suppressed_finding_ids": [],
            "applied": [],
        }
    by_key, _engagement = validate_baseline(baseline)
    kept: list[Any] = []
    suppressed: list[Any] = []
    keys: list[str] = []
    ids: list[str] = []
    applied: list[dict] = []
    for finding in findings:
        key = finding_dedup_key(finding)
        if key and key in by_key:
            entry = by_key[key]
            suppressed.append(finding)
            if key not in keys:
                keys.append(key)
                applied.append(
                    {
                        "dedup_key": key,
                        "finding_id": entry.get("finding_id", ""),
                        "status": entry.get("status", ""),
                    }
                )
            fid = finding.get("finding_id") if isinstance(finding, dict) else getattr(finding, "finding_id", "")
            if fid and fid not in ids:
                ids.append(str(fid))
        else:
            kept.append(finding)
    return kept, suppressed, {
        "suppressed": len(suppressed),
        "suppressed_dedup_keys": keys,
        "suppressed_finding_ids": ids,
        "applied": applied,
    }


__all__ = [
    "BASELINE_STATUSES",
    "BaselineError",
    "apply_baseline_to_sarif",
    "baseline_from_sarif",
    "create_baseline",
    "finding_dedup_key",
    "sign_baseline",
    "split_by_baseline",
    "validate_baseline",
    "verify_baseline",
]
