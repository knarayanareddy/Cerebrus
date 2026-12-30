"""Coverage ledger: which in-scope assets were tested, blocked, or skipped."""
from __future__ import annotations

from typing import Any

from .models import (
    COVERAGE_DIRECTIONS,
    COVERAGE_STATES,
    TERMINAL_COVERAGE_STATES,
    utc_now,
)


class CoverageLedger:
    """Persisted coverage entries keyed by engagement, asset, and direction."""

    def __init__(self, store: Any):
        self.store = store

    @staticmethod
    def entry_id(engagement_id: str, asset: str, direction: str, tenant_id: str = "default") -> str:
        return f"{engagement_id}:{tenant_id}:{asset}:{direction}"

    def record(
        self,
        engagement_id: str,
        asset: str,
        direction: str,
        state: str,
        *,
        actor: str,
        note: str = "",
        evidence_refs: list[str] | None = None,
        tenant_id: str = "default",
    ) -> dict:
        """Record a coverage state change, enforcing evidence/note rules."""
        if not isinstance(engagement_id, str) or not engagement_id:
            raise ValueError("ENGAGEMENT_REQUIRED")
        if not isinstance(asset, str) or not asset.strip():
            raise ValueError("ASSET_REQUIRED")
        if direction not in COVERAGE_DIRECTIONS:
            raise ValueError("INVALID_COVERAGE_DIRECTION")
        if state not in COVERAGE_STATES:
            raise ValueError("INVALID_COVERAGE_STATE")
        if not isinstance(actor, str) or not actor:
            raise ValueError("ACTOR_REQUIRED")
        note = note if isinstance(note, str) else str(note)
        refs: list[str] = []
        for ref in evidence_refs or []:
            if not isinstance(ref, str) or not ref:
                raise ValueError("COVERAGE_EVIDENCE_REQUIRED")
            if ref not in refs:
                refs.append(ref)

        if state == "covered":
            if not refs:
                raise ValueError("COVERAGE_EVIDENCE_REQUIRED")
            for ref in refs:
                artifact = self.store.get("evidence", ref)
                if not isinstance(artifact, dict):
                    raise ValueError("COVERAGE_EVIDENCE_REQUIRED")
                if artifact.get("engagement_id") != engagement_id or artifact.get("tenant_id") != tenant_id:
                    raise ValueError("COVERAGE_EVIDENCE_REQUIRED")
        elif state in ("blocked", "skipped"):
            if not note.strip():
                raise ValueError("COVERAGE_NOTE_REQUIRED")

        now = utc_now()
        obj_id = self.entry_id(engagement_id, asset, direction, tenant_id)
        existing = self.store.get("coverage", obj_id)
        history: list[dict] = []
        previous_state: str | None = None
        if isinstance(existing, dict):
            previous_state = existing.get("state")
            history = list(existing.get("history") or [])
        history.append(
            {
                "from": previous_state,
                "to": state,
                "actor": actor,
                "at": now,
                "note": note,
            }
        )
        entry = {
            "engagement_id": engagement_id,
            "tenant_id": tenant_id,
            "asset": asset,
            "direction": direction,
            "state": state,
            "note": note,
            "evidence_refs": refs,
            "actor": actor,
            "updated_at": now,
            "history": history,
        }
        self.store.put("coverage", obj_id, entry, tenant_id=tenant_id, engagement_id=engagement_id)
        return entry

    def entries(self, engagement_id: str, tenant_id: str = "default") -> list[dict]:
        return self.store.list("coverage", engagement_id=engagement_id, tenant_id=tenant_id)

    def summary(self, engagement_id: str, tenant_id: str = "default") -> dict:
        out: dict[str, dict[str, str]] = {}
        for entry in self.entries(engagement_id, tenant_id=tenant_id):
            out.setdefault(entry["asset"], {})[entry["direction"]] = entry["state"]
        return out

    def unaccounted(
        self,
        engagement_id: str,
        expected: dict[str, list[str]],
        tenant_id: str = "default",
    ) -> list[dict]:
        """Return expected (asset, direction) pairs without a terminal state."""
        missing: list[dict] = []
        for asset, directions in (expected or {}).items():
            for direction in directions:
                entry = self.store.get(
                    "coverage", self.entry_id(engagement_id, asset, direction, tenant_id)
                )
                state = entry.get("state") if isinstance(entry, dict) else None
                if state not in TERMINAL_COVERAGE_STATES:
                    missing.append(
                        {
                            "asset": asset,
                            "direction": direction,
                            "state": state or "untested",
                        }
                    )
        return missing


# ---------------------------------------------------------------------------
# Scan accounting: make file caps and truncation visible per run and asset.
# ---------------------------------------------------------------------------

SCAN_ACCOUNTING_COLLECTION = "scan_accounting"


def accounting_id(run_id: str, asset: str) -> str:
    return f"{run_id}:{asset}"


def record_scan_accounting(
    store: Any,
    *,
    engagement_id: str,
    tenant_id: str,
    run_id: str,
    asset: str,
    engine: str,
    counts: dict,
    reasons: list[str] | None = None,
    incomplete: bool = False,
) -> dict:
    """Merge one engine's file/rule coverage counts into the run+asset document.

    Counts are advisory only: they never create findings or approvals.  The
    runner reads them to mark a run incomplete and to fill reports/manifests.
    """
    if not isinstance(engine, str) or not engine:
        raise ValueError("ENGINE_REQUIRED")
    obj_id = accounting_id(run_id, asset)
    existing = store.get(SCAN_ACCOUNTING_COLLECTION, obj_id)
    doc: dict = dict(existing) if isinstance(existing, dict) else {
        "run_id": run_id,
        "engagement_id": engagement_id,
        "tenant_id": tenant_id,
        "asset": asset,
        "engines": {},
        "incomplete": False,
        "reasons": [],
        "created_at": utc_now(),
    }
    entry = dict(counts or {})
    entry["reasons"] = [str(reason) for reason in (reasons or []) if str(reason)]
    entry["incomplete"] = bool(incomplete)
    engines = dict(doc.get("engines") or {})
    engines[engine] = entry
    doc["engines"] = engines
    all_reasons: list[str] = []
    for name in sorted(engines):
        for reason in engines[name].get("reasons") or []:
            if reason not in all_reasons:
                all_reasons.append(reason)
    doc["reasons"] = all_reasons
    doc["incomplete"] = any(bool(item.get("incomplete")) for item in engines.values())
    doc["updated_at"] = utc_now()
    store.put(SCAN_ACCOUNTING_COLLECTION, obj_id, doc, tenant_id=tenant_id, engagement_id=engagement_id)
    return doc


def scan_accounting(
    store: Any,
    engagement_id: str,
    *,
    tenant_id: str = "default",
    run_id: str | None = None,
) -> list[dict]:
    """Return persisted scan-accounting documents for an engagement (optionally one run)."""
    items = store.list(SCAN_ACCOUNTING_COLLECTION, engagement_id=engagement_id, tenant_id=tenant_id)
    if run_id is not None:
        items = [item for item in items if item.get("run_id") == run_id]
    return sorted(items, key=lambda item: str(item.get("asset")))


def truncation_reasons(accounting: list[dict]) -> list[str]:
    """Human-readable, machine-stable incomplete reasons for truncated engines."""
    out: list[str] = []
    for doc in accounting or []:
        if not isinstance(doc, dict) or not doc.get("incomplete"):
            continue
        asset = doc.get("asset")
        engines = doc.get("engines") if isinstance(doc.get("engines"), dict) else {}
        for engine in sorted(engines):
            entry = engines.get(engine) or {}
            if not isinstance(entry, dict) or not entry.get("incomplete"):
                continue
            for reason in entry.get("reasons") or []:
                text = f"truncated coverage ({asset}/{engine}): {reason}"
                if text not in out:
                    out.append(text)
    return out
