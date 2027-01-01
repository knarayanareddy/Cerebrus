"""Durable goals, facts with evidence lineage, and the optional autonomous engine.

V2-07/V2-08.  Planner state never mints scope, approvals, findings, proof or trust
flags.  Actions run only through the injected ``ActionBroker``.  Facts require an
action id, an intent id and evidence refs that exist in the same tenant and
engagement.  The default engine is deterministic and needs no LLM.
"""
from __future__ import annotations

import copy
from typing import Any, Callable

from aegis.frontier import Frontier, FrontierError
from aegis.models import (
    GOAL_STATUSES,
    FACT_KINDS,
    EvidenceArtifact,
    Fact,
    Goal,
    RunEvent,
    canonical_json,
    new_id,
    sha256_hex,
    utc_now,
)
from aegis.redaction import redact_structure, redact_text
from aegis.store import (
    AuditWriteError,
    append_event_with_audit_gap,
    audit_status as store_audit_status,
)

STATEMENT_CAP = 4000

GOAL_TRANSITIONS: dict[str, set[str]] = {
    "PENDING": {"ACTIVE", "CANCELLED"},
    "ACTIVE": {"BLOCKED", "COMPLETED", "FAILED", "CANCELLED"},
    "BLOCKED": {"ACTIVE", "FAILED", "CANCELLED"},
    "COMPLETED": set(),
    "FAILED": set(),
    "CANCELLED": set(),
}
TERMINAL_GOAL_STATUSES = frozenset({"COMPLETED", "FAILED", "CANCELLED"})


class PlannerError(RuntimeError):
    """Planner failure with a stable code."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = str(code)
        self.message = str(message) if message else self.code
        super().__init__(f"{self.code}: {self.message}")


def _require_text(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PlannerError(code, f"{field} must be a non-empty string")
    return value


def _event(store: Any, *, tenant_id: str, engagement_id: str, event_type: str, payload: dict, actor: str = "aegis-planner") -> str | None:
    """Append a planner event or return a durable audit-gap marker id."""
    try:
        return append_event_with_audit_gap(
            store,
            RunEvent(
                event_id=new_id("evt"),
                engagement_id=engagement_id,
                tenant_id=tenant_id,
                type=event_type,
                occurred_at=utc_now(),
                actor={"kind": "system", "id": actor},
                payload=payload,
            ),
            source="aegis-planner",
        )
    except AuditWriteError as exc:
        raise PlannerError("AUDIT_WRITE_FAILED", str(exc)) from exc


def _mark_goal_audit_gaps(
    store: Any,
    doc: dict,
    gap_ids: list[str],
    *,
    tenant_id: str,
    engagement_id: str,
) -> dict:
    """Persist durable degraded-audit status on a goal document."""
    if not gap_ids:
        return doc
    updated = dict(doc)
    updated["audit_degraded"] = True
    existing = list(updated.get("audit_gap_ids") or [])
    for gap_id in gap_ids:
        if gap_id and gap_id not in existing:
            existing.append(gap_id)
    updated["audit_gap_ids"] = existing
    try:
        store.put(
            "goals",
            str(updated.get("goal_id") or ""),
            updated,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )
    except Exception as exc:
        raise PlannerError(
            "AUDIT_GAP_MARKER_FAILED",
            f"cannot persist degraded audit state: {type(exc).__name__}",
        ) from exc
    return updated


class GoalStore:
    """Durable goal documents with legal transitions and evidence-required completion."""

    def __init__(self, store: Any, *, now_fn: Callable[[], str] | None = None) -> None:
        if store is None or not hasattr(store, "put") or not hasattr(store, "get"):
            raise PlannerError("STORE_REQUIRED", "a document store is required")
        self.store = store
        self.now_fn = now_fn

    def _now(self) -> str:
        return self.now_fn() if self.now_fn is not None else utc_now()

    def create(
        self,
        *,
        title: str,
        tenant_id: str,
        engagement_id: str,
        run_id: str = "",
        description: str = "",
        created_by: str = "system",
        goal_id: str | None = None,
        activate: bool = False,
    ) -> dict:
        _require_text(title, "TITLE_REQUIRED", "title")
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        _require_text(engagement_id, "ENGAGEMENT_REQUIRED", "engagement_id")
        if goal_id is None:
            goal_id = new_id("goal")
        if self.store.get("goals", goal_id) is not None:
            raise PlannerError("GOAL_EXISTS", f"goal already exists: {goal_id}")
        now = self._now()
        goal = Goal(
            goal_id=goal_id,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            run_id=run_id,
            title=title,
            description=description,
            status="ACTIVE" if activate else "PENDING",
            created_by=created_by,
            created_at=now,
            updated_at=now,
        )
        doc = goal.to_dict()
        self.store.put("goals", goal_id, doc, tenant_id=tenant_id, engagement_id=engagement_id)
        try:
            gap_id = _event(self.store, tenant_id=tenant_id, engagement_id=engagement_id, event_type="goal.created",
                            payload={"goal_id": goal_id, "run_id": run_id, "status": doc["status"], "title": title})
        except PlannerError as exc:
            if exc.code != "AUDIT_WRITE_FAILED":
                raise
            self._rollback_goal(goal_id, previous=None, expected_mutated=doc)
            raise
        if gap_id is not None:
            doc = _mark_goal_audit_gaps(
                self.store, doc, [gap_id], tenant_id=tenant_id, engagement_id=engagement_id
            )
        return doc

    def _rollback_goal(
        self,
        goal_id: str,
        *,
        previous: dict | None,
        expected_mutated: dict,
    ) -> None:
        """Undo a goal mutation only when the store still holds our exact write.

        Uses the store's atomic read-modify-write when replacing an existing
        document so a concurrent writer's newer state is never overwritten.  For
        a failed create, deletion is guarded by an equality check; if the state
        changed concurrently, rollback fails with ``AUDIT_ROLLBACK_CONFLICT`` and
        leaves the newer document intact.
        """
        tenant_id = str(expected_mutated.get("tenant_id") or "")
        engagement_id = str(expected_mutated.get("engagement_id") or "")
        try:
            if previous is None:
                delete = getattr(self.store, "delete", None)
                if not callable(delete):
                    raise PlannerError(
                        "AUDIT_ROLLBACK_FAILED", "store cannot delete goals"
                    )
                lock = getattr(self.store, "_lock", None)
                if lock is not None and hasattr(lock, "__enter__"):
                    with lock:
                        current = self.store.get("goals", goal_id)
                        if current is None:
                            return
                        if current != expected_mutated:
                            raise PlannerError(
                                "AUDIT_ROLLBACK_CONFLICT",
                                "goal changed concurrently; newer state preserved",
                            )
                        delete("goals", goal_id)
                else:
                    current = self.store.get("goals", goal_id)
                    if current is None:
                        return
                    if current != expected_mutated:
                        raise PlannerError(
                            "AUDIT_ROLLBACK_CONFLICT",
                            "goal changed concurrently; newer state preserved",
                        )
                    delete("goals", goal_id)
                return

            atomic = getattr(self.store, "atomic_change", None)
            if callable(atomic):
                conflict: list[bool] = [False]

                def choose(docs: list[dict]) -> tuple[str, dict, str, str] | None:
                    current = next(
                        (d for d in docs if isinstance(d, dict) and d.get("goal_id") == goal_id),
                        None,
                    )
                    if current is None or current != expected_mutated:
                        conflict[0] = True
                        return None
                    return (goal_id, copy.deepcopy(previous), tenant_id, engagement_id)

                restored = atomic("goals", choose)
                if conflict[0] or restored is None:
                    raise PlannerError(
                        "AUDIT_ROLLBACK_CONFLICT",
                        "goal changed concurrently; newer state preserved",
                    )
                return

            current = self.store.get("goals", goal_id)
            if current is None or current != expected_mutated:
                raise PlannerError(
                    "AUDIT_ROLLBACK_CONFLICT",
                    "goal changed concurrently; newer state preserved",
                )
            self.store.put(
                "goals", goal_id, copy.deepcopy(previous),
                tenant_id=tenant_id, engagement_id=engagement_id,
            )
        except PlannerError:
            raise
        except Exception as exc:
            raise PlannerError(
                "AUDIT_ROLLBACK_FAILED",
                f"cannot roll back unaudited goal state: {type(exc).__name__}",
            ) from exc

    def get(self, goal_id: str, *, tenant_id: str, engagement_id: str | None = None) -> dict | None:
        if not isinstance(goal_id, str) or not goal_id:
            return None
        doc = self.store.get("goals", goal_id)
        if not isinstance(doc, dict):
            return None
        if doc.get("tenant_id") != tenant_id:
            return None
        if engagement_id is not None and doc.get("engagement_id") != engagement_id:
            return None
        return doc

    def list(self, *, tenant_id: str, engagement_id: str | None = None, run_id: str | None = None) -> list[dict]:
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        docs = self.store.list("goals", tenant_id=tenant_id, engagement_id=engagement_id)
        out = [
            doc for doc in docs
            if isinstance(doc, dict) and doc.get("tenant_id") == tenant_id
            and (engagement_id is None or doc.get("engagement_id") == engagement_id)
            and (run_id is None or doc.get("run_id") == run_id)
        ]
        return sorted(out, key=lambda d: (str(d.get("created_at", "")), str(d.get("goal_id", ""))))

    def _linked_evidence(self, goal_id: str, tenant_id: str, engagement_id: str) -> set[str]:
        linked: set[str] = set()
        facts = self.store.list("facts", tenant_id=tenant_id, engagement_id=engagement_id)
        for fact in facts:
            if not isinstance(fact, dict):
                continue
            if fact.get("tenant_id") != tenant_id or fact.get("engagement_id") != engagement_id:
                continue
            if fact.get("goal_id") != goal_id:
                continue
            for ref in fact.get("evidence_refs") or []:
                if isinstance(ref, str) and ref:
                    linked.add(ref)
        return linked

    def transition(
        self,
        goal_id: str,
        to_status: str,
        *,
        tenant_id: str,
        engagement_id: str,
        evidence_refs: list[str] | None = None,
        reason: str = "",
        actor: str = "system",
    ) -> dict:
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        _require_text(engagement_id, "ENGAGEMENT_REQUIRED", "engagement_id")
        if to_status not in GOAL_STATUSES:
            raise PlannerError("INVALID_GOAL_STATUS", f"unknown goal status: {to_status}")
        doc = self.get(goal_id, tenant_id=tenant_id, engagement_id=engagement_id)
        if doc is None:
            raise PlannerError("GOAL_NOT_FOUND", f"goal not found in scope: {goal_id}")
        current = str(doc.get("status", "PENDING"))
        if to_status == current:
            return doc
        if to_status not in GOAL_TRANSITIONS.get(current, set()):
            raise PlannerError("ILLEGAL_GOAL_TRANSITION", f"{current} -> {to_status}")
        # Snapshot the complete pre-transition document before any mutation
        # (including evidence_refs) so a total audit failure restores it exactly.
        previous_doc = copy.deepcopy(doc)
        if to_status == "COMPLETED":
            linked = self._linked_evidence(goal_id, tenant_id, engagement_id)
            refs = [str(ref) for ref in (evidence_refs or []) if isinstance(ref, str) and ref]
            if not refs:
                # Fall back to all evidence linked to facts of this goal.
                refs = sorted(linked)
            if not refs or not linked or not set(refs).issubset(linked):
                raise PlannerError("GOAL_EVIDENCE_REQUIRED", "goal completion requires evidence linked to facts")
            doc = copy.deepcopy(doc)
            doc["evidence_refs"] = sorted(set(refs))
        else:
            doc = copy.deepcopy(doc)
        doc["status"] = to_status
        doc["status_reason"] = str(reason or "")
        doc["updated_at"] = self._now()
        self.store.put("goals", goal_id, doc, tenant_id=tenant_id, engagement_id=engagement_id)

        # Exactly one event per transition.  Terminal transitions use their
        # terminal event name instead of emitting goal.updated plus a second
        # event, so a partial multi-event failure can never contradict state.
        if to_status == "COMPLETED":
            event_type = "goal.completed"
            event_payload: dict[str, Any] = {
                "goal_id": goal_id, "from": current, "to": to_status,
                "reason": reason, "actor": actor,
                "evidence_refs": list(doc.get("evidence_refs") or []),
            }
        elif to_status == "FAILED":
            event_type = "goal.failed"
            event_payload = {
                "goal_id": goal_id, "from": current, "to": to_status,
                "reason": reason, "actor": actor,
            }
        else:
            event_type = "goal.updated"
            event_payload = {
                "goal_id": goal_id, "from": current, "to": to_status,
                "reason": reason, "actor": actor,
            }
        gap_ids: list[str] = []
        try:
            gap_id = _event(
                self.store,
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                event_type=event_type,
                payload=event_payload,
            )
        except PlannerError as exc:
            if exc.code != "AUDIT_WRITE_FAILED":
                raise
            # No event committed: conditionally roll back only our exact write.
            self._rollback_goal(goal_id, previous=previous_doc, expected_mutated=doc)
            raise
        if gap_id is not None:
            gap_ids.append(gap_id)
        if gap_ids:
            doc = _mark_goal_audit_gaps(
                self.store, doc, gap_ids, tenant_id=tenant_id, engagement_id=engagement_id
            )
        return doc


def _mark_fact_audit_gaps(
    store: Any,
    doc: dict,
    gap_ids: list[str],
    *,
    tenant_id: str,
    engagement_id: str,
) -> dict:
    """Attach durable degraded-audit status to a newly recorded fact."""
    if not gap_ids:
        return doc
    updated = dict(doc)
    updated["audit_degraded"] = True
    existing = list(updated.get("audit_gap_ids") or [])
    for gap_id in gap_ids:
        if gap_id and gap_id not in existing:
            existing.append(gap_id)
    updated["audit_gap_ids"] = existing
    try:
        store.put(
            "facts",
            str(updated.get("fact_id") or ""),
            updated,
            tenant_id=tenant_id,
            engagement_id=engagement_id,
        )
    except Exception as exc:
        raise PlannerError(
            "AUDIT_GAP_MARKER_FAILED",
            f"cannot persist degraded audit fact state: {type(exc).__name__}",
        ) from exc
    return updated


class FactStore:
    """Immutable fact documents with mandatory action/evidence lineage."""

    def __init__(self, store: Any, *, evidence_store: Any = None, now_fn: Callable[[], str] | None = None) -> None:
        if store is None or not hasattr(store, "put") or not hasattr(store, "get"):
            raise PlannerError("STORE_REQUIRED", "a document store is required")
        self.store = store
        self.evidence_store = evidence_store
        self.now_fn = now_fn

    def _now(self) -> str:
        return self.now_fn() if self.now_fn is not None else utc_now()

    def _validate_evidence(self, ref: str, *, tenant_id: str, engagement_id: str) -> dict:
        doc = self.store.get("evidence", ref)
        if not isinstance(doc, dict):
            raise PlannerError("EVIDENCE_NOT_FOUND", f"evidence does not exist in store: {ref}")
        if doc.get("tenant_id") != tenant_id or doc.get("engagement_id") != engagement_id:
            raise PlannerError("EVIDENCE_SCOPE_MISMATCH", f"evidence belongs to another scope: {ref}")
        if self.evidence_store is not None and hasattr(self.evidence_store, "verify"):
            try:
                artifact = EvidenceArtifact.from_dict(doc)
            except Exception:
                raise PlannerError("EVIDENCE_INVALID", f"evidence record is malformed: {ref}") from None
            try:
                valid = bool(self.evidence_store.verify(artifact))
            except Exception:
                valid = False
            if not valid:
                raise PlannerError("EVIDENCE_INVALID", f"evidence failed integrity verification: {ref}")
        return doc

    def record(self, fact: Fact | dict) -> dict:
        if isinstance(fact, Fact):
            raw = fact.to_dict()
        elif isinstance(fact, dict):
            raw = dict(fact)
        else:
            raise PlannerError("INVALID_FACT", "fact must be a Fact or dict")
        tenant_id = _require_text(raw.get("tenant_id"), "TENANT_REQUIRED", "tenant_id")
        engagement_id = _require_text(raw.get("engagement_id"), "ENGAGEMENT_REQUIRED", "engagement_id")
        goal_id = _require_text(raw.get("goal_id"), "GOAL_REQUIRED", "goal_id")
        intent_id = _require_text(raw.get("intent_id"), "INTENT_REQUIRED", "intent_id")
        action_id = _require_text(raw.get("action_id"), "ACTION_REQUIRED", "action_id")
        kind = raw.get("kind") or "observation"
        if kind not in FACT_KINDS:
            raise PlannerError("INVALID_FACT_KIND", f"unknown fact kind: {kind}")
        statement = raw.get("statement")
        if not isinstance(statement, str) or not statement.strip():
            raise PlannerError("STATEMENT_REQUIRED", "fact statement must be non-empty text")
        redacted_statement, _changed = redact_text(statement.strip())
        redacted_statement = redacted_statement[:STATEMENT_CAP]
        evidence_refs_raw = raw.get("evidence_refs")
        if not isinstance(evidence_refs_raw, (list, tuple)) or not evidence_refs_raw:
            raise PlannerError("FACT_EVIDENCE_REQUIRED", "fact requires at least one evidence ref")
        evidence_refs: list[str] = []
        for ref in evidence_refs_raw:
            if not isinstance(ref, str) or not ref.strip():
                raise PlannerError("FACT_EVIDENCE_REQUIRED", "evidence refs must be non-empty strings")
            if ref not in evidence_refs:
                evidence_refs.append(ref)
        evidence_docs = {ref: self._validate_evidence(ref, tenant_id=tenant_id, engagement_id=engagement_id) for ref in evidence_refs}
        goal_doc = self.store.get("goals", goal_id)
        if not isinstance(goal_doc, dict) or goal_doc.get("tenant_id") != tenant_id or goal_doc.get("engagement_id") != engagement_id:
            raise PlannerError("GOAL_NOT_FOUND", f"goal not found in scope: {goal_id}")
        intent_doc = self.store.get("intents", intent_id)
        if not isinstance(intent_doc, dict) or intent_doc.get("tenant_id") != tenant_id or intent_doc.get("engagement_id") != engagement_id:
            raise PlannerError("INTENT_NOT_FOUND", f"intent not found in scope: {intent_id}")
        if intent_doc.get("goal_id") and intent_doc.get("goal_id") != goal_id:
            raise PlannerError("INTENT_GOAL_MISMATCH", f"intent does not belong to goal: {intent_id}")
        action_doc = self.store.get("actions", action_id)
        if isinstance(action_doc, dict):
            if action_doc.get("tenant_id") != tenant_id or action_doc.get("engagement_id") != engagement_id:
                raise PlannerError("ACTION_SCOPE_MISMATCH", f"action belongs to another scope: {action_id}")
            action_tool = action_doc.get("tool")
            intent_tool = intent_doc.get("tool")
            if action_tool and intent_tool and action_tool != intent_tool:
                raise PlannerError("ACTION_TOOL_MISMATCH", f"action tool does not match intent: {action_id}")
        fact_id = raw.get("fact_id") or new_id("fact")
        if not isinstance(fact_id, str) or not fact_id:
            raise PlannerError("INVALID_FACT_ID", "fact_id must be a non-empty string")
        now = self._now()
        provenance = redact_structure(dict(raw.get("provenance") or {}))
        if not isinstance(provenance, dict):
            provenance = {}
        provenance.update({"action_id": action_id, "intent_id": intent_id, "goal_id": goal_id})
        data = redact_structure(dict(raw.get("data") or {}))
        if not isinstance(data, dict):
            data = {}
        doc = {
            "fact_id": fact_id,
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "goal_id": goal_id,
            "intent_id": intent_id,
            "action_id": action_id,
            "kind": kind,
            "statement": redacted_statement,
            "asset": str(raw.get("asset") or ""),
            "data": data,
            "evidence_refs": list(evidence_refs),
            "provenance": provenance,
            "created_at": now,
            "schema_version": "1.0",
        }
        existing = self.store.get("facts", fact_id)
        if isinstance(existing, dict):
            # Idempotent replay for an identical fact (restart safety); never mutate.
            same = (
                existing.get("tenant_id") == tenant_id
                and existing.get("engagement_id") == engagement_id
                and existing.get("goal_id") == goal_id
                and existing.get("intent_id") == intent_id
                and existing.get("action_id") == action_id
                and existing.get("kind") == kind
                and existing.get("statement") == redacted_statement
                and list(existing.get("evidence_refs") or []) == evidence_refs
            )
            if same:
                return existing
            raise PlannerError("FACT_IMMUTABLE", f"fact already exists with different content: {fact_id}")
        written_links: list[str] = []
        try:
            self.store.put("facts", fact_id, doc, tenant_id=tenant_id, engagement_id=engagement_id)
            for ref in evidence_refs:
                ev = evidence_docs[ref]
                link_id = f"{fact_id}:{ref}"
                link = {
                    "fact_id": fact_id,
                    "evidence_id": ref,
                    "action_id": action_id,
                    "tenant_id": tenant_id,
                    "engagement_id": engagement_id,
                    "sha256": str(ev.get("sha256") or ""),
                    "created_at": now,
                }
                self.store.put("evidence_links", link_id, link,
                               tenant_id=tenant_id, engagement_id=engagement_id)
                written_links.append(link_id)
        except Exception as exc:
            # Compensate so a failed link write never leaves an orphan fact.
            delete = getattr(self.store, "delete", None)
            if callable(delete):
                for link_id in written_links:
                    try:
                        delete("evidence_links", link_id)
                    except Exception:
                        pass
                try:
                    delete("facts", fact_id)
                except Exception:
                    pass
            raise PlannerError("FACT_WRITE_FAILED", f"fact write failed: {type(exc).__name__}") from exc
        try:
            gap_id = _event(self.store, tenant_id=tenant_id, engagement_id=engagement_id, event_type="fact.recorded",
                            payload={"fact_id": fact_id, "goal_id": goal_id, "intent_id": intent_id,
                                     "action_id": action_id, "kind": kind, "evidence_refs": evidence_refs},
                            actor="aegis-facts")
        except PlannerError as exc:
            if exc.code != "AUDIT_WRITE_FAILED":
                raise
            delete = getattr(self.store, "delete", None)
            if callable(delete):
                for link_id in written_links:
                    try:
                        delete("evidence_links", link_id)
                    except Exception:
                        pass
                try:
                    delete("facts", fact_id)
                except Exception:
                    pass
            raise
        if gap_id is not None:
            doc = _mark_fact_audit_gaps(
                self.store, doc, [gap_id], tenant_id=tenant_id, engagement_id=engagement_id
            )
        return doc

    def get(self, fact_id: str, *, tenant_id: str, engagement_id: str | None = None) -> dict | None:
        if not isinstance(fact_id, str) or not fact_id:
            return None
        doc = self.store.get("facts", fact_id)
        if not isinstance(doc, dict) or doc.get("tenant_id") != tenant_id:
            return None
        if engagement_id is not None and doc.get("engagement_id") != engagement_id:
            return None
        return doc

    def list(self, *, tenant_id: str, engagement_id: str, goal_id: str | None = None) -> list[dict]:
        docs = self.store.list("facts", tenant_id=tenant_id, engagement_id=engagement_id)
        out = [
            doc for doc in docs
            if isinstance(doc, dict) and doc.get("tenant_id") == tenant_id
            and doc.get("engagement_id") == engagement_id
            and (goal_id is None or doc.get("goal_id") == goal_id)
        ]
        return sorted(out, key=lambda d: (str(d.get("created_at", "")), str(d.get("fact_id", ""))))

    def trace(self, goal_id: str, *, tenant_id: str, engagement_id: str) -> dict:
        _require_text(tenant_id, "TENANT_REQUIRED", "tenant_id")
        _require_text(engagement_id, "ENGAGEMENT_REQUIRED", "engagement_id")
        goal = self.store.get("goals", goal_id)
        if not isinstance(goal, dict) or goal.get("tenant_id") != tenant_id or goal.get("engagement_id") != engagement_id:
            raise PlannerError("GOAL_NOT_FOUND", f"goal not found in scope: {goal_id}")
        intents = [
            doc for doc in self.store.list("intents", tenant_id=tenant_id, engagement_id=engagement_id)
            if isinstance(doc, dict) and doc.get("goal_id") == goal_id
            and doc.get("tenant_id") == tenant_id and doc.get("engagement_id") == engagement_id
        ]
        intents.sort(key=lambda d: (str(d.get("created_at", "")), str(d.get("intent_id", ""))))
        facts = self.list(tenant_id=tenant_id, engagement_id=engagement_id, goal_id=goal_id)
        links_by_fact: dict[str, list[dict]] = {}
        for link in self.store.list("evidence_links", tenant_id=tenant_id, engagement_id=engagement_id):
            if not isinstance(link, dict):
                continue
            if link.get("tenant_id") != tenant_id or link.get("engagement_id") != engagement_id:
                continue
            links_by_fact.setdefault(str(link.get("fact_id", "")), []).append(link)
        facts_by_intent: dict[str, list[str]] = {}
        for fact in facts:
            facts_by_intent.setdefault(str(fact.get("intent_id", "")), []).append(str(fact.get("fact_id", "")))
        tree_intents = []
        for intent in intents:
            intent_id = str(intent.get("intent_id", ""))
            tree_intents.append({
                "intent_id": intent_id,
                "kind": intent.get("kind", ""),
                "status": intent.get("status", ""),
                "depends_on": list(intent.get("depends_on") or []),
                "facts": [
                    {
                        "fact_id": fid,
                        "evidence_links": links_by_fact.get(fid, []),
                    }
                    for fid in facts_by_intent.get(intent_id, [])
                ],
            })
        evidence_ids: set[str] = set()
        for fact in facts:
            evidence_ids.update(str(r) for r in fact.get("evidence_refs") or [])
        return {
            "goal": goal,
            "intents": intents,
            "facts": facts,
            "evidence_links": links_by_fact,
            "evidence_ids": sorted(evidence_ids),
            "tree": {"goal": {"goal_id": goal_id, "status": goal.get("status")}, "intents": tree_intents},
        }


DEFAULT_ROLES = ("recon", "code_audit", "web_test", "verify")
DEFAULT_TOOLS = {
    "recon": "source.list",
    "code_audit": "code.scan",
    "web_test": "http.observe",
    "verify": "code.scan",
}


class AutonomousEngine:
    """Deterministic event-driven planner with concurrent workers behind ActionBroker.

    ``handlers`` maps an intent kind to an object with ``run(ctx)`` (for example a
    built-in agent) or a callable ``(ctx, intent) -> result dict``.  All action
    execution still goes through the injected broker via those agents/contexts.
    """

    def __init__(
        self,
        *,
        store: Any,
        broker: Any,
        findings: Any,
        coverage: Any,
        evidence_store: Any,
        supervisor: Any,
        roe: Any,
        run_id: str,
        tenant_id: str,
        engagement_id: str,
        handlers: dict[str, Any],
        source_asset: str | None = None,
        target_url: str | None = None,
        worker_id: str = "worker-1",
        lease_seconds: float = 60.0,
        max_attempts: int = 3,
        now_fn: Callable[[], Any] | None = None,
        planner_fn: Callable[[dict, "AutonomousEngine"], list[dict]] | None = None,
        objective_for: Callable[[dict], str] | None = None,
        on_intent_start: Callable[[dict], None] | None = None,
        on_intent_done: Callable[[dict, bool, str], None] | None = None,
        lease_check: Callable[[], None] | None = None,
        max_steps: int = 200,
        goal_title: str | None = None,
    ) -> None:
        self.store = store
        self.broker = broker
        self.findings = findings
        self.coverage = coverage
        self.evidence_store = evidence_store
        self.supervisor = supervisor
        self.roe = roe
        self.run_id = run_id
        self.tenant_id = tenant_id
        self.engagement_id = engagement_id
        self.handlers = dict(handlers or {})
        self.source_asset = source_asset
        self.target_url = target_url
        self.worker_id = worker_id
        self.now_fn = now_fn
        self.planner_fn = planner_fn
        self.objective_for = objective_for
        self.on_intent_start = on_intent_start
        self.on_intent_done = on_intent_done
        self.lease_check = lease_check
        self.max_steps = int(max_steps)
        self.goal_title = goal_title or "Authorized assessment goal"
        self.goals = GoalStore(store, now_fn=lambda: self._iso_now())
        self.facts = FactStore(store, evidence_store=evidence_store, now_fn=lambda: self._iso_now())
        self.frontier = Frontier(store, now_fn=now_fn, lease_seconds=lease_seconds, max_attempts=max_attempts)

    def _iso_now(self) -> str:
        if self.now_fn is not None:
            value = self.now_fn()
            if isinstance(value, str):
                return value
        return utc_now()

    # -- planning ------------------------------------------------------------

    def default_plan(self) -> list[dict]:
        """Deterministic intent specs derived only from the declared inputs."""
        specs: list[dict] = []
        deps: list[str] = []
        if self.source_asset:
            specs.append({
                "kind": "recon", "tool": "source.list",
                "description": f"List and read source asset {self.source_asset}",
                "parameters": {"asset": self.source_asset}, "depends_on": [],
            })
        if self.source_asset:
            specs.append({
                "kind": "code_audit", "tool": "code.scan",
                "description": f"Run deterministic static rules on {self.source_asset}",
                "parameters": {"asset": self.source_asset},
                "depends_on": ["recon"] if self.source_asset else [],
            })
        if self.target_url:
            specs.append({
                "kind": "web_test", "tool": "http.observe",
                "description": f"Analyze passive HTTP response for {self.target_url}",
                "parameters": {"url": self.target_url},
                "depends_on": ["recon"] if self.source_asset else [],
            })
        deps = [spec["kind"] for spec in specs]
        if deps:
            specs.append({
                "kind": "verify", "tool": "code.scan",
                "description": "Independently verify DRAFT findings",
                "parameters": {}, "depends_on": list(deps),
            })
        return specs

    def prepare(self) -> dict:
        existing_goals = self.goals.list(
            tenant_id=self.tenant_id, engagement_id=self.engagement_id, run_id=self.run_id
        )
        if existing_goals:
            goal = existing_goals[-1]
        else:
            goal = self.goals.create(
                title=self.goal_title,
                description=f"Autonomous assessment for run {self.run_id}",
                tenant_id=self.tenant_id,
                engagement_id=self.engagement_id,
                run_id=self.run_id,
                created_by="aegis-planner",
            )
        existing_intents = self.frontier._list(self.tenant_id, self.engagement_id, goal_id=goal["goal_id"])
        if not existing_intents:
            specs = self.default_plan()
            if not specs:
                raise PlannerError("NOTHING_TO_PLAN", "no source asset or target URL supplied")
            # Create in two passes so dependency intent ids exist before adding edges.
            kind_ids: dict[str, str] = {}
            for spec in specs:
                dep_ids = [kind_ids[d] for d in spec.get("depends_on", []) if d in kind_ids]
                doc = self.frontier.add_intent(
                    goal_id=goal["goal_id"],
                    tenant_id=self.tenant_id,
                    engagement_id=self.engagement_id,
                    kind=spec["kind"],
                    tool=spec.get("tool", ""),
                    description=spec.get("description", ""),
                    parameters=dict(spec.get("parameters") or {}),
                    depends_on=dep_ids,
                    priority=int(spec.get("priority", 0) or 0),
                    objective_id=(self.objective_for(spec) if self.objective_for else ""),
                )
                kind_ids[spec["kind"]] = doc["intent_id"]
        return goal

    def _wake_planner(self, fact: dict) -> None:
        """Let the planner react to a new fact.  Default: endpoint facts add a follow-up."""
        goal_id = str(fact.get("goal_id", ""))
        if self.planner_fn is not None:
            try:
                specs = self.planner_fn(fact, self) or []
            except Exception:
                return
            for spec in specs:
                if not isinstance(spec, dict) or not spec.get("kind"):
                    continue
                self._add_planned_intent(goal_id, spec, fact)
            return
        if fact.get("kind") == "endpoint":
            self._add_planned_intent(
                goal_id,
                {
                    "kind": "followup",
                    "tool": "code.scan",
                    "description": f"Follow up endpoint fact {fact.get('fact_id')}",
                    "parameters": {"fact_id": fact.get("fact_id"), "evidence_refs": list(fact.get("evidence_refs") or []),
                                   "action_id": fact.get("action_id")},
                    "depends_on": [fact.get("intent_id")],
                    "intent_id": f"int_followup_{fact.get('fact_id')}",
                },
                fact,
            )

    def _add_planned_intent(self, goal_id: str, spec: dict, fact: dict) -> str | None:
        intent_id = spec.get("intent_id")
        if intent_id and self.store.get("intents", intent_id) is not None:
            return intent_id
        if not intent_id:
            intent_id = "int_" + sha256_hex(
                canonical_json([goal_id, spec.get("kind"), spec.get("description", ""), fact.get("fact_id")])
            )[:20]
            if self.store.get("intents", intent_id) is not None:
                return intent_id
        deps = [str(d) for d in (spec.get("depends_on") or []) if d]
        try:
            doc = self.frontier.add_intent(
                goal_id=goal_id,
                tenant_id=self.tenant_id,
                engagement_id=self.engagement_id,
                kind=str(spec["kind"]),
                tool=str(spec.get("tool") or ""),
                description=str(spec.get("description") or ""),
                parameters=dict(spec.get("parameters") or {}),
                depends_on=deps,
                priority=int(spec.get("priority", 0) or 0),
                intent_id=str(intent_id),
                objective_id=(self.objective_for(spec) if self.objective_for else ""),
            )
            gap_id = _event(self.store, tenant_id=self.tenant_id, engagement_id=self.engagement_id,
                            event_type="frontier.updated",
                            payload={"goal_id": goal_id, "added_intent": doc["intent_id"], "woken_by_fact": fact.get("fact_id")})
            if gap_id is not None:
                goal_doc = self.store.get("goals", goal_id)
                if isinstance(goal_doc, dict):
                    _mark_goal_audit_gaps(
                        self.store, goal_doc, [gap_id],
                        tenant_id=self.tenant_id, engagement_id=self.engagement_id,
                    )
            return doc["intent_id"]
        except FrontierError as exc:
            if str(exc.code).startswith("AUDIT_"):
                raise PlannerError(exc.code, exc.message) from exc
            return None

    # -- execution -----------------------------------------------------------

    def _default_followup(self, intent: dict) -> dict:
        """Deterministic handler for planner wake-up intents: record a cited note fact."""
        gate_fact = self.store.get("facts", f"fact_followup_{intent['intent_id']}")
        params = intent.get("parameters") or {}
        refs = [str(r) for r in (params.get("evidence_refs") or []) if r]
        action_id = str(params.get("action_id") or "")
        if not refs or not action_id:
            return {"actions": [], "terminated": False}
        worker = str(intent.get("worker_id", self.worker_id))
        doc = {
            "fact_id": f"fact_followup_{intent['intent_id']}",
            "tenant_id": self.tenant_id,
            "engagement_id": self.engagement_id,
            "goal_id": intent.get("goal_id", ""),
            "intent_id": intent["intent_id"],
            "action_id": action_id,
            "kind": "note",
            "statement": f"Planner follow-up recorded for {params.get('fact_id', 'fact')}",
            "evidence_refs": refs,
            "provenance": {"followup_for": params.get("fact_id"), "actor": worker, "worker": worker},
        }
        if gate_fact is None:
            self.facts.record(doc)
        return {
            "actions": [],
            "facts": [doc["fact_id"]],
            "terminated": False,
        }

    def _record_action_facts(self, intent: dict, result: dict) -> list[str]:
        facts_recorded: list[str] = []
        actions = result.get("actions") if isinstance(result, dict) else None
        if not isinstance(actions, list):
            return facts_recorded
        for entry in actions:
            if not isinstance(entry, dict):
                continue
            if entry.get("status") != "executed":
                continue
            action_id = str(entry.get("action_id") or "")
            evidence_id = str(entry.get("evidence_id") or "")
            tool = str(entry.get("tool") or intent.get("tool") or "") or "unknown"
            if not action_id or not evidence_id:
                continue
            worker = str(intent.get("worker_id", self.worker_id))
            fact_id = "fact_" + sha256_hex(f"{intent['intent_id']}:{action_id}:{evidence_id}")[:24]
            asset = str(intent.get("parameters", {}).get("asset") or self.source_asset or self.target_url or "")
            fact_doc = {
                "fact_id": fact_id,
                "tenant_id": self.tenant_id,
                "engagement_id": self.engagement_id,
                "goal_id": intent.get("goal_id", ""),
                "intent_id": intent["intent_id"],
                "action_id": action_id,
                "kind": "observation",
                "statement": f"{tool} executed for intent {intent.get('kind', '')}",
                "asset": asset,
                "data": {
                    "tool": tool,
                    "intent_kind": intent.get("kind", ""),
                    "action_id": action_id,
                    "evidence_id": evidence_id,
                },
                "evidence_refs": [evidence_id],
                "provenance": {
                    "action_id": action_id,
                    "intent_id": intent["intent_id"],
                    "actor": worker,
                    "worker": worker,
                    "tool": tool,
                },
            }
            recorded = self.facts.record(fact_doc)
            facts_recorded.append(recorded["fact_id"])
            self._wake_planner(recorded)
        return facts_recorded

    def _handler_result(self, intent: dict, handler: Any, ctx: Any) -> dict:
        if handler is None:
            if intent.get("kind") == "followup":
                return self._default_followup(intent)
            raise PlannerError("NO_HANDLER", f"no handler for intent kind: {intent.get('kind')}")
        if hasattr(handler, "run") and callable(handler.run):
            result = handler.run(ctx)
        elif callable(handler):
            try:
                result = handler(ctx, intent)
            except TypeError:
                result = handler(ctx)
        else:
            raise PlannerError("NO_HANDLER", f"handler is not callable for kind: {intent.get('kind')}")
        return result if isinstance(result, dict) else {"actions": [], "terminated": False}

    def _block(self, goal: dict, reason: str) -> dict:
        goal_id = goal["goal_id"]
        try:
            current = self.goals.get(goal_id, tenant_id=self.tenant_id, engagement_id=self.engagement_id) or goal
            status = current.get("status")
            if status == "PENDING":
                self.goals.transition(goal_id, "ACTIVE", tenant_id=self.tenant_id, engagement_id=self.engagement_id)
            if status in ("PENDING", "ACTIVE", "BLOCKED"):
                if reason in ("GOAL_EVIDENCE_REQUIRED",):
                    self.goals.transition(goal_id, "FAILED", tenant_id=self.tenant_id, engagement_id=self.engagement_id, reason=reason)
                else:
                    self.goals.transition(goal_id, "BLOCKED", tenant_id=self.tenant_id, engagement_id=self.engagement_id, reason=reason)
        except PlannerError:
            pass
        return self.goals.get(goal_id, tenant_id=self.tenant_id, engagement_id=self.engagement_id) or goal

    def run(self) -> dict:
        goal = self.prepare()
        incomplete: list[str] = []
        blocked = False
        if goal.get("status") in TERMINAL_GOAL_STATUSES:
            return self._summary(goal, incomplete, blocked, [])
        if goal.get("status") == "PENDING":
            goal = self.goals.transition(goal["goal_id"], "ACTIVE", tenant_id=self.tenant_id,
                                         engagement_id=self.engagement_id, reason="engine started")
        steps = 0
        while steps < self.max_steps:
            steps += 1
            if self.lease_check is not None:
                self.lease_check()
            if self.supervisor is not None:
                decision = self.supervisor.check_limits()
                if not decision.terminate:
                    decision = self.supervisor.check_stall()
                if decision.terminate:
                    reason = decision.reason or "SUPERVISOR_TERMINATED"
                    incomplete.append(f"planner blocked: {reason}")
                    blocked = True
                    goal = self._block(goal, reason)
                    break
            intent = self.frontier.claim(self.worker_id, tenant_id=self.tenant_id, engagement_id=self.engagement_id)
            if intent is None:
                summary = self.frontier.summary(self.tenant_id, self.engagement_id)
                counts = summary["counts"]
                active = counts.get("PENDING", 0) + counts.get("CLAIMED", 0) + counts.get("RUNNING", 0)
                failed = counts.get("FAILED", 0) + counts.get("CANCELLED", 0)
                in_flight = counts.get("CLAIMED", 0) + counts.get("RUNNING", 0)
                if active > 0 or summary["blocked"] or failed > 0:
                    if in_flight > 0 and not summary["blocked"] and failed == 0:
                        # Another worker owns an in-flight dependency.  Leave the goal
                        # active for that worker; do not mark it blocked.
                        break
                    blocked = True
                    reason = "FRONTIER_BLOCKED"
                    incomplete.append(
                        f"planner frontier incomplete: pending={counts.get('PENDING', 0)} "
                        f"failed={failed} blocked={len(summary['blocked'])}"
                    )
                    goal = self._block(goal, reason)
                    break
                # All intents completed: completion requires evidence from facts.
                facts = self.facts.list(tenant_id=self.tenant_id, engagement_id=self.engagement_id,
                                        goal_id=goal["goal_id"])
                evidence_refs = sorted({str(r) for fact in facts for r in (fact.get("evidence_refs") or [])})
                if not evidence_refs:
                    incomplete.append("goal completion requires evidence linked to facts")
                    goal = self._block(goal, "GOAL_EVIDENCE_REQUIRED")
                    break
                try:
                    goal = self.goals.transition(
                        goal["goal_id"], "COMPLETED", tenant_id=self.tenant_id,
                        engagement_id=self.engagement_id, evidence_refs=evidence_refs,
                        reason="all intents completed with evidence", actor="aegis-planner",
                    )
                except PlannerError as exc:
                    incomplete.append(f"goal completion rejected: {exc.code}")
                    goal = self._block(goal, exc.code)
                    blocked = True
                break

            intent = dict(intent)
            intent["worker_id"] = self.worker_id
            # Stable across attempts: handlers/brokers can deduplicate side effects.
            intent["idempotency_key"] = intent["intent_id"]
            if self.on_intent_start is not None:
                try:
                    self.on_intent_start(intent)
                except Exception:
                    pass
            saved_execution = self.frontier.load_execution(
                intent["intent_id"], tenant_id=self.tenant_id, engagement_id=self.engagement_id
            )
            result: dict | None = None
            if isinstance(saved_execution, dict) and isinstance(saved_execution.get("result"), dict):
                # A previous attempt already ran the handler and crashed before
                # completion; reuse its result instead of repeating side effects.
                result = saved_execution["result"]
            else:
                if intent.get("kind") == "followup" and intent.get("kind") not in self.handlers:
                    handler = None
                else:
                    handler = self.handlers.get(str(intent.get("kind")))
                objective_id = intent.get("objective_id") or (
                    self.objective_for(intent) if self.objective_for else ""
                ) or intent["intent_id"]
                from aegis.agents import AgentContext

                ctx = AgentContext(
                    broker=self.broker,
                    findings=self.findings,
                    coverage=self.coverage,
                    store=self.store,
                    evidence_store=self.evidence_store,
                    supervisor=self.supervisor,
                    engagement_id=self.engagement_id,
                    tenant_id=self.tenant_id,
                    objective_id=objective_id,
                    intent_id=intent["intent_id"],
                    run_id=self.run_id,
                    actor=f"agent:{intent.get('kind', 'worker')}",
                    source_asset=self.source_asset,
                    target_url=self.target_url,
                    lease_check=self.lease_check,
                )
                try:
                    result = self._handler_result(intent, handler, ctx)
                except FrontierError:
                    raise
                except Exception as exc:
                    safe = f"{type(exc).__name__}: {exc}"[:200]
                    try:
                        self.frontier.fail(intent["intent_id"], self.worker_id, int(intent["fence_token"]),
                                           reason=safe, tenant_id=self.tenant_id, engagement_id=self.engagement_id)
                    except FrontierError:
                        pass
                    incomplete.append(f"intent {intent.get('kind')} failed: {safe}")
                    blocked = True
                    if self.on_intent_done is not None:
                        try:
                            self.on_intent_done(intent, False, safe)
                        except Exception:
                            pass
                    goal = self._block(goal, "INTENT_FAILED")
                    break
                try:
                    self.frontier.record_execution(
                        intent["intent_id"], worker_id=self.worker_id,
                        fence_token=int(intent["fence_token"]), result=result,
                        tenant_id=self.tenant_id, engagement_id=self.engagement_id,
                    )
                except FrontierError as exc:
                    incomplete.append(f"intent execution record rejected: {exc.code}")
                    blocked = True
                    goal = self._block(goal, exc.code)
                    break

            try:
                fact_ids = self._record_action_facts(intent, result)
                extra_facts = result.get("facts") if isinstance(result.get("facts"), list) else []
                for extra_id in extra_facts:
                    if isinstance(extra_id, str) and extra_id and extra_id not in fact_ids:
                        extra = self.facts.get(extra_id, tenant_id=self.tenant_id,
                                               engagement_id=self.engagement_id)
                        if extra is not None:
                            self._wake_planner(extra)
            except PlannerError as exc:
                try:
                    self.frontier.fail(intent["intent_id"], self.worker_id, int(intent["fence_token"]),
                                       reason=exc.code, tenant_id=self.tenant_id, engagement_id=self.engagement_id)
                except FrontierError:
                    pass
                incomplete.append(f"intent {intent.get('kind')} fact rejected: {exc.code}")
                blocked = True
                goal = self._block(goal, exc.code)
                break

            if result.get("terminated"):
                reason = str(result.get("termination_reason") or "SUPERVISOR_TERMINATED")
                try:
                    self.frontier.fail(intent["intent_id"], self.worker_id, int(intent["fence_token"]),
                                       reason=reason, result={"facts": fact_ids, "terminated": True},
                                       tenant_id=self.tenant_id, engagement_id=self.engagement_id)
                except FrontierError:
                    pass
                incomplete.append(f"intent {intent.get('kind')} blocked: {reason}")
                blocked = True
                if self.on_intent_done is not None:
                    try:
                        self.on_intent_done(intent, False, reason)
                    except Exception:
                        pass
                goal = self._block(goal, reason)
                break

            try:
                self.frontier.complete(
                    intent["intent_id"], self.worker_id, int(intent["fence_token"]),
                    result={"facts": fact_ids, "status": "COMPLETED"},
                    tenant_id=self.tenant_id, engagement_id=self.engagement_id,
                )
            except FrontierError as exc:
                if exc.code == "STALE_FENCE":
                    incomplete.append("worker lost intent lease (STALE_FENCE)")
                    blocked = True
                    goal = self._block(goal, "STALE_FENCE")
                    break
                incomplete.append(f"intent complete rejected: {exc.code}")
                blocked = True
                goal = self._block(goal, exc.code)
                break
            if self.on_intent_done is not None:
                try:
                    self.on_intent_done(intent, True, "")
                except Exception:
                    pass
        else:
            incomplete.append("planner step budget reached")
            blocked = True
            goal = self._block(goal, "PLANNER_STEP_BUDGET")
        return self._summary(goal, incomplete, blocked, [])

    def _summary(self, goal: dict, incomplete: list[str], blocked: bool, _unused: list) -> dict:
        goal_id = goal.get("goal_id", "")
        facts = self.facts.list(tenant_id=self.tenant_id, engagement_id=self.engagement_id, goal_id=goal_id) if goal_id else []
        summary = self.frontier.summary(self.tenant_id, self.engagement_id)
        try:
            audit = store_audit_status(self.store, tenant_id=self.tenant_id, engagement_id=self.engagement_id)
        except Exception as exc:
            raise PlannerError(
                "AUDIT_STATUS_UNAVAILABLE",
                f"cannot read audit gap state: {type(exc).__name__}",
            ) from exc
        reasons = list(incomplete)
        if audit["audit_degraded"]:
            reason = f"audit degraded: {len(audit['audit_gap_ids'])} event(s) failed"
            if reason not in reasons:
                reasons.append(reason)
        return {
            "goal": goal,
            "goal_id": goal_id,
            "status": goal.get("status", ""),
            "completed": goal.get("status") == "COMPLETED",
            "blocked": blocked or goal.get("status") in ("BLOCKED", "FAILED", "CANCELLED"),
            "incomplete_reasons": reasons,
            "fact_ids": [f.get("fact_id") for f in facts],
            "frontier": summary,
            "audit_degraded": audit["audit_degraded"],
            "audit_gap_ids": audit["audit_gap_ids"],
        }


__all__ = [
    "AutonomousEngine",
    "FactStore",
    "GOAL_TRANSITIONS",
    "GoalStore",
    "PlannerError",
]
