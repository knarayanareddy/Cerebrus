"""Single action broker: admission gate, signed approvals, audit, budget.

Every built-in tool action crosses ``ActionBroker.execute``.  The broker
fails closed: no tool runs without a recorded decision, a verified RoE, and
a persisted budget.
"""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from aegis.egress import EgressGuard
from aegis.evidence import EvidenceError, save_artifact
from aegis.models import (
    Action,
    Approval,
    BudgetState,
    Decision,
    EgressDecision,
    ExecutionResult,
    ExecutionStatus,
    PolicyDecision,
    PolicyRequest,
    RoE,
    RunEvent,
    new_id,
    parse_ts,
    utc_now,
)
from aegis.policy import evaluate_action, action_hash
from aegis.redaction import redact_structure, redact_text
from aegis.roe import sign_approval, verify_approval, verify_roe
from aegis.scope import ScopeMatcher, extract_host
from aegis.store import Store
from aegis.tools import ToolContext, ToolError, ToolRegistry

HOST_RATE_WINDOW_SECONDS = 60


def _approval_from_dict(doc: dict) -> Approval | None:
    try:
        return Approval(
            approval_id=str(doc["approval_id"]),
            engagement_id=str(doc["engagement_id"]),
            action_hash=str(doc["action_hash"]),
            roe_revision=int(doc["roe_revision"]),
            approved_by=str(doc["approved_by"]),
            tenant_id=str(doc.get("tenant_id") or "default"),
            created_at=str(doc.get("created_at") or ""),
            expires_at=str(doc.get("expires_at") or ""),
            strength=str(doc.get("strength") or "standard"),
            consumed_at=doc.get("consumed_at"),
            key_id=doc.get("key_id"),
            signature=doc.get("signature"),
            schema_version=str(doc.get("schema_version") or "1.0"),
        )
    except (KeyError, TypeError, ValueError):
        return None


class ActionBroker:
    """Admission, audit, budget, and execution for one engagement."""

    def __init__(
        self,
        *,
        store: Store,
        evidence_store: Any,
        roe: RoE,
        signing_key: Any,  # bytes (HMAC) or aegis.crypto.SigningKey (HMAC / Ed25519)
        registry: ToolRegistry,
        asset_roots: dict[str, str] | None = None,
        budget: BudgetState | None = None,
        kill_switch: bool = False,
        now_fn: Callable[[], Any] | None = None,
        egress: EgressGuard | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.roe = roe
        self.registry = registry
        self.asset_roots: dict[str, str] = dict(asset_roots or {})
        self._signing_key: bytes | None = signing_key
        self.roe_verified: bool = bool(signing_key) and verify_roe(roe, signing_key)  # type: ignore[arg-type]
        self.kill_switch: bool = bool(kill_switch)
        self.now_fn = now_fn
        self._lock = threading.RLock()
        self.scope = ScopeMatcher(roe.assets_include, roe.assets_exclude)
        self.egress = egress or EgressGuard(self.scope)
        if budget is None:
            try:
                self.budget = store.load_budget(roe.engagement_id)
            except Exception:
                self.budget = BudgetState()
        else:
            self.budget = budget

    # -- time helpers --------------------------------------------------------

    def _now_dt(self) -> datetime:
        if self.now_fn is None:
            return datetime.now(timezone.utc)
        value = self.now_fn()
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        if isinstance(value, str):
            return parse_ts(value)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        raise TypeError("now_fn must return datetime, ISO string, or epoch seconds")

    @staticmethod
    def _iso(dt: datetime) -> str:
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    # -- lifecycle -----------------------------------------------------------

    def set_kill_switch(self, active: bool) -> None:
        """In-process kill switch: blocks all new actions in this broker."""
        with self._lock:
            self.kill_switch = bool(active)

    def create_approval(
        self,
        action: Action,
        *,
        approved_by: str,
        strength: str = "standard",
        expires_in_seconds: int = 900,
        now: str | datetime | None = None,
    ) -> Approval:
        """Create a signed, action-bound approval for one exact action hash."""
        if not self.roe_verified or not self._signing_key:
            raise RuntimeError("ROE_NOT_VERIFIED")
        if self.roe.status != "APPROVED":
            raise RuntimeError("ROE_NOT_APPROVED")
        if action.engagement_id != self.roe.engagement_id:
            raise ValueError("ENGAGEMENT_MISMATCH")
        if action.tenant_id != self.roe.tenant_id:
            raise ValueError("TENANT_MISMATCH")
        if strength not in ("standard", "strong"):
            raise ValueError("strength must be 'standard' or 'strong'")
        if not isinstance(approved_by, str) or not approved_by.strip():
            raise ValueError("approved_by is required")
        if not isinstance(expires_in_seconds, int) or isinstance(expires_in_seconds, bool) or expires_in_seconds <= 0:
            raise ValueError("expires_in_seconds must be a positive integer")
        if now is None:
            now_dt = self._now_dt()
        elif isinstance(now, datetime):
            now_dt = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
        else:
            now_dt = parse_ts(now)
        approval = Approval(
            approval_id=new_id("apr"),
            engagement_id=action.engagement_id,
            action_hash=action_hash(action),
            roe_revision=self.roe.revision,
            approved_by=approved_by,
            tenant_id=self.roe.tenant_id,
            created_at=self._iso(now_dt),
            expires_at=self._iso(now_dt + timedelta(seconds=expires_in_seconds)),
            strength=strength,
        )
        signed = sign_approval(approval, self._signing_key)
        with self._lock:
            self.store.put(
                "approvals",
                signed.approval_id,
                signed.to_dict(),
                tenant_id=self.roe.tenant_id,
                engagement_id=signed.engagement_id,
            )
            self._append_event(
                "approval.created",
                action,
                {"approval_id": signed.approval_id, "approved_by": signed.approved_by,
                 "strength": signed.strength, "expires_at": signed.expires_at},
            )
        return signed

    # -- events --------------------------------------------------------------

    def _append_event(self, event_type: str, action: Action, payload: dict, trace_id: str = "") -> None:
        event = RunEvent(
            event_id=new_id("evt"),
            engagement_id=action.engagement_id,
            tenant_id=action.tenant_id,
            type=event_type,
            occurred_at=utc_now(),
            objective_id=action.objective_id,
            intent_id=action.intent_id,
            action_id=action.id,
            actor={"kind": "broker", "id": "action-broker"},
            trace_id=trace_id,
            payload=payload,
        )
        self.store.append_event(event)

    def _save_action(self, action: Action, outcome: str, evidence_id: str | None = None, error: str | None = None) -> None:
        doc = action.to_dict()
        doc["outcome"] = outcome
        doc["evidence_id"] = evidence_id
        doc["error"] = error
        doc["finished_at"] = utc_now()
        self.store.put(
            "actions",
            action.id,
            doc,
            tenant_id=action.tenant_id,
            engagement_id=action.engagement_id,
        )

    def _safe_hash(self, action: Action) -> str:
        try:
            return action_hash(action)
        except Exception:
            return "sha256:" + "0" * 64

    # -- execute -------------------------------------------------------------

    def execute(self, action: Action, *, trace_id: str = "") -> ExecutionResult:
        """Evaluate, audit, and (only if allowed) run one action.  Never raises."""
        with self._lock:
            trace = trace_id or new_id("trc")
            manifest = self.registry.get(action.tool)
            ahash = self._safe_hash(action)

            # Best-effort actions row so an approval CLI can look the action up.
            try:
                self.store.put(
                    "actions",
                    action.id,
                    action.to_dict(),
                    tenant_id=action.tenant_id,
                    engagement_id=action.engagement_id,
                )
            except Exception:
                pass

            verified_approvals: list[Approval] = []
            invalid_count = 0
            try:
                stored_docs = self.store.list(
                    "approvals",
                    tenant_id=action.tenant_id,
                    engagement_id=action.engagement_id,
                )
            except Exception:
                stored_docs = []
            for doc in stored_docs:
                approval = _approval_from_dict(doc) if isinstance(doc, dict) else None
                if approval is None:
                    continue
                if approval.tenant_id != action.tenant_id:
                    # Rows are filtered by tenant, but never trust a mismatch.
                    if approval.action_hash == ahash and approval.engagement_id == action.engagement_id:
                        invalid_count += 1
                    continue
                if not self._signing_key or not verify_approval(approval, self._signing_key):
                    if approval.action_hash == ahash and approval.engagement_id == action.engagement_id:
                        invalid_count += 1
                    continue
                verified_approvals.append(approval)

            request = PolicyRequest(
                action=action,
                tool=manifest,
                roe=self.roe,
                roe_verified=self.roe_verified,
                approvals=verified_approvals,
                budget=self.budget,
                kill_switch=self.kill_switch,
                now=self._iso(self._now_dt()),
                invalid_approval_count=invalid_count,
            )
            decision = evaluate_action(request)

            # Audit BEFORE execution; a failed audit write means no execution.
            try:
                self.store.record_decision(decision, action=action, trace_id=trace)
            except Exception:
                return ExecutionResult(
                    action_id=action.id,
                    status=ExecutionStatus.ERROR.value,
                    decision=decision,
                    error="AUDIT_WRITE_FAILED",
                )

            if decision.decision == Decision.DENY.value:
                self._try_save_action(action, "denied", None, None)
                return ExecutionResult(
                    action_id=action.id,
                    status=ExecutionStatus.DENIED.value,
                    decision=decision,
                )
            if decision.decision == Decision.REQUIRE_APPROVAL.value:
                self._try_save_action(action, "pending_approval", None, None)
                return ExecutionResult(
                    action_id=action.id,
                    status=ExecutionStatus.PENDING_APPROVAL.value,
                    decision=decision,
                )

            # ALLOW: consume a matched signed approval exactly once.
            if decision.approval_id:
                matched = next((a for a in verified_approvals if a.approval_id == decision.approval_id), None)
                if matched is None or matched.consumed_at is not None:
                    return self._fail(action, decision, "APPROVAL_INVALID", trace)
                matched.consumed_at = self._iso(self._now_dt())
                try:
                    atomic_consume = getattr(self.store, "consume_approval", None)
                    if callable(atomic_consume):
                        # Atomic single-use consumption (multi-process safe on Postgres).
                        consumed_doc = atomic_consume(matched.approval_id, matched.consumed_at)
                        if consumed_doc is None:
                            matched.consumed_at = None
                            return self._fail(action, decision, "APPROVAL_INVALID", trace)
                    else:
                        self.store.put(
                            "approvals",
                            matched.approval_id,
                            matched.to_dict(),
                            tenant_id=self.roe.tenant_id,
                            engagement_id=matched.engagement_id,
                        )
                    self._append_event(
                        "approval.consumed",
                        action,
                        {"approval_id": matched.approval_id, "action_hash": matched.action_hash},
                        trace,
                    )
                except Exception:
                    matched.consumed_at = None
                    return self._fail(action, decision, "AUDIT_WRITE_FAILED", trace)

            # Count the attempt against the budget BEFORE the handler runs.
            self.budget.total_requests += 1
            if action.tool == "http.observe" and isinstance(action.parameters, dict):
                host = extract_host(action.parameters.get("url"))
                if host:
                    now_epoch = self._now_dt().timestamp()
                    times = self.budget.host_request_times.setdefault(host, [])
                    times[:] = [t for t in times if isinstance(t, (int, float)) and t > now_epoch - HOST_RATE_WINDOW_SECONDS]
                    times.append(now_epoch)
            try:
                self.store.save_budget(self.roe.engagement_id, self.budget)
            except Exception:
                return self._fail(action, decision, "AUDIT_WRITE_FAILED", trace)

            run_id = ""
            objective_id = getattr(action, "objective_id", "")
            if objective_id and self.store is not None and hasattr(self.store, "get"):
                try:
                    objective_doc = self.store.get("objectives", objective_id)
                    if isinstance(objective_doc, dict):
                        run_id = str(objective_doc.get("run_id") or "")
                except Exception:
                    run_id = ""
            context = ToolContext(
                roe=self.roe,
                engagement_id=action.engagement_id,
                asset_roots=self.asset_roots,
                evidence_store=self.evidence_store,
                egress=self.egress,
                tenant_id=action.tenant_id,
                store=self.store,
                run_id=run_id,
            )
            try:
                output = self.registry.execute(action.tool, context, action.parameters)
            except ToolError as exc:
                safe_message, _ = redact_text(str(exc.message))
                return self._fail(action, decision, exc.code, trace, detail=safe_message)
            except Exception as exc:  # never let a handler crash the broker
                return self._fail(action, decision, "TOOL_ERROR", trace, detail=type(exc).__name__)

            # Persist evidence and the executed event; any failure here is an
            # error result, never "executed".
            try:
                import json as _json

                payload_bytes = _json.dumps(output, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
                artifact = self.evidence_store.put(
                    payload_bytes,
                    kind="tool_output",
                    media_type="application/json",
                    engagement_id=action.engagement_id,
                    actor=action.actor,
                    tenant_id=action.tenant_id,
                    source={
                        "action_id": action.id,
                        "tool": action.tool,
                        "parameters": redact_structure(action.parameters),
                        "run_scope": "tool_output",
                    },
                    redact=True,
                )
                save_artifact(self.store, artifact)
                self._append_event(
                    "action.executed",
                    action,
                    {
                        "action_id": action.id,
                        "tool": action.tool,
                        "status": ExecutionStatus.EXECUTED.value,
                        "evidence_id": artifact.evidence_id,
                        "decision": decision.decision,
                        "reason_codes": list(decision.reason_codes),
                    },
                    trace,
                )
                self._try_save_action(action, "executed", artifact.evidence_id, None)
            except Exception:
                return self._fail(action, decision, "EVIDENCE_WRITE_FAILED", trace)
            try:
                self.store.save_budget(self.roe.engagement_id, self.budget)
            except Exception:
                # Budget already counted in memory; the executed record stays.
                pass
            return ExecutionResult(
                action_id=action.id,
                status=ExecutionStatus.EXECUTED.value,
                decision=decision,
                output=output,
                evidence_id=artifact.evidence_id,
            )

    def _try_save_action(self, action: Action, outcome: str, evidence_id: str | None, error: str | None) -> None:
        try:
            self._save_action(action, outcome, evidence_id, error)
        except Exception:
            pass

    def _fail(self, action: Action, decision: PolicyDecision, code: str, trace_id: str, detail: str = "") -> ExecutionResult:
        try:
            self._append_event(
                "action.failed",
                action,
                {"action_id": action.id, "tool": action.tool, "error": code, "detail": detail},
                trace_id,
            )
        except Exception:
            pass
        self._try_save_action(action, "error", None, code)
        try:
            self.store.save_budget(self.roe.engagement_id, self.budget)
        except Exception:
            pass
        return ExecutionResult(
            action_id=action.id,
            status=ExecutionStatus.ERROR.value,
            decision=decision,
            error=code,
        )


__all__ = ["ActionBroker", "HOST_RATE_WINDOW_SECONDS"]
