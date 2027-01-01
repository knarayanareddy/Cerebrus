"""Finding lifecycle with evidence-backed verification.

Trusted code owns identity (dedup keys), evidence ownership checks, the proof
level ladder, independent verification, and clean-retest preconditions for
``FIXED``.  Agents submit observations and DRAFT findings; they cannot mark
their own work validated.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .models import (
    PROOF_ORDER,
    SEVERITY_ORDER,
    Finding,
    FindingStatus,
    ProofLevel,
    RunEvent,
    canonical_json,
    new_id,
    sha256_hex,
    utc_now,
)
from .evidence import EvidenceStore

ALLOWED_TRANSITIONS: dict[str, list[str]] = {
    FindingStatus.DRAFT.value: [FindingStatus.TRIAGE.value, FindingStatus.FALSE_POSITIVE.value],
    FindingStatus.TRIAGE.value: [
        FindingStatus.VALIDATED.value,
        FindingStatus.FALSE_POSITIVE.value,
        FindingStatus.ACCEPTED_RISK.value,
        FindingStatus.CANNOT_CONFIRM.value,
    ],
    FindingStatus.VALIDATED.value: [
        FindingStatus.FIX_READY.value,
        FindingStatus.RETEST_REQUIRED.value,
        FindingStatus.FALSE_POSITIVE.value,
        FindingStatus.ACCEPTED_RISK.value,
        FindingStatus.CANNOT_CONFIRM.value,
    ],
    FindingStatus.FIX_READY.value: [FindingStatus.RETEST_REQUIRED.value],
    FindingStatus.RETEST_REQUIRED.value: [
        FindingStatus.FIXED.value,
        FindingStatus.VALIDATED.value,
        FindingStatus.CANNOT_CONFIRM.value,
    ],
    FindingStatus.CANNOT_CONFIRM.value: [FindingStatus.TRIAGE.value],
    FindingStatus.FIXED.value: [],
    FindingStatus.FALSE_POSITIVE.value: [],
    FindingStatus.ACCEPTED_RISK.value: [],
}

_VALID_STATUSES = {s.value for s in FindingStatus}
_VALID_SEVERITIES = set(SEVERITY_ORDER)
_VALID_PROOF = set(PROOF_ORDER)
_VERIFYING_LEVEL = PROOF_ORDER[ProofLevel.REPRODUCED.value]
PROOF_TOOLS = frozenset({"proof.lab_demo", "proof.harness"})


class FindingError(Exception):
    """Raised for finding creation and transition rule violations."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


class TransitionError(FindingError):
    """Raised when a finding state transition is illegal or unproven."""


def _normalize_sink(value: Any) -> str:
    text = "" if value is None else str(value)
    return re.sub(r"\s+", " ", text.strip()).lower()


def compute_dedup_key(
    *,
    tenant_id: str,
    engagement_id: str,
    asset: str,
    vulnerability_class: str,
    location: dict,
) -> str:
    """Trusted identity: does not use title, severity, or line number."""
    loc = location if isinstance(location, dict) else {}
    rule_id = str(loc.get("rule_id") or "")
    target_ref = str(loc.get("file") or loc.get("url") or "")
    sink = _normalize_sink(loc.get("sink_fingerprint") or loc.get("condition") or "")
    try:
        occurrence = int(loc.get("occurrence", 0))
    except (TypeError, ValueError):
        occurrence = 0
    parts = [
        tenant_id,
        engagement_id,
        asset,
        vulnerability_class,
        rule_id,
        target_ref,
        sink,
        occurrence,
    ]
    return "sha256:" + sha256_hex(canonical_json(parts))


def _actor_kind(actor: str) -> str:
    return actor.split(":", 1)[0] if isinstance(actor, str) and ":" in actor else "operator"


class FindingService:
    """Create, dedup, and transition findings under trusted rules."""

    def __init__(self, store: Any, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    # -- helpers -------------------------------------------------------------

    def _event(self, engagement_id: str, tenant_id: str, event_type: str, actor: str, payload: dict) -> None:
        event = RunEvent(
            event_id=new_id("evt"),
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            type=event_type,
            occurred_at=utc_now(),
            actor={"kind": _actor_kind(actor), "id": actor},
            payload=payload,
        )
        self.store.append_event(event)

    def _require_artifact(self, ref: str, engagement_id: str, tenant_id: str) -> dict:
        """Load an evidence artifact and enforce existence, ownership, integrity."""
        if not isinstance(ref, str) or not ref:
            raise FindingError("EVIDENCE_NOT_FOUND", repr(ref))
        artifact = self.store.get("evidence", ref)
        if not isinstance(artifact, dict):
            raise FindingError("EVIDENCE_NOT_FOUND", ref)
        if artifact.get("engagement_id") != engagement_id:
            raise FindingError("CROSS_ENGAGEMENT_EVIDENCE", ref)
        if artifact.get("tenant_id") != tenant_id:
            raise FindingError("CROSS_TENANT_EVIDENCE", ref)
        if not self.evidence_store.verify(artifact):
            raise FindingError("EVIDENCE_INVALID", ref)
        return artifact

    def _persist(self, finding: Finding) -> None:
        self.store.put(
            "findings",
            finding.finding_id,
            finding.to_dict(),
            tenant_id=finding.tenant_id,
            engagement_id=finding.engagement_id,
        )

    @staticmethod
    def _action_id(artifact: dict) -> str:
        source = artifact.get("source")
        if isinstance(source, dict):
            value = source.get("action_id")
            return value if isinstance(value, str) else ""
        return ""

    # -- reads ---------------------------------------------------------------

    def get(self, finding_id: str) -> Finding:
        data = self.store.get("findings", finding_id)
        if not isinstance(data, dict):
            raise FindingError("FINDING_NOT_FOUND", finding_id)
        return Finding.from_dict(data)

    def list(self, engagement_id: str, tenant_id: str | None = None) -> list[Finding]:
        items = self.store.list("findings", engagement_id=engagement_id, tenant_id=tenant_id)
        return [Finding.from_dict(item) for item in items]

    # -- create --------------------------------------------------------------

    def create_finding(
        self,
        *,
        engagement_id: str,
        tenant_id: str = "default",
        title: str,
        severity: str,
        vulnerability_class: str,
        asset: str,
        description: str,
        evidence_refs: list[str],
        created_by: str,
        location: dict | None = None,
        remediation: str = "",
        proof_level: str = ProofLevel.OBSERVED.value,
        discovered_run_id: str | None = None,
        discovery_environment_digest: str | None = None,
        dedup_key: str | None = None,
    ) -> tuple[Finding, bool]:
        """Create a DRAFT finding or merge evidence into an existing one.

        Returns ``(finding, created_new)``.  Caller-supplied dedup keys are
        rejected: identity is computed from trusted fields only.
        """
        if dedup_key is not None:
            raise FindingError("CALLER_DEDUP_KEY_FORBIDDEN", "dedup_key is computed by trusted code")
        if proof_level not in _VALID_PROOF or proof_level != ProofLevel.OBSERVED.value:
            raise FindingError("INVALID_PROOF_LEVEL", str(proof_level))
        if severity not in _VALID_SEVERITIES:
            raise FindingError("INVALID_SEVERITY", str(severity))
        if not isinstance(evidence_refs, list) or not evidence_refs:
            raise FindingError("EVIDENCE_NOT_FOUND", "at least one evidence ref is required")
        for ref in evidence_refs:
            self._require_artifact(ref, engagement_id, tenant_id)

        loc = dict(location) if isinstance(location, dict) else {}
        dedup = compute_dedup_key(
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            asset=asset,
            vulnerability_class=vulnerability_class,
            location=loc,
        )
        normalized_refs: list[str] = []
        for ref in evidence_refs:
            if ref not in normalized_refs:
                normalized_refs.append(ref)

        now = utc_now()
        existing = None
        for item in self.store.list("findings", engagement_id=engagement_id, tenant_id=tenant_id):
            if item.get("dedup_key") == dedup and item.get("dedup_key"):
                existing = item
                break

        if existing is not None:
            return self._rediscover(
                Finding.from_dict(existing),
                evidence_refs=normalized_refs,
                actor=created_by,
                run_id=discovered_run_id,
                now=now,
            )

        finding = Finding(
            finding_id=new_id("fnd"),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            title=str(title),
            severity=severity,
            status=FindingStatus.DRAFT.value,
            vulnerability_class=str(vulnerability_class),
            asset=str(asset),
            description=str(description),
            evidence_refs=normalized_refs,
            proof_level=ProofLevel.OBSERVED.value,
            created_by=created_by,
            created_at=now,
            updated_at=now,
            location=loc,
            remediation=str(remediation),
            dedup_key=dedup,
            discovered_run_id=discovered_run_id,
            discovery_environment_digest=discovery_environment_digest,
            history=[
                {
                    "event": "created",
                    "actor": created_by,
                    "at": now,
                    "run_id": discovered_run_id,
                }
            ],
        )
        self._persist(finding)
        self._event(
            engagement_id,
            tenant_id,
            "finding.created",
            created_by,
            {
                "finding_id": finding.finding_id,
                "severity": finding.severity,
                "vulnerability_class": finding.vulnerability_class,
                "dedup_key": finding.dedup_key,
                "proof_level": finding.proof_level,
                "run_id": discovered_run_id,
            },
        )
        return finding, True

    def _rediscover(
        self,
        finding: Finding,
        *,
        evidence_refs: list[str],
        actor: str,
        run_id: str | None,
        now: str,
    ) -> tuple[Finding, bool]:
        """Merge repeat observation; reopen regressions per lifecycle rule."""
        for ref in evidence_refs:
            if ref not in finding.evidence_refs:
                finding.evidence_refs.append(ref)
        finding.history.append(
            {"event": "rediscovered", "run_id": run_id, "actor": actor, "at": now}
        )
        self._event(
            finding.engagement_id,
            finding.tenant_id,
            "finding.rediscovered",
            actor,
            {
                "finding_id": finding.finding_id,
                "status": finding.status,
                "run_id": run_id,
                "evidence_refs": list(evidence_refs),
            },
        )
        new_status: str | None = None
        reason: str | None = None
        if finding.status == FindingStatus.CANNOT_CONFIRM.value:
            new_status, reason = FindingStatus.TRIAGE.value, "REDISCOVERED"
        elif finding.status == FindingStatus.FIXED.value:
            new_status, reason = FindingStatus.RETEST_REQUIRED.value, "REINTRODUCED"
        if new_status is not None:
            previous = finding.status
            finding.status = new_status
            finding.history.append(
                {
                    "from": previous,
                    "to": new_status,
                    "actor": actor,
                    "at": now,
                    "reason": reason,
                    "proof_level": finding.proof_level,
                    "run_id": run_id,
                }
            )
            self._event(
                finding.engagement_id,
                finding.tenant_id,
                "finding.transitioned",
                actor,
                {
                    "finding_id": finding.finding_id,
                    "from": previous,
                    "to": new_status,
                    "reason": reason,
                    "actor": actor,
                    "run_id": run_id,
                },
            )
        finding.updated_at = now
        self._persist(finding)
        return finding, False

    # -- transition ----------------------------------------------------------

    def transition(
        self,
        finding_id: str,
        to_status: str,
        *,
        actor: str,
        reason: str = "",
        run_id: str | None = None,
        proof_level: str | None = None,
        verification_evidence_refs: list[str] | None = None,
        verification_action_id: str | None = None,
        retest_run_id: str | None = None,
        retest_evidence_refs: list[str] | None = None,
        retest_environment_digest: str | None = None,
        severity_override: str | None = None,
    ) -> Finding:
        """Apply a legal, precondition-checked state transition."""
        data = self.store.get("findings", finding_id)
        if not isinstance(data, dict):
            raise TransitionError("FINDING_NOT_FOUND", finding_id)
        finding = Finding.from_dict(data)
        from_status = finding.status
        now = utc_now()

        if to_status not in _VALID_STATUSES or to_status not in ALLOWED_TRANSITIONS.get(from_status, []):
            raise TransitionError("ILLEGAL_TRANSITION", f"{from_status} -> {to_status}")

        # Proof level: only upgrades are allowed.
        effective_proof = finding.proof_level
        if proof_level is not None:
            if proof_level not in _VALID_PROOF:
                raise TransitionError("INVALID_PROOF_LEVEL", str(proof_level))
            if PROOF_ORDER[proof_level] < PROOF_ORDER.get(finding.proof_level, 0):
                raise TransitionError("PROOF_LEVEL_DOWNGRADE", f"{finding.proof_level} -> {proof_level}")
            effective_proof = proof_level

        # Severity override: humans only, with a reason.
        previous_severity = finding.severity
        new_severity = finding.severity
        if severity_override is not None:
            if not (actor.startswith("user:") or actor.startswith("operator:")):
                raise TransitionError("SEVERITY_OVERRIDE_FORBIDDEN", actor)
            if severity_override not in _VALID_SEVERITIES:
                raise TransitionError("INVALID_SEVERITY", str(severity_override))
            if not isinstance(reason, str) or not reason.strip():
                raise TransitionError("SEVERITY_OVERRIDE_REASON_REQUIRED", "reason is required")
            new_severity = severity_override

        extra_history: dict[str, Any] = {}
        if new_severity != previous_severity:
            extra_history["previous_severity"] = previous_severity
            extra_history["severity"] = new_severity

        if to_status == FindingStatus.VALIDATED.value:
            if from_status == FindingStatus.TRIAGE.value:
                try:
                    self._check_validation(
                        finding,
                        actor=actor,
                        run_id=run_id,
                        effective_proof=effective_proof,
                        verification_evidence_refs=verification_evidence_refs,
                        verification_action_id=verification_action_id,
                    )
                except FindingError as exc:
                    if isinstance(exc, TransitionError):
                        raise
                    raise TransitionError(exc.code, exc.message) from exc
                discovery_refs = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
                artifacts = [
                    self.store.get("evidence", ref) or {}
                    for ref in verification_evidence_refs or []
                ]
                discovery_actions = {
                    self._action_id(
                        self.store.get("evidence", ref) or {}
                    )
                    for ref in discovery_refs
                }
                discovery_actions.discard("")
                verification_actions = {self._action_id(a) for a in artifacts}
                if verification_action_id:
                    verification_actions.add(verification_action_id)
                if discovery_actions & verification_actions:
                    raise TransitionError(
                        "VALIDATION_ACTION_NOT_INDEPENDENT",
                        "verification action id matches a discovery action id",
                    )
                for ref in verification_evidence_refs or []:
                    if ref not in finding.evidence_refs:
                        finding.evidence_refs.append(ref)
                    if ref not in finding.verification_evidence_refs:
                        finding.verification_evidence_refs.append(ref)
                finding.validated_run_id = run_id
                finding.validated_by = actor
                finding.proof_level = effective_proof
            else:
                # RETEST_REQUIRED -> VALIDATED (still reproducible).
                if not isinstance(run_id, str) or not run_id.strip():
                    raise TransitionError("VALIDATION_RUN_REQUIRED", "run_id is required")
                if PROOF_ORDER[effective_proof] < _VERIFYING_LEVEL:
                    raise TransitionError("PROOF_TOO_WEAK", effective_proof)
                # Revalidation in a new run must carry fresh, independent evidence.
                if not isinstance(verification_evidence_refs, list) or not verification_evidence_refs:
                    raise TransitionError("VALIDATION_EVIDENCE_REQUIRED", "verification evidence refs required")
                discovery_refs = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
                discovery_actions: set[str] = set()
                for ref in discovery_refs:
                    artifact = self.store.get("evidence", ref)
                    if isinstance(artifact, dict):
                        action_id = self._action_id(artifact)
                        if action_id:
                            discovery_actions.add(action_id)
                for ref in verification_evidence_refs:
                    try:
                        artifact = self._require_artifact(ref, finding.engagement_id, finding.tenant_id)
                    except FindingError as exc:
                        raise TransitionError(exc.code, exc.message) from exc
                    if ref in finding.evidence_refs:
                        raise TransitionError("VALIDATION_EVIDENCE_NOT_INDEPENDENT", ref)
                    action_id = self._action_id(artifact)
                    if not action_id or action_id in discovery_actions:
                        raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", ref)
                if verification_action_id is not None:
                    if not verification_action_id or verification_action_id in discovery_actions:
                        raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", verification_action_id)
                for ref in verification_evidence_refs:
                    if ref not in finding.evidence_refs:
                        finding.evidence_refs.append(ref)
                    if ref not in finding.verification_evidence_refs:
                        finding.verification_evidence_refs.append(ref)
                finding.validated_run_id = run_id
                finding.validated_by = actor
                finding.proof_level = effective_proof

        elif to_status == FindingStatus.FIXED.value:
            try:
                self._check_fixed(
                    finding,
                    retest_run_id=retest_run_id,
                    retest_evidence_refs=retest_evidence_refs,
                    retest_environment_digest=retest_environment_digest,
                    effective_proof=effective_proof,
                )
            except FindingError as exc:
                if isinstance(exc, TransitionError):
                    raise
                raise TransitionError(exc.code, exc.message) from exc
            if retest_evidence_refs:
                for ref in retest_evidence_refs:
                    if ref not in finding.evidence_refs:
                        finding.evidence_refs.append(ref)
            finding.retest_run_id = retest_run_id
            run_record = self.store.get("runs", retest_run_id)
            run_digest = run_record.get("environment_digest") if isinstance(run_record, dict) else None
            # Never fall back to the discovery digest: store the real retest
            # environment digest supplied by the validated retest record.
            finding.retest_environment_digest = (
                retest_environment_digest
                or (run_digest if isinstance(run_digest, str) and run_digest else None)
            )
            finding.proof_level = effective_proof
            extra_history["retest_run_id"] = retest_run_id
        else:
            finding.proof_level = effective_proof

        finding.severity = new_severity
        finding.status = to_status
        finding.updated_at = now
        history_entry: dict[str, Any] = {
            "from": from_status,
            "to": to_status,
            "actor": actor,
            "at": now,
            "reason": reason,
            "proof_level": finding.proof_level,
            "run_id": run_id,
        }
        history_entry.update(extra_history)
        finding.history.append(history_entry)
        self._persist(finding)
        self._event(
            finding.engagement_id,
            finding.tenant_id,
            "finding.transitioned",
            actor,
            {
                "finding_id": finding.finding_id,
                "from": from_status,
                "to": to_status,
                "actor": actor,
                "reason": reason,
                "proof_level": finding.proof_level,
                "run_id": run_id,
                "severity": finding.severity,
            },
        )
        return finding

    def _check_validation(
        self,
        finding: Finding,
        *,
        actor: str,
        run_id: str | None,
        effective_proof: str,
        verification_evidence_refs: list[str] | None,
        verification_action_id: str | None,
    ) -> None:
        if not isinstance(run_id, str) or not run_id.strip():
            raise TransitionError("VALIDATION_RUN_REQUIRED", "run_id is required")
        if PROOF_ORDER[effective_proof] < _VERIFYING_LEVEL:
            raise TransitionError("PROOF_TOO_WEAK", effective_proof)
        if actor == finding.created_by:
            raise TransitionError("SELF_VERIFICATION_FORBIDDEN", actor)
        if not isinstance(verification_evidence_refs, list) or not verification_evidence_refs:
            raise TransitionError("VALIDATION_EVIDENCE_REQUIRED", "verification evidence refs required")

        discovery_refs = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
        artifacts: dict[str, dict] = {}
        for ref in verification_evidence_refs:
            artifacts[ref] = self._require_artifact(ref, finding.engagement_id, finding.tenant_id)
            if ref in discovery_refs:
                raise TransitionError("VALIDATION_EVIDENCE_NOT_INDEPENDENT", ref)
        if all(ref in finding.verification_evidence_refs for ref in verification_evidence_refs):
            raise TransitionError(
                "VALIDATION_EVIDENCE_NOT_INDEPENDENT",
                "verification must include new evidence",
            )

        discovery_actions: set[str] = set()
        for ref in discovery_refs:
            artifact = self.store.get("evidence", ref)
            if isinstance(artifact, dict):
                action_id = self._action_id(artifact)
                if action_id:
                    discovery_actions.add(action_id)

        for ref, artifact in artifacts.items():
            action_id = self._action_id(artifact)
            if not action_id or action_id in discovery_actions:
                raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", ref)
        if verification_action_id is not None:
            if not verification_action_id or verification_action_id in discovery_actions:
                raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", verification_action_id)

    # -- static corroboration ------------------------------------------------

    def record_static_corroboration(
        self,
        finding_id: str,
        *,
        actor: str,
        run_id: str | None,
        verification_evidence_refs: list[str] | None,
        verification_action_id: str | None = None,
        basis: str = "RULE_RECONFIRMED",
        reason: str = "STATIC_RULE_RECONFIRMED",
    ) -> Finding:
        """Record a static re-match as lower-confidence corroboration only.

        A second match of the same static rule/sink is not dynamic proof.  It
        leaves the finding in TRIAGE/RETEST_REQUIRED with proof at most
        CORROBORATED; it cannot set VALIDATED/REPRODUCED.  VALIDATED needs a
        genuinely independent second signal and proof >= REPRODUCED per
        AGENTS.md rule 4.
        """
        data = self.store.get("findings", finding_id)
        if not isinstance(data, dict):
            raise TransitionError("FINDING_NOT_FOUND", finding_id)
        finding = Finding.from_dict(data)
        if finding.status not in (
            FindingStatus.TRIAGE.value,
            FindingStatus.RETEST_REQUIRED.value,
        ):
            raise TransitionError("ILLEGAL_TRANSITION", f"{finding.status} -> corroborated")
        if not isinstance(run_id, str) or not run_id.strip():
            raise TransitionError("VALIDATION_RUN_REQUIRED", "run_id is required")
        if not isinstance(actor, str) or not actor.strip() or actor == finding.created_by:
            raise TransitionError("SELF_VERIFICATION_FORBIDDEN", str(actor))
        if not isinstance(verification_evidence_refs, list) or not verification_evidence_refs:
            raise TransitionError("VALIDATION_EVIDENCE_REQUIRED", "verification evidence refs required")
        if not isinstance(basis, str) or not basis.strip():
            raise TransitionError("CORROBORATION_BASIS_REQUIRED", "basis is required")

        discovery_refs = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
        discovery_actions: set[str] = set()
        for ref in discovery_refs:
            artifact = self.store.get("evidence", ref)
            if isinstance(artifact, dict):
                action_id = self._action_id(artifact)
                if action_id:
                    discovery_actions.add(action_id)
        artifacts: dict[str, dict] = {}
        for ref in verification_evidence_refs:
            artifacts[ref] = self._require_artifact(ref, finding.engagement_id, finding.tenant_id)
            if ref in discovery_refs or ref in finding.verification_evidence_refs:
                raise TransitionError("VALIDATION_EVIDENCE_NOT_INDEPENDENT", ref)
            action_id = self._action_id(artifacts[ref])
            if not action_id or action_id in discovery_actions:
                raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", ref)
        if verification_action_id is not None:
            if not verification_action_id or verification_action_id in discovery_actions:
                raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", verification_action_id)

        now = utc_now()
        target_proof = ProofLevel.CORROBORATED.value
        if PROOF_ORDER.get(finding.proof_level, 0) < PROOF_ORDER[target_proof]:
            finding.proof_level = target_proof
        for ref in verification_evidence_refs:
            if ref not in finding.evidence_refs:
                finding.evidence_refs.append(ref)
            if ref not in finding.verification_evidence_refs:
                finding.verification_evidence_refs.append(ref)
        finding.updated_at = now
        finding.history.append(
            {
                "event": "proof_upgraded",
                "from": finding.status,
                "to": finding.status,
                "from_status": finding.status,
                "to_status": finding.status,
                "actor": actor,
                "at": now,
                "reason": reason or basis,
                "basis": basis,
                "proof_level": finding.proof_level,
                "run_id": run_id,
                "evidence_refs": list(verification_evidence_refs),
                "action_id": verification_action_id or "",
            }
        )
        self._persist(finding)
        self._event(
            finding.engagement_id,
            finding.tenant_id,
            "finding.proof_upgraded",
            actor,
            {
                "finding_id": finding.finding_id,
                "status": finding.status,
                "proof_level": finding.proof_level,
                "actor": actor,
                "reason": reason or basis,
                "basis": basis,
                "run_id": run_id,
                "evidence_refs": list(verification_evidence_refs),
            },
        )
        return finding

    def _check_fixed(
        self,
        finding: Finding,
        *,
        retest_run_id: str | None,
        retest_evidence_refs: list[str] | None,
        retest_environment_digest: str | None,
        effective_proof: str,
    ) -> None:
        if not isinstance(retest_run_id, str) or not retest_run_id.strip():
            raise TransitionError("RETEST_RUN_MISSING", "retest_run_id is required")
        run = self.store.get("runs", retest_run_id)
        if not isinstance(run, dict):
            raise TransitionError("RETEST_RUN_MISSING", retest_run_id)
        if run.get("engagement_id") != finding.engagement_id:
            raise TransitionError("CROSS_ENGAGEMENT_EVIDENCE", retest_run_id)
        if run.get("tenant_id", "default") != finding.tenant_id:
            raise TransitionError("CROSS_TENANT_EVIDENCE", retest_run_id)
        if run.get("status") != "COMPLETED":
            raise TransitionError("RETEST_RUN_NOT_COMPLETED", str(run.get("status")))
        if retest_run_id == finding.discovered_run_id:
            raise TransitionError("RETEST_RUN_SAME_AS_DISCOVERY", retest_run_id)

        discovery_digest = finding.discovery_environment_digest
        if not isinstance(discovery_digest, str) or not discovery_digest:
            raise TransitionError("ENVIRONMENT_MISMATCH", "discovery environment digest missing")
        if run.get("kind") == "retest":
            # Explicit comparison record: the retest scan has a changed source
            # tree, so its digest differs from discovery.  The trusted layer
            # checks the comparison fields and the real source/environment
            # link instead of trusting a copied digest.
            source_run_id = run.get("source_run_id")
            if not isinstance(source_run_id, str) or not source_run_id.strip():
                raise TransitionError("RETEST_RUN_MISSING", "retest record has no source_run_id")
            if source_run_id == finding.discovered_run_id:
                raise TransitionError("RETEST_RUN_SAME_AS_DISCOVERY", source_run_id)
            scan_run = self.store.get("runs", source_run_id)
            if not isinstance(scan_run, dict):
                raise TransitionError("RETEST_RUN_MISSING", source_run_id)
            if scan_run.get("engagement_id") != finding.engagement_id:
                raise TransitionError("CROSS_ENGAGEMENT_EVIDENCE", source_run_id)
            if scan_run.get("tenant_id", "default") != finding.tenant_id:
                raise TransitionError("CROSS_TENANT_EVIDENCE", source_run_id)
            if scan_run.get("status") != "COMPLETED":
                raise TransitionError("RETEST_RUN_NOT_COMPLETED", str(scan_run.get("status")))
            comparison = run.get("comparison")
            if not isinstance(comparison, dict):
                raise TransitionError("ENVIRONMENT_MISMATCH", "retest comparison missing")
            for key in ("asset_match", "target_url_match", "tool_versions_match", "source_changed"):
                if comparison.get(key) is not True:
                    raise TransitionError("ENVIRONMENT_MISMATCH", f"comparison {key} is not true")
            if comparison.get("discovery_digest") != discovery_digest:
                raise TransitionError("ENVIRONMENT_MISMATCH", "discovery digest mismatch")
            retest_digest = comparison.get("retest_digest")
            if not isinstance(retest_digest, str) or not retest_digest:
                raise TransitionError("ENVIRONMENT_MISMATCH", "retest digest missing")
            if retest_environment_digest != retest_digest:
                raise TransitionError("ENVIRONMENT_MISMATCH", "retest environment digest mismatch")
            if run.get("environment_digest") != retest_digest:
                raise TransitionError("ENVIRONMENT_MISMATCH", "retest record digest mismatch")
            scan_digest = scan_run.get("environment_digest")
            if isinstance(scan_digest, str) and scan_digest and scan_digest != retest_digest:
                raise TransitionError("ENVIRONMENT_MISMATCH", "retest scan digest mismatch")
            disc_source = comparison.get("discovery_source_digest")
            retest_source = comparison.get("retest_source_digest")
            if (
                not isinstance(disc_source, str)
                or not disc_source
                or not isinstance(retest_source, str)
                or not retest_source
            ):
                raise TransitionError("ENVIRONMENT_MISMATCH", "source digests missing")
            if disc_source == retest_source:
                raise TransitionError("ENVIRONMENT_MISMATCH", "source tree did not change")
        else:
            candidates: list[str] = []
            if retest_environment_digest is not None:
                candidates.append(retest_environment_digest)
            run_digest = run.get("environment_digest")
            if isinstance(run_digest, str) and run_digest:
                candidates.append(run_digest)
            if not candidates or any(c != discovery_digest for c in candidates):
                raise TransitionError("ENVIRONMENT_MISMATCH", "retest environment differs from discovery")

        if not isinstance(retest_evidence_refs, list) or not retest_evidence_refs:
            raise TransitionError("RETEST_EVIDENCE_REQUIRED", "retest evidence refs required")
        discovery_refs = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
        discovery_actions: set[str] = set()
        for ref in discovery_refs:
            artifact = self.store.get("evidence", ref)
            if isinstance(artifact, dict):
                action_id = self._action_id(artifact)
                if action_id:
                    discovery_actions.add(action_id)
        existing = set(finding.evidence_refs)
        for ref in retest_evidence_refs:
            artifact = self._require_artifact(ref, finding.engagement_id, finding.tenant_id)
            if ref in existing:
                raise TransitionError("VALIDATION_EVIDENCE_NOT_INDEPENDENT", ref)
            action_id = self._action_id(artifact)
            if not action_id or action_id in discovery_actions:
                raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", ref)
        if PROOF_ORDER[effective_proof] < _VERIFYING_LEVEL:
            raise TransitionError("PROOF_TOO_WEAK", effective_proof)

    # -- proof strength upgrade ----------------------------------------------

    def record_proof(
        self,
        finding_id: str,
        *,
        proof_level: str,
        actor: str,
        run_id: str | None,
        verification_evidence_refs: list[str] | None,
        verification_action_id: str | None = None,
        reason: str = "",
    ) -> Finding:
        """Upgrade a VALIDATED finding to IMPACT_DEMONSTRATED with proof evidence.

        The proof must come from at least two distinct trusted proof actions
        (``proof.lab_demo`` or ``proof.harness``), none of them a discovery
        action, run by distinct actors, with
        hash-valid evidence from this finding showing demonstrated impact and
        verified sandbox cleanup.  The recording actor must be one of the
        proof actors (the verifier).  Status does not change.
        """
        data = self.store.get("findings", finding_id)
        if not isinstance(data, dict):
            raise TransitionError("FINDING_NOT_FOUND", finding_id)
        finding = Finding.from_dict(data)
        now = utc_now()
        if finding.status != FindingStatus.VALIDATED.value:
            raise TransitionError("ILLEGAL_TRANSITION", f"{finding.status} -> proof upgrade")
        if proof_level not in _VALID_PROOF or proof_level != ProofLevel.IMPACT_DEMONSTRATED.value:
            raise TransitionError("PROOF_LEVEL_INVALID", str(proof_level))
        current_rank = PROOF_ORDER.get(finding.proof_level, -1)
        if PROOF_ORDER[proof_level] <= current_rank:
            raise TransitionError("PROOF_LEVEL_DOWNGRADE", f"{finding.proof_level} -> {proof_level}")
        if not isinstance(run_id, str) or not run_id.strip():
            raise TransitionError("VALIDATION_RUN_REQUIRED", "run_id is required")
        if (
            not isinstance(actor, str)
            or not actor.strip()
            or actor == finding.created_by
            or not actor.startswith(("agent:", "user:", "operator:"))
        ):
            raise TransitionError("SELF_VERIFICATION_FORBIDDEN", str(actor))
        if not isinstance(verification_evidence_refs, list) or not verification_evidence_refs:
            raise TransitionError("VALIDATION_EVIDENCE_REQUIRED", "proof evidence refs required")

        discovery_refs = set(finding.evidence_refs) - set(finding.verification_evidence_refs)
        discovery_actions: set[str] = set()
        for ref in discovery_refs:
            artifact = self.store.get("evidence", ref)
            if isinstance(artifact, dict):
                action_id = self._action_id(artifact)
                if action_id:
                    discovery_actions.add(action_id)

        artifacts: dict[str, dict] = {}
        for ref in verification_evidence_refs:
            try:
                artifact = self._require_artifact(ref, finding.engagement_id, finding.tenant_id)
            except FindingError as exc:
                raise TransitionError(exc.code, exc.message) from exc
            if ref in finding.verification_evidence_refs:
                raise TransitionError("VALIDATION_EVIDENCE_NOT_INDEPENDENT", ref)
            action_id = self._action_id(artifact)
            if not action_id or action_id in discovery_actions:
                raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", ref)
            artifacts[ref] = artifact

        proof_artifacts: list[tuple[str, dict]] = []
        for ref, artifact in artifacts.items():
            source = artifact.get("source") if isinstance(artifact.get("source"), dict) else {}
            if str(source.get("tool") or "") in PROOF_TOOLS:
                proof_artifacts.append((ref, artifact))
        proof_action_ids = {self._action_id(artifact) for _, artifact in proof_artifacts}
        proof_action_ids.discard("")
        if len(proof_action_ids) < 2:
            raise TransitionError(
                "VALIDATION_ACTION_NOT_INDEPENDENT",
                "proof needs at least two distinct independent proof actions",
            )
        proof_actors: set[str] = set()
        for _, artifact in proof_artifacts:
            source = artifact.get("source") if isinstance(artifact.get("source"), dict) else {}
            proof_actors.add(str(source.get("actor") or artifact.get("actor") or ""))
        proof_actors.discard("")
        if len(proof_actors) < 2:
            raise TransitionError(
                "VALIDATION_ACTION_NOT_INDEPENDENT",
                "proof actions must come from distinct actors (prover and verifier)",
            )
        if actor not in proof_actors:
            raise TransitionError(
                "SELF_VERIFICATION_FORBIDDEN",
                "recording actor must be one of the independent proof actors",
            )
        if verification_action_id is not None:
            if not verification_action_id or verification_action_id not in proof_action_ids:
                raise TransitionError("VALIDATION_ACTION_NOT_INDEPENDENT", str(verification_action_id))

        # Evidence before severity: the trusted layer reads the proof artifacts
        # and verifies the impact claim itself; it never accepts an action id or
        # tool name as proof.
        expected_rule = str((finding.location or {}).get("rule_id") or "")
        validated_proof_actions: set[str] = set()
        for ref, artifact in proof_artifacts:
            try:
                payload = json.loads(self.evidence_store.get_redacted_text(artifact))
            except Exception as exc:
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: unreadable evidence") from exc
            if not isinstance(payload, dict):
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: evidence is not an object")
            if payload.get("cleanup") != "sandbox_destroyed":
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: cleanup not verified")
            if not expected_rule or payload.get("rule_id") != expected_rule:
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: rule mismatch")
            if payload.get("asset") != finding.asset:
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: asset mismatch")
            if payload.get("finding_id") != finding.finding_id:
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: finding mismatch")
            canary = payload.get("canary")
            if not isinstance(canary, str) or not canary:
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: canary missing")
            source_tool = str((artifact.get("source") or {}).get("tool") or "")
            if source_tool == "proof.harness":
                from aegis.proof_harnesses import (
                    proof_plugin,
                    proof_plugin_allows_finding,
                    verify_harness_payload,
                )

                ok, reason = verify_harness_payload(payload)
                if not ok:
                    raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: {reason}")
                plugin = proof_plugin(str(payload.get("plugin") or ""))
                finding_class = str(getattr(finding, "vulnerability_class", "") or "")
                if plugin is None or plugin.tool != "proof.harness":
                    raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: PROOF_PLUGIN_UNKNOWN")
                if not proof_plugin_allows_finding(plugin, expected_rule, finding_class):
                    raise TransitionError(
                        "PROOF_EVIDENCE_INVALID", f"{ref}: PROOF_PLUGIN_CLASS_MISMATCH"
                    )
                # Non-impact oracles (reflection/status checks) may corroborate or
                # reproduce a finding but must never upgrade it to
                # IMPACT_DEMONSTRATED.  The verification above and this capability
                # check are both required; fail closed if either disagrees.
                if not plugin.impact_capable or plugin.max_proof_level != "IMPACT_DEMONSTRATED":
                    raise TransitionError(
                        "PROOF_EVIDENCE_INVALID", f"{ref}: PROOF_IMPACT_UNSUPPORTED"
                    )
            elif source_tool == "proof.lab_demo":
                # Lab demo evidence is validated by the existing fields above;
                # its declared contract and artifact hashes come from the trusted
                # plugin declaration and the content-addressed artifact record.
                if not isinstance(artifact.get("sha256"), str) or not artifact.get("sha256"):
                    raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: artifact hash missing")
                if not isinstance(artifact.get("redacted_sha256"), str) or not artifact.get("redacted_sha256"):
                    raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: redacted artifact hash missing")
            if payload.get("impact_demonstrated") is not True:
                raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: impact not demonstrated")
            artifact_hashes = payload.get("artifact_hashes")
            if isinstance(artifact_hashes, dict) and "evidence_sha256" in artifact_hashes:
                if artifact_hashes.get("evidence_sha256") != artifact.get("sha256"):
                    raise TransitionError("PROOF_EVIDENCE_INVALID", f"{ref}: evidence hash mismatch")
            validated_proof_actions.add(self._action_id(artifact))
        if len(validated_proof_actions) < 2:
            raise TransitionError(
                "VALIDATION_ACTION_NOT_INDEPENDENT",
                "valid proof evidence needs two independent proof actions",
            )

        for ref in verification_evidence_refs:
            if ref not in finding.evidence_refs:
                finding.evidence_refs.append(ref)
            if ref not in finding.verification_evidence_refs:
                finding.verification_evidence_refs.append(ref)
        finding.proof_level = proof_level
        finding.updated_at = now
        entry: dict[str, Any] = {
            "event": "proof_upgraded",
            "from": finding.status,
            "to": finding.status,
            "from_status": finding.status,
            "to_status": finding.status,
            "actor": actor,
            "at": now,
            "reason": reason,
            "proof_level": proof_level,
            "run_id": run_id,
            "evidence_refs": list(verification_evidence_refs),
        }
        finding.history.append(entry)
        self._persist(finding)
        self._event(
            finding.engagement_id,
            finding.tenant_id,
            "finding.proof_upgraded",
            actor,
            {
                "finding_id": finding.finding_id,
                "status": finding.status,
                "proof_level": finding.proof_level,
                "actor": actor,
                "reason": reason,
                "run_id": run_id,
                "evidence_refs": list(verification_evidence_refs),
                "action_ids": sorted(proof_action_ids),
            },
        )
        return finding
