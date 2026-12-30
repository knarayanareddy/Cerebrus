"""Independent R3 proof validation for lab-only impact demonstration.

``ProofRunner.prepare`` builds two distinct ``proof.lab_demo`` actions (a prover
and a proof verifier).  Each needs its own signed strong approval.  When both
execute and produce valid, impact-demonstrating evidence, the finding proof
level is upgraded to ``IMPACT_DEMONSTRATED`` through
:meth:`aegis.findings.FindingService.record_proof`.
"""
from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from aegis.findings import FindingError, TransitionError
from aegis.models import Action, FindingStatus, ProofLevel, new_id, utc_now
from aegis.proof_harnesses import plugin_contract_summary, proof_plugin_for_tool
from aegis.roe import roe_hash
from aegis.scope import parse_url
from aegis.tools import default_registry
from aegis.tools_active import LAB_APP_SHA256, LOOPBACK_HOSTS, SUPPORTED_PROOF_RULES, lab_app_info

DEFAULT_PROOF_URL = "http://127.0.0.1:8080/"


class ProofError(Exception):
    """Raised for invalid proof requests (not for policy or tool denials)."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


def _action_from_doc(doc: dict) -> Action:
    return Action(
        id=str(doc["id"]),
        tenant_id=str(doc["tenant_id"]),
        engagement_id=str(doc["engagement_id"]),
        objective_id=str(doc.get("objective_id") or ""),
        intent_id=str(doc.get("intent_id") or ""),
        tool=str(doc["tool"]),
        parameters=dict(doc.get("parameters") or {}),
        actor=str(doc.get("actor") or "unknown"),
        created_at=str(doc.get("created_at") or utc_now()),
        agent_risk_hint=doc.get("agent_risk_hint"),
    )


class ProofRunner:
    """Prepare and execute the two independent R3 proof actions."""

    def __init__(
        self,
        store: Any,
        evidence_store: Any,
        findings: Any,
        broker_factory: Any,
        roe: Any,
        asset_roots: dict[str, str],
        registry: Any = None,
        run_id: str | None = None,
        actor_prover: str = "agent:prover",
        actor_verifier: str = "agent:proof_verifier",
        url: str | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.findings = findings
        self.broker_factory = broker_factory
        self.roe = roe
        self.asset_roots = dict(asset_roots or {})
        self.registry = registry or default_registry()
        self.run_id = run_id
        self.actor_prover = actor_prover
        self.actor_verifier = actor_verifier
        self.url = url

    def _broker(self) -> Any:
        if callable(self.broker_factory):
            return self.broker_factory()
        return self.broker_factory

    def _load_finding(self, finding_id: str) -> Any:
        try:
            return self.findings.get(finding_id)
        except FindingError as exc:
            raise ProofError(exc.code, exc.message) from exc

    def _proof_url(self, finding: Any) -> str:
        candidate = self.url or (finding.location or {}).get("url") or DEFAULT_PROOF_URL
        parsed = parse_url(candidate) if isinstance(candidate, str) else None
        if parsed is None:
            raise ProofError("MALFORMED_TARGET", "proof url must be http(s)")
        if parsed.host not in LOOPBACK_HOSTS:
            raise ProofError("LAB_ONLY_TARGET", "R3 proof validation is allowed only on loopback")
        return parsed.url

    def _new_action(
        self, finding: Any, role_actor: str, asset: str, url: str, rule_id: str, source_sha256: str
    ) -> Action:
        canary = "AEGIS" + secrets.token_hex(6)
        return Action(
            id=new_id("act"),
            tenant_id=finding.tenant_id,
            engagement_id=finding.engagement_id,
            objective_id="",
            intent_id="",
            tool="proof.lab_demo",
            parameters={
                "asset": asset,
                "url": url,
                "rule_id": rule_id,
                "finding_id": finding.finding_id,
                "source_sha256": source_sha256,
                "canary": canary,
            },
            actor=role_actor,
        )

    def prepare(self, finding_id: str) -> dict:
        """Create and store the two proof actions; does not execute them."""
        finding = self._load_finding(finding_id)
        if finding.status != FindingStatus.VALIDATED.value:
            raise ProofError("FINDING_NOT_VALIDATED", finding.status)
        rule_id = str((finding.location or {}).get("rule_id") or "")
        if rule_id not in SUPPORTED_PROOF_RULES:
            raise ProofError("PROOF_UNAVAILABLE", rule_id or "missing rule_id")
        asset = finding.asset
        if asset not in self.asset_roots:
            raise ProofError("ASSET_ROOT_UNKNOWN", asset)
        info = lab_app_info(Path(self.asset_roots[asset]))
        if info is None:
            raise ProofError("LAB_APP_REQUIRED", "R3 proof validation requires the bundled lab app")
        source_sha256 = info[1]
        if source_sha256 != LAB_APP_SHA256:
            raise ProofError("LAB_APP_HASH_MISMATCH", "lab app source hash does not match the pinned hash")
        url = self._proof_url(finding)
        prover = self._new_action(finding, self.actor_prover, asset, url, rule_id, source_sha256)
        verifier = self._new_action(finding, self.actor_verifier, asset, url, rule_id, source_sha256)
        if prover.id == verifier.id or prover.parameters["canary"] == verifier.parameters["canary"]:
            raise ProofError("PROOF_ACTION_NOT_INDEPENDENT")
        from aegis.policy import action_hash

        entries = []
        for role, action in (("prover", prover), ("verifier", verifier)):
            doc = action.to_dict()
            doc["outcome"] = "created"
            self.store.put(
                "actions",
                action.id,
                doc,
                tenant_id=finding.tenant_id,
                engagement_id=finding.engagement_id,
            )
            entries.append(
                {
                    "role": role,
                    "action_id": action.id,
                    "action_hash": action_hash(action),
                    "canary": action.parameters["canary"],
                    "action": action,
                    "parameters": dict(action.parameters),
                }
            )
        plugin = proof_plugin_for_tool("proof.lab_demo", rule_id)
        contract = plugin_contract_summary(plugin) if plugin is not None else None
        return {
            "finding_id": finding.finding_id,
            "rule_id": rule_id,
            "asset": asset,
            "url": url,
            "source_sha256": source_sha256,
            "actions": entries,
            "run_id": self.run_id,
            "proof_level": finding.proof_level,
            "proof_contract": contract,
        }

    def _load_action(self, action_id: str, finding: Any) -> Action:
        doc = self.store.get("actions", action_id)
        if not isinstance(doc, dict):
            raise ProofError("ACTION_NOT_FOUND", str(action_id))
        action = _action_from_doc(doc)
        if action.tool != "proof.lab_demo":
            raise ProofError("PROOF_ACTION_INVALID", "action is not proof.lab_demo")
        if action.engagement_id != finding.engagement_id or action.tenant_id != finding.tenant_id:
            raise ProofError("ENGAGEMENT_MISMATCH", str(action_id))
        if action.parameters.get("finding_id") != finding.finding_id:
            raise ProofError("FINDING_MISMATCH", "proof action is bound to a different finding")
        if action.parameters.get("asset") != finding.asset:
            raise ProofError("PROOF_ASSET_MISMATCH", str(action_id))
        if action.parameters.get("source_sha256") != LAB_APP_SHA256:
            raise ProofError("LAB_APP_HASH_MISMATCH", str(action_id))
        return action

    @staticmethod
    def _attempt_action(prepared: Action) -> Action:
        """Fresh attempt id for the same approval hash (decisions are append-only)."""
        return Action(
            id=new_id("act"),
            tenant_id=prepared.tenant_id,
            engagement_id=prepared.engagement_id,
            objective_id=prepared.objective_id,
            intent_id=prepared.intent_id,
            tool=prepared.tool,
            parameters=dict(prepared.parameters),
            actor=prepared.actor,
        )

    def _ensure_run(self, finding: Any) -> str:
        run_id = self.run_id or new_id("run")
        existing = self.store.get("runs", run_id)
        if not isinstance(existing, dict):
            now = utc_now()
            doc = {
                "run_id": run_id,
                "engagement_id": finding.engagement_id,
                "tenant_id": finding.tenant_id,
                "status": "COMPLETED",
                "kind": "proof",
                "started_at": now,
                "finished_at": now,
                "roe_revision": getattr(self.roe, "revision", 0),
                "roe_hash": roe_hash(self.roe),
                "environment_digest": finding.discovery_environment_digest,
            }
            self.store.put("runs", run_id, doc, tenant_id=finding.tenant_id, engagement_id=finding.engagement_id)
        self.run_id = run_id
        return run_id

    @staticmethod
    def _proof_output_valid(result: Any, action: Action, finding: Any) -> tuple[bool, str]:
        if result.status != "executed":
            reason = result.error or ""
            if not reason and getattr(result, "decision", None) is not None:
                codes = getattr(result.decision, "reason_codes", None) or []
                reason = codes[0] if codes else ""
            return False, reason or "NOT_EXECUTED"
        if not result.evidence_id:
            return False, "PROOF_EVIDENCE_MISSING"
        output = result.output if isinstance(result.output, dict) else {}
        if output.get("impact_demonstrated") is not True:
            return False, "IMPACT_NOT_DEMONSTRATED"
        rule_id = str((finding.location or {}).get("rule_id") or "")
        if output.get("rule_id") != rule_id:
            return False, "PROOF_RULE_MISMATCH"
        if output.get("asset") != finding.asset:
            return False, "PROOF_ASSET_MISMATCH"
        if output.get("finding_id") != finding.finding_id:
            return False, "PROOF_FINDING_MISMATCH"
        if output.get("source_sha256") != action.parameters.get("source_sha256"):
            return False, "PROOF_SOURCE_HASH_MISMATCH"
        if output.get("canary") != action.parameters.get("canary"):
            return False, "PROOF_CANARY_MISMATCH"
        if output.get("cleanup") != "sandbox_destroyed":
            return False, "PROOF_CLEANUP_UNVERIFIED"
        return True, ""

    def execute(self, finding_id: str, *, action_id_prover: str, action_id_verifier: str) -> dict:
        """Execute both approved proof actions and record the proof upgrade."""
        if not action_id_prover or not action_id_verifier or action_id_prover == action_id_verifier:
            return {"status": "failed", "proof_level": None, "evidence_refs": [], "action_ids": [],
                    "error": "PROOF_ACTION_NOT_INDEPENDENT"}
        try:
            finding = self._load_finding(finding_id)
        except ProofError as exc:
            return {"status": "failed", "proof_level": None, "evidence_refs": [], "action_ids": [], "error": exc.code}
        if finding.status != FindingStatus.VALIDATED.value:
            return {"status": "failed", "proof_level": None, "evidence_refs": [], "action_ids": [],
                    "error": "FINDING_NOT_VALIDATED"}
        try:
            prover_ref = self._load_action(action_id_prover, finding)
            verifier_ref = self._load_action(action_id_verifier, finding)
        except ProofError as exc:
            return {"status": "failed", "proof_level": None, "evidence_refs": [], "action_ids": [],
                    "error": exc.code}
        if prover_ref.parameters.get("canary") == verifier_ref.parameters.get("canary"):
            return {"status": "failed", "proof_level": None, "evidence_refs": [],
                    "action_ids": [action_id_prover, action_id_verifier],
                    "error": "PROOF_ACTION_NOT_INDEPENDENT"}
        for action in (prover_ref, verifier_ref):
            if action.parameters.get("rule_id") != (finding.location or {}).get("rule_id"):
                return {"status": "failed", "proof_level": None, "evidence_refs": [],
                        "action_ids": [action_id_prover, action_id_verifier], "error": "PROOF_RULE_MISMATCH"}
            if action.parameters.get("finding_id") != finding.finding_id:
                return {"status": "failed", "proof_level": None, "evidence_refs": [],
                        "action_ids": [action_id_prover, action_id_verifier], "error": "FINDING_MISMATCH"}
            if action.parameters.get("asset") != finding.asset:
                return {"status": "failed", "proof_level": None, "evidence_refs": [],
                        "action_ids": [action_id_prover, action_id_verifier], "error": "PROOF_ASSET_MISMATCH"}
            if action.parameters.get("source_sha256") != LAB_APP_SHA256:
                return {"status": "failed", "proof_level": None, "evidence_refs": [],
                        "action_ids": [action_id_prover, action_id_verifier], "error": "LAB_APP_HASH_MISMATCH"}
        # Executions use fresh attempt ids because decision records are keyed by
        # action id and are append-only.  Approvals bind to the action hash,
        # which excludes the id, so approvals for the prepared actions still
        # match the attempt.
        prover = self._attempt_action(prover_ref)
        verifier = self._attempt_action(verifier_ref)
        try:
            broker = self._broker()
            prover_result = broker.execute(prover)
        except Exception as exc:
            return {"status": "failed", "proof_level": None, "evidence_refs": [],
                    "action_ids": [prover.id, verifier.id], "error": "PROOF_ERROR:" + type(exc).__name__}
        action_ids = [prover.id, verifier.id]
        if prover_result.status == "pending_approval":
            return {"status": "pending_approval", "stage": "prover", "action_id": prover.id,
                    "action_hash": prover_result.decision.action_hash, "proof_level": finding.proof_level,
                    "evidence_refs": [], "action_ids": action_ids}
        valid, reason = self._proof_output_valid(prover_result, prover, finding)
        if not valid:
            return {"status": "failed", "stage": "prover", "proof_level": finding.proof_level,
                    "evidence_refs": [], "action_ids": action_ids, "error": reason}
        try:
            verifier_result = broker.execute(verifier)
        except Exception as exc:
            return {"status": "failed", "stage": "verifier", "proof_level": finding.proof_level,
                    "evidence_refs": [prover_result.evidence_id], "action_ids": action_ids,
                    "error": "PROOF_ERROR:" + type(exc).__name__}
        if verifier_result.status == "pending_approval":
            return {"status": "pending_approval", "stage": "verifier", "action_id": verifier.id,
                    "action_hash": verifier_result.decision.action_hash, "proof_level": finding.proof_level,
                    "evidence_refs": [prover_result.evidence_id], "action_ids": action_ids}
        valid2, reason2 = self._proof_output_valid(verifier_result, verifier, finding)
        if not valid2:
            return {"status": "failed", "stage": "verifier", "proof_level": finding.proof_level,
                    "evidence_refs": [prover_result.evidence_id], "action_ids": action_ids, "error": reason2}

        evidence_ids = [str(prover_result.evidence_id), str(verifier_result.evidence_id)]
        if evidence_ids[0] == evidence_ids[1]:
            return {"status": "failed", "proof_level": finding.proof_level, "evidence_refs": evidence_ids,
                    "action_ids": action_ids, "error": "PROOF_EVIDENCE_NOT_INDEPENDENT"}
        for action, evidence_id in ((prover, evidence_ids[0]), (verifier, evidence_ids[1])):
            artifact = self.store.get("evidence", evidence_id)
            if not isinstance(artifact, dict):
                return {"status": "failed", "proof_level": finding.proof_level, "evidence_refs": evidence_ids,
                        "action_ids": action_ids, "error": "PROOF_EVIDENCE_MISSING"}
            source = artifact.get("source") or {}
            if source.get("action_id") != action.id or source.get("tool") != "proof.lab_demo":
                return {"status": "failed", "proof_level": finding.proof_level, "evidence_refs": evidence_ids,
                        "action_ids": action_ids, "error": "PROOF_EVIDENCE_INVALID"}
            if not self.evidence_store.verify(artifact):
                return {"status": "failed", "proof_level": finding.proof_level, "evidence_refs": evidence_ids,
                        "action_ids": action_ids, "error": "PROOF_EVIDENCE_INVALID"}

        run_id = self._ensure_run(finding)
        try:
            updated = self.findings.record_proof(
                finding_id,
                proof_level=ProofLevel.IMPACT_DEMONSTRATED.value,
                actor=self.actor_verifier,
                run_id=run_id,
                verification_evidence_refs=evidence_ids,
                verification_action_id=verifier.id,
                reason="PROOF_DEMONSTRATED",
            )
        except (TransitionError, FindingError) as exc:
            return {"status": "failed", "proof_level": finding.proof_level, "evidence_refs": evidence_ids,
                    "action_ids": action_ids, "error": getattr(exc, "code", type(exc).__name__)}
        return {
            "status": "proved",
            "proof_level": updated.proof_level,
            "evidence_refs": evidence_ids,
            "action_ids": action_ids,
            "run_id": run_id,
            "finding_id": finding_id,
            "finding_status": updated.status,
        }


__all__ = ["DEFAULT_PROOF_URL", "ProofError", "ProofRunner"]
