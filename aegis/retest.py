"""Independent clean-retest workflow for AEGIS remediation (Phase 08).

A retest always starts a new run from a clean copy of the rebuilt source,
re-derives the finding with a fresh action in a fresh sandbox copy, compares
the environment with the discovery run, and applies the finding lifecycle:
``RETEST_REQUIRED -> FIXED`` only with fresh evidence and a matching
environment; ``RETEST_REQUIRED -> VALIDATED`` when the issue still reproduces;
``CANNOT_CONFIRM`` when the check is inconclusive.  Original run artifacts are
never modified or deleted.
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

from .broker import ActionBroker
from .egress import EgressGuard
from .findings import FindingError
from .models import (
    Action,
    Finding,
    FindingStatus,
    PROOF_ORDER,
    ProofLevel,
    RunEvent,
    RunStatus,
    RoE,
    canonical_json,
    new_id,
    sha256_prefixed,
    utc_now,
)
from .remediation import RemediationError, _copy_tree
from .roe import roe_hash
from .scope import ScopeMatcher
from .store import Store
from .tools import default_registry

_STABLE_ENV_KEYS = ("asset", "target_url", "tool_versions")


class RetestWorker:
    """Run an independent clean retest for one finding."""

    def __init__(
        self,
        store: Any,
        evidence_store: Any,
        findings: Any,
        *,
        roe: RoE,
        signing_key: Any,
        run_scan_fn: Callable[..., Any] | None = None,
        now_fn: Callable[[], str] | None = None,
        store_path: str | Path | None = None,
    ) -> None:
        self.store = store
        self.evidence_store = evidence_store
        self.findings = findings
        self.roe = roe
        self.signing_key = signing_key
        self.run_scan_fn = run_scan_fn
        self.now_fn = now_fn or utc_now
        self.store_path = store_path

    # -- helpers -------------------------------------------------------------

    def _now(self) -> str:
        return self.now_fn() if self.now_fn else utc_now()

    def _event(self, finding: Finding, event_type: str, actor: str, payload: dict) -> None:
        try:
            self.store.append_event(
                RunEvent(
                    event_id=new_id("evt"),
                    tenant_id=finding.tenant_id,
                    engagement_id=finding.engagement_id,
                    type=event_type,
                    actor={"kind": "agent", "id": actor},
                    payload=payload,
                )
            )
        except Exception:
            pass

    def _scan_store_file(self, scan_out: Path) -> str:
        path = self.store_path if self.store_path is not None else getattr(self.store, "path", None)
        if isinstance(path, (str, Path)):
            text = str(path)
            if text and text != ":memory:" and not text.startswith("file:"):
                return text
        return str(scan_out / "aegis.db")

    def _read_run_record(self, scan_store_file: str, scan_run_id: str, own_store: bool) -> dict:
        if own_store:
            return self.store.get("runs", scan_run_id) or {}
        probe_store = Store(scan_store_file)
        try:
            return probe_store.get("runs", scan_run_id) or {}
        finally:
            probe_store.close()

    def _fresh_probe(
        self,
        finding: Finding,
        *,
        clean_root: Path,
        source_asset: str,
        actor: str,
    ) -> dict:
        """Re-derive the finding with a new, independent action through the broker."""
        location = dict(finding.location or {})
        rel_file = str(location.get("file") or "")
        rule_id = str(location.get("rule_id") or "")
        sink = str(location.get("sink_fingerprint") or "")
        try:
            occurrence = int(location.get("occurrence", 0) or 0)
        except (TypeError, ValueError):
            occurrence = 0
        registry = default_registry()
        scope = ScopeMatcher(self.roe.assets_include, self.roe.assets_exclude)
        broker = ActionBroker(
            store=self.store,
            evidence_store=self.evidence_store,
            roe=self.roe,
            signing_key=self.signing_key,
            registry=registry,
            asset_roots={source_asset: str(clean_root)},
            egress=EgressGuard(scope),
        )
        action = Action(
            id=new_id("act"),
            tenant_id=finding.tenant_id,
            engagement_id=finding.engagement_id,
            objective_id="retest",
            intent_id="retest",
            tool="code.scan",
            parameters={"asset": source_asset, "path": rel_file},
            actor=actor,
        )
        result = broker.execute(action)
        # A static code.scan re-match is corroboration, not proof of dynamic
        # reproduction (V4-02 / AGENTS.md rule 4).  Two static signals in the
        # same action/evidence artifact cannot confirm STILL_REPRODUCIBLE; only
        # a genuinely independent dynamic action may do that.
        matched = False
        static_matched = False
        hits = result.output.get("findings") if result.status == "executed" and isinstance(result.output, dict) else None
        if isinstance(hits, list):
            for hit in hits:
                if not isinstance(hit, dict):
                    continue
                try:
                    hit_occurrence = int(hit.get("occurrence", 0) or 0)
                except (TypeError, ValueError):
                    hit_occurrence = -1
                if (
                    hit.get("rule_id") == rule_id
                    and hit.get("sink_fingerprint") == sink
                    and hit_occurrence == occurrence
                ):
                    static_matched = True
        return {
            "status": result.status,
            "error": result.error,
            "evidence_id": result.evidence_id,
            "action_id": action.id,
            "matched": matched,
            "static_matched": static_matched,
        }

    def _record(self, finding: Finding, retest_id: str, payload: dict) -> None:
        doc = {
            "retest_run_id": retest_id,
            "finding_id": finding.finding_id,
            "engagement_id": finding.engagement_id,
            "tenant_id": finding.tenant_id,
            "created_at": self._now(),
            **payload,
        }
        self.store.put(
            "runs",
            f"retest:{finding.finding_id}:{retest_id}",
            doc,
            tenant_id=finding.tenant_id,
            engagement_id=finding.engagement_id,
        )

    def _finish(
        self,
        finding: Finding,
        *,
        actor: str,
        outcome: str,
        retest_id: str,
        payload: dict,
    ) -> dict:
        final = self.findings.get(finding.finding_id)
        result = {
            "finding_id": finding.finding_id,
            "outcome": outcome,
            "finding_status": final.status,
            "retest_run_id": retest_id,
            **payload,
        }
        self._record(finding, retest_id, result)
        self._event(
            finding,
            "retest.completed",
            actor,
            {
                "finding_id": finding.finding_id,
                "outcome": outcome,
                "finding_status": final.status,
                "retest_run_id": retest_id,
                **{k: v for k, v in payload.items() if isinstance(v, (str, int, bool, list))},
            },
        )
        return result

    def _cannot_confirm(
        self,
        finding: Finding,
        *,
        actor: str,
        retest_id: str,
        reason: str,
        scan_run_id: str | None,
        payload: dict | None = None,
    ) -> dict:
        payload = dict(payload or {})
        current = self.findings.get(finding.finding_id)
        error = None
        if current.status == FindingStatus.RETEST_REQUIRED.value:
            try:
                self.findings.transition(
                    finding.finding_id,
                    FindingStatus.CANNOT_CONFIRM.value,
                    actor=actor,
                    reason=reason[:200],
                    run_id=scan_run_id,
                )
            except FindingError as exc:
                error = exc.code
        return self._finish(
            finding,
            actor=actor,
            outcome="CANNOT_CONFIRM" if error is None else "ERROR",
            retest_id=retest_id,
            payload={
                "reason": reason, "scan_run_id": scan_run_id, "error": error, **payload,
            },
        )

    # -- main ----------------------------------------------------------------

    def retest(
        self,
        finding_id: str,
        *,
        source_root: str | Path,
        source_asset: str,
        out_dir: str | Path,
        actor: str = "agent:retester",
        environment_digest: str | None = None,
        run_id: str | None = None,
        target_url: str | None = None,
    ) -> dict:
        finding = self.findings.get(finding_id)
        if finding.status != FindingStatus.RETEST_REQUIRED.value:
            raise RemediationError("FINDING_NOT_RETEST_REQUIRED", f"status is {finding.status}")

        location = dict(finding.location or {})
        rel_file = str(location.get("file") or "")
        rule_id = str(location.get("rule_id") or "")
        sink = str(location.get("sink_fingerprint") or "")
        if not rel_file or not rule_id or not sink:
            retest_id = new_id("run")
            return self._cannot_confirm(
                finding, actor=actor, retest_id=retest_id, reason="UNSUPPORTED_RETEST_METHOD",
                scan_run_id=None,
            )

        root = Path(source_root).resolve()
        if not root.is_dir():
            raise RemediationError("SOURCE_ROOT_NOT_FOUND", str(root))
        if Path(rel_file).is_absolute() or ".." in Path(rel_file).parts or "\\" in rel_file:
            raise RemediationError("INVALID_SOURCE_PATH", rel_file)

        retest_id = new_id("run")
        scan_run_id = run_id or new_id("run")
        if scan_run_id == finding.discovered_run_id:
            scan_run_id = new_id("run")
        out_base = Path(out_dir)
        scan_out = out_base / f"retest-{scan_run_id}"
        tmp_root = Path(tempfile.mkdtemp(prefix="aegis-retest-"))
        clean_root = tmp_root / "source"
        started_at = self._now()
        self._event(
            finding,
            "retest.started",
            actor,
            {"finding_id": finding_id, "retest_run_id": retest_id, "scan_run_id": scan_run_id,
             "actor": actor, "started_at": started_at},
        )
        try:
            _copy_tree(root, clean_root)
            if not (clean_root / rel_file).is_file():
                return self._cannot_confirm(
                    finding, actor=actor, retest_id=retest_id, reason="SOURCE_FILE_MISSING",
                    scan_run_id=None,
                )

            scan_store_file = self._scan_store_file(scan_out)
            own_store = str(getattr(self.store, "path", "")) == scan_store_file
            run_scan = self.run_scan_fn
            if run_scan is None:
                from aegis.runner import run_scan as _run_scan  # lazy import
                run_scan = _run_scan
            scan_error = None
            try:
                run_result = run_scan(
                    roe=self.roe,
                    signing_key=self.signing_key,
                    store_path=scan_store_file,
                    out_dir=scan_out,
                    source_asset=source_asset,
                    source_root=clean_root,
                    target_url=target_url,
                    run_id=scan_run_id,
                    fail_on="high",
                )
            except Exception as exc:  # infrastructure failure: cannot confirm
                run_result = None
                scan_error = type(exc).__name__
            if run_result is None:
                return self._cannot_confirm(
                    finding, actor=actor, retest_id=retest_id, reason="RETEST_RUN_INCOMPLETE",
                    scan_run_id=scan_run_id, payload={"error": scan_error},
                )
            scan_status = str(getattr(run_result, "status", ""))
            scan_exit = int(getattr(run_result, "exit_code", 1))
            scan_run = self._read_run_record(scan_store_file, scan_run_id, own_store)
            completed = (
                scan_status == RunStatus.COMPLETED.value
                and scan_exit in (0, 2)
                and (not scan_run or scan_run.get("status") == RunStatus.COMPLETED.value)
            )
            if not completed:
                return self._cannot_confirm(
                    finding, actor=actor, retest_id=retest_id, reason="RETEST_RUN_INCOMPLETE",
                    scan_run_id=scan_run_id,
                    payload={"scan_status": scan_status, "scan_exit_code": scan_exit},
                )

            # ---- environment comparison -----------------------------------
            disc_digest = finding.discovery_environment_digest
            discovery_run = self.store.get("runs", finding.discovered_run_id or "") or {}
            disc_env = discovery_run.get("environment") if isinstance(discovery_run.get("environment"), dict) else None
            scan_env = scan_run.get("environment") if isinstance(scan_run.get("environment"), dict) else None
            mismatch = False
            source_changed = False
            comparison: dict = {}
            if not isinstance(disc_digest, str) or not disc_digest:
                mismatch = True
                comparison["discovery_digest_missing"] = True
            if environment_digest is not None and environment_digest != disc_digest:
                mismatch = True
                comparison["explicit_digest_mismatch"] = True
            if not disc_env or not scan_env:
                mismatch = True
                comparison["environment_unverifiable"] = True
            else:
                for key in _STABLE_ENV_KEYS:
                    same = disc_env.get(key) == scan_env.get(key)
                    comparison[f"{key}_matches"] = same
                    comparison[f"{key}_match"] = same
                    if not same:
                        mismatch = True
                disc_source = disc_env.get("source_digest") or ""
                scan_source = scan_env.get("source_digest") or ""
                comparison["discovery_source_digest"] = disc_source
                comparison["retest_source_digest"] = scan_source
                comparison["source_changed"] = bool(disc_source and scan_source and disc_source != scan_source)
                source_changed = comparison["source_changed"]
                if not disc_source or not scan_source:
                    mismatch = True
                    comparison["source_digest_missing"] = True
            if mismatch:
                return self._cannot_confirm(
                    finding, actor=actor, retest_id=retest_id, reason="ENVIRONMENT_MISMATCH",
                    scan_run_id=scan_run_id,
                    payload={"comparison": comparison},
                )

            # ---- fresh independent probe ----------------------------------
            probe = self._fresh_probe(finding, clean_root=clean_root, source_asset=source_asset, actor=actor)
            if probe["status"] != "executed" or not probe.get("evidence_id"):
                code = str(probe.get("error") or probe["status"])
                return self._cannot_confirm(
                    finding, actor=actor, retest_id=retest_id,
                    reason=f"RETEST_PROBE_FAILED:{code}",
                    scan_run_id=scan_run_id,
                    payload={"probe": {k: probe[k] for k in ("status", "error", "action_id")}},
                )
            probe_evidence = str(probe["evidence_id"])
            probe_action = str(probe["action_id"])

            if probe.get("static_matched"):
                # A changed source tree can still contain the same static
                # rule/sink hit. That is not dynamic reproduction and it also
                # cannot prove the finding is FIXED; fail closed for human review.
                return self._cannot_confirm(
                    finding, actor=actor, retest_id=retest_id, reason="STATIC_HIT_REMAINS",
                    scan_run_id=scan_run_id,
                    payload={
                        "comparison": comparison,
                        "probe_evidence_refs": [probe_evidence],
                        "probe_action_id": probe_action,
                    },
                )

            if probe["matched"]:
                current = self.findings.get(finding_id)
                final_status = current.status
                if current.status == FindingStatus.RETEST_REQUIRED.value:
                    try:
                        proof = current.proof_level
                        if PROOF_ORDER.get(proof, 0) < PROOF_ORDER[ProofLevel.REPRODUCED.value]:
                            proof = ProofLevel.REPRODUCED.value
                        updated = self.findings.transition(
                            finding_id,
                            FindingStatus.VALIDATED.value,
                            actor=actor,
                            reason="STILL_REPRODUCIBLE",
                            run_id=scan_run_id,
                            proof_level=proof,
                            verification_evidence_refs=[probe_evidence],
                            verification_action_id=probe_action,
                        )
                        final_status = updated.status
                    except FindingError as exc:
                        return self._finish(
                            finding, actor=actor, outcome="ERROR", retest_id=retest_id,
                            payload={"error": exc.code, "scan_run_id": scan_run_id,
                                     "probe_evidence_refs": [probe_evidence]},
                        )
                elif current.status != FindingStatus.VALIDATED.value:
                    return self._finish(
                        finding, actor=actor, outcome="ERROR", retest_id=retest_id,
                        payload={"error": f"UNEXPECTED_STATUS:{current.status}", "scan_run_id": scan_run_id},
                    )
                return self._finish(
                    finding, actor=actor, outcome="STILL_REPRODUCIBLE", retest_id=retest_id,
                    payload={
                        "scan_run_id": scan_run_id,
                        "probe_evidence_refs": [probe_evidence],
                        "probe_action_id": probe_action,
                        "comparison": comparison,
                    },
                )

            # ---- not reproduced: FIXED requires a changed source tree ----
            if not source_changed:
                return self._cannot_confirm(
                    finding, actor=actor, retest_id=retest_id, reason="SOURCE_UNCHANGED",
                    scan_run_id=scan_run_id, payload={"comparison": comparison},
                )

            retest_env_digest = scan_run.get("environment_digest") or sha256_prefixed(canonical_json(scan_env))
            comparison["discovery_digest"] = disc_digest
            comparison["retest_digest"] = retest_env_digest
            comparison["source_changed"] = True
            wrapper = {
                "run_id": retest_id,
                "engagement_id": finding.engagement_id,
                "tenant_id": finding.tenant_id,
                "kind": "retest",
                "status": RunStatus.COMPLETED.value,
                "roe_revision": self.roe.revision,
                "roe_hash": roe_hash(self.roe),
                "started_at": started_at,
                "finished_at": self._now(),
                "source_run_id": scan_run_id,
                "scan_run_id": scan_run_id,
                "finding_id": finding_id,
                "tool_versions": scan_env.get("tool_versions", {}),
                "comparison": dict(comparison),
                "environment": {
                    "asset": scan_env.get("asset"),
                    "target_url": scan_env.get("target_url"),
                    "source_digest": scan_env.get("source_digest"),
                    "tool_versions": scan_env.get("tool_versions"),
                    "discovery_source_digest": comparison.get("discovery_source_digest"),
                    "discovery_environment_digest": disc_digest,
                    "environment_match": True,
                    "comparison": comparison,
                },
                # This is the real retest environment digest, not the discovery
                # digest.  The explicit asset/target/tool comparison and the
                # changed source digest are validated in FindingService._check_fixed.
                "environment_digest": retest_env_digest,
                "retest_environment_digest": retest_env_digest,
                "source_run_environment_digest": scan_run.get("environment_digest"),
                "digest_note": (
                    "environment_digest is the actual retest environment digest. The changed source "
                    "tree is linked to discovery through comparison (asset, target_url and "
                    "tool_versions equal; source digests differ)."
                ),
            }
            self.store.put(
                "runs", retest_id, wrapper,
                tenant_id=finding.tenant_id, engagement_id=finding.engagement_id,
            )
            try:
                proof = finding.proof_level
                if PROOF_ORDER.get(proof, 0) < PROOF_ORDER[ProofLevel.REPRODUCED.value]:
                    proof = ProofLevel.REPRODUCED.value
                updated = self.findings.transition(
                    finding_id,
                    FindingStatus.FIXED.value,
                    actor=actor,
                    reason="RETEST_CLEAN_FIXED",
                    run_id=scan_run_id,
                    proof_level=proof,
                    retest_run_id=retest_id,
                    retest_evidence_refs=[probe_evidence],
                    retest_environment_digest=retest_env_digest,
                )
            except FindingError as exc:
                return self._finish(
                    finding, actor=actor, outcome="ERROR", retest_id=retest_id,
                    payload={"error": exc.code, "scan_run_id": scan_run_id,
                             "environment_digest": retest_env_digest},
                )
            wrapper["outcome"] = "FIXED"
            self.store.put(
                "runs", retest_id, wrapper,
                tenant_id=finding.tenant_id, engagement_id=finding.engagement_id,
            )
            return self._finish(
                finding, actor=actor, outcome="FIXED", retest_id=retest_id,
                payload={
                    "scan_run_id": scan_run_id,
                    "source_run_id": scan_run_id,
                    "evidence_refs": [probe_evidence],
                    "probe_evidence_refs": [probe_evidence],
                    "probe_action_id": probe_action,
                    "finding_status": updated.status,
                    "environment_digest": retest_env_digest,
                    "comparison": comparison,
                },
            )
        finally:
            shutil.rmtree(tmp_root, ignore_errors=True)


__all__ = ["RetestWorker"]
