"""Single-agent vertical slice runner for AEGIS v1.0.

Flow: validate RoE -> pre-flight scope/egress (zero target traffic on deny) ->
persist engagement/assets/objectives -> run deterministic specialists through
the action broker -> enforce coverage -> write reports, manifest, and a signed
evidence bundle -> return a documented exit code.

Exit precedence (highest first): INFRA(1) > POLICY(3) > CANCELLED(4) >
PAUSED(7) > INCOMPLETE(6) > FINDINGS(2) > CLEAN(0).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from aegis import __version__
from aegis.baseline import BaselineError, split_by_baseline, validate_baseline, verify_baseline
from aegis.crypto import SigningKey, coerce_signing_key, derive_key
from aegis.agents import (
    AgentContext,
    CodeAuditorAgent,
    ReconAgent,
    VerifierAgent,
    WebTesterAgent,
)
from aegis.broker import ActionBroker
from aegis.coverage import (
    CoverageLedger,
    record_scan_accounting,
    scan_accounting,
    truncation_reasons,
)
from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.findings import FindingService
from aegis.models import (
    CONFIRMED_STATUSES,
    PROOF_ORDER,
    EXIT_CANCELLED,
    EXIT_CLEAN,
    EXIT_FINDINGS,
    EXIT_INCOMPLETE,
    EXIT_INFRA,
    EXIT_INVALID,
    EXIT_PAUSED,
    EXIT_POLICY,
    SEVERITY_ORDER,
    TERMINAL_COVERAGE_STATES,
    FindingStatus,
    Asset,
    Engagement,
    EvidenceArtifact,
    Objective,
    ObjectiveStatus,
    RoE,
    RunEvent,
    RunStatus,
    canonical_json,
    new_id,
    parse_ts,
    sha256_hex,
    sha256_prefixed,
    utc_now,
)
from aegis.policy import action_hash
from aegis.report import (
    build_findings_json,
    build_report_md,
    build_sarif,
    count_findings,
    finding_belongs_to_run,
    split_run_findings,
)
from aegis.roe import roe_hash, verify_roe
from aegis.scope import ScopeMatcher, extract_host, parse_url
from aegis.store import AuditWriteError, Store, append_event_with_audit_gap, audit_status
from aegis.supervisor import Supervisor
from aegis.telemetry import Telemetry
from aegis.tools import default_registry

LIMITATIONS = [
    "R0/R1 tools run in-process; R2/R3 tools use the OS namespace sandbox when available and fail closed otherwise",
    "rule-based defaults need no LLM; optional LLM specialists are never authoritative",
    "proof max REPRODUCED in the default scan; IMPACT_DEMONSTRATED only via an explicit R3 proof with strong approvals",
    "scope is host/CIDR/repo by default; optional signed-RoE entries add port, protocol and HTTP-method limits",
    "remediation opens draft pull requests only; a human owns review, merge and deployment",
    "raw evidence may contain secrets; reports use redacted copies; evidence encryption at rest is optional",
    "operator key may be HMAC-SHA256 or Ed25519; HMAC shares one key between approver and verifier",
]

OBJECTIVE_TRANSITIONS: dict[str, set[str]] = {
    ObjectiveStatus.PENDING.value: {
        ObjectiveStatus.IN_PROGRESS.value,
        ObjectiveStatus.SKIPPED.value,
        ObjectiveStatus.CANCELLED.value,
    },
    ObjectiveStatus.IN_PROGRESS.value: {
        ObjectiveStatus.DONE.value,
        ObjectiveStatus.BLOCKED.value,
        ObjectiveStatus.CANCELLED.value,
    },
    ObjectiveStatus.BLOCKED.value: {ObjectiveStatus.IN_PROGRESS.value},
    ObjectiveStatus.DONE.value: set(),
    ObjectiveStatus.SKIPPED.value: set(),
    ObjectiveStatus.CANCELLED.value: set(),
}

AGENT_ROLES = ("recon", "code_audit", "web_test", "verify")
CODE_DIR_EXCLUDES = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build"}


# ---------------------------------------------------------------------------
# Public types
# ---------------------------------------------------------------------------


class RunControl:
    """In-process pause / resume / cancel control checked between objectives."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = "run"

    def pause(self) -> None:
        with self._lock:
            if self._state == "run":
                self._state = "pause"

    def resume(self) -> None:
        with self._lock:
            if self._state == "pause":
                self._state = "run"

    def cancel(self) -> None:
        with self._lock:
            self._state = "cancel"

    def check(self) -> str:
        with self._lock:
            return self._state


class FileRunControl:
    """Cross-process pause / resume / cancel control backed by a JSON file.

    The runner and the CLI read and write ``<run dir>/.control.json``.  A missing
    or unreadable file means ``run``; only the explicit states ``pause`` and
    ``cancel`` change behavior, so corruption can never silently cancel a run.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _write(self, state: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = (json.dumps({"state": state, "requested_at": utc_now()}, sort_keys=True) + "\n").encode("utf-8")
        tmp = self.path.with_name(f".{self.path.name}.tmp-{os.getpid()}")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def pause(self) -> None:
        self._write("pause")

    def resume(self) -> None:
        self._write("run")

    def cancel(self) -> None:
        self._write("cancel")

    def check(self) -> str:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError:
            return "run"
        try:
            data = json.loads(raw)
        except ValueError:
            return "run"
        state = data.get("state") if isinstance(data, dict) else None
        return state if state in ("pause", "cancel") else "run"


@dataclass
class RunResult:
    run_id: str
    engagement_id: str
    status: str
    exit_code: int
    finding_ids: list[str] = field(default_factory=list)
    confirmed_findings: int = 0
    out_dir: str = ""
    manifest: dict | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "engagement_id": self.engagement_id,
            "status": self.status,
            "exit_code": self.exit_code,
            "finding_ids": list(self.finding_ids),
            "confirmed_findings": self.confirmed_findings,
            "out_dir": self.out_dir,
            "error": self.error,
        }


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------


def _mkdir_private(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


class OutputWriteError(RuntimeError):
    """Report/bundle publication failed; a FAILED manifest was written."""


def _write_atomic(path: Path, data: str | bytes, mode: int = 0o600) -> None:
    payload = data.encode("utf-8") if isinstance(data, str) else data
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, path)


SOURCE_DIGEST_MAX_WALK_ENTRIES = 50_000
SOURCE_DIGEST_MAX_WALK_SECONDS = 10.0


def _source_digest_with_details(
    root: Path | None,
    max_files: int = 500,
    max_bytes: int = 20_000_000,
    max_walk_entries: int = SOURCE_DIGEST_MAX_WALK_ENTRIES,
    max_walk_seconds: float = SOURCE_DIGEST_MAX_WALK_SECONDS,
) -> tuple[str, dict]:
    """Stable digest of the mounted source tree plus visible cap accounting.

    The digest value is unchanged for any tree.  The returned details record
    files that were skipped because of size, total-byte, unreadable, file-count
    or walk-budget caps so a truncated digest cannot look complete.  The walk
    is bounded so a huge or slow tree cannot stall the runner.
    """
    details: dict = {
        "discovered": 0,
        "hashed": 0,
        "unscanned": 0,
        "truncated": False,
        "walk_budget_hit": False,
        "skipped": {
            "over_file_size_cap": 0,
            "over_total_byte_cap": 0,
            "max_files_cap": 0,
            "unreadable": 0,
            "walk_budget": 0,
        },
    }
    if root is None or not root.is_dir():
        return "", details
    entries: list[str] = []
    total = 0
    visited = 0
    skipped = details["skipped"]
    deadline = time.monotonic() + max_walk_seconds if max_walk_seconds and max_walk_seconds > 0 else None
    for current, dirs, files in os.walk(root, followlinks=False):
        visited += len(dirs) + len(files)
        if visited > max_walk_entries or (deadline is not None and time.monotonic() > deadline):
            # Remaining entries/directories were not walked.
            skipped["walk_budget"] += 1
            details["walk_budget_hit"] = True
            break
        dirs[:] = sorted(d for d in dirs if d not in CODE_DIR_EXCLUDES and not (Path(current) / d).is_symlink())
        for name in sorted(files):
            file_path = Path(current) / name
            if file_path.is_symlink() or not file_path.is_file():
                continue
            details["discovered"] += 1
            try:
                size = file_path.stat().st_size
            except OSError:
                skipped["unreadable"] += 1
                continue
            if size > 1_000_000:
                skipped["over_file_size_cap"] += 1
                continue
            if total + size > max_bytes:
                skipped["over_total_byte_cap"] += 1
                continue
            if len(entries) >= max_files:
                skipped["max_files_cap"] += 1
                continue
            try:
                data = file_path.read_bytes()
            except OSError:
                skipped["unreadable"] += 1
                continue
            total += size
            rel = file_path.relative_to(root).as_posix()
            entries.append(f"{rel}:{sha256_hex(data)}")
    details["hashed"] = len(entries)
    details["unscanned"] = sum(int(value) for value in skipped.values())
    details["truncated"] = details["unscanned"] > 0
    return sha256_prefixed(canonical_json(entries)), details


def _source_digest(root: Path, max_files: int = 500, max_bytes: int = 20_000_000) -> str:
    """Stable digest of the mounted source tree (paths + file content hashes)."""
    digest, _details = _source_digest_with_details(root, max_files=max_files, max_bytes=max_bytes)
    return digest


# ---------------------------------------------------------------------------
# Events and objectives
# ---------------------------------------------------------------------------


def _event(
    store: Store,
    *,
    engagement_id: str,
    tenant_id: str,
    type_: str,
    payload: dict,
    objective_id: str | None = None,
    action_id: str | None = None,
    actor: dict | None = None,
) -> str | None:
    """Append a run event or return a durable audit-gap marker id.

    Raises AuditWriteError only when both the event and its durable marker
    cannot be written (fail closed, never silently drop an event).
    """
    return append_event_with_audit_gap(
        store,
        RunEvent(
            event_id=new_id("evt"),
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            type=type_,
            occurred_at=utc_now(),
            objective_id=objective_id,
            action_id=action_id,
            actor=actor or {"kind": "system", "id": "aegis-runner"},
            payload=payload,
        ),
        source="aegis-runner",
    )


def _save_objective(store: Store, doc: dict, tenant_id: str, engagement_id: str) -> None:
    doc["updated_at"] = utc_now()
    store.put("objectives", doc["objective_id"], doc, tenant_id=tenant_id, engagement_id=engagement_id)


def _move_objective(
    store: Store,
    doc: dict,
    to_status: str,
    *,
    tenant_id: str,
    engagement_id: str,
    actor: dict | None = None,
    note: str = "",
) -> str | None:
    """Apply a legal objective transition and persist it.  Raises ValueError when illegal.

    Returns None when no event is needed, otherwise the durable audit-gap marker
    id returned by the event write (None when the event was appended cleanly).
    """
    current = doc.get("status")
    if to_status == current:
        return None
    if to_status not in OBJECTIVE_TRANSITIONS.get(str(current), set()):
        raise ValueError(f"ILLEGAL_OBJECTIVE_TRANSITION:{current}->{to_status}")
    doc["status"] = to_status
    _save_objective(store, doc, tenant_id, engagement_id)
    if to_status == ObjectiveStatus.IN_PROGRESS.value:
        event_type = "objective.started"
    elif to_status == ObjectiveStatus.DONE.value:
        event_type = "objective.completed"
    elif to_status == ObjectiveStatus.BLOCKED.value:
        event_type = "objective.blocked"
    else:
        return None
    payload = {"role": doc.get("role"), "title": doc.get("title"), "status": to_status}
    if note:
        payload["note"] = note
    return _event(
        store,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        type_=event_type,
        payload=payload,
        objective_id=doc["objective_id"],
        actor=actor,
    )


def _new_objectives(run_id: str, tenant_id: str, engagement_id: str) -> list[dict]:
    specs = [
        ("recon", "Recon: list source files and observe the target root", "Recon"),
        ("code_audit", "Code audit: run deterministic static rules over source files", "Code auditor"),
        ("web_test", "Web test: analyze passive HTTP headers and cookies", "Web tester"),
        ("verify", "Verify: independently re-derive DRAFT findings", "Verifier"),
        ("report", "Report: write manifest, findings, SARIF, Markdown, evidence bundle", "Reporter"),
    ]
    docs: list[dict] = []
    previous: str | None = None
    for role, title, description in specs:
        obj = Objective(
            objective_id=new_id("obj"),
            tenant_id=tenant_id,
            engagement_id=engagement_id,
            run_id=run_id,
            role=role,
            title=title,
            description=description,
            depends_on=[previous] if previous else [],
        )
        doc = obj.to_dict()
        docs.append(doc)
        previous = obj.objective_id
    return docs


# ---------------------------------------------------------------------------
# Agent wrappers
# ---------------------------------------------------------------------------


def _agent_for(role: str) -> Any:
    if role == "recon":
        return ReconAgent()
    if role == "code_audit":
        return CodeAuditorAgent()
    if role == "web_test":
        return WebTesterAgent()
    if role == "verify":
        return VerifierAgent()
    raise ValueError(f"UNKNOWN_ROLE:{role}")


def _collect_actions(bucket: dict[str, dict], entries: Any) -> None:
    for entry in entries or []:
        if isinstance(entry, dict) and entry.get("action_id"):
            bucket.setdefault(str(entry["action_id"]), {
                "action_id": str(entry.get("action_id")),
                "tool": entry.get("tool"),
                "reason_codes": list(entry.get("reason_codes") or []),
            })


# ---------------------------------------------------------------------------
# Output writing
# ---------------------------------------------------------------------------


def _is_reportable(finding: Any) -> bool:
    """True for confirmed findings and corroborated static findings.

    Corroborated findings are reportable for fail-on/exit gates, but they are
    not counted as confirmed until an independent second signal reaches
    REPRODUCED.
    """
    if finding.status in CONFIRMED_STATUSES:
        return True
    return (
        finding.status in (FindingStatus.TRIAGE.value, FindingStatus.RETEST_REQUIRED.value)
        and PROOF_ORDER.get(str(finding.proof_level), 0) >= PROOF_ORDER["CORROBORATED"]
    )


def _run_parameters(source_asset: str, canonical_target: str, fail_on: str, engine: str) -> dict:
    # Default deterministic runs keep the v1 manifest shape; only a non-default
    # engine adds its name to the parameters.
    params = {"source_asset": source_asset, "target_url": canonical_target, "fail_on": fail_on}
    if engine != "deterministic":
        params["engine"] = engine
    return params


def _carried_over_entry(finding: Any) -> dict:
    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "proof_level": finding.proof_level,
        "asset": finding.asset,
        "discovered_run_id": finding.discovered_run_id,
        "validated_run_id": finding.validated_run_id,
    }


def _run_evidence_artifacts(
    store: Store,
    evidence_store: EvidenceStore,
    *,
    engagement_id: str,
    tenant_id: str,
    run_id: str,
    run_findings: list[Any],
) -> list[EvidenceArtifact]:
    """Artifacts produced by this run's actions plus this run's finding refs.

    Evidence from earlier runs (other objectives / other evidence-store roots)
    is never part of this run's bundle.
    """
    run_objectives = {
        str(doc.get("objective_id"))
        for doc in store.list("objectives", engagement_id=engagement_id, tenant_id=tenant_id)
        if doc.get("run_id") == run_id
    }
    run_actions = {
        str(doc.get("id"))
        for doc in store.list("actions", engagement_id=engagement_id, tenant_id=tenant_id)
        if str(doc.get("objective_id")) in run_objectives
    }
    artifacts: dict[str, EvidenceArtifact] = {}
    for item in store.list("evidence", engagement_id=engagement_id, tenant_id=tenant_id):
        source = item.get("source") or {}
        if str(source.get("action_id") or "") not in run_actions:
            continue
        artifact = EvidenceArtifact.from_dict(item)
        if not evidence_store.verify(artifact):
            raise RuntimeError(f"EVIDENCE_INVALID: {artifact.evidence_id} is missing or corrupt in this run's evidence store")
        artifacts[artifact.evidence_id] = artifact
    # Evidence referenced by this run's findings (verification evidence, etc.).
    for finding in run_findings:
        refs = list(finding.evidence_refs or []) + list(finding.verification_evidence_refs or [])
        for ref in refs:
            if ref in artifacts:
                continue
            item = store.get("evidence", ref)
            if not isinstance(item, dict):
                continue
            if item.get("engagement_id") != engagement_id or item.get("tenant_id") != tenant_id:
                continue
            artifact = EvidenceArtifact.from_dict(item)
            if evidence_store.verify(artifact):
                artifacts[artifact.evidence_id] = artifact
    return [artifacts[key] for key in sorted(artifacts)]


def _write_outputs(
    *,
    out_dir: Path,
    store: Any,
    evidence_store: EvidenceStore,
    findings_service: FindingService,
    ledger: CoverageLedger,
    roe: RoE,
    signing_key: Any,
    run_id: str,
    tenant_id: str,
    status: str,
    exit_code: int,
    environment: dict,
    environment_digest: str,
    expected_coverage: dict[str, list[str]],
    incomplete_reasons: list[str],
    denied_actions: list[dict],
    pending_approvals: list[dict],
    parameters: dict,
    tools: list[dict],
    budget: Any,
    started_at: str,
    finished_at: str,
    report_objective: dict | None = None,
    baseline: dict | None = None,
    encryption: str | None = None,
    lease_check: Any | None = None,
    forced_audit_error: str = "",
) -> dict:
    """Write report.md, findings.json, findings.sarif, bundle, and run-manifest.json.

    Artifacts are staged in a temporary directory inside out_dir and published
    atomically only after the evidence bundle export succeeds.  On failure a
    FAILED manifest is written and OutputWriteError is raised.
    """
    engagement_id = roe.engagement_id
    all_findings = findings_service.list(engagement_id, tenant_id)
    run_findings, carried = split_run_findings(all_findings, run_id)
    kept_findings, suppressed_findings, baseline_summary = split_by_baseline(run_findings, baseline)
    counts = count_findings(kept_findings)
    unaccounted = ledger.unaccounted(engagement_id, expected_coverage, tenant_id=tenant_id)
    coverage = ledger.summary(engagement_id, tenant_id=tenant_id)
    roe_h = roe_hash(roe)

    accounting_docs = scan_accounting(store, engagement_id, tenant_id=tenant_id, run_id=run_id)
    accounting_reasons = truncation_reasons(accounting_docs)
    incomplete_all = list(incomplete_reasons)
    for reason in accounting_reasons:
        if reason not in incomplete_all:
            incomplete_all.append(reason)
    audit_gaps: list[dict] = []
    audit_error = forced_audit_error
    try:
        audit_gaps = audit_status(store, tenant_id=tenant_id, engagement_id=engagement_id)["audit_gaps"]
    except Exception as exc:
        if not audit_error:
            audit_error = f"audit status unavailable: {type(exc).__name__}"
    audit_degraded = (
        bool(audit_gaps)
        or bool(audit_error)
        or any(str(reason).startswith("audit degraded:") or str(reason).startswith("audit status unavailable:")
               for reason in incomplete_all)
    )
    if audit_degraded:
        audit_reason = audit_error or f"audit degraded: {len(audit_gaps)} event(s) failed"
        if audit_reason not in incomplete_all and not any(
            str(reason).startswith("audit degraded:") or str(reason).startswith("audit status unavailable:")
            for reason in incomplete_all
        ):
            incomplete_all.append(audit_reason)
        # Audit degradation is fail-closed: every artifact and the returned exit
        # code must agree on incomplete, even when detected during output writing.
        exit_code = EXIT_INCOMPLETE

    manifest: dict = {
        "schema_version": "1.0",
        "run_id": run_id,
        "engagement_id": engagement_id,
        "tenant_id": tenant_id,
        "roe_revision": roe.revision,
        "roe_hash": roe_h,
        "status": status,
        "exit_code": exit_code,
        "started_at": started_at,
        "finished_at": finished_at,
        "versions": {"aegis": __version__, "python": platform.python_version()},
        "parameters": dict(parameters),
        "tools": list(tools),
        "budgets": budget.to_dict() if hasattr(budget, "to_dict") else dict(budget or {}),
        "counts": counts,
        "baseline": baseline_summary,
        "encryption": encryption or "none",
        "carried_over": [_carried_over_entry(f) for f in carried],
        "expected_coverage": {asset: list(dirs) for asset, dirs in expected_coverage.items()},
        "coverage": coverage,
        "coverage_unaccounted": unaccounted,
        "coverage_accounting": accounting_docs,
        "truncation_reasons": accounting_reasons,
        "audit_degraded": audit_degraded,
        "audit_gap_ids": [str(gap.get("gap_id") or "") for gap in audit_gaps if isinstance(gap, dict)],
        "audit_gaps": audit_gaps,
        "audit_status_error": audit_error,
        "incomplete_reasons": incomplete_all,
        "denied_actions": list(denied_actions),
        "pending_approvals": list(pending_approvals),
        "limitations": list(LIMITATIONS),
    }

    stage_dir = out_dir / f".staging-{run_id}-{os.getpid()}"
    try:
        if stage_dir.exists():
            shutil.rmtree(stage_dir)
        _mkdir_private(stage_dir)

        report_md = build_report_md(
            store, engagement_id, run_id, manifest=manifest, evidence_store=evidence_store, tenant_id=tenant_id,
            baseline=baseline,
        )
        findings_doc = build_findings_json(
            kept_findings, engagement_id=engagement_id, run_id=run_id, carried_over=carried,
            incomplete_reasons=incomplete_all, coverage_accounting=accounting_docs, exit_code=exit_code,
        )
        findings_doc["baseline_suppressed"] = [
            {"finding_id": f.finding_id, "dedup_key": f.dedup_key, "status": f.status}
            for f in suppressed_findings
        ]
        sarif_doc = build_sarif(
            run_findings, tool_version=__version__, run_id=run_id, baseline=baseline,
            incomplete_reasons=incomplete_all, coverage_accounting=accounting_docs, exit_code=exit_code,
        )
        _write_atomic(stage_dir / "report.md", report_md)
        _write_atomic(stage_dir / "findings.json", json.dumps(findings_doc, indent=2, ensure_ascii=False) + "\n")
        _write_atomic(stage_dir / "findings.sarif", json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n")

        # Evidence bundle for this run only (signed with the operator key).
        artifacts = _run_evidence_artifacts(
            store,
            evidence_store,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            run_id=run_id,
            run_findings=run_findings,
        )
        staged_bundle = stage_dir / "evidence-bundle"
        evidence_store.export_bundle(
            staged_bundle,
            engagement_id,
            artifacts,
            key=signing_key,
            roe_hash=roe_h,
            run_id=run_id,
            tenant_id=tenant_id,
        )

        # Publish: replace report files and the bundle, then the manifest.
        if lease_check is not None:
            lease_check()
        for name in ("report.md", "findings.json", "findings.sarif"):
            os.replace(stage_dir / name, out_dir / name)
        target_bundle = out_dir / "evidence-bundle"
        if target_bundle.exists():
            shutil.rmtree(target_bundle)
        os.replace(staged_bundle, target_bundle)
        shutil.rmtree(stage_dir, ignore_errors=True)
        if lease_check is not None:
            lease_check()
        _write_atomic(out_dir / "run-manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    except Exception as exc:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)
        lease_exc: BaseException | None = None
        if lease_check is not None:
            try:
                lease_check()
            except BaseException as le:
                lease_exc = le
        if lease_exc is not None:
            raise lease_exc from exc
        safe_error = f"{type(exc).__name__}: {exc}"[:300]
        failed_manifest = dict(manifest)
        failed_manifest.update(
            {
                "status": RunStatus.FAILED.value,
                "exit_code": EXIT_INFRA,
                "finished_at": utc_now(),
                "error": safe_error,
                "incomplete_reasons": list(manifest.get("incomplete_reasons") or []) + [f"output write failed: {safe_error}"],
            }
        )
        try:
            _write_atomic(out_dir / "run-manifest.json", json.dumps(failed_manifest, indent=2, ensure_ascii=False) + "\n")
        except Exception:
            pass
        raise OutputWriteError(safe_error) from exc

    # Report objective completes only after the report artifacts are published.
    # A gap or total failure here must not leave the just-published artifacts
    # looking clean: rewrite every output as degraded/incomplete.
    if status == RunStatus.COMPLETED.value and report_objective is not None:
        report_gap_ids: list[str] = []
        report_audit_failure = ""
        try:
            if report_objective.get("status") == ObjectiveStatus.PENDING.value:
                gap_id = _move_objective(store, report_objective, ObjectiveStatus.IN_PROGRESS.value,
                                         tenant_id=tenant_id, engagement_id=engagement_id)
                if gap_id:
                    report_gap_ids.append(gap_id)
            if report_objective.get("status") == ObjectiveStatus.IN_PROGRESS.value:
                gap_id = _move_objective(store, report_objective, ObjectiveStatus.DONE.value,
                                         tenant_id=tenant_id, engagement_id=engagement_id)
                if gap_id:
                    report_gap_ids.append(gap_id)
        except AuditWriteError as exc:
            report_audit_failure = f"audit status unavailable: {type(exc).__name__}"
        except ValueError:
            pass
        if report_gap_ids or report_audit_failure:
            reason = report_audit_failure or f"audit degraded: {len(report_gap_ids)} event(s) failed"
            rewritten_reasons = list(incomplete_reasons)
            if reason not in rewritten_reasons:
                rewritten_reasons.append(reason)
            return _write_outputs(
                out_dir=out_dir, store=store, evidence_store=evidence_store,
                findings_service=findings_service, ledger=ledger, roe=roe, signing_key=signing_key,
                run_id=run_id, tenant_id=tenant_id,
                status=RunStatus.FAILED.value if report_audit_failure else status,
                exit_code=EXIT_INCOMPLETE, environment=environment,
                environment_digest=environment_digest, expected_coverage=expected_coverage,
                incomplete_reasons=rewritten_reasons, denied_actions=denied_actions,
                pending_approvals=pending_approvals, parameters=parameters, tools=tools,
                budget=budget, started_at=started_at, finished_at=finished_at,
                report_objective=None, baseline=baseline, encryption=encryption,
                lease_check=lease_check, forced_audit_error=report_audit_failure,
            )
    return manifest


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def run_scan(
    *,
    roe: RoE,
    signing_key: bytes | SigningKey | None,
    store_path: str | Path | None = None,
    out_dir: str | Path,
    source_asset: str | None = None,
    source_root: str | Path | None = None,
    target_url: str | None = None,
    engagement_name: str = "lab-engagement",
    tenant_id: str | None = None,
    run_id: str | None = None,
    fail_on: str = "high",
    control: RunControl | FileRunControl | None = None,
    store: Any | None = None,
    encrypt_evidence: bool = False,
    baseline: dict | None = None,
    telemetry: Any | None = None,
    control_file: str | Path | None = None,
    evidence_root: str | Path | None = None,
    lease_check: Any | None = None,
    engine: str = "deterministic",
) -> RunResult:
    """Run one authorized single-agent scan.  See module docstring for exit codes."""
    lease_lost = False

    def _leased() -> None:
        nonlocal lease_lost
        if lease_check is not None:
            try:
                lease_check()
            except BaseException:
                lease_lost = True
                raise

    # ---- input validation (exit 5, no state written) -----------------------
    if not isinstance(roe, RoE):
        return RunResult(
            run_id=run_id or "", engagement_id="",
            status="invalid", exit_code=EXIT_INVALID, error="INVALID_ROE_OBJECT",
        )
    if fail_on not in SEVERITY_ORDER:
        return RunResult(
            run_id=run_id or "", engagement_id=roe.engagement_id,
            status="invalid", exit_code=EXIT_INVALID,
            error="INVALID_FAIL_ON: use critical, high, medium, low, or info",
        )
    if engine not in ("deterministic", "autonomous"):
        return RunResult(
            run_id=run_id or "", engagement_id=roe.engagement_id,
            status="invalid", exit_code=EXIT_INVALID,
            error="INVALID_ENGINE: use deterministic or autonomous",
        )
    if baseline is not None:
        try:
            validate_baseline(baseline)
            signature = baseline.get("signature") if isinstance(baseline, dict) else None
            if signature is not None:
                if not isinstance(signature, str) or not signature:
                    raise BaselineError("BASELINE_SIGNATURE_INVALID", "signature must be a non-empty string")
                if signing_key is None:
                    raise BaselineError("BASELINE_SIGNATURE_INVALID", "signed baseline requires a signing key")
                baseline_key = coerce_signing_key(signing_key)
                if not verify_baseline(baseline, baseline_key):
                    raise BaselineError("BASELINE_SIGNATURE_INVALID", "signature does not match the baseline")
        except BaselineError as exc:
            return RunResult(
                run_id=run_id or "", engagement_id=roe.engagement_id, status="invalid",
                exit_code=EXIT_INVALID, error=f"INVALID_BASELINE: {exc.code}",
            )
        except (TypeError, ValueError):
            return RunResult(
                run_id=run_id or "", engagement_id=roe.engagement_id, status="invalid",
                exit_code=EXIT_INVALID, error="INVALID_BASELINE: BASELINE_SIGNATURE_INVALID",
            )
        except Exception:
            return RunResult(
                run_id=run_id or "", engagement_id=roe.engagement_id, status="invalid",
                exit_code=EXIT_INVALID, error="INVALID_BASELINE",
            )
    tenant = tenant_id or roe.tenant_id
    out_path = Path(out_dir)
    store_file: Path | None = Path(store_path) if store_path is not None else None
    asset_roots: dict[str, str] = {}
    if source_asset:
        if not source_root:
            return RunResult(run_id=run_id or "", engagement_id=roe.engagement_id, status="invalid",
                             exit_code=EXIT_INVALID, error="SOURCE_ROOT_REQUIRED")
        root_path = Path(source_root)
        if not root_path.is_dir():
            return RunResult(run_id=run_id or "", engagement_id=roe.engagement_id, status="invalid",
                             exit_code=EXIT_INVALID, error="SOURCE_ROOT_NOT_FOUND")
        asset_roots[source_asset] = str(root_path.resolve())
    canonical_target: str | None = None
    if target_url is not None:
        parsed_target = parse_url(target_url)
        if parsed_target is None:
            canonical_target = None
        else:
            canonical_target = parsed_target.url

    _mkdir_private(out_path)
    opened_store = False
    if store is None:
        if store_file is None:
            store_file = out_path / "aegis.db"
        _mkdir_private(store_file.parent)
        store = Store(store_file)
        opened_store = True

    def _close_store() -> None:
        if opened_store:
            try:
                store.close()
            except Exception:
                pass

    try:
        coerced_key: SigningKey | None = coerce_signing_key(signing_key) if signing_key is not None else None
    except (TypeError, ValueError):
        coerced_key = None
    cipher_key: bytes | None = None
    if encrypt_evidence and coerced_key is not None:
        cipher_key = derive_key(coerced_key.material, "aegis-evidence-v1")
    evidence_store = EvidenceStore(
        Path(evidence_root) if evidence_root is not None else out_path / "evidence-store",
        cipher_key=cipher_key,
    )
    registry = default_registry()
    findings_service = FindingService(store, evidence_store)
    ledger = CoverageLedger(store)
    started_at = utc_now()
    chosen_run_id = run_id or new_id("run")
    if control is None:
        control = FileRunControl(Path(control_file) if control_file is not None else out_path / ".control.json")
    if telemetry is None:
        try:
            telemetry = Telemetry.from_env()
        except Exception:
            telemetry = None

    def _tel_span(name: str, **attrs: Any) -> Any:
        if telemetry is not None and hasattr(telemetry, "span"):
            try:
                return telemetry.span(name, attributes=attrs)
            except Exception:
                pass
        return contextlib.nullcontext()

    def _denied(reason: str, *, persist: bool = True) -> RunResult:
        _leased()
        audit_gap_ids: list[str] = []
        audit_error = ""
        try:
            gap_id = _event(store, engagement_id=roe.engagement_id, tenant_id=tenant, type_="run.failed",
                            payload={"run_id": chosen_run_id, "reason": reason, "exit_code": EXIT_POLICY})
            if gap_id:
                audit_gap_ids.append(gap_id)
        except AuditWriteError as exc:
            audit_error = f"audit status unavailable: {type(exc).__name__}"
        except Exception as exc:
            audit_error = f"audit status unavailable: {type(exc).__name__}"
        audit_gaps: list[dict] = []
        try:
            audit_state = audit_status(store, tenant_id=tenant, engagement_id=roe.engagement_id)
            audit_gaps = list(audit_state.get("audit_gaps") or [])
            for gap in audit_gaps:
                gap_id = str(gap.get("gap_id") or "")
                if gap_id and gap_id not in audit_gap_ids:
                    audit_gap_ids.append(gap_id)
        except Exception as exc:
            if not audit_error:
                audit_error = f"audit status unavailable: {type(exc).__name__}"
        audit_degraded = bool(audit_gap_ids) or bool(audit_gaps) or bool(audit_error)
        incomplete_reasons: list[str] = []
        if audit_degraded:
            incomplete_reasons.append(audit_error or f"audit degraded: {len(audit_gaps) or len(audit_gap_ids)} event(s) failed")
        effective_exit = EXIT_INCOMPLETE if audit_degraded else EXIT_POLICY
        if not persist:
            # Resume refusals must not overwrite the earlier run record or manifest.
            _close_store()
            return RunResult(
                run_id=chosen_run_id, engagement_id=roe.engagement_id, status=RunStatus.DENIED.value,
                exit_code=effective_exit, out_dir=str(out_path), manifest=_read_manifest(out_path), error=reason,
            )
        record = {
            "run_id": chosen_run_id,
            "engagement_id": roe.engagement_id,
            "tenant_id": tenant,
            "status": RunStatus.DENIED.value,
            "exit_code": effective_exit,
            "reason": reason,
            "roe_revision": roe.revision,
            "roe_hash": roe_hash(roe),
            "started_at": started_at,
            "finished_at": utc_now(),
        }
        try:
            store.put("runs", chosen_run_id, record, tenant_id=tenant, engagement_id=roe.engagement_id)
        except Exception:
            pass
        manifest = {
            "schema_version": "1.0",
            "run_id": chosen_run_id,
            "engagement_id": roe.engagement_id,
            "tenant_id": tenant,
            "roe_revision": roe.revision,
            "roe_hash": roe_hash(roe),
            "status": RunStatus.DENIED.value,
            "exit_code": effective_exit,
            "started_at": started_at,
            "finished_at": utc_now(),
            "versions": {"aegis": __version__, "python": platform.python_version()},
            "parameters": _run_parameters(source_asset, canonical_target, fail_on, engine),
            "tools": [{"name": m.name, "version": m.version, "risk_tier": m.risk_tier} for m in registry.manifests()],
            "budgets": {},
            "counts": count_findings([]),
            "carried_over": [],
            "expected_coverage": {},
            "coverage": {},
            "coverage_unaccounted": [],
            "coverage_accounting": [],
            "truncation_reasons": [],
            "incomplete_reasons": incomplete_reasons,
            "audit_degraded": audit_degraded,
            "audit_gap_ids": audit_gap_ids,
            "audit_gaps": audit_gaps,
            "audit_status_error": audit_error,
            "denied_actions": [],
            "pending_approvals": [],
            "limitations": list(LIMITATIONS),
        }
        try:
            _write_atomic(out_path / "run-manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
        except Exception:
            pass
        _close_store()
        return RunResult(
            run_id=chosen_run_id, engagement_id=roe.engagement_id, status=RunStatus.DENIED.value,
            exit_code=effective_exit, out_dir=str(out_path), manifest=manifest, error=reason,
        )

    # ---- RoE + pre-flight authorization (zero target traffic on failure) ---
    if signing_key is None or coerced_key is None:
        return _denied("ROE_NOT_APPROVED" if signing_key is None else "ROE_SIGNATURE_INVALID")
    signing_key = coerced_key
    if not verify_roe(roe, signing_key):
        return _denied("ROE_SIGNATURE_INVALID")
    if roe.status != "APPROVED":
        return _denied("ROE_NOT_APPROVED")
    try:
        now_dt = parse_ts(utc_now())
        starts = parse_ts(roe.starts_at)
        ends = parse_ts(roe.ends_at)
        if not (starts <= now_dt < ends):
            return _denied("OUTSIDE_TESTING_WINDOW")
    except ValueError:
        return _denied("ROE_INVALID")
    if tenant != roe.tenant_id:
        return _denied("TENANT_MISMATCH")

    scope = ScopeMatcher(roe.assets_include, roe.assets_exclude)
    expected_coverage: dict[str, list[str]] = {}
    host: str | None = None
    if source_asset:
        check = scope.check(source_asset)
        if not check.allowed:
            return _denied(check.reason_code or "OUT_OF_SCOPE")
        expected_coverage[source_asset] = ["source_review"]
    egress = EgressGuard(scope)
    if target_url is not None:
        if canonical_target is None:
            return _denied("MALFORMED_TARGET")
        # The passive target pre-flight uses the default http.observe method (GET).
        egress_decision = egress.check_url(canonical_target, method="GET")
        if not egress_decision.allowed:
            return _denied(egress_decision.reason_code or "OUT_OF_SCOPE")
        parsed = parse_url(canonical_target)
        host = parsed.host if parsed is not None else extract_host(canonical_target)
        if not host:
            return _denied("MALFORMED_TARGET")
        expected_coverage[host] = ["passive_http"]
    if not expected_coverage:
        return RunResult(run_id=chosen_run_id, engagement_id=roe.engagement_id, status="invalid",
                         exit_code=EXIT_INVALID, error="NOTHING_TO_TEST: provide source_asset and/or target_url")

    # ---- environment + resume checks ---------------------------------------
    digest_info: dict = {}
    if source_asset and source_root:
        source_digest_value, digest_info = _source_digest_with_details(Path(source_root))
    else:
        source_digest_value = ""
    environment = {
        "asset": source_asset,
        "target_url": canonical_target,
        "source_digest": source_digest_value,
        "tool_versions": {m.name: m.version for m in registry.manifests()},
    }
    environment_digest = sha256_prefixed(canonical_json(environment))
    current_roe_hash = roe_hash(roe)
    existing_run = store.get("runs", chosen_run_id)
    resuming = isinstance(existing_run, dict) and existing_run.get("status") is not None
    if resuming:
        if existing_run.get("status") == RunStatus.DENIED.value:
            return _denied("RUN_WAS_DENIED_USE_NEW_RUN_ID", persist=False)
        if (
            existing_run.get("engagement_id") != roe.engagement_id
            or existing_run.get("tenant_id") != tenant
            or existing_run.get("roe_revision") != roe.revision
            or existing_run.get("roe_hash") != current_roe_hash
        ):
            return _denied("ROE_REVISION_CHANGED", persist=False)
        if existing_run.get("status") == RunStatus.CANCELLED.value:
            _close_store()
            return RunResult(
                run_id=chosen_run_id, engagement_id=roe.engagement_id, status=RunStatus.CANCELLED.value,
                exit_code=EXIT_CANCELLED, out_dir=str(out_path),
                manifest=_read_manifest(out_path), error="RUN_CANCELLED_CANNOT_RESUME",
            )
        stored_env = existing_run.get("environment")
        if not isinstance(stored_env, dict) or stored_env != environment:
            # The scanned inputs changed since the pause; a resumed run would
            # carry a stale environment digest.  Require a new run id.
            return _denied("ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED", persist=False)
        stored_digest = existing_run.get("environment_digest")
        if isinstance(stored_digest, str) and stored_digest:
            environment_digest = stored_digest
        environment = dict(stored_env)
        # A CLI resume invocation is itself the resume signal for a paused run:
        # consume a leftover "pause" marker so the run can continue.
        if (
            isinstance(control, FileRunControl)
            and existing_run.get("status") == RunStatus.PAUSED.value
            and control.check() == "pause"
        ):
            control.resume()
    run_started_at = str(existing_run.get("started_at")) if resuming else started_at

    try:
        # ---- engagement, assets, objectives ---------------------------------
        if store.get("engagements", roe.engagement_id) is None:
            engagement = Engagement(
                engagement_id=roe.engagement_id,
                name=engagement_name,
                description="AEGIS v1.0 authorized scan engagement",
                environment="lab",
                tenant_id=tenant,
                created_by="operator",
            )
            store.put("engagements", engagement.engagement_id, engagement.to_dict(), tenant_id=tenant, engagement_id=roe.engagement_id)
        if source_asset and not store.list("assets", engagement_id=roe.engagement_id, predicate=lambda a: a.get("identifier") == source_asset):
            asset = Asset(asset_id=new_id("ast"), engagement_id=roe.engagement_id, tenant_id=tenant, kind="repo", identifier=source_asset)
            store.put("assets", asset.asset_id, asset.to_dict(), tenant_id=tenant, engagement_id=roe.engagement_id)
        if host and not store.list("assets", engagement_id=roe.engagement_id, predicate=lambda a: a.get("identifier") == host):
            asset = Asset(asset_id=new_id("ast"), engagement_id=roe.engagement_id, tenant_id=tenant, kind="host", identifier=host)
            store.put("assets", asset.asset_id, asset.to_dict(), tenant_id=tenant, engagement_id=roe.engagement_id)

        objectives = [
            obj for obj in store.list("objectives", engagement_id=roe.engagement_id, tenant_id=tenant)
            if obj.get("run_id") == chosen_run_id
        ]
        if not objectives:
            objectives = _new_objectives(chosen_run_id, tenant, roe.engagement_id)
            for doc in objectives:
                _save_objective(store, doc, tenant, roe.engagement_id)
            # Objectives that do not apply to these inputs are skipped explicitly.
            for doc in objectives:
                if doc["role"] == "code_audit" and not source_asset:
                    _move_objective(store, doc, ObjectiveStatus.SKIPPED.value, tenant_id=tenant,
                                    engagement_id=roe.engagement_id, note="no source asset supplied")
                if doc["role"] == "web_test" and not target_url:
                    _move_objective(store, doc, ObjectiveStatus.SKIPPED.value, tenant_id=tenant,
                                    engagement_id=roe.engagement_id, note="no target URL supplied")
        by_role = {doc["role"]: doc for doc in objectives}

        def _run_record(status: str, exit_code: int | None, finished: str | None) -> dict:
            return {
                "run_id": chosen_run_id,
                "engagement_id": roe.engagement_id,
                "tenant_id": tenant,
                "status": status,
                "exit_code": exit_code,
                "environment": environment,
                "environment_digest": environment_digest,
                "started_at": run_started_at,
                "finished_at": finished,
                "roe_revision": roe.revision,
                "roe_hash": current_roe_hash,
            }

        # Keep the approved RoE and the run payload so the control-plane worker
        # can sign approvals and resume paused runs from the shared store.
        store.put("roes", roe.engagement_id, roe.to_dict(), tenant_id=tenant, engagement_id=roe.engagement_id)
        if not resuming:
            store.put(
                "runs",
                f"payload:{chosen_run_id}",
                {
                    "roe": roe.to_dict(),
                    "run_id": chosen_run_id,
                    "out_dir": str(out_path),
                    "source_asset": source_asset,
                    "source_root": str(Path(source_root).resolve()) if source_asset and source_root else None,
                    "target_url": canonical_target,
                    "fail_on": fail_on,
                    "engagement_name": engagement_name,
                    "tenant_id": tenant,
                },
                tenant_id=tenant, engagement_id=roe.engagement_id,
            )
            store.put("runs", chosen_run_id, _run_record(RunStatus.RUNNING.value, None, None),
                      tenant_id=tenant, engagement_id=roe.engagement_id)
            _event(store, engagement_id=roe.engagement_id, tenant_id=tenant, type_="run.created",
                   payload={"run_id": chosen_run_id, "roe_revision": roe.revision, "roe_hash": current_roe_hash,
                            "source_asset": source_asset, "target_url": canonical_target})

        # ---- broker + supervisor -------------------------------------------
        broker = ActionBroker(
            store=store,
            evidence_store=evidence_store,
            roe=roe,
            signing_key=signing_key,
            registry=registry,
            asset_roots=asset_roots,
            egress=egress,
        )
        sup_id = f"supervisor:{chosen_run_id}"

        def _persist_supervisor(data: dict) -> None:
            store.put("runs", sup_id, data, tenant_id=tenant, engagement_id=roe.engagement_id)

        stored_sup = store.get("runs", sup_id)
        if isinstance(stored_sup, dict) and isinstance(stored_sup.get("limits"), dict):
            supervisor = Supervisor.from_dict(stored_sup, persist_hook=_persist_supervisor)
        else:
            supervisor = Supervisor(
                max_tokens=roe.max_task_tokens,
                max_cost_usd=roe.max_cost_usd,
                max_wall_seconds=float(roe.max_wall_minutes * 60),
                persist_hook=_persist_supervisor,
            )

        denied_actions: dict[str, dict] = {}
        pending_approvals: dict[str, dict] = {}
        incomplete_reasons: list[str] = []
        if source_asset and digest_info.get("truncated"):
            skipped_digest = digest_info.get("skipped") or {}
            detail = ", ".join(f"{key}={value}" for key, value in sorted(skipped_digest.items()) if value)
            digest_reason = (
                f"source tree digest cap reached ({digest_info.get('hashed', 0)} files hashed, "
                f"{digest_info.get('unscanned', 0)} skipped: {detail or 'see details'})"
            )
            try:
                record_scan_accounting(
                    store,
                    engagement_id=roe.engagement_id,
                    tenant_id=tenant,
                    run_id=chosen_run_id,
                    asset=source_asset,
                    engine="source_digest",
                    counts=digest_info,
                    reasons=[digest_reason],
                    incomplete=True,
                )
            except Exception:
                if digest_reason not in incomplete_reasons:
                    incomplete_reasons.append(digest_reason)
        tools_info = [{"name": m.name, "version": m.version, "risk_tier": m.risk_tier} for m in registry.manifests()]
        parameters = _run_parameters(source_asset, canonical_target, fail_on, engine)

        def _finalize(status: str, exit_code: int, *, report_done: bool = False) -> RunResult:
            _leased()
            finished = utc_now()
            # Make sure every expected direction has a terminal state before final output.
            _ensure_coverage_terminal()

            def _write_now(status_value: str, exit_value: int) -> dict:
                with _tel_span("report.write", run_id=chosen_run_id, status=status_value, exit_code=exit_value):
                    return _write_outputs(
                        out_dir=out_path, store=store, evidence_store=evidence_store,
                        findings_service=findings_service, ledger=ledger, roe=roe, signing_key=signing_key,
                        run_id=chosen_run_id, tenant_id=tenant, status=status_value, exit_code=exit_value,
                        environment=environment, environment_digest=environment_digest,
                        expected_coverage=expected_coverage, incomplete_reasons=incomplete_reasons,
                        denied_actions=list(denied_actions.values()), pending_approvals=list(pending_approvals.values()),
                        parameters=parameters, tools=tools_info, budget=broker.budget,
                        started_at=run_started_at, finished_at=finished,
                        report_objective=by_role.get("report") if report_done else None,
                        baseline=baseline,
                        encryption="chacha20-poly1305" if encrypt_evidence else "none",
                        lease_check=_leased,
                    )

            def _sync_audit_reasons(manifest_doc: dict) -> None:
                for reason in manifest_doc.get("incomplete_reasons") or []:
                    if isinstance(reason, str) and (
                        reason.startswith("audit degraded:") or reason.startswith("audit status unavailable:")
                    ) and reason not in incomplete_reasons:
                        incomplete_reasons.append(reason)

            manifest = _write_now(status, exit_code)
            if manifest.get("status") == RunStatus.FAILED.value and status != RunStatus.FAILED.value:
                # A report-objective double audit failure rewrote the outputs as
                # FAILED; keep the event, run record and result consistent.
                status = RunStatus.FAILED.value
            effective_exit = int(manifest.get("exit_code", exit_code))
            _sync_audit_reasons(manifest)
            event_type = {
                RunStatus.COMPLETED.value: "run.completed",
                RunStatus.PAUSED.value: "run.paused",
                RunStatus.CANCELLED.value: "run.cancelled",
                RunStatus.FAILED.value: "run.failed",
            }.get(status, "run.completed")
            finalize_error: str | None = None
            try:
                gap_id = _event(
                    store, engagement_id=roe.engagement_id, tenant_id=tenant, type_=event_type,
                    payload={"run_id": chosen_run_id, "status": status, "exit_code": effective_exit,
                             "counts": manifest.get("counts", {}), "incomplete_reasons": list(incomplete_reasons)},
                )
            except AuditWriteError as exc:
                # Both the finalize event and its gap marker failed. Replace the
                # published outputs with a failed/incomplete set; never leave a
                # clean manifest or report behind.
                audit_reason = f"audit status unavailable: {type(exc).__name__}"
                if audit_reason not in incomplete_reasons:
                    incomplete_reasons.append(audit_reason)
                status = RunStatus.FAILED.value
                finalize_error = "AUDIT_WRITE_FAILED"
                manifest = _write_now(status, EXIT_INCOMPLETE)
                effective_exit = int(manifest.get("exit_code", EXIT_INCOMPLETE))
                _sync_audit_reasons(manifest)
                gap_id = None
            if gap_id is not None:
                # The finalize event could not be appended but a durable gap
                # marker exists. Rewrite outputs so every artifact carries the
                # audit-degraded incomplete state and exit code.
                manifest = _write_now(status, EXIT_INCOMPLETE)
                effective_exit = int(manifest.get("exit_code", EXIT_INCOMPLETE))
                _sync_audit_reasons(manifest)
            if telemetry is not None and hasattr(telemetry, "record_metric"):
                try:
                    telemetry.record_metric(
                        "aegis.run.exit_code", float(effective_exit), attributes={"status": status, "run_id": chosen_run_id}
                    )
                except Exception:
                    pass
            store.put("runs", chosen_run_id, _run_record(status, effective_exit, finished),
                      tenant_id=tenant, engagement_id=roe.engagement_id)
            if finalize_error is not None:
                try:
                    _event(store, engagement_id=roe.engagement_id, tenant_id=tenant, type_="run.failed",
                           payload={"run_id": chosen_run_id, "error": finalize_error, "exit_code": effective_exit})
                except Exception:
                    pass
            findings = findings_service.list(roe.engagement_id, tenant)
            run_findings = [f for f in findings if finding_belongs_to_run(f, chosen_run_id)]
            counted_findings, _suppressed, _summary = split_by_baseline(run_findings, baseline)
            confirmed = [f for f in counted_findings if f.status in CONFIRMED_STATUSES]
            return RunResult(
                run_id=chosen_run_id, engagement_id=roe.engagement_id, status=status, exit_code=effective_exit,
                finding_ids=[f.finding_id for f in run_findings], confirmed_findings=len(confirmed),
                out_dir=str(out_path), manifest=manifest, error=finalize_error,
            )

        def _ensure_coverage_terminal() -> None:
            missing = ledger.unaccounted(roe.engagement_id, expected_coverage, tenant_id=tenant)
            for item in missing:
                asset = str(item.get("asset"))
                direction = str(item.get("direction"))
                entry = store.get("coverage", CoverageLedger.entry_id(roe.engagement_id, asset, direction, tenant))
                state = entry.get("state") if isinstance(entry, dict) else None
                if pending_approvals:
                    note = "pending approval required before this direction can be covered"
                    reason = f"coverage blocked ({asset}/{direction}): pending approval"
                elif supervisor.terminated:
                    note = f"supervisor terminated run: {supervisor.termination_reason}"
                    reason = f"coverage blocked ({asset}/{direction}): supervisor terminated ({supervisor.termination_reason})"
                else:
                    note = f"not completed (previous state: {state or 'untested'})"
                    reason = f"coverage blocked ({asset}/{direction}): agents did not complete this direction"
                try:
                    ledger.record(roe.engagement_id, asset, direction, "blocked", actor="runner",
                                  note=note, tenant_id=tenant)
                except ValueError:
                    pass
                if reason not in incomplete_reasons:
                    incomplete_reasons.append(reason)

        # ---- control checks before any work ---------------------------------
        state = control.check() if control is not None else "run"
        if state == "cancel":
            incomplete_reasons.append("run cancelled by operator")
            return _finalize(RunStatus.CANCELLED.value, EXIT_CANCELLED)
        if state == "pause":
            return _finalize(RunStatus.PAUSED.value, EXIT_PAUSED)

        # ---- agent objectives ----------------------------------------------
        if engine == "autonomous":
            from aegis.planner import AutonomousEngine, PlannerError

            def _autonomous_start(intent: dict) -> None:
                doc = by_role.get(str(intent.get("kind")))
                if doc is not None and doc.get("status") == ObjectiveStatus.PENDING.value:
                    try:
                        _move_objective(store, doc, ObjectiveStatus.IN_PROGRESS.value,
                                        tenant_id=tenant, engagement_id=roe.engagement_id)
                    except ValueError:
                        pass

            def _autonomous_done(intent: dict, ok: bool, reason: str) -> None:
                doc = by_role.get(str(intent.get("kind")))
                if doc is None:
                    return
                to_status = ObjectiveStatus.DONE.value if ok else ObjectiveStatus.BLOCKED.value
                try:
                    if doc.get("status") == ObjectiveStatus.PENDING.value:
                        _move_objective(store, doc, ObjectiveStatus.IN_PROGRESS.value,
                                        tenant_id=tenant, engagement_id=roe.engagement_id)
                    if doc.get("status") == ObjectiveStatus.IN_PROGRESS.value:
                        _move_objective(store, doc, to_status, tenant_id=tenant,
                                        engagement_id=roe.engagement_id, note=reason)
                except ValueError:
                    pass

            engine_result = None
            try:
                planner = AutonomousEngine(
                    store=store,
                    broker=broker,
                    findings=findings_service,
                    coverage=ledger,
                    evidence_store=evidence_store,
                    supervisor=supervisor,
                    roe=roe,
                    run_id=chosen_run_id,
                    tenant_id=tenant,
                    engagement_id=roe.engagement_id,
                    handlers={role: _agent_for(role) for role in AGENT_ROLES},
                    source_asset=source_asset,
                    target_url=canonical_target,
                    objective_for=lambda spec: (by_role.get(str(spec.get("kind"))) or {}).get("objective_id", ""),
                    on_intent_start=_autonomous_start,
                    on_intent_done=_autonomous_done,
                    lease_check=_leased,
                )
                engine_result = planner.run()
            except PlannerError as exc:
                incomplete_reasons.append(f"planner error: {exc.code}")
            except Exception as exc:
                if lease_lost:
                    raise
                incomplete_reasons.append(f"planner failed: {type(exc).__name__}")
            if engine_result is not None:
                for reason in engine_result.get("incomplete_reasons") or []:
                    if reason not in incomplete_reasons:
                        incomplete_reasons.append(reason)
                if not engine_result.get("completed"):
                    if "autonomous goal did not complete with evidence" not in incomplete_reasons:
                        incomplete_reasons.append("autonomous goal did not complete with evidence")
        else:
            for role in AGENT_ROLES:
                _leased()
                doc = by_role.get(role)
                if doc is None or doc.get("status") in (ObjectiveStatus.DONE.value, ObjectiveStatus.SKIPPED.value):
                    continue
                state = control.check() if control is not None else "run"
                if state == "cancel":
                    incomplete_reasons.append("run cancelled by operator")
                    return _finalize(RunStatus.CANCELLED.value, EXIT_CANCELLED)
                if state == "pause":
                    return _finalize(RunStatus.PAUSED.value, EXIT_PAUSED)

                limit_decision = supervisor.check_limits()
                if not limit_decision.terminate:
                    limit_decision = supervisor.check_stall()
                if limit_decision.terminate:
                    reason = limit_decision.reason or "SUPERVISOR_TERMINATED"
                    try:
                        _move_objective(store, doc, ObjectiveStatus.BLOCKED.value, tenant_id=tenant,
                                        engagement_id=roe.engagement_id, note=reason)
                    except ValueError:
                        pass
                    incomplete_reasons.append(f"objective {role} blocked: {reason}")
                    _event(store, engagement_id=roe.engagement_id, tenant_id=tenant, type_="supervisor.intervention",
                           payload={"reason": reason, "agent": f"agent:{role}", "objective_id": doc["objective_id"]},
                           objective_id=doc["objective_id"])
                    continue

                try:
                    _move_objective(store, doc, ObjectiveStatus.IN_PROGRESS.value, tenant_id=tenant,
                                    engagement_id=roe.engagement_id)
                except ValueError:
                    continue

                objective_id = doc["objective_id"]
                ctx = AgentContext(
                    broker=broker,
                    findings=findings_service,
                    coverage=ledger,
                    store=store,
                    evidence_store=evidence_store,
                    supervisor=supervisor,
                    engagement_id=roe.engagement_id,
                    tenant_id=tenant,
                    objective_id=objective_id,
                    intent_id=new_id("int"),
                    run_id=chosen_run_id,
                    actor=f"agent:{role}",
                    source_asset=source_asset,
                    target_url=canonical_target,
                    environment_digest=environment_digest,
                    lease_check=_leased,
                )
                agent = _agent_for(role)
                with _tel_span("agent.run", agent=role, run_id=chosen_run_id, engagement_id=roe.engagement_id):
                    result = agent.run(ctx)
                _collect_actions(denied_actions, result.get("denied"))
                _collect_actions(pending_approvals, result.get("pending"))
                if result.get("terminated"):
                    reason = str(result.get("termination_reason") or "SUPERVISOR_TERMINATED")
                    try:
                        _move_objective(store, doc, ObjectiveStatus.BLOCKED.value, tenant_id=tenant,
                                        engagement_id=roe.engagement_id, note=reason)
                    except ValueError:
                        pass
                    incomplete_reasons.append(f"objective {role} blocked: {reason}")
                else:
                    try:
                        _move_objective(store, doc, ObjectiveStatus.DONE.value, tenant_id=tenant,
                                        engagement_id=roe.engagement_id)
                    except ValueError:
                        pass

        # ---- coverage completeness + incomplete reasons --------------------
        accounting_docs = scan_accounting(store, roe.engagement_id, tenant_id=tenant, run_id=chosen_run_id)
        for reason in truncation_reasons(accounting_docs):
            if reason not in incomplete_reasons:
                incomplete_reasons.append(reason)
        if pending_approvals:
            incomplete_reasons.append(
                f"pending approvals: {len(pending_approvals)} action(s) require approval before execution"
            )
        for asset, directions in expected_coverage.items():
            for direction in directions:
                entry = store.get("coverage", CoverageLedger.entry_id(roe.engagement_id, asset, direction, tenant))
                state_value = entry.get("state") if isinstance(entry, dict) else None
                if state_value == "blocked" or state_value not in TERMINAL_COVERAGE_STATES:
                    reason = f"coverage blocked: {asset}/{direction}"
                    if reason not in incomplete_reasons:
                        incomplete_reasons.append(reason)

        # ---- audit degradation must affect exit code and every output ----
        try:
            audit_state = audit_status(store, tenant_id=tenant, engagement_id=roe.engagement_id)
            if audit_state["audit_degraded"]:
                audit_reason = f"audit degraded: {len(audit_state['audit_gap_ids'])} event(s) failed"
                if audit_reason not in incomplete_reasons:
                    incomplete_reasons.append(audit_reason)
        except Exception as exc:
            audit_reason = f"audit status unavailable: {type(exc).__name__}"
            if audit_reason not in incomplete_reasons:
                incomplete_reasons.append(audit_reason)

        # ---- exit code (precedence: incomplete(6) > findings(2) > clean(0)) -
        # Only findings that belong to this run can fail this run.
        findings = findings_service.list(roe.engagement_id, tenant)
        run_findings = [f for f in findings if finding_belongs_to_run(f, chosen_run_id)]
        counted_findings, _suppressed, _summary = split_by_baseline(run_findings, baseline)
        confirmed = [f for f in counted_findings if _is_reportable(f)]
        failing = [f for f in confirmed if SEVERITY_ORDER.get(f.severity, 0) >= SEVERITY_ORDER[fail_on]]
        if incomplete_reasons:
            exit_code = EXIT_INCOMPLETE
        elif failing:
            exit_code = EXIT_FINDINGS
        else:
            exit_code = EXIT_CLEAN
        return _finalize(RunStatus.COMPLETED.value, exit_code, report_done=True)

    except Exception as exc:  # infrastructure failure: never report a green result
        if lease_lost:
            return RunResult(
                run_id=chosen_run_id, engagement_id=roe.engagement_id,
                status=RunStatus.FAILED.value, exit_code=EXIT_INFRA,
                out_dir=str(out_path), error="STALE_FENCE_TOKEN",
            )
        safe_error = f"{type(exc).__name__}: {exc}"[:300]
        try:
            finished = utc_now()
            store.put("runs", chosen_run_id, {
                "run_id": chosen_run_id, "engagement_id": roe.engagement_id, "tenant_id": tenant,
                "status": RunStatus.FAILED.value, "exit_code": EXIT_INFRA,
                "environment": environment, "environment_digest": environment_digest,
                "started_at": started_at, "finished_at": finished,
                "roe_revision": roe.revision, "roe_hash": current_roe_hash,
            }, tenant_id=tenant, engagement_id=roe.engagement_id)
            _event(store, engagement_id=roe.engagement_id, tenant_id=tenant, type_="run.failed",
                   payload={"run_id": chosen_run_id, "error": safe_error, "exit_code": EXIT_INFRA})
        except Exception:
            pass
        return RunResult(
            run_id=chosen_run_id, engagement_id=roe.engagement_id, status=RunStatus.FAILED.value,
            exit_code=EXIT_INFRA, out_dir=str(out_path), error=safe_error,
        )
    finally:
        if telemetry is not None and hasattr(telemetry, "flush"):
            try:
                telemetry.flush()
            except Exception:
                pass
        _close_store()


def _read_manifest(out_path: Path) -> dict | None:
    path = out_path / "run-manifest.json"
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else None
    except (OSError, ValueError):
        return None


__all__ = [
    "OutputWriteError",
    "RunControl",
    "RunResult",
    "FileRunControl",
    "finding_belongs_to_run",
    "run_scan",
    "LIMITATIONS",
    "OBJECTIVE_TRANSITIONS",
]
