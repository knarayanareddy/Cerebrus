"""Deterministic fresh-context specialists for AEGIS v1.0.

Built-in agents never call an LLM.  Each agent consumes an objective, acts
only through the ActionBroker, and records observations, coverage, and
findings through trusted services.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any

from aegis.coverage import record_scan_accounting
from aegis.findings import FindingError
from aegis.models import (
    Action,
    FindingStatus,
    Observation,
    ProofLevel,
    RunEvent,
    new_id,
    utc_now,
)
from aegis.redaction import redact_structure, redact_text, truncate_text
from aegis.scope import extract_host, parse_url
from aegis.tools import MAX_SOURCE_FILE_BYTES, MAX_SOURCE_LIST_DEPTH, MAX_SOURCE_LIST_ENTRIES

CODE_EXTENSIONS = frozenset(
    {
        ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".java", ".php",
        ".yml", ".yaml", ".json", ".env", ".ini", ".cfg", ".toml", ".sh",
        ".html", ".jinja", ".j2", ".sql", ".txt",
    }
)


@dataclass
class AgentContext:
    broker: Any
    findings: Any
    coverage: Any
    store: Any
    evidence_store: Any
    supervisor: Any
    engagement_id: str
    tenant_id: str
    objective_id: str
    intent_id: str
    run_id: str
    actor: str
    source_asset: str | None = None
    target_url: str | None = None
    max_files: int = 50
    max_http_findings: int = 20
    environment_digest: str | None = None
    lease_check: Any = None


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


def _redact(text: Any) -> str:
    cleaned, _changed = redact_text("" if text is None else str(text))
    return cleaned


def _empty_result() -> dict:
    return {
        "actions": [],
        "observations": [],
        "findings": [],
        "denied": [],
        "pending": [],
        "terminated": False,
        "termination_reason": None,
    }


def _append_event(ctx: AgentContext, event_type: str, payload: dict, action: Action | None = None) -> None:
    try:
        ctx.store.append_event(
            RunEvent(
                event_id=new_id("evt"),
                engagement_id=ctx.engagement_id,
                tenant_id=ctx.tenant_id,
                type=event_type,
                occurred_at=utc_now(),
                objective_id=ctx.objective_id,
                intent_id=ctx.intent_id,
                action_id=action.id if action is not None else None,
                actor={"kind": "agent", "id": ctx.actor},
                payload=payload,
            )
        )
    except Exception:
        pass


def _log_supervision(ctx: AgentContext, decision: Any, action: Action | None, result: dict) -> None:
    _append_event(
        ctx,
        "supervisor.intervention",
        {
            "reason": decision.reason,
            "intervention": decision.intervention,
            "fingerprint": decision.fingerprint,
            "duplicate_count": decision.duplicate_count,
            "agent": ctx.actor,
            "objective_id": ctx.objective_id,
        },
        action,
    )
    if decision.terminate and not result.get("terminated"):
        result["terminated"] = True
        result["termination_reason"] = decision.reason


def _guard(ctx: AgentContext, result: dict) -> bool:
    """Apply hard limits and stall checks.  True when the agent must stop."""
    if result.get("terminated"):
        return True
    for decision in (ctx.supervisor.check_limits(), ctx.supervisor.check_stall()):
        if decision is not None and decision.terminate:
            _log_supervision(ctx, decision, None, result)
            return True
    return False


def _failure_reason(exec_res: Any) -> str:
    if exec_res is None:
        return "NOT_EXECUTED"
    status = getattr(exec_res, "status", "")
    if status == "denied":
        codes = list(getattr(exec_res.decision, "reason_codes", None) or [])
        return "DENIED:" + ",".join(codes[:3]) if codes else "DENIED"
    if status == "pending_approval":
        return "APPROVAL_REQUIRED"
    if status == "error":
        return getattr(exec_res, "error", None) or "ERROR"
    return "UNKNOWN"


def _perform(ctx: AgentContext, tool: str, params: dict, result: dict) -> tuple[Any, Action | None]:
    """Check the supervisor, build the action, and execute it through the broker."""
    if _guard(ctx, result):
        return None, None
    if ctx.lease_check is not None:
        ctx.lease_check()
    action = Action(
        id=new_id("act"),
        tenant_id=ctx.tenant_id,
        engagement_id=ctx.engagement_id,
        objective_id=ctx.objective_id,
        intent_id=ctx.intent_id,
        tool=tool,
        parameters=params,
        actor=ctx.actor,
        created_at=utc_now(),
    )
    decision = ctx.supervisor.check_action(action)
    if decision.terminate:
        _log_supervision(ctx, decision, action, result)
        return None, action
    if decision.intervention:
        _log_supervision(ctx, decision, action, result)

    exec_res = ctx.broker.execute(action)
    result["actions"].append(exec_res.to_dict())
    if exec_res.status == "executed" and exec_res.evidence_id:
        artifact = ctx.store.get("evidence", exec_res.evidence_id) or {}
        ctx.supervisor.record_progress(artifact.get("sha256"))
    else:
        ctx.supervisor.record_progress(None)
        if exec_res.status == "denied":
            result["denied"].append(
                {
                    "action_id": action.id,
                    "tool": tool,
                    "reason_codes": list(exec_res.decision.reason_codes),
                }
            )
        elif exec_res.status == "pending_approval":
            result["pending"].append(
                {
                    "action_id": action.id,
                    "tool": tool,
                    "reason_codes": list(exec_res.decision.reason_codes),
                }
            )
    return exec_res, action


def _observe(
    ctx: AgentContext,
    action_id: str,
    asset: str,
    kind: str,
    summary: str,
    data: dict,
    evidence_refs: list[str],
) -> Observation:
    observation = Observation(
        observation_id=new_id("obs"),
        tenant_id=ctx.tenant_id,
        engagement_id=ctx.engagement_id,
        objective_id=ctx.objective_id,
        action_id=action_id,
        asset=asset,
        kind=kind,
        summary=truncate_text(_redact(summary), 500),
        data=redact_structure(dict(data or {})),
        evidence_refs=list(evidence_refs or []),
        created_at=utc_now(),
    )
    ctx.store.put(
        "observations",
        observation.observation_id,
        observation.to_dict(),
        tenant_id=ctx.tenant_id,
        engagement_id=ctx.engagement_id,
    )
    return observation


def _latest_observation(ctx: AgentContext, kind: str) -> dict | None:
    items = ctx.store.list(
        "observations",
        tenant_id=ctx.tenant_id,
        engagement_id=ctx.engagement_id,
        predicate=lambda item: item.get("kind") == kind,
    )
    return items[-1] if items else None


def _record_coverage(
    ctx: AgentContext,
    asset: str,
    direction: str,
    state: str,
    *,
    note: str,
    evidence_refs: list[str] | None = None,
) -> None:
    try:
        ctx.coverage.record(
            ctx.engagement_id,
            asset,
            direction,
            state,
            actor=ctx.actor,
            note=truncate_text(_redact(note), 400),
            evidence_refs=list(evidence_refs or []),
            tenant_id=ctx.tenant_id,
        )
    except ValueError:
        # Coverage validation errors must not crash an agent; the runner's
        # unaccounted-coverage check still forces an honest incomplete run.
        pass


def _record_accounting(
    ctx: AgentContext,
    engine: str,
    counts: dict,
    reasons: list[str],
    incomplete: bool,
) -> None:
    """Persist file/rule coverage counts so caps cannot look like a clean scan."""
    if not ctx.source_asset:
        return
    try:
        record_scan_accounting(
            ctx.store,
            engagement_id=ctx.engagement_id,
            tenant_id=ctx.tenant_id,
            run_id=ctx.run_id,
            asset=ctx.source_asset,
            engine=engine,
            counts=counts,
            reasons=reasons,
            incomplete=incomplete,
        )
    except Exception:
        # Accounting errors are surfaced by the runner's coverage check; the
        # agent must not crash on an auxiliary write.
        pass


# ---------------------------------------------------------------------------
# HTTP condition catalogue (shared by WebTester and Verifier)
# ---------------------------------------------------------------------------

HTTP_RULES: dict[str, dict] = {
    "header:content-security-policy": {
        "rule_id": "AEGIS-HDR-001",
        "severity": "medium",
        "title": "Missing Content-Security-Policy header",
        "vulnerability_class": "missing_security_header",
        "remediation": "Send a restrictive Content-Security-Policy header on HTML responses.",
    },
    "header:x-content-type-options": {
        "rule_id": "AEGIS-HDR-002",
        "severity": "low",
        "title": "Missing X-Content-Type-Options header",
        "vulnerability_class": "missing_security_header",
        "remediation": "Send X-Content-Type-Options: nosniff.",
    },
    "header:x-frame-options": {
        "rule_id": "AEGIS-HDR-003",
        "severity": "low",
        "title": "Missing clickjacking protection header",
        "vulnerability_class": "missing_security_header",
        "remediation": "Send X-Frame-Options: DENY or a CSP frame-ancestors directive.",
    },
    "header:strict-transport-security": {
        "rule_id": "AEGIS-HDR-004",
        "severity": "low",
        "title": "Missing Strict-Transport-Security header on HTTPS",
        "vulnerability_class": "missing_security_header",
        "remediation": "Send Strict-Transport-Security with a suitable max-age on HTTPS responses.",
    },
    "header:server-disclosure": {
        "rule_id": "AEGIS-HDR-005",
        "severity": "info",
        "title": "Server or framework version disclosure header",
        "vulnerability_class": "information_disclosure",
        "remediation": "Remove or generalize Server and X-Powered-By headers.",
    },
}
_COOKIE_RULES = {
    "httponly": {
        "rule_id": "AEGIS-COOKIE-001",
        "severity": "medium",
        "title": "Cookie without HttpOnly flag",
        "vulnerability_class": "insecure_cookie",
        "remediation": "Set HttpOnly on session and authentication cookies.",
    },
    "secure": {
        "rule_id": "AEGIS-COOKIE-002",
        "severity": "low",
        "title": "Cookie without Secure flag on HTTPS",
        "vulnerability_class": "insecure_cookie",
        "remediation": "Set Secure on cookies served over HTTPS.",
    },
}


def _cookie_key(name: str) -> str:
    key = re.sub(r"[^a-z0-9_-]+", "_", str(name).strip().lower())
    return (key or "cookie")[:64]


def _iter_cookies(value: str) -> list[tuple[str, str]]:
    cookies: list[tuple[str, str]] = []
    for raw in re.split(r"\n|,(?=\s*[A-Za-z0-9_.-]+=)", value or ""):
        parts = [part.strip() for part in raw.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        flags = " ".join(part.lower() for part in parts[1:])
        cookies.append((name, flags))
    return cookies


def http_conditions(headers: dict, final_url: str, cookies: list | None = None) -> dict[str, bool]:
    """Map condition id -> True when the weakness is present in the response.

    ``cookies`` is the value-free cookie metadata emitted by ``http.observe``;
    when it is absent the redacted Set-Cookie header text is parsed instead.
    """
    lowered = {str(key).strip().lower(): str(value) for key, value in (headers or {}).items()}
    parsed = parse_url(final_url)
    is_https = bool(parsed and parsed.scheme == "https")
    csp = lowered.get("content-security-policy", "")
    conditions: dict[str, bool] = {
        "header:content-security-policy": "content-security-policy" not in lowered,
        "header:x-content-type-options": "x-content-type-options" not in lowered,
        "header:x-frame-options": ("x-frame-options" not in lowered)
        and ("frame-ancestors" not in csp.lower()),
        "header:strict-transport-security": is_https and "strict-transport-security" not in lowered,
        "header:server-disclosure": ("server" in lowered) or ("x-powered-by" in lowered),
    }
    specs: list[dict] = []
    if isinstance(cookies, list):
        for item in cookies:
            if isinstance(item, dict) and item.get("name"):
                specs.append(item)
    else:
        for name, flags in _iter_cookies(lowered.get("set-cookie", "")):
            specs.append({"name": name, "flags": flags.split()})
    for item in specs:
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        flags = " ".join(str(flag).lower() for flag in (item.get("flags") or []))
        httponly = bool(item.get("httponly")) or "httponly" in flags
        secure = bool(item.get("secure")) or "secure" in flags
        key = _cookie_key(name)
        conditions[f"cookie:{key}:httponly"] = not httponly
        if is_https:
            conditions[f"cookie:{key}:secure"] = not secure
    return conditions


def _rule_info(condition: str) -> dict:
    if condition in HTTP_RULES:
        return HTTP_RULES[condition]
    parts = condition.split(":")
    if len(parts) == 3 and parts[0] == "cookie" and parts[2] in _COOKIE_RULES:
        base = dict(_COOKIE_RULES[parts[2]])
        return base
    return {}


def _cookie_name_from_condition(condition: str) -> str:
    parts = condition.split(":")
    return parts[1] if len(parts) == 3 else "cookie"


def _http_evidence_payload(ctx: AgentContext, evidence_id: str) -> dict | None:
    artifact = ctx.store.get("evidence", evidence_id)
    if not isinstance(artifact, dict):
        return None
    try:
        text = ctx.evidence_store.get_redacted_text(artifact)
        payload = json.loads(text)
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    return payload


# ---------------------------------------------------------------------------
# Recon
# ---------------------------------------------------------------------------


class ReconAgent:
    """List source files and fetch the root HTTP response."""

    def run(self, ctx: AgentContext) -> dict:
        result = _empty_result()
        if _guard(ctx, result):
            return result
        files: list[str] = []

        if ctx.source_asset:
            exec_res, action = _perform(ctx, "source.list", {"asset": ctx.source_asset}, result)
            if result["terminated"]:
                return result
            if exec_res is not None and exec_res.status == "executed" and exec_res.output is not None and action is not None:
                output = exec_res.output
                files = list(output.get("files") or [])
                raw_counts = output.get("counts") if isinstance(output.get("counts"), dict) else {}
                list_truncated = bool(output.get("truncated"))
                list_unscanned = int(output.get("unscanned", raw_counts.get("unscanned", 0)) or 0)
                raw_skipped = raw_counts.get("skipped") if isinstance(raw_counts.get("skipped"), dict) else {}
                skip_counts = {
                    "too_large": int(raw_skipped.get("too_large", 0) or 0),
                    "unreadable": int(raw_skipped.get("unreadable", 0) or 0),
                    "max_depth": int(raw_skipped.get("max_depth", 0) or 0),
                    "symlink": int(raw_skipped.get("symlink", 0) or 0),
                    "walk_budget": int(raw_skipped.get("walk_budget", 0) or 0),
                    "cap": int(raw_skipped.get("cap", list_unscanned) or 0),
                }
                discovered = int(raw_counts.get("discovered", len(files) + list_unscanned) or 0)
                eligible = int(raw_counts.get("selected", len(files) + list_unscanned) or 0)
                reasons: list[str] = []
                if skip_counts["cap"]:
                    reasons.append(
                        f"source.list cap {MAX_SOURCE_LIST_ENTRIES}: listed {len(files)} of {eligible} eligible file(s); "
                        f"{skip_counts['cap']} file(s) not listed"
                    )
                elif list_truncated or list_unscanned:
                    reasons.append(
                        f"source.list cap {MAX_SOURCE_LIST_ENTRIES}: listed {len(files)} of {eligible} eligible file(s); "
                        f"{list_unscanned} item(s) not listed"
                    )
                if skip_counts["too_large"]:
                    reasons.append(
                        f"{skip_counts['too_large']} file(s) over size cap {MAX_SOURCE_FILE_BYTES} bytes were not listed"
                    )
                if skip_counts["unreadable"]:
                    reasons.append(f"{skip_counts['unreadable']} unreadable file(s) were not listed")
                if skip_counts["max_depth"]:
                    reasons.append(
                        f"{skip_counts['max_depth']} director(y/ies) at depth limit {MAX_SOURCE_LIST_DEPTH} were pruned; "
                        "their subtrees were not walked"
                    )
                if skip_counts["symlink"]:
                    reasons.append(f"{skip_counts['symlink']} symlinked file(s)/director(y/ies) were not followed or listed")
                if skip_counts["walk_budget"]:
                    reasons.append(
                        f"source walk budget reached after {raw_counts.get('walk_entries', '?')} entries; "
                        "remaining tree was not walked"
                    )
                incomplete = bool(reasons)
                truncated = bool(list_truncated or list_unscanned or incomplete)
                counts = {
                    "discovered": discovered,
                    "selected": eligible,
                    "scanned": len(files),
                    "unscanned": list_unscanned,
                    "truncated": truncated,
                    "walk_budget_hit": bool(raw_counts.get("walk_budget_hit")),
                    "skipped": skip_counts,
                }
                _record_accounting(ctx, "source.list", counts, reasons, incomplete)
                note = "source listing complete"
                if reasons:
                    note = "source listing incomplete: " + "; ".join(reasons)
                obs = _observe(
                    ctx,
                    action.id,
                    ctx.source_asset,
                    "recon.source_files",
                    f"Listed {len(files)} source files for {ctx.source_asset}",
                    {
                        "asset": ctx.source_asset,
                        "files": files[:200],
                        "truncated": truncated,
                        "unscanned": list_unscanned,
                        "discovered": discovered,
                        "eligible": eligible,
                        "skipped": skip_counts,
                        "reasons": reasons,
                    },
                    [exec_res.evidence_id] if exec_res.evidence_id else [],
                )
                result["observations"].append(obs.observation_id)
                _record_coverage(
                    ctx,
                    ctx.source_asset,
                    "source_review",
                    "attempted",
                    note=note,
                    evidence_refs=[exec_res.evidence_id] if exec_res.evidence_id else None,
                )
            else:
                result["source_list_error"] = _failure_reason(exec_res)
                _record_coverage(
                    ctx,
                    ctx.source_asset,
                    "source_review",
                    "attempted",
                    note=f"source listing not completed: {result['source_list_error']}",
                )

        if ctx.target_url:
            host = extract_host(ctx.target_url) or ctx.target_url
            exec_res, action = _perform(ctx, "http.observe", {"url": ctx.target_url, "method": "GET"}, result)
            if result["terminated"]:
                result["files"] = files
                return result
            if exec_res is not None and exec_res.status == "executed" and exec_res.output is not None and action is not None:
                output = exec_res.output
                obs = _observe(
                    ctx,
                    action.id,
                    host,
                    "recon.http_root",
                    f"HTTP observation returned status {output.get('status')} for {output.get('final_url')}",
                    {
                        "url": output.get("final_url"),
                        "status": output.get("status"),
                        "evidence_id": exec_res.evidence_id,
                    },
                    [exec_res.evidence_id] if exec_res.evidence_id else [],
                )
                result["observations"].append(obs.observation_id)
                _record_coverage(
                    ctx,
                    host,
                    "passive_http",
                    "attempted",
                    note="passive HTTP observation complete",
                    evidence_refs=[exec_res.evidence_id] if exec_res.evidence_id else None,
                )
                result["http_evidence_id"] = exec_res.evidence_id
                result["http_status"] = output.get("status")
            else:
                result["http_error"] = _failure_reason(exec_res)
                _record_coverage(
                    ctx,
                    host,
                    "passive_http",
                    "attempted",
                    note=f"passive HTTP observation not completed: {result['http_error']}",
                )

        result["files"] = files
        _guard(ctx, result)
        return result


# ---------------------------------------------------------------------------
# Code Auditor
# ---------------------------------------------------------------------------


class CodeAuditorAgent:
    """Scan code-like source files with the deterministic rule set."""

    def run(self, ctx: AgentContext) -> dict:
        result = _empty_result()
        if _guard(ctx, result):
            return result
        if not ctx.source_asset:
            return result

        recon = _latest_observation(ctx, "recon.source_files")
        if recon is None:
            _record_coverage(
                ctx,
                ctx.source_asset,
                "source_review",
                "blocked",
                note="recon did not produce a source file list",
            )
            _guard(ctx, result)
            return result
        recon_data = recon.get("data") if isinstance(recon.get("data"), dict) else {}
        files = list(recon_data.get("files") or [])
        list_truncated = bool(recon_data.get("truncated"))
        list_unscanned = int(recon_data.get("unscanned", 0) or 0)
        list_discovered = int(recon_data.get("discovered", len(files) + list_unscanned) or 0)
        list_eligible = int(recon_data.get("eligible", len(files) + list_unscanned) or 0)
        list_skipped = recon_data.get("skipped") if isinstance(recon_data.get("skipped"), dict) else {}
        list_cap = int(list_skipped.get("cap", 0) or 0)
        if not list_cap and list_unscanned:
            list_cap = list_unscanned
        list_reasons = [str(reason) for reason in (recon_data.get("reasons") or []) if str(reason)]
        candidates = [path for path in files if os.path.splitext(str(path))[1].lower() in CODE_EXTENSIONS]
        non_code = len(files) - len(candidates)
        try:
            limit = max(0, int(ctx.max_files))
        except (TypeError, ValueError):
            limit = 50
        selected = candidates[:limit]
        max_files_skipped = len(candidates) - len(selected)
        candidates = selected

        def _list_reason() -> list[str]:
            if list_reasons:
                return list(list_reasons)
            if not (list_truncated or list_unscanned):
                return []
            return [
                f"source.list returned {len(files)} file(s) with {list_unscanned} eligible file(s) not listed; "
                "unlisted files were not scanned"
            ]

        if not candidates:
            reasons = _list_reason()
            counts = {
                "discovered": list_discovered,
                "eligible": list_eligible,
                "listed": len(files),
                "selected": 0,
                "scanned": 0,
                "unscanned": list_unscanned,
                "truncated": bool(list_truncated or list_unscanned or reasons),
                "skipped": {
                    "non_code": non_code,
                    "max_files_cap": 0,
                    "binary": 0,
                    "over_size_cap": 0,
                    "failed": 0,
                    "source_list_cap": list_cap,
                    "source_list_skipped": list_unscanned,
                },
            }
            _record_accounting(ctx, "code.scan", counts, reasons, bool(reasons))
            if reasons:
                _record_coverage(
                    ctx,
                    ctx.source_asset,
                    "source_review",
                    "blocked",
                    note="no code-like files selected; " + "; ".join(reasons),
                )
            else:
                _record_coverage(
                    ctx,
                    ctx.source_asset,
                    "source_review",
                    "skipped",
                    note="no code-like files returned by source.list",
                )
            _guard(ctx, result)
            return result

        scanned_evidence: list[str] = []
        failures: list[str] = []
        full_scanned = 0
        binary_files = 0
        oversize_files = 0
        for path in candidates:
            exec_res, action = _perform(ctx, "code.scan", {"asset": ctx.source_asset, "path": path}, result)
            if result["terminated"]:
                break
            if exec_res is None or action is None:
                continue
            if exec_res.status != "executed" or exec_res.output is None:
                failures.append(f"{path}: {_failure_reason(exec_res)}")
                continue
            if exec_res.evidence_id:
                scanned_evidence.append(exec_res.evidence_id)
            output = exec_res.output if isinstance(exec_res.output, dict) else {}
            if output.get("binary"):
                binary_files += 1
            elif output.get("truncated"):
                oversize_files += 1
            else:
                full_scanned += 1
            for hit in output.get("findings") or []:
                if not isinstance(hit, dict):
                    continue
                location = {
                    "file": path,
                    "line": hit.get("line"),
                    "rule_id": hit.get("rule_id"),
                    "sink_fingerprint": hit.get("sink_fingerprint"),
                    "occurrence": int(hit.get("occurrence", 0) or 0),
                }
                findings_list = result["findings"]
                try:
                    finding, _created = ctx.findings.create_finding(
                        engagement_id=ctx.engagement_id,
                        tenant_id=ctx.tenant_id,
                        title=_redact(hit.get("title") or "Static rule hit"),
                        severity=hit.get("severity") or "medium",
                        vulnerability_class=hit.get("vulnerability_class") or "unknown",
                        asset=ctx.source_asset,
                        description=_redact(hit.get("description") or ""),
                        evidence_refs=[exec_res.evidence_id],
                        created_by=ctx.actor,
                        location=location,
                        remediation=_redact(hit.get("remediation") or ""),
                        proof_level=ProofLevel.OBSERVED.value,
                        discovered_run_id=ctx.run_id,
                        discovery_environment_digest=ctx.environment_digest,
                    )
                except FindingError:
                    continue
                if finding.finding_id not in findings_list:
                    findings_list.append(finding.finding_id)

        reasons = _list_reason()
        if max_files_skipped:
            reasons.append(
                f"agent max_files cap ({limit}) skipped {max_files_skipped} of {len(candidates) + max_files_skipped} code-like file(s)"
            )
        if oversize_files:
            reasons.append(
                f"{oversize_files} file(s) exceeded {MAX_SOURCE_FILE_BYTES} bytes; only the first {MAX_SOURCE_FILE_BYTES} bytes were scanned"
            )
        if binary_files:
            reasons.append(f"{binary_files} binary file(s) could not be rule-scanned")
        if failures:
            reasons.append(f"{len(failures)} file(s) failed to scan")
        truncated = bool(
            list_truncated or list_unscanned or list_reasons or max_files_skipped or oversize_files
        )
        incomplete_scan = truncated or binary_files > 0 or bool(failures)
        unscanned = max_files_skipped + binary_files + oversize_files + len(failures) + list_unscanned
        counts = {
            "discovered": list_discovered,
            "eligible": list_eligible,
            "listed": len(files),
            "selected": len(candidates),
            "scanned": full_scanned,
            "unscanned": unscanned,
            "truncated": truncated,
            "skipped": {
                "non_code": non_code,
                "max_files_cap": max_files_skipped,
                "binary": binary_files,
                "over_size_cap": oversize_files,
                "failed": len(failures),
                "source_list_cap": list_cap,
                "source_list_skipped": list_unscanned,
            },
        }
        _record_accounting(ctx, "code.scan", counts, reasons, incomplete_scan)

        if not result["terminated"]:
            _guard(ctx, result)

        if result["terminated"]:
            note = f"supervisor terminated scan: {result['termination_reason']}"
            if failures:
                note += f"; failures: {'; '.join(failures[:3])}"
            if reasons:
                note += "; " + "; ".join(reasons)
            _record_coverage(ctx, ctx.source_asset, "source_review", "blocked", note=note, evidence_refs=scanned_evidence[:10])
        elif failures or incomplete_scan:
            note_parts: list[str] = []
            if failures:
                note_parts.append(
                    f"partial scan: {len(scanned_evidence)}/{len(candidates)} files scanned; failures: {'; '.join(failures[:3])}"
                )
            if reasons:
                note_parts.append("truncated scan: " + "; ".join(reasons))
            _record_coverage(
                ctx,
                ctx.source_asset,
                "source_review",
                "blocked",
                note="; ".join(note_parts),
                evidence_refs=scanned_evidence[:10],
            )
        elif scanned_evidence:
            _record_coverage(
                ctx,
                ctx.source_asset,
                "source_review",
                "covered",
                note=f"{len(scanned_evidence)} files scanned",
                evidence_refs=scanned_evidence[:10],
            )
        else:
            _record_coverage(ctx, ctx.source_asset, "source_review", "blocked", note="no files were scanned")
        return result


# ---------------------------------------------------------------------------
# Web Tester
# ---------------------------------------------------------------------------


class WebTesterAgent:
    """Analyze the passive HTTP observation for header and cookie weaknesses."""

    def run(self, ctx: AgentContext) -> dict:
        result = _empty_result()
        if _guard(ctx, result):
            return result
        if not ctx.target_url:
            return result
        host = extract_host(ctx.target_url) or ctx.target_url

        recon = _latest_observation(ctx, "recon.http_root")
        evidence_id = ((recon or {}).get("data") or {}).get("evidence_id")
        artifact = ctx.store.get("evidence", evidence_id) if evidence_id else None
        if not artifact:
            _record_coverage(
                ctx,
                host,
                "passive_http",
                "blocked",
                note="no passive HTTP observation evidence is available",
            )
            _guard(ctx, result)
            return result

        payload = _http_evidence_payload(ctx, evidence_id)
        if payload is None:
            _record_coverage(
                ctx,
                host,
                "passive_http",
                "blocked",
                note="HTTP observation evidence could not be read",
                evidence_refs=[evidence_id],
            )
            _guard(ctx, result)
            return result

        try:
            status = int(payload.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        final_url = str(payload.get("final_url") or ctx.target_url)
        headers = payload.get("headers") if isinstance(payload.get("headers"), dict) else {}
        if status <= 0 or status >= 400:
            _record_coverage(
                ctx,
                host,
                "passive_http",
                "blocked",
                note=f"HTTP observation returned status {status}; headers not analyzed",
                evidence_refs=[evidence_id],
            )
            _guard(ctx, result)
            return result

        conditions = http_conditions(headers, final_url, payload.get("cookies") if isinstance(payload.get("cookies"), list) else None)
        present = [condition for condition, holds in conditions.items() if holds]
        try:
            cap = max(0, int(ctx.max_http_findings))
        except (TypeError, ValueError):
            cap = 20
        limited = present[:cap]

        for condition in limited:
            info = _rule_info(condition)
            if not info:
                continue
            target_url = final_url if parse_url(final_url) is not None else ctx.target_url
            location = {
                "url": target_url,
                "condition": condition,
                "rule_id": info["rule_id"],
                "occurrence": 0,
            }
            description = (
                f"{info['title']}. Condition '{condition}' was observed in the passive HTTP response "
                f"(status {status}) for {target_url}."
            )
            try:
                finding, _created = ctx.findings.create_finding(
                    engagement_id=ctx.engagement_id,
                    tenant_id=ctx.tenant_id,
                    title=_redact(info["title"]),
                    severity=info["severity"],
                    vulnerability_class=info["vulnerability_class"],
                    asset=host,
                    description=_redact(description),
                    evidence_refs=[evidence_id],
                    created_by=ctx.actor,
                    location=location,
                    remediation=_redact(info["remediation"]),
                    proof_level=ProofLevel.OBSERVED.value,
                    discovered_run_id=ctx.run_id,
                    discovery_environment_digest=ctx.environment_digest,
                )
            except FindingError:
                continue
            if finding.finding_id not in result["findings"]:
                result["findings"].append(finding.finding_id)

        note = f"passive HTTP response analyzed ({len(conditions)} conditions checked)"
        if len(present) > len(limited):
            note += f"; finding cap reached ({len(limited)} of {len(present)} conditions)"
        _record_coverage(
            ctx,
            host,
            "passive_http",
            "covered",
            note=note,
            evidence_refs=[evidence_id],
        )
        _guard(ctx, result)
        return result


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------


class VerifierAgent:
    """Fresh-context independent re-derivation of DRAFT or rediscovered findings."""

    @staticmethod
    def _rediscovered_in_run(finding: Any, run_id: str) -> bool:
        for entry in getattr(finding, "history", None) or []:
            if isinstance(entry, dict) and entry.get("event") == "rediscovered" and entry.get("run_id") == run_id:
                return True
        return False

    @staticmethod
    def _verification_candidates(findings: list[Any], run_id: str) -> list[Any]:
        """Only findings created or rediscovered in this run may be verified."""
        terminal = {
            FindingStatus.FALSE_POSITIVE.value,
            FindingStatus.ACCEPTED_RISK.value,
            FindingStatus.CANNOT_CONFIRM.value,
        }
        candidates: list[Any] = []
        for item in findings:
            if item.status in terminal:
                continue
            if item.status == FindingStatus.DRAFT.value or VerifierAgent._rediscovered_in_run(item, run_id):
                candidates.append(item)
        return candidates

    def _prepare(self, ctx: AgentContext, finding: Any, result: dict) -> bool:
        """Move the candidate into a verifiable state.  False means skip it."""
        if finding.created_by == ctx.actor:
            result["skipped"].append({"finding_id": finding.finding_id, "reason": "SELF_VERIFICATION_FORBIDDEN"})
            return False
        try:
            if finding.status == FindingStatus.DRAFT.value:
                ctx.findings.transition(
                    finding.finding_id,
                    FindingStatus.TRIAGE.value,
                    actor=ctx.actor,
                    run_id=ctx.run_id,
                )
            elif finding.status in (
                FindingStatus.VALIDATED.value,
                FindingStatus.FIX_READY.value,
                FindingStatus.FIXED.value,
            ):
                # Rediscovered in a new run: demote first, then re-derive in
                # this run with fresh independent evidence.
                ctx.findings.transition(
                    finding.finding_id,
                    FindingStatus.RETEST_REQUIRED.value,
                    actor=ctx.actor,
                    reason="REDISCOVERED_IN_NEW_RUN",
                    run_id=ctx.run_id,
                )
            elif finding.status in (FindingStatus.TRIAGE.value, FindingStatus.RETEST_REQUIRED.value):
                pass
            else:
                result["skipped"].append({"finding_id": finding.finding_id, "reason": "UNVERIFIABLE_STATUS"})
                return False
        except FindingError as exc:
            result["skipped"].append({"finding_id": finding.finding_id, "reason": exc.code})
            return False
        return True

    def _cannot_confirm(self, ctx: AgentContext, finding_id: str, reason: str) -> None:
        try:
            ctx.findings.transition(
                finding_id,
                FindingStatus.CANNOT_CONFIRM.value,
                actor=ctx.actor,
                reason=_redact(reason)[:200],
            )
        except FindingError:
            pass

    def run(self, ctx: AgentContext) -> dict:
        result = _empty_result()
        result.update({"validated": [], "corroborated": [], "cannot_confirm": [], "skipped": []})
        if _guard(ctx, result):
            return result

        findings = ctx.findings.list(ctx.engagement_id, ctx.tenant_id)
        candidates = self._verification_candidates(findings, ctx.run_id)
        # One fresh verification action per file/URL: several findings can share
        # the same independent evidence, which keeps verification efficient and
        # avoids tripping the duplicate-action loop cap.
        scan_cache: dict[tuple[str, str], tuple[Any, Action | None]] = {}
        http_cache: dict[str, tuple[Any, Action | None]] = {}
        for finding in candidates:
            if not self._prepare(ctx, finding, result):
                continue
            location = dict(finding.location or {})
            target_file = location.get("file")
            rule_id = location.get("rule_id")
            url_condition = location.get("condition")

            if target_file and rule_id:
                scan_key = (finding.asset, str(target_file))
                if scan_key not in scan_cache:
                    scan_cache[scan_key] = _perform(
                        ctx, "code.scan", {"asset": finding.asset, "path": target_file}, result
                    )
                exec_res, action = scan_cache[scan_key]
                if result["terminated"]:
                    self._cannot_confirm(ctx, finding.finding_id, "NOT_VERIFIED_SUPERVISOR_TERMINATED")
                    break
                matched = False
                matched_line = 0
                failure = "NOT_REPRODUCED"
                if exec_res is not None and action is not None and exec_res.status == "executed" and exec_res.output is not None and exec_res.evidence_id:
                    for hit in exec_res.output.get("findings") or []:
                        if not isinstance(hit, dict):
                            continue
                        try:
                            occurrence = int(hit.get("occurrence", 0) or 0)
                        except (TypeError, ValueError):
                            occurrence = -1
                        if (
                            hit.get("rule_id") == rule_id
                            and hit.get("sink_fingerprint") == location.get("sink_fingerprint")
                            and occurrence == int(location.get("occurrence", 0) or 0)
                            and hit.get("rule_id")
                        ):
                            matched = True
                            try:
                                matched_line = int(hit.get("line", 0) or 0)
                            except (TypeError, ValueError):
                                matched_line = 0
                            break
                    if matched:
                        # A code.scan re-match (even with a taint counterpart in
                        # the same output) is static corroboration only. It never
                        # sets VALIDATED/REPRODUCED; that needs fresh evidence
                        # from a genuinely different independent action.
                        try:
                            ctx.findings.record_static_corroboration(
                                finding.finding_id,
                                actor=ctx.actor,
                                run_id=ctx.run_id,
                                verification_evidence_refs=[exec_res.evidence_id],
                                verification_action_id=action.id,
                                basis="RULE_RECONFIRMED",
                                reason="STATIC_RULE_RECONFIRMED",
                            )
                            result["corroborated"].append(finding.finding_id)
                        except FindingError as exc:
                            self._cannot_confirm(ctx, finding.finding_id, exc.code)
                            result["cannot_confirm"].append(finding.finding_id)
                        continue
                elif exec_res is not None:
                    failure = _failure_reason(exec_res)
                self._cannot_confirm(ctx, finding.finding_id, failure)
                result["cannot_confirm"].append(finding.finding_id)

            elif location.get("url") and url_condition:
                observe_url = ctx.target_url or str(location.get("url"))
                if observe_url not in http_cache:
                    http_cache[observe_url] = _perform(
                        ctx, "http.observe", {"url": observe_url, "method": "GET"}, result
                    )
                exec_res, action = http_cache[observe_url]
                if result["terminated"]:
                    self._cannot_confirm(ctx, finding.finding_id, "NOT_VERIFIED_SUPERVISOR_TERMINATED")
                    break
                matched = False
                failure = "NOT_REPRODUCED"
                if exec_res is not None and action is not None and exec_res.status == "executed" and exec_res.output is not None and exec_res.evidence_id:
                    output = exec_res.output
                    try:
                        status = int(output.get("status") or 0)
                    except (TypeError, ValueError):
                        status = 0
                    headers = output.get("headers") if isinstance(output.get("headers"), dict) else {}
                    final_url = str(output.get("final_url") or observe_url)
                    recomputed = http_conditions(headers, final_url, output.get("cookies") if isinstance(output.get("cookies"), list) else None)
                    if status > 0 and status < 400 and recomputed.get(str(url_condition)) is True:
                        matched = True
                    if matched:
                        try:
                            ctx.findings.transition(
                                finding.finding_id,
                                FindingStatus.VALIDATED.value,
                                actor=ctx.actor,
                                run_id=ctx.run_id,
                                proof_level=ProofLevel.REPRODUCED.value,
                                verification_evidence_refs=[exec_res.evidence_id],
                                verification_action_id=action.id,
                            )
                            result["validated"].append(finding.finding_id)
                        except FindingError as exc:
                            self._cannot_confirm(ctx, finding.finding_id, exc.code)
                            result["cannot_confirm"].append(finding.finding_id)
                        continue
                elif exec_res is not None:
                    failure = _failure_reason(exec_res)
                self._cannot_confirm(ctx, finding.finding_id, failure)
                result["cannot_confirm"].append(finding.finding_id)

            else:
                self._cannot_confirm(ctx, finding.finding_id, "NO_VERIFICATION_METHOD")
                result["cannot_confirm"].append(finding.finding_id)

        _guard(ctx, result)
        return result


__all__ = [
    "AgentContext",
    "ReconAgent",
    "CodeAuditorAgent",
    "WebTesterAgent",
    "VerifierAgent",
    "http_conditions",
    "HTTP_RULES",
    "CODE_EXTENSIONS",
]
