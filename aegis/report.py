"""Report builders for AEGIS v1.0: SARIF 2.1.0, JSON, Markdown.

Confirmed findings (VALIDATED or later) enter SARIF and the executive severity
summary; statically corroborated findings (TRIAGE with proof CORROBORATED) also
enter SARIF with ``verified=false`` so baseline suppression and reporting stay
honest without overstating proof.  All untrusted text is stripped of control
characters and escaped before it reaches Markdown.  Raw evidence is never
included; evidence ids are referenced only.
"""
from __future__ import annotations

import re
from typing import Any

from aegis import __version__
from aegis.baseline import apply_baseline_to_sarif, split_by_baseline
from aegis.evidence import EvidenceStore
from aegis.models import (
    CONFIRMED_STATUSES,
    PROOF_ORDER,
    SEVERITY_ORDER,
    Finding,
    FindingStatus,
    ProofLevel,
    utc_now,
)

HONESTY_BLOCK = (
    "Deterministic static rules and passive HTTP checks; no exploit payloads, no "
    "authentication or business-logic testing, no LLM. Severity is a rule default and "
    "needs human triage. A default scan does not produce proof above REPRODUCED; "
    "IMPACT_DEMONSTRATED requires the explicit R3 lab proof. The tool does not fix "
    "code automatically; remediation requires an explicit remediate action. "
)

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


# ---------------------------------------------------------------------------
# Sanitising helpers
# ---------------------------------------------------------------------------

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_control(value: Any) -> str:
    """Remove control characters (keep newline and tab) from untrusted text."""
    text = "" if value is None else str(value)
    return _CONTROL_RE.sub("", text)


def md_inline(value: Any) -> str:
    """Escape a value for use inline in Markdown (no raw HTML, no table breaks)."""
    text = strip_control(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = text.replace("`", "\\`").replace("|", "\\|").replace("*", "\\*").replace("_", "\\_")
    return text


def md_code(value: Any) -> str:
    """Wrap untrusted text in a code fence longer than any backtick run inside it."""
    text = strip_control(value).replace("\r\n", "\n").replace("\r", "\n")
    longest = max((len(match) for match in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1 if longest >= 3 else 3)
    if not text.endswith("\n"):
        text += "\n"
    return f"{fence}\n{text}{fence}"


def _as_finding(item: Finding | dict) -> Finding:
    return item if isinstance(item, Finding) else Finding.from_dict(item)


def _normalize_findings(findings: list[Any]) -> list[Finding]:
    items = [_as_finding(f) for f in findings or []]
    return sorted(items, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.finding_id))


def confirmed_findings(findings: list[Any]) -> list[Finding]:
    return [f for f in _normalize_findings(findings) if f.status in CONFIRMED_STATUSES]


def unconfirmed_findings(findings: list[Any]) -> list[Finding]:
    return [f for f in _normalize_findings(findings) if f.status not in CONFIRMED_STATUSES]


def _is_static_corroborated(finding: Finding) -> bool:
    return (
        finding.status in (FindingStatus.TRIAGE.value, FindingStatus.RETEST_REQUIRED.value)
        and PROOF_ORDER.get(str(finding.proof_level), 0) >= PROOF_ORDER[ProofLevel.CORROBORATED.value]
    )


def _sarif_findings(findings: list[Any]) -> list[Finding]:
    return [
        f for f in _normalize_findings(findings)
        if f.status in CONFIRMED_STATUSES or _is_static_corroborated(f)
    ]


def finding_belongs_to_run(finding: Any, run_id: str) -> bool:
    """True when the finding was created, rediscovered, validated or retested in run_id."""
    if not isinstance(run_id, str) or not run_id:
        return False
    item = _as_finding(finding)
    if item.discovered_run_id == run_id or item.validated_run_id == run_id or item.retest_run_id == run_id:
        return True
    for entry in item.history or []:
        if isinstance(entry, dict) and entry.get("run_id") == run_id:
            return True
    return False


def split_run_findings(findings: list[Any], run_id: str) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (this run's findings, carried over from earlier runs)."""
    items = _normalize_findings(findings)
    own = [f for f in items if finding_belongs_to_run(f, run_id)]
    carried = [f for f in items if not finding_belongs_to_run(f, run_id)]
    return own, carried


def _carried_summary(finding: Finding) -> dict:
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


def count_findings(findings: list[Any]) -> dict:
    """Counts split into confirmed and unconfirmed, by status and confirmed severity."""
    items = _normalize_findings(findings)
    by_status: dict[str, int] = {}
    by_severity_confirmed: dict[str, int] = {}
    for finding in items:
        by_status[finding.status] = by_status.get(finding.status, 0) + 1
        if finding.status in CONFIRMED_STATUSES:
            by_severity_confirmed[finding.severity] = by_severity_confirmed.get(finding.severity, 0) + 1
    return {
        "by_status": by_status,
        "by_severity_confirmed": by_severity_confirmed,
        "confirmed": sum(1 for f in items if f.status in CONFIRMED_STATUSES),
        "unconfirmed": sum(1 for f in items if f.status not in CONFIRMED_STATUSES),
        "total": len(items),
    }


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def build_findings_json(
    findings: list[Any],
    *,
    engagement_id: str,
    run_id: str,
    generated_at: str | None = None,
    carried_over: list[Any] | None = None,
    incomplete_reasons: list[str] | None = None,
    coverage_accounting: list[dict] | None = None,
    exit_code: int | None = None,
) -> dict:
    """Stable machine-readable export for this run.  Carried-over findings are
    listed separately and never counted."""
    items = _normalize_findings(findings)
    carried = _normalize_findings(carried_over or [])
    doc: dict[str, Any] = {
        "schema_version": "1.0",
        "engagement_id": engagement_id,
        "run_id": run_id,
        "generated_at": generated_at or utc_now(),
        "counts": count_findings(items),
        "findings": [f.to_dict() for f in items],
        "carried_over": [_carried_summary(f) for f in carried],
    }
    if exit_code is not None:
        doc["exit_code"] = exit_code
    if incomplete_reasons is not None:
        doc["incomplete"] = bool(incomplete_reasons)
        doc["incomplete_reasons"] = [strip_control(reason)[:500] for reason in incomplete_reasons]
    if coverage_accounting is not None:
        doc["coverage_accounting"] = coverage_accounting
    return doc


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------


def _sarif_rule_id(finding: Finding) -> str:
    rule_id = (finding.location or {}).get("rule_id")
    if isinstance(rule_id, str) and rule_id.strip():
        return rule_id.strip()
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", finding.vulnerability_class or "unknown").upper() or "UNKNOWN"


def _sarif_location(finding: Finding) -> dict:
    location = finding.location or {}
    file_ref = location.get("file")
    url_ref = location.get("url")
    uri = file_ref or url_ref or finding.asset
    artifact: dict[str, Any] = {"uri": str(uri)}
    physical: dict[str, Any] = {"artifactLocation": artifact}
    line = location.get("line")
    if isinstance(line, int) and line > 0:
        physical["region"] = {"startLine": line}
    return {"physicalLocation": physical}


def build_sarif(
    findings: list[Any],
    *,
    tool_version: str | None = None,
    run_id: str | None = None,
    baseline: dict | None = None,
    incomplete_reasons: list[str] | None = None,
    coverage_accounting: list[dict] | None = None,
    exit_code: int | None = None,
) -> dict:
    """SARIF 2.1.0 document.  Confirmed and statically corroborated findings."""
    items = _sarif_findings(findings)
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for finding in items:
        rule_id = _sarif_rule_id(finding)
        rule = rules.get(rule_id)
        if rule is None:
            rule = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": strip_control(finding.title)[:200] or rule_id},
                "help": {"text": strip_control(finding.remediation)[:2000] or "Review the finding and remediate the root cause."},
                "properties": {
                    "vulnerability_class": finding.vulnerability_class,
                    "rule_severity": finding.severity,
                },
            }
            rules[rule_id] = rule
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL.get(finding.severity, "warning"),
                "message": {"text": strip_control(f"{finding.title}: {finding.description}")[:4000]},
                "locations": [_sarif_location(finding)],
                "partialFingerprints": {"aegisDedupKey": finding.dedup_key},
                "properties": {
                    "finding_id": finding.finding_id,
                    "status": finding.status,
                    "proof_level": finding.proof_level,
                    "severity": finding.severity,
                    "asset": finding.asset,
                    "vulnerability_class": finding.vulnerability_class,
                    "evidence_count": len(finding.evidence_refs),
                    "verified": finding.status in CONFIRMED_STATUSES,
                    "corroborated": _is_static_corroborated(finding),
                },
            }
        )
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "aegis",
                "version": tool_version or __version__,
                "informationUri": "https://github.com/knarayanareddy/Cerebrus",
                "rules": [rules[key] for key in sorted(rules)],
            }
        },
        "results": results,
    }
    if run_id:
        run["automationDetails"] = {"id": run_id}
    if incomplete_reasons is not None or coverage_accounting is not None:
        props: dict[str, Any] = {}
        if incomplete_reasons is not None:
            props["aegisIncomplete"] = bool(incomplete_reasons)
            props["aegisIncompleteReasons"] = [strip_control(reason)[:500] for reason in incomplete_reasons]
        if coverage_accounting is not None:
            truncated: list[str] = []
            for accounting in coverage_accounting:
                if not isinstance(accounting, dict):
                    continue
                engines = accounting.get("engines") if isinstance(accounting.get("engines"), dict) else {}
                for engine_name in sorted(engines):
                    engine = engines.get(engine_name)
                    if isinstance(engine, dict) and engine.get("incomplete"):
                        truncated.append(f"{accounting.get('asset')}/{engine_name}")
            props["aegisTruncatedEngines"] = truncated
        run["properties"] = props
        if incomplete_reasons is not None:
            invocation: dict[str, Any] = {"executionSuccessful": not bool(incomplete_reasons)}
            if isinstance(exit_code, int):
                invocation["exitCode"] = exit_code
            run["invocations"] = [invocation]
    doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [run],
    }
    if baseline is not None:
        doc, _summary = apply_baseline_to_sarif(doc, baseline)
    return doc


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def _location_text(finding: Finding) -> str:
    location = finding.location or {}
    parts: list[str] = []
    if location.get("file"):
        line = location.get("line")
        parts.append(f"{location['file']}" + (f":{line}" if line not in (None, "") else ""))
    if location.get("url"):
        parts.append(str(location["url"]))
    if location.get("condition"):
        parts.append(f"condition `{md_inline(location['condition'])}`")
    if not parts:
        parts.append(finding.asset)
    return ", ".join(md_inline(p) for p in parts)


def build_report_md(
    store: Any,
    engagement_id: str,
    run_id: str,
    manifest: dict | None = None,
    evidence_store: EvidenceStore | None = None,
    tenant_id: str | None = None,
    baseline: dict | None = None,
) -> str:
    """Human-readable Markdown report for one run.  Untrusted values are escaped.

    Confirmed counts cover only findings that belong to run_id (created,
    rediscovered, validated or retested in this run).  Findings from earlier
    runs are listed separately as carried over.
    """
    manifest = dict(manifest or {})
    incomplete = manifest.get("incomplete_reasons") or []
    if store is not None:
        raw_findings = store.list("findings", engagement_id=engagement_id, tenant_id=tenant_id)
    else:
        raw_findings = []
    all_items, carried = split_run_findings(raw_findings, run_id)
    items, suppressed, _baseline_summary = split_by_baseline(all_items, baseline)
    confirmed = [f for f in items if f.status in CONFIRMED_STATUSES]
    unconfirmed = [f for f in items if f.status not in CONFIRMED_STATUSES]
    counts = count_findings(items)

    lines: list[str] = []
    lines.append(f"# AEGIS report — run {md_inline(run_id)}")
    lines.append("")
    lines.append(f"- Engagement: `{md_inline(engagement_id)}`")
    lines.append(f"- Run: `{md_inline(run_id)}`")
    lines.append(f"- Status: `{md_inline(manifest.get('status', 'UNKNOWN'))}` · exit code `{md_inline(manifest.get('exit_code', '?'))}`")
    if manifest.get("roe_revision") is not None:
        lines.append(f"- RoE revision: `{md_inline(manifest.get('roe_revision'))}` · RoE hash: `{md_inline(manifest.get('roe_hash', ''))}`")
    if manifest.get("started_at"):
        lines.append(f"- Started: {md_inline(manifest.get('started_at'))} · Finished: {md_inline(manifest.get('finished_at') or '')}")
    lines.append("")
    lines.append("> **Scope and honesty statement.** " + HONESTY_BLOCK)
    lines.append("")
    lines.append("Use only on systems you own or have explicit written authorization to assess.")
    lines.append("")

    # Executive summary (confirmed only)
    lines.append("## Executive summary")
    lines.append("")
    lines.append(f"Confirmed findings: **{counts['confirmed']}**. Unconfirmed hypotheses: **{counts['unconfirmed']}** (excluded from severity counts and SARIF).")
    lines.append("")
    if confirmed:
        lines.append("| Severity | Confirmed count |")
        lines.append("|---|---|")
        for severity in ("critical", "high", "medium", "low", "info"):
            lines.append(f"| {severity} | {counts['by_severity_confirmed'].get(severity, 0)} |")
    elif incomplete:
        lines.append("No confirmed findings in this run. **This run is incomplete; an empty result must not be read as clean.**")
    else:
        lines.append("No confirmed findings in this run.")
    lines.append("")
    if confirmed:
        lines.append("| Severity | Status | Proof | Finding | Asset | Location |")
        lines.append("|---|---|---|---|---|---|")
        for f in confirmed:
            lines.append(
                f"| {md_inline(f.severity)} | {md_inline(f.status)} | {md_inline(f.proof_level)} | "
                f"{md_inline(f.title)} | {md_inline(f.asset)} | {_location_text(f)} |"
            )
        lines.append("")

    # Coverage and completeness
    lines.append("## Coverage and completeness")
    lines.append("")
    expected = manifest.get("expected_coverage") or {}
    coverage = manifest.get("coverage") or {}
    if expected:
        lines.append("| Asset | Direction | State |")
        lines.append("|---|---|---|")
        for asset in sorted(expected):
            for direction in expected[asset]:
                state = (coverage.get(asset) or {}).get(direction, "missing")
                lines.append(f"| {md_inline(asset)} | {md_inline(direction)} | {md_inline(state)} |")
        lines.append("")
    else:
        lines.append("No expected coverage recorded in the manifest.")
        lines.append("")
    unaccounted = manifest.get("coverage_unaccounted") or []
    if unaccounted:
        lines.append("**Unaccounted coverage:**")
        lines.append("")
        for item in unaccounted:
            if isinstance(item, dict):
                lines.append(f"- {md_inline(item.get('asset'))} / {md_inline(item.get('direction'))}")
            else:
                lines.append(f"- {md_inline(item)}")
        lines.append("")
    accounting = manifest.get("coverage_accounting") or []
    if accounting:
        lines.append("**File and rule coverage accounting:**")
        lines.append("")
        lines.append("| Asset | Engine | Discovered | Selected | Scanned | Unscanned | Truncated | Skipped |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for doc in accounting:
            if not isinstance(doc, dict):
                continue
            engines = doc.get("engines") if isinstance(doc.get("engines"), dict) else {}
            for engine_name in sorted(engines):
                entry = engines.get(engine_name)
                if not isinstance(entry, dict):
                    continue
                skipped = entry.get("skipped") if isinstance(entry.get("skipped"), dict) else {}
                skipped_text = ", ".join(
                    f"{key}={value}" for key, value in sorted(skipped.items()) if value
                ) or "none"
                lines.append(
                    f"| {md_inline(doc.get('asset'))} | {md_inline(engine_name)} | "
                    f"{md_inline(entry.get('discovered', '?'))} | {md_inline(entry.get('selected', entry.get('hashed', '?')))} | "
                    f"{md_inline(entry.get('scanned', entry.get('hashed', '?')))} | {md_inline(entry.get('unscanned', 0))} | "
                    f"{md_inline('yes' if entry.get('truncated') else 'no')} | {md_inline(skipped_text)} |"
                )
        lines.append("")
        lines.append(
            "Skipped counts include cap, depth, symlink, size and walk-budget entries; "
            "non-code files are listed but not rule-scanned and do not by themselves make a run incomplete."
        )
        lines.append("")
        engine_reasons: list[str] = []
        for doc in accounting:
            if not isinstance(doc, dict):
                continue
            engines = doc.get("engines") if isinstance(doc.get("engines"), dict) else {}
            for engine_name in sorted(engines):
                entry = engines.get(engine_name)
                if not isinstance(entry, dict):
                    continue
                for reason in entry.get("reasons") or []:
                    text = f"{doc.get('asset')}/{engine_name}: {reason}"
                    if text not in engine_reasons:
                        engine_reasons.append(text)
        if engine_reasons:
            lines.append("**Truncation or cap reasons:**")
            lines.append("")
            for reason in engine_reasons:
                lines.append(f"- {md_inline(reason)}")
            lines.append("")
    if incomplete:
        lines.append("**Incomplete run reasons:**")
        lines.append("")
        for reason in incomplete:
            lines.append(f"- {md_inline(reason)}")
        lines.append("")
    elif expected:
        lines.append("Coverage is fully accounted for the expected assets and directions.")
        lines.append("")
    else:
        lines.append("No expected coverage recorded for this run.")
        lines.append("")

    # Confirmed findings detail
    lines.append("## Confirmed findings")
    lines.append("")
    if not confirmed:
        lines.append("None.")
        lines.append("")
    for index, finding in enumerate(confirmed, start=1):
        lines.append(f"### {index}. {md_inline(finding.title)}")
        lines.append("")
        lines.append(f"- Severity: **{md_inline(finding.severity)}** (rule default; needs human triage)")
        lines.append(f"- Status: `{md_inline(finding.status)}` · Proof level: `{md_inline(finding.proof_level)}`")
        lines.append(f"- Finding ID: `{md_inline(finding.finding_id)}`")
        lines.append(f"- Asset: `{md_inline(finding.asset)}`")
        lines.append(f"- Location: {_location_text(finding)}")
        if finding.location and finding.location.get("sink_fingerprint"):
            lines.append("- Matched pattern (redacted):")
            lines.append("")
            lines.append(md_code(finding.location.get("sink_fingerprint")))
        lines.append("")
        lines.append(md_inline(finding.description))
        lines.append("")
        if finding.remediation:
            lines.append(f"**Remediation:** {md_inline(finding.remediation)}")
            lines.append("")
        lines.append(f"Evidence references: {', '.join('`' + md_inline(ref) + '`' for ref in finding.evidence_refs) or 'none'}")
        lines.append("")
        if evidence_store is not None:
            lines.append("Evidence references are validated by hash in the evidence bundle. Raw evidence may contain secrets; use the redacted copy for review.")
            lines.append("")

    # Findings suppressed by an explicit, reviewed baseline (dedup key only)
    if suppressed:
        lines.append("## Baselined findings (suppressed)")
        lines.append("")
        lines.append("These findings match a reviewed FALSE_POSITIVE or ACCEPTED_RISK baseline entry by dedup key. They are excluded from confirmed counts and CI failure thresholds, and remain visible in SARIF with a suppression record.")
        lines.append("")
        for finding in suppressed:
            lines.append(
                f"- {md_inline(finding.title)} — status `{md_inline(finding.status)}`, severity `{md_inline(finding.severity)}`, "
                f"proof `{md_inline(finding.proof_level)}`, id `{md_inline(finding.finding_id)}`"
            )
        lines.append("")

    # Findings carried over from earlier runs (not counted in this run)
    lines.append("## Carried over from earlier runs")
    lines.append("")
    lines.append("These findings were recorded in earlier runs of this engagement. They are not counted in this run's confirmed totals, severity summary, or SARIF.")
    lines.append("")
    if not carried:
        lines.append("None.")
        lines.append("")
    else:
        for finding in carried:
            validated = finding.validated_run_id or "not validated"
            lines.append(
                f"- {md_inline(finding.title)} — status `{md_inline(finding.status)}`, severity `{md_inline(finding.severity)}`, "
                f"proof `{md_inline(finding.proof_level)}`, id `{md_inline(finding.finding_id)}`, validated in run `{md_inline(validated)}`"
            )
        lines.append("")

    # Unverified hypotheses
    lines.append("## Unverified hypotheses")
    lines.append("")
    lines.append("These items were not independently confirmed. They are excluded from the confirmed severity counts and from SARIF.")
    lines.append("")
    if not unconfirmed:
        lines.append("None.")
        lines.append("")
    else:
        for finding in unconfirmed:
            reason = ""
            for entry in reversed(finding.history or []):
                if entry.get("to") == finding.status and entry.get("reason"):
                    reason = str(entry["reason"])
                    break
            suffix = f" (reason: {md_inline(reason)})" if reason else ""
            lines.append(f"- {md_inline(finding.title)} — status `{md_inline(finding.status)}`, proof `{md_inline(finding.proof_level)}`, id `{md_inline(finding.finding_id)}`{suffix}")
        lines.append("")

    # Actions
    denied = manifest.get("denied_actions") or []
    pending = manifest.get("pending_approvals") or []
    lines.append("## Policy decisions on actions")
    lines.append("")
    lines.append(f"Denied actions: {len(denied)} · Actions waiting for approval: {len(pending)}.")
    lines.append("")
    for group_name, group in (("Denied", denied), ("Pending approval", pending)):
        for entry in group:
            if not isinstance(entry, dict):
                continue
            codes = ", ".join(md_inline(c) for c in (entry.get("reason_codes") or []))
            lines.append(f"- {group_name}: tool `{md_inline(entry.get('tool'))}` action `{md_inline(entry.get('action_id'))}` — {codes or 'no reason codes'}")
    if denied or pending:
        lines.append("")

    # Limitations
    lines.append("## Limitations")
    lines.append("")
    limitations = manifest.get("limitations") or [
        "no automated fix; remediation is manual",
        "in-process execution; not an OS sandbox",
        "rule defaults, no LLM, proof max REPRODUCED",
        "scope is host/CIDR/repo by default; optional signed-RoE entries add port, protocol and HTTP-method limits",
    ]
    for item in limitations:
        lines.append(f"- {md_inline(item)}")
    lines.append("")
    lines.append("Raw proof artifacts are in the evidence bundle. Verify them with `python3 -m aegis evidence verify --bundle <dir> --key <keyfile>`.")
    lines.append("")
    return "\n".join(lines)


__all__ = [
    "HONESTY_BLOCK",
    "build_findings_json",
    "build_report_md",
    "build_sarif",
    "confirmed_findings",
    "count_findings",
    "finding_belongs_to_run",
    "md_code",
    "md_inline",
    "split_run_findings",
    "strip_control",
    "unconfirmed_findings",
]
