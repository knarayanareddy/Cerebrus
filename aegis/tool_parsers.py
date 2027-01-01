"""Versioned, fail-closed output parsers for pinned external tools (V3-05).

Each parser turns raw tool stdout into a normalized document with assets, facts,
findings, evidence references and coverage accounting.  Parsers never create
VALIDATED or IMPACT findings: every normalized finding is a static/tool
observation at ``OBSERVED`` and must still go through the evidence-before-
severity path (``FindingService.create_finding`` + Verifier).

Failure semantics are fail-closed:

- Unparseable output returns no findings and marks coverage incomplete.
- Partially parseable output keeps the valid records, counts dropped records
  and marks coverage incomplete.
- A timed-out or truncated tool run marks coverage incomplete even when the
  parses parse cleanly.

Parser and ruleset provenance is attached to every document.  No real external
tool binary is executed in this module; tests use golden fixtures.
"""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import urlsplit

from aegis.coverage import record_scan_accounting
from aegis.redaction import redact_text

PARSER_CONTRACT_VERSION = "aegis-tool-parser-v1"

# tool name -> (parser_version, format)
TOOL_PARSERS: dict[str, tuple[str, str]] = {
    "nuclei.scan": ("nuclei-jsonl-1", "jsonl"),
    "sqlmap.test": ("sqlmap-json-1", "json"),
    "semgrep.scan": ("semgrep-json-1", "json"),
    "nmap.scan": ("nmap-xml-1", "xml"),
}

_SEVERITIES = ("info", "low", "medium", "high", "critical")


def _sha_key(*parts: Any) -> str:
    import hashlib

    joined = "\x1f".join("" if part is None else str(part) for part in parts)
    return "sha256:" + hashlib.sha256(joined.encode("utf-8", "replace")).hexdigest()


def _redact(value: Any, limit: int = 400) -> str:
    text = value if isinstance(value, str) else str(value)
    redacted, _ = redact_text(text)
    redacted = " ".join(redacted.split())
    return redacted[:limit]


def _redact_location(location: Any) -> dict:
    if not isinstance(location, dict):
        return {}
    out: dict[str, Any] = {}
    for key, value in list(location.items())[:20]:
        if isinstance(value, str):
            out[str(key)[:64]] = _redact(value, 500)
        elif isinstance(value, (int, float, bool)) or value is None:
            out[str(key)[:64]] = value
        else:
            out[str(key)[:64]] = _redact(value, 500)
    return out


def _severity(value: Any, default: str = "medium") -> str:
    text = str(value or "").strip().lower()
    mapping = {
        "error": "high",
        "warning": "medium",
        "warn": "medium",
        "info": "info",
        "note": "info",
        "informational": "info",
        "unknown": default,
    }
    text = mapping.get(text, text)
    return text if text in _SEVERITIES else default


def _asset_of(url: Any) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    try:
        parsed = urlsplit(text)
    except ValueError:
        return ""
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _finding(
    *,
    tool: str,
    parser_version: str,
    rule_id: str,
    title: str,
    severity: str,
    vulnerability_class: str,
    asset: str,
    location: dict,
    description: str,
    remediation: str,
    dedup_parts: tuple,
    provenance: dict,
    snippet: str = "",
) -> dict:
    return {
        "rule_id": _redact(rule_id, 160),
        "title": _redact(title, 240),
        "severity": _severity(severity),
        "vulnerability_class": vulnerability_class,
        "asset": _redact(asset, 300),
        "location": _redact_location(location),
        "snippet": _redact(snippet),
        "description": _redact(description, 600),
        "remediation": _redact(remediation, 400),
        "proof_level": "OBSERVED",
        "source": {"tool": tool, "parser_version": parser_version, **provenance},
        "dedup_key": _sha_key(tool, *dedup_parts),
    }


def _doc(tool: str, *, status: str, provenance: dict, record_count: int = 0,
         dropped: int = 0, findings: list[dict] | None = None,
         facts: list[dict] | None = None, assets: list[dict] | None = None,
         evidence: list[dict] | None = None, reasons: list[str] | None = None,
         timed_out: bool = False, truncated: bool = False) -> dict:
    if tool not in TOOL_PARSERS:
        raise ValueError("UNKNOWN_TOOL_PARSER")
    parser_version, fmt = TOOL_PARSERS[tool]
    all_reasons = list(dict.fromkeys(str(r) for r in (reasons or []) if str(r)))
    incomplete = bool(all_reasons) or status != "ok" or dropped > 0 or timed_out or truncated
    if timed_out and "parser:timed_out" not in all_reasons:
        all_reasons.append("parser:timed_out")
    if truncated and "parser:truncated" not in all_reasons:
        all_reasons.append("parser:truncated")
    normalized_findings = list(findings or [])
    seen: set[str] = set()
    for item in normalized_findings:
        item.setdefault("proof_level", "OBSERVED")
        item["dedup_key"] = item.get("dedup_key") or _sha_key(
            tool, item.get("rule_id"), item.get("asset"), item.get("location")
        )
        if item["dedup_key"] in seen:
            continue
        seen.add(item["dedup_key"])
    return {
        "contract_version": PARSER_CONTRACT_VERSION,
        "tool": tool,
        "parser_version": parser_version,
        "format": fmt,
        "ruleset_provenance": provenance,
        "status": status,
        "assets": assets or [],
        "facts": facts or [],
        "findings": normalized_findings,
        "evidence": evidence or [],
        "coverage": {
            "complete": not incomplete,
            "incomplete": incomplete,
            "reasons": all_reasons,
            "record_count": record_count,
            "dropped_records": dropped,
            "finding_count": len(seen),
        },
    }


def _load_json(text: str) -> Any:
    return json.loads(text)


def parse_nuclei_jsonl(text: str, *, asset: str = "", timed_out: bool = False,
                       truncated: bool = False) -> dict:
    """Parse Nuclei JSONL output.  Invalid lines are dropped and mark partial."""
    tool = "nuclei.scan"
    provenance = {"ruleset": "nuclei-templates", "ruleset_version": "pinned-3.3.5"}
    findings: list[dict] = []
    facts: list[dict] = []
    dropped = 0
    record_count = 0
    reasons: list[str] = []
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        record_count += 1
        try:
            record = _load_json(stripped)
        except (ValueError, TypeError):
            dropped += 1
            continue
        if not isinstance(record, dict):
            dropped += 1
            continue
        template_id = record.get("template-id") or record.get("templateID") or ""
        info = record.get("info") if isinstance(record.get("info"), dict) else {}
        if not template_id:
            dropped += 1
            continue
        matched_at = _redact(str(record.get("matched-at") or record.get("host") or ""), 500)
        target_asset = asset or _asset_of(matched_at) or _redact(str(record.get("host") or ""), 300)
        name = str(info.get("name") or template_id)
        tags = info.get("tags") if isinstance(info.get("tags"), list) else []
        vuln_class = "misconfiguration" if "misconfig" in [str(t).lower() for t in tags] else "web_vulnerability"
        extracted = record.get("extracted-results") if isinstance(record.get("extracted-results"), list) else []
        evidence_id = _sha_key("nuclei-evidence", template_id, matched_at, line_no)
        findings.append(
            _finding(
                tool=tool,
                parser_version=TOOL_PARSERS[tool][0],
                rule_id=f"NUCLEI-{template_id}"[:120],
                title=name,
                severity=info.get("severity", "info"),
                vulnerability_class=vuln_class,
                asset=target_asset,
                location={
                    "url": matched_at[:500],
                    "line": line_no,
                    "template_id": str(template_id)[:120],
                    "matcher": str(record.get("matcher-name") or "")[:120],
                    "evidence_id": evidence_id,
                },
                description=f"Nuclei template {template_id} matched at {matched_at}. "
                            "This is an OBSERVED tool finding and needs independent verification.",
                remediation="Review the matched template, confirm scope, and remediate the underlying issue. "
                            "Never re-run destructive templates.",
                dedup_parts=(template_id, matched_at, record.get("matcher-name"), record.get("type")),
                provenance=provenance,
                snippet=" ".join(str(item) for item in extracted)[:400],
            )
        )
        facts.append({"kind": "nuclei_match", "template_id": _redact(str(template_id), 120),
                      "asset": target_asset, "matched_at": matched_at[:500]})
    if record_count == 0:
        reasons.append("nuclei:empty_output")
        status = "empty"
    elif dropped == record_count:
        reasons.append(f"nuclei:malformed_records:{dropped}")
        status = "malformed"
    elif dropped:
        reasons.append(f"nuclei:malformed_records:{dropped}")
        status = "partial"
    else:
        status = "ok"
    assets = [{"asset": item, "source": tool} for item in dict.fromkeys(f["asset"] for f in findings if f.get("asset"))]
    return _doc(tool, status=status, provenance=provenance, record_count=record_count,
                dropped=dropped, findings=findings, facts=facts, assets=assets,
                reasons=reasons, timed_out=timed_out, truncated=truncated)


def parse_sqlmap_json(text: str, *, asset: str = "", timed_out: bool = False,
                      truncated: bool = False) -> dict:
    """Parse sqlmap JSON output (``data`` list or top-level list)."""
    tool = "sqlmap.test"
    provenance = {"ruleset": "sqlmap-dbms", "ruleset_version": "pinned-1.8.10"}
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    try:
        raw = _load_json(text) if text.strip() else None
    except (ValueError, TypeError):
        raw = "INVALID"
    if raw == "INVALID" or (raw is not None and not isinstance(raw, (dict, list))):
        return _doc(tool, status="malformed", provenance=provenance,
                    reasons=["sqlmap:malformed_json"], timed_out=timed_out, truncated=truncated)
    records: list[Any]
    if raw is None:
        records = []
    elif isinstance(raw, list):
        records = raw
    else:
        data = raw.get("data")
        records = data if isinstance(data, list) else []
    findings: list[dict] = []
    facts: list[dict] = []
    dropped = 0
    reasons: list[str] = []
    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            dropped += 1
            continue
        kind = str(record.get("type") or "injection")
        target = record.get("target") if isinstance(record.get("target"), dict) else {}
        url = str(target.get("url") or record.get("url") or "")
        parameter = str(record.get("parameter") or target.get("parameter") or "")
        payload = str(record.get("payload") or "")
        dbms = str(record.get("dbms") or "")
        if not (url or parameter or payload):
            dropped += 1
            continue
        target_asset = asset or _asset_of(url)
        safe_url = _redact(url, 500)
        safe_parameter = _redact(parameter, 120)
        safe_dbms = _redact(dbms, 60)
        safe_technique = _redact(str(record.get("technique") or ""), 120)
        safe_payload = _redact(payload, 400)
        findings.append(
            _finding(
                tool=tool,
                parser_version=TOOL_PARSERS[tool][0],
                rule_id=f"SQLMAP-{kind.upper()}"[:120],
                title=f"sqlmap {kind} on parameter {safe_parameter or 'unknown'}",
                severity="high" if kind in ("injection", "boolean-based blind", "time-based blind",
                                            "error-based", "UNION query") else "medium",
                vulnerability_class="sql_injection",
                asset=target_asset,
                location={"url": safe_url, "parameter": safe_parameter,
                          "technique": safe_technique, "line": index},
                description=f"sqlmap reported {kind} at {safe_url} parameter {safe_parameter} (dbms {safe_dbms}).",
                remediation="Use parameterized queries and least-privilege database accounts. "
                            "Confirm with an independent proof before claiming impact.",
                dedup_parts=(kind, safe_url, safe_parameter, safe_payload[:200]),
                provenance={**provenance, "dbms": safe_dbms},
                snippet=payload[:400],
            )
        )
        facts.append({"kind": "sqlmap_parameter", "asset": _redact(target_asset, 300), "url": safe_url,
                      "parameter": safe_parameter, "dbms": safe_dbms})
    if not records and raw is None:
        reasons.append("sqlmap:empty_output")
        status = "empty"
    elif records and dropped == len(records):
        reasons.append(f"sqlmap:malformed_records:{dropped}")
        status = "malformed"
    elif dropped:
        reasons.append(f"sqlmap:malformed_records:{dropped}")
        status = "partial"
    elif not records:
        reasons.append("sqlmap:no_records")
        status = "ok"
    else:
        status = "ok"
    assets = [{"asset": item, "source": tool} for item in dict.fromkeys(f["asset"] for f in findings if f.get("asset"))]
    return _doc(tool, status=status, provenance=provenance, record_count=len(records),
                dropped=dropped, findings=findings, facts=facts, assets=assets,
                reasons=reasons, timed_out=timed_out, truncated=truncated)


def parse_semgrep_json(text: str, *, asset: str = "", timed_out: bool = False,
                       truncated: bool = False) -> dict:
    """Parse Semgrep JSON output; parser errors make coverage incomplete."""
    tool = "semgrep.scan"
    provenance = {"ruleset": "semgrep-registry-config", "ruleset_version": "unpinned"}
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    try:
        raw = _load_json(text) if text.strip() else None
    except (ValueError, TypeError):
        return _doc(tool, status="malformed", provenance=provenance,
                    reasons=["semgrep:malformed_json"], timed_out=timed_out, truncated=truncated)
    if raw is None or not isinstance(raw, dict) or not isinstance(raw.get("results"), list):
        return _doc(tool, status="malformed", provenance=provenance,
                    reasons=["semgrep:malformed_output"], timed_out=timed_out, truncated=truncated)
    results = raw["results"]
    parser_errors = raw.get("errors") if isinstance(raw.get("errors"), list) else []
    reasons: list[str] = []
    if parser_errors:
        reasons.append(f"semgrep:parser_errors:{len(parser_errors)}")
    findings: list[dict] = []
    facts: list[dict] = []
    dropped = 0
    for index, item in enumerate(results, start=1):
        if not isinstance(item, dict):
            dropped += 1
            continue
        check_id = str(item.get("check_id") or "")
        path = str(item.get("path") or "")
        if not check_id or not path:
            dropped += 1
            continue
        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        line_no = int(start.get("line") or 0) if str(start.get("line") or "0").isdigit() else 0
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        tags = metadata.get("tags") if isinstance(metadata.get("tags"), list) else []
        vuln_class = "taint_flow" if "taint" in [str(t).lower() for t in tags] else "static_rule"
        fingerprint = _redact(str(extra.get("fingerprint") or ""), 120)
        target_asset = asset or path
        safe_path = _redact(path, 300)
        findings.append(
            _finding(
                tool=tool,
                parser_version=TOOL_PARSERS[tool][0],
                rule_id=check_id[:160],
                title=str(metadata.get("title") or check_id.split(".")[-1])[:240],
                severity=extra.get("severity", metadata.get("severity", "medium")),
                vulnerability_class=vuln_class,
                asset=target_asset,
                location={"file": safe_path, "line": line_no,
                          "fingerprint": fingerprint, "index": index},
                description=str(extra.get("message") or f"Semgrep rule {check_id} matched {safe_path}:{line_no}."),
                remediation=str(metadata.get("remediation") or "Review the matched taint/rule flow and fix the source."),
                dedup_parts=(check_id, safe_path, fingerprint or f"{line_no}:{start.get('col', 0)}"),
                provenance=provenance,
                snippet=str(extra.get("lines") or ""),
            )
        )
        facts.append({"kind": "semgrep_match", "asset": _redact(target_asset, 300), "rule_id": _redact(check_id, 160),
                      "file": safe_path, "line": line_no})
    if results and dropped == len(results):
        reasons.append(f"semgrep:malformed_records:{dropped}")
        status = "malformed"
    elif dropped:
        reasons.append(f"semgrep:malformed_records:{dropped}")
        status = "partial"
    elif parser_errors:
        status = "partial"
    else:
        status = "ok"
    assets = [{"asset": item, "source": tool} for item in dict.fromkeys(f["asset"] for f in findings if f.get("asset"))]
    return _doc(tool, status=status, provenance=provenance, record_count=len(results),
                dropped=dropped, findings=findings, facts=facts, assets=assets,
                reasons=reasons, timed_out=timed_out, truncated=truncated)


def parse_nmap_xml(text: str, *, asset: str = "", timed_out: bool = False,
                   truncated: bool = False) -> dict:
    """Parse nmap XML output into assets/facts.  Invalid XML fails closed."""
    tool = "nmap.scan"
    provenance = {"ruleset": "nmap-service-probe", "ruleset_version": "pinned-7.95"}
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    if not text.strip():
        return _doc(tool, status="empty", provenance=provenance, reasons=["nmap:empty_output"],
                    timed_out=timed_out, truncated=truncated)
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return _doc(tool, status="malformed", provenance=provenance,
                    reasons=["nmap:dtd_forbidden"], timed_out=timed_out, truncated=truncated)
    try:
        root = ET.fromstring(text)  # noqa: S314 - stdlib parser; output bounded by sandbox max_output_bytes
    except ET.ParseError:
        return _doc(tool, status="malformed", provenance=provenance,
                    reasons=["nmap:malformed_xml"], timed_out=timed_out, truncated=truncated)
    if root.tag != "nmaprun":
        return _doc(tool, status="malformed", provenance=provenance,
                    reasons=["nmap:unexpected_root"], timed_out=timed_out, truncated=truncated)
    facts: list[dict] = []
    assets: list[dict] = []
    dropped = 0
    dropped_hosts = 0
    dropped_ports = 0
    parsed_hosts = 0
    for host in root.findall("host"):
        address_el = host.find("address")
        address = address_el.get("addr") if address_el is not None else ""
        if not address:
            dropped += 1
            dropped_hosts += 1
            continue
        parsed_hosts += 1
        target_asset = _redact(asset or address, 300)
        if not any(item.get("asset") == target_asset for item in assets):
            assets.append({"asset": target_asset, "source": tool})
        for port in host.findall("./ports/port"):
            state_el = port.find("state")
            service_el = port.find("service")
            try:
                port_number = int(port.get("portid") or port.get("port") or 0)
            except (TypeError, ValueError):
                dropped += 1
                dropped_ports += 1
                continue
            facts.append(
                {
                    "kind": "open_port",
                    "asset": target_asset,
                    "port": port_number,
                    "protocol": _redact(str(port.get("protocol") or "tcp"), 10),
                    "state": _redact(str(state_el.get("state") if state_el is not None else ""), 20),
                    "service": _redact(str(service_el.get("name") if service_el is not None else ""), 80),
                    "product": _redact(str(service_el.get("product") if service_el is not None else ""), 120),
                }
            )
    reasons: list[str] = []
    if dropped_hosts:
        reasons.append(f"nmap:malformed_hosts:{dropped_hosts}")
    if dropped_ports:
        reasons.append(f"nmap:malformed_ports:{dropped_ports}")
    status = "partial" if dropped else "ok"
    return _doc(tool, status=status, provenance=provenance, record_count=parsed_hosts + dropped,
                dropped=dropped, facts=facts, assets=assets, reasons=reasons,
                timed_out=timed_out, truncated=truncated)


_PARSERS = {
    "nuclei.scan": parse_nuclei_jsonl,
    "sqlmap.test": parse_sqlmap_json,
    "semgrep.scan": parse_semgrep_json,
    "nmap.scan": parse_nmap_xml,
}


def parse_tool_output(name: str, stdout: str, *, asset: str = "", timed_out: bool = False,
                      truncated: bool = False) -> dict:
    """Parse one tool's output using its versioned parser, fail-closed."""
    parser = _PARSERS.get(name)
    if parser is None:
        raise ValueError("UNKNOWN_TOOL_PARSER")
    if stdout is None:
        stdout = ""
    if not isinstance(stdout, str):
        stdout = str(stdout)
    return parser(stdout, asset=asset, timed_out=timed_out, truncated=truncated)


def dedupe_findings(findings: list[dict]) -> list[dict]:
    """Stable dedup by ``dedup_key`` preserving first occurrence order."""
    out: list[dict] = []
    seen: set[str] = set()
    for item in findings or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("dedup_key") or "")
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def record_tool_coverage(
    store: Any,
    *,
    engagement_id: str,
    tenant_id: str,
    run_id: str,
    asset: str,
    parsed: dict,
) -> dict:
    """Persist parser coverage so parse errors/truncation surface as incomplete."""
    coverage = parsed.get("coverage") if isinstance(parsed.get("coverage"), dict) else {}
    counts = {
        "contract_version": parsed.get("contract_version"),
        "parser_version": parsed.get("parser_version"),
        "record_count": int(coverage.get("record_count") or 0),
        "finding_count": int(coverage.get("finding_count") or 0),
        "dropped_records": int(coverage.get("dropped_records") or 0),
        "status": parsed.get("status"),
    }
    reasons = [f"{parsed.get('tool')}:{reason}" for reason in coverage.get("reasons") or []]
    return record_scan_accounting(
        store,
        engagement_id=engagement_id,
        tenant_id=tenant_id,
        run_id=run_id,
        asset=asset,
        engine=f"parser:{parsed.get('tool')}",
        counts=counts,
        reasons=reasons,
        incomplete=bool(coverage.get("incomplete")),
    )


__all__ = [
    "PARSER_CONTRACT_VERSION",
    "TOOL_PARSERS",
    "dedupe_findings",
    "parse_nmap_xml",
    "parse_nuclei_jsonl",
    "parse_semgrep_json",
    "parse_sqlmap_json",
    "parse_tool_output",
    "record_tool_coverage",
]
