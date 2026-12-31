"""Capability-scoped reversible investigation harnesses for AEGIS v2 (V2-10).

Generalizes the single ``proof.lab_demo`` flow into named, reversible, read-only
HTTP harnesses against loopback targets:

- ``xss_canary``: bounded GET with a canary tag; checks raw reflection.  This is
  reproduction evidence only, not impact execution.
- ``sql_canary``: injected vs control bounded GETs; checks rows only for the
  injected query.  This is reproduction evidence only, not a general impact oracle.
- ``reflected_canary``: bounded GET carrying a canary token; checks the exact
  canary reflected in the response body (an in-band reflection check, not an
  out-of-band callback).  Reproduction only.
- ``auth_diff``: compares an unauthenticated probe URL with a control URL;
  checks probe 2xx and control 401/403.  This is corroborating access-control
  evidence only; it does not establish cross-user ownership impact.

These four harnesses are explicitly **not impact-capable**
(``impact_capable=False``).  They return ``CORROBORATED`` or ``REPRODUCED`` at
most and never ``IMPACT_DEMONSTRATED``.  ``IMPACT_DEMONSTRATED`` remains reserved
for a class-specific impact oracle (for example browser execution with a benign
marker, or two-identity IDOR with ownership and equivalent-privilege controls)
and for the pinned two-action ``proof.lab_demo`` flow.  A future impact oracle
must be added explicitly; until then an impact claim through ``proof.harness``
fails closed.

All harnesses run inside the OS sandbox (network loopback only), require an R3
manifest and a strong signed approval bound to the action hash, never send a
request body or credentials, cap requests at four, and return the same cleanup
and evidence envelope as ``proof.lab_demo``.  Unsupported harness names fail
closed with ``PROOF_UNAVAILABLE``.

``FindingService.record_proof`` accepts ``IMPACT_DEMONSTRATED`` evidence only
from an impact-capable proof plugin and keeps all two-action, two-actor, cleanup
and evidence checks.  No out-of-band callback harness is provided in this wave.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass
from typing import Any

from aegis.scope import parse_url
from aegis.sandbox import SandboxError, SandboxUnavailable, run_sandboxed
from aegis.tools import ToolContext, ToolError, _asset_root, _check_params, _manifest

PROOF_HARNESS_TOOL = "proof.harness"
SUPPORTED_HARNESSES = frozenset({"xss_canary", "sql_canary", "reflected_canary", "auth_diff"})
MAX_HARNESS_REQUESTS = 4
HARNESS_TIMEOUT_SECONDS = 30
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
CANARY_RE = re.compile(r"^[A-Za-z0-9_-]{8,32}$")
FINDING_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
PROOF_CONTRACT_VERSION = "aegis-proof-v2"
PROOF_LEVEL_RANK = {
    "OBSERVED": 0,
    "CORROBORATED": 1,
    "REPRODUCED": 2,
    "IMPACT_DEMONSTRATED": 3,
}
IMPACT_PROOF_LEVEL = "IMPACT_DEMONSTRATED"
IMPACT_RESULT = "impact_demonstrated"
PROOF_CONTRACT_FIELDS = (
    "preconditions",
    "control_result",
    "impact_result",
    "cleanup",
    "artifact_hashes",
)


@dataclass(frozen=True)
class ProofPlugin:
    """Declarative proof contract for one proof class (V2-11)."""

    name: str
    tool: str
    harness: str | None
    rule_ids: tuple[str, ...]
    vulnerability_classes: tuple[str, ...]
    preconditions: tuple[str, ...]
    setup: str
    control: str
    exploit: str
    cleanup_requirement: str
    max_proof_level: str
    impact_capable: bool
    evidence_fields: tuple[str, ...]


_HARNESS_PRECONDITIONS = (
    "loopback_target",
    "finding_in_scope",
    "r3_strong_approval",
    "bounded_requests",
    "redirects_disabled",
)
_HARNESS_EVIDENCE = (
    "contract_version",
    "plugin",
    "harness",
    "preconditions",
    "control_result",
    "impact_result",
    "artifact_hashes",
    "impact_demonstrated",
    "proof_level",
    "max_proof_level",
    "impact_capable",
    "cleanup",
    "rule_id",
    "asset",
    "finding_id",
    "canary",
)

PROOF_PLUGINS: dict[str, ProofPlugin] = {
    "lab_demo": ProofPlugin(
        name="lab_demo",
        tool="proof.lab_demo",
        harness=None,
        rule_ids=("AEGIS-XSS-001", "AEGIS-SECRET-001", "AEGIS-SQL-001"),
        vulnerability_classes=("cross_site_scripting", "hardcoded_secret", "sql_injection"),
        preconditions=(
            "loopback_lab_target",
            "finding_validated",
            "r3_strong_approval",
            "pinned_lab_source_hash",
        ),
        setup="fresh OS sandbox copy of the SHA-256-pinned lab fixture",
        control="pinned lab fixture baseline",
        exploit="lab_demo_impact",
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="IMPACT_DEMONSTRATED",
        impact_capable=True,
        evidence_fields=(
            "impact_demonstrated",
            "cleanup",
            "rule_id",
            "asset",
            "finding_id",
            "source_sha256",
            "canary",
            "observations",
            "requests_made",
            "backend",
        ),
    ),
    "xss_canary": ProofPlugin(
        name="xss_canary",
        tool=PROOF_HARNESS_TOOL,
        harness="xss_canary",
        rule_ids=("AEGIS-XSS-001",),
        vulnerability_classes=("cross_site_scripting",),
        preconditions=_HARNESS_PRECONDITIONS,
        setup="fixed reversible GET with a canary HTML tag",
        control="baseline_not_required (single bounded reflection probe)",
        exploit="canary_tag_reflection",
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="REPRODUCED",
        impact_capable=False,
        evidence_fields=_HARNESS_EVIDENCE,
    ),
    "sql_canary": ProofPlugin(
        name="sql_canary",
        tool=PROOF_HARNESS_TOOL,
        harness="sql_canary",
        rule_ids=("AEGIS-SQL-001",),
        vulnerability_classes=("sql_injection",),
        preconditions=_HARNESS_PRECONDITIONS,
        setup="fixed reversible injected and control GET requests",
        control="control query with a non-matching canary value (zero rows)",
        exploit="injected query returns rows while the control returns none",
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="REPRODUCED",
        impact_capable=False,
        evidence_fields=_HARNESS_EVIDENCE,
    ),
    "reflected_canary": ProofPlugin(
        name="reflected_canary",
        tool=PROOF_HARNESS_TOOL,
        harness="reflected_canary",
        rule_ids=("AEGIS-XSS-001",),
        vulnerability_classes=("cross_site_scripting",),
        preconditions=_HARNESS_PRECONDITIONS,
        setup="fixed reversible GET carrying an exact canary token",
        control="baseline_not_required (in-band reflection check, no out-of-band callback)",
        exploit="canary_reflection",
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="REPRODUCED",
        impact_capable=False,
        evidence_fields=_HARNESS_EVIDENCE,
    ),
    "auth_diff": ProofPlugin(
        name="auth_diff",
        tool=PROOF_HARNESS_TOOL,
        harness="auth_diff",
        rule_ids=("AEGIS-IDOR-001",),
        vulnerability_classes=("access_control", "idor", "broken_access_control"),
        preconditions=_HARNESS_PRECONDITIONS,
        setup="fixed reversible probe and control URLs",
        control="control URL returns 401/403 while the probe URL returns 2xx",
        exploit="auth_diff_access",
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="CORROBORATED",
        impact_capable=False,
        evidence_fields=_HARNESS_EVIDENCE,
    ),
}


def proof_plugin(name: str) -> ProofPlugin | None:
    return PROOF_PLUGINS.get(name)


def proof_plugin_allows_finding(plugin: ProofPlugin, rule_id: str, vulnerability_class: str = "") -> bool:
    """True only when the plugin is declared for this finding rule/class."""
    if not isinstance(rule_id, str) or not rule_id or rule_id not in plugin.rule_ids:
        return False
    if vulnerability_class:
        allowed = {item.lower() for item in plugin.vulnerability_classes}
        return vulnerability_class.strip().lower() in allowed
    return True


def proof_plugin_for_tool(tool: str, rule_id: str | None = None) -> ProofPlugin | None:
    for plugin in PROOF_PLUGINS.values():
        if plugin.tool != tool:
            continue
        if rule_id is None or rule_id in plugin.rule_ids:
            return plugin
    return None


def plugin_contract_summary(plugin: ProofPlugin) -> dict[str, Any]:
    return {
        "contract_version": PROOF_CONTRACT_VERSION,
        "plugin": plugin.name,
        "tool": plugin.tool,
        "preconditions": list(plugin.preconditions),
        "setup": plugin.setup,
        "control": plugin.control,
        "exploit": plugin.exploit,
        "cleanup_requirement": plugin.cleanup_requirement,
        "max_proof_level": plugin.max_proof_level,
        "impact_capable": plugin.impact_capable,
        "evidence_fields": list(plugin.evidence_fields),
    }


def _json_safe(value: Any, *, depth: int = 0) -> Any:
    """Bound and normalize contract values to JSON-safe data."""
    if depth > 4:
        return "[truncated]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:400]
    if isinstance(value, (list, tuple)):
        return [_json_safe(item, depth=depth + 1) for item in list(value)[:32]]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in list(value.items())[:32]:
            out[str(key)[:64]] = _json_safe(item, depth=depth + 1)
        return out
    return str(value)[:200]


def _observable_digest(
    *,
    harness: str,
    url: str,
    control_url: str,
    finding_id: str,
    rule_id: str,
    canary: str,
    impact_demonstrated: bool,
    proof_level: str,
    max_proof_level: str,
    impact_capable: bool,
    observations: list[str],
    requests_made: int,
    control_result: Any,
    impact_result: Any,
) -> str:
    observable = {
        "contract_version": PROOF_CONTRACT_VERSION,
        "plugin": harness,
        "harness": harness,
        "url": url,
        "control_url": control_url,
        "finding_id": finding_id,
        "rule_id": rule_id,
        "canary": canary,
        "impact_demonstrated": bool(impact_demonstrated),
        "proof_level": proof_level,
        "max_proof_level": max_proof_level,
        "impact_capable": bool(impact_capable),
        "observations": list(observations),
        "requests_made": int(requests_made),
        "control_result": control_result,
        "impact_result": impact_result,
    }
    encoded = json.dumps(observable, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def build_harness_contract(
    base: dict[str, Any],
    *,
    harness: str,
    url: str,
    control_url: str,
    finding_id: str,
    rule_id: str,
    canary: str,
    impact_demonstrated: bool,
    observations: list[str],
    requests_made: int,
    control_result: Any,
    impact_result: Any,
    proof_level: str | None = None,
) -> dict[str, Any]:
    """Attach the declared proof contract, results and observable hash."""
    plugin = proof_plugin(harness)
    if plugin is None or plugin.tool != PROOF_HARNESS_TOOL:
        raise ToolError("PROOF_UNAVAILABLE", f"no proof plugin for {harness}")
    if not proof_plugin_allows_finding(plugin, str(rule_id)):
        raise ToolError(
            "PROOF_UNAVAILABLE",
            f"proof plugin {harness} is not allowed for rule {rule_id or 'unknown'}",
        )
    if not isinstance(impact_demonstrated, bool):
        raise ToolError("PROOF_IMPACT_FIELD_INVALID", "impact_demonstrated must be boolean")
    if not isinstance(impact_result, str) or not impact_result:
        raise ToolError("PROOF_IMPACT_RESULT_INVALID", "impact_result must be a non-empty string")
    if proof_level is None:
        proof_level = IMPACT_PROOF_LEVEL if (plugin.impact_capable and impact_demonstrated) else "OBSERVED"
    if not isinstance(proof_level, str) or proof_level not in PROOF_LEVEL_RANK:
        raise ToolError("PROOF_LEVEL_INVALID", f"unknown proof level: {proof_level}")
    if PROOF_LEVEL_RANK[proof_level] > PROOF_LEVEL_RANK[plugin.max_proof_level]:
        raise ToolError(
            "PROOF_IMPACT_UNSUPPORTED",
            f"proof plugin {harness} is not impact-capable (max {plugin.max_proof_level})",
        )
    if impact_demonstrated and not plugin.impact_capable:
        raise ToolError(
            "PROOF_IMPACT_UNSUPPORTED",
            f"proof plugin {harness} is not an impact oracle",
        )
    if impact_demonstrated:
        if proof_level != IMPACT_PROOF_LEVEL or impact_result != IMPACT_RESULT:
            raise ToolError(
                "PROOF_IMPACT_RESULT_INVALID",
                "impact claims require IMPACT_DEMONSTRATED proof level and impact result",
            )
    elif proof_level == IMPACT_PROOF_LEVEL or impact_result == IMPACT_RESULT:
        raise ToolError(
            "PROOF_IMPACT_UNSUPPORTED",
            f"proof plugin {harness} cannot claim impact without demonstrated impact",
        )
    safe_control = _json_safe(control_result)
    safe_impact = _json_safe(impact_result)
    digest = _observable_digest(
        harness=harness,
        url=url,
        control_url=control_url,
        finding_id=finding_id,
        rule_id=rule_id,
        canary=canary,
        impact_demonstrated=impact_demonstrated,
        proof_level=proof_level,
        max_proof_level=plugin.max_proof_level,
        impact_capable=plugin.impact_capable,
        observations=observations,
        requests_made=requests_made,
        control_result=safe_control,
        impact_result=safe_impact,
    )
    out = dict(base)
    out.update(
        {
            "harness": harness,
            "url": url,
            "control_url": control_url,
            "finding_id": finding_id,
            "rule_id": rule_id,
            "canary": canary,
            "observations": list(observations),
            "requests_made": int(requests_made),
            "contract_version": PROOF_CONTRACT_VERSION,
            "plugin": plugin.name,
            "preconditions": list(plugin.preconditions),
            "control_result": safe_control,
            "impact_result": safe_impact,
            "impact_demonstrated": impact_demonstrated,
            "proof_level": proof_level,
            "max_proof_level": plugin.max_proof_level,
            "impact_capable": plugin.impact_capable,
            "artifact_hashes": {"observable_sha256": digest},
        }
    )
    return out


def verify_harness_payload(payload: Any) -> tuple[bool, str]:
    """Fail-closed verification of a proof.harness evidence payload."""
    if not isinstance(payload, dict):
        return False, "PROOF_HARNESS_PAYLOAD_INVALID"
    if payload.get("contract_version") != PROOF_CONTRACT_VERSION:
        return False, "PROOF_CONTRACT_VERSION_INVALID"
    name = payload.get("plugin")
    if not isinstance(name, str):
        return False, "PROOF_PLUGIN_MISSING"
    plugin = proof_plugin(name)
    if plugin is None or plugin.tool != PROOF_HARNESS_TOOL or plugin.harness != name:
        return False, "PROOF_PLUGIN_UNKNOWN"
    if payload.get("harness") != plugin.name:
        return False, "PROOF_HARNESS_MISMATCH"
    payload_rule = payload.get("rule_id")
    if not isinstance(payload_rule, str) or not proof_plugin_allows_finding(plugin, payload_rule):
        return False, "PROOF_PLUGIN_RULE_MISMATCH"
    preconditions = payload.get("preconditions")
    if not isinstance(preconditions, list) or preconditions != list(plugin.preconditions):
        return False, "PROOF_PRECONDITIONS_INVALID"
    if payload.get("max_proof_level") != plugin.max_proof_level:
        return False, "PROOF_ORACLE_METADATA_INVALID"
    if payload.get("impact_capable") is not plugin.impact_capable:
        return False, "PROOF_ORACLE_METADATA_INVALID"
    proof_level = payload.get("proof_level")
    if not isinstance(proof_level, str) or proof_level not in PROOF_LEVEL_RANK:
        return False, "PROOF_LEVEL_INVALID"
    if PROOF_LEVEL_RANK[proof_level] > PROOF_LEVEL_RANK[plugin.max_proof_level]:
        return False, "PROOF_IMPACT_UNSUPPORTED"
    impact = payload.get("impact_demonstrated")
    if not isinstance(impact, bool):
        return False, "PROOF_IMPACT_FIELD_INVALID"
    impact_result = payload.get("impact_result")
    if not isinstance(impact_result, str) or not impact_result:
        return False, "PROOF_IMPACT_RESULT_INVALID"
    if impact:
        if not plugin.impact_capable or proof_level != IMPACT_PROOF_LEVEL:
            return False, "PROOF_IMPACT_UNSUPPORTED"
        if impact_result != IMPACT_RESULT:
            return False, "PROOF_IMPACT_RESULT_INVALID"
    else:
        if proof_level == IMPACT_PROOF_LEVEL or impact_result == IMPACT_RESULT:
            return False, "PROOF_IMPACT_UNSUPPORTED"
    if payload.get("cleanup") != "sandbox_destroyed":
        return False, "PROOF_CLEANUP_UNVERIFIED"
    control = payload.get("control_result")
    if control is None or control == "":
        return False, "PROOF_CONTROL_RESULT_MISSING"
    url = payload.get("url")
    control_url = payload.get("control_url")
    finding_id = payload.get("finding_id")
    rule_id = payload.get("rule_id")
    canary = payload.get("canary")
    observations = payload.get("observations")
    requests_made = payload.get("requests_made")
    if not all(isinstance(value, str) for value in (url, control_url, finding_id, rule_id, canary)):
        return False, "PROOF_OBSERVABLE_FIELDS_INVALID"
    if not isinstance(observations, list) or not all(isinstance(item, str) for item in observations):
        return False, "PROOF_OBSERVATIONS_INVALID"
    if isinstance(requests_made, bool) or not isinstance(requests_made, int):
        return False, "PROOF_REQUESTS_INVALID"
    hashes = payload.get("artifact_hashes")
    if not isinstance(hashes, dict):
        return False, "PROOF_ARTIFACT_HASH_MISSING"
    claimed = hashes.get("observable_sha256")
    if not isinstance(claimed, str) or not re.match(r"^[0-9a-f]{64}$", claimed):
        return False, "PROOF_ARTIFACT_HASH_INVALID"
    expected = _observable_digest(
        harness=plugin.name,
        url=url,
        control_url=control_url,
        finding_id=finding_id,
        rule_id=rule_id,
        canary=canary,
        impact_demonstrated=impact,
        proof_level=proof_level,
        max_proof_level=plugin.max_proof_level,
        impact_capable=plugin.impact_capable,
        observations=list(observations),
        requests_made=requests_made,
        control_result=_json_safe(control),
        impact_result=_json_safe(impact_result),
    )
    if not hmac.compare_digest(claimed, expected):
        return False, "PROOF_ARTIFACT_HASH_MISMATCH"
    return True, ""

_HARNESS_SCRIPT = r'''"""Fixed reversible proof harness (loopback only, no request bodies)."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

harness = os.environ.get("AEGIS_HARNESS", "")
canary = os.environ.get("AEGIS_CANARY", "")
probe_url = os.environ.get("AEGIS_URL", "")
control_url = os.environ.get("AEGIS_CONTROL_URL", "")
proof_caps = {"xss_canary": "REPRODUCED", "sql_canary": "REPRODUCED",
              "reflected_canary": "REPRODUCED", "auth_diff": "CORROBORATED"}
result = {"impact_demonstrated": False, "proof_level": "OBSERVED", "observations": [],
          "requests_made": 0, "control_result": "not_recorded", "impact_result": "no_impact"}
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
MAX_BODY = 65536


def _get(url, timeout=5):
    try:
        with opener.open(url, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_BODY)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_BODY)
        except Exception:
            body = b""
        return exc.code, body


def _status_and_body(url, timeout=5):
    try:
        with opener.open(url, timeout=timeout) as resp:
            return int(resp.status), resp.read(MAX_BODY)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_BODY)
        except Exception:
            body = b""
        return int(exc.code), body


def _append_query(url, key, value):
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.append((key, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), ""))


try:
    if harness == "xss_canary":
        payload = '<b id="' + canary + '">x</b>'
        status, body = _status_and_body(_append_query(probe_url, "q", payload))
        result["requests_made"] = 1
        text = body.decode("utf-8", errors="replace")
        observed = 200 <= status < 300 and payload in text
        result["proof_level"] = proof_caps[harness] if observed else "OBSERVED"
        result["control_result"] = "baseline_not_required"
        result["observations"].append("canary_tag_reflected_unescaped" if observed else "canary_tag_not_reflected")
    elif harness == "sql_canary":
        status1, body1 = _status_and_body(_append_query(probe_url, "q", "' OR '1'='1"))
        status2, body2 = _status_and_body(_append_query(probe_url, "q", "AEGIS_NO_MATCH_" + canary))
        result["requests_made"] = 2
        try:
            rows_inj = json.loads(body1.decode("utf-8", errors="replace")).get("results", [])
            rows_ctl = json.loads(body2.decode("utf-8", errors="replace")).get("results", [])
        except Exception:
            rows_inj, rows_ctl = [], []
        observed = (
            200 <= status1 < 300 and 200 <= status2 < 300
            and isinstance(rows_inj, list) and isinstance(rows_ctl, list)
            and len(rows_inj) > 0 and len(rows_ctl) == 0
        )
        result["proof_level"] = proof_caps[harness] if observed else "OBSERVED"
        result["control_result"] = {"rows_control": len(rows_ctl), "status_control": int(status2)}
        result["observations"].append("injected_rows=" + str(len(rows_inj)) + ";control_rows=" + str(len(rows_ctl)))
    elif harness == "reflected_canary":
        status, body = _status_and_body(_append_query(probe_url, "q", canary))
        result["requests_made"] = 1
        text = body.decode("utf-8", errors="replace")
        observed = 200 <= status < 300 and canary in text
        result["proof_level"] = proof_caps[harness] if observed else "OBSERVED"
        result["control_result"] = "baseline_not_required"
        result["observations"].append("canary_reflected" if observed else "canary_not_reflected")
    elif harness == "auth_diff":
        if not control_url:
            result["control_result"] = "missing_control_url"
            result["observations"].append("control_url_required")
        else:
            p_status, p_body = _status_and_body(probe_url)
            c_status, c_body = _status_and_body(control_url)
            result["requests_made"] = 2
            observed = (
                200 <= p_status < 300
                and c_status in (401, 403)
                and len(p_body) > 0
            )
            result["proof_level"] = proof_caps[harness] if observed else "OBSERVED"
            result["control_result"] = {"status_control": int(c_status), "status_probe": int(p_status)}
            result["observations"].append(
                "probe_status=" + str(p_status) + ";control_status=" + str(c_status)
                + ";distinct=" + ("true" if p_body != c_body else "false")
            )
    else:
        result["control_result"] = "not_run"
        result["observations"].append("unsupported_harness")
except Exception as exc:
    result["observations"].append("harness_error:" + type(exc).__name__)
print(json.dumps(result))
'''


def _finding_rule(context: ToolContext, finding_id: str, asset: str) -> tuple[str, str]:
    """Resolve (rule_id, vulnerability_class) from the stored finding in scope."""
    store = context.store
    if store is None or not hasattr(store, "get"):
        raise ToolError("PROOF_UNAVAILABLE", "finding store is required to resolve the finding rule")
    doc = store.get("findings", finding_id)
    if not isinstance(doc, dict):
        raise ToolError("FINDING_NOT_FOUND", finding_id)
    if doc.get("engagement_id") != context.engagement_id or doc.get("tenant_id") != context.tenant_id:
        raise ToolError("FINDING_NOT_FOUND", finding_id)
    if doc.get("asset") != asset:
        raise ToolError("FINDING_MISMATCH", "finding asset does not match the requested asset")
    location = doc.get("location") if isinstance(doc.get("location"), dict) else {}
    rule_id = location.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id:
        raise ToolError("PROOF_UNAVAILABLE", "finding has no rule_id to prove")
    vuln_class = doc.get("vulnerability_class")
    return rule_id, vuln_class if isinstance(vuln_class, str) else ""


def _proof_harness_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters,
        {"asset": str, "url": str, "harness": str, "finding_id": str},
        {"control_url": str, "canary": str, "source_sha256": str},
    )
    harness = params["harness"]
    if harness not in SUPPORTED_HARNESSES:
        raise ToolError("PROOF_UNAVAILABLE", f"no reversible harness for {harness}")
    finding_id = params["finding_id"]
    if not FINDING_ID_RE.match(finding_id):
        raise ToolError("MALFORMED_ACTION", "finding_id has an invalid format")
    parsed = parse_url(params["url"])
    if parsed is None:
        raise ToolError("MALFORMED_TARGET", "url must be http(s)")
    if parsed.host not in LOOPBACK_HOSTS:
        raise ToolError("LAB_ONLY_TARGET", "reversible proof harnesses are allowed only on loopback")
    decision = context.egress.check_url(parsed.url, method="GET")
    if not decision.allowed:
        raise ToolError(decision.reason_code or "OUT_OF_SCOPE")
    control_url = params.get("control_url")
    if harness == "auth_diff":
        if not isinstance(control_url, str) or not control_url:
            raise ToolError("MALFORMED_ACTION", "auth_diff requires control_url")
        control_parsed = parse_url(control_url)
        if control_parsed is None:
            raise ToolError("MALFORMED_TARGET", "control_url must be http(s)")
        if control_parsed.host not in LOOPBACK_HOSTS:
            raise ToolError("LAB_ONLY_TARGET", "control_url must be loopback")
        control_decision = context.egress.check_url(control_parsed.url, method="GET")
        if not control_decision.allowed:
            raise ToolError(control_decision.reason_code or "OUT_OF_SCOPE")
        control_url = control_parsed.url
    else:
        control_url = ""
    canary = params.get("canary")
    if canary is None:
        canary = "AEGIS" + secrets.token_hex(8)
    elif not isinstance(canary, str) or not CANARY_RE.match(canary):
        raise ToolError("MALFORMED_ACTION", "canary must match ^[A-Za-z0-9_-]{8,32}$")
    source_sha256 = params.get("source_sha256", "")
    if source_sha256 and not re.match(r"^[0-9a-f]{64}$", source_sha256):
        raise ToolError("MALFORMED_ACTION", "source_sha256 must be 64 lowercase hex characters")
    rule_id, vulnerability_class = _finding_rule(context, finding_id, params["asset"])
    plugin = proof_plugin(harness)
    if plugin is None or plugin.tool != PROOF_HARNESS_TOOL:
        raise ToolError("PROOF_UNAVAILABLE", f"no proof plugin for {harness}")
    if not proof_plugin_allows_finding(plugin, rule_id, vulnerability_class):
        raise ToolError(
            "PROOF_UNAVAILABLE",
            f"harness {harness} is not allowed for rule {rule_id} class {vulnerability_class or 'unknown'}",
        )
    root = _asset_root(context, params["asset"])
    try:
        result = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", _HARNESS_SCRIPT],
            cwd=root,
            env={
                "AEGIS_HARNESS": harness,
                "AEGIS_CANARY": canary,
                "AEGIS_URL": parsed.url,
                "AEGIS_CONTROL_URL": control_url,
            },
            timeout_seconds=HARNESS_TIMEOUT_SECONDS,
            network="loopback",
            writable=False,
            max_output_bytes=65_536,
            allow_insecure=False,
        )
    except SandboxUnavailable as exc:
        raise ToolError("SANDBOX_UNAVAILABLE", exc.message) from exc
    except SandboxError as exc:
        raise ToolError(exc.code, exc.message) from exc
    except ValueError as exc:
        raise ToolError("SANDBOX_ERROR", str(exc)[:200]) from exc
    if result.timed_out:
        raise ToolError("PROOF_TIMEOUT", "proof harness timed out")
    lines = result.stdout.strip().splitlines() if result.stdout.strip() else []
    try:
        harness_result = json.loads(lines[-1] if lines else "")
    except (TypeError, ValueError, IndexError) as exc:
        raise ToolError("PROOF_FAILED", "proof harness returned no valid result") from exc
    if not isinstance(harness_result, dict):
        raise ToolError("PROOF_FAILED", "proof harness result is not an object")
    requests_made = int(harness_result.get("requests_made") or 0)
    if requests_made > MAX_HARNESS_REQUESTS:
        raise ToolError("PROOF_FAILED", "proof request budget exceeded")
    raw_impact = harness_result.get("impact_demonstrated")
    if raw_impact is not None and not isinstance(raw_impact, bool):
        raise ToolError("PROOF_IMPACT_FIELD_INVALID", "impact_demonstrated must be boolean")
    impact = raw_impact is True
    proof_level = harness_result.get("proof_level", "OBSERVED")
    if not isinstance(proof_level, str) or proof_level not in PROOF_LEVEL_RANK:
        raise ToolError("PROOF_FAILED", "proof harness returned an invalid proof level")
    if impact and not plugin.impact_capable:
        raise ToolError("PROOF_IMPACT_UNSUPPORTED", f"{harness} is not an impact oracle")
    if PROOF_LEVEL_RANK[proof_level] > PROOF_LEVEL_RANK[plugin.max_proof_level]:
        raise ToolError(
            "PROOF_IMPACT_UNSUPPORTED",
            f"{harness} cannot claim {proof_level} (max {plugin.max_proof_level})",
        )
    if impact and proof_level != IMPACT_PROOF_LEVEL:
        raise ToolError("PROOF_IMPACT_RESULT_INVALID", "impact claim needs IMPACT_DEMONSTRATED proof level")
    if not impact and proof_level == IMPACT_PROOF_LEVEL:
        raise ToolError("PROOF_IMPACT_UNSUPPORTED", "impact proof level requires demonstrated impact")
    observations = [
        str(item)[:200] for item in (harness_result.get("observations") or [])
        if isinstance(item, (str, int, float))
    ]
    control_result = harness_result.get("control_result")
    if control_result is None or control_result == "":
        control_result = "not_recorded"
    impact_result = harness_result.get("impact_result")
    if impact_result is None or impact_result == "":
        impact_result = IMPACT_RESULT if impact else "no_impact"
    if impact_result == IMPACT_RESULT and not impact:
        raise ToolError("PROOF_IMPACT_UNSUPPORTED", "oracle cannot report impact without impact evidence")
    if impact and impact_result != IMPACT_RESULT:
        raise ToolError("PROOF_IMPACT_RESULT_INVALID", "impact claim needs an impact result")
    cleanup = "sandbox_destroyed" if result.cleanup == "destroyed" else str(result.cleanup)
    base = {
        "tool": PROOF_HARNESS_TOOL,
        "asset": params["asset"],
        "url": parsed.url,
        "control_url": control_url,
        "finding_id": finding_id,
        "rule_id": rule_id,
        "source_sha256": source_sha256,
        "canary": canary,
        "impact_demonstrated": impact,
        "observations": observations,
        "requests_made": requests_made,
        "cleanup": cleanup,
        "proof_level": proof_level,
        "backend": result.backend,
    }
    return build_harness_contract(
        base,
        harness=harness,
        url=parsed.url,
        control_url=control_url,
        finding_id=finding_id,
        rule_id=rule_id,
        canary=canary,
        impact_demonstrated=impact,
        observations=observations,
        requests_made=requests_made,
        control_result=control_result,
        impact_result=impact_result,
        proof_level=proof_level,
    )


def register_proof_harness_tools(registry: Any) -> None:
    """Register the opt-in R3 reversible investigation harness tool."""
    registry.register(
        _manifest(
            PROOF_HARNESS_TOOL,
            "Reversible loopback investigation harness (xss/sql/reflected canary or auth-diff); reproduction/corroboration only, not impact-capable (aegis-proof-v2).",
            "R3",
            ["sandbox.exec", "lab.proof"],
            {
                "type": "object",
                "required": ["asset", "url", "harness", "finding_id"],
                "additionalProperties": False,
                "properties": {
                    "asset": {"type": "string"},
                    "url": {"type": "string"},
                    "control_url": {"type": "string"},
                    "harness": {"type": "string", "enum": sorted(SUPPORTED_HARNESSES)},
                    "finding_id": {"type": "string", "pattern": "^[A-Za-z0-9_.:-]{1,128}$"},
                    "canary": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,32}$"},
                    "source_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                },
            },
            {"max_requests": MAX_HARNESS_REQUESTS, "max_seconds": HARNESS_TIMEOUT_SECONDS, "sandbox": "unshare"},
        ),
        _proof_harness_tool,
    )


__all__ = [
    "MAX_HARNESS_REQUESTS",
    "PROOF_CONTRACT_FIELDS",
    "PROOF_CONTRACT_VERSION",
    "PROOF_HARNESS_TOOL",
    "PROOF_PLUGINS",
    "ProofPlugin",
    "SUPPORTED_HARNESSES",
    "build_harness_contract",
    "plugin_contract_summary",
    "proof_plugin",
    "proof_plugin_allows_finding",
    "proof_plugin_for_tool",
    "register_proof_harness_tools",
    "verify_harness_payload",
]
