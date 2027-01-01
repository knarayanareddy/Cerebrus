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
# Reproduction/corroboration-only harnesses (never impact-capable).
SUPPORTED_HARNESSES = frozenset({"xss_canary", "sql_canary", "reflected_canary", "auth_diff"})
# Bounded POST/JSON reflection probe (reproduction only).
POST_HARNESSES = frozenset({"json_body_canary"})
# Class-specific impact oracles (Wave 2, V3-06).  Impact claims through the
# trusted layer require verified class evidence in addition to two actions/actors.
IMPACT_HARNESSES = frozenset({"idor_two_account", "ssrf_callback"})
ALL_HARNESSES = SUPPORTED_HARNESSES | POST_HARNESSES | IMPACT_HARNESSES
IDOR_PRINCIPALS = frozenset({"alice", "bob", "carol"})
IDOR_ORACLE_FIELDS = (
    "owner_principal",
    "requester_principal",
    "object_id",
    "origin",
    "own_object_id",
    "private_url",
    "own_object_status",
    "cross_object_status",
    "cross_object_owner",
    "equal_privilege_denied_status",
    "unauthenticated_status",
)
SSRF_ORACLE_FIELDS = (
    "callback_token",
    "origin",
    "callback_url",
    "events_url",
    "callback_hits_before",
    "fetch_status",
    "callback_hits_after_fetch",
    "negative_fetch_status",
    "callback_hits_after_negative",
)
# Must match aegis.tools_active.LAB_APP_SHA256 (asserted by tests).  Impact
# oracles require this exact pinned loopback fixture hash.
PINNED_LAB_SHA256 = "c8ac361333f504924917ee5231ba4e24fe1b188a737d72ba654695f159592c65"
ORIGIN_RE = re.compile(r"^https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$")
# Explicit coverage map for reversible proof classes.  Anything not listed as
# "supported" is visible as unsupported/untested, never silently clean.
PROOF_CLASS_COVERAGE: dict[str, str] = {
    "cross_site_scripting": "reproduced_only",
    "sql_injection": "reproduced_only",
    "access_control": "supported_loopback_fixture",
    "idor": "supported_loopback_fixture",
    "broken_access_control": "supported_loopback_fixture",
    "bola": "supported_loopback_fixture",
    "ssrf": "supported_loopback_fixture",
    "server_side_request_forgery": "supported_loopback_fixture",
    "csrf": "unsupported",
    "request_smuggling": "unsupported",
    "race_condition": "unsupported",
    "authentication_bypass": "unsupported",
    "deserialization": "unsupported",
    "file_inclusion": "unsupported",
}
MAX_HARNESS_REQUESTS = 5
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
    class_specific: str = ""
    required_oracle_fields: tuple[str, ...] = ()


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
    "json_body_canary": ProofPlugin(
        name="json_body_canary",
        tool=PROOF_HARNESS_TOOL,
        harness="json_body_canary",
        rule_ids=("AEGIS-XSS-001",),
        vulnerability_classes=("cross_site_scripting",),
        preconditions=_HARNESS_PRECONDITIONS + ("fixed_post_json_body",),
        setup="single fixed POST request with a small canary JSON body",
        control="baseline_not_required (reflection probe only, no arbitrary body or credentials)",
        exploit="json_body_canary_reflected",
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="REPRODUCED",
        impact_capable=False,
        evidence_fields=_HARNESS_EVIDENCE,
    ),
    "idor_two_account": ProofPlugin(
        name="idor_two_account",
        tool=PROOF_HARNESS_TOOL,
        harness="idor_two_account",
        rule_ids=("AEGIS-IDOR-001",),
        vulnerability_classes=("access_control", "idor", "broken_access_control", "bola"),
        preconditions=_HARNESS_PRECONDITIONS + (
            "two_distinct_principals",
            "ownership_assertion",
            "equivalent_privilege_negative_control",
        ),
        setup="synthetic same-role accounts on the pinned loopback lab only",
        control=(
            "requester reads its own object (200, owner=requester); same-role account is "
            "denied an admin-owned object (403); unauthenticated request is denied (401)"
        ),
        exploit=(
            "requester principal reads an object owned by a different principal (200, "
            "owner assertion matches the other principal)"
        ),
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="IMPACT_DEMONSTRATED",
        impact_capable=True,
        evidence_fields=_HARNESS_EVIDENCE + ("oracle_evidence",),
        class_specific="idor_two_account",
        required_oracle_fields=IDOR_ORACLE_FIELDS,
    ),
    "ssrf_callback": ProofPlugin(
        name="ssrf_callback",
        tool=PROOF_HARNESS_TOOL,
        harness="ssrf_callback",
        rule_ids=("AEGIS-SSRF-001",),
        vulnerability_classes=("ssrf", "server_side_request_forgery"),
        preconditions=_HARNESS_PRECONDITIONS + (
            "controlled_loopback_callback",
            "negative_fetch_control",
        ),
        setup="controlled loopback callback recorder on the pinned lab only",
        control=(
            "non-loopback fetch target is refused by the fixture (400) and creates no "
            "callback event"
        ),
        exploit=(
            "lab server-side fetch reaches the controlled loopback callback once and "
            "the callback recorder reports the canary token"
        ),
        cleanup_requirement="sandbox_destroyed",
        max_proof_level="IMPACT_DEMONSTRATED",
        impact_capable=True,
        evidence_fields=_HARNESS_EVIDENCE + ("oracle_evidence",),
        class_specific="ssrf_callback",
        required_oracle_fields=SSRF_ORACLE_FIELDS,
    ),
}


def proof_class_coverage() -> dict[str, str]:
    """Return the explicit proof-class coverage map (unsupported stays visible)."""
    return dict(PROOF_CLASS_COVERAGE)


def unsupported_proof_classes() -> tuple[str, ...]:
    return tuple(sorted(name for name, status in PROOF_CLASS_COVERAGE.items() if status == "unsupported"))


def proof_class_status(vulnerability_class: str) -> str:
    key = (vulnerability_class or "").strip().lower()
    return PROOF_CLASS_COVERAGE.get(key, "unsupported")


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
    oracle_evidence: Any = None,
    source_sha256: str | None = None,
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
    if oracle_evidence is not None:
        observable["oracle_evidence"] = oracle_evidence
    if source_sha256 is not None:
        observable["source_sha256"] = source_sha256
    encoded = json.dumps(observable, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _origin_tuple(value: str) -> tuple[str, str, int] | None:
    parsed = parse_url(value)
    if parsed is None:
        return None
    default_port = 443 if parsed.scheme == "https" else 80
    return (parsed.scheme, parsed.host.lower(), parsed.port or default_port)


def _is_loopback_origin(value: str) -> bool:
    parsed = parse_url(value)
    return parsed is not None and parsed.host in LOOPBACK_HOSTS


def _validate_impact_binding(
    plugin: ProofPlugin,
    *,
    url: Any,
    control_url: Any,
    oracle: Any,
    source_sha256: Any,
) -> tuple[bool, str]:
    """Trusted-layer binding for impact oracles: pinned fixture, loopback and URLs."""
    if plugin.name not in IMPACT_HARNESSES:
        return True, ""
    if source_sha256 != PINNED_LAB_SHA256:
        return False, "PROOF_FIXTURE_UNPINNED"
    if not isinstance(url, str) or not isinstance(control_url, str):
        return False, "PROOF_OBSERVABLE_FIELDS_INVALID"
    base = parse_url(url)
    if base is None or base.host not in LOOPBACK_HOSTS:
        return False, "LAB_ONLY_TARGET"
    base_origin = _origin_tuple(url)
    control = parse_url(control_url)
    if control is None or control.host not in LOOPBACK_HOSTS:
        return False, "LAB_ONLY_TARGET"
    if _origin_tuple(control_url) != base_origin:
        return False, "PROOF_ORACLE_ORIGIN_MISMATCH"
    if not isinstance(oracle, dict) or _origin_tuple(str(oracle.get("origin") or "")) != base_origin:
        return False, "PROOF_ORACLE_ORIGIN_MISMATCH"
    if plugin.class_specific == "idor_two_account":
        object_id = oracle.get("object_id")
        if not isinstance(object_id, str) or base.path != "/lab/objects/" + object_id:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
        if not control.path.startswith("/lab/objects/") or control.path == base.path:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
        private = parse_url(str(oracle.get("private_url") or ""))
        if private is None or _origin_tuple(private.url) != base_origin:
            return False, "PROOF_ORACLE_ORIGIN_MISMATCH"
        if not private.path.startswith("/lab/objects/"):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
        own_object_id = oracle.get("own_object_id")
        control_object_id = control.path[len("/lab/objects/"):]
        private_object_id = private.path[len("/lab/objects/"):]
        if (
            not isinstance(own_object_id, str) or own_object_id != control_object_id
            or private_object_id in (object_id, own_object_id)
            or private.path == base.path or private.path == control.path
        ):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
    elif plugin.class_specific == "ssrf_callback":
        if base.path != "/lab/ssrf/fetch" or control.path != "/lab/ssrf/callback":
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
        callback = parse_url(str(oracle.get("callback_url") or ""))
        events = parse_url(str(oracle.get("events_url") or ""))
        if callback is None or events is None:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
        if (_origin_tuple(callback.url) != base_origin
                or _origin_tuple(events.url) != base_origin):
            return False, "PROOF_ORACLE_ORIGIN_MISMATCH"
        if (callback.url != control_url
                or callback.path != "/lab/ssrf/callback"
                or events.path != "/lab/ssrf/events"):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
    return True, ""


def validate_oracle_evidence(
    plugin: ProofPlugin,
    evidence: Any,
    *,
    canary: str = "",
    impact: bool = False,
) -> tuple[bool, str, dict[str, Any]]:
    """Fail-closed class-specific evidence check for impact oracles."""
    if not plugin.required_oracle_fields:
        return True, "", {}
    if not isinstance(evidence, dict):
        return False, "PROOF_ORACLE_EVIDENCE_MISSING", {}
    if set(evidence.keys()) != set(plugin.required_oracle_fields):
        return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
    if plugin.class_specific == "idor_two_account":
        owner = evidence.get("owner_principal")
        requester = evidence.get("requester_principal")
        if (not all(isinstance(v, str) and v in IDOR_PRINCIPALS for v in (owner, requester))
                or owner == requester):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        object_id = evidence.get("object_id")
        origin = evidence.get("origin")
        if not isinstance(object_id, str) or not re.match(r"^[A-Za-z0-9_.-]{1,64}$", object_id):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        own_object_id = evidence.get("own_object_id")
        if (not isinstance(own_object_id, str)
                or not re.match(r"^[A-Za-z0-9_.-]{1,64}$", own_object_id)
                or own_object_id == object_id):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        private_url = evidence.get("private_url")
        if not isinstance(private_url, str) or parse_url(private_url) is None:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        if not isinstance(origin, str) or not ORIGIN_RE.match(origin) or not _is_loopback_origin(origin):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        if _origin_tuple(private_url) != _origin_tuple(origin):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        private_path = parse_url(private_url).path
        if (not private_path.startswith("/lab/objects/")
                or private_path[len("/lab/objects/"):] in ("", object_id)):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        statuses: dict[str, int] = {}
        for key in ("own_object_status", "cross_object_status",
                    "equal_privilege_denied_status", "unauthenticated_status"):
            value = evidence.get(key)
            if isinstance(value, bool) or not isinstance(value, int):
                return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
            statuses[key] = value
        cross_owner = evidence.get("cross_object_owner")
        if not isinstance(cross_owner, str):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        if cross_owner and cross_owner not in IDOR_PRINCIPALS:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        if impact and not cross_owner:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        conditions = (
            bool(cross_owner)
            and statuses["own_object_status"] == 200
            and statuses["cross_object_status"] == 200
            and cross_owner == owner
            and cross_owner != requester
            and statuses["equal_privilege_denied_status"] == 403
            and statuses["unauthenticated_status"] == 401
        )
        if impact and not conditions:
            return False, "PROOF_ORACLE_EVIDENCE_UNPROVEN", {}
        return True, "", _json_safe(evidence)
    if plugin.class_specific == "ssrf_callback":
        token = evidence.get("callback_token")
        if not isinstance(token, str) or not token or (canary and token != canary):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        origin = evidence.get("origin")
        if not isinstance(origin, str) or not ORIGIN_RE.match(origin) or not _is_loopback_origin(origin):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        callback_url = evidence.get("callback_url")
        events_url = evidence.get("events_url")
        if not isinstance(callback_url, str) or not isinstance(events_url, str):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        callback = parse_url(callback_url)
        events = parse_url(events_url)
        if callback is None or events is None:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        if (_origin_tuple(callback_url) != _origin_tuple(origin)
                or _origin_tuple(events_url) != _origin_tuple(origin)):
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        if callback.path != "/lab/ssrf/callback" or events.path != "/lab/ssrf/events":
            return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        for key in ("callback_hits_before", "fetch_status", "callback_hits_after_fetch",
                    "negative_fetch_status", "callback_hits_after_negative"):
            if isinstance(evidence.get(key), bool) or not isinstance(evidence.get(key), int):
                return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}
        conditions = (
            evidence["callback_hits_before"] == 0
            and evidence["fetch_status"] == 200
            and evidence["callback_hits_after_fetch"] == evidence["callback_hits_before"] + 1
            and evidence["negative_fetch_status"] == 400
            and evidence["callback_hits_after_negative"] == evidence["callback_hits_after_fetch"]
        )
        if impact and not conditions:
            return False, "PROOF_ORACLE_EVIDENCE_UNPROVEN", {}
        return True, "", _json_safe(evidence)
    return False, "PROOF_ORACLE_EVIDENCE_INVALID", {}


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
    oracle_evidence: Any = None,
    source_sha256: str | None = None,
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
    safe_oracle: Any = None
    if plugin.required_oracle_fields:
        oracle_ok, oracle_reason, safe_oracle = validate_oracle_evidence(
            plugin, oracle_evidence, canary=canary, impact=bool(impact_demonstrated)
        )
        if not oracle_ok:
            raise ToolError(oracle_reason, "class-specific oracle evidence is required and must match")
    elif oracle_evidence is not None:
        raise ToolError("PROOF_ORACLE_EVIDENCE_INVALID", f"{harness} takes no oracle evidence")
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
    impact_harness = plugin.name in IMPACT_HARNESSES
    if impact_harness:
        binding_ok, binding_reason = _validate_impact_binding(
            plugin, url=url, control_url=control_url,
            oracle=safe_oracle, source_sha256=source_sha256,
        )
        if not binding_ok:
            raise ToolError(binding_reason, "impact oracle binding check failed")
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
        oracle_evidence=safe_oracle if plugin.required_oracle_fields else None,
        source_sha256=source_sha256 if impact_harness else None,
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
    if plugin.required_oracle_fields:
        out["oracle_evidence"] = safe_oracle
    if impact_harness:
        out["source_sha256"] = source_sha256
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
    oracle_payload = payload.get("oracle_evidence")
    if plugin.required_oracle_fields:
        oracle_ok, oracle_reason, safe_oracle = validate_oracle_evidence(
            plugin, oracle_payload, canary=canary, impact=impact
        )
        if not oracle_ok:
            return False, oracle_reason
    else:
        if oracle_payload is not None:
            return False, "PROOF_ORACLE_EVIDENCE_INVALID"
        safe_oracle = None
    source_sha256 = payload.get("source_sha256")
    if plugin.name in IMPACT_HARNESSES:
        binding_ok, binding_reason = _validate_impact_binding(
            plugin, url=url, control_url=control_url,
            oracle=safe_oracle, source_sha256=source_sha256,
        )
        if not binding_ok:
            return False, binding_reason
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
        oracle_evidence=safe_oracle if plugin.required_oracle_fields else None,
        source_sha256=source_sha256 if plugin.name in IMPACT_HARNESSES else None,
    )
    if not hmac.compare_digest(claimed, expected):
        return False, "PROOF_ARTIFACT_HASH_MISMATCH"
    return True, ""

_HARNESS_SCRIPT = r'''"""Fixed reversible proof harness (loopback only; bounded requests)."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request

harness = os.environ.get("AEGIS_HARNESS", "")
canary = os.environ.get("AEGIS_CANARY", "")
probe_url = os.environ.get("AEGIS_URL", "")
control_url = os.environ.get("AEGIS_CONTROL_URL", "")
owner = os.environ.get("AEGIS_OWNER", "")
requester = os.environ.get("AEGIS_REQUESTER", "")
equal_principal = os.environ.get("AEGIS_EQUAL", "")
private_url = os.environ.get("AEGIS_PRIVATE_URL", "")
callback_url = os.environ.get("AEGIS_CALLBACK_URL", "")
events_url = os.environ.get("AEGIS_EVENTS_URL", "")
object_id = os.environ.get("AEGIS_OBJECT_ID", "")
proof_caps = {"xss_canary": "REPRODUCED", "sql_canary": "REPRODUCED",
              "reflected_canary": "REPRODUCED", "auth_diff": "CORROBORATED",
              "json_body_canary": "REPRODUCED"}
result = {"impact_demonstrated": False, "proof_level": "OBSERVED", "observations": [],
          "requests_made": 0, "control_result": "not_recorded", "impact_result": "no_impact"}
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
MAX_BODY = 65536


def _request(url, cookie="", data=None, headers=None, timeout=5):
    hdrs = dict(headers or {})
    if cookie:
        hdrs["Cookie"] = cookie
    req = urllib.request.Request(url, data=data, headers=hdrs)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(MAX_BODY)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_BODY)
        except Exception:
            body = b""
        return int(exc.code), body


def _get(url, timeout=5):
    return _request(url, timeout=timeout)


def _status_and_body(url, timeout=5):
    return _request(url, timeout=timeout)


def _json_body(body):
    try:
        return json.loads(body.decode("utf-8", errors="replace"))
    except Exception:
        return {}


def _origin_of(url):
    parts = urllib.parse.urlsplit(url)
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    port = parts.port
    if not scheme or not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    default = 443 if scheme == "https" else 80
    return scheme + "://" + host + ((":" + str(port)) if port and port != default else "")


def _append_query(url, key, value):
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.append((key, value))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(query), ""))


try:
    if harness == "xss_canary":
        payload = "<b id=\"" + canary + "\">x</b>"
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
    elif harness == "json_body_canary":
        payload = json.dumps({"canary": canary, "note": "aegis-bounded-json-probe"})
        status, body = _request(probe_url, data=payload.encode("utf-8"),
                                headers={"Content-Type": "application/json"})
        result["requests_made"] = 1
        text = body.decode("utf-8", errors="replace")
        observed = 200 <= status < 300 and canary in text
        result["proof_level"] = proof_caps[harness] if observed else "OBSERVED"
        result["control_result"] = {"status": int(status)}
        result["observations"].append("json_body_canary_reflected" if observed else "json_body_canary_not_reflected")
    elif harness == "idor_two_account":
        if not all([owner, requester, equal_principal, private_url, control_url, object_id]):
            result["control_result"] = "missing_idor_inputs"
            result["observations"].append("idor_inputs_required")
        else:
            own_status, own_body = _request(control_url, cookie="lab_session=" + requester)
            cross_status, cross_body = _request(probe_url, cookie="lab_session=" + requester)
            eq_status, _eq_body = _request(private_url, cookie="lab_session=" + equal_principal)
            unauth_status, _unauth_body = _request(private_url)
            result["requests_made"] = 4
            own_json = _json_body(own_body)
            cross_json = _json_body(cross_body)
            own_owner = str(own_json.get("owner") or "")
            cross_owner = str(cross_json.get("owner") or "")
            own_object = str(own_json.get("object_id") or "")
            cross_object = str(cross_json.get("object_id") or "")
            origin = _origin_of(probe_url)
            origins_ok = (origin != "" and _origin_of(control_url) == origin
                          and _origin_of(private_url) == origin)
            control_object_id = urllib.parse.urlsplit(control_url).path[len("/lab/objects/"):]
            own_ok = (200 <= own_status < 300 and own_owner == requester
                      and bool(own_object) and own_object == control_object_id
                      and own_object != object_id)
            cross_ok = (
                200 <= cross_status < 300 and cross_owner == owner
                and cross_owner != requester and cross_object == object_id
                and len(cross_body) > 0
            )
            controls_ok = eq_status == 403 and unauth_status == 401
            impact = bool(own_ok and cross_ok and controls_ok and origins_ok)
            result["oracle_evidence"] = {
                "owner_principal": owner,
                "requester_principal": requester,
                "object_id": object_id,
                "origin": origin,
                "own_object_id": own_object,
                "private_url": private_url,
                "own_object_status": int(own_status),
                "cross_object_status": int(cross_status),
                "cross_object_owner": cross_owner,
                "equal_privilege_denied_status": int(eq_status),
                "unauthenticated_status": int(unauth_status),
            }
            result["impact_demonstrated"] = impact
            result["proof_level"] = "IMPACT_DEMONSTRATED" if impact else "OBSERVED"
            result["impact_result"] = "impact_demonstrated" if impact else "no_impact"
            result["control_result"] = {
                "own_object_status": int(own_status),
                "equal_privilege_denied_status": int(eq_status),
                "unauthenticated_status": int(unauth_status),
            }
            result["observations"].append(
                "own_status=" + str(own_status) + ";cross_status=" + str(cross_status)
                + ";cross_owner=" + cross_owner + ";equal_privilege_status=" + str(eq_status)
                + ";unauthenticated_status=" + str(unauth_status)
            )
    elif harness == "ssrf_callback":
        if not callback_url or not events_url:
            result["control_result"] = "missing_ssrf_inputs"
            result["observations"].append("ssrf_inputs_required")
        else:
            origin = _origin_of(probe_url)
            origins_ok = (origin != "" and _origin_of(callback_url) == origin
                          and _origin_of(events_url) == origin)
            paths_ok = (urllib.parse.urlsplit(probe_url).path == "/lab/ssrf/fetch"
                        and urllib.parse.urlsplit(callback_url).path == "/lab/ssrf/callback"
                        and urllib.parse.urlsplit(events_url).path == "/lab/ssrf/events")
            _ev0_status, ev0_body = _request(_append_query(events_url, "token", canary))
            hits_before = int(_json_body(ev0_body).get("hits") or 0)
            fetch_target = _append_query(probe_url, "url", _append_query(callback_url, "token", canary))
            fetch_status, _fetch_body = _request(fetch_target)
            _ev1_status, ev1_body = _request(_append_query(events_url, "token", canary))
            hits_after_fetch = int(_json_body(ev1_body).get("hits") or 0)
            neg_target = _append_query(probe_url, "url", "http://example.invalid/out-of-scope")
            neg_status, _neg_body = _request(neg_target)
            _ev2_status, ev2_body = _request(_append_query(events_url, "token", canary))
            hits_after = int(_json_body(ev2_body).get("hits") or 0)
            result["requests_made"] = 5
            impact = (
                origins_ok and paths_ok and hits_before == 0 and fetch_status == 200
                and hits_after_fetch == hits_before + 1
                and neg_status == 400 and hits_after == hits_after_fetch
            )
            result["oracle_evidence"] = {
                "callback_token": canary,
                "origin": origin,
                "callback_url": callback_url,
                "events_url": events_url,
                "callback_hits_before": hits_before,
                "fetch_status": int(fetch_status),
                "callback_hits_after_fetch": hits_after_fetch,
                "negative_fetch_status": int(neg_status),
                "callback_hits_after_negative": hits_after,
            }
            result["impact_demonstrated"] = impact
            result["proof_level"] = "IMPACT_DEMONSTRATED" if impact else "OBSERVED"
            result["impact_result"] = "impact_demonstrated" if impact else "no_impact"
            result["control_result"] = {
                "fetch_status": int(fetch_status),
                "negative_fetch_status": int(neg_status),
            }
            result["observations"].append(
                "fetch_status=" + str(fetch_status) + ";callback_hits_before=" + str(hits_before)
                + ";callback_hits_after_fetch=" + str(hits_after_fetch)
                + ";negative_status=" + str(neg_status) + ";hits_after_negative=" + str(hits_after)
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
        {"control_url": str, "canary": str, "source_sha256": str,
         "owner": str, "requester": str, "equal_privilege": str, "private_url": str,
         "object_id": str, "callback_url": str, "events_url": str},
    )
    harness = params["harness"]
    if harness not in ALL_HARNESSES:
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
    parsed_checks: dict[str, Any] = {}
    def _checked_loopback(raw: str, field: str) -> str:
        candidate = parse_url(raw)
        if candidate is None:
            raise ToolError("MALFORMED_TARGET", f"{field} must be http(s)")
        if candidate.host not in LOOPBACK_HOSTS:
            raise ToolError("LAB_ONLY_TARGET", f"{field} must be loopback")
        check = context.egress.check_url(candidate.url, method="GET")
        if not check.allowed:
            raise ToolError(check.reason_code or "OUT_OF_SCOPE")
        parsed_checks[field] = candidate
        return candidate.url

    def _origin_key(candidate: Any) -> tuple[str, str, int]:
        default_port = 443 if candidate.scheme == "https" else 80
        return (candidate.scheme, candidate.host.lower(), candidate.port or default_port)

    control_url = ""
    owner = requester = equal_privilege = private_url = callback_url = events_url = object_id = ""
    if harness == "auth_diff":
        raw_control = params.get("control_url")
        if not isinstance(raw_control, str) or not raw_control:
            raise ToolError("MALFORMED_ACTION", "auth_diff requires control_url")
        control_url = _checked_loopback(raw_control, "control_url")
    elif harness == "idor_two_account":
        raw_control = params.get("control_url")
        raw_private = params.get("private_url")
        owner = params.get("owner", "")
        requester = params.get("requester", "")
        equal_privilege = params.get("equal_privilege", "")
        object_id = params.get("object_id", "")
        if not isinstance(raw_control, str) or not raw_control or not isinstance(raw_private, str) or not raw_private:
            raise ToolError("MALFORMED_ACTION", "idor_two_account requires control_url and private_url")
        if not isinstance(object_id, str) or not re.match(r"^[A-Za-z0-9_.-]{1,64}$", object_id):
            raise ToolError("MALFORMED_ACTION", "idor_two_account requires object_id matching ^[A-Za-z0-9_.-]{1,64}$")
        for field, value in (("owner", owner), ("requester", requester), ("equal_privilege", equal_privilege)):
            if not isinstance(value, str) or value not in IDOR_PRINCIPALS:
                raise ToolError(
                    "MALFORMED_ACTION",
                    f"{field} must be a non-privileged fixture member (alice, bob or carol)",
                )
        if len({owner, requester, equal_privilege}) != 3:
            raise ToolError("MALFORMED_ACTION", "idor_two_account principals must be distinct")
        control_url = _checked_loopback(raw_control, "control_url")
        private_url = _checked_loopback(raw_private, "private_url")
        base_origin = _origin_key(parsed)
        if parsed.path != "/lab/objects/" + object_id:
            raise ToolError("MALFORMED_TARGET", "url must address the declared idor object_id")
        if not parsed_checks["control_url"].path.startswith("/lab/objects/") or parsed_checks["control_url"].path == parsed.path:
            raise ToolError("MALFORMED_TARGET", "control_url must address a distinct own object on the lab")
        private_path = parsed_checks["private_url"].path
        if (not private_path.startswith("/lab/objects/")
                or private_path in (parsed.path, parsed_checks["control_url"].path)):
            raise ToolError("MALFORMED_TARGET", "private_url must address a distinct lab object")
        for field in ("control_url", "private_url"):
            if _origin_key(parsed_checks[field]) != base_origin:
                raise ToolError("PROOF_ORACLE_ORIGIN_MISMATCH", "idor URLs must share one loopback origin")
    elif harness == "ssrf_callback":
        raw_callback = params.get("callback_url")
        raw_events = params.get("events_url")
        if not isinstance(raw_callback, str) or not raw_callback or not isinstance(raw_events, str) or not raw_events:
            raise ToolError("MALFORMED_ACTION", "ssrf_callback requires callback_url and events_url")
        callback_url = _checked_loopback(raw_callback, "callback_url")
        events_url = _checked_loopback(raw_events, "events_url")
        base_origin = _origin_key(parsed)
        if _origin_key(parsed_checks["callback_url"]) != base_origin or _origin_key(parsed_checks["events_url"]) != base_origin:
            raise ToolError("PROOF_ORACLE_ORIGIN_MISMATCH", "ssrf URLs must share one loopback origin")
        if parsed.path != "/lab/ssrf/fetch":
            raise ToolError("MALFORMED_TARGET", "url must address the lab ssrf fetch path")
        if parsed_checks["callback_url"].path != "/lab/ssrf/callback":
            raise ToolError("MALFORMED_TARGET", "callback_url must address the lab ssrf callback path")
        if parsed_checks["events_url"].path != "/lab/ssrf/events":
            raise ToolError("MALFORMED_TARGET", "events_url must address the lab ssrf events path")
        control_url = callback_url
    canary = params.get("canary")
    if canary is None:
        canary = "AEGIS" + secrets.token_hex(8)
    elif not isinstance(canary, str) or not CANARY_RE.match(canary):
        raise ToolError("MALFORMED_ACTION", "canary must match ^[A-Za-z0-9_-]{8,32}$")
    source_sha256 = params.get("source_sha256", "")
    if source_sha256 and not re.match(r"^[0-9a-f]{64}$", source_sha256):
        raise ToolError("MALFORMED_ACTION", "source_sha256 must be 64 lowercase hex characters")
    if harness in IMPACT_HARNESSES and source_sha256 != PINNED_LAB_SHA256:
        raise ToolError(
            "PROOF_FIXTURE_UNPINNED",
            "impact harnesses require source_sha256 equal to the pinned loopback lab fixture hash",
        )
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
    if harness in IMPACT_HARNESSES:
        from aegis.tools_active import lab_app_info
        info = lab_app_info(root)
        if info is None:
            raise ToolError(
                "PROOF_FIXTURE_UNPINNED",
                "impact harnesses require the pinned bundled lab app under the asset root",
            )
        _app_rel, actual_sha256 = info
        if actual_sha256 != PINNED_LAB_SHA256 or source_sha256 != actual_sha256:
            raise ToolError(
                "PROOF_FIXTURE_UNPINNED",
                "impact harnesses require the measured pinned loopback lab fixture source",
            )
        source_sha256 = actual_sha256
    try:
        result = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", _HARNESS_SCRIPT],
            cwd=root,
            env={
                "AEGIS_HARNESS": harness,
                "AEGIS_CANARY": canary,
                "AEGIS_URL": parsed.url,
                "AEGIS_CONTROL_URL": control_url,
                "AEGIS_OWNER": owner,
                "AEGIS_REQUESTER": requester,
                "AEGIS_EQUAL": equal_privilege,
                "AEGIS_PRIVATE_URL": private_url,
                "AEGIS_OBJECT_ID": object_id,
                "AEGIS_CALLBACK_URL": callback_url,
                "AEGIS_EVENTS_URL": events_url,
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
    oracle_evidence = harness_result.get("oracle_evidence")
    if plugin.required_oracle_fields:
        if not isinstance(oracle_evidence, dict):
            raise ToolError("PROOF_ORACLE_EVIDENCE_MISSING", "oracle evidence is required")
    elif oracle_evidence is not None:
        raise ToolError("PROOF_ORACLE_EVIDENCE_INVALID", f"{harness} takes no oracle evidence")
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
        oracle_evidence=oracle_evidence,
        source_sha256=source_sha256,
    )


def register_proof_harness_tools(registry: Any) -> None:
    """Register the opt-in R3 reversible investigation harness tool."""
    registry.register(
        _manifest(
            PROOF_HARNESS_TOOL,
            "Reversible loopback proof harness (aegis-proof-v2): canary/auth-diff/json probes are reproduction-only; idor_two_account and ssrf_callback are class-specific loopback impact oracles that still require two proof actions and actors.",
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
                    "harness": {"type": "string", "enum": sorted(ALL_HARNESSES)},
                    "finding_id": {"type": "string", "pattern": "^[A-Za-z0-9_.:-]{1,128}$"},
                    "canary": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,32}$"},
                    "source_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "owner": {"type": "string", "pattern": "^[A-Za-z0-9_-]{2,32}$"},
                    "requester": {"type": "string", "pattern": "^[A-Za-z0-9_-]{2,32}$"},
                    "equal_privilege": {"type": "string", "pattern": "^[A-Za-z0-9_-]{2,32}$"},
                    "private_url": {"type": "string"},
                    "object_id": {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,64}$"},
                    "callback_url": {"type": "string"},
                    "events_url": {"type": "string"},
                },
            },
            {"max_requests": MAX_HARNESS_REQUESTS, "max_seconds": HARNESS_TIMEOUT_SECONDS, "sandbox": "unshare"},
        ),
        _proof_harness_tool,
    )


__all__ = [
    "ALL_HARNESSES",
    "IDOR_ORACLE_FIELDS",
    "IMPACT_HARNESSES",
    "MAX_HARNESS_REQUESTS",
    "PINNED_LAB_SHA256",
    "POST_HARNESSES",
    "PROOF_CLASS_COVERAGE",
    "PROOF_CONTRACT_FIELDS",
    "PROOF_CONTRACT_VERSION",
    "PROOF_HARNESS_TOOL",
    "PROOF_PLUGINS",
    "ProofPlugin",
    "SSRF_ORACLE_FIELDS",
    "SUPPORTED_HARNESSES",
    "build_harness_contract",
    "plugin_contract_summary",
    "proof_class_coverage",
    "proof_class_status",
    "proof_plugin",
    "proof_plugin_allows_finding",
    "proof_plugin_for_tool",
    "register_proof_harness_tools",
    "unsupported_proof_classes",
    "validate_oracle_evidence",
    "verify_harness_payload",
]
