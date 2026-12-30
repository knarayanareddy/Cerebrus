"""Capability-scoped reversible proof harnesses for AEGIS v2 (V2-10).

Generalizes the single ``proof.lab_demo`` flow into named, reversible, read-only
HTTP harnesses against loopback targets:

- ``xss_canary``: bounded GET with a canary tag; requires raw reflection.
- ``sql_canary``: injected vs control bounded GETs; requires rows only for the
  injected query.
- ``reflected_canary``: bounded GET carrying a canary token; requires the
  exact canary reflected in the response body (an in-band reflection check,
  not an out-of-band callback).
- ``auth_diff``: compares an unauthenticated probe URL with a control URL;
  requires probe 2xx and control 401/403 (IDOR/access-control oracle).

All harnesses run inside the OS sandbox (network loopback only), require an R3
manifest and a strong signed approval bound to the action hash, never send a
request body or credentials, cap requests at four, and return the same cleanup
and evidence envelope as ``proof.lab_demo``.  Unsupported harness names fail
closed with ``PROOF_UNAVAILABLE``.

``FindingService.record_proof`` accepts evidence from ``proof.lab_demo`` and
``proof.harness`` with the same trusted checks.  No out-of-band callback harness
is provided in this wave.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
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
result = {"impact_demonstrated": False, "observations": [], "requests_made": 0}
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
        reflected = 200 <= status < 300 and payload in text
        result["impact_demonstrated"] = bool(reflected)
        result["observations"].append("canary_tag_reflected_unescaped" if reflected else "canary_tag_not_reflected")
    elif harness == "sql_canary":
        status1, body1 = _status_and_body(_append_query(probe_url, "q", "' OR '1'='1"))
        status2, body2 = _status_and_body(_append_query(probe_url, "q", "AEGIS_NO_MATCH_" + canary))
        result["requests_made"] = 2
        try:
            rows_inj = json.loads(body1.decode("utf-8", errors="replace")).get("results", [])
            rows_ctl = json.loads(body2.decode("utf-8", errors="replace")).get("results", [])
        except Exception:
            rows_inj, rows_ctl = [], []
        impacted = (
            200 <= status1 < 300 and 200 <= status2 < 300
            and isinstance(rows_inj, list) and isinstance(rows_ctl, list)
            and len(rows_inj) > 0 and len(rows_ctl) == 0
        )
        result["impact_demonstrated"] = bool(impacted)
        result["observations"].append("injected_rows=" + str(len(rows_inj)) + ";control_rows=" + str(len(rows_ctl)))
    elif harness == "reflected_canary":
        status, body = _status_and_body(_append_query(probe_url, "q", canary))
        result["requests_made"] = 1
        text = body.decode("utf-8", errors="replace")
        reflected = 200 <= status < 300 and canary in text
        result["impact_demonstrated"] = bool(reflected)
        result["observations"].append("canary_reflected" if reflected else "canary_not_reflected")
    elif harness == "auth_diff":
        if not control_url:
            result["observations"].append("control_url_required")
        else:
            p_status, p_body = _status_and_body(probe_url)
            c_status, c_body = _status_and_body(control_url)
            result["requests_made"] = 2
            impacted = (
                200 <= p_status < 300
                and c_status in (401, 403)
                and len(p_body) > 0
            )
            result["impact_demonstrated"] = bool(impacted)
            result["observations"].append(
                "probe_status=" + str(p_status) + ";control_status=" + str(c_status)
                + ";distinct=" + ("true" if p_body != c_body else "false")
            )
    else:
        result["observations"].append("unsupported_harness")
except Exception as exc:
    result["observations"].append("harness_error:" + type(exc).__name__)
print(json.dumps(result))
'''


def _finding_rule(context: ToolContext, finding_id: str, asset: str) -> str:
    """Resolve the rule id from the stored finding in this tenant/engagement."""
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
    return rule_id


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
    rule_id = _finding_rule(context, finding_id, params["asset"])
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
    impact = bool(harness_result.get("impact_demonstrated"))
    observations = [
        str(item)[:200] for item in (harness_result.get("observations") or [])
        if isinstance(item, (str, int, float))
    ]
    return {
        "harness": harness,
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
        "cleanup": "sandbox_destroyed" if result.cleanup == "destroyed" else str(result.cleanup),
        "proof_level": "IMPACT_DEMONSTRATED" if impact else "OBSERVED",
        "backend": result.backend,
    }


def register_proof_harness_tools(registry: Any) -> None:
    """Register the opt-in R3 reversible proof harness tool."""
    registry.register(
        _manifest(
            PROOF_HARNESS_TOOL,
            "Reversible capability-scoped proof harness (xss/sql/reflected canary or auth-diff) on loopback only.",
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
    "PROOF_HARNESS_TOOL",
    "SUPPORTED_HARNESSES",
    "register_proof_harness_tools",
]
