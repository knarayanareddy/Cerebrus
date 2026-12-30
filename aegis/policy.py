"""Deterministic, fail-closed admission control (policy gate v1).

`evaluate_action` is pure: it never executes tools and never raises.  Any
internal error becomes ``DENY POLICY_ERROR``.  Precedence is fixed:
any DENY code -> DENY; else any unmet approval -> REQUIRE_APPROVAL; else ALLOW.
"""
from __future__ import annotations

import copy
import math
from typing import Any

from .models import (
    POLICY_VERSION,
    RISK_ORDER,
    Action,
    Approval,
    BudgetState,
    Decision,
    PolicyDecision,
    PolicyRequest,
    RoE,
    canonical_json,
    parse_ts,
    sha256_hex,
    utc_now,
)
from .scope import (
    ScopeMatcher,
    is_forbidden_ip,
    is_ip_literal,
    parse_url,
    validate_relative_path,
)

FILE_TOOLS = frozenset({"source.list", "source.read", "code.scan"})
REQUIRED_PATH_TOOLS = frozenset({"source.read", "code.scan"})
# v1.0 active validation / proof tools.
ACTIVE_URL_TOOLS = frozenset({"http.active_probe", "browser.session", "proof.lab_demo", "proof.harness"})
ACTIVE_ASSET_TOOLS = frozenset({"terminal.session", "python.session"})
HTTP_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
HOST_RATE_WINDOW_SECONDS = 60

REASON_CODES: dict[str, str] = {
    "KILL_SWITCH_ACTIVE": "The operator kill switch is active; no new actions are allowed.",
    "ROE_NOT_APPROVED": "The Rules of Engagement is not in APPROVED status.",
    "ROE_SIGNATURE_INVALID": "The RoE signature is missing, malformed, or does not verify.",
    "ROE_INVALID": "The RoE contains invalid or out-of-range fields.",
    "ENGAGEMENT_MISMATCH": "The action belongs to a different engagement than the RoE.",
    "TENANT_MISMATCH": "The action belongs to a different tenant than the RoE.",
    "MALFORMED_ACTION": "The action or its parameters are malformed or contain unknown fields.",
    "UNKNOWN_TOOL": "The tool is not registered in the trusted tool registry.",
    "TOOL_NOT_ALLOWED": "The tool is not allowed by the RoE allowed_tools list.",
    "PROHIBITED_RISK_TIER": "The tool risk tier is R4, unknown, or otherwise prohibited.",
    "RISK_EXCEEDS_ROE": "The tool risk tier is above the maximum risk allowed by the RoE.",
    "OUTSIDE_TESTING_WINDOW": "The current time is outside the RoE testing window.",
    "OUT_OF_SCOPE": "The target is not in the RoE include list.",
    "ASSET_EXCLUDED": "The target matches an RoE exclude entry.",
    "AMBIGUOUS_TARGET": "A required target parameter is missing.",
    "MALFORMED_TARGET": "The target, URL, method, or path is malformed.",
    "METHOD_NOT_ALLOWED": "The HTTP method is not in the RoE method allowlist.",
    "PROXY_BIND_DENIED": "The proxy bind address is not loopback.",
    "PROHIBITED_TARGET": "The target is a forbidden metadata/link-local/multicast address.",
    "LAB_ONLY_TARGET": "R3 proof validation is allowed only against a loopback lab target.",
    "RATE_LIMIT_EXCEEDED": "The per-host request rate limit is reached.",
    "BUDGET_EXCEEDED": "A run budget (requests, tokens, wall time, or cost) is exhausted.",
    "R2_APPROVAL_REQUIRED": "An R2 action needs a signed, unexpired approval bound to this exact action.",
    "R3_APPROVAL_REQUIRED": "An R3 action needs a strong, signed, unexpired approval bound to this exact action.",
    "R3_REQUIRES_STRONG_APPROVAL": "The matching approval is standard strength but R3 requires strong.",
    "APPROVAL_INVALID": "An approval for this action was present but invalid (signature, revision, expiry, or reuse).",
    "POLICY_ERROR": "The policy gate could not evaluate the request; failing closed.",
    "R0_ALLOWED": "R0 local read action allowed by policy.",
    "R1_ALLOWED": "R1 passive observation action allowed by policy.",
    "APPROVAL_PRESENT": "A valid signed approval was bound to this exact action hash.",
}


# ---------------------------------------------------------------------------
# Action normalization and hashing
# ---------------------------------------------------------------------------


def _normalize_parameters(tool: str, parameters: dict) -> dict:
    normalized = copy.deepcopy(parameters)
    if not isinstance(normalized, dict):
        return normalized
    if isinstance(normalized.get("asset"), str):
        normalized["asset"] = normalized["asset"].strip()
    if isinstance(normalized.get("method"), str):
        normalized["method"] = normalized["method"].upper()
    if tool == "http.observe":
        normalized.setdefault("method", "GET")
    url_value = normalized.get("url")
    if isinstance(url_value, str):
        parsed = parse_url(url_value)
        if parsed is not None:
            normalized["url"] = parsed.url
    return normalized


def normalize_action(action: Action) -> dict:
    """Stable, retry-safe representation used for approval hashes.

    Never includes action id, actor, timestamps, tenant, or agent risk hints.
    """
    tool = action.tool if isinstance(action.tool, str) else str(action.tool)
    parameters = action.parameters if isinstance(action.parameters, dict) else action.parameters
    return {"tool": tool, "parameters": _normalize_parameters(tool, parameters)}


def action_hash(action: Action) -> str:
    """Canonical approval hash of an action: ``sha256:<hex>``."""
    return "sha256:" + sha256_hex(canonical_json(normalize_action(action)))


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def _unparseable_budget_times(budget: Any) -> bool:
    times = getattr(budget, "host_request_times", None)
    if not isinstance(times, dict):
        return True
    for value in times.values():
        if not isinstance(value, list):
            return True
    return False


def _roe_problems(roe: RoE) -> list[str]:
    problems: list[str] = []
    if not isinstance(roe.assets_include, list) or not isinstance(roe.assets_exclude, list):
        problems.append("assets")
    elif len(roe.assets_include) > 1000:
        problems.append("assets_include_too_many")
    try:
        starts = parse_ts(roe.starts_at)
        ends = parse_ts(roe.ends_at)
        if not starts < ends:
            problems.append("window_order")
    except Exception:
        problems.append("window_format")
    for name in (
        "max_requests_per_host_per_minute",
        "max_requests_per_run",
        "max_task_tokens",
        "max_wall_minutes",
    ):
        value = getattr(roe, name, None)
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            problems.append(name)
    cost = getattr(roe, "max_cost_usd", None)
    if (
        isinstance(cost, bool)
        or not isinstance(cost, (int, float))
        or math.isnan(float(cost))
        or math.isinf(float(cost))
        or cost < 0
    ):
        problems.append("max_cost_usd")
    if roe.maximum_risk not in RISK_ORDER:
        problems.append("maximum_risk")
    if not isinstance(roe.allowed_tools, list) or not all(isinstance(t, str) for t in roe.allowed_tools):
        problems.append("allowed_tools")
    return problems


def _target_summary(tool: str, parameters: dict) -> dict:
    summary: dict = {}
    if isinstance(parameters, dict):
        for key in ("asset", "path", "url", "method"):
            if key in parameters and isinstance(parameters[key], (str, int)):
                summary[key] = parameters[key]
    summary["tool"] = tool
    return summary


def evaluate_action(request: PolicyRequest) -> PolicyDecision:
    """Evaluate one action against RoE, scope, budget and approvals.

    Pure and fail-closed: never raises.  Returns a ``PolicyDecision``.
    """
    try:
        return _evaluate(request)
    except Exception:
        action_id = ""
        rev = 0
        version = POLICY_VERSION
        try:
            action_id = getattr(getattr(request, "action", None), "id", "") or ""
            rev = int(getattr(getattr(request, "roe", None), "revision", 0) or 0)
            version = getattr(request, "policy_version", POLICY_VERSION) or POLICY_VERSION
        except Exception:
            pass
        return PolicyDecision(
            decision=Decision.DENY.value,
            reason_codes=["POLICY_ERROR"],
            action_hash="sha256:" + sha256_hex(str(action_id)),
            roe_revision=rev,
            policy_version=version,
            decided_at=utc_now(),
            detail={"error": "internal policy error", "actor": None, "target": {}},
        )


def _evaluate(request: PolicyRequest) -> PolicyDecision:
    action: Any = getattr(request, "action", None)
    roe: Any = getattr(request, "roe", None)
    if action is None or roe is None:
        return PolicyDecision(
            decision=Decision.DENY.value,
            reason_codes=["POLICY_ERROR"],
            action_hash="sha256:" + sha256_hex("policy-error"),
            roe_revision=int(getattr(roe, "revision", 0) or 0),
            policy_version=getattr(request, "policy_version", POLICY_VERSION) or POLICY_VERSION,
            decided_at=utc_now(),
            detail={"error": "missing action or roe"},
        )

    now_raw = getattr(request, "now", None)
    try:
        now_dt = parse_ts(now_raw)
    except Exception:
        now_str = utc_now()
        now_dt = parse_ts(now_str)
        deny: list[str] = ["POLICY_ERROR"]
        return PolicyDecision(
            decision=Decision.DENY.value,
            reason_codes=deny,
            action_hash=_safe_action_hash(action),
            roe_revision=int(getattr(roe, "revision", 0) or 0),
            policy_version=getattr(request, "policy_version", POLICY_VERSION) or POLICY_VERSION,
            decided_at=now_str,
        )

    deny_codes: list[str] = []
    ask_codes: list[str] = []
    allow_codes: list[str] = []
    approval_notes: list[str] = []

    def add_unique(bucket: list[str], code: str) -> None:
        if code not in bucket:
            bucket.append(code)

    # Compute the action hash; malformed actions still get a stable hash.
    params = getattr(action, "parameters", None)
    tool_name = getattr(action, "tool", None)
    malformed = False
    if not isinstance(tool_name, str) or not tool_name:
        malformed = True
    if not isinstance(params, dict):
        malformed = True
    ahash = _safe_action_hash(action)
    if malformed:
        add_unique(deny_codes, "MALFORMED_ACTION")

    # 1. Kill switch first; cannot be overridden by any approval.
    if bool(getattr(request, "kill_switch", False)):
        add_unique(deny_codes, "KILL_SWITCH_ACTIVE")

    # 2. RoE status, signature, and structural validity.
    roe_status = getattr(roe, "status", None)
    if roe_status != "APPROVED":
        add_unique(deny_codes, "ROE_NOT_APPROVED")
    else:
        signature = getattr(roe, "signature", None)
        if not getattr(request, "roe_verified", False) or not isinstance(signature, str) or not signature:
            add_unique(deny_codes, "ROE_SIGNATURE_INVALID")
    roe_valid = isinstance(roe, RoE)
    if not roe_valid:
        add_unique(deny_codes, "ROE_INVALID")
    else:
        problems = _roe_problems(roe)
        if problems:
            add_unique(deny_codes, "ROE_INVALID")

    # Window (only if the RoE window itself is valid).
    roe_max_risk = getattr(roe, "maximum_risk", None)
    if roe_valid:
        try:
            starts = parse_ts(roe.starts_at)
            ends = parse_ts(roe.ends_at)
            if starts < ends and not (starts <= now_dt < ends):
                add_unique(deny_codes, "OUTSIDE_TESTING_WINDOW")
        except Exception:
            pass

    # 4. Engagement / tenant binding.
    if getattr(action, "engagement_id", None) != getattr(roe, "engagement_id", None):
        add_unique(deny_codes, "ENGAGEMENT_MISMATCH")
    if getattr(action, "tenant_id", None) != getattr(roe, "tenant_id", None):
        add_unique(deny_codes, "TENANT_MISMATCH")

    # 5-6. Trusted tool manifest and allowed_tools.
    tool = getattr(request, "tool", None)
    if tool is None:
        add_unique(deny_codes, "UNKNOWN_TOOL")
    else:
        if not malformed and tool_name != getattr(tool, "name", None):
            add_unique(deny_codes, "MALFORMED_ACTION")
        allowed_tools = getattr(roe, "allowed_tools", None)
        if isinstance(allowed_tools, list) and tool_name not in allowed_tools:
            add_unique(deny_codes, "TOOL_NOT_ALLOWED")

    # 7. Risk tier comes from the trusted manifest; agent hints are ignored.
    tier = getattr(tool, "risk_tier", None) if tool is not None else None
    if tool is not None:
        if tier not in RISK_ORDER or tier == "R4":
            add_unique(deny_codes, "PROHIBITED_RISK_TIER")
        elif roe_max_risk in RISK_ORDER and RISK_ORDER[tier] > RISK_ORDER[roe_max_risk]:
            add_unique(deny_codes, "RISK_EXCEEDS_ROE")

    # 8-10. Target scope by tool.
    target_summary = _target_summary(tool_name or "", params if isinstance(params, dict) else {})
    include = getattr(roe, "assets_include", None)
    exclude = getattr(roe, "assets_exclude", None)
    matcher: ScopeMatcher | None = None
    if isinstance(include, list) and isinstance(exclude, list):
        if all(isinstance(x, str) for x in include) and all(isinstance(x, str) for x in exclude):
            matcher = ScopeMatcher(include, exclude)

    parsed_target_url = None
    if isinstance(params, dict):
        if tool_name in FILE_TOOLS:
            asset = params.get("asset")
            if asset is None or asset == "":
                add_unique(deny_codes, "AMBIGUOUS_TARGET")
            elif not isinstance(asset, str):
                add_unique(deny_codes, "MALFORMED_TARGET")
            elif matcher is not None:
                result = matcher.check(asset)
                if not result.allowed and result.reason_code:
                    add_unique(deny_codes, result.reason_code)
            if tool_name in REQUIRED_PATH_TOOLS:
                path = params.get("path")
                if not isinstance(path, str) or not validate_relative_path(path):
                    add_unique(deny_codes, "MALFORMED_TARGET")
        elif tool_name == "http.observe":
            method = params.get("method", "GET")
            if not isinstance(method, str) or method.upper() not in HTTP_ALLOWED_METHODS:
                add_unique(deny_codes, "MALFORMED_TARGET")
                method_value: str | None = None
            else:
                method_value = method.upper()
            url = params.get("url")
            if url is None or url == "":
                add_unique(deny_codes, "AMBIGUOUS_TARGET")
            elif not isinstance(url, str):
                add_unique(deny_codes, "MALFORMED_TARGET")
            else:
                parsed_target_url = parse_url(url)
                if parsed_target_url is None:
                    add_unique(deny_codes, "MALFORMED_TARGET")
                else:
                    if is_ip_literal(parsed_target_url.host) and is_forbidden_ip(parsed_target_url.host):
                        add_unique(deny_codes, "PROHIBITED_TARGET")
                    if matcher is not None:
                        result = matcher.check_url(url, method=method_value)
                        if not result.allowed and result.reason_code:
                            add_unique(deny_codes, result.reason_code)
        elif tool_name in ACTIVE_URL_TOOLS:
            method = params.get("method", "GET")
            if isinstance(method, str):
                method_value = method.strip().upper()
                if not method_value.isascii() or not method_value.isalpha() or not (1 <= len(method_value) <= 16):
                    add_unique(deny_codes, "MALFORMED_TARGET")
                    method_value = None
            else:
                add_unique(deny_codes, "MALFORMED_TARGET")
                method_value = None
            url = params.get("url")
            if url is None or url == "":
                add_unique(deny_codes, "AMBIGUOUS_TARGET")
            elif not isinstance(url, str):
                add_unique(deny_codes, "MALFORMED_TARGET")
            else:
                parsed_target_url = parse_url(url)
                if parsed_target_url is None:
                    add_unique(deny_codes, "MALFORMED_TARGET")
                else:
                    if is_ip_literal(parsed_target_url.host) and is_forbidden_ip(parsed_target_url.host):
                        add_unique(deny_codes, "PROHIBITED_TARGET")
                    if matcher is not None:
                        result = matcher.check_url(url, method=method_value)
                        if not result.allowed and result.reason_code:
                            add_unique(deny_codes, result.reason_code)
                    if tool_name in ("proof.lab_demo", "proof.harness") and parsed_target_url.host not in ("127.0.0.1", "::1", "localhost"):
                        add_unique(deny_codes, "LAB_ONLY_TARGET")
                    if tool_name == "proof.harness":
                        control_url = params.get("control_url")
                        if control_url is not None:
                            if not isinstance(control_url, str) or not control_url:
                                add_unique(deny_codes, "MALFORMED_TARGET")
                            else:
                                control_parsed = parse_url(control_url)
                                if control_parsed is None:
                                    add_unique(deny_codes, "MALFORMED_TARGET")
                                elif control_parsed.host not in ("127.0.0.1", "::1", "localhost"):
                                    add_unique(deny_codes, "LAB_ONLY_TARGET")
                                elif matcher is not None:
                                    control_result = matcher.check_url(control_url, method=method_value)
                                    if not control_result.allowed and control_result.reason_code:
                                        add_unique(deny_codes, control_result.reason_code)
            if tool_name in ("browser.session", "proof.lab_demo", "proof.harness"):
                asset = params.get("asset")
                if asset is None or asset == "":
                    add_unique(deny_codes, "AMBIGUOUS_TARGET")
                elif not isinstance(asset, str):
                    add_unique(deny_codes, "MALFORMED_TARGET")
                elif matcher is not None:
                    result = matcher.check(asset)
                    if not result.allowed and result.reason_code:
                        add_unique(deny_codes, result.reason_code)
        elif tool_name in ACTIVE_ASSET_TOOLS:
            asset = params.get("asset")
            if asset is None or asset == "":
                add_unique(deny_codes, "AMBIGUOUS_TARGET")
            elif not isinstance(asset, str):
                add_unique(deny_codes, "MALFORMED_TARGET")
            elif matcher is not None:
                result = matcher.check(asset)
                if not result.allowed and result.reason_code:
                    add_unique(deny_codes, result.reason_code)
        else:
            asset = params.get("asset")
            url = params.get("url")
            if asset is None and url is None:
                add_unique(deny_codes, "AMBIGUOUS_TARGET")
            for value in (asset, url):
                if value is not None and not isinstance(value, str):
                    add_unique(deny_codes, "MALFORMED_TARGET")
            if matcher is not None:
                if isinstance(asset, str) and asset:
                    result = matcher.check(asset)
                    if not result.allowed and result.reason_code:
                        add_unique(deny_codes, result.reason_code)
                if isinstance(url, str) and url:
                    parsed_target_url = parse_url(url)
                    if parsed_target_url is None:
                        add_unique(deny_codes, "MALFORMED_TARGET")
                    elif is_ip_literal(parsed_target_url.host) and is_forbidden_ip(parsed_target_url.host):
                        add_unique(deny_codes, "PROHIBITED_TARGET")
                    else:
                        raw_method = params.get("method", "GET")
                        method_value = raw_method.strip().upper() if isinstance(raw_method, str) else None
                        if method_value is not None and (
                            not method_value.isascii() or not method_value.isalpha() or not (1 <= len(method_value) <= 16)
                        ):
                            add_unique(deny_codes, "MALFORMED_TARGET")
                            method_value = None
                        result = matcher.check_url(url, method=method_value)
                        if not result.allowed and result.reason_code:
                            add_unique(deny_codes, result.reason_code)

    # 11. Budgets (counters are maxima; the limit value is allowed).
    budget = getattr(request, "budget", None)
    if not isinstance(budget, BudgetState):
        add_unique(deny_codes, "POLICY_ERROR")
    elif roe_valid:
        max_requests = roe.max_requests_per_run
        max_tokens = roe.max_task_tokens
        max_cost = roe.max_cost_usd
        max_wall_minutes = roe.max_wall_minutes
        if isinstance(budget.total_requests, int) and budget.total_requests >= max_requests:
            add_unique(deny_codes, "BUDGET_EXCEEDED")
        if isinstance(budget.tokens_used, int) and budget.tokens_used >= max_tokens:
            add_unique(deny_codes, "BUDGET_EXCEEDED")
        try:
            if (
                isinstance(budget.cost_usd, (int, float))
                and not isinstance(budget.cost_usd, bool)
                and float(budget.cost_usd) >= float(max_cost)
            ):
                add_unique(deny_codes, "BUDGET_EXCEEDED")
        except (TypeError, ValueError):
            add_unique(deny_codes, "POLICY_ERROR")
        try:
            started = parse_ts(budget.started_at)
            if (now_dt - started).total_seconds() > max_wall_minutes * 60:
                add_unique(deny_codes, "BUDGET_EXCEEDED")
        except Exception:
            add_unique(deny_codes, "POLICY_ERROR")
        if _unparseable_budget_times(budget):
            add_unique(deny_codes, "POLICY_ERROR")
        elif tool_name == "http.observe" and parsed_target_url is not None:
            times = budget.host_request_times.get(parsed_target_url.host, [])
            now_epoch = now_dt.timestamp()
            recent = [
                t
                for t in times
                if isinstance(t, (int, float)) and not isinstance(t, bool) and t > now_epoch - HOST_RATE_WINDOW_SECONDS
            ]
            if len(recent) >= roe.max_requests_per_host_per_minute:
                add_unique(deny_codes, "RATE_LIMIT_EXCEEDED")

    # 12. Autonomy tier and approvals.
    chosen: Approval | None = None
    approvals = getattr(request, "approvals", None)
    if not isinstance(approvals, list):
        approvals = []
        add_unique(deny_codes, "POLICY_ERROR")
    if tier in ("R0", "R1"):
        add_unique(allow_codes, "R0_ALLOWED" if tier == "R0" else "R1_ALLOWED")
        if int(getattr(request, "invalid_approval_count", 0) or 0) > 0:
            add_unique(approval_notes, "APPROVAL_INVALID")
    elif tier in ("R2", "R3"):
        valid: list[Approval] = []
        invalid_seen = False
        for approval in approvals:
            if not isinstance(approval, Approval):
                continue
            if approval.engagement_id != getattr(action, "engagement_id", None):
                continue
            if getattr(approval, "tenant_id", "default") != getattr(roe, "tenant_id", None):
                invalid_seen = True
                continue
            if approval.action_hash != ahash:
                continue
            if approval.consumed_at is not None:
                invalid_seen = True
                continue
            try:
                expires = parse_ts(approval.expires_at)
            except Exception:
                invalid_seen = True
                continue
            if not (now_dt < expires):
                invalid_seen = True
                continue
            if approval.roe_revision != roe.revision:
                invalid_seen = True
                continue
            valid.append(approval)
        if int(getattr(request, "invalid_approval_count", 0) or 0) > 0:
            invalid_seen = True
        if invalid_seen:
            add_unique(approval_notes, "APPROVAL_INVALID")

        if tier == "R2":
            strong = [a for a in valid if a.strength == "strong"]
            standard = [a for a in valid if a.strength != "strong"]
            chosen = (strong or standard or [None])[0]
            if chosen is None:
                add_unique(ask_codes, "R2_APPROVAL_REQUIRED")
            else:
                add_unique(allow_codes, "APPROVAL_PRESENT")
        else:  # R3
            strong = [a for a in valid if a.strength == "strong"]
            if strong:
                chosen = strong[0]
                add_unique(allow_codes, "APPROVAL_PRESENT")
            else:
                add_unique(ask_codes, "R3_APPROVAL_REQUIRED")
                if valid:
                    add_unique(ask_codes, "R3_REQUIRES_STRONG_APPROVAL")
    # R4/unknown tiers are already denied above.

    detail = {
        "actor": getattr(action, "actor", None),
        "tool": tool_name,
        "tool_version": getattr(tool, "version", None) if tool is not None else None,
        "target": target_summary,
        "roe_revision": getattr(roe, "revision", None),
        "engagement_id": getattr(roe, "engagement_id", None),
        "tenant_id": getattr(roe, "tenant_id", None),
    }

    approval_id = None
    if deny_codes:
        decision = Decision.DENY.value
        reason_codes = deny_codes
    elif ask_codes:
        decision = Decision.REQUIRE_APPROVAL.value
        reason_codes = ask_codes + approval_notes
    else:
        decision = Decision.ALLOW.value
        reason_codes = allow_codes + approval_notes
        if tier in ("R2", "R3") and "APPROVAL_PRESENT" in allow_codes and chosen is not None:
            approval_id = chosen.approval_id

    return PolicyDecision(
        decision=decision,
        reason_codes=reason_codes,
        action_hash=ahash,
        roe_revision=getattr(roe, "revision", 0),
        policy_version=getattr(request, "policy_version", POLICY_VERSION) or POLICY_VERSION,
        decided_at=now_raw,
        approval_id=approval_id,
        detail=detail,
    )


def _safe_action_hash(action: Any) -> str:
    try:
        if isinstance(action, Action):
            return action_hash(action)
        tool = getattr(action, "tool", "")
        params = getattr(action, "parameters", {})
        return "sha256:" + sha256_hex(
            canonical_json({"tool": tool if isinstance(tool, str) else str(tool), "parameters": params})
        )
    except Exception:
        return "sha256:" + sha256_hex("malformed-action")


# Public helper for callers that want the hash of provided parameters directly.
def hash_action_parts(tool: str, parameters: dict) -> str:
    """Hash a tool name and parameter dict with the same normalization."""
    normalized = _normalize_parameters(tool, parameters if isinstance(parameters, dict) else {})
    return "sha256:" + sha256_hex(canonical_json({"tool": tool, "parameters": normalized}))
