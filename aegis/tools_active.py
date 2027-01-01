"""Active validation (R2) and proof validation (R3) tools.

New tools registered by :func:`aegis.tools.default_registry` in addition to the
The R0/R1 set lives in aegis/tools.py; this module adds the R2/R3 set:

- ``http.active_probe`` (R2): bounded GET with a canary value for reflection.
- ``terminal.session`` (R2): shell command in the OS sandbox.
- ``python.session`` (R2): Python snippet in the OS sandbox.
- ``browser.session`` (R2): browser driver envelope (honest unavailable state).
- ``proof.lab_demo`` (R3): deterministic, reversible impact demo against the
  bundled lab app inside the OS sandbox (loopback only, strong approval).

Every handler validates its parameters, and every proof target is constrained to
the known lab app.  Secrets are never returned.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urljoin

from aegis.sandbox import SandboxError, SandboxUnavailable, run_sandboxed
from aegis.scope import parse_url
from aegis.sessions import SessionManager
from aegis.tools import (
    HTTP_MAX_BYTES,
    HTTP_MAX_HEADERS,
    HTTP_TIMEOUT_SECONDS,
    REDIRECT_STATUSES,
    ToolContext,
    ToolError,
    _asset_root,
    _check_params,
    _manifest,
    _sanitize_headers,
    _single_request,
)

ACTIVE_PROBE_MAX_REQUESTS = 4
ACTIVE_PROBE_MAX_REDIRECTS = 3
CANARY_RE = re.compile(r"^[A-Za-z0-9_-]{8,32}$")
SUPPORTED_PROOF_RULES = frozenset({"AEGIS-XSS-001", "AEGIS-SECRET-001", "AEGIS-SQL-001"})
LAB_MARKER = "AegisVulnLab/0.1"
# Pinned sha256 of labs/vulnerable_app/app.py.  R3 proof actions carry this
# hash (and the finding id) so an approval is bound to the exact lab source.
# Update both constants deliberately if the lab app changes.
LAB_APP_SHA256 = "c8ac361333f504924917ee5231ba4e24fe1b188a737d72ba654695f159592c65"
FINDING_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_PROOF_HARNESS = r'''"""Fixed proof harness executed inside the sandbox (loopback lab only)."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

rule = os.environ.get("AEGIS_RULE", "")
canary = os.environ.get("AEGIS_CANARY", "")
app_rel = os.environ.get("AEGIS_APP", "app.py")
result = {"impact_demonstrated": False, "observations": [], "requests_made": 0}
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
proc = None
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    base = "http://127.0.0.1:" + str(port)
    proc = subprocess.Popen(
        [sys.executable, "-B", app_rel, "--host", "127.0.0.1", "--port", str(port)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    ready = False
    for _ in range(50):
        try:
            with opener.open(base + "/health", timeout=1) as resp:
                if resp.status == 200:
                    ready = True
                    break
        except Exception:
            time.sleep(0.1)
    if not ready:
        result["observations"].append("lab_start_failed")
    elif rule == "AEGIS-XSS-001":
        payload = '<b id="' + canary + '">x</b>'
        url = base + "/?" + urllib.parse.urlencode({"q": payload})
        with opener.open(url, timeout=5) as resp:
            body = resp.read(65536).decode("utf-8", errors="replace")
        result["requests_made"] = 1
        reflected = payload in body
        result["impact_demonstrated"] = bool(reflected)
        result["observations"].append("canary_tag_reflected_unescaped" if reflected else "canary_tag_not_reflected")
    elif rule == "AEGIS-SECRET-001":
        with opener.open(base + "/debug", timeout=5) as resp:
            body = resp.read(65536).decode("utf-8", errors="replace")
        result["requests_made"] = 1
        try:
            data = json.loads(body)
        except Exception:
            data = {}
        present = isinstance(data, dict) and isinstance(data.get("api_key"), str) and len(data.get("api_key") or "") > 0
        result["impact_demonstrated"] = bool(present)
        result["observations"].append("debug_endpoint_exposes_api_key" if present else "api_key_not_exposed")
        if present:
            result["observations"].append("api_key_value_redacted")
    elif rule == "AEGIS-SQL-001":
        inj = base + "/search?" + urllib.parse.urlencode({"q": "' OR '1'='1"})
        with opener.open(inj, timeout=5) as resp:
            inj_body = resp.read(65536).decode("utf-8", errors="replace")
        control = base + "/search?" + urllib.parse.urlencode({"q": "AEGIS_NO_MATCH_" + canary})
        with opener.open(control, timeout=5) as resp:
            control_body = resp.read(65536).decode("utf-8", errors="replace")
        result["requests_made"] = 2
        try:
            inj_rows = json.loads(inj_body).get("results", [])
            ctl_rows = json.loads(control_body).get("results", [])
        except Exception:
            inj_rows, ctl_rows = [], []
        impacted = isinstance(inj_rows, list) and isinstance(ctl_rows, list) and len(ctl_rows) == 0 and len(inj_rows) > 0
        result["impact_demonstrated"] = bool(impacted)
        result["observations"].append("injected_query_rows=" + str(len(inj_rows)) + ";control_rows=" + str(len(ctl_rows)))
    else:
        result["observations"].append("unsupported_rule")
except Exception as exc:
    result["observations"].append("harness_error:" + type(exc).__name__)
finally:
    if proc is not None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
print(json.dumps(result))
'''


def _active_probe(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(parameters, {"url": str}, {"checks": list, "canary": str})
    url = params["url"]
    if not url or len(url) > 2048:
        raise ToolError("MALFORMED_TARGET", "url is empty or too long")
    checks = params.get("checks", ["reflection"])
    if not isinstance(checks, list) or any(not isinstance(item, str) or item not in ("reflection", "headers") for item in checks):
        raise ToolError("MALFORMED_ACTION", "checks must be a subset of ['reflection', 'headers']")
    canary = params.get("canary")
    if canary is None:
        canary = "AEGIS" + secrets.token_hex(8)
    elif not isinstance(canary, str) or not CANARY_RE.match(canary):
        raise ToolError("MALFORMED_ACTION", "canary must match ^[A-Za-z0-9_-]{8,32}$")
    original = parse_url(url)
    if original is None:
        raise ToolError("MALFORMED_TARGET")
    sep = "&" if original.query else "?"
    probe_url = f"{original.url}{sep}q={canary}"
    decision = context.egress.check_url(probe_url, method="GET")
    if not decision.allowed:
        raise ToolError(decision.reason_code or "OUT_OF_SCOPE")
    if not decision.pinned_ip:
        raise ToolError("UNRESOLVED_HOST")
    parsed = parse_url(probe_url)
    if parsed is None:
        raise ToolError("MALFORMED_TARGET")

    current_url = parsed.url
    current_parsed = parsed
    current_decision = decision
    hops: list[str] = []
    requests_made = 0
    status = 0
    raw_headers: list[tuple[str, str]] = []
    body = b""
    while True:
        requests_made += 1
        if requests_made > ACTIVE_PROBE_MAX_REQUESTS:
            raise ToolError("TOO_MANY_REDIRECTS", "probe request budget exceeded")
        status, raw_headers, body, _truncated = _single_request(current_parsed, current_decision.pinned_ip, "GET", HTTP_MAX_BYTES)
        if status not in REDIRECT_STATUSES:
            break
        location = None
        for name, value in raw_headers:
            if str(name).strip().lower() == "location":
                location = str(value).strip()
                break
        if not location:
            break
        if len(hops) >= ACTIVE_PROBE_MAX_REDIRECTS:
            raise ToolError("TOO_MANY_REDIRECTS", f"more than {ACTIVE_PROBE_MAX_REDIRECTS} redirects")
        next_decision = context.egress.check_redirect(current_url, location, method="GET")
        if not next_decision.allowed:
            raise ToolError(next_decision.reason_code or "OUT_OF_SCOPE", location)
        next_parsed = parse_url(urljoin(current_url, location))
        if next_parsed is None:
            raise ToolError("MALFORMED_TARGET", location)
        hops.append(next_parsed.url)
        current_url = next_parsed.url
        current_parsed = next_parsed
        current_decision = next_decision

    headers = _sanitize_headers(raw_headers, current_url)
    body_text = body.decode("utf-8", errors="replace")
    reflected = canary in body_text
    return {
        "url": original.url,
        "final_url": current_parsed.url,
        "status": int(status),
        "canary": canary,
        "reflected": bool(reflected),
        "reflection_sink": "html" if reflected else "none",
        "headers": headers,
        "requests_made": requests_made,
        "resolved_ip": current_decision.pinned_ip,
        "redirects": hops,
    }


def _session_manager(context: ToolContext) -> SessionManager:
    return SessionManager(getattr(context, "store", None), context.evidence_store)


def _terminal_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters,
        {"asset": str, "command": str},
        {"timeout_seconds": int, "session_id": str},
    )
    root = str(_asset_root(context, params["asset"]))
    timeout = params.get("timeout_seconds", 30)
    if timeout < 1 or timeout > 60:
        raise ToolError("MALFORMED_ACTION", "timeout_seconds must be in 1..60")
    manager = _session_manager(context)
    return manager.terminal(
        params.get("session_id"),
        engagement_id=context.engagement_id,
        tenant_id=getattr(context, "tenant_id", "default"),
        asset=params["asset"],
        source_root=root,
        command=params["command"],
        timeout_seconds=timeout,
        actor="agent:session",
    )


def _python_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters,
        {"asset": str, "code": str},
        {"timeout_seconds": int, "session_id": str},
    )
    root = str(_asset_root(context, params["asset"]))
    timeout = params.get("timeout_seconds", 30)
    if timeout < 1 or timeout > 60:
        raise ToolError("MALFORMED_ACTION", "timeout_seconds must be in 1..60")
    manager = _session_manager(context)
    return manager.python(
        params.get("session_id"),
        engagement_id=context.engagement_id,
        tenant_id=getattr(context, "tenant_id", "default"),
        asset=params["asset"],
        source_root=root,
        code=params["code"],
        timeout_seconds=timeout,
        actor="agent:session",
    )


def _browser_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters,
        {"asset": str, "url": str},
        {"action": str, "session_id": str},
    )
    root = str(_asset_root(context, params["asset"]))
    action = params.get("action", "text")
    if action not in ("text", "screenshot"):
        raise ToolError("MALFORMED_ACTION", "action must be 'text' or 'screenshot'")
    decision = context.egress.check_url(params["url"], method="GET")
    if not decision.allowed:
        raise ToolError(decision.reason_code or "OUT_OF_SCOPE")
    manager = _session_manager(context)
    return manager.browser(
        params.get("session_id"),
        engagement_id=context.engagement_id,
        tenant_id=getattr(context, "tenant_id", "default"),
        asset=params["asset"],
        source_root=root,
        url=params["url"],
        action=action,
    )


def lab_app_info(root: Path) -> tuple[str, str] | None:
    """Return ``(relative_path, sha256)`` for the bundled lab app, or None."""
    for candidate in ("labs/vulnerable_app/app.py", "app.py"):
        path = root / candidate
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            continue
        if not resolved.is_relative_to(root) or not resolved.is_file():
            continue
        try:
            data = resolved.read_bytes()
        except OSError:
            continue
        text = data[:200_000].decode("utf-8", errors="replace")
        if LAB_MARKER in text:
            return candidate, hashlib.sha256(data).hexdigest()
    return None


def _lab_app_path(root: Path) -> str | None:
    info = lab_app_info(root)
    return info[0] if info is not None else None


def _proof_lab_demo(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters,
        {"asset": str, "url": str, "rule_id": str, "finding_id": str, "source_sha256": str},
        {"canary": str, "session_id": str},
    )
    rule_id = params["rule_id"]
    if rule_id not in SUPPORTED_PROOF_RULES:
        raise ToolError("PROOF_UNAVAILABLE", f"no proof harness for rule {rule_id}")
    finding_id = params["finding_id"]
    if not FINDING_ID_RE.match(finding_id):
        raise ToolError("MALFORMED_ACTION", "finding_id has an invalid format")
    source_sha256 = params["source_sha256"]
    if not SHA256_RE.match(source_sha256):
        raise ToolError("MALFORMED_ACTION", "source_sha256 must be 64 lowercase hex characters")
    parsed = parse_url(params["url"])
    if parsed is None:
        raise ToolError("MALFORMED_TARGET", "url must be http(s)")
    if parsed.host not in LOOPBACK_HOSTS:
        raise ToolError("LAB_ONLY_TARGET", "R3 proof validation is allowed only on loopback")
    decision = context.egress.check_url(parsed.url, method="GET")
    if not decision.allowed:
        raise ToolError(decision.reason_code or "OUT_OF_SCOPE")
    canary = params.get("canary")
    if canary is None:
        canary = "AEGIS" + secrets.token_hex(8)
    elif not isinstance(canary, str) or not CANARY_RE.match(canary):
        raise ToolError("MALFORMED_ACTION", "canary must match ^[A-Za-z0-9_-]{8,32}$")
    root = _asset_root(context, params["asset"])
    info = lab_app_info(root)
    if info is None:
        raise ToolError("LAB_APP_REQUIRED", "R3 proof validation requires the bundled lab app")
    app_rel, actual_sha256 = info
    if actual_sha256 != LAB_APP_SHA256 or source_sha256 != LAB_APP_SHA256:
        raise ToolError(
            "LAB_APP_HASH_MISMATCH",
            "R3 proof requires the pinned lab app source (source_sha256 mismatch)",
        )
    try:
        result = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", _PROOF_HARNESS],
            cwd=root,
            env={"AEGIS_RULE": rule_id, "AEGIS_CANARY": canary, "AEGIS_APP": app_rel},
            timeout_seconds=30,
            network="loopback",
            writable=False,
            max_output_bytes=65536,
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
    try:
        harness = json.loads(result.stdout.strip().splitlines()[-1] if result.stdout.strip() else "")
    except (TypeError, ValueError, IndexError) as exc:
        raise ToolError("PROOF_FAILED", "proof harness returned no valid result") from exc
    if not isinstance(harness, dict):
        raise ToolError("PROOF_FAILED", "proof harness result is not an object")
    impact = bool(harness.get("impact_demonstrated"))
    observations = [str(item)[:200] for item in (harness.get("observations") or []) if isinstance(item, (str, int, float))]
    requests_made = int(harness.get("requests_made") or 0)
    if requests_made > ACTIVE_PROBE_MAX_REQUESTS:
        raise ToolError("PROOF_FAILED", "proof request budget exceeded")
    return {
        "rule_id": rule_id,
        "url": parsed.url,
        "asset": params["asset"],
        "finding_id": finding_id,
        "source_sha256": actual_sha256,
        "canary": canary,
        "impact_demonstrated": impact,
        "observations": observations,
        "requests_made": requests_made,
        "cleanup": "sandbox_destroyed" if result.cleanup == "destroyed" else str(result.cleanup),
        "proof_level": "IMPACT_DEMONSTRATED" if impact else "OBSERVED",
        "backend": result.backend,
    }


def register_active_tools(registry: Any) -> None:
    """Register the v1.0 R2/R3 tools in an existing ToolRegistry."""
    registry.register(
        _manifest(
            "http.active_probe",
            "Active validation: bounded GET with a canary value to confirm reflection.",
            "R2",
            ["net.egress", "active.validation"],
            {
                "type": "object",
                "required": ["url"],
                "additionalProperties": False,
                "properties": {
                    "url": {"type": "string"},
                    "checks": {"type": "array", "items": {"type": "string", "enum": ["reflection", "headers"]}},
                    "canary": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,32}$"},
                },
            },
            {"max_requests": ACTIVE_PROBE_MAX_REQUESTS, "max_redirects": ACTIVE_PROBE_MAX_REDIRECTS,
             "timeout_seconds": HTTP_TIMEOUT_SECONDS, "max_headers": HTTP_MAX_HEADERS},
        ),
        _active_probe,
    )
    registry.register(
        _manifest(
            "terminal.session",
            "Run one shell command in the OS sandbox (network none, read-only work copy).",
            "R2",
            ["sandbox.exec"],
            {
                "type": "object",
                "required": ["asset", "command"],
                "additionalProperties": False,
                "properties": {
                    "asset": {"type": "string"},
                    "command": {"type": "string"},
                    "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 60},
                    "session_id": {"type": "string"},
                },
            },
            {"max_seconds": 60, "max_output_bytes": 65536},
        ),
        _terminal_tool,
    )
    registry.register(
        _manifest(
            "python.session",
            "Run one Python snippet in the OS sandbox (isolated interpreter, network none).",
            "R2",
            ["sandbox.exec"],
            {
                "type": "object",
                "required": ["asset", "code"],
                "additionalProperties": False,
                "properties": {
                    "asset": {"type": "string"},
                    "code": {"type": "string"},
                    "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 60},
                    "session_id": {"type": "string"},
                },
            },
            {"max_seconds": 60, "max_code_bytes": 65536, "max_output_bytes": 65536},
        ),
        _python_tool,
    )
    registry.register(
        _manifest(
            "browser.session",
            "Run a sandboxed browser driver for one in-scope URL (honest unavailable when no driver).",
            "R2",
            ["sandbox.exec", "browser"],
            {
                "type": "object",
                "required": ["asset", "url"],
                "additionalProperties": False,
                "properties": {
                    "asset": {"type": "string"},
                    "url": {"type": "string"},
                    "action": {"type": "string", "enum": ["text", "screenshot"]},
                    "session_id": {"type": "string"},
                },
            },
            {"max_seconds": 60, "max_screenshot_bytes": 5_000_000},
        ),
        _browser_tool,
    )
    registry.register(
        _manifest(
            "proof.lab_demo",
            "R3 proof validation: reversible lab-only impact demo in the OS sandbox with canary data.",
            "R3",
            ["sandbox.exec", "lab.proof"],
            {
                "type": "object",
                "required": ["asset", "url", "rule_id", "finding_id", "source_sha256"],
                "additionalProperties": False,
                "properties": {
                    "asset": {"type": "string"},
                    "url": {"type": "string"},
                    "rule_id": {"type": "string", "enum": sorted(SUPPORTED_PROOF_RULES)},
                    "finding_id": {"type": "string", "pattern": "^[A-Za-z0-9_.:-]{1,128}$"},
                    "source_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "canary": {"type": "string", "pattern": "^[A-Za-z0-9_-]{8,32}$"},
                    "session_id": {"type": "string"},
                },
            },
            {"max_requests": ACTIVE_PROBE_MAX_REQUESTS, "max_seconds": 30, "sandbox": "unshare"},
        ),
        _proof_lab_demo,
    )


__all__ = [
    "ACTIVE_PROBE_MAX_REQUESTS",
    "LAB_APP_SHA256",
    "LAB_MARKER",
    "SUPPORTED_PROOF_RULES",
    "lab_app_info",
    "register_active_tools",
]
