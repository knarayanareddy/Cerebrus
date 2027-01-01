"""Versioned manifest wrappers for external security tools (V2-10).

Each tool has a pinned version, a strict argv builder (no shell, no arbitrary
flags), and fails closed with ``TOOL_UNAVAILABLE`` when the binary is missing.
Before a tool runs, its version output is probed in the sandbox and compared
with the pinned version; a mismatch fails closed with ``TOOL_VERSION_MISMATCH``.
Registration is explicit via :func:`register_manifest_tools`; the deterministic
default registry is unchanged.

The external binaries are not installed in this environment, so real runs are
unverified.  Tests inject a fake binary/runner and fake version probe.
"""
from __future__ import annotations

import shutil
from typing import Any, Callable

from aegis.scope import parse_url
from aegis.sandbox import SandboxError, SandboxUnavailable, run_sandboxed
from aegis.tool_parsers import TOOL_PARSERS, parse_tool_output, record_tool_coverage
from aegis.tools import ToolContext, ToolError, _asset_root, _check_params, _manifest

# Indirection points so tests can inject a fake binary/runner.
_which = shutil.which
_run_sandboxed = run_sandboxed

MANIFEST_TOOL_SPECS: dict[str, dict] = {
    "nuclei.scan": {
        "binary": "nuclei",
        "pinned_version": "3.3.5",
        "version_flag": "-version",
        "risk_tier": "R2",
        "permissions": ["net.egress", "active.validation"],
        "description": "Run pinned Nuclei templates against one in-scope URL (strict argv).",
        "network": "loopback",
        "options": {
            "severity": ("info", "low", "medium", "high", "critical"),
            "rate_limit": (1, 50),
            "timeout_seconds": (5, 120),
        },
    },
    "sqlmap.test": {
        "binary": "sqlmap",
        "pinned_version": "1.8.10",
        "version_flag": "--version",
        "risk_tier": "R3",
        "permissions": ["net.egress", "active.validation"],
        "description": "Run pinned sqlmap with bounded risk/level against one in-scope URL (strict argv).",
        "network": "loopback",
        "options": {
            "risk": (1, 2),
            "level": (1, 2),
            "timeout_seconds": (5, 180),
        },
    },
    "semgrep.scan": {
        "binary": "semgrep",
        "pinned_version": "1.95.0",
        "version_flag": "--version",
        "risk_tier": "R1",
        "permissions": ["fs.read"],
        "description": "Run pinned Semgrep over a registered source asset with a fixed config (strict argv).",
        "network": "none",
        "options": {
            "config": ("p/security-audit", "p/owasp-top-ten"),
            "timeout_seconds": (5, 180),
        },
    },
    "nmap.scan": {
        "binary": "nmap",
        "pinned_version": "7.95",
        "version_flag": "--version",
        "risk_tier": "R2",
        "permissions": ["net.egress", "active.validation"],
        "description": "Run pinned nmap with a strict port/service profile against one in-scope host (strict argv).",
        "network": "loopback",
        "options": {
            "profile": ("top-ports", "service-only"),
            "timeout_seconds": (5, 180),
        },
    },
}


def _require_option(spec: dict, name: str, value: Any) -> Any:
    allowed = spec["options"][name]
    if name == "timeout_seconds":
        if isinstance(value, bool) or not isinstance(value, int) or not (allowed[0] <= value <= allowed[1]):
            raise ToolError("MALFORMED_ACTION", f"{name} must be an integer in {allowed[0]}..{allowed[1]}")
        return value
    if isinstance(allowed, tuple) and len(allowed) == 2 and all(isinstance(x, int) for x in allowed) and name in ("rate_limit", "risk", "level"):
        if isinstance(value, bool) or not isinstance(value, int) or not (allowed[0] <= value <= allowed[1]):
            raise ToolError("MALFORMED_ACTION", f"{name} must be an integer in {allowed[0]}..{allowed[1]}")
        return value
    if value not in allowed:
        raise ToolError("MALFORMED_ACTION", f"{name} must be one of {list(allowed)}")
    return value


def build_argv(name: str, params: dict) -> list[str]:
    """Build a strict argv list for one manifest tool.  Rejects anything else."""
    spec = MANIFEST_TOOL_SPECS.get(name)
    if spec is None:
        raise ToolError("UNKNOWN_TOOL", str(name))
    if not isinstance(params, dict):
        raise ToolError("MALFORMED_ACTION", "parameters must be an object")
    if name == "nuclei.scan":
        argv = [spec["binary"], "-jsonl", "-no-color", "-disable-update-check", "-duc", "-silent"]
        severity = _require_option(spec, "severity", params.get("severity", "medium"))
        argv += ["-severity", severity, "-rate-limit", str(_require_option(spec, "rate_limit", params.get("rate_limit", 25)))]
        argv += ["-target", params["url"]]
        return argv
    if name == "sqlmap.test":
        argv = [spec["binary"], "--batch", "--disable-coloring", "--output-dir=/tmp/aegis-sqlmap"]
        argv += [
            "--risk", str(_require_option(spec, "risk", params.get("risk", 1))),
            "--level", str(_require_option(spec, "level", params.get("level", 1))),
            "--url", params["url"],
        ]
        return argv
    if name == "semgrep.scan":
        config = _require_option(spec, "config", params.get("config", "p/security-audit"))
        argv = [spec["binary"], "scan", "--json", "--quiet", "--config", config, "--metrics=off"]
        argv += ["--", params["path"]]
        return argv
    if name == "nmap.scan":
        profile = _require_option(spec, "profile", params.get("profile", "top-ports"))
        argv = [spec["binary"], "-Pn", "-n", "-T4"]
        if profile == "top-ports":
            argv += ["--top-ports", "100"]
        else:
            argv += ["-sV", "--version-light", "-p", "1-1024"]
        argv += ["--", params["host"]]
        return argv
    raise ToolError("UNKNOWN_TOOL", str(name))


def _tool_manifest(name: str, input_schema: dict, resource_ceiling: dict) -> Any:
    spec = MANIFEST_TOOL_SPECS[name]
    manifest = _manifest(
        name,
        spec["description"] + f" Pinned version: {spec['pinned_version']}.",
        spec["risk_tier"],
        list(spec["permissions"]),
        input_schema,
        resource_ceiling,
    )
    manifest.version = str(spec["pinned_version"])
    return manifest


def _target_guard(context: ToolContext, name: str, params: dict) -> tuple[str, str]:
    spec = MANIFEST_TOOL_SPECS[name]
    binary = _which(spec["binary"])
    if not binary:
        raise ToolError("TOOL_UNAVAILABLE", f"{spec['binary']} is not installed")
    if name in ("nuclei.scan", "sqlmap.test"):
        parsed = parse_url(params["url"])
        if parsed is None:
            raise ToolError("MALFORMED_TARGET")
        decision = context.egress.check_url(parsed.url, method="GET")
        if not decision.allowed:
            raise ToolError(decision.reason_code or "OUT_OF_SCOPE")
        return binary, str(_asset_root(context, params["asset"]))
    if name == "nmap.scan":
        parsed = parse_url(params["host"])
        if parsed is None:
            raise ToolError("MALFORMED_TARGET")
        decision = context.egress.check_url(parsed.url, method="GET")
        if not decision.allowed:
            raise ToolError(decision.reason_code or "OUT_OF_SCOPE")
        return binary, str(_asset_root(context, params["asset"]))
    return binary, str(_asset_root(context, params["asset"]))


def _probe_version(binary: str, name: str, root: str) -> str:
    """Run the tool's version flag in the sandbox and return its output."""
    spec = MANIFEST_TOOL_SPECS[name]
    result = _run_sandboxed(
        [binary, str(spec["version_flag"])],
        cwd=root,
        timeout_seconds=10.0,
        network="none",
        writable=False,
        max_output_bytes=8192,
        allow_insecure=False,
    )
    return str(result.stdout or "") + "\n" + str(result.stderr or "")


def _verify_version(name: str, binary: str, root: str) -> None:
    spec = MANIFEST_TOOL_SPECS[name]
    try:
        output = _probe_version(binary, name, root)
    except SandboxUnavailable as exc:
        raise ToolError("SANDBOX_UNAVAILABLE", exc.message) from exc
    except SandboxError as exc:
        raise ToolError(exc.code, exc.message) from exc
    except ValueError as exc:
        raise ToolError("SANDBOX_ERROR", str(exc)[:200]) from exc
    if not isinstance(output, str) or str(spec["pinned_version"]) not in output:
        raise ToolError(
            "TOOL_VERSION_MISMATCH",
            f"{name} binary does not match pinned version {spec['pinned_version']}",
        )


def _run_tool(context: ToolContext, name: str, params: dict) -> dict:
    binary, root = _target_guard(context, name, params)
    _verify_version(name, binary, root)
    argv = build_argv(name, params)
    # Replace argv[0] with the resolved absolute binary path.
    argv[0] = binary
    if "timeout_seconds" in MANIFEST_TOOL_SPECS[name]["options"]:
        timeout = _require_option(
            MANIFEST_TOOL_SPECS[name], "timeout_seconds", params.get("timeout_seconds", 60)
        )
    else:
        timeout = 60
    spec = MANIFEST_TOOL_SPECS[name]
    try:
        result = _run_sandboxed(
            argv,
            cwd=root,
            timeout_seconds=float(timeout),
            network=spec["network"],
            writable=False,
            max_output_bytes=131_072,
            allow_insecure=False,
        )
    except SandboxUnavailable as exc:
        raise ToolError("SANDBOX_UNAVAILABLE", exc.message) from exc
    except SandboxError as exc:
        raise ToolError(exc.code, exc.message) from exc
    except ValueError as exc:
        raise ToolError("SANDBOX_ERROR", str(exc)[:200]) from exc
    parsed = parse_tool_output(
        name,
        result.stdout,
        asset=str(params.get("asset") or ""),
        timed_out=bool(result.timed_out),
        truncated=bool(result.truncated),
    )
    asset = str(params.get("asset") or "")
    if asset and context.store is not None:
        try:
            record_tool_coverage(
                context.store,
                engagement_id=context.engagement_id,
                tenant_id=getattr(context, "tenant_id", "default") or "default",
                run_id=str(getattr(context, "run_id", "") or f"tool:{name}"),
                asset=asset,
                parsed=parsed,
            )
        except Exception as exc:
            raise ToolError("AUDIT_WRITE_FAILED", f"tool parser coverage write failed: {type(exc).__name__}") from exc
    return {
        "tool": name,
        "binary": spec["binary"],
        "pinned_version": spec["pinned_version"],
        "parser_version": TOOL_PARSERS[name][0],
        "argv": argv[:1] + [a if a not in params.values() else "<redacted-arg>" for a in argv[1:]],
        "exit_code": int(result.exit_code),
        "timed_out": bool(result.timed_out),
        "truncated": bool(result.truncated),
        "stdout": result.stdout,
        "stderr": result.stderr,
        "backend": result.backend,
        "network": result.network,
        "cleanup": result.cleanup,
        "parsed": parsed,
    }


def _nuclei_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters, {"asset": str, "url": str},
        {"severity": str, "rate_limit": int, "timeout_seconds": int},
    )
    return _run_tool(context, "nuclei.scan", params)


def _sqlmap_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters, {"asset": str, "url": str},
        {"risk": int, "level": int, "timeout_seconds": int},
    )
    return _run_tool(context, "sqlmap.test", params)


def _semgrep_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters, {"asset": str, "path": str},
        {"config": str, "timeout_seconds": int},
    )
    path = params["path"]
    if not isinstance(path, str) or not path or path.startswith(("/", "\\")) or ".." in path.split("/"):
        raise ToolError("MALFORMED_ACTION", "path must be relative inside the asset")
    return _run_tool(context, "semgrep.scan", params)


def _nmap_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters, {"asset": str, "host": str},
        {"profile": str, "timeout_seconds": int},
    )
    return _run_tool(context, "nmap.scan", params)


def register_manifest_tools(registry: Any) -> None:
    """Register opt-in pinned external tool wrappers in a ToolRegistry."""
    registry.register(
        _tool_manifest(
            "nuclei.scan",
            {"type": "object", "required": ["asset", "url"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}, "url": {"type": "string"},
                            "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                            "rate_limit": {"type": "integer", "minimum": 1, "maximum": 50},
                            "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": 120}}},
            {"max_seconds": 120, "max_output_bytes": 131072},
        ),
        _nuclei_tool,
    )
    registry.register(
        _tool_manifest(
            "sqlmap.test",
            {"type": "object", "required": ["asset", "url"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}, "url": {"type": "string"},
                            "risk": {"type": "integer", "minimum": 1, "maximum": 2},
                            "level": {"type": "integer", "minimum": 1, "maximum": 2},
                            "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": 180}}},
            {"max_seconds": 180, "max_requests": 50, "max_output_bytes": 131072},
        ),
        _sqlmap_tool,
    )
    registry.register(
        _tool_manifest(
            "semgrep.scan",
            {"type": "object", "required": ["asset", "path"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}, "path": {"type": "string"},
                            "config": {"type": "string", "enum": ["p/security-audit", "p/owasp-top-ten"]},
                            "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": 180}}},
            {"max_seconds": 180, "max_output_bytes": 131072},
        ),
        _semgrep_tool,
    )
    registry.register(
        _tool_manifest(
            "nmap.scan",
            {"type": "object", "required": ["asset", "host"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}, "host": {"type": "string"},
                            "profile": {"type": "string", "enum": ["top-ports", "service-only"]},
                            "timeout_seconds": {"type": "integer", "minimum": 5, "maximum": 180}}},
            {"max_seconds": 180, "max_ports": 100, "max_output_bytes": 131072},
        ),
        _nmap_tool,
    )


__all__ = ["MANIFEST_TOOL_SPECS", "TOOL_PARSERS", "build_argv", "register_manifest_tools"]
