"""Data-only API specification intake for AEGIS v2 (V2-10).

Parses JSON OpenAPI 3.x, Swagger 2.0, or Postman collection v2.x from a file
inside a registered source asset.  It performs no network access, no shell
execution and no code evaluation.  Output is bounded, redacted and strictly
informational: endpoints never grant scope or actions.

YAML specifications are rejected fail-closed with ``UNSUPPORTED_FORMAT``
(the stdlib core has no YAML parser).  Callers can convert YAML to JSON.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from aegis.redaction import redact_structure, redact_text, truncate_text
from aegis.scope import validate_relative_path
from aegis.tools import ToolContext, ToolError, _asset_root, _check_params, _manifest

MAX_SPEC_BYTES = 1_048_576
MAX_ENDPOINTS = 1_000
_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_PATH_VAR_RE = re.compile(r"\{[^}/]+\}")


def _init_parse_error(reason: str) -> ToolError:
    return ToolError("PARSE_ERROR", reason)


def parse_api_spec(data: bytes | str, *, format_hint: str | None = None,
                   max_bytes: int = MAX_SPEC_BYTES) -> dict:
    """Parse an OpenAPI/Swagger/Postman JSON document into bounded endpoints."""
    if isinstance(data, str):
        raw = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        raise _init_parse_error("spec data must be bytes or text")
    if len(raw) > max_bytes:
        raise ToolError("SPEC_TOO_LARGE", f"spec exceeds {max_bytes} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _init_parse_error("spec is not valid UTF-8") from exc
    stripped = text.lstrip()
    if stripped.startswith(("openapi:", "swagger:", "{")) and not stripped.startswith("{"):
        raise ToolError("UNSUPPORTED_FORMAT", "YAML specs are not parsed by the stdlib core; convert to JSON")
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise _init_parse_error("spec is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise _init_parse_error("spec root must be an object")

    endpoints: list[dict] = []
    info: dict[str, Any] = {}
    kind = "unknown"

    if isinstance(doc.get("openapi"), str) or isinstance(doc.get("swagger"), str):
        kind = "openapi" if isinstance(doc.get("openapi"), str) else "swagger"
        info_obj = doc.get("info") if isinstance(doc.get("info"), dict) else {}
        info = {
            "title": truncate_text(str(info_obj.get("title", ""))[:200], 200),
            "version": truncate_text(str(info_obj.get("version", ""))[:64], 64),
        }
        servers = doc.get("servers") if kind == "openapi" else None
        host = ""
        base_path = "/"
        schemes: list[str] = []
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            host = str(servers[0].get("url", ""))[:512]
        if kind == "swagger":
            host = str(doc.get("host", ""))[:255]
            base_path = str(doc.get("basePath", "/") or "/")[:512]
            if isinstance(doc.get("schemes"), list):
                schemes = [str(s)[:16] for s in doc["schemes"][:4] if isinstance(s, str)]
        paths = doc.get("paths")
        if not isinstance(paths, dict):
            raise _init_parse_error("spec has no paths object")
        if len(paths) > MAX_ENDPOINTS * 4:
            raise ToolError("SPEC_TOO_LARGE", "too many path entries")
        for path, item in paths.items():
            if not isinstance(path, str) or not isinstance(item, dict):
                continue
            if len(endpoints) >= MAX_ENDPOINTS:
                break
            for method in _HTTP_METHODS:
                operation = item.get(method)
                if not isinstance(operation, dict):
                    continue
                if len(endpoints) >= MAX_ENDPOINTS:
                    break
                op_id = operation.get("operationId")
                summary, _ = redact_text(str(operation.get("summary", "") or ""))
                endpoints.append({
                    "method": method.upper(),
                    "path": truncate_text(path[:512], 512),
                    "operation_id": truncate_text(str(op_id)[:128], 128) if op_id else "",
                    "summary": truncate_text(summary, 200),
                    "has_parameters": bool(item.get("parameters") or operation.get("parameters")),
                })
        return _result(kind, info, endpoints, document=doc, host=host, base_path=base_path, schemes=schemes)

    schema_ref = str((doc.get("info") or {}).get("schema", "")) if isinstance(doc.get("info"), dict) else ""
    is_postman = (
        ("postman" in schema_ref.lower() and "collection" in schema_ref.lower())
        or "/v2.1.0" in schema_ref or "/v2.0.0" in schema_ref
    )
    if isinstance(doc.get("info"), dict) and isinstance(doc.get("item"), list) and is_postman:
        kind = "postman"
        info_obj = doc.get("info") or {}
        info = {
            "title": truncate_text(str(info_obj.get("name", ""))[:200], 200),
            "version": truncate_text(str(info_obj.get("version", ""))[:64], 64),
        }
        stack: list[Any] = list(doc.get("item") or [])
        while stack and len(endpoints) < MAX_ENDPOINTS:
            item = stack.pop(0)
            if not isinstance(item, dict):
                continue
            children = item.get("item")
            if isinstance(children, list):
                stack.extend(children)
                continue
            request = item.get("request")
            if not isinstance(request, dict):
                continue
            method = str(request.get("method", "GET")).upper()
            if method not in {m.upper() for m in _HTTP_METHODS}:
                continue
            url = request.get("url")
            if isinstance(url, dict):
                raw_url = url.get("raw") or url.get("path")
                if isinstance(url.get("path"), list):
                    raw_url = "/" + "/".join(str(p) for p in url["path"])
            else:
                raw_url = url
            path = _normalize_path(str(raw_url or ""))
            if not path:
                continue
            placeholder = _PATH_VAR_RE.sub(":param", path)
            summary, _ = redact_text(str(item.get("name", "") or ""))
            endpoints.append({
                "method": method,
                "path": truncate_text(placeholder[:512], 512),
                "operation_id": "",
                "summary": truncate_text(summary, 200),
                "has_parameters": False,
            })
        return _result(kind, info, endpoints, document=doc)

    raise ToolError("UNSUPPORTED_FORMAT", "document is not OpenAPI, Swagger or a Postman v2.1 collection")


def _normalize_path(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    # Drop scheme/host, keep only the path.  Never keep query or fragment.
    if "://" in raw:
        after = raw.split("://", 1)[1]
        idx = after.find("/")
        raw = after[idx:] if idx >= 0 else "/"
    raw = raw.split("#", 1)[0].split("?", 1)[0]
    raw = re.sub(r"https?://[^/\s]+", "", raw)
    return raw if raw.startswith("/") else "/" + raw


def _result(kind: str, info: dict, endpoints: list[dict], *, document: dict,
            host: str = "", base_path: str = "/", schemes: list[str] | None = None) -> dict:
    safe_endpoints = redact_structure(endpoints)
    return {
        "format": kind,
        "info": info,
        "host": truncate_text(str(redact_structure(host)), 255),
        "base_path": truncate_text(str(base_path), 512),
        "schemes": list(schemes or []),
        "endpoint_count": len(safe_endpoints),
        "truncated": len(safe_endpoints) >= MAX_ENDPOINTS,
        "endpoints": safe_endpoints,
        "has_security_schemes": bool(document.get("components", {}).get("securitySchemes") if isinstance(document.get("components"), dict) else document.get("securityDefinitions")),
        "authoritative": False,
    }


def _api_endpoints_tool(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters, {"asset": str, "path": str}, {"format": str},
    )
    asset = params["asset"]
    rel = params["path"]
    if not validate_relative_path(rel):
        raise ToolError("MALFORMED_TARGET", "path must be relative and safe")
    root = Path(_asset_root(context, asset)).resolve()
    target = (root / rel).resolve()
    if not target.is_relative_to(root) or not target.is_file():
        raise ToolError("MALFORMED_TARGET", "spec file does not exist inside the asset")
    size = target.stat().st_size
    if size > MAX_SPEC_BYTES:
        raise ToolError("SPEC_TOO_LARGE", f"spec exceeds {MAX_SPEC_BYTES} bytes")
    data = target.read_bytes()
    result = parse_api_spec(data, format_hint=params.get("format"))
    result["asset"] = asset
    result["path"] = rel
    return result


def register_api_intake_tool(registry: Any) -> None:
    """Register the opt-in R1 data-only API specification reader."""
    registry.register(
        _manifest(
            "api.endpoints",
            "Parse a JSON OpenAPI/Swagger/Postman spec from a source asset into bounded endpoints (data only).",
            "R1",
            ["fs.read"],
            {"type": "object", "required": ["asset", "path"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}, "path": {"type": "string"},
                            "format": {"type": "string", "enum": ["openapi", "swagger", "postman"]}}},
            {"max_bytes": MAX_SPEC_BYTES, "max_endpoints": MAX_ENDPOINTS},
        ),
        _api_endpoints_tool,
    )


__all__ = ["MAX_ENDPOINTS", "MAX_SPEC_BYTES", "parse_api_spec", "register_api_intake_tool"]
