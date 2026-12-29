"""MCP (Model Context Protocol) adapters for AEGIS: JSON-RPC 2.0 over stdio.

Server
    ``MCPServer`` exposes an explicit allowlist of AEGIS registry tools.  Every
    ``tools/call`` is mapped to an ``Action`` and executed through the same
    ``ActionBroker`` admission gate as built-in agents.  Denials and pending
    approvals are returned as tool errors, never executed.

Client
    ``MCPClient`` talks to an external MCP server over stdin/stdout with a
    timeout, no shell and a bounded response size.  ``MCPToolAdapter`` wraps
    allowlisted external tools as R3-class tool manifests and redacts output.

Stdlib only.  Stdout is reserved for JSON-RPC; logs go to stderr.
"""
from __future__ import annotations

import json
import os
import select
import subprocess
import sys
import time
from typing import Any, Callable, Iterable

from aegis import __version__
from aegis.models import Action, ToolManifest, new_id
from aegis.redaction import redact_structure, redact_text

PROTOCOL_VERSION = "2025-06-18"
MAX_LINE_BYTES = 1_000_000
MAX_TOOL_RESULT_TEXT = 65_536
MAX_SCHEMA_BYTES = 16_384


class MCPError(Exception):
    """MCP protocol or policy error with a stable code."""

    def __init__(self, code: str, message: str = "", *, rpc_code: int = -32603) -> None:
        self.code = code
        self.message = message or code
        self.rpc_code = rpc_code
        super().__init__(f"{code}: {message}" if message else code)


def _error_response(request_id: Any, code: int, message: str, data: dict | None = None) -> dict:
    error: dict[str, Any] = {"code": code, "message": str(message)[:300]}
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


def _result_response(request_id: Any, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _bounded_json(value: Any, *, limit: int = MAX_TOOL_RESULT_TEXT) -> str:
    safe = redact_structure(value)
    try:
        text = json.dumps(safe, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        text = json.dumps({"error": "UNSERIALIZABLE_RESULT"})
    if len(text) > limit:
        text = text[: limit - 32] + "...[truncated]"
    return text


class MCPServer:
    """Allowlisted AEGIS tools exposed through MCP JSON-RPC over stdio."""

    def __init__(
        self,
        registry: Any,
        broker_factory: Callable[[], Any],
        allow_tools: Iterable[str],
        roe: Any = None,
        *,
        server_name: str = "aegis",
        server_version: str | None = None,
        require_initialize: bool = True,
        actor: str = "mcp:client",
        broker: Any = None,
    ) -> None:
        self.registry = registry
        self.broker_factory = broker_factory
        self.broker = broker
        self.roe = roe
        self.server_name = server_name
        self.server_version = server_version or __version__
        self.require_initialize = bool(require_initialize)
        self.actor = actor
        self._initialized = False
        allow: list[str] = []
        for name in allow_tools:
            if not isinstance(name, str) or not name.strip():
                raise MCPError("MCP_INVALID_ALLOWLIST", "tool names must be non-empty strings")
            manifest = self.registry.get(name)
            if manifest is None:
                raise MCPError("MCP_UNKNOWN_TOOL", name)
            if getattr(manifest, "risk_tier", "") == "R4":
                raise MCPError("MCP_TOOL_PROHIBITED", name)
            if name not in allow:
                allow.append(name)
        if not allow:
            raise MCPError("MCP_EMPTY_ALLOWLIST", "at least one tool must be allowlisted")
        self.allow_tools = allow

    # -- protocol ------------------------------------------------------------

    def handle(self, request: Any) -> dict | None:
        """Process one JSON-RPC request/notification; notifications return None."""
        if not isinstance(request, dict):
            return _error_response(None, -32600, "Invalid Request")
        request_id = request.get("id")
        is_notification = "id" not in request
        if request.get("jsonrpc") != "2.0" or not isinstance(request.get("method"), str):
            if is_notification:
                return None
            return _error_response(request_id, -32600, "Invalid Request")
        method = request["method"]
        params = request.get("params")
        if params is not None and not isinstance(params, (dict, list)):
            return None if is_notification else _error_response(request_id, -32602, "Invalid params")
        if method.startswith("notifications/"):
            return None
        if is_notification:
            return None
        if method == "initialize":
            if params is not None and not isinstance(params, dict):
                return _error_response(request_id, -32602, "Invalid params")
            self._initialized = True
            return _result_response(
                request_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "serverInfo": {"name": self.server_name, "version": self.server_version},
                    "capabilities": {"tools": {}},
                },
            )
        if method == "ping":
            return _result_response(request_id, {})
        if self.require_initialize and not self._initialized:
            return _error_response(request_id, -32002, "Server not initialized")
        if method == "tools/list":
            return _result_response(request_id, {"tools": self._tool_descriptors()})
        if method == "tools/call":
            if not isinstance(params, dict):
                return _error_response(request_id, -32602, "Invalid params")
            try:
                result = self._call_tool(params)
            except MCPError as exc:
                return _error_response(request_id, exc.rpc_code, str(exc.message), {"code": exc.code})
            return _result_response(request_id, result)
        return _error_response(request_id, -32601, "Method not found")

    def _tool_descriptors(self) -> list[dict]:
        descriptors: list[dict] = []
        for name in self.allow_tools:
            manifest = self.registry.get(name)
            if manifest is None:
                continue
            schema = dict(manifest.input_schema or {"type": "object"})
            if len(json.dumps(schema, default=str)) > MAX_SCHEMA_BYTES:
                schema = {"type": "object"}
            descriptors.append(
                {
                    "name": manifest.name,
                    "description": manifest.description,
                    "inputSchema": schema,
                    "annotations": {"readOnlyHint": manifest.risk_tier == "R0"},
                }
            )
        return descriptors

    def _call_tool(self, params: dict) -> dict:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or name not in self.allow_tools:
            raise MCPError("MCP_TOOL_NOT_ALLOWED", str(name)[:80], rpc_code=-32602)
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise MCPError("MCP_INVALID_ARGUMENTS", "arguments must be an object", rpc_code=-32602)
        if self.roe is None:
            raise MCPError("MCP_NO_ROE", "no approved RoE is bound to this server")
        action = Action(
            id=new_id("act"),
            tenant_id=str(getattr(self.roe, "tenant_id", "default")),
            engagement_id=str(getattr(self.roe, "engagement_id", "")),
            objective_id=new_id("obj"),
            intent_id=new_id("int"),
            tool=name,
            parameters=dict(arguments),
            actor=self.actor,
        )
        try:
            if self.broker is None:
                self.broker = self.broker_factory()
            result = self.broker.execute(action)
        except Exception as exc:  # never expose internals or secrets
            raise MCPError("MCP_BROKER_ERROR", type(exc).__name__) from None
        decision = getattr(result, "decision", None)
        reason_codes = list(getattr(decision, "reason_codes", []) or [])
        if getattr(result, "status", "") == "executed":
            payload = {
                "status": "executed",
                "action_id": getattr(result, "action_id", action.id),
                "tool": name,
                "evidence_id": getattr(result, "evidence_id", None),
                "output": getattr(result, "output", None),
            }
            return {
                "content": [{"type": "text", "text": _bounded_json(payload)}],
                "isError": False,
            }
        payload = {
            "status": getattr(result, "status", "error"),
            "action_id": getattr(result, "action_id", action.id),
            "tool": name,
            "decision": getattr(decision, "decision", None),
            "reason_codes": reason_codes,
            "error": getattr(result, "error", None),
            "action_hash": getattr(decision, "action_hash", None),
            "message": "Action was not executed. It was denied, needs approval, or failed.",
        }
        return {
            "content": [{"type": "text", "text": _bounded_json(payload)}],
            "isError": True,
        }

    def serve_stdio(self, stdin: Any = None, stdout: Any = None, stderr: Any = None) -> int:
        """Read newline-delimited JSON-RPC from stdin and write responses to stdout."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        err_stream = stderr if stderr is not None else sys.stderr
        for raw in in_stream:
            line = raw.strip() if isinstance(raw, str) else str(raw, "utf-8", "replace").strip()
            if not line:
                continue
            if len(line.encode("utf-8", "replace")) > MAX_LINE_BYTES:
                response: dict | None = _error_response(None, -32600, "Request too large")
            else:
                try:
                    request = json.loads(line)
                except ValueError:
                    response = _error_response(None, -32700, "Parse error")
                else:
                    try:
                        response = self.handle(request)
                    except Exception as exc:  # pragma: no cover - defensive
                        response = _error_response(None, -32603, type(exc).__name__)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=False, sort_keys=True, default=str) + "\n")
                out_stream.flush()
        return 0


class MCPClient:
    """Minimal stdio MCP client with a timeout, no shell and bounded responses."""

    def __init__(
        self,
        command: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float = 5.0,
        max_response_bytes: int = MAX_LINE_BYTES,
        cwd: str | None = None,
    ) -> None:
        if not isinstance(command, list) or not command or not all(isinstance(part, str) and part for part in command):
            raise MCPError("MCP_INVALID_COMMAND", "command must be a non-empty list of strings")
        if timeout <= 0:
            raise MCPError("MCP_INVALID_TIMEOUT", "timeout must be positive")
        self.command = list(command)
        self.timeout = float(timeout)
        self.max_response_bytes = int(max_response_bytes)
        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
            "LANG": "C.UTF-8",
            "PYTHONNOUSERSITE": "1",
        }
        if env:
            base_env.update({str(k): str(v) for k, v in env.items()})
        self._proc: subprocess.Popen[str] | None = None
        self._env = base_env
        self._cwd = cwd
        self._next_id = 0
        self._server_info: dict | None = None

    def __enter__(self) -> "MCPClient":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None:
            return
        try:
            self._proc = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=self._env,
                cwd=self._cwd,
                shell=False,
            )
        except OSError as exc:
            raise MCPError("MCP_START_FAILED", type(exc).__name__) from exc

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream:
                    stream.close()
            except OSError:
                pass

    # -- low level -----------------------------------------------------------

    def _send(self, payload: dict) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise MCPError("MCP_NOT_STARTED", "client is not started")
        try:
            self._proc.stdin.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
            self._proc.stdin.flush()
        except (OSError, ValueError) as exc:
            self.close()
            raise MCPError("MCP_WRITE_FAILED", type(exc).__name__) from exc

    def _readline(self, timeout: float) -> str:
        proc = self._proc
        if proc is None or proc.stdout is None:
            raise MCPError("MCP_NOT_STARTED", "client is not started")
        stream = proc.stdout
        try:
            ready, _, _ = select.select([stream], [], [], timeout)
        except (OSError, ValueError) as exc:
            raise MCPError("MCP_READ_FAILED", type(exc).__name__) from exc
        if not ready:
            self.close()
            raise MCPError("MCP_TIMEOUT", f"no response within {timeout} seconds")
        line = stream.readline(self.max_response_bytes + 1)
        if line == "":
            self.close()
            raise MCPError("MCP_CONNECTION_CLOSED", "server closed stdout")
        if len(line.encode("utf-8", "replace")) > self.max_response_bytes:
            self.close()
            raise MCPError("MCP_RESPONSE_TOO_LARGE", f"response exceeds {self.max_response_bytes} bytes")
        return line

    def _request(self, method: str, params: dict | None = None, *, timeout: float | None = None) -> dict:
        self.start()
        self._next_id += 1
        request_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._send(payload)
        deadline = time.monotonic() + (self.timeout if timeout is None else timeout)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self.close()
                raise MCPError("MCP_TIMEOUT", f"no response within {self.timeout} seconds")
            line = self._readline(remaining).strip()
            if not line:
                continue
            try:
                response = json.loads(line)
            except ValueError as exc:
                self.close()
                raise MCPError("MCP_PROTOCOL_ERROR", "stdout line is not JSON") from exc
            if not isinstance(response, dict):
                self.close()
                raise MCPError("MCP_PROTOCOL_ERROR", "response is not an object")
            if response.get("id") != request_id:
                # Ignore server notifications and stale ids.
                if "id" not in response:
                    continue
                continue
            if "error" in response:
                error = response.get("error") or {}
                code = error.get("code", -32603) if isinstance(error, dict) else -32603
                message = error.get("message", "") if isinstance(error, dict) else ""
                data = error.get("data") if isinstance(error, dict) else None
                stable = None
                if isinstance(data, dict) and isinstance(data.get("code"), str):
                    stable = data["code"]
                raise MCPError(stable or f"MCP_RPC_ERROR_{code}", str(message)[:300], rpc_code=int(code) if isinstance(code, int) else -32603)
            result = response.get("result")
            if not isinstance(result, dict):
                raise MCPError("MCP_PROTOCOL_ERROR", "result must be an object")
            return result

    # -- API -----------------------------------------------------------------

    def initialize(self) -> dict:
        result = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "aegis", "version": __version__},
            },
        )
        self._server_info = dict(result.get("serverInfo") or {})
        try:
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except MCPError:
            pass
        return result

    def list_tools(self) -> list[dict]:
        result = self._request("tools/list", {})
        tools = result.get("tools", [])
        if not isinstance(tools, list):
            raise MCPError("MCP_PROTOCOL_ERROR", "tools must be a list")
        return [item for item in tools if isinstance(item, dict)]

    def call_tool(self, name: str, arguments: dict | None = None) -> dict:
        if not isinstance(name, str) or not name:
            raise MCPError("MCP_INVALID_TOOL_NAME", "tool name must be a non-empty string")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise MCPError("MCP_INVALID_ARGUMENTS", "arguments must be an object")
        return self._request("tools/call", {"name": name, "arguments": arguments})


class MCPToolAdapter:
    """Wrap allowlisted external MCP tools as high-risk (R2/R3) AEGIS tools."""

    def __init__(
        self,
        client: MCPClient,
        allowed_tools: Iterable[str] = (),
        *,
        risk_tier: str = "R3",
        server_label: str | None = None,
        version: str = "1.0",
    ) -> None:
        if risk_tier not in ("R2", "R3"):
            raise MCPError("MCP_RISK_TOO_LOW", "external MCP tools must be R2 or R3")
        allowed = [str(name) for name in allowed_tools if isinstance(name, str) and name.strip()]
        if not allowed:
            raise MCPError("MCP_EMPTY_ALLOWLIST", "at least one external tool must be allowlisted")
        self.client = client
        self.allowed_tools = list(dict.fromkeys(allowed))
        self.risk_tier = risk_tier
        self.server_label = server_label or "external-mcp"
        self.version = version
        self.permissions = ["mcp.external"]

    def manifests(self) -> list[ToolManifest]:
        try:
            remote_tools = self.client.list_tools()
        except MCPError:
            remote_tools = []
        by_name = {str(item.get("name")): item for item in remote_tools if isinstance(item.get("name"), str)}
        result: list[ToolManifest] = []
        for name in self.allowed_tools:
            remote = by_name.get(name, {})
            schema = remote.get("inputSchema")
            if not isinstance(schema, dict):
                schema = {"type": "object", "additionalProperties": False}
            try:
                if len(json.dumps(schema, default=str)) > MAX_SCHEMA_BYTES:
                    schema = {"type": "object", "additionalProperties": False}
            except (TypeError, ValueError):
                schema = {"type": "object", "additionalProperties": False}
            safe_schema = redact_structure(schema)
            result.append(
                ToolManifest(
                    name=name,
                    version=self.version,
                    description=redact_text(f"External MCP tool {name} via {self.server_label}")[0][:200],
                    risk_tier=self.risk_tier,
                    permissions=list(self.permissions),
                    input_schema=safe_schema if isinstance(safe_schema, dict) else {"type": "object"},
                    resource_ceiling={"timeout_seconds": self.client.timeout, "max_response_bytes": self.client.max_response_bytes},
                )
            )
        return result

    def call(self, name: str, parameters: dict | None = None) -> dict:
        if name not in self.allowed_tools:
            raise MCPError("MCP_TOOL_NOT_ALLOWED", str(name)[:80])
        if parameters is None:
            parameters = {}
        if not isinstance(parameters, dict):
            raise MCPError("MCP_INVALID_ARGUMENTS", "parameters must be an object")
        result = self.client.call_tool(name, parameters)
        safe = redact_structure(result)
        content = safe.get("content") if isinstance(safe, dict) else None
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str) and len(item["text"]) > MAX_TOOL_RESULT_TEXT:
                    item["text"] = item["text"][:MAX_TOOL_RESULT_TEXT] + "...[truncated]"
        return {
            "tool": name,
            "risk_tier": self.risk_tier,
            "is_error": bool(safe.get("isError", False)) if isinstance(safe, dict) else False,
            "result": safe,
        }


__all__ = [
    "MCPClient",
    "MCPError",
    "MCPServer",
    "MCPToolAdapter",
    "PROTOCOL_VERSION",
]
