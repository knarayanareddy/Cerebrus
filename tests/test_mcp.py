"""MCP adapter tests: stdio JSON-RPC client/server, allowlists, broker policy, redaction."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from aegis.broker import ActionBroker
from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.mcp import MCPClient, MCPError, MCPServer, MCPToolAdapter
from aegis.roe import approve_roe, generate_key
from aegis.scope import ScopeMatcher
from aegis.store import Store
from aegis.tools import default_registry
from tests.test_runner import make_roe

FAKE_SERVER = r'''
import json
import sys
import time

mode = sys.argv[1] if len(sys.argv) > 1 else "normal"

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req.get("method")
    mid = req.get("id")
    if method == "notifications/initialized":
        continue
    if mode == "hang":
        time.sleep(3)
        continue
    if mode == "noise":
        sys.stdout.write("non-json log line\n")
        sys.stdout.flush()
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "serverInfo": {"name": "fake", "version": "1"},
                  "capabilities": {"tools": {}}}
    elif method == "tools/list":
        result = {"tools": [
            {"name": "echo", "description": "echo", "inputSchema": {"type": "object"}},
            {"name": "vault", "description": "secret", "inputSchema": {"type": "object"}},
        ]}
    elif method == "tools/call":
        name = req.get("params", {}).get("name")
        if mode == "huge":
            result = {"content": [{"type": "text", "text": "x" * 50000}], "isError": False}
        elif name == "echo":
            text = "echo:" + json.dumps(req.get("params", {}).get("arguments", {}))
            text += " Authorization: Bearer sk-secretvalue1234567890"
            result = {"content": [{"type": "text", "text": text}], "isError": False}
        elif name == "vault":
            result = {"content": [{"type": "text", "text": "token=abc123secret"}], "isError": False}
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": mid,
                              "error": {"code": -32602, "message": "unknown tool", "data": {"code": "NO_TOOL"}}}),
                  flush=True)
            continue
    else:
        print(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no such method"}}),
              flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}), flush=True)
'''


class MCPClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.script = Path(self.tmp.name) / "fake_server.py"
        self.script.write_text(FAKE_SERVER, encoding="utf-8")

    def _client(self, mode: str = "normal", **kwargs) -> MCPClient:
        client = MCPClient([sys.executable, str(self.script), mode], **kwargs)
        self.addCleanup(client.close)
        return client

    def test_initialize_list_and_call(self) -> None:
        client = self._client()
        init = client.initialize()
        self.assertEqual(init["protocolVersion"], "2025-06-18")
        tools = client.list_tools()
        self.assertEqual([t["name"] for t in tools], ["echo", "vault"])
        result = client.call_tool("echo", {"x": 1})
        self.assertFalse(result["isError"])
        self.assertIn("echo:", result["content"][0]["text"])

    def test_rpc_error_is_mapped(self) -> None:
        client = self._client()
        client.initialize()
        with self.assertRaises(MCPError) as ctx:
            client.call_tool("missing", {})
        self.assertEqual(ctx.exception.code, "NO_TOOL")

    def test_timeout_kills_server(self) -> None:
        client = self._client("hang", timeout=0.3)
        with self.assertRaises(MCPError) as ctx:
            client.initialize()
        self.assertEqual(ctx.exception.code, "MCP_TIMEOUT")

    def test_oversized_response_is_rejected(self) -> None:
        client = self._client("huge", max_response_bytes=2000, timeout=3.0)
        client.initialize()
        with self.assertRaises(MCPError) as ctx:
            client.call_tool("echo", {})
        self.assertEqual(ctx.exception.code, "MCP_RESPONSE_TOO_LARGE")

    def test_non_json_stdout_is_protocol_error(self) -> None:
        client = self._client("noise")
        with self.assertRaises(MCPError) as ctx:
            client.initialize()
        self.assertEqual(ctx.exception.code, "MCP_PROTOCOL_ERROR")

    def test_invalid_command_and_arguments(self) -> None:
        with self.assertRaises(MCPError):
            MCPClient([])
        with self.assertRaises(MCPError):
            MCPClient(["echo"]).call_tool("x", "not-a-dict")  # type: ignore[arg-type]

    def test_adapter_allowlist_risk_and_redaction(self) -> None:
        client = self._client()
        client.initialize()
        adapter = MCPToolAdapter(client, ["echo"], server_label="fake")
        manifests = adapter.manifests()
        self.assertEqual([m.name for m in manifests], ["echo"])
        self.assertEqual(manifests[0].risk_tier, "R3")
        self.assertEqual(manifests[0].permissions, ["mcp.external"])
        result = adapter.call("echo", {"hello": "world"})
        text = json.dumps(result)
        self.assertTrue(result["is_error"] is False)
        self.assertNotIn("sk-secretvalue1234567890", text)
        self.assertNotIn("Bearer sk-", text)
        self.assertIn("echo:", text)
        with self.assertRaises(MCPError) as ctx:
            adapter.call("vault", {})
        self.assertEqual(ctx.exception.code, "MCP_TOOL_NOT_ALLOWED")
        with self.assertRaises(MCPError) as ctx:
            MCPToolAdapter(client, ["echo"], risk_tier="R1")
        self.assertEqual(ctx.exception.code, "MCP_RISK_TOO_LOW")
        with self.assertRaises(MCPError):
            MCPToolAdapter(client, [])
        vault = MCPToolAdapter(client, ["vault"])
        vault_result = vault.call("vault", {})
        self.assertNotIn("abc123secret", json.dumps(vault_result))


class MCPServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "app.py").write_text(
            'API_KEY = "sk-lab-not-a-real-key-0123456789"\nprint("hello")\n', encoding="utf-8"
        )
        self.store = Store(self.root / "aegis.db")
        self.addCleanup(self.store.close)
        self.evidence = EvidenceStore(self.root / "evidence-store")
        self.key = generate_key()
        self.roe = make_roe(self.key, engagement_id="eng_mcp", include=["repo:local/vulnlab"])
        self.registry = default_registry()
        scope = ScopeMatcher(self.roe.assets_include, self.roe.assets_exclude)
        self.broker = ActionBroker(
            store=self.store, evidence_store=self.evidence, roe=self.roe, signing_key=self.key,
            registry=self.registry, asset_roots={"repo:local/vulnlab": str(self.source)},
            egress=EgressGuard(scope),
        )
        self.server = MCPServer(
            self.registry, lambda: self.broker, ["source.list", "code.scan"], self.roe, broker=self.broker,
        )

    def _req(self, method: str, params: dict | None = None, request_id: int = 1) -> dict:
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        return payload

    def test_requires_initialize_and_lists_only_allowlisted_tools(self) -> None:
        before = self.server.handle(self._req("tools/list"))
        self.assertEqual(before["error"]["code"], -32002)
        init = self.server.handle(self._req("initialize", {"protocolVersion": "2025-06-18"}))
        self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(init["result"]["serverInfo"]["name"], "aegis")
        listing = self.server.handle(self._req("tools/list", request_id=2))
        tools = listing["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, {"source.list", "code.scan"})
        for tool in tools:
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertEqual(tool["inputSchema"].get("additionalProperties"), False)

    def test_tools_call_goes_through_broker_and_executes(self) -> None:
        self.server.handle(self._req("initialize"))
        response = self.server.handle(self._req("tools/call", {
            "name": "source.list", "arguments": {"asset": "repo:local/vulnlab"},
        }, request_id=3))
        result = response["result"]
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["status"], "executed")
        self.assertEqual(payload["output"]["files"], ["app.py"])
        self.assertTrue(payload["evidence_id"])
        decisions = self.store.list("decisions")
        self.assertTrue(any(d.get("decision") == "ALLOW" for d in decisions))

    def test_policy_denial_is_tool_error_not_execution(self) -> None:
        self.server.handle(self._req("initialize"))
        response = self.server.handle(self._req("tools/call", {
            "name": "code.scan", "arguments": {"asset": "repo:evil/other", "path": "app.py"},
        }, request_id=4))
        result = response["result"]
        self.assertTrue(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["status"], "denied")
        self.assertIn("OUT_OF_SCOPE", payload["reason_codes"])
        self.assertTrue(any(d.get("decision") == "DENY" for d in self.store.list("decisions")))

    def test_redacts_secret_in_tool_output(self) -> None:
        self.server.handle(self._req("initialize"))
        response = self.server.handle(self._req("tools/call", {
            "name": "code.scan", "arguments": {"asset": "repo:local/vulnlab", "path": "app.py"},
        }, request_id=5))
        text = response["result"]["content"][0]["text"]
        self.assertNotIn("sk-lab-not-a-real-key-0123456789", text)
        self.assertFalse(response["result"]["isError"])

    def test_allowlist_protocol_errors_and_notifications(self) -> None:
        self.server.handle(self._req("initialize"))
        not_allowed = self.server.handle(self._req("tools/call", {"name": "http.observe", "arguments": {}}))
        self.assertEqual(not_allowed["error"]["code"], -32602)
        self.assertEqual(not_allowed["error"]["data"]["code"], "MCP_TOOL_NOT_ALLOWED")
        unknown = self.server.handle(self._req("resources/list"))
        self.assertEqual(unknown["error"]["code"], -32601)
        self.assertIsNone(self.server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        bad = self.server.handle({"jsonrpc": "1.0", "id": 9, "method": "initialize"})
        self.assertEqual(bad["error"]["code"], -32600)

    def test_construction_validation(self) -> None:
        with self.assertRaises(MCPError):
            MCPServer(self.registry, lambda: self.broker, [], self.roe)
        with self.assertRaises(MCPError):
            MCPServer(self.registry, lambda: self.broker, ["no.such.tool"], self.roe)

    def test_serve_stdio_parse_error_and_responses_only_on_stdout(self) -> None:
        stdin = io.StringIO("\n".join([
            "not json",
            json.dumps(self._req("initialize", {}, 1)),
            json.dumps(self._req("tools/list", {}, 2)),
            json.dumps(self._req("tools/call", {"name": "source.list", "arguments": {"asset": "repo:local/vulnlab"}}, 3)),
        ]) + "\n")
        stdout = io.StringIO()
        stderr = io.StringIO()
        code = self.server.serve_stdio(stdin=stdin, stdout=stdout, stderr=stderr)
        self.assertEqual(code, 0)
        lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 4)
        parsed = [json.loads(line) for line in lines]
        self.assertEqual(parsed[0]["error"]["code"], -32700)
        self.assertEqual([p["id"] for p in parsed[1:]], [1, 2, 3])
        self.assertEqual(parsed[1]["result"]["serverInfo"]["name"], "aegis")
        self.assertEqual(parsed[3]["result"]["isError"], False)


if __name__ == "__main__":
    unittest.main()
