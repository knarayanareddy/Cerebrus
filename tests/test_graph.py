"""Tests for the graph projection and optional Neo4j sync adapter (fake server)."""
from __future__ import annotations

import base64
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import URLError

from aegis.graph import GraphError, GraphRepository, Neo4jSync
from aegis.store import Store


def _build_store() -> Store:
    store = Store(":memory:")
    store.put("engagements", "eng_1", {"engagement_id": "eng_1", "name": "Lab Engagement",
                                       "tenant_id": "default"}, tenant_id="default",
              engagement_id="eng_1")
    store.put("assets", "ast_1", {"asset_id": "ast_1", "engagement_id": "eng_1",
                                 "tenant_id": "default", "kind": "repo",
                                 "identifier": "repo:local/lab"}, tenant_id="default",
              engagement_id="eng_1")
    for index, status in enumerate(("COMPLETED", "COMPLETED", "COMPLETED"), start=1):
        store.put("runs", f"run_{index}", {
            "run_id": f"run_{index}", "engagement_id": "eng_1", "tenant_id": "default",
            "status": status, "exit_code": 2, "roe_hash": "sha256:abc",
        }, tenant_id="default", engagement_id="eng_1")
    # Non-run documents in the runs collection must not become graph nodes.
    store.put("runs", "budget:eng_1", {"started_at": "2026-01-01T00:00:00Z", "total_requests": 3},
              tenant_id="default", engagement_id="eng_1")
    store.put("runs", "supervisor:run_1", {"turns_without_progress": 0}, tenant_id="default",
              engagement_id="eng_1")
    store.put("objectives", "obj_1", {
        "objective_id": "obj_1", "engagement_id": "eng_1", "tenant_id": "default",
        "run_id": "run_1", "title": "Recon and scan", "role": "recon", "status": "DONE",
    }, tenant_id="default", engagement_id="eng_1")
    store.put("actions", "act_1", {
        "id": "act_1", "engagement_id": "eng_1", "tenant_id": "default",
        "objective_id": "obj_1", "tool": "http.observe", "outcome": "executed",
        "actor": "agent:recon",
        "parameters": {"url": "http://user:pass@127.0.0.1:8080/"},
    }, tenant_id="default", engagement_id="eng_1")
    store.put("findings", "fnd_1", {
        "finding_id": "fnd_1", "engagement_id": "eng_1", "tenant_id": "default",
        "title": "Reflected XSS token=sk-graph-secret-123456789",
        "severity": "high", "status": "FIXED", "proof_level": "REPRODUCED",
        "vulnerability_class": "xss", "asset": "repo:local/lab",
        "discovered_run_id": "run_1", "validated_run_id": "run_2", "retest_run_id": "run_3",
    }, tenant_id="default", engagement_id="eng_1")
    store.put("findings", "fnd_other", {
        "finding_id": "fnd_other", "engagement_id": "eng_1", "tenant_id": "other-tenant",
        "title": "Other tenant finding", "severity": "low", "status": "VALIDATED",
        "proof_level": "REPRODUCED", "vulnerability_class": "headers",
        "asset": "repo:local/lab", "discovered_run_id": "run_1",
    }, tenant_id="other-tenant", engagement_id="eng_1")
    store.put("remediations", "rem_1", {
        "remediation_id": "rem_1", "finding_id": "fnd_1", "engagement_id": "eng_1",
        "tenant_id": "default", "rule_id": "AEGIS-XSS-001", "status": "PUBLISHED",
        "diff": "--- a/app.py\n+++ b/app.py\n",
    }, tenant_id="default", engagement_id="eng_1")
    return store


class GraphRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.store = _build_store()
        self.repo = GraphRepository(self.store)

    def tearDown(self):
        self.store.close()

    def test_build_nodes_edges_sorted_and_redacted(self):
        graph = self.repo.build("eng_1")
        node_ids = [n["id"] for n in graph["nodes"]]
        self.assertEqual(node_ids, sorted(node_ids))
        self.assertEqual(set(node_ids), {
            "engagement:eng_1", "asset:repo:local/lab", "run:run_1", "run:run_2",
            "run:run_3", "objective:obj_1", "action:act_1", "finding:fnd_1",
            "remediation:rem_1",
        })
        edge_set = {(e["source"], e["target"], e["type"]) for e in graph["edges"]}
        expected = {
            ("engagement:eng_1", "asset:repo:local/lab", "HAS_ASSET"),
            ("engagement:eng_1", "run:run_1", "HAS_RUN"),
            ("engagement:eng_1", "run:run_2", "HAS_RUN"),
            ("engagement:eng_1", "run:run_3", "HAS_RUN"),
            ("run:run_1", "objective:obj_1", "HAS_OBJECTIVE"),
            ("objective:obj_1", "action:act_1", "USED_ACTION"),
            ("run:run_1", "finding:fnd_1", "RUN_DISCOVERED"),
            ("finding:fnd_1", "run:run_2", "VALIDATED_BY"),
            ("finding:fnd_1", "run:run_3", "RETESTED_BY"),
            ("finding:fnd_1", "asset:repo:local/lab", "AFFECTS"),
            ("finding:fnd_1", "remediation:rem_1", "REMEDIATED_BY"),
        }
        self.assertEqual(edge_set, expected)
        self.assertEqual(
            [(e["source"], e["target"], e["type"]) for e in graph["edges"]],
            sorted(edge_set),
        )
        blob = json.dumps(graph)
        self.assertNotIn("sk-graph-secret-123456789", blob)
        self.assertNotIn("user:pass", blob)
        self.assertNotIn("parameters", blob)
        finding_node = next(n for n in graph["nodes"] if n["id"] == "finding:fnd_1")
        self.assertIn("[REDACTED]", finding_node["label"])
        self.assertEqual(finding_node["attributes"]["severity"], "high")
        # The other tenant's finding is excluded with a tenant filter.
        self.assertNotIn("finding:fnd_other", node_ids)
        other_graph = self.repo.build("eng_1", tenant_id="other-tenant")
        other_ids = [n["id"] for n in other_graph["nodes"]]
        self.assertIn("finding:fnd_other", other_ids)
        self.assertNotIn("finding:fnd_1", other_ids)

    def test_export_cypher_is_parameterized(self):
        self.store.put("engagements", "eng_1", {
            "engagement_id": "eng_1", "name": "x') DETACH DELETE n //",
            "tenant_id": "default",
        }, tenant_id="default", engagement_id="eng_1")
        exported = self.repo.export_cypher("eng_1")
        statements = exported["statements"]
        self.assertTrue(statements)
        statements_text = "\n".join(s["statement"] for s in statements)
        self.assertNotIn("DETACH DELETE", statements_text)
        self.assertNotIn("repo:local/lab", statements_text)
        self.assertIn("$id", statements_text)
        self.assertIn("$engagement_id", statements_text)
        labels = [s["parameters"].get("label") for s in statements
                  if "label" in s.get("parameters", {})]
        self.assertIn("x') DETACH DELETE n //", labels)
        for statement in statements:
            self.assertIn("statement", statement)
            self.assertIn("parameters", statement)
            self.assertIsInstance(statement["parameters"], dict)
        # Rebuilding produces deterministic output.
        self.assertEqual(statements, self.repo.export_cypher("eng_1")["statements"])

    def test_empty_engagement_and_invalid_input(self):
        graph = self.repo.build("eng_missing")
        self.assertEqual([n["id"] for n in graph["nodes"]], ["engagement:eng_missing"])
        self.assertEqual(graph["edges"], [])
        with self.assertRaises(GraphError):
            self.repo.build("")
        with self.assertRaises(GraphError):
            self.repo.export_cypher("")


class _Neo4jHandler(BaseHTTPRequestHandler):
    recorder: dict = {}

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = None
        self.recorder.setdefault("requests", []).append({
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        })
        if self.path == "/db/fail/tx/commit":
            payload = b'{"errors": "internal"}'
            self.send_response(500)
        elif self.path == "/db/bad/tx/commit":
            payload = json.dumps({"results": [], "errors": [
                {"code": "Neo.ClientError.Security.Unauthorized",
                 "message": "password s3cret-pw rejected"}]}).encode("utf-8")
            self.send_response(200)
        elif self.path == "/db/raw/tx/commit":
            payload = b"not json"
            self.send_response(200)
        else:
            payload = json.dumps({"results": [], "errors": []}).encode("utf-8")
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body
        self.closed = False

    def read(self, size=-1):
        return self._body if size < 0 else self._body[:size]

    def close(self):
        self.closed = True


class Neo4jSyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Neo4jHandler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        _Neo4jHandler.recorder = {}

    def test_push_to_fake_loopback_neo4j(self):
        store = _build_store()
        repo = GraphRepository(store)
        graph = repo.build("eng_1")
        expected = repo.export_cypher("eng_1")["statements"]
        sync = Neo4jSync(self.base, username="neo4j", password="s3cret-pw")
        result = sync.push(graph)
        self.assertTrue(result["ok"])
        self.assertEqual(result["statements"], len(expected))
        self.assertEqual(result["nodes"], len(graph["nodes"]))
        self.assertEqual(result["edges"], len(graph["edges"]))
        request = _Neo4jHandler.recorder["requests"][-1]
        self.assertEqual(request["path"], "/db/neo4j/tx/commit")
        expected_auth = "Basic " + base64.b64encode(b"neo4j:s3cret-pw").decode("ascii")
        self.assertEqual(request["headers"]["authorization"], expected_auth)
        self.assertEqual(request["body"]["statements"], expected)
        store.close()

    def test_push_without_auth_and_batching(self):
        sync = Neo4jSync(self.base)
        graph = {"engagement_id": "eng_x",
                 "nodes": [{"id": f"n:{i}", "type": "asset", "label": f"n{i}"} for i in range(250)],
                 "edges": []}
        result = sync.push(graph)
        self.assertEqual(result["batches"], 2)
        requests = _Neo4jHandler.recorder["requests"]
        self.assertEqual(len(requests), 2)
        self.assertNotIn("authorization", requests[0]["headers"])
        self.assertEqual(len(requests[0]["body"]["statements"]), 200)
        self.assertEqual(len(requests[1]["body"]["statements"]), 50)

    def test_errors_are_sanitized(self):
        graph = {"engagement_id": "eng_x", "nodes": [], "edges": []}
        with self.assertRaises(GraphError) as ctx:
            Neo4jSync("ftp://127.0.0.1:7474", username="neo4j", password="s3cret-pw")
        self.assertEqual(ctx.exception.code, "INVALID_URL")
        sync = Neo4jSync(self.base, username="neo4j", password="s3cret-pw", database="fail")
        with self.assertRaises(GraphError) as ctx:
            sync.push({"engagement_id": "e", "nodes": [{"id": "n", "type": "a", "label": "b"}], "edges": []})
        self.assertEqual(ctx.exception.code, "NEO4J_UNAVAILABLE")
        self.assertNotIn("s3cret-pw", str(ctx.exception))
        sync = Neo4jSync(self.base, username="neo4j", password="s3cret-pw", database="bad")
        with self.assertRaises(GraphError) as ctx:
            sync.push({"engagement_id": "e", "nodes": [{"id": "n", "type": "a", "label": "b"}], "edges": []})
        self.assertEqual(ctx.exception.code, "NEO4J_ERROR")
        self.assertNotIn("s3cret-pw", str(ctx.exception))
        sync = Neo4jSync(self.base, database="raw")
        with self.assertRaises(GraphError) as ctx:
            sync.push({"engagement_id": "e", "nodes": [{"id": "n", "type": "a", "label": "b"}], "edges": []})
        self.assertEqual(ctx.exception.code, "NEO4J_BAD_RESPONSE")

    def test_unreachable_and_injectable_opener(self):
        def failing_opener(request, timeout=10.0):
            raise URLError("connection refused")

        sync = Neo4jSync(self.base, username="neo4j", password="s3cret-pw", opener=failing_opener)
        with self.assertRaises(GraphError) as ctx:
            sync.push({"engagement_id": "e", "nodes": [{"id": "n", "type": "a", "label": "b"}],
                       "edges": []})
        self.assertEqual(ctx.exception.code, "NEO4J_UNAVAILABLE")
        self.assertNotIn("s3cret-pw", str(ctx.exception))
        self.assertNotIn("s3cret-pw", repr(sync))

        captured = {}

        def ok_opener(request, timeout=10.0):
            captured["url"] = request.full_url
            captured["auth"] = request.get_header("Authorization")
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return _FakeResponse(200, b'{"results": [], "errors": []}')

        sync = Neo4jSync("https://neo4j.example.test:7474", username="u", password="p",
                         database="mydb", timeout=3.0, opener=ok_opener)
        result = sync.push({"engagement_id": "e", "nodes": [{"id": "n", "type": "a", "label": "b"}],
                            "edges": []})
        self.assertTrue(result["ok"])
        self.assertEqual(captured["url"], "https://neo4j.example.test:7474/db/mydb/tx/commit")
        self.assertTrue(captured["auth"].startswith("Basic "))
        self.assertEqual(captured["body"]["statements"][0]["parameters"]["id"], "n")

    def test_configuration_validation(self):
        with self.assertRaises(GraphError) as ctx:
            Neo4jSync("http://neo4j.example.test:7474")
        self.assertEqual(ctx.exception.code, "GRAPH_TLS_REQUIRED")
        with self.assertRaises(GraphError) as ctx:
            Neo4jSync("neo4j://example.test")
        self.assertEqual(ctx.exception.code, "INVALID_URL")
        with self.assertRaises(GraphError) as ctx:
            Neo4jSync("http://user:pass@127.0.0.1:7474")
        self.assertEqual(ctx.exception.code, "INVALID_URL")
        with self.assertRaises(GraphError) as ctx:
            Neo4jSync("https://example.test", database="neo4j; DROP")
        self.assertEqual(ctx.exception.code, "INVALID_DATABASE")
        with self.assertRaises(GraphError) as ctx:
            Neo4jSync("https://example.test", username="neo4j")
        self.assertEqual(ctx.exception.code, "AUTH_INCOMPLETE")
        # https constructor is allowed and does not connect.
        self.assertEqual(Neo4jSync("https://example.test").database, "neo4j")


if __name__ == "__main__":
    unittest.main()
