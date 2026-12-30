"""Asset and exploration graph projection with optional Neo4j sync.

``GraphRepository`` builds a deterministic, redacted graph view from the
existing document store.  ``Neo4jSync`` pushes parameterized Cypher statements
to a Neo4j HTTP transactional endpoint.  It is disabled unless explicitly
constructed.  The HTTP adapter is tested against a loopback fake, not a live
Neo4j server.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import socket
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from aegis.models import new_id, utc_now
from aegis.redaction import redact_structure, redact_text

MAX_LABEL_CHARS = 160
MAX_TRACE_LIMIT = 1000
MAX_BATCH_STATEMENTS = 200
_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


class GraphError(Exception):
    """Graph error with a stable code and a safe message."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = str(code)
        self.message = str(message) if message else self.code
        super().__init__(f"{self.code}: {self.message}")


def _safe_label(value: Any, *, max_len: int = MAX_LABEL_CHARS) -> str:
    text = "" if value is None else str(value)
    redacted, _ = redact_text(text)
    redacted = " ".join(redacted.split())
    if len(redacted) > max_len:
        redacted = redacted[:max_len] + "..."
    return redacted


def _safe_attr(value: Any, *, max_len: int = 120) -> Any:
    redacted = redact_structure(value)
    if isinstance(redacted, str):
        return redacted[:max_len]
    if isinstance(redacted, (int, float, bool)) or redacted is None:
        return redacted
    text = json.dumps(redacted, ensure_ascii=False, sort_keys=True, default=str)
    return text[:max_len]


class AnchorStore:
    """Durable exploration anchors attached to assets and evidence."""

    def __init__(self, store: Any) -> None:
        self.store = store

    def add(self, *, tenant_id: str, engagement_id: str, asset: str, anchor: str,
            kind: str = "asset", evidence_refs: list[str] | None = None,
            actor: str = "system") -> dict:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise GraphError("TENANT_REQUIRED", "tenant_id is required")
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            raise GraphError("ENGAGEMENT_REQUIRED", "engagement_id is required")
        if not isinstance(asset, str) or not asset.strip():
            raise GraphError("ASSET_REQUIRED", "asset is required")
        if not isinstance(anchor, str) or not anchor.strip():
            raise GraphError("ANCHOR_REQUIRED", "anchor is required")
        if evidence_refs is None:
            refs: list[str] = []
        elif isinstance(evidence_refs, list) and all(isinstance(r, str) for r in evidence_refs):
            refs = list(evidence_refs)
        else:
            raise GraphError("INVALID_EVIDENCE_REFS", "evidence_refs must be a list of strings")
        # Anchors must cite evidence that exists in the same tenant/engagement.
        for ref in refs:
            if not isinstance(ref, str) or not ref.strip():
                raise GraphError("INVALID_EVIDENCE_REFS", "evidence refs must be non-empty strings")
            doc = self.store.get("evidence", ref) if hasattr(self.store, "get") else None
            if not isinstance(doc, dict):
                raise GraphError("EVIDENCE_NOT_FOUND", f"evidence does not exist in store: {ref}")
            if doc.get("tenant_id") != tenant_id or doc.get("engagement_id") != engagement_id:
                raise GraphError("EVIDENCE_SCOPE_MISMATCH", f"evidence belongs to another scope: {ref}")
        anchor_safe, _ = redact_text(anchor.strip())
        anchor_safe = anchor_safe[:MAX_LABEL_CHARS]
        doc = {
            "anchor_id": new_id("anc"),
            "tenant_id": tenant_id,
            "engagement_id": engagement_id,
            "asset": asset.strip()[:200],
            "anchor": anchor_safe,
            "kind": str(kind or "asset")[:64],
            "evidence_refs": refs[:50],
            "created_by": str(actor)[:120],
            "created_at": utc_now(),
        }
        self.store.put("anchors", doc["anchor_id"], doc, tenant_id=tenant_id,
                       engagement_id=engagement_id)
        return doc

    def list(self, *, tenant_id: str, engagement_id: str) -> list[dict]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise GraphError("TENANT_REQUIRED", "tenant_id is required")
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            raise GraphError("ENGAGEMENT_REQUIRED", "engagement_id is required")
        docs = self.store.list("anchors", tenant_id=tenant_id, engagement_id=engagement_id)
        return sorted(
            (doc for doc in docs if isinstance(doc, dict)
             and doc.get("tenant_id") == tenant_id
             and doc.get("engagement_id") == engagement_id),
            key=lambda d: str(d.get("anchor_id", "")),
        )


class GraphRepository:
    """Build a read-only graph for one engagement from store documents."""

    def __init__(self, store: Any) -> None:
        self.store = store

    def _list(self, collection: str, engagement_id: str, tenant_id: str | None) -> list[dict]:
        try:
            docs = self.store.list(collection, engagement_id=engagement_id, tenant_id=tenant_id)
        except TypeError:
            docs = self.store.list(collection, engagement_id=engagement_id)
        return [doc for doc in docs if isinstance(doc, dict)
                and (tenant_id is None or doc.get("tenant_id", tenant_id) == tenant_id)]

    def build(self, engagement_id: str, tenant_id: str | None = None) -> dict:
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            raise GraphError("ENGAGEMENT_REQUIRED", "engagement_id is required")
        nodes: dict[str, dict] = {}
        edges: set[tuple[str, str, str]] = set()

        def add_node(node_id: str, node_type: str, label: str, attributes: dict | None = None) -> None:
            if node_id not in nodes:
                nodes[node_id] = {
                    "id": node_id,
                    "type": node_type,
                    "label": _safe_label(label or node_id),
                    "attributes": {key: _safe_attr(value) for key, value in (attributes or {}).items()},
                }

        def add_edge(source: str, target: str, edge_type: str) -> None:
            edges.add((source, target, edge_type))

        engagement_doc = None
        try:
            engagement_doc = self.store.get("engagements", engagement_id)
        except Exception:
            engagement_doc = None
        # Default to the engagement's own tenant so a graph query without an
        # explicit tenant never mixes in another tenant's documents.
        effective_tenant = tenant_id
        if effective_tenant is None:
            if isinstance(engagement_doc, dict) and engagement_doc.get("tenant_id"):
                effective_tenant = str(engagement_doc["tenant_id"])
            else:
                effective_tenant = "default"
        eng_label = engagement_id
        if isinstance(engagement_doc, dict) and engagement_doc.get("name"):
            eng_label = str(engagement_doc["name"])
        add_node(f"engagement:{engagement_id}", "engagement", eng_label,
                 {"engagement_id": engagement_id})

        assets = self._list("assets", engagement_id, effective_tenant)
        for asset in assets:
            identifier = asset.get("identifier")
            asset_id = asset.get("asset_id")
            if not isinstance(identifier, str) or not identifier:
                identifier = str(asset_id or "")
            if not identifier:
                continue
            node_id = f"asset:{identifier}"
            add_node(node_id, "asset", identifier,
                     {"identifier": identifier, "kind": asset.get("kind", "")})
            add_edge(f"engagement:{engagement_id}", node_id, "HAS_ASSET")

        runs = [doc for doc in self._list("runs", engagement_id, effective_tenant)
                if isinstance(doc.get("run_id"), str) and doc.get("run_id")]
        run_ids: set[str] = set()
        for run in runs:
            run_id = str(run["run_id"])
            if run_id in run_ids:
                continue
            run_ids.add(run_id)
            node_id = f"run:{run_id}"
            add_node(node_id, "run", run_id, {
                "run_id": run_id,
                "status": run.get("status", ""),
                "exit_code": run.get("exit_code"),
                "kind": run.get("kind", "scan"),
            })
            add_edge(f"engagement:{engagement_id}", node_id, "HAS_RUN")

        objectives = self._list("objectives", engagement_id, effective_tenant)
        for objective in objectives:
            objective_id = objective.get("objective_id")
            if not isinstance(objective_id, str) or not objective_id:
                continue
            node_id = f"objective:{objective_id}"
            add_node(node_id, "objective", objective.get("title") or objective_id, {
                "objective_id": objective_id,
                "role": objective.get("role", ""),
                "status": objective.get("status", ""),
                "run_id": objective.get("run_id", ""),
            })
            run_id = objective.get("run_id")
            source = f"run:{run_id}" if isinstance(run_id, str) and run_id in run_ids else f"engagement:{engagement_id}"
            add_edge(source, node_id, "HAS_OBJECTIVE")

        actions = self._list("actions", engagement_id, effective_tenant)
        for action in actions:
            action_id = action.get("id") or action.get("action_id")
            if not isinstance(action_id, str) or not action_id:
                continue
            node_id = f"action:{action_id}"
            add_node(node_id, "action", action.get("tool") or action_id, {
                "action_id": action_id,
                "tool": action.get("tool", ""),
                "outcome": action.get("outcome", ""),
                "actor": action.get("actor", ""),
                "intent_id": action.get("intent_id", ""),
            })
            objective_id = action.get("objective_id")
            if isinstance(objective_id, str) and f"objective:{objective_id}" in nodes:
                add_edge(f"objective:{objective_id}", node_id, "USED_ACTION")
            intent_id_ref = action.get("intent_id")
            if isinstance(intent_id_ref, str) and f"intent:{intent_id_ref}" in nodes:
                add_edge(f"intent:{intent_id_ref}", node_id, "EXECUTED_ACTION")

        goals = self._list("goals", engagement_id, effective_tenant)
        for goal in goals:
            goal_id = goal.get("goal_id")
            if not isinstance(goal_id, str) or not goal_id:
                continue
            node_id = f"goal:{goal_id}"
            add_node(node_id, "goal", goal.get("title") or goal_id, {
                "goal_id": goal_id, "status": goal.get("status", ""),
                "run_id": goal.get("run_id", ""),
            })
            add_edge(f"engagement:{engagement_id}", node_id, "HAS_GOAL")

        intents = self._list("intents", engagement_id, effective_tenant)
        for intent in intents:
            intent_id = intent.get("intent_id")
            if not isinstance(intent_id, str) or not intent_id:
                continue
            node_id = f"intent:{intent_id}"
            add_node(node_id, "intent", intent.get("kind") or intent.get("description") or intent_id, {
                "intent_id": intent_id, "kind": intent.get("kind", ""),
                "tool": intent.get("tool", ""), "status": intent.get("status", ""),
                "goal_id": intent.get("goal_id", ""),
                "worker": intent.get("lease_owner") or "",
            })
            goal_id = intent.get("goal_id")
            source = f"goal:{goal_id}" if isinstance(goal_id, str) and f"goal:{goal_id}" in nodes \
                else f"engagement:{engagement_id}"
            add_edge(source, node_id, "HAS_INTENT")
        for action in actions:
            action_id = action.get("id") or action.get("action_id")
            intent_ref = action.get("intent_id")
            if (isinstance(action_id, str) and isinstance(intent_ref, str)
                    and f"intent:{intent_ref}" in nodes and f"action:{action_id}" in nodes):
                add_edge(f"intent:{intent_ref}", f"action:{action_id}", "EXECUTED_ACTION")

        facts = self._list("facts", engagement_id, effective_tenant)
        for fact in facts:
            fact_id = fact.get("fact_id")
            if not isinstance(fact_id, str) or not fact_id:
                continue
            node_id = f"fact:{fact_id}"
            add_node(node_id, "fact", fact.get("statement") or fact.get("kind") or fact_id, {
                "fact_id": fact_id, "kind": fact.get("kind", ""),
                "asset": fact.get("asset", ""), "intent_id": fact.get("intent_id", ""),
                "action_id": fact.get("action_id", ""), "goal_id": fact.get("goal_id", ""),
                "worker": ((fact.get("provenance") or {}).get("worker")
                           or (fact.get("provenance") or {}).get("actor") or "")
                if isinstance(fact.get("provenance"), dict) else "",
                "evidence_count": len(fact.get("evidence_refs") or []),
            })
            intent_id = fact.get("intent_id")
            if isinstance(intent_id, str) and f"intent:{intent_id}" in nodes:
                add_edge(f"intent:{intent_id}", node_id, "PRODUCED_FACT")
            elif isinstance(fact.get("goal_id"), str) and f"goal:{fact.get('goal_id')}" in nodes:
                add_edge(f"goal:{fact.get('goal_id')}", node_id, "PRODUCED_FACT")
            else:
                add_edge(f"engagement:{engagement_id}", node_id, "HAS_FACT")
            action_id = fact.get("action_id")
            if isinstance(action_id, str) and f"action:{action_id}" in nodes:
                add_edge(node_id, f"action:{action_id}", "RECORDED_BY_ACTION")
            asset_identifier = fact.get("asset")
            if isinstance(asset_identifier, str) and f"asset:{asset_identifier}" in nodes:
                add_edge(node_id, f"asset:{asset_identifier}", "ABOUT_ASSET")

        anchors = self._list("anchors", engagement_id, effective_tenant)
        for anchor in anchors:
            anchor_id = anchor.get("anchor_id")
            if not isinstance(anchor_id, str) or not anchor_id:
                continue
            node_id = f"anchor:{anchor_id}"
            add_node(node_id, "anchor", anchor.get("anchor") or anchor_id, {
                "anchor_id": anchor_id, "asset": anchor.get("asset", ""),
                "kind": anchor.get("kind", ""),
                "evidence_count": len(anchor.get("evidence_refs") or []),
            })
            asset_id_ref = anchor.get("asset")
            source = f"asset:{asset_id_ref}" if isinstance(asset_id_ref, str) and f"asset:{asset_id_ref}" in nodes \
                else f"engagement:{engagement_id}"
            add_edge(source, node_id, "HAS_ANCHOR")

        findings = self._list("findings", engagement_id, effective_tenant)
        finding_ids: set[str] = set()
        for finding in findings:
            finding_id = finding.get("finding_id")
            if not isinstance(finding_id, str) or not finding_id:
                continue
            finding_ids.add(finding_id)
            node_id = f"finding:{finding_id}"
            add_node(node_id, "finding", finding.get("title") or finding_id, {
                "finding_id": finding_id,
                "severity": finding.get("severity", ""),
                "status": finding.get("status", ""),
                "proof_level": finding.get("proof_level", ""),
                "vulnerability_class": finding.get("vulnerability_class", ""),
                "asset": finding.get("asset", ""),
            })
            discovered_run = finding.get("discovered_run_id")
            if isinstance(discovered_run, str) and discovered_run in run_ids:
                add_edge(f"run:{discovered_run}", node_id, "RUN_DISCOVERED")
            validated_run = finding.get("validated_run_id")
            if isinstance(validated_run, str) and validated_run in run_ids:
                add_edge(node_id, f"run:{validated_run}", "VALIDATED_BY")
            retest_run = finding.get("retest_run_id")
            if isinstance(retest_run, str) and retest_run in run_ids:
                add_edge(node_id, f"run:{retest_run}", "RETESTED_BY")
            asset_identifier = finding.get("asset")
            if isinstance(asset_identifier, str) and f"asset:{asset_identifier}" in nodes:
                add_edge(node_id, f"asset:{asset_identifier}", "AFFECTS")

        remediations = self._list("remediations", engagement_id, effective_tenant)
        for remediation in remediations:
            remediation_id = remediation.get("remediation_id")
            if not isinstance(remediation_id, str) or not remediation_id:
                continue
            node_id = f"remediation:{remediation_id}"
            add_node(node_id, "remediation", remediation_id, {
                "remediation_id": remediation_id,
                "rule_id": remediation.get("rule_id", ""),
                "status": remediation.get("status", ""),
                "finding_id": remediation.get("finding_id", ""),
            })
            finding_id = remediation.get("finding_id")
            if isinstance(finding_id, str) and f"finding:{finding_id}" in nodes:
                add_edge(f"finding:{finding_id}", node_id, "REMEDIATED_BY")

        valid_edges = sorted(edge for edge in edges if edge[0] in nodes and edge[1] in nodes)
        sorted_nodes = [nodes[key] for key in sorted(nodes)]
        return {
            "engagement_id": engagement_id,
            "nodes": sorted_nodes,
            "edges": [
                {"source": source, "target": target, "type": edge_type}
                for source, target, edge_type in valid_edges
            ],
        }

    def export_cypher(self, engagement_id: str, tenant_id: str | None = None) -> dict:
        graph = self.build(engagement_id, tenant_id=tenant_id)
        return {"statements": _graph_to_statements(graph)}

    def search_trace(self, engagement_id: str, *, tenant_id: str | None = None,
                     worker: str | None = None, action_id: str | None = None,
                     intent_id: str | None = None, fact_id: str | None = None,
                     node_type: str | None = None, query: str | None = None,
                     limit: int = 200) -> list[dict]:
        """Search worker trace nodes (intents, facts, actions) deterministically.

        Results are redacted graph nodes with citations.  A tenant filter is always
        applied; facts/intents never grant scope or trust.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= MAX_TRACE_LIMIT):
            raise GraphError("INVALID_LIMIT", f"limit must be in 1..{MAX_TRACE_LIMIT}")
        for name, value in (("worker", worker), ("action_id", action_id),
                            ("intent_id", intent_id), ("fact_id", fact_id),
                            ("node_type", node_type), ("query", query)):
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise GraphError("INVALID_QUERY", f"{name} must be a non-empty string")
        graph = self.build(engagement_id, tenant_id=tenant_id)
        needle = query.lower() if query else None
        results: list[dict] = []
        for node in graph.get("nodes", []):
            if not isinstance(node, dict):
                continue
            node_type_value = node.get("type", "")
            node_id = str(node.get("id", ""))
            attrs = node.get("attributes") if isinstance(node.get("attributes"), dict) else {}
            if node_type not in (None, "intent", "fact", "action", "anchor"):
                continue
            if node_type is not None and node_type_value != node_type:
                continue
            if action_id is not None:
                if node_type_value not in ("action", "fact") or attrs.get("action_id") != action_id:
                    continue
            if intent_id is not None:
                if attrs.get("intent_id") != intent_id:
                    continue
            if fact_id is not None:
                if node_type_value != "fact" or attrs.get("fact_id") != fact_id:
                    continue
            if worker is not None:
                if node_type_value in ("intent", "fact"):
                    if attrs.get("worker") != worker:
                        continue
                elif node_type_value == "action":
                    if attrs.get("actor") != worker:
                        continue
                else:
                    continue
            if needle is not None:
                haystack = " ".join([node_id, str(node.get("label", "")),
                                    " ".join(f"{k}={v}" for k, v in attrs.items())]).lower()
                if needle not in haystack:
                    continue
            citation = ""
            if node_type_value == "fact":
                citation = str(attrs.get("fact_id", ""))
            elif node_type_value == "intent":
                citation = str(attrs.get("intent_id", ""))
            elif node_type_value == "action":
                citation = str(attrs.get("action_id", ""))
            elif node_type_value == "anchor":
                citation = str(attrs.get("anchor_id", ""))
            results.append({
                "node_id": node_id,
                "type": node_type_value,
                "label": node.get("label", ""),
                "attributes": attrs,
                "citations": [citation] if citation else [],
            })
            if len(results) >= limit:
                break
        return results


_NODE_STATEMENT = (
    "MERGE (n:Entity {aegis_id: $id}) "
    "SET n.type = $type, n.label = $label, n.engagement_id = $engagement_id"
)
_EDGE_STATEMENT = (
    "MATCH (a:Entity {aegis_id: $source}), (b:Entity {aegis_id: $target}) "
    "MERGE (a)-[r:REL {type: $type}]->(b) "
    "SET r.engagement_id = $engagement_id"
)


def _graph_to_statements(graph: dict) -> list[dict]:
    """Convert a graph dict into parameterized Cypher statements.  Data stays in parameters."""
    if not isinstance(graph, dict):
        raise GraphError("INVALID_GRAPH", "graph must be an object")
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise GraphError("INVALID_GRAPH", "graph nodes/edges must be lists")
    engagement_id = str(graph.get("engagement_id", ""))
    statements: list[dict] = []
    for node in sorted((n for n in nodes if isinstance(n, dict) and n.get("id")),
                       key=lambda item: str(item.get("id"))):
        statements.append({
            "statement": _NODE_STATEMENT,
            "parameters": {
                "id": str(node.get("id", "")),
                "type": str(node.get("type", "")),
                "label": str(node.get("label", "")),
                "engagement_id": engagement_id,
            },
        })
    for edge in sorted((e for e in edges if isinstance(e, dict)),
                       key=lambda item: (str(item.get("type", "")), str(item.get("source", "")),
                                         str(item.get("target", "")))):
        if not edge.get("source") or not edge.get("target") or not edge.get("type"):
            continue
        statements.append({
            "statement": _EDGE_STATEMENT,
            "parameters": {
                "source": str(edge["source"]),
                "target": str(edge["target"]),
                "type": str(edge["type"]),
                "engagement_id": engagement_id,
            },
        })
    return statements


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Neo4jSync:
    """Push graph statements to a Neo4j HTTP transactional endpoint."""

    def __init__(self, url: str, *, username: str | None = None, password: str | None = None,
                 database: str = "neo4j", timeout: float = 10.0,
                 opener: Callable[..., Any] | None = None) -> None:
        if not isinstance(url, str) or not url.strip():
            raise GraphError("INVALID_URL", "Neo4j URL is required")
        parsed = urlparse(url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise GraphError("INVALID_URL", "Neo4j URL must be http(s) with a host")
        if parsed.username is not None or parsed.password is not None:
            raise GraphError("INVALID_URL", "Neo4j URL must not contain credentials")
        if parsed.scheme != "https" and not _is_loopback_host(parsed.hostname):
            raise GraphError("GRAPH_TLS_REQUIRED", "https is required for non-loopback Neo4j hosts")
        if not isinstance(database, str) or not _DB_NAME_RE.match(database):
            raise GraphError("INVALID_DATABASE", "database name must match [A-Za-z0-9_]{1,64}")
        if (username is None) != (password is None):
            raise GraphError("AUTH_INCOMPLETE", "username and password must be given together")
        if username is not None and (not isinstance(username, str) or not username.strip()):
            raise GraphError("AUTH_INCOMPLETE", "username must be non-empty")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise GraphError("INVALID_TIMEOUT", "timeout must be a positive number")
        self.url = url.strip().rstrip("/")
        self.database = database
        self.timeout = float(timeout)
        self._opener = opener
        self._auth_header: str | None = None
        if username is not None and password is not None:
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            self._auth_header = f"Basic {token}"

    def __repr__(self) -> str:
        return f"Neo4jSync(url={self.url!r}, database={self.database!r})"

    def push(self, graph: dict) -> dict:
        statements = _graph_to_statements(graph)
        node_count = len(graph.get("nodes", [])) if isinstance(graph, dict) else 0
        edge_count = len(graph.get("edges", [])) if isinstance(graph, dict) else 0
        if not statements:
            return {"ok": True, "statements": 0, "nodes": 0, "edges": 0, "batches": 0, "errors": []}
        endpoint = f"{self.url}/db/{self.database}/tx/commit"
        batches = 0
        for start in range(0, len(statements), MAX_BATCH_STATEMENTS):
            batch = statements[start:start + MAX_BATCH_STATEMENTS]
            self._post(endpoint, {"statements": batch})
            batches += 1
        return {"ok": True, "statements": len(statements), "nodes": node_count,
                "edges": edge_count, "batches": batches, "errors": []}

    def _post(self, endpoint: str, payload: dict) -> dict:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._auth_header:
            headers["Authorization"] = self._auth_header
        try:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError):
            raise GraphError("INVALID_GRAPH", "graph statements are not serializable") from None
        request = Request(endpoint, data=data, method="POST")
        for key, value in headers.items():
            request.add_header(key, value)
        call = self._opener if self._opener is not None else urlopen
        try:
            response = call(request, timeout=self.timeout)
        except HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            raise GraphError("NEO4J_UNAVAILABLE", f"Neo4j returned HTTP {exc.code}") from None
        except (socket.timeout, TimeoutError):
            raise GraphError("NEO4J_TIMEOUT", "Neo4j request timed out") from None
        except URLError:
            raise GraphError("NEO4J_UNAVAILABLE", "Neo4j is unreachable") from None
        except GraphError:
            raise
        except Exception:
            raise GraphError("NEO4J_UNAVAILABLE", "Neo4j request failed") from None
        try:
            raw = response.read(2_000_001)
            status = getattr(response, "status", None)
            if status is None:
                getcode = getattr(response, "getcode", None)
                status = getcode() if callable(getcode) else 200
            if status and not (200 <= int(status) < 300):
                raise GraphError("NEO4J_UNAVAILABLE", f"Neo4j returned HTTP {int(status)}")
            try:
                body = json.loads((raw or b"{}").decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise GraphError("NEO4J_BAD_RESPONSE", "Neo4j returned invalid JSON") from None
            if not isinstance(body, dict):
                raise GraphError("NEO4J_BAD_RESPONSE", "Neo4j returned a non-object")
            errors = body.get("errors")
            if isinstance(errors, list) and errors:
                first_code = ""
                first = errors[0]
                if isinstance(first, dict):
                    candidate = first.get("code")
                    if isinstance(candidate, str):
                        first_code = re.sub(r"[^A-Za-z0-9_.]", "_", candidate)[:64]
                detail = f"Neo4j reported {len(errors)} error(s)"
                if first_code:
                    detail += f" ({first_code})"
                raise GraphError("NEO4J_ERROR", detail)
            return body
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


__all__ = [
    "AnchorStore",
    "GraphError",
    "GraphRepository",
    "Neo4jSync",
]
