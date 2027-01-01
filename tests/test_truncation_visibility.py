"""V2-05: scan caps and truncation must be visible and never look clean."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegis.agents import AgentContext, CodeAuditorAgent, ReconAgent
from aegis.broker import ActionBroker
from aegis.coverage import CoverageLedger, scan_accounting, truncation_reasons
from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.findings import FindingService
from aegis.models import EXIT_CLEAN, EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_POLICY, RoE
from aegis.remediation import source_tree_digest
from aegis.roe import approve_roe, generate_key
from aegis.runner import _source_digest, _source_digest_with_details, run_scan
from aegis.scope import ScopeMatcher
from aegis.store import Store, record_audit_gap
from aegis.supervisor import Supervisor
from aegis.tools import (
    MAX_SOURCE_LIST_ENTRIES,
    ToolContext,
    default_registry,
    list_source_tree,
)

SOURCE_ASSET = "repo:local/trunc"
TOOLS = ["source.list", "source.read", "code.scan"]


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _make_roe(key, engagement_id: str, tools: list[str] | None = None) -> RoE:
    now = datetime.now(timezone.utc)
    return approve_roe(
        RoE(
            engagement_id=engagement_id,
            tenant_id="default",
            assets_include=[SOURCE_ASSET],
            starts_at=_iso(now - timedelta(minutes=5)),
            ends_at=_iso(now + timedelta(hours=2)),
            maximum_risk="R0",
            allowed_tools=list(tools or TOOLS),
        ),
        key,
        "user_ops",
    )


class _Workdir(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        self.key = generate_key()

    def tool_context(self, roe: RoE) -> ToolContext:
        egress = EgressGuard(ScopeMatcher(roe.assets_include, roe.assets_exclude))
        return ToolContext(
            roe=roe,
            engagement_id=roe.engagement_id,
            asset_roots={SOURCE_ASSET: str(self.root)},
            evidence_store=EvidenceStore(self.base / "evidence"),
            egress=egress,
        )

    def agent_harness(self, roe: RoE):
        store = Store(":memory:")
        self.addCleanup(store.close)
        evidence = EvidenceStore(self.base / "agent-evidence")
        egress = EgressGuard(ScopeMatcher(roe.assets_include, roe.assets_exclude))
        broker = ActionBroker(
            store=store,
            evidence_store=evidence,
            roe=roe,
            signing_key=self.key,
            registry=default_registry(),
            asset_roots={SOURCE_ASSET: str(self.root)},
            egress=egress,
        )
        findings = FindingService(store, evidence)
        coverage = CoverageLedger(store)
        supervisor = Supervisor()
        return store, evidence, broker, findings, coverage, supervisor

    def agent_ctx(self, store, evidence, broker, findings, coverage, supervisor, role: str, *, max_files: int = 50) -> AgentContext:
        return AgentContext(
            broker=broker,
            findings=findings,
            coverage=coverage,
            store=store,
            evidence_store=evidence,
            supervisor=supervisor,
            engagement_id="eng_agent",
            tenant_id="default",
            objective_id=f"obj_{role}",
            intent_id=f"int_{role}",
            run_id="run_t1",
            actor=f"agent:{role}",
            source_asset=SOURCE_ASSET,
            max_files=max_files,
            environment_digest="sha256:" + "a" * 64,
        )


class SourceListCapTests(_Workdir):
    def test_source_list_cap_reports_counts_and_unscanned(self) -> None:
        for index in range(MAX_SOURCE_LIST_ENTRIES + 5):
            (self.root / f"f{index:03d}.py").write_text("x = 1\n")
        roe = _make_roe(self.key, "eng_list")
        out = default_registry().execute("source.list", self.tool_context(roe), {"asset": SOURCE_ASSET})
        self.assertTrue(out["truncated"])
        self.assertEqual(len(out["files"]), MAX_SOURCE_LIST_ENTRIES)
        self.assertEqual(out["unscanned"], 5)
        counts = out["counts"]
        self.assertEqual(counts["discovered"], MAX_SOURCE_LIST_ENTRIES + 5)
        self.assertEqual(counts["selected"], MAX_SOURCE_LIST_ENTRIES + 5)
        self.assertEqual(counts["scanned"], MAX_SOURCE_LIST_ENTRIES)
        self.assertEqual(counts["unscanned"], 5)
        self.assertEqual(counts["skipped"]["cap"], 5)

    def test_recon_records_source_list_truncation_and_size_cap(self) -> None:
        for index in range(MAX_SOURCE_LIST_ENTRIES + 5):
            (self.root / f"f{index:03d}.py").write_text("x = 1\n")
        (self.root / "big.bin").write_bytes(b"0" * 1_100_000)
        roe = _make_roe(self.key, "eng_agent")
        store, evidence, broker, findings, coverage, supervisor = self.agent_harness(roe)
        ctx = self.agent_ctx(store, evidence, broker, findings, coverage, supervisor, "recon")
        ReconAgent().run(ctx)
        docs = scan_accounting(store, "eng_agent", run_id="run_t1")
        self.assertEqual(len(docs), 1)
        entry = docs[0]["engines"]["source.list"]
        self.assertTrue(entry["incomplete"])
        self.assertTrue(entry["truncated"])
        # 5 capped from the list cap + 1 over-size file = all unscanned scope
        self.assertEqual(entry["unscanned"], 6)
        self.assertEqual(entry["skipped"]["too_large"], 1)
        reasons = " | ".join(entry["reasons"])
        self.assertIn("source.list cap", reasons)
        self.assertIn("over size cap", reasons)
        self.assertTrue(truncation_reasons(docs))
        self.assertEqual(coverage.summary("eng_agent")[SOURCE_ASSET]["source_review"], "attempted")


class AgentCapTests(_Workdir):
    def test_max_files_cap_blocks_coverage_and_records_accounting(self) -> None:
        (self.root / "a_vuln.py").write_text("def f(x):\n    return eval(x)\n")
        for index in range(11):
            (self.root / f"clean_{index:02d}.py").write_text("x = 1\n")
        roe = _make_roe(self.key, "eng_agent")
        store, evidence, broker, findings, coverage, supervisor = self.agent_harness(roe)
        recon_ctx = self.agent_ctx(store, evidence, broker, findings, coverage, supervisor, "recon")
        ReconAgent().run(recon_ctx)
        ctx = self.agent_ctx(store, evidence, broker, findings, coverage, supervisor, "code_auditor", max_files=5)
        result = CodeAuditorAgent().run(ctx)
        self.assertGreaterEqual(len(result["findings"]), 1)
        docs = scan_accounting(store, "eng_agent", run_id="run_t1")
        entry = docs[0]["engines"]["code.scan"]
        self.assertTrue(entry["incomplete"])
        self.assertTrue(entry["truncated"])
        self.assertEqual(entry["selected"], 5)
        self.assertEqual(entry["skipped"]["max_files_cap"], 7)
        self.assertEqual(entry["unscanned"], 7)
        self.assertTrue(any("max_files cap (5)" in reason for reason in entry["reasons"]))
        self.assertEqual(coverage.summary("eng_agent")[SOURCE_ASSET]["source_review"], "blocked")


class RunnerTruncationTests(_Workdir):
    def _run(self, engagement_id: str):
        roe = _make_roe(self.key, engagement_id)
        out = self.base / f"out-{engagement_id}"
        result = run_scan(
            roe=roe,
            signing_key=self.key,
            store_path=None,
            out_dir=str(out),
            source_asset=SOURCE_ASSET,
            source_root=str(self.root),
            fail_on="high",
        )
        manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
        findings_doc = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        sarif = json.loads((out / "findings.sarif").read_text(encoding="utf-8"))
        report = (out / "report.md").read_text(encoding="utf-8")
        return result, manifest, findings_doc, sarif, report

    def test_truncated_scan_never_returns_clean_exit_or_clean_report(self) -> None:
        for index in range(60):
            (self.root / f"clean_{index:03d}.py").write_text("x = 1\n")
        result, manifest, findings_doc, sarif, report = self._run("eng_clean_guard")
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        self.assertNotEqual(result.exit_code, EXIT_CLEAN)
        self.assertEqual(manifest["counts"]["confirmed"], 0)
        self.assertEqual(manifest["exit_code"], EXIT_INCOMPLETE)
        self.assertTrue(manifest["truncation_reasons"])
        self.assertTrue(any("truncated coverage" in reason for reason in manifest["incomplete_reasons"]))
        engines = {doc["asset"]: doc["engines"] for doc in manifest["coverage_accounting"]}
        self.assertIn("code.scan", engines[SOURCE_ASSET])
        self.assertTrue(engines[SOURCE_ASSET]["code.scan"]["incomplete"])
        self.assertEqual(engines[SOURCE_ASSET]["code.scan"]["skipped"]["max_files_cap"], 10)
        self.assertTrue(findings_doc["incomplete"])
        self.assertEqual(findings_doc["exit_code"], EXIT_INCOMPLETE)
        self.assertTrue(findings_doc["coverage_accounting"])
        run = sarif["runs"][0]
        self.assertTrue(run["properties"]["aegisIncomplete"])
        self.assertTrue(run["properties"]["aegisTruncatedEngines"])
        self.assertFalse(run["invocations"][0]["executionSuccessful"])
        self.assertEqual(run["invocations"][0]["exitCode"], EXIT_INCOMPLETE)
        self.assertIn("File and rule coverage accounting", report)
        self.assertIn("Truncation or cap reasons", report)
        self.assertIn("incomplete", report.lower())
        self.assertIn("must not be read as clean", report)

    def test_incomplete_takes_precedence_over_findings_exit_code(self) -> None:
        (self.root / "000_vuln.py").write_text("def f(x):\n    return eval(x)\n")
        for index in range(59):
            (self.root / f"clean_{index:03d}.py").write_text("x = 1\n")
        result, manifest, findings_doc, _sarif, _report = self._run("eng_precedence")
        self.assertGreaterEqual(len(findings_doc["findings"]), 1)
        self.assertNotEqual(result.exit_code, EXIT_FINDINGS)
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        self.assertEqual(manifest["exit_code"], EXIT_INCOMPLETE)
        self.assertTrue(findings_doc["findings"])
        self.assertTrue(findings_doc["incomplete"])

    def test_source_list_and_digest_caps_reach_manifest(self) -> None:
        for index in range(501):
            (self.root / f"clean_{index:03d}.py").write_text("x = 1\n")
        result, manifest, _findings_doc, _sarif, report = self._run("eng_501")
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        engines = manifest["coverage_accounting"][0]["engines"]
        self.assertIn("source.list", engines)
        self.assertIn("source_digest", engines)
        self.assertTrue(engines["source.list"]["incomplete"])
        self.assertEqual(engines["source.list"]["skipped"]["cap"], 301)
        self.assertTrue(engines["source_digest"]["incomplete"])
        self.assertEqual(engines["source_digest"]["hashed"], 500)
        self.assertEqual(engines["source_digest"]["skipped"]["max_files_cap"], 1)
        self.assertTrue(any("source_digest" in reason for reason in manifest["truncation_reasons"]))
        self.assertIn("source\\_digest", report)


class DigestCapTests(_Workdir):
    def test_source_digest_details_and_compatibility(self) -> None:
        for index in range(3):
            (self.root / f"f{index}.py").write_text(f"x = {index}\n")
        digest_plain = _source_digest(self.root, max_files=2)
        digest, details = _source_digest_with_details(self.root, max_files=2)
        self.assertEqual(digest, digest_plain)
        self.assertTrue(details["truncated"])
        self.assertEqual(details["hashed"], 2)
        self.assertEqual(details["skipped"]["max_files_cap"], 1)
        self.assertEqual(details["unscanned"], 1)
        full_digest, full_details = _source_digest_with_details(self.root)
        self.assertEqual(full_digest, source_tree_digest(self.root))
        self.assertFalse(full_details["truncated"])

    def test_remediation_source_tree_digest_reports_cap(self) -> None:
        for index in range(3):
            (self.root / f"f{index}.py").write_text(f"x = {index}\n")
        details: dict = {}
        digest = source_tree_digest(self.root, max_files=2, details=details)
        self.assertEqual(digest, _source_digest(self.root, max_files=2))
        self.assertTrue(details["truncated"])
        self.assertEqual(details["hashed"], 2)
        self.assertEqual(details["skipped"]["max_files_cap"], 1)


def _validate_schema(instance, schema: dict, path: str = "$") -> list[str]:
    """Small stdlib JSON-Schema subset validator for the manifest schema."""
    errors: list[str] = []
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} not in enum")
    expected = schema.get("type")
    if expected:
        kinds = expected if isinstance(expected, list) else [expected]
        type_map = {
            "object": dict,
            "array": list,
            "string": str,
            "integer": int,
            "number": (int, float),
            "boolean": bool,
            "null": type(None),
        }
        ok = False
        for kind in kinds:
            py_kind = type_map[kind]
            if isinstance(py_kind, tuple):
                ok = ok or isinstance(instance, py_kind)
            elif kind == "integer":
                ok = ok or (isinstance(instance, int) and not isinstance(instance, bool))
            else:
                ok = ok or isinstance(instance, py_kind)
        if not ok:
            errors.append(f"{path}: expected type {expected!r}, got {type(instance).__name__}")
            return errors
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        props = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        if additional is False:
            for key in instance:
                if key not in props:
                    errors.append(f"{path}: additional property {key!r} not in schema")
        for key, value in instance.items():
            if key in props:
                errors.extend(_validate_schema(value, props[key], f"{path}.{key}"))
            elif isinstance(additional, dict):
                errors.extend(_validate_schema(value, additional, f"{path}.{key}"))
    if isinstance(instance, list) and isinstance(schema.get("items"), dict):
        for index, item in enumerate(instance):
            errors.extend(_validate_schema(item, schema["items"], f"{path}[{index}]"))
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength")
        if "pattern" in schema:
            import re as _re
            if not _re.search(schema["pattern"], instance):
                errors.append(f"{path}: does not match pattern")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: below minimum")
    return errors


class CapBypassRegressionTests(_Workdir):
    """SEC-W1-01: depth, symlink and empty-candidate caps must not look clean."""

    def test_depth_pruned_file_marks_run_incomplete(self) -> None:
        current = self.root
        for index in range(13):
            current = current / f"d{index:02d}"
        current.mkdir(parents=True)
        (current / "hidden.py").write_text("def f(x):\n    return eval(x)\n")
        roe = _make_roe(self.key, "eng_depth")
        out = self.base / "out-depth"
        result = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=str(out),
            source_asset=SOURCE_ASSET, source_root=str(self.root), fail_on="high",
        )
        manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
        findings_doc = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        report = (out / "report.md").read_text(encoding="utf-8")
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        self.assertNotEqual(result.exit_code, EXIT_CLEAN)
        self.assertTrue(manifest["truncation_reasons"])
        self.assertTrue(any("depth" in reason for reason in manifest["truncation_reasons"]))
        engines = {doc["asset"]: doc["engines"] for doc in manifest["coverage_accounting"]}
        self.assertTrue(engines[SOURCE_ASSET]["source.list"]["incomplete"])
        self.assertEqual(engines[SOURCE_ASSET]["source.list"]["skipped"]["max_depth"], 1)
        self.assertTrue(findings_doc["incomplete"])
        self.assertIn("must not be read as clean", report)

    def test_symlinked_code_is_incomplete_and_reported(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret.py").write_text("def f(x):\n    return eval(x)\n")
        (self.root / "linkdir").symlink_to(outside, target_is_directory=True)
        (self.root / "link.py").symlink_to(outside / "secret.py")
        roe = _make_roe(self.key, "eng_symlink")
        out = self.base / "out-symlink"
        result = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=str(out),
            source_asset=SOURCE_ASSET, source_root=str(self.root), fail_on="high",
        )
        manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        self.assertNotEqual(result.exit_code, EXIT_CLEAN)
        engines = {doc["asset"]: doc["engines"] for doc in manifest["coverage_accounting"]}
        self.assertTrue(engines[SOURCE_ASSET]["source.list"]["incomplete"])
        self.assertEqual(engines[SOURCE_ASSET]["source.list"]["skipped"]["symlink"], 2)
        self.assertTrue(any("symlink" in reason for reason in manifest["truncation_reasons"]))
        report = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("symlink", report)
        self.assertIn("must not be read as clean", report)

    def test_empty_eligible_set_with_skipped_scope_is_not_clean(self) -> None:
        outside = self.base / "outside2"
        outside.mkdir()
        (outside / "secret.py").write_text("x = 1\n")
        (self.root / "linkdir").symlink_to(outside, target_is_directory=True)
        roe = _make_roe(self.key, "eng_empty_skip")
        out = self.base / "out-empty-skip"
        result = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=str(out),
            source_asset=SOURCE_ASSET, source_root=str(self.root), fail_on="high",
        )
        manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        self.assertNotEqual(result.exit_code, EXIT_CLEAN)
        self.assertTrue(manifest["truncation_reasons"])

    def test_walk_budget_stops_and_marks_incomplete(self) -> None:
        for index in range(10):
            (self.root / f"f{index}.py").write_text("x = 1\n")
        listing = list_source_tree(self.root, max_walk_entries=2)
        self.assertTrue(listing["walk_budget_hit"])
        self.assertTrue(listing["incomplete"])
        self.assertTrue(listing["counts"]["truncated"])
        self.assertGreaterEqual(listing["unscanned"], 1)
        self.assertEqual(listing["counts"]["skipped"]["walk_budget"], 1)
        digest, details = _source_digest_with_details(self.root, max_walk_entries=2)
        self.assertTrue(digest.startswith("sha256:"))
        self.assertTrue(details["walk_budget_hit"])
        self.assertTrue(details["truncated"])
        self.assertGreaterEqual(details["skipped"]["walk_budget"], 1)
        self.assertGreaterEqual(details["unscanned"], 1)


class ManifestSchemaTests(_Workdir):
    """ASS-W1-01: emitted manifests must validate against the published schema."""

    def _schema(self) -> dict:
        schema_path = Path(__file__).resolve().parent.parent / "schemas" / "run-manifest.schema.json"
        return json.loads(schema_path.read_text(encoding="utf-8"))

    def test_clean_and_truncated_manifests_validate(self) -> None:
        (self.root / "clean.py").write_text("x = 1\n")
        roe = _make_roe(self.key, "eng_schema_clean")
        clean_out = self.base / "out-schema-clean"
        clean = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=str(clean_out),
            source_asset=SOURCE_ASSET, source_root=str(self.root), fail_on="high",
        )
        clean_manifest = json.loads((clean_out / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(_validate_schema(clean_manifest, self._schema()), [])
        self.assertEqual(clean.exit_code, EXIT_CLEAN)
        for index in range(60):
            (self.root / f"clean_{index:03d}.py").write_text("x = 1\n")
        roe2 = _make_roe(self.key, "eng_schema_trunc")
        trunc_out = self.base / "out-schema-trunc"
        trunc = run_scan(
            roe=roe2, signing_key=self.key, store_path=None, out_dir=str(trunc_out),
            source_asset=SOURCE_ASSET, source_root=str(self.root), fail_on="high",
        )
        trunc_manifest = json.loads((trunc_out / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(_validate_schema(trunc_manifest, self._schema()), [])
        self.assertEqual(trunc.exit_code, EXIT_INCOMPLETE)
        self.assertTrue(trunc_manifest["truncation_reasons"])

    def test_audit_degraded_manifest_validates_and_exits_incomplete(self) -> None:
        (self.root / "clean.py").write_text("x = 1\n")
        roe = _make_roe(self.key, "eng_schema_audit")
        store = Store(":memory:")
        self.addCleanup(store.close)
        gap_id = record_audit_gap(
            store, tenant_id="default", engagement_id=roe.engagement_id, source="test",
            event_type="goal.created", payload={"goal_id": "g1"}, actor="test",
            error=RuntimeError("event store down"),
        )
        self.assertIsNotNone(gap_id)
        out = self.base / "out-schema-audit"
        result = run_scan(
            roe=roe, signing_key=self.key, out_dir=str(out),
            source_asset=SOURCE_ASSET, source_root=str(self.root), fail_on="high",
            store=store,
        )
        manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
        findings_doc = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        sarif = json.loads((out / "findings.sarif").read_text(encoding="utf-8"))
        self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
        self.assertEqual(manifest["exit_code"], EXIT_INCOMPLETE)
        self.assertTrue(manifest["audit_degraded"])
        self.assertIn(gap_id, manifest["audit_gap_ids"])
        self.assertEqual(manifest["audit_status_error"], "")
        self.assertEqual(_validate_schema(manifest, self._schema()), [])
        self.assertTrue(findings_doc["incomplete"])
        self.assertEqual(findings_doc["exit_code"], EXIT_INCOMPLETE)
        invocation = sarif["runs"][0]["invocations"][0]
        self.assertFalse(invocation["executionSuccessful"])
        self.assertEqual(invocation["exitCode"], EXIT_INCOMPLETE)

    def test_denied_manifest_validates(self) -> None:
        (self.root / "clean.py").write_text("x = 1\n")
        roe = _make_roe(self.key, "eng_schema_denied")
        out = self.base / "out-schema-denied"
        denied = run_scan(
            roe=roe, signing_key=None, out_dir=str(out),
            source_asset=SOURCE_ASSET, source_root=str(self.root), fail_on="high",
        )
        manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(denied.exit_code, EXIT_POLICY)
        self.assertEqual(_validate_schema(manifest, self._schema()), [])
        self.assertFalse(manifest["audit_degraded"])
        self.assertEqual(manifest["audit_gap_ids"], [])
        self.assertEqual(manifest["audit_gaps"], [])
        self.assertEqual(manifest["audit_status_error"], "")


if __name__ == "__main__":
    unittest.main()
