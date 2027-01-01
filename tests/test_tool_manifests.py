import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from aegis.api_intake import parse_api_spec, register_api_intake_tool
from aegis.coverage import scan_accounting, truncation_reasons
from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.models import RoE
from aegis.scope import ScopeMatcher
from aegis.store import Store
from aegis.tool_manifests import (
    MANIFEST_TOOL_SPECS,
    build_argv,
    register_manifest_tools,
)
from aegis.tools import ToolContext, ToolError, ToolRegistry, default_registry

REPO_ROOT = Path(__file__).resolve().parent.parent


def _ctx(root: str):
    tmp = tempfile.TemporaryDirectory()
    roe = RoE(engagement_id="eng_tools", assets_include=["127.0.0.1", "repo:local/test"], maximum_risk="R3",
              allowed_tools=list(MANIFEST_TOOL_SPECS.keys()))
    store = Store(os.path.join(tmp.name, "t.db"))
    evidence = EvidenceStore(os.path.join(tmp.name, "ev"))
    ctx = ToolContext(
        roe=roe, engagement_id="eng_tools", asset_roots={"repo:local/test": root},
        evidence_store=evidence,
        egress=EgressGuard(ScopeMatcher(["127.0.0.1", "repo:local/test"], []), resolver=lambda h, p: ["127.0.0.1"]),
        store=store,
    )
    return ctx, tmp, store


class ToolManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "root")
        os.makedirs(self.root)
        Path(self.root, "app.py").write_text("print('x')\n", encoding="utf-8")
        self.ctx, self.ctx_tmp, self.store = _ctx(self.root)
        self.registry = ToolRegistry()
        register_manifest_tools(self.registry)

    def tearDown(self):
        self.store.close()
        self.ctx_tmp.cleanup()
        self.tmp.cleanup()

    def test_default_registry_unchanged_and_opt_in_registration(self):
        self.assertNotIn("nuclei.scan", default_registry().names())
        names = self.registry.names()
        self.assertEqual(names, ["nmap.scan", "nuclei.scan", "semgrep.scan", "sqlmap.test"])
        for name, spec in MANIFEST_TOOL_SPECS.items():
            manifest = self.registry.get(name)
            self.assertEqual(manifest.version, spec["pinned_version"])
            self.assertEqual(manifest.risk_tier, spec["risk_tier"])
            self.assertFalse(manifest.input_schema["additionalProperties"])

    def test_deploy_manifests_match_specs(self):
        for name, spec in MANIFEST_TOOL_SPECS.items():
            doc = json.loads((REPO_ROOT / "deploy" / "docker" / "tools" / f"{name}.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["name"], name)
            self.assertEqual(doc["pinned_version"], spec["pinned_version"])
            self.assertEqual(doc["risk_tier"], spec["risk_tier"])
            self.assertEqual(doc["binary"], spec["binary"])
            self.assertEqual(doc["version_flag"], spec["version_flag"])
            self.assertFalse(doc["input_schema"]["additionalProperties"])

    def test_strict_argv_and_option_ranges(self):
        argv = build_argv("nuclei.scan", {"asset": "repo:local/test", "url": "http://127.0.0.1:8080/?q=;id", "severity": "low", "rate_limit": 5})
        self.assertEqual(argv[:2], ["nuclei", "-jsonl"])
        self.assertIn("http://127.0.0.1:8080/?q=;id", argv)
        self.assertTrue(all(isinstance(a, str) and "\x00" not in a for a in argv))
        with self.assertRaises(ToolError) as ctx:
            build_argv("nuclei.scan", {"asset": "a", "url": "http://127.0.0.1/", "severity": "critical; id"})
        self.assertEqual(ctx.exception.code, "MALFORMED_ACTION")
        with self.assertRaises(ToolError):
            build_argv("nuclei.scan", {"asset": "a", "url": "http://127.0.0.1/", "rate_limit": 999})
        sqlmap = build_argv("sqlmap.test", {"asset": "a", "url": "http://127.0.0.1/", "risk": 2, "level": 1})
        self.assertNotIn("--os-shell", sqlmap)
        self.assertEqual(sqlmap[0], "sqlmap")
        ng = build_argv("nmap.scan", {"asset": "a", "host": "127.0.0.1", "profile": "top-ports"})
        self.assertIn("--top-ports", ng)
        self.assertEqual(ng[-2:], ["--", "127.0.0.1"])

    def test_unknown_option_rejected_by_tool_schema(self):
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute("nuclei.scan", self.ctx, {"asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "extra_args": "-x"})
        self.assertEqual(ctx.exception.code, "MALFORMED_ACTION")

    def test_missing_binary_fails_closed(self):
        with mock.patch("aegis.tool_manifests._which", return_value=None):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute("nuclei.scan", self.ctx, {"asset": "repo:local/test", "url": "http://127.0.0.1:8080/"})
        self.assertEqual(ctx.exception.code, "TOOL_UNAVAILABLE")

    def test_executes_with_strict_argv_through_sandbox_runner(self):
        fake = SimpleNamespace(exit_code=0, stdout="[]", stderr="", timed_out=False, truncated=False,
                               backend="unshare", network="loopback", cleanup="destroyed")
        with mock.patch("aegis.tool_manifests._which", return_value="/usr/bin/nuclei"), \
             mock.patch("aegis.tool_manifests._probe_version", return_value="nuclei 3.3.5\n") as probe, \
             mock.patch("aegis.tool_manifests._run_sandboxed", return_value=fake) as runner:
            out = self.registry.execute("nuclei.scan", self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/", "severity": "medium",
            })
        self.assertEqual(out["pinned_version"], "3.3.5")
        self.assertEqual(probe.call_args.args[1], "nuclei.scan")
        argv = runner.call_args.args[0]
        self.assertEqual(argv[0], "/usr/bin/nuclei")
        self.assertIn("-target", argv)
        self.assertEqual(runner.call_args.kwargs["network"], "loopback")
        self.assertFalse(runner.call_args.kwargs["allow_insecure"])

    def test_version_mismatch_fails_closed_without_running_tool(self):
        with mock.patch("aegis.tool_manifests._which", return_value="/usr/bin/nuclei"), \
             mock.patch("aegis.tool_manifests._probe_version", return_value="nuclei 3.0.0\n"), \
             mock.patch("aegis.tool_manifests._run_sandboxed") as runner:
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute("nuclei.scan", self.ctx, {
                    "asset": "repo:local/test", "url": "http://127.0.0.1:8080/",
                })
        self.assertEqual(ctx.exception.code, "TOOL_VERSION_MISMATCH")
        runner.assert_not_called()

    def test_out_of_scope_url_or_path_traversal_rejected(self):
        with mock.patch("aegis.tool_manifests._which", return_value="/usr/bin/nuclei"):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute("nuclei.scan", self.ctx, {"asset": "repo:local/test", "url": "http://example.com/"})
        self.assertEqual(ctx.exception.code, "OUT_OF_SCOPE")
        with mock.patch("aegis.tool_manifests._which", return_value="/usr/bin/semgrep"):
            with self.assertRaises(ToolError) as ctx2:
                self.registry.execute("semgrep.scan", self.ctx, {"asset": "repo:local/test", "path": "../etc/passwd"})
        self.assertEqual(ctx2.exception.code, "MALFORMED_ACTION")

    def test_execution_returns_parsed_output_and_records_clean_coverage(self):
        line = json.dumps({
            "template-id": "t-1",
            "info": {"name": "Example", "severity": "medium"},
            "matched-at": "http://127.0.0.1:8080/",
            "type": "http",
        })
        fake = SimpleNamespace(exit_code=0, stdout=line + "\n", stderr="", timed_out=False, truncated=False,
                               backend="unshare", network="loopback", cleanup="destroyed")
        with mock.patch("aegis.tool_manifests._which", return_value="/usr/bin/nuclei"), \
             mock.patch("aegis.tool_manifests._probe_version", return_value="nuclei 3.3.5\n"), \
             mock.patch("aegis.tool_manifests._run_sandboxed", return_value=fake):
            out = self.registry.execute("nuclei.scan", self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/",
            })
        self.assertEqual(out["parser_version"], "nuclei-jsonl-1")
        parsed = out["parsed"]
        self.assertEqual(parsed["status"], "ok")
        self.assertTrue(parsed["coverage"]["complete"])
        self.assertEqual(parsed["findings"][0]["proof_level"], "OBSERVED")
        docs = scan_accounting(self.store, "eng_tools")
        self.assertTrue(any("parser:nuclei.scan" in (d.get("engines") or {}) for d in docs))
        self.assertEqual(truncation_reasons(docs), [])

    def test_truncated_or_malformed_tool_output_marks_coverage_incomplete(self):
        fake = SimpleNamespace(exit_code=0, stdout="{broken\n", stderr="", timed_out=False, truncated=True,
                               backend="unshare", network="loopback", cleanup="destroyed")
        with mock.patch("aegis.tool_manifests._which", return_value="/usr/bin/nuclei"), \
             mock.patch("aegis.tool_manifests._probe_version", return_value="nuclei 3.3.5\n"), \
             mock.patch("aegis.tool_manifests._run_sandboxed", return_value=fake):
            out = self.registry.execute("nuclei.scan", self.ctx, {
                "asset": "repo:local/test", "url": "http://127.0.0.1:8080/",
            })
        parsed = out["parsed"]
        self.assertFalse(parsed["coverage"]["complete"])
        self.assertTrue(out["truncated"])
        reasons = truncation_reasons(scan_accounting(self.store, "eng_tools"))
        self.assertTrue(any("nuclei.scan" in reason for reason in reasons))
        self.assertTrue(any("parser:truncated" in reason for reason in reasons))

    def test_parser_coverage_is_recorded_under_active_run_id(self):
        ctx, ctx_tmp, store = _ctx(self.root)
        try:
            ctx.run_id = "run_actual"
            fake = SimpleNamespace(exit_code=0, stdout="{broken\n", stderr="", timed_out=False, truncated=True,
                                   backend="unshare", network="loopback", cleanup="destroyed")
            with mock.patch("aegis.tool_manifests._which", return_value="/usr/bin/nuclei"), \
                 mock.patch("aegis.tool_manifests._probe_version", return_value="nuclei 3.3.5\n"), \
                 mock.patch("aegis.tool_manifests._run_sandboxed", return_value=fake):
                self.registry.execute("nuclei.scan", ctx, {
                    "asset": "repo:local/test", "url": "http://127.0.0.1:8080/",
                })
            run_docs = scan_accounting(store, "eng_tools", run_id="run_actual")
            self.assertTrue(any("parser:nuclei.scan" in (d.get("engines") or {}) for d in run_docs))
            self.assertTrue(any("parser:truncated" in reason for reason in truncation_reasons(run_docs)))
            self.assertEqual(scan_accounting(store, "eng_tools", run_id="tool:nuclei.scan"), [])
        finally:
            store.close()
            ctx_tmp.cleanup()


class ApiIntakeTests(unittest.TestCase):
    def test_openapi_json_parses_bounded_endpoints(self):
        spec = {
            "openapi": "3.1.0",
            "info": {"title": "Demo", "version": "1.0"},
            "paths": {
                "/users/{id}": {"get": {"operationId": "getUser", "summary": "Get a user"}, "delete": {}},
                "/health": {"get": {"summary": "Health"}},
            },
        }
        out = parse_api_spec(json.dumps(spec))
        self.assertEqual(out["format"], "openapi")
        self.assertEqual(out["endpoint_count"], 3)
        self.assertFalse(out["authoritative"])
        methods = {(e["method"], e["path"]) for e in out["endpoints"]}
        self.assertIn(("GET", "/users/{id}"), methods)
        self.assertIn(("DELETE", "/users/{id}"), methods)

    def test_postman_json_parses_and_drops_query_and_host(self):
        spec = {
            "info": {"name": "Demo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [{"name": "Get user", "request": {"method": "GET", "url": {"raw": "https://api.example.com/users/42?token=secret"}}}],
        }
        out = parse_api_spec(json.dumps(spec))
        self.assertEqual(out["format"], "postman")
        self.assertEqual(out["endpoints"][0]["path"], "/users/42")
        self.assertNotIn("secret", json.dumps(out))

    def test_yaml_and_oversized_specs_fail_closed(self):
        with self.assertRaises(ToolError) as ctx:
            parse_api_spec("openapi: 3.0.0\npaths: {}\n")
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_FORMAT")
        with self.assertRaises(ToolError) as ctx2:
            parse_api_spec(b"{}", max_bytes=1)
        self.assertEqual(ctx2.exception.code, "SPEC_TOO_LARGE")
        with self.assertRaises(ToolError) as ctx3:
            parse_api_spec("not json")
        self.assertEqual(ctx3.exception.code, "PARSE_ERROR")

    def test_tool_reads_only_inside_asset(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "asset")
            os.makedirs(root)
            Path(root, "openapi.json").write_text(json.dumps({"openapi": "3.1.0", "info": {"title": "T"}, "paths": {"/x": {"get": {}}}}), encoding="utf-8")
            ctx, ctx_tmp, store = _ctx(root)
            try:
                registry = ToolRegistry()
                register_api_intake_tool(registry)
                out = registry.execute("api.endpoints", ctx, {"asset": "repo:local/test", "path": "openapi.json"})
                self.assertEqual(out["endpoint_count"], 1)
                with self.assertRaises(ToolError):
                    registry.execute("api.endpoints", ctx, {"asset": "repo:local/test", "path": "../openapi.json"})
            finally:
                store.close()
                ctx_tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
