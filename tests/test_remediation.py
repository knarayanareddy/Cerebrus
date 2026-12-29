"""Tests for the constrained remediation worker."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from aegis.evidence import EvidenceStore, save_artifact
from aegis.findings import FindingService
from aegis.models import Finding, FindingStatus, ProofLevel, canonical_json
from aegis.remediation import (
    PatchConstraints,
    RemediationError,
    RemediationWorker,
    _added_line_violations,
    _fix_debug,
    _fix_secret,
    _fix_tls,
    _fix_xss,
    source_tree_digest,
)
from aegis.store import Store
from aegis.tools import scan_text

LAB = Path(__file__).resolve().parent.parent / "labs" / "vulnerable_app" / "app.py"
LAB_SECRET = "sk-lab-not-a-real-key-0123456789"


class LocalRunner:
    """Test sandbox runner: runs the command in the worktree with a timeout."""

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def __call__(self, argv, *, cwd, env=None, timeout_seconds=60, network="none", writable=False):
        self.calls.append({"argv": list(argv), "cwd": str(cwd), "network": network, "writable": writable})
        run_env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        if env:
            run_env.update(env)
        try:
            proc = subprocess.run(
                argv, cwd=str(cwd), capture_output=True, text=True, timeout=timeout_seconds, env=run_env
            )
            return SimpleNamespace(
                exit_code=proc.returncode, stdout=proc.stdout, stderr=proc.stderr,
                timed_out=False, duration_ms=0, backend="test-local", network=network,
                truncated=False, cleanup="destroyed",
            )
        except subprocess.TimeoutExpired as exc:
            return SimpleNamespace(
                exit_code=124, stdout="", stderr="timeout", timed_out=True, duration_ms=0,
                backend="test-local", network=network, truncated=False, cleanup="destroyed",
            )


class FailingRunner(LocalRunner):
    def __call__(self, argv, *, cwd, env=None, timeout_seconds=60, network="none", writable=False):
        self.calls.append({"argv": list(argv), "cwd": str(cwd)})
        return SimpleNamespace(
            exit_code=1, stdout="", stderr="failed", timed_out=False, duration_ms=0,
            backend="test-local", network=network, truncated=False, cleanup="destroyed",
        )


class RawFixerTests(unittest.TestCase):
    def test_secret_fixer_replaces_literal_with_env_lookup(self) -> None:
        line = 'api_key = "sk-lab-not-a-real-key-0123456789"'
        fix = _fix_secret(line, "api_key=[secret]", "app.py")
        self.assertIsNotNone(fix)
        self.assertEqual(fix.new_line, 'api_key = os.environ.get("AEGIS_SECRET_API_KEY", "")')
        self.assertIn("os", fix.imports)
        self.assertNotIn(LAB_SECRET, fix.new_line)
        self.assertIsNone(_fix_secret(line, "api_key=[secret]", "app.js"))

    def test_debug_fixer_ignores_debug_inside_string(self) -> None:
        self.assertEqual(_fix_debug("DEBUG = True").new_line, "DEBUG = False")
        self.assertEqual(_fix_debug("app.run(debug=True)").new_line, "app.run(debug=False)")
        self.assertEqual(_fix_debug('FLASK_DEBUG = "1"').new_line, 'FLASK_DEBUG = "0"')
        self.assertIsNone(_fix_debug('UNUSED_DEBUG_FLAG = "debug = true"  # marker'))

    def test_tls_fixer(self) -> None:
        self.assertEqual(_fix_tls("requests.get(url, verify=False)").new_line, "requests.get(url, verify=True)")
        self.assertIsNone(_fix_tls('note = "verify=False"'))

    def test_xss_fixers(self) -> None:
        text = 'TEMPLATE = "<p>{q}</p>"\nreturn render_template_string(TEMPLATE, q=q)\n'
        fix = _fix_xss("return render_template_string(TEMPLATE, q=q)", text)
        self.assertIsNotNone(fix)
        self.assertEqual(fix.new_line, 'return TEMPLATE.replace("{q}", html.escape(q))')
        self.assertIn("html", fix.imports)
        self.assertEqual(_fix_xss("{{ value|safe }}", "").new_line, "{{ value }}")
        self.assertEqual(_fix_xss('el.innerHTML = value;', "").new_line, "el.textContent = value;")
        self.assertIsNone(_fix_xss("render_template_string(TEMPLATE, q=other)", text))

    def test_added_line_dependency_and_secret_checks(self) -> None:
        self.assertIn("NEW_DEPENDENCY_IMPORT", _added_line_violations("a.py", ["+import requests"]))
        self.assertEqual(_added_line_violations("a.py", ["+import os", "+import html"]), [])
        self.assertEqual(
            super_clean := _added_line_violations("a.py", ['+api_key = os.environ.get("AEGIS_SECRET_API_KEY", "")']),
            [],
            super_clean,
        )
        self.assertIn("NEW_SECRET_LITERAL", _added_line_violations("a.py", ['+api_key = "sk-real-secret-value-1234"']))
        self.assertIn("NEW_DEPENDENCY_LINE", _added_line_violations("a.py", ["+pip install requests"]))
        self.assertIn("DEPENDENCY_MANIFEST_CHANGED", _added_line_violations("requirements.txt", ["+requests==2.0"]))


class RemediationTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "app.py").write_text(LAB.read_text(encoding="utf-8"), encoding="utf-8")
        self.original_text = (self.source / "app.py").read_text(encoding="utf-8")
        self.store = Store(self.root / "aegis.db")
        self.evidence = EvidenceStore(self.root / "evidence")
        self.findings = FindingService(self.store, self.evidence)
        self.runner = LocalRunner()

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _validated_finding(self, rule_id: str, file: str = "app.py", engagement: str = "eng_rem") -> Finding:
        text = (self.source / file).read_text(encoding="utf-8")
        hits = scan_text(text)
        hit = next(h for h in hits if h["rule_id"] == rule_id)
        discovery = self.evidence.put(
            json.dumps({"findings": [hit]}).encode("utf-8"),
            kind="tool_output", media_type="application/json",
            engagement_id=engagement, actor="agent:code_auditor",
            source={"action_id": "act_discovery", "tool": "code.scan"},
        )
        save_artifact(self.store, discovery)
        finding, created = self.findings.create_finding(
            engagement_id=engagement,
            title=hit["title"],
            severity=hit["severity"],
            vulnerability_class=hit["vulnerability_class"],
            asset="repo:local/vulnlab",
            description=hit["description"],
            evidence_refs=[discovery.evidence_id],
            created_by="agent:code_auditor",
            location={
                "file": file, "line": hit["line"], "rule_id": hit["rule_id"],
                "sink_fingerprint": hit["sink_fingerprint"], "occurrence": hit["occurrence"],
            },
            proof_level=ProofLevel.OBSERVED.value,
            discovered_run_id="run_discovery",
            discovery_environment_digest="sha256:env",
        )
        self.assertTrue(created)
        verifier_ev = self.evidence.put(
            json.dumps({"findings": [hit]}).encode("utf-8"),
            kind="tool_output", media_type="application/json",
            engagement_id=engagement, actor="agent:verifier",
            source={"action_id": "act_verify", "tool": "code.scan"},
        )
        save_artifact(self.store, verifier_ev)
        self.findings.transition(finding.finding_id, "TRIAGE", actor="agent:verifier", run_id="run_discovery")
        finding = self.findings.transition(
            finding.finding_id, "VALIDATED", actor="agent:verifier", run_id="run_discovery",
            proof_level=ProofLevel.REPRODUCED.value,
            verification_evidence_refs=[verifier_ev.evidence_id],
            verification_action_id="act_verify",
        )
        return finding


class RemediationWorkerTests(RemediationTestBase):
    def _worker(self, **kwargs) -> RemediationWorker:
        return RemediationWorker(
            self.store, self.evidence, self.findings, sandbox_runner=kwargs.pop("sandbox_runner", self.runner),
            work_root=self.root / "work", **kwargs,
        )

    def test_xss_remediation_verifies_and_moves_finding_to_fix_ready(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        worker = self._worker()
        record = worker.generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        self.assertEqual(record["rule_id"], "AEGIS-XSS-001")
        self.assertIn("html.escape(q)", record["diff"])
        self.assertIn("a/app.py", record["diff"])
        self.assertIn("b/tests/test_aegis_regression_", record["diff"])
        self.assertTrue(record["root_cause"])
        self.assertTrue(record["assumptions"])
        self.assertTrue(record["behavior_changes"])
        self.assertTrue(record["residual_risk"])
        self.assertEqual(record["tests_added"], [f"tests/test_aegis_regression_{record['remediation_id']}.py"])
        verification = record["verification"]
        self.assertTrue(verification["success"])
        self.assertTrue(verification["regression_test_passed"])
        self.assertFalse(verification["project_tests_ran"])  # only the generated test exists
        self.assertIsNone(verification["tests_passed"])
        self.assertTrue(verification["no_new_dependencies"])
        self.assertTrue(verification["no_new_secrets"])
        self.assertTrue(verification["original_sink_removed"])
        self.assertTrue(verification["no_new_rule_hits"])
        self.assertEqual(record["patch_sha256"], "sha256:" + record["patch_sha256"].split(":", 1)[1])
        # Original source is untouched; the worktree has the fix and the test.
        self.assertEqual((self.source / "app.py").read_text(encoding="utf-8"), self.original_text)
        worktree_file = Path(record["worktree_dir"]) / "app.py"
        fixed_text = worktree_file.read_text(encoding="utf-8")
        self.assertIn('TEMPLATE.replace("{q}", html.escape(q))', fixed_text)
        self.assertIn("import html", fixed_text)
        self.assertTrue((Path(record["worktree_dir"]) / record["tests_added"][0]).is_file())
        # Evidence artifact is saved, valid and redacted.
        self.assertEqual(len(record["evidence_refs"]), 1)
        artifact = self.store.get("evidence", record["evidence_refs"][0])
        self.assertIsNotNone(artifact)
        self.assertTrue(self.evidence.verify(artifact))
        self.assertNotIn(LAB_SECRET, self.evidence.get_redacted_text(artifact))
        # Finding moved to FIX_READY and is still confirmed.
        updated = self.findings.get(finding.finding_id)
        self.assertEqual(updated.status, FindingStatus.FIX_READY.value)
        self.assertTrue(updated.history[-1]["reason"] == "REMEDIATION_VERIFIED")
        event_types = [e["type"] for e in self.store.events(engagement_id=finding.engagement_id)]
        self.assertIn("remediation.created", event_types)
        self.assertIn("remediation.verified", event_types)
        # Sandbox was called with network none.
        self.assertTrue(all(call["network"] == "none" for call in self.runner.calls))

    def test_secret_remediation_redacts_evidence_and_diff(self) -> None:
        finding = self._validated_finding("AEGIS-SECRET-001")
        record = self._worker().generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        self.assertIn("AEGIS_SECRET_API_KEY", record["diff"])
        self.assertNotIn(LAB_SECRET, json.dumps(record))
        artifact = self.store.get("evidence", record["evidence_refs"][0])
        self.assertNotIn(LAB_SECRET, self.evidence.get_redacted_text(artifact))
        fixed = (Path(record["worktree_dir"]) / "app.py").read_text(encoding="utf-8")
        self.assertIn('os.environ.get("AEGIS_SECRET_API_KEY", "")', fixed)
        self.assertEqual(self.findings.get(finding.finding_id).status, "FIX_READY")

    def test_debug_remediation_only_fixes_effective_assignment(self) -> None:
        finding = self._validated_finding("AEGIS-DEBUG-001")
        # Pick the real DEBUG assignment finding (line 25), not the string marker.
        hits = [f for f in self.findings.list("eng_rem") if f.location.get("rule_id") == "AEGIS-DEBUG-001"]
        target = next(f for f in hits if f.location.get("sink_fingerprint", "").lower() == "debug = true")
        if target.finding_id != finding.finding_id:
            # Validate the target directly instead of the first DEBUG hit.
            self.findings.transition(target.finding_id, "TRIAGE", actor="agent:verifier", run_id="run_discovery")
            hit = next(
                h for h in scan_text(self.original_text)
                if h["rule_id"] == "AEGIS-DEBUG-001" and h["sink_fingerprint"] == target.location["sink_fingerprint"]
                and h["occurrence"] == target.location["occurrence"]
            )
            verifier_ev = self.evidence.put(
                json.dumps({"findings": [hit]}).encode("utf-8"), kind="tool_output",
                media_type="application/json", engagement_id="eng_rem", actor="agent:verifier",
                source={"action_id": "act_verify_debug", "tool": "code.scan"},
            )
            save_artifact(self.store, verifier_ev)
            target = self.findings.transition(
                target.finding_id, "VALIDATED", actor="agent:verifier", run_id="run_discovery",
                proof_level=ProofLevel.REPRODUCED.value,
                verification_evidence_refs=[verifier_ev.evidence_id],
                verification_action_id="act_verify_debug",
            )
        record = self._worker().generate(target.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        fixed = (Path(record["worktree_dir"]) / "app.py").read_text(encoding="utf-8")
        self.assertIn("DEBUG = False", fixed)
        self.assertIn('UNUSED_DEBUG_FLAG = "debug = true"', fixed)

    def test_tls_finding_in_custom_file(self) -> None:
        (self.source / "client.py").write_text(
            "import urllib.request\n\ndef fetch(url):\n    return urllib.request.urlopen(url, context=None)\n\n"
            "def request(url):\n    return requests.get(url, verify=False)\n",
            encoding="utf-8",
        )
        finding = self._validated_finding("AEGIS-TLS-001", file="client.py")
        record = self._worker().generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        fixed = (Path(record["worktree_dir"]) / "client.py").read_text(encoding="utf-8")
        self.assertIn("verify=True", fixed)
        self.assertNotIn("verify=False", fixed)

    def test_unsupported_rule_is_rejected_honestly(self) -> None:
        finding = self._validated_finding("AEGIS-SQL-001")
        record = self._worker().generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "REJECTED")
        self.assertEqual(record["reason"], "UNSUPPORTED_RULE")
        self.assertEqual(record["diff"], "")
        self.assertEqual(record["worktree_dir"], "")
        self.assertEqual(self.findings.get(finding.finding_id).status, "VALIDATED")
        event_types = [e["type"] for e in self.store.events(engagement_id=finding.engagement_id)]
        self.assertIn("remediation.rejected", event_types)
        self.assertFalse((self.root / "work" / record["remediation_id"]).exists())

    def test_finding_must_be_validated(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        # Move to FIX_READY manually; generate must refuse.
        self.findings.transition(finding.finding_id, "FIX_READY", actor="user:ops", reason="manual")
        with self.assertRaises(RemediationError) as ctx:
            self._worker().generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(ctx.exception.code, "FINDING_NOT_VALIDATED")

    def test_constraints_reject_too_many_changed_lines(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        worker = self._worker(constraints=PatchConstraints(max_changed_lines=2))
        record = worker.generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "REJECTED")
        self.assertEqual(record["reason"], "TOO_MANY_CHANGED_LINES")
        self.assertFalse(record["verification"]["success"])
        self.assertEqual(self.findings.get(finding.finding_id).status, "VALIDATED")

    def test_failing_regression_runner_rejects(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        worker = self._worker(sandbox_runner=FailingRunner())
        record = worker.generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "REJECTED")
        self.assertEqual(record["reason"], "REGRESSION_TEST_FAILED")
        self.assertEqual(self.findings.get(finding.finding_id).status, "VALIDATED")

    def test_missing_sandbox_fails_closed(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")

        def unavailable(*args, **kwargs):
            exc = RuntimeError("SANDBOX_UNAVAILABLE")
            exc.code = "SANDBOX_UNAVAILABLE"
            raise exc

        worker = self._worker(sandbox_runner=unavailable)
        record = worker.generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "REJECTED")
        self.assertEqual(record["reason"], "SANDBOX_UNAVAILABLE")
        self.assertEqual(self.findings.get(finding.finding_id).status, "VALIDATED")

    def test_project_test_failure_rejects(self) -> None:
        (self.source / "tests").mkdir()
        (self.source / "tests" / "test_existing.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_fail(self):\n        self.fail('project regression')\n",
            encoding="utf-8",
        )
        finding = self._validated_finding("AEGIS-XSS-001")
        worker = self._worker()
        record = worker.generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "REJECTED")
        self.assertEqual(record["reason"], "PROJECT_TESTS_FAILED")
        self.assertEqual(self.findings.get(finding.finding_id).status, "VALIDATED")

    def test_project_tests_pass_when_present(self) -> None:
        (self.source / "tests").mkdir()
        (self.source / "tests" / "test_existing.py").write_text(
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        finding = self._validated_finding("AEGIS-XSS-001")
        record = self._worker().generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        self.assertTrue(record["verification"]["project_tests_ran"])
        self.assertTrue(record["verification"]["tests_passed"])

    def test_path_escape_is_rejected_and_publish_requires_forge(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        worker = self._worker()
        record = worker.generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        with self.assertRaises(RemediationError) as ctx:
            worker.publish(finding.finding_id)
        self.assertEqual(ctx.exception.code, "FORGE_NOT_CONFIGURED")
        # A tampered location that escapes the source root is refused before any copy.
        other = self._validated_finding("AEGIS-XSS-001", engagement="eng_escape")
        doc = self.store.get("findings", other.finding_id)
        doc["location"]["file"] = "../escape.py"
        self.store.put("findings", other.finding_id, doc, tenant_id=other.tenant_id, engagement_id=other.engagement_id)
        with self.assertRaises(RemediationError) as ctx:
            self._worker().generate(other.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(ctx.exception.code, "INVALID_SOURCE_PATH")
        self.assertEqual(self.findings.get(finding.finding_id).status, "FIX_READY")

    def test_real_os_sandbox_integration(self) -> None:
        try:
            from aegis.sandbox import probe_sandbox
        except Exception:
            self.skipTest("sandbox module not available")
        if not probe_sandbox().get("isolated"):
            self.skipTest("OS sandbox backend is not available in this environment")
        finding = self._validated_finding("AEGIS-XSS-001", engagement="eng_real_sandbox")
        worker = RemediationWorker(self.store, self.evidence, self.findings, work_root=self.root / "work")
        record = worker.generate(finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab")
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        self.assertTrue(record["verification"]["regression_test_passed"])

    def test_source_tree_digest_is_stable_and_changes_with_edit(self) -> None:
        before = source_tree_digest(self.source)
        self.assertEqual(before, source_tree_digest(self.source))
        (self.source / "app.py").write_text(self.original_text + "\n# changed\n", encoding="utf-8")
        self.assertNotEqual(before, source_tree_digest(self.source))


if __name__ == "__main__":
    unittest.main()
