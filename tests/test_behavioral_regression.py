"""V2-11 behavioral regression tests and PatchSpecialist advisory checks."""
from __future__ import annotations

import difflib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from aegis.remediation import PatchConstraints, RemediationWorker
from aegis.specialists import PatchSpecialist, SpecialistError
from tests.test_remediation import LAB, LocalRunner, RemediationTestBase


class AlwaysPassRunner(LocalRunner):
    """A broken runner that reports success even for the unpatched tree."""

    def __call__(self, argv, *, cwd, env=None, timeout_seconds=60, network="none", writable=False):
        self.calls.append({"argv": list(argv), "cwd": str(cwd)})
        return SimpleNamespace(
            exit_code=0, stdout="", stderr="", timed_out=False, duration_ms=0,
            backend="test-local", network=network, truncated=False, cleanup="destroyed",
        )


class _FakeGateway:
    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.calls: list[dict] = []

    def complete(self, tier, messages, *, max_tokens=1024, model=None):
        self.calls.append({"tier": tier, "messages": list(messages)})
        return self.reply


class BehavioralRegressionTests(RemediationTestBase):
    def _worker(self, **kwargs) -> RemediationWorker:
        return RemediationWorker(
            self.store, self.evidence, self.findings,
            sandbox_runner=kwargs.pop("sandbox_runner", self.runner),
            work_root=self.root / "work", **kwargs,
        )

    def test_regression_test_fails_on_original_and_passes_after_patch(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        record = self._worker().generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        verification = record["verification"]
        self.assertTrue(verification["regression_test_failed_on_original"])
        self.assertTrue(verification["regression_test_passed"])
        # The generated test ran twice in the sandbox: before and after the patch.
        regression_calls = [
            call for call in self.runner.calls
            if len(call["argv"]) >= 2 and str(call["argv"][1]).startswith("tests/test_aegis_regression_")
        ]
        self.assertEqual(len(regression_calls), 2)
        # Independent check: the same generated test fails on the clean original
        # copy and passes on the patched worktree for the same rule reason.
        test_rel = record["tests_added"][0]
        test_text = (Path(record["worktree_dir"]) / test_rel).read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            original = Path(tmp) / "original"
            original.mkdir()
            shutil.copyfile(self.source / "app.py", original / "app.py")
            (original / "tests").mkdir()
            (original / "tests" / "__init__.py").write_text("", encoding="utf-8")
            test_path = original / test_rel
            test_path.write_text(test_text, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, test_rel], cwd=str(original), capture_output=True, text=True, timeout=30
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("test_fix_is_present", proc.stderr)
        patched_proc = subprocess.run(
            [sys.executable, test_rel], cwd=record["worktree_dir"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(patched_proc.returncode, 0, patched_proc.stderr)

    def test_runner_that_passes_before_patch_is_rejected(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        record = self._worker(sandbox_runner=AlwaysPassRunner()).generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["status"], "REJECTED")
        self.assertEqual(record["reason"], "REGRESSION_TEST_PASSED_ON_ORIGINAL")
        self.assertFalse(record["verification"]["success"])
        self.assertEqual(self.findings.get(finding.finding_id).status, "VALIDATED")

    def test_generated_behavioral_checks_cover_secret_debug_tls(self) -> None:
        cases = [
            ("AEGIS-SECRET-001", "secret_case.py",
             "api_key = " + chr(34) + "sk-test-0123456789" + chr(34) + "\n", "secret"),
            ("AEGIS-DEBUG-001", "debug_case.py", "DEBUG = True\n", "debug"),
            ("AEGIS-TLS-001", "tls_case.py", "def request(url):\n    return requests.get(url, verify=False)\n", "tls"),
        ]
        for rule_id, file_name, content, kind in cases:
            with self.subTest(rule=rule_id):
                (self.source / file_name).write_text(content, encoding="utf-8")
                finding = self._validated_finding(rule_id, file=file_name)
                record = self._worker().generate(
                    finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
                )
                self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
                self.assertTrue(record["verification"]["regression_test_behavioral"])
                self.assertEqual(record["verification"]["regression_test_behavioral_kind"], kind)
                self.assertTrue(record["verification"]["regression_test_failed_on_original"])
                self.assertTrue(record["verification"]["regression_test_passed"])
                test_rel = record["tests_added"][0]
                test_text = (Path(record["worktree_dir"]) / test_rel).read_text(encoding="utf-8")
                self.assertIn("test_behavioral_fix", test_text)
                with tempfile.TemporaryDirectory() as tmp:
                    original = Path(tmp) / "original"
                    original.mkdir()
                    shutil.copyfile(self.source / file_name, original / file_name)
                    (original / "tests").mkdir()
                    (original / "tests" / "__init__.py").write_text("", encoding="utf-8")
                    test_path = original / test_rel
                    test_path.write_text(test_text, encoding="utf-8")
                    proc = subprocess.run(
                        [sys.executable, test_rel], cwd=str(original), capture_output=True, text=True, timeout=30
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn("test_behavioral_fix", proc.stderr)
                patched_proc = subprocess.run(
                    [sys.executable, test_rel], cwd=record["worktree_dir"],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(patched_proc.returncode, 0, patched_proc.stderr)

    def test_unsupported_rule_never_reaches_fix_ready(self) -> None:
        finding = self._validated_finding("AEGIS-SQL-001")
        record = self._worker().generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["status"], "REJECTED")
        self.assertEqual(record["reason"], "UNSUPPORTED_RULE")
        self.assertEqual(self.findings.get(finding.finding_id).status, "VALIDATED")


class AdvisoryPatchSpecialistTests(RemediationTestBase):
    def _worker(self, reply: str, **kwargs) -> RemediationWorker:
        return RemediationWorker(
            self.store, self.evidence, self.findings,
            sandbox_runner=kwargs.pop("sandbox_runner", self.runner),
            gateway=_FakeGateway(reply),
            work_root=self.root / "work", **kwargs,
        )

    def _proposal(self, diff_body: str) -> str:
        diff = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n" + diff_body
        return json.dumps({"root_cause": "Debug mode is enabled.", "diff": diff})

    def _real_diff(self, old: str, new: str) -> str:
        diff = "".join(difflib.unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile="a/app.py", tofile="b/app.py",
        ))
        return json.dumps({"root_cause": "Debug mode is enabled.", "diff": diff})

    def test_valid_advisory_diff_is_accepted_but_not_applied(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        modified = self.original_text.replace("DEBUG = True", "DEBUG = False", 1)
        record = self._worker(self._real_diff(self.original_text, modified)).generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        self.assertEqual(record["patch_specialist"]["status"], "ACCEPTED_ADVISORY")
        self.assertFalse(record["patch_specialist"]["applied"])
        self.assertTrue(record["patch_specialist"]["sandbox_tested"])
        # The deterministic fixer still supplied the applied diff.
        self.assertIn("html.escape(q)", record["diff"])
        self.assertNotIn("DEBUG = False", record["diff"])

    def test_proposal_with_secret_diff_is_rejected(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        reply = self._proposal('-old = "x"\n+api_key = "sk-real-secret-value-1234567890"\n')
        record = self._worker(reply).generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        self.assertEqual(record["patch_specialist"]["status"], "REJECTED")
        self.assertIn("SPECIALIST_SECRET_LEAK", record["patch_specialist"]["reasons"])
        self.assertFalse(record["patch_specialist"]["applied"])

    def test_proposal_with_dependency_or_many_lines_is_rejected(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        reply = self._proposal("-old = 1\n+import requests\n+new = 2\n")
        record = self._worker(reply).generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["patch_specialist"]["status"], "REJECTED")
        self.assertIn("NEW_DEPENDENCY_IMPORT", record["patch_specialist"]["reasons"])

    def test_proposal_with_other_file_is_rejected(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        diff = (
            "--- a/other.py\n+++ b/other.py\n@@ -1,2 +1,2 @@\n-OLD = True\n+OLD = False\n"
        )
        reply = json.dumps({"root_cause": "r", "diff": diff})
        record = self._worker(reply).generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["patch_specialist"]["status"], "REJECTED")
        self.assertIn("SPECIALIST_TOO_MANY_FILES", record["patch_specialist"]["reasons"])

    def test_proposal_with_invalid_diff_is_rejected(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        reply = self._proposal("-NOT_PRESENT = True\n+NOT_PRESENT = False\n")
        record = self._worker(reply).generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["patch_specialist"]["status"], "REJECTED")
        self.assertIn("SPECIALIST_DIFF_APPLY_FAILED", record["patch_specialist"]["reasons"])

    def test_specialist_rejected_when_isolated_worktree_missing(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        modified = self.original_text.replace("DEBUG = True", "DEBUG = False", 1)
        worker = self._worker(self._real_diff(self.original_text, modified))
        result = worker._review_specialist_proposal(
            finding, self.original_text, "app.py", "rem_missing_worktree", worktree=None
        )
        self.assertEqual(result["status"], "REJECTED")
        self.assertFalse(result["applied"])
        self.assertIn("SPECIALIST_SANDBOX_UNAVAILABLE", result["reasons"])

    def test_specialist_rejects_multi_file_bypass_attempt(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        diff = (
            "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-DEBUG = True\n+DEBUG = False\n"
            "--- a/other.py\n+++ b/other.py\n@@ -1,2 +1,2 @@\n-OLD = True\n+OLD = False\n"
        )
        reply = json.dumps({"root_cause": "r", "diff": diff})
        worker = self._worker(reply)
        worktree = Path(worker.work_root or tempfile.mkdtemp()) / "wt"
        worktree.mkdir(parents=True, exist_ok=True)
        result = worker._review_specialist_proposal(
            finding, self.original_text, "app.py", "rem_multi_file", worktree=worktree
        )
        self.assertEqual(result["status"], "REJECTED")
        self.assertFalse(result["applied"])
        self.assertIn("SPECIALIST_TOO_MANY_FILES", result["reasons"])

    def test_specialist_constraints_limit_llm_patch_size(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        modified = self.original_text.replace("DEBUG = True", "DEBUG = False", 1)
        worker = self._worker(
            self._real_diff(self.original_text, modified),
            constraints=PatchConstraints(max_new_lines=0),
        )
        worktree = Path(worker.work_root or tempfile.mkdtemp()) / "wt"
        worktree.mkdir(parents=True, exist_ok=True)
        result = worker._review_specialist_proposal(
            finding, self.original_text, "app.py", "rem_size_limit", worktree=worktree
        )
        self.assertEqual(result["status"], "REJECTED")
        self.assertFalse(result["applied"])
        self.assertIn("TOO_MANY_NEW_LINES", result["reasons"])

    def test_specialist_propose_writes_no_files_and_returns_only_proposal(self) -> None:
        modified = self.original_text.replace("DEBUG = True", "DEBUG = False", 1)
        reply = self._real_diff(self.original_text, modified)
        with tempfile.TemporaryDirectory() as tmp:
            before = sorted(Path(tmp).iterdir())
            proposal = PatchSpecialist(_FakeGateway(reply)).propose(
                {"finding_id": "f", "title": "t"}, self.original_text
            )
            self.assertEqual(set(proposal), {"root_cause", "diff"})
            self.assertEqual(sorted(Path(tmp).iterdir()), before)

    def test_proposal_that_fails_sandbox_test_is_rejected(self) -> None:
        finding = self._validated_finding("AEGIS-XSS-001")
        modified = self.original_text.replace("DEBUG = True", "DEBUG = False", 1)
        reply = self._real_diff(self.original_text, modified)

        class _CompileFailRunner(LocalRunner):
            def __call__(self, argv, *, cwd, env=None, timeout_seconds=60, network="none", writable=False):
                self.calls.append({"argv": list(argv), "cwd": str(cwd), "network": network, "writable": writable})
                if "py_compile" in argv:
                    return SimpleNamespace(
                        exit_code=1, stdout="", stderr="syntax error", timed_out=False, duration_ms=0,
                        backend="test-local", network=network, truncated=False, cleanup="destroyed",
                    )
                return super().__call__(argv, cwd=cwd, env=env, timeout_seconds=timeout_seconds,
                                        network=network, writable=writable)

        record = self._worker(reply, sandbox_runner=_CompileFailRunner()).generate(
            finding.finding_id, source_root=self.source, source_asset="repo:local/vulnlab"
        )
        self.assertEqual(record["patch_specialist"]["status"], "REJECTED")
        self.assertIn("SPECIALIST_SANDBOX_TEST_FAILED", record["patch_specialist"]["reasons"])
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))


class PatchSpecialistSecretDiffTests(unittest.TestCase):
    def test_secret_in_diff_raises_instead_of_redacting_patch(self) -> None:
        diff = (
            "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-old = 1\n"
            '+api_key = "sk-real-secret-value-1234567890"\n'
        )
        reply = json.dumps({"root_cause": "c", "diff": diff})
        with self.assertRaises(SpecialistError) as ctx:
            PatchSpecialist(_FakeGateway(reply)).propose({"finding_id": "f"}, "old = 1\n")
        self.assertEqual(ctx.exception.code, "SPECIALIST_SECRET_LEAK")


if __name__ == "__main__":
    unittest.main()
