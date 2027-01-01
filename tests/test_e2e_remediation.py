"""End-to-end attack -> fix -> draft PR -> clean retest loop on the lab app."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from aegis.evidence import EvidenceStore, save_artifact
from aegis.findings import FindingService
from aegis.forge import LocalGitForge
from aegis.models import FindingStatus, ProofLevel
from aegis.remediation import RemediationWorker
from aegis.retest import RetestWorker
from aegis.roe import generate_key
from aegis.runner import run_scan
from aegis.store import Store
from tests.test_remediation import LAB_SECRET, LocalRunner
from tests.test_runner import SOURCE_ASSET, SOURCE_ROOT, make_roe


class RemediationLoopE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.key = generate_key()
        self.source = self.root / "source"
        shutil.copytree(SOURCE_ROOT, self.source)
        self.out = self.root / "discovery"
        self.roe = make_roe(self.key, engagement_id="eng_e2e_rem", include=[SOURCE_ASSET, "127.0.0.1"])
        self.result = run_scan(
            roe=self.roe, signing_key=self.key, store_path=None, out_dir=self.out,
            source_asset=SOURCE_ASSET, source_root=self.source, fail_on="high",
        )
        self.assertEqual(self.result.status, "COMPLETED")
        self.assertEqual(self.result.exit_code, 2)
        self.store = Store(self.out / "aegis.db")
        self.evidence = EvidenceStore(self.out / "evidence-store")
        self.findings = FindingService(self.store, self.evidence)
        self.finding = next(
            f for f in self.findings.list("eng_e2e_rem") if f.location.get("rule_id") == "AEGIS-XSS-001"
        )
        # Default scans keep static code findings at TRIAGE/CORROBORATED; this
        # fixture supplies a fresh independent verification action/evidence so
        # the remediation/retest closed loop can be tested separately.
        verification_ev = self.evidence.put(
            json.dumps({"findings": []}).encode("utf-8"),
            kind="tool_output", media_type="application/json",
            engagement_id="eng_e2e_rem", actor="agent:verifier",
            source={"action_id": "act_independent_e2e_fixture", "tool": "http.observe"},
        )
        save_artifact(self.store, verification_ev)
        self.finding = self.findings.transition(
            self.finding.finding_id, FindingStatus.VALIDATED.value,
            actor="agent:verifier", run_id=self.result.run_id,
            proof_level=ProofLevel.REPRODUCED.value,
            verification_evidence_refs=[verification_ev.evidence_id],
            verification_action_id="act_independent_e2e_fixture",
        )

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def test_full_closed_loop(self) -> None:
        finding = self.finding
        self.assertEqual(finding.status, FindingStatus.VALIDATED.value)
        self.assertEqual(finding.proof_level, ProofLevel.REPRODUCED.value)
        discovery_artifacts = {
            ref: self.store.get("evidence", ref) for ref in finding.evidence_refs
        }
        discovery_manifest = (self.out / "run-manifest.json").read_bytes()
        discovery_findings = (self.out / "findings.json").read_bytes()

        # 1. Generate and verify a constrained patch.
        worker = RemediationWorker(
            self.store, self.evidence, self.findings,
            sandbox_runner=LocalRunner(), work_root=self.root / "work",
        )
        remediation = worker.generate(finding.finding_id, source_root=self.source, source_asset=SOURCE_ASSET)
        self.assertEqual(remediation["status"], "VERIFIED", remediation.get("reason"))
        self.assertEqual(remediation["reason"] if "reason" in remediation else "", "")
        self.assertEqual(self.findings.get(finding.finding_id).status, "FIX_READY")
        self.assertEqual(self.findings.get(finding.finding_id).status, FindingStatus.FIX_READY.value)
        self.assertTrue(remediation["verification"]["regression_test_passed"])
        self.assertNotIn(LAB_SECRET, json.dumps(remediation))

        # 2. Publish a draft PR (local forge: branch + commit + PR body, never merged/pushed).
        forge = LocalGitForge(self.root, out_dir=self.root / "pr")
        publish_worker = RemediationWorker(
            self.store, self.evidence, self.findings, forge=forge, work_root=self.root / "work",
        )
        published = publish_worker.publish(
            finding.finding_id, remediation_id=remediation["remediation_id"], actor="agent:remediator",
        )
        self.assertEqual(published["status"], "PUBLISHED")
        pr = published["pr"]
        self.assertTrue(pr["draft"])
        self.assertFalse(pr["merged"])
        self.assertFalse(pr["pushed"])
        self.assertTrue(pr["branch"].startswith("aegis/fix-"))
        self.assertRegex(pr["commit"], r"^[0-9a-f]{40}$")
        body_path = Path(pr["pr_body_path"])
        body = body_path.read_text(encoding="utf-8")
        self.assertIn("Draft only", body)
        self.assertNotIn(LAB_SECRET, body)
        self.assertIn("Root cause", body)
        self.assertIn("Residual risk", body)
        worktree = Path(published["worktree_dir"])
        self.assertEqual(
            subprocess.check_output(["git", "-C", str(worktree), "rev-parse", "--abbrev-ref", "HEAD"], text=True).strip(),
            pr["branch"],
        )
        committed = subprocess.check_output(
            ["git", "-C", str(worktree), "show", "--name-only", "--format=", "HEAD"], text=True
        ).split()
        self.assertEqual(sorted(committed), sorted(remediation["files_changed"]))
        event_types = [e["type"] for e in self.store.events(engagement_id="eng_e2e_rem")]
        self.assertIn("pr.draft_created", event_types)

        # 3. Human approves the draft; finding becomes RETEST_REQUIRED (not changed by the agent).
        self.findings.transition(
            finding.finding_id, FindingStatus.RETEST_REQUIRED.value,
            actor="user:reviewer", reason="DRAFT_PR_APPROVED", run_id=self.result.run_id,
        )

        # 4. Clean rebuild from the proposed commit (fresh copy of the branch worktree, no state).
        clean = self.root / "clean-rebuild"
        shutil.copytree(worktree, clean, ignore=shutil.ignore_patterns(".git"))
        self.assertFalse((clean / ".git").exists())

        # 5. Independent clean retest.
        retest = RetestWorker(
            self.store, self.evidence, self.findings, roe=self.roe, signing_key=self.key,
            store_path=str(self.out / "aegis.db"),
        )
        outcome = retest.retest(
            finding.finding_id, source_root=clean, source_asset=SOURCE_ASSET,
            out_dir=self.root / "retest", actor="agent:retester",
        )
        self.assertEqual(outcome["outcome"], "FIXED", outcome)
        fixed = self.findings.get(finding.finding_id)
        self.assertEqual(fixed.status, "FIXED")
        self.assertEqual(fixed.proof_level, ProofLevel.REPRODUCED.value)
        self.assertTrue(fixed.retest_run_id)
        self.assertNotEqual(fixed.retest_run_id, self.result.run_id)
        self.assertTrue(outcome["evidence_refs"])
        wrapper = self.store.get("runs", fixed.retest_run_id)
        self.assertEqual(wrapper["kind"], "retest")
        self.assertEqual(wrapper["environment_digest"], fixed.retest_environment_digest)
        self.assertNotEqual(fixed.retest_environment_digest, finding.discovery_environment_digest)
        self.assertEqual(wrapper["comparison"]["discovery_digest"], finding.discovery_environment_digest)
        self.assertEqual(wrapper["source_run_id"], outcome["source_run_id"])
        self.assertIs(wrapper["comparison"]["source_changed"], True)
        # State machine used only FIX_READY / RETEST_REQUIRED / FIXED for remediation.
        transitions = [h["to"] for h in fixed.history if h.get("to")]
        self.assertIn("FIX_READY", transitions)
        self.assertIn("RETEST_REQUIRED", transitions)
        self.assertIn("FIXED", transitions)
        for ref in outcome["evidence_refs"]:
            artifact = self.store.get("evidence", ref)
            self.assertIsNotNone(artifact)
            self.assertTrue(self.evidence.verify(artifact))
            self.assertNotIn(ref, discovery_artifacts)
        # 6. Original run artifacts and evidence are intact and immutable in place.
        self.assertEqual((self.out / "run-manifest.json").read_bytes(), discovery_manifest)
        self.assertEqual((self.out / "findings.json").read_bytes(), discovery_findings)
        for ref, before in discovery_artifacts.items():
            self.assertEqual(self.store.get("evidence", ref), before)
            self.assertTrue(self.evidence.verify(before))
        discovery_run = self.store.get("runs", self.result.run_id)
        self.assertEqual(discovery_run["status"], "COMPLETED")
        # 7. No secret leaked into remediation, forge or retest outputs.
        for path in (self.root / "pr").glob("*"):
            if path.is_file():
                self.assertNotIn(LAB_SECRET, path.read_text(encoding="utf-8", errors="replace"))
        for record in self.store.list("remediations", engagement_id="eng_e2e_rem"):
            self.assertNotIn(LAB_SECRET, json.dumps(record))
        retest_dir = self.root / "retest"
        for path in retest_dir.rglob("*.json"):
            self.assertNotIn(LAB_SECRET, path.read_text(encoding="utf-8", errors="replace"))

    def test_original_source_is_never_modified_by_fix(self) -> None:
        source_hash = hashlib.sha256((self.source / "app.py").read_bytes()).hexdigest()
        worker = RemediationWorker(
            self.store, self.evidence, self.findings,
            sandbox_runner=LocalRunner(), work_root=self.root / "work",
        )
        record = worker.generate(self.finding.finding_id, source_root=self.source, source_asset=SOURCE_ASSET)
        self.assertEqual(record["status"], "VERIFIED")
        self.assertEqual(hashlib.sha256((self.source / "app.py").read_bytes()).hexdigest(), source_hash)
        self.assertNotEqual(
            hashlib.sha256((Path(record["worktree_dir"]) / "app.py").read_bytes()).hexdigest(), source_hash
        )


if __name__ == "__main__":
    unittest.main()
