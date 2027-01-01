"""Tests for the independent clean-retest workflow."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from aegis.evidence import EvidenceStore, save_artifact
from aegis.findings import FindingService
from aegis.models import FindingStatus, ProofLevel
from aegis.remediation import RemediationError, RemediationWorker
from aegis.retest import RetestWorker
from aegis.roe import generate_key
from aegis.runner import run_scan
from aegis.store import Store
from tests.test_remediation import LocalRunner
from tests.test_runner import ALL_TOOLS, SOURCE_ASSET, SOURCE_ROOT, LabServer, make_roe

INCLUDE_BOTH = [SOURCE_ASSET, "127.0.0.1"]


class RetestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.key = generate_key()
        self._stores: list[Store] = []
        self._labs: list[LabServer] = []

    def tearDown(self) -> None:
        for lab in self._labs:
            lab.__exit__(None, None, None)
        for store in self._stores:
            store.close()
        self.tmp.cleanup()

    def _discover(self, engagement: str, *, target_url: str | None = None) -> dict:
        source = self.root / f"source-{engagement}"
        shutil.copytree(SOURCE_ROOT, source)
        out = self.root / f"out-{engagement}"
        roe = make_roe(self.key, engagement_id=engagement, include=INCLUDE_BOTH)
        result = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=out,
            source_asset=SOURCE_ASSET, source_root=source, target_url=target_url, fail_on="high",
        )
        self.assertEqual(result.status, "COMPLETED")
        store = Store(out / "aegis.db")
        self._stores.append(store)
        evidence = EvidenceStore(out / "evidence-store")
        findings = FindingService(store, evidence)
        finding = next(
            f for f in findings.list(engagement) if f.location.get("rule_id") == "AEGIS-XSS-001"
        )
        # The default scan now honestly keeps static code.scan findings at
        # TRIAGE/CORROBORATED. This fixture supplies a fresh independent
        # verification action/evidence so the retest/remediation workflow itself
        # can be tested without weakening production proof semantics.
        verification_ev = evidence.put(
            json.dumps({"findings": []}).encode("utf-8"),
            kind="tool_output", media_type="application/json",
            engagement_id=engagement, actor="agent:verifier",
            source={"action_id": "act_independent_retest_fixture", "tool": "http.observe"},
        )
        save_artifact(store, verification_ev)
        finding = findings.transition(
            finding.finding_id, FindingStatus.VALIDATED.value,
            actor="agent:verifier", run_id=result.run_id,
            proof_level=ProofLevel.REPRODUCED.value,
            verification_evidence_refs=[verification_ev.evidence_id],
            verification_action_id="act_independent_retest_fixture",
        )
        self.assertEqual(finding.status, "VALIDATED")
        self.assertEqual(finding.proof_level, ProofLevel.REPRODUCED.value)
        return {
            "source": source, "out": out, "store": store, "evidence": evidence,
            "findings": findings, "finding": finding, "roe": roe, "run_id": result.run_id,
        }

    def _fix_and_move_to_retest(self, ctx: dict) -> dict:
        worker = RemediationWorker(
            ctx["store"], ctx["evidence"], ctx["findings"], sandbox_runner=LocalRunner(),
            work_root=self.root / "work",
        )
        record = worker.generate(ctx["finding"].finding_id, source_root=ctx["source"], source_asset=SOURCE_ASSET)
        self.assertEqual(record["status"], "VERIFIED", record.get("reason"))
        self.assertEqual(ctx["findings"].get(ctx["finding"].finding_id).status, "FIX_READY")
        updated = ctx["findings"].transition(
            ctx["finding"].finding_id, FindingStatus.RETEST_REQUIRED.value,
            actor="user:reviewer", reason="DRAFT_PR_APPROVED_FOR_RETEST", run_id=ctx["run_id"],
        )
        self.assertEqual(updated.status, "RETEST_REQUIRED")
        return record

    def _worker(self, ctx: dict, **kwargs) -> RetestWorker:
        return RetestWorker(
            ctx["store"], ctx["evidence"], ctx["findings"],
            roe=ctx["roe"], signing_key=self.key, store_path=str(ctx["out"] / "aegis.db"), **kwargs,
        )


class RetestTests(RetestBase):
    def test_fixed_clean_copy_transitions_to_fixed_with_fresh_evidence(self) -> None:
        ctx = self._discover("eng_rt_fixed")
        finding = ctx["finding"]
        discovery_refs = list(finding.evidence_refs)
        discovery_digest = finding.discovery_environment_digest
        self.assertTrue(discovery_digest)
        record = self._fix_and_move_to_retest(ctx)
        fixed_clean = self.root / "fixed-clean"
        shutil.copytree(record["worktree_dir"], fixed_clean)
        retest_out = self.root / "retests-fixed"

        result = self._worker(ctx).retest(
            finding.finding_id, source_root=fixed_clean, source_asset=SOURCE_ASSET,
            out_dir=retest_out, actor="agent:retester",
        )
        self.assertEqual(result["outcome"], "FIXED", result)
        self.assertEqual(result["finding_status"], "FIXED")
        updated = ctx["findings"].get(finding.finding_id)
        self.assertEqual(updated.status, "FIXED")
        self.assertEqual(updated.proof_level, ProofLevel.REPRODUCED.value)
        self.assertTrue(updated.retest_run_id)
        self.assertNotEqual(updated.retest_run_id, finding.discovered_run_id)
        # The stored retest digest is the real retest digest, not the discovery digest.
        self.assertNotEqual(updated.retest_environment_digest, discovery_digest)
        self.assertTrue(result["evidence_refs"])
        for ref in result["evidence_refs"]:
            self.assertNotIn(ref, discovery_refs)
            self.assertIn(ref, updated.evidence_refs)
            artifact = ctx["store"].get("evidence", ref)
            self.assertIsNotNone(artifact)
            self.assertTrue(ctx["evidence"].verify(artifact))
            self.assertEqual(artifact["engagement_id"], "eng_rt_fixed")
            self.assertTrue((artifact.get("source") or {}).get("action_id"))
        # Both the wrapper retest run and the scan output exist; original artifacts remain.
        wrapper = ctx["store"].get("runs", updated.retest_run_id)
        self.assertEqual(wrapper["status"], "COMPLETED")
        self.assertEqual(wrapper["kind"], "retest")
        self.assertEqual(wrapper["environment_digest"], updated.retest_environment_digest)
        self.assertEqual(wrapper["retest_environment_digest"], wrapper["environment_digest"])
        self.assertNotEqual(wrapper["environment_digest"], discovery_digest)
        self.assertTrue(wrapper["source_run_id"])
        self.assertEqual(wrapper["source_run_id"], wrapper["scan_run_id"])
        self.assertTrue((retest_out / f"retest-{wrapper['source_run_id']}" / "run-manifest.json").is_file())
        comparison = wrapper["comparison"]
        for key in ("asset_match", "target_url_match", "tool_versions_match", "source_changed"):
            self.assertIs(comparison[key], True, key)
        self.assertEqual(comparison["discovery_digest"], discovery_digest)
        self.assertEqual(comparison["retest_digest"], wrapper["environment_digest"])
        self.assertNotEqual(comparison["discovery_source_digest"], comparison["retest_source_digest"])
        scan_run = ctx["store"].get("runs", wrapper["source_run_id"])
        self.assertIsNotNone(scan_run)
        self.assertEqual(scan_run["status"], "COMPLETED")
        self.assertEqual(scan_run["environment_digest"], comparison["retest_digest"])
        self.assertTrue((ctx["out"] / "run-manifest.json").is_file())
        self.assertTrue((ctx["out"] / "findings.json").is_file())
        discovery_doc = ctx["store"].get("runs", finding.discovered_run_id)
        self.assertEqual(discovery_doc["status"], "COMPLETED")
        # Original evidence refs stayed on the finding; rediscovery/retest evidence was appended.
        self.assertTrue(set(discovery_refs).issubset(set(updated.evidence_refs)))
        event_types = [e["type"] for e in ctx["store"].events(engagement_id="eng_rt_fixed")]
        self.assertIn("retest.started", event_types)
        self.assertIn("retest.completed", event_types)
        self.assertEqual((updated.history[-1]["to"]), "FIXED")
        self.assertEqual(updated.history[-1]["reason"], "RETEST_CLEAN_FIXED")

    def test_unfixed_copy_static_probe_cannot_confirm(self) -> None:
        ctx = self._discover("eng_rt_still")
        finding = ctx["finding"]
        self._fix_and_move_to_retest(ctx)
        unfixed = self.root / "unfixed-clean"
        shutil.copytree(ctx["source"], unfixed)
        result = self._worker(ctx).retest(
            finding.finding_id, source_root=unfixed, source_asset=SOURCE_ASSET,
            out_dir=self.root / "retests-still",
        )
        self.assertEqual(result["outcome"], "CANNOT_CONFIRM", result)
        self.assertEqual(result["reason"], "STATIC_HIT_REMAINS")
        updated = ctx["findings"].get(finding.finding_id)
        self.assertEqual(updated.status, FindingStatus.CANNOT_CONFIRM.value)
        self.assertNotEqual(updated.status, "FIXED")
        self.assertTrue(result["probe_evidence_refs"])

    def test_changed_source_with_static_hit_remains_cannot_confirm(self) -> None:
        ctx = self._discover("eng_rt_static_remains")
        self._fix_and_move_to_retest(ctx)
        vulnerable_copy = self.root / "still-vulnerable"
        shutil.copytree(ctx["source"], vulnerable_copy)
        # Change the source tree (add a harmless comment) while keeping the
        # original static XSS sink line intact. The static hit remains, so it
        # can neither validate reproduction nor prove FIXED.
        target = vulnerable_copy / "app.py"
        target.write_text(target.read_text(encoding="utf-8") + "\n# harmless change\n", encoding="utf-8")
        outcome = self._worker(ctx).retest(
            ctx["finding"].finding_id, source_root=vulnerable_copy, source_asset=SOURCE_ASSET,
            actor="user:reviewer", out_dir=self.root / "retests-static-remains",
        )
        self.assertEqual(outcome["outcome"], "CANNOT_CONFIRM", outcome)
        final = ctx["findings"].get(ctx["finding"].finding_id)
        self.assertNotEqual(final.status, "FIXED")
        self.assertEqual(final.status, "CANNOT_CONFIRM")

    def test_environment_mismatch_cannot_confirm(self) -> None:
        with LabServer() as lab:
            ctx = self._discover("eng_rt_env", target_url=lab.url)
        finding = ctx["finding"]
        record = self._fix_and_move_to_retest(ctx)
        fixed_clean = self.root / "fixed-env"
        shutil.copytree(record["worktree_dir"], fixed_clean)
        # Retest without the discovery target URL: target_url differs from discovery.
        result = self._worker(ctx).retest(
            finding.finding_id, source_root=fixed_clean, source_asset=SOURCE_ASSET,
            out_dir=self.root / "retests-env", target_url=None,
        )
        self.assertEqual(result["outcome"], "CANNOT_CONFIRM", result)
        self.assertEqual(result["reason"], "ENVIRONMENT_MISMATCH")
        updated = ctx["findings"].get(finding.finding_id)
        self.assertEqual(updated.status, "CANNOT_CONFIRM")
        self.assertNotEqual(updated.status, "FIXED")
        self.assertIn("ENVIRONMENT_MISMATCH", updated.history[-1]["reason"])

    def test_explicit_environment_digest_mismatch_cannot_confirm(self) -> None:
        ctx = self._discover("eng_rt_digest")
        finding = ctx["finding"]
        record = self._fix_and_move_to_retest(ctx)
        fixed_clean = self.root / "fixed-digest"
        shutil.copytree(record["worktree_dir"], fixed_clean)
        result = self._worker(ctx).retest(
            finding.finding_id, source_root=fixed_clean, source_asset=SOURCE_ASSET,
            out_dir=self.root / "retests-digest", environment_digest="sha256:wrong",
        )
        self.assertEqual(result["outcome"], "CANNOT_CONFIRM", result)
        self.assertEqual(result["reason"], "ENVIRONMENT_MISMATCH")
        self.assertEqual(ctx["findings"].get(finding.finding_id).status, "CANNOT_CONFIRM")

    def test_incomplete_retest_run_cannot_confirm(self) -> None:
        ctx = self._discover("eng_rt_incomplete")
        finding = ctx["finding"]
        self._fix_and_move_to_retest(ctx)
        fixed_clean = self.root / "fixed-incomplete"
        shutil.copytree(ctx["source"], fixed_clean)

        def denied_scan(**kwargs):
            return SimpleNamespace(run_id=kwargs.get("run_id"), engagement_id="eng_rt_incomplete",
                                   status="denied", exit_code=3, out_dir=str(kwargs.get("out_dir")))

        worker = self._worker(ctx, run_scan_fn=denied_scan)
        result = worker.retest(
            finding.finding_id, source_root=fixed_clean, source_asset=SOURCE_ASSET,
            out_dir=self.root / "retests-incomplete",
        )
        self.assertEqual(result["outcome"], "CANNOT_CONFIRM", result)
        self.assertEqual(result["reason"], "RETEST_RUN_INCOMPLETE")
        updated = ctx["findings"].get(finding.finding_id)
        self.assertEqual(updated.status, "CANNOT_CONFIRM")
        self.assertNotEqual(updated.status, "FIXED")

    def test_finding_must_be_retest_required(self) -> None:
        ctx = self._discover("eng_rt_pre")
        finding = ctx["finding"]
        with self.assertRaises(RemediationError) as exc_ctx:
            self._worker(ctx).retest(
                finding.finding_id, source_root=ctx["source"], source_asset=SOURCE_ASSET,
                out_dir=self.root / "retests-pre",
            )
        self.assertEqual(exc_ctx.exception.code, "FINDING_NOT_RETEST_REQUIRED")
        self.assertEqual(ctx["findings"].get(finding.finding_id).status, "VALIDATED")

    def test_retest_does_not_modify_original_source(self) -> None:
        ctx = self._discover("eng_rt_untouched")
        finding = ctx["finding"]
        record = self._fix_and_move_to_retest(ctx)
        original_hash = __import__("hashlib").sha256((ctx["source"] / "app.py").read_bytes()).hexdigest()
        fixed_clean = self.root / "fixed-untouched"
        shutil.copytree(record["worktree_dir"], fixed_clean)
        fixed_before = {p.relative_to(fixed_clean).as_posix(): p.read_bytes()
                        for p in fixed_clean.rglob("*") if p.is_file()}
        self._worker(ctx).retest(
            finding.finding_id, source_root=fixed_clean, source_asset=SOURCE_ASSET,
            out_dir=self.root / "retests-untouched",
        )
        original_after = __import__("hashlib").sha256((ctx["source"] / "app.py").read_bytes()).hexdigest()
        self.assertEqual(original_hash, original_after)
        fixed_after = {p.relative_to(fixed_clean).as_posix(): p.read_bytes()
                       for p in fixed_clean.rglob("*") if p.is_file()}
        self.assertEqual(fixed_before, fixed_after)
        # The generated scan output exists under the retest directory, not in the clean tree.
        self.assertFalse(any("run-manifest.json" in name for name in fixed_after))


if __name__ == "__main__":
    unittest.main()
