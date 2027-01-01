"""CLI integration tests for prove, remediate (draft PR) and clean retest."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import generate_signing_key, save_signing_key
from aegis.evidence import EvidenceStore, save_artifact
from aegis.findings import FindingService
from aegis.models import FindingStatus, ProofLevel
from aegis.sandbox import probe_sandbox
from aegis.store import Store
from tests.test_runner import SOURCE_ASSET, SOURCE_ROOT, make_roe

REPO_ROOT = Path(__file__).resolve().parent.parent
LAB_SECRET = "sk-lab-not-a-real-key-0123456789"
UNSHARE_OK = probe_sandbox().get("backend") == "unshare"


def cli(*args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "aegis", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


class CliRemediationTests(unittest.TestCase):
    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_full_closed_loop_through_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = generate_signing_key("ed25519")
            key_path = root / "aegis.key"
            save_signing_key(key_path, key)
            roe = make_roe(key, engagement_id="eng_cli_rem", include=[SOURCE_ASSET, "127.0.0.1"], max_risk="R3")
            roe_path = root / "roe.json"
            roe_path.write_text(json.dumps(roe.to_dict()), encoding="utf-8")
            source = root / "source"
            shutil.copytree(SOURCE_ROOT, source)
            source_hash = hashlib.sha256((source / "app.py").read_bytes()).hexdigest()
            out = root / "discovery"
            proc = cli(
                "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
                "--source-asset", SOURCE_ASSET, "--source-root", str(source), "--fail-on", "high",
            )
            self.assertEqual(proc.returncode, 2, proc.stderr + proc.stdout[:300])
            store_path = out / "aegis.db"
            store = Store(store_path)
            evidence = EvidenceStore(out / "evidence-store")
            findings = FindingService(store, evidence)
            try:
                xss = next(
                    f for f in findings.list("eng_cli_rem") if f.location.get("rule_id") == "AEGIS-XSS-001"
                )
                sql = next(
                    f for f in findings.list("eng_cli_rem") if f.location.get("rule_id") == "AEGIS-SQL-001"
                )
                # Default scan keeps static findings at TRIAGE/CORROBORATED. This
                # fixture validates XSS with a separate independent verification
                # action/evidence before exercising the R3 proof and remediation loop.
                verification_ev = evidence.put(
                    json.dumps({"findings": []}).encode("utf-8"),
                    kind="tool_output", media_type="application/json",
                    engagement_id="eng_cli_rem", actor="agent:verifier",
                    source={"action_id": "act_independent_cli_fixture", "tool": "http.observe"},
                )
                save_artifact(store, verification_ev)
                xss = findings.transition(
                    xss.finding_id, FindingStatus.VALIDATED.value,
                    actor="agent:verifier", run_id="run_cli_fixture_verify",
                    proof_level=ProofLevel.REPRODUCED.value,
                    verification_evidence_refs=[verification_ev.evidence_id],
                    verification_action_id="act_independent_cli_fixture",
                )
                self.assertEqual(xss.status, FindingStatus.VALIDATED.value)
                xss_id = xss.finding_id

                # ---- R3 proof: two actions, each with its own strong approval ----
                proc = cli(
                    "prove", "prepare", "--roe", str(roe_path), "--key", str(key_path),
                    "--store", str(store_path), "--finding-id", xss_id, "--source-root", str(source),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                prepared = json.loads(proc.stdout)
                actions = prepared["actions"]
                self.assertEqual([a["role"] for a in actions], ["prover", "verifier"])
                self.assertEqual(len({a["action_id"] for a in actions}), 2)
                self.assertEqual(len({a["action_hash"] for a in actions}), 2)
                self.assertEqual(len({a["canary"] for a in actions}), 2)
                for entry in actions:
                    approve = cli(
                        "approve", "--store", str(store_path), "--roe", str(roe_path), "--key", str(key_path),
                        "--action-id", entry["action_id"], "--approved-by", "user_ops",
                        "--strength", "strong", "--ttl", "900",
                    )
                    self.assertEqual(approve.returncode, 0, approve.stderr)
                proc = cli(
                    "prove", "execute", "--roe", str(roe_path), "--key", str(key_path),
                    "--store", str(store_path), "--finding-id", xss_id, "--source-root", str(source),
                    "--action-id-prover", actions[0]["action_id"],
                    "--action-id-verifier", actions[1]["action_id"],
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[:400])
                proof = json.loads(proc.stdout)
                self.assertEqual(proof["status"], "proved")
                self.assertEqual(proof["proof_level"], "IMPACT_DEMONSTRATED")
                self.assertEqual(len(set(proof["action_ids"])), 2)
                proved = findings.get(xss_id)
                self.assertEqual(proved.status, FindingStatus.VALIDATED.value)
                self.assertEqual(proved.proof_level, ProofLevel.IMPACT_DEMONSTRATED.value)

                # ---- Remediate and publish a local draft PR ----
                rem_out = root / "remediation"
                proc = cli(
                    "remediate", "--roe", str(roe_path), "--key", str(key_path), "--store", str(store_path),
                    "--out", str(rem_out), "--finding-id", xss_id, "--source-asset", SOURCE_ASSET,
                    "--source-root", str(source), "--publish", "local",
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[:400])
                record = json.loads(proc.stdout)
                self.assertEqual(record["status"], "PUBLISHED")
                pr = record["pr"]
                self.assertTrue(pr["draft"])
                self.assertFalse(pr["merged"])
                self.assertFalse(pr["pushed"])
                self.assertTrue(pr["branch"].startswith("aegis/fix-"))
                self.assertTrue(Path(pr["pr_body_path"]).is_file())
                self.assertNotIn(LAB_SECRET, proc.stdout)
                self.assertEqual(findings.get(xss_id).status, FindingStatus.FIX_READY.value)
                self.assertEqual(hashlib.sha256((source / "app.py").read_bytes()).hexdigest(), source_hash)

                # ---- Human review then clean retest ----
                findings.transition(
                    xss_id, FindingStatus.RETEST_REQUIRED.value, actor="user:reviewer",
                    reason="DRAFT_PR_APPROVED", run_id=proved.discovered_run_id,
                )
                clean = root / "clean-rebuild"
                shutil.copytree(Path(record["worktree_dir"]), clean, ignore=shutil.ignore_patterns(".git"))
                proc = cli(
                    "retest", "--roe", str(roe_path), "--key", str(key_path), "--store", str(store_path),
                    "--out", str(root / "retest"), "--finding-id", xss_id, "--source-asset", SOURCE_ASSET,
                    "--source-root", str(clean),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout[:400])
                outcome = json.loads(proc.stdout)
                self.assertEqual(outcome["outcome"], "FIXED")
                fixed = findings.get(xss_id)
                self.assertEqual(fixed.status, FindingStatus.FIXED.value)
                self.assertTrue(fixed.retest_run_id)
                self.assertNotEqual(fixed.retest_run_id, fixed.discovered_run_id)
                self.assertTrue(outcome["evidence_refs"])

                # ---- Retesting a finding that is not RETEST_REQUIRED is invalid input ----
                proc = cli(
                    "retest", "--roe", str(roe_path), "--key", str(key_path), "--store", str(store_path),
                    "--out", str(root / "retest-bad"), "--finding-id", sql.finding_id,
                    "--source-asset", SOURCE_ASSET, "--source-root", str(clean),
                )
                self.assertEqual(proc.returncode, 5)
                self.assertIn("FINDING_NOT_RETEST_REQUIRED", proc.stderr)
            finally:
                store.close()

    def test_remediate_rejects_unvalidated_finding_and_bad_roe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = generate_signing_key("ed25519")
            key_path = root / "aegis.key"
            save_signing_key(key_path, key)
            roe = make_roe(key, engagement_id="eng_cli_rem_bad", include=[SOURCE_ASSET])
            roe_path = root / "roe.json"
            roe_path.write_text(json.dumps(roe.to_dict()), encoding="utf-8")
            out = root / "out"
            proc = cli("run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
                       "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "critical")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proc = cli(
                "remediate", "--roe", str(roe_path), "--key", str(key_path), "--store", str(out / "aegis.db"),
                "--out", str(root / "rem"), "--finding-id", "fnd_missing",
                "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
            )
            self.assertEqual(proc.returncode, 5)
            self.assertIn("FINDING_NOT_FOUND", proc.stderr)

            # Tampered RoE is a policy denial.
            bad = json.loads(roe_path.read_text(encoding="utf-8"))
            bad["assets"]["include"].append("evil.example")
            bad_path = root / "bad-roe.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            proc = cli(
                "remediate", "--roe", str(bad_path), "--key", str(key_path), "--store", str(out / "aegis.db"),
                "--out", str(root / "rem"), "--finding-id", "fnd_missing",
                "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
            )
            self.assertEqual(proc.returncode, 3, proc.stderr)


if __name__ == "__main__":
    unittest.main()
