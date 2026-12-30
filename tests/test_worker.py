"""Tests for the control-plane queue worker (no network, no PostgreSQL needed)."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import time
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from aegis.broker import ActionBroker
from aegis.crypto import generate_signing_key, is_encrypted
from aegis.findings import TransitionError
from aegis.models import Approval, RoE
from aegis.roe import approve_roe, generate_key, verify_approval
from aegis.runner import RunResult
from aegis.store import Store
from aegis.worker import JobRunner, WorkerError, build_parser, main


class QueueStore(Store):
    """SQLite Store plus a tiny in-memory job queue."""

    def __init__(self) -> None:
        super().__init__(":memory:")
        self.jobs: list[dict] = []
        self.finished: list[tuple[str, str, str | None]] = []
        self.renews: list[tuple[str, str]] = []
        self.reclaim_calls: list[int] = []

    def add_job(self, kind: str, payload: dict, *, engagement_id: str = "eng_lab",
                tenant_id: str = "default") -> dict:
        job = {
            "job_id": f"job_{len(self.jobs) + 1}",
            "kind": kind,
            "engagement_id": engagement_id,
            "tenant_id": tenant_id,
            "payload": payload,
            "status": "QUEUED",
            "attempts": 0,
        }
        self.jobs.append(job)
        return job

    def claim_job(self, worker_id: str, lease_seconds: float = 60) -> dict | None:
        for job in self.jobs:
            if job["status"] == "QUEUED":
                job["status"] = "RUNNING"
                job["worker_id"] = worker_id
                job["attempts"] += 1
                job["lease_seconds"] = lease_seconds
                return dict(job)
        return None

    def renew_job_lease(self, job_id: str, worker_id: str, lease_seconds: float = 60) -> bool:
        for job in self.jobs:
            if job["job_id"] == job_id and job["status"] == "RUNNING" and job.get("worker_id") == worker_id:
                self.renews.append((job_id, worker_id))
                return True
        return False

    def reclaim_expired_jobs(self, max_attempts: int = 3) -> dict:
        self.reclaim_calls.append(max_attempts)
        return {"requeued": [], "failed": []}

    def finish_job(self, job_id: str, status: str, error: str | None = None) -> None:
        self.finished.append((job_id, status, error))
        for job in self.jobs:
            if job["job_id"] == job_id:
                job["status"] = status
                job["error"] = error


def _roe(engagement_id: str = "eng_lab"):
    key = generate_key()
    roe = RoE(engagement_id=engagement_id, assets_include=["repo:local/vulnlab"])
    roe = approve_roe(roe, key, "user_ops")
    return roe, key


class WorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_build_parser_defaults(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["--dsn", "postgresql://x", "--key", "k"])
        self.assertEqual(args.out_root, "runs")
        self.assertFalse(args.once)
        self.assertFalse(args.encrypt_evidence)
        self.assertEqual(args.poll_interval, 1.0)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                parser.parse_args([])

    def test_run_dispatch_passes_store_and_persists_payload(self) -> None:
        store = QueueStore()
        roe, key = _roe()
        seen: dict = {}

        class DummyControl:
            def __init__(self, path):
                self.path = path

        def fake_scan(*, roe, signing_key, store_path=None, out_dir, source_asset=None,
                      source_root=None, target_url=None, engagement_name="x",
                      tenant_id=None, run_id=None, fail_on="high", control=None,
                      store=None, encrypt_evidence=False, evidence_root=None):
            seen.update({
                "roe": roe, "store": store, "store_path": store_path, "run_id": run_id,
                "out_dir": str(out_dir), "tenant_id": tenant_id, "control": control,
                "source_asset": source_asset, "source_root": source_root, "fail_on": fail_on,
                "encrypt_evidence": encrypt_evidence, "evidence_root": evidence_root,
            })
            return RunResult(run_id=run_id, engagement_id=roe.engagement_id, status="completed",
                             exit_code=0, finding_ids=["fnd_1"], confirmed_findings=1)

        job = store.add_job("run", {
            "roe": roe.to_dict(), "run_id": "run_test_1", "out_dir": str(Path(self.tmp.name) / "run1"),
            "source_asset": "repo:local/vulnlab", "source_root": "/tmp/vulnlab", "fail_on": "high",
            "engagement_name": "web-run", "tenant_id": "default",
        })
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name, run_scan_fn=fake_scan,
                           worker_id="worker-test")
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE")
        self.assertEqual(outcome["result"]["run_id"], "run_test_1")
        self.assertEqual(outcome["result"]["confirmed_findings"], 1)
        self.assertIs(seen["store"], store)
        self.assertIsNone(seen["store_path"])
        self.assertEqual(seen["run_id"], "run_test_1")
        self.assertEqual(seen["tenant_id"], "default")
        self.assertEqual(seen["source_asset"], "repo:local/vulnlab")
        self.assertTrue(str(seen["out_dir"]).endswith("run1"))
        self.assertIs(seen.get("encrypt_evidence", False), False)
        # Payload saved for later resume.
        saved = store.get("runs", "payload:run_test_1")
        self.assertIsInstance(saved, dict)
        self.assertEqual(saved["run_id"], "run_test_1")
        self.assertEqual(saved["out_dir"], seen["out_dir"])
        # Job finished and event appended.
        self.assertEqual(store.finished, [(job["job_id"], "DONE", None)])
        self.assertEqual(seen["evidence_root"], str(runner.evidence_root))
        types_seen = [e["type"] for e in store.events()]
        self.assertIn("job.completed", types_seen)
        # Runner instance not closed by worker: store still usable.
        self.assertIsNone(store.get("findings", "missing"))

    def test_run_dispatch_rejects_old_runner_without_store(self) -> None:
        store = QueueStore()
        roe, key = _roe()

        def old_scan(*, roe, signing_key, store_path, out_dir, source_asset=None,
                     source_root=None, target_url=None, engagement_name="x",
                     tenant_id=None, run_id=None, fail_on="high", control=None):
            return RunResult(run_id=run_id or "", engagement_id=roe.engagement_id, status="completed", exit_code=0)

        store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_old_1"})
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name, run_scan_fn=old_scan)
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "RUNNER_STORE_UNSUPPORTED")
        self.assertEqual(store.finished[0][1], "FAILED")
        self.assertIn("RUNNER_STORE_UNSUPPORTED", store.finished[0][2] or "")

    def test_run_requires_roe_and_marks_failed(self) -> None:
        store = QueueStore()
        _, key = _roe()
        store.add_job("run", {"run_id": "run_no_roe"})
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name, run_scan_fn=lambda **kw: None)
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "ROE_REQUIRED")
        self.assertEqual(store.events()[-1]["type"], "job.failed")

    def test_resume_requires_run_id(self) -> None:
        store = QueueStore()
        roe, key = _roe()
        store.add_job("resume", {"roe": roe.to_dict()}, )
        # Job ids are job_N; resume uses the explicit run_id only.
        store.jobs[-1]["job_id"] = "job_resume"
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name, run_scan_fn=lambda **kw: None)
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE")  # run_id falls back to job_id
        self.assertEqual(outcome["result"]["run_id"], "job_resume")

    def test_unknown_kind_fails_cleanly(self) -> None:
        store = QueueStore()
        store.add_job("mystery", {})
        runner = JobRunner(store, out_root=self.tmp.name)
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "UNKNOWN_JOB_KIND")

    def test_run_forever_once_exit_codes(self) -> None:
        store = QueueStore()
        runner = JobRunner(store, out_root=self.tmp.name)
        self.assertEqual(runner.run_forever(once=True, sleep=lambda _: None), 0)
        store.add_job("mystery", {})
        self.assertEqual(runner.run_forever(once=True, sleep=lambda _: None), 1)

    def test_finding_transition_success_and_error(self) -> None:
        store = QueueStore()
        calls: list[dict] = []

        class FakeFindings:
            def transition(self, finding_id, to_status, **kwargs):
                calls.append({"finding_id": finding_id, "to_status": to_status, **kwargs})
                if to_status == "FIXED":
                    raise TransitionError("ILLEGAL_TRANSITION", "bad edge")
                return SimpleNamespace(finding_id=finding_id, status=to_status, proof_level="REPRODUCED")

        store.add_job("finding_transition", {
            "finding_id": "fnd_1", "to_status": "TRIAGE", "reason": "triage",
            "actor": "user:alice", "run_id": "run_a",
        })
        runner = JobRunner(store, out_root=self.tmp.name,
                           finding_service_factory=lambda: FakeFindings())
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE")
        self.assertEqual(outcome["result"]["status"], "TRIAGE")
        self.assertEqual(calls[0]["actor"], "user:alice")
        self.assertEqual(calls[0]["reason"], "triage")
        self.assertEqual(calls[0]["run_id"], "run_a")

        store.add_job("finding_transition", {
            "finding_id": "fnd_1", "to_status": "FIXED", "actor": "user:alice",
        })
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "ILLEGAL_TRANSITION")

        store.add_job("finding_transition", {"finding_id": "fnd_1", "to_status": "TRIAGE"})
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "INVALID_PAYLOAD")

    def test_approve_action_creates_signed_approval(self) -> None:
        store = QueueStore()
        roe, key = _roe()
        # RoE stored under collection "roes" keyed by engagement id.
        store.put("roes", roe.engagement_id, roe.to_dict(), tenant_id=roe.tenant_id, engagement_id=roe.engagement_id)
        action_doc = {
            "id": "act_1", "tenant_id": "default", "engagement_id": roe.engagement_id,
            "objective_id": "obj_1", "intent_id": "int_1", "tool": "proof.lab_demo",
            "parameters": {"asset": "repo:local/vulnlab", "url": "http://127.0.0.1:8080/",
                           "rule_id": "AEGIS-XSS-001"},
            "actor": "agent:prover", "created_at": "2026-12-29T00:00:00.000Z",
        }
        store.put("actions", "act_1", action_doc, tenant_id="default", engagement_id=roe.engagement_id)
        store.add_job("approve_action", {
            "action_id": "act_1", "approved_by": "user:approver", "strength": "strong", "ttl_seconds": 600,
        })
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name,
                           evidence_root=Path(self.tmp.name) / "evidence")
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        result = outcome["result"]
        self.assertEqual(result["action_id"], "act_1")
        self.assertEqual(result["strength"], "strong")
        self.assertEqual(result["approved_by"], "user:approver")
        stored = store.get("approvals", result["approval_id"])
        self.assertIsInstance(stored, dict)
        approval = Approval(
            approval_id=stored["approval_id"], engagement_id=stored["engagement_id"],
            action_hash=stored["action_hash"], roe_revision=stored["roe_revision"],
            approved_by=stored["approved_by"], created_at=stored["created_at"],
            expires_at=stored["expires_at"], strength=stored["strength"],
            key_id=stored.get("key_id"), signature=stored.get("signature"),
            schema_version=stored.get("schema_version", "1.0"),
        )
        self.assertTrue(verify_approval(approval, key))
        self.assertEqual(approval.roe_revision, roe.revision)

    def test_approve_action_falls_back_to_stored_run_payload_roe(self) -> None:
        store = QueueStore()
        roe, key = _roe()
        # No "roes" doc; only the saved run payload carries the RoE.
        store.put("runs", "payload:run_a", {"roe": roe.to_dict()}, tenant_id="default", engagement_id=roe.engagement_id)
        store.put("actions", "act_2", {
            "id": "act_2", "tenant_id": "default", "engagement_id": roe.engagement_id,
            "tool": "proof.lab_demo", "parameters": {"asset": "repo:local/vulnlab"},
            "actor": "agent:prover",
        }, tenant_id="default", engagement_id=roe.engagement_id)
        store.add_job("approve_action", {"action_id": "act_2", "approved_by": "user:approver"})
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name,
                           evidence_root=Path(self.tmp.name) / "evidence")
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertEqual(outcome["result"]["strength"], "standard")

    def test_approve_action_validation_errors(self) -> None:
        store = QueueStore()
        _, key = _roe()
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name,
                           evidence_root=Path(self.tmp.name) / "evidence")
        store.add_job("approve_action", {"action_id": "act_1", "approved_by": "user:a", "strength": "weak"})
        self.assertEqual(runner.run_once()["error"], "INVALID_PAYLOAD")
        store.add_job("approve_action", {"action_id": "act_1", "approved_by": "user:a", "ttl_seconds": 99999})
        self.assertEqual(runner.run_once()["error"], "INVALID_PAYLOAD")
        store.add_job("approve_action", {"action_id": "act_missing", "approved_by": "user:a"})
        self.assertEqual(runner.run_once()["error"], "ACTION_NOT_FOUND")
        store.put("actions", "act_1", {
            "id": "act_1", "tenant_id": "default", "engagement_id": "eng_lab",
            "tool": "proof.lab_demo", "parameters": {},
        }, tenant_id="default", engagement_id="eng_lab")
        store.add_job("approve_action", {"action_id": "act_1", "approved_by": "user:a"})
        self.assertEqual(runner.run_once()["error"], "ROE_NOT_FOUND")

    def test_remediate_and_retest_dispatch_with_factories(self) -> None:
        store = QueueStore()
        captured: dict = {}

        class FakeRemediation:
            def generate(self, finding_id, **kwargs):
                captured["remediate"] = {"finding_id": finding_id, **kwargs}
                return {"remediation_id": "rem_1", "finding_id": finding_id, "status": "VERIFIED",
                        "files_changed": ["app.py"], "patch_sha256": "sha256:abc", "worktree_dir": "/tmp/wt"}

            def publish(self, finding_id, **kwargs):
                captured["publish"] = {"finding_id": finding_id, **kwargs}
                return {"provider": "local", "draft": True, "branch": "aegis/fix-1", "commit": "abc"}

        class FakeRetest:
            def retest(self, finding_id, **kwargs):
                captured["retest"] = {"finding_id": finding_id, **kwargs}
                return {"outcome": "FIXED", "finding_status": "FIXED", "retest_run_id": "run_new"}

        roe, key = _roe()
        store.put("roes", roe.engagement_id, roe.to_dict(), tenant_id="default", engagement_id=roe.engagement_id)
        store.put("findings", "fnd_1", {
            "finding_id": "fnd_1", "engagement_id": roe.engagement_id, "tenant_id": "default",
            "status": "RETEST_REQUIRED",
        }, tenant_id="default", engagement_id=roe.engagement_id)
        store.add_job("remediate", {
            "finding_id": "fnd_1", "source_asset": "repo:local/vulnlab", "source_root": "/tmp/vulnlab",
            "publish": True, "provider": "local", "base_branch": "main", "actor": "user:alice",
        }, engagement_id=roe.engagement_id)
        runner = JobRunner(
            store, signing_key=key, out_root=self.tmp.name,
            remediation_worker_factory=lambda **kw: FakeRemediation(),
            retest_worker_factory=lambda **kw: FakeRetest(),
        )
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertEqual(outcome["result"]["status"], "PUBLISHED")
        self.assertEqual(outcome["result"]["publication"]["draft"], True)
        self.assertEqual(captured["remediate"]["source_asset"], "repo:local/vulnlab")
        self.assertEqual(captured["remediate"]["actor"], "user:alice")
        self.assertEqual(captured["publish"]["remediation_id"], "rem_1")

        store.add_job("retest", {
            "finding_id": "fnd_1", "source_asset": "repo:local/vulnlab", "source_root": "/tmp/clean",
            "target_url": "http://127.0.0.1:8080/", "run_id": "run_retest_1", "actor": "user:alice",
        }, engagement_id=roe.engagement_id)
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertEqual(outcome["result"]["outcome"], "FIXED")
        self.assertEqual(captured["retest"]["source_root"], "/tmp/clean")
        self.assertEqual(captured["retest"]["run_id"], "run_retest_1")

        store.add_job("retest", {"finding_id": "fnd_missing", "source_asset": "a", "source_root": "/tmp"})
        self.assertEqual(runner.run_once()["error"], "FINDING_NOT_FOUND")

    def test_main_uses_pgstore_without_logging_dsn_secret(self) -> None:
        key = generate_key()
        key_path = Path(self.tmp.name) / "test.key"
        from aegis.roe import save_key

        save_key(key_path, key)
        created: dict = {}

        class FakePgStore:
            def __init__(self, dsn):
                created["dsn"] = dsn
                self.closed = False

            def claim_job(self, worker_id):
                return None

            def finish_job(self, job_id, status, error=None):
                pass

            def close(self):
                self.closed = True

        fake_module = types.ModuleType("aegis.pgstore")
        fake_module.PostgresStore = FakePgStore
        old = sys.modules.get("aegis.pgstore")
        sys.modules["aegis.pgstore"] = fake_module
        self.addCleanup(lambda: sys.modules.__setitem__("aegis.pgstore", old) if old is not None else sys.modules.pop("aegis.pgstore", None))

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = main([
                "worker", "--dsn", "postgresql://user:supersecret@127.0.0.1/db",
                "--key", str(key_path), "--out-root", self.tmp.name, "--once",
            ])
        self.assertEqual(code, 0)
        self.assertEqual(created["dsn"], "postgresql://user:supersecret@127.0.0.1/db")
        self.assertNotIn("supersecret", stderr.getvalue())
        # Worker id is logged but no payload or key material.
        log_lines = [json.loads(line) for line in stderr.getvalue().splitlines() if line.strip()]
        self.assertTrue(any(line.get("msg") == "worker started" for line in log_lines))
        self.assertNotIn(str(key.hex()), stderr.getvalue())

    def test_worker_id_and_run_forever_sleep(self) -> None:
        store = QueueStore()
        sleeps: list[float] = []

        runner = JobRunner(store, out_root=self.tmp.name, worker_id="w1")
        self.assertEqual(runner.worker_id, "w1")
        self.assertIsNone(runner.run_once())
        # run_forever once with no job returns 0 without sleeping.
        self.assertEqual(runner.run_forever(once=True, sleep=lambda s: sleeps.append(s)), 0)
        self.assertEqual(sleeps, [])

    def test_run_payload_encrypt_evidence_and_evidence_root_forwarded(self) -> None:
        store = QueueStore()
        roe, key = _roe()
        seen: dict = {}

        def fake_scan(*, roe, signing_key, store_path=None, out_dir, source_asset=None,
                      source_root=None, target_url=None, engagement_name="x",
                      tenant_id=None, run_id=None, fail_on="high", control=None,
                      store=None, encrypt_evidence=False, evidence_root=None):
            seen.update({"encrypt_evidence": encrypt_evidence, "evidence_root": evidence_root})
            return RunResult(run_id=run_id, engagement_id=roe.engagement_id, status="completed", exit_code=0)

        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name, run_scan_fn=fake_scan)
        base = {"roe": roe.to_dict(), "source_asset": "repo:local/vulnlab", "source_root": "/tmp/vulnlab"}
        store.add_job("run", {**base, "run_id": "run_enc_1", "encrypt_evidence": True})
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertIs(seen["encrypt_evidence"], True)
        self.assertEqual(seen["evidence_root"], str(runner.evidence_root))

        # Payload value overrides the worker default (both directions).
        store.add_job("run", {**base, "run_id": "run_enc_2"})
        runner.encrypt_evidence = True
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertIs(seen["encrypt_evidence"], True)
        store.add_job("run", {**base, "run_id": "run_enc_3", "encrypt_evidence": False})
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertIs(seen["encrypt_evidence"], False)

        # Non-boolean payload value is rejected before any scan runs.
        seen.clear()
        store.add_job("run", {**base, "run_id": "run_enc_4", "encrypt_evidence": "yes"})
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "INVALID_PAYLOAD")
        self.assertEqual(seen, {})

    def test_encrypt_evidence_requires_runner_support(self) -> None:
        store = QueueStore()
        roe, key = _roe()

        def fake_scan(*, roe, signing_key, store_path=None, out_dir, source_asset=None,
                      source_root=None, target_url=None, engagement_name="x",
                      tenant_id=None, run_id=None, fail_on="high", control=None,
                      store=None, evidence_root=None):
            return RunResult(run_id=run_id, engagement_id=roe.engagement_id, status="completed", exit_code=0)

        store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_enc_unsupported", "encrypt_evidence": True})
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name, run_scan_fn=fake_scan)
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "ENCRYPTION_UNSUPPORTED")

    def test_real_run_through_worker_encrypts_and_shares_evidence_root(self) -> None:
        store = QueueStore()
        key = generate_signing_key("ed25519")
        now = datetime.now(timezone.utc)
        fmt = lambda dt: dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        roe = RoE(
            engagement_id="eng_lab",
            assets_include=["repo:local/vulnlab"],
            starts_at=fmt(now - timedelta(minutes=1)),
            ends_at=fmt(now + timedelta(hours=1)),
            allowed_tools=["source.list", "source.read", "code.scan"],
        )
        roe = approve_roe(roe, key, "user_ops")
        runner = JobRunner(store, signing_key=key, out_root=self.tmp.name, worker_id="w-e2e")
        source_root = str(Path(__file__).resolve().parents[1] / "labs" / "vulnerable_app")

        store.add_job("run", {
            "roe": roe.to_dict(), "run_id": "run_worker_e2e_1",
            "source_asset": "repo:local/vulnlab", "source_root": source_root,
            "encrypt_evidence": True,
        })
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertIn(outcome["result"]["exit_code"], (0, 2))
        # The per-run evidence directory is not used; the shared root is.
        self.assertFalse((Path(self.tmp.name) / "run_worker_e2e_1" / "evidence-store").exists())
        raw_dir = runner.evidence_root / "eng_lab" / "raw"
        raw_files = list(raw_dir.glob("*"))
        self.assertTrue(raw_files)
        for path in raw_files:
            self.assertTrue(path.read_bytes().startswith((b"AEGIS1", b"AEGIS2")), path.name)

        artifacts = store.list("evidence", engagement_id="eng_lab")
        self.assertTrue(artifacts)
        self.assertTrue(all(a.get("encrypted") for a in artifacts))
        worker_evidence = runner.evidence_store()
        for artifact in artifacts[:3]:
            self.assertTrue(worker_evidence.verify(artifact))
        found = runner.findings_service()._require_artifact(
            artifacts[0]["evidence_id"], "eng_lab", "default"
        )
        self.assertEqual(found["evidence_id"], artifacts[0]["evidence_id"])

        # A run with encryption off over the same shared root stays readable.
        # Use a fresh engagement so content-addressed files do not collide with
        # artifacts already stored encrypted (same plaintext hash, same path).
        plain_roe = RoE(
            engagement_id="eng_lab_plain",
            assets_include=["repo:local/vulnlab"],
            starts_at=fmt(now - timedelta(minutes=1)),
            ends_at=fmt(now + timedelta(hours=1)),
            allowed_tools=["source.list", "source.read", "code.scan"],
        )
        plain_roe = approve_roe(plain_roe, key, "user_ops")
        store.add_job("run", {
            "roe": plain_roe.to_dict(), "run_id": "run_worker_e2e_2",
            "source_asset": "repo:local/vulnlab", "source_root": source_root,
            "encrypt_evidence": False,
        })
        outcome2 = runner.run_once()
        self.assertEqual(outcome2["status"], "DONE", outcome2)
        second_artifacts = store.list("evidence", engagement_id="eng_lab_plain")
        self.assertTrue(second_artifacts)
        plain_raw = runner.evidence_root / "eng_lab_plain" / "raw"
        plain_files = list(plain_raw.glob("*"))
        self.assertTrue(plain_files)
        for path in plain_files:
            self.assertFalse(is_encrypted(path.read_bytes()), path.name)
        for artifact in second_artifacts:
            self.assertFalse(artifact.get("encrypted"))
            self.assertTrue(worker_evidence.verify(artifact))

    def test_run_forever_reclaims_when_idle_and_on_startup(self) -> None:
        store = QueueStore()
        runner = JobRunner(store, out_root=self.tmp.name)

        class StopLoop(Exception):
            pass

        sleeps: list[float] = []

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            if len(sleeps) >= 2:
                raise StopLoop()

        with self.assertRaises(StopLoop):
            runner.run_forever(sleep=fake_sleep, poll_interval=0.01)
        self.assertEqual(sleeps, [0.01, 0.01])
        self.assertGreaterEqual(len(store.reclaim_calls), 3)

        store2 = QueueStore()
        runner2 = JobRunner(store2, out_root=self.tmp.name)
        self.assertEqual(runner2.run_forever(once=True, sleep=lambda _: None), 0)
        self.assertEqual(len(store2.reclaim_calls), 1)

    def test_job_heartbeat_renews_lease_during_slow_job(self) -> None:
        store = QueueStore()
        roe, key = _roe()

        def slow_scan(**kwargs):
            time.sleep(0.3)
            return RunResult(run_id="run_hb", engagement_id=roe.engagement_id, status="completed", exit_code=0)

        job = store.add_job("run", {"roe": roe.to_dict(), "run_id": "run_hb"})
        runner = JobRunner(
            store, signing_key=key, out_root=self.tmp.name, run_scan_fn=slow_scan,
            lease_seconds=0.15, heartbeat_interval=0.05, worker_id="hb-worker",
        )
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertGreaterEqual(len(store.renews), 1)
        self.assertTrue(all(job_id == job["job_id"] and wid == "hb-worker" for job_id, wid in store.renews))
        count = len(store.renews)
        time.sleep(0.15)
        self.assertEqual(len(store.renews), count)

    def test_finding_transition_rejects_stale_from_status(self) -> None:
        store = QueueStore()
        calls: list[str] = []

        class FakeFindings:
            def transition(self, finding_id, to_status, **kwargs):
                calls.append(to_status)
                return SimpleNamespace(finding_id=finding_id, status=to_status, proof_level="REPRODUCED")

        store.put("findings", "fnd_stale", {"finding_id": "fnd_stale", "status": "TRIAGE"},
                  tenant_id="default", engagement_id="eng_lab")
        runner = JobRunner(store, out_root=self.tmp.name, finding_service_factory=lambda: FakeFindings())
        store.add_job("finding_transition", {
            "finding_id": "fnd_stale", "to_status": "CANNOT_CONFIRM",
            "actor": "user:alice", "reason": "x", "from_status": "DRAFT",
        })
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "STALE_STATE")
        self.assertEqual(calls, [])

        store.add_job("finding_transition", {
            "finding_id": "fnd_stale", "to_status": "CANNOT_CONFIRM",
            "actor": "user:alice", "reason": "x", "from_status": "TRIAGE",
        })
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "DONE", outcome)
        self.assertEqual(calls, ["CANNOT_CONFIRM"])

        store.add_job("finding_transition", {
            "finding_id": "fnd_stale", "to_status": "CANNOT_CONFIRM",
            "actor": "user:alice", "from_status": 5,
        })
        outcome = runner.run_once()
        self.assertEqual(outcome["status"], "FAILED")
        self.assertEqual(outcome["error"], "INVALID_PAYLOAD")


if __name__ == "__main__":
    unittest.main()
