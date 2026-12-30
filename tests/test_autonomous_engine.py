"""V2-08 autonomous planner/worker engine and advisory hook tests."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
import threading
import unittest

from aegis.evidence import EvidenceStore, save_artifact
from aegis.frontier import Frontier
from aegis.models import Action
from aegis.planner import AutonomousEngine, FactStore, GoalStore
from aegis.remediation import RemediationWorker
from aegis.roe import generate_key
from aegis.store import Store
from aegis.supervisor import MentorReflector, Supervisor
from aegis.runner import run_scan
from tests.test_runner import SOURCE_ASSET, SOURCE_ROOT, make_roe


class _Clock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def _make_env(tmp: str):
    store = Store(os.path.join(tmp, "engine.db"))
    evidence = EvidenceStore(os.path.join(tmp, "evidence"))
    return store, evidence


def _action_handler(recorded: list[str] | None = None):
    def handler(ctx, intent):
        if recorded is not None:
            recorded.append(intent["intent_id"])
        artifact = ctx.evidence_store.put(
            f"output for {intent['intent_id']}".encode(),
            kind="tool_output", media_type="application/json",
            engagement_id=ctx.engagement_id, tenant_id=ctx.tenant_id,
            actor=ctx.actor, redact=True,
        )
        save_artifact(ctx.store, artifact)
        return {
            "actions": [{
                "action_id": "act_" + intent["intent_id"],
                "tool": intent.get("tool", ""),
                "status": "executed",
                "evidence_id": artifact.evidence_id,
            }],
            "terminated": False,
        }
    return handler


class AutonomousEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.store, self.evidence = _make_env(self.tmp.name)
        self.clock = _Clock()
        self.supervisor = Supervisor(max_actions=50, max_tokens=100000)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _engine(self, *, handlers=None, source_asset=None, target_url=None,
                worker_id="worker-1", planner_fn=None, lease_seconds=10, max_attempts=3):
        return AutonomousEngine(
            store=self.store, broker=None, findings=None, coverage=None,
            evidence_store=self.evidence, supervisor=self.supervisor, roe=None,
            run_id="run-engine", tenant_id="t1", engagement_id="e1",
            handlers=handlers or {k: _action_handler() for k in
                                  ("recon", "code_audit", "web_test", "verify")},
            source_asset=source_asset, target_url=target_url,
            worker_id=worker_id, lease_seconds=lease_seconds, max_attempts=max_attempts,
            now_fn=self.clock, planner_fn=planner_fn,
        )

    def test_two_different_inputs_produce_different_intent_graphs_without_code_change(self):
        engine_source = self._engine(source_asset="repo:local/vulnlab")
        engine_source.prepare()
        graph_source = engine_source.frontier.intent_graph("t1", "e1")
        kinds_source = [n["kind"] for n in graph_source["nodes"]]

        # Second scope with only a URL target, same code path.
        engine_url = AutonomousEngine(
            store=self.store, broker=None, findings=None, coverage=None,
            evidence_store=self.evidence, supervisor=self.supervisor, roe=None,
            run_id="run-url", tenant_id="t1", engagement_id="e2",
            handlers={k: _action_handler() for k in ("recon", "code_audit", "web_test", "verify")},
            target_url="http://127.0.0.1:8080/", worker_id="worker-1",
            now_fn=self.clock,
        )
        engine_url.prepare()
        graph_url = engine_url.frontier.intent_graph("t1", "e2")
        kinds_url = [n["kind"] for n in graph_url["nodes"]]
        self.assertEqual(kinds_source, ["recon", "code_audit", "verify"])
        self.assertEqual(kinds_url, ["web_test", "verify"])
        self.assertNotEqual(kinds_source, kinds_url)
        self.assertTrue(graph_source["edges"])
        self.assertTrue(graph_url["edges"])

    def test_fact_wakes_planner_and_goal_completes_with_linked_evidence(self):
        def recon_handler(ctx, intent):
            artifact = ctx.evidence_store.put(
                b"endpoint /login discovered", kind="tool_output", media_type="application/json",
                engagement_id=ctx.engagement_id, tenant_id=ctx.tenant_id, actor=ctx.actor, redact=True,
            )
            save_artifact(ctx.store, artifact)
            facts = FactStore(ctx.store, evidence_store=ctx.evidence_store)
            fact = facts.record({
                "tenant_id": ctx.tenant_id, "engagement_id": ctx.engagement_id,
                "goal_id": intent["goal_id"], "intent_id": intent["intent_id"],
                "action_id": "act_recon", "kind": "endpoint",
                "statement": "endpoint /login discovered",
                "evidence_refs": [artifact.evidence_id],
            })
            return {"actions": [], "facts": [fact["fact_id"]], "terminated": False}

        handlers = {k: _action_handler() for k in ("code_audit", "verify")}
        handlers["recon"] = recon_handler
        engine = self._engine(handlers=handlers, source_asset="repo:local/vulnlab")
        result = engine.run()
        self.assertTrue(result["completed"])
        graph = engine.frontier.intent_graph("t1", "e1")
        kinds = [n["kind"] for n in graph["nodes"]]
        self.assertIn("followup", kinds)
        goal = result["goal"]
        self.assertEqual(goal["status"], "COMPLETED")
        self.assertTrue(goal["evidence_refs"])
        trace = FactStore(self.store, evidence_store=self.evidence).trace(goal["goal_id"], tenant_id="t1", engagement_id="e1")
        self.assertTrue(trace["facts"])
        self.assertTrue(all(f["action_id"] and f["intent_id"] and f["evidence_refs"] for f in trace["facts"]))
        self.assertTrue(trace["evidence_ids"])
        # Every intent reached COMPLETED and the graph is complete.
        self.assertEqual(result["frontier"]["counts"]["PENDING"], 0)
        self.assertEqual(result["frontier"]["counts"]["FAILED"], 0)

    def test_budget_termination_is_not_clean(self):
        def terminating_handler(ctx, intent):
            return {"actions": [], "terminated": True, "termination_reason": "ACTION_BUDGET_EXCEEDED"}

        engine = self._engine(
            handlers={"recon": terminating_handler, "code_audit": _action_handler(), "verify": _action_handler()},
            source_asset="repo:local/vulnlab",
        )
        result = engine.run()
        self.assertFalse(result["completed"])
        self.assertTrue(result["blocked"])
        self.assertTrue(result["incomplete_reasons"])
        self.assertIn(result["goal"]["status"], ("BLOCKED", "FAILED"))

    def test_blocked_frontier_is_not_clean(self):
        def failing_handler(ctx, intent):
            raise RuntimeError("handler crashed")

        engine = self._engine(
            handlers={"recon": failing_handler, "code_audit": _action_handler(), "verify": _action_handler()},
            source_asset="repo:local/vulnlab",
        )
        result = engine.run()
        self.assertFalse(result["completed"])
        self.assertTrue(result["blocked"])
        self.assertTrue(any("failed" in r for r in result["incomplete_reasons"]))

    def test_restart_resumes_without_duplicate_facts_or_side_effects(self):
        calls: list[str] = []
        handlers = {k: _action_handler(calls) for k in ("recon", "code_audit", "verify")}
        # Simulate a worker that claimed the first intent and crashed before finishing.
        engine = self._engine(handlers=handlers, source_asset="repo:local/vulnlab")
        goal = engine.prepare()
        claimed = engine.frontier.claim("dead-worker", tenant_id="t1", engagement_id="e1")
        self.assertIsNotNone(claimed)
        self.clock.now += 11

        resumed = self._engine(handlers=handlers, source_asset="repo:local/vulnlab", worker_id="live-worker")
        result = resumed.run()
        self.assertTrue(result["completed"])
        self.assertEqual(result["goal_id"], goal["goal_id"])
        facts_first = set(result["fact_ids"])
        self.assertEqual(len(calls), 3)
        fact_count = len(self.store.list("facts", tenant_id="t1", engagement_id="e1"))

        # Running again after completion does not call handlers again or duplicate facts.
        again = self._engine(handlers=handlers, source_asset="repo:local/vulnlab", worker_id="third-worker")
        result2 = again.run()
        self.assertTrue(result2["completed"])
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(self.store.list("facts", tenant_id="t1", engagement_id="e1")), fact_count)
        self.assertEqual(set(result2["fact_ids"]), facts_first)
        # Dependencies survived the restart.
        self.assertEqual(result2["frontier"]["counts"]["COMPLETED"], 3)

    def test_crash_after_execution_reclaim_does_not_rerun_handler(self):
        side_effects: list[str] = []
        handlers = {k: _action_handler(side_effects) for k in ("recon", "code_audit", "verify")}
        engine = self._engine(handlers=handlers, source_asset="repo:local/vulnlab", worker_id="crash-worker")
        original_complete = engine.frontier.complete
        calls = {"n": 0}

        def crash_once(*args, **kwargs):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("worker crashed after execution")
            return original_complete(*args, **kwargs)

        engine.frontier.complete = crash_once
        with self.assertRaises(RuntimeError):
            engine.run()
        self.assertEqual(len(side_effects), 1)
        crashed_intent_id = side_effects[0]
        self.clock.now += 11

        resumed = self._engine(handlers=handlers, source_asset="repo:local/vulnlab", worker_id="recovery-worker")
        result = resumed.run()
        self.assertTrue(result["completed"])
        # The reclaimed intent reused the persisted execution result: no rerun of
        # the crashed handler; the two remaining intents each ran once.
        self.assertEqual(len(side_effects), 3)
        self.assertEqual(side_effects.count(crashed_intent_id), 1)
        self.assertEqual(result["frontier"]["counts"]["COMPLETED"], 3)
        facts = FactStore(self.store, evidence_store=self.evidence).list(
            tenant_id="t1", engagement_id="e1", goal_id=result["goal_id"],
        )
        self.assertEqual(len(facts), 3)
        self.assertTrue(all("worker" in (fact.get("provenance") or {}) for fact in facts))

    def test_concurrent_workers_claim_independent_intents(self):
        handlers = {k: _action_handler() for k in ("recon", "code_audit", "verify")}
        setup = self._engine(handlers=handlers, source_asset="repo:local/vulnlab")
        setup.prepare()
        results: list[dict] = []
        lock = threading.Lock()

        def run_worker(name: str) -> None:
            engine = self._engine(handlers=handlers, source_asset="repo:local/vulnlab", worker_id=name)
            res = engine.run()
            with lock:
                results.append(res)

        threads = [threading.Thread(target=run_worker, args=(f"w{i}",)) for i in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 3)
        self.assertTrue(any(r["completed"] for r in results))
        counts = setup.frontier.summary("t1", "e1")["counts"]
        self.assertEqual(counts["COMPLETED"], 3)
        self.assertEqual(counts["FAILED"], 0)
        # Each intent executed exactly once (no duplicate side effects).
        intents = self.store.list("intents", tenant_id="t1", engagement_id="e1")
        self.assertEqual(len(intents), 3)
        self.assertTrue(all(doc["attempts"] == 1 for doc in intents))

    def test_run_scan_autonomous_mode_records_goal_facts_and_links(self):
        key = generate_key()
        roe = make_roe(key, engagement_id="eng_auto", include=[SOURCE_ASSET])
        with tempfile.TemporaryDirectory() as out:
            store = Store(":memory:")
            try:
                result = run_scan(
                    roe=roe, signing_key=key, out_dir=out,
                    source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                    fail_on="critical", store=store, engine="autonomous",
                    engagement_name="auto",
                )
                self.assertIn(result.status, ("COMPLETED",))
                self.assertIn(result.exit_code, (0, 2))
                goals = GoalStore(store).list(tenant_id="default", engagement_id="eng_auto", run_id=result.run_id)
                self.assertEqual(len(goals), 1)
                self.assertEqual(goals[0]["status"], "COMPLETED")
                facts = FactStore(store, evidence_store=EvidenceStore(os.path.join(out, "evidence-store"))).list(
                    tenant_id="default", engagement_id="eng_auto", goal_id=goals[0]["goal_id"])
                self.assertTrue(facts)
                trace = FactStore(store).trace(goals[0]["goal_id"], tenant_id="default", engagement_id="eng_auto")
                self.assertTrue(trace["evidence_ids"])
                self.assertEqual(len(trace["intents"]), 3)
                self.assertTrue(all(i["status"] == "COMPLETED" for i in trace["intents"]))
                manifest = result.manifest or {}
                self.assertEqual(manifest.get("parameters", {}).get("engine"), "autonomous")
            finally:
                store.close()

    def test_invalid_engine_rejected(self):
        key = generate_key()
        roe = make_roe(key, engagement_id="eng_bad")
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=key, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
                              engine="magic")
            self.assertEqual(result.exit_code, 5)
            self.assertIn("INVALID_ENGINE", result.error or "")


class MentorReflectorTests(unittest.TestCase):
    def test_deterministic_mentor_on_loop_is_advisory_only(self):
        sup = Supervisor(max_identical_actions=2, mentor=MentorReflector())
        action = Action(id="a1", tenant_id="t", engagement_id="e", objective_id="o",
                        intent_id="i", tool="code.scan", parameters={"asset": "x"}, actor="agent:x")
        for _ in range(2):
            self.assertFalse(sup.check_action(action).terminate)
        decision = sup.check_action(action)
        self.assertTrue(decision.terminate)
        self.assertEqual(decision.reason, "LOOP_DETECTED")
        self.assertTrue(sup.mentor_advisories)
        self.assertFalse(sup.mentor_advisories[-1]["authoritative"])
        restored = Supervisor.from_dict(sup.to_dict())
        self.assertTrue(restored.mentor_advisories)

    def test_model_mentor_output_is_redacted_and_cannot_change_decision(self):
        class _Gateway:
            def apply_roe(self, roe) -> None:
                pass

            def complete(self, tier, messages, *, max_tokens=200):
                return f"Try again with api_key=sk-live-mentor-secret-0123456789 {'x' * 1000}"

        sup = Supervisor(max_turns_without_progress=1, mentor=MentorReflector(_Gateway()))
        sup.record_progress(None)
        sup.record_progress(None)
        decision = sup.check_stall()
        self.assertTrue(decision.terminate)
        self.assertEqual(decision.reason, "STALL_DETECTED")
        advisory = sup.mentor_advisories[-1]
        self.assertEqual(advisory["mode"], "model")
        self.assertFalse(advisory["authoritative"])
        self.assertNotIn("sk-live-mentor-secret", advisory["advisory"])
        self.assertLessEqual(len(advisory["advisory"]), 400)

    def test_mentor_failure_falls_back_without_raising(self):
        class _BrokenGateway:
            def complete(self, *a, **kw):
                raise RuntimeError("down")

        sup = Supervisor(max_identical_actions=1, mentor=MentorReflector(_BrokenGateway()))
        action = Action(id="a1", tenant_id="t", engagement_id="e", objective_id="o",
                        intent_id="i", tool="code.scan", parameters={"asset": "x"}, actor="agent:x")
        sup.check_action(action)
        decision = sup.check_action(action)
        self.assertTrue(decision.terminate)
        self.assertEqual(sup.mentor_advisories[-1]["error"], "RuntimeError")


class PatchSpecialistWiringTests(unittest.TestCase):
    def test_proposal_is_advisory_and_constraint_rejection_is_recorded(self):
        class _Gateway:
            def __init__(self, reply: str) -> None:
                self.reply = reply

            def complete(self, tier, messages, *, max_tokens=1500):
                return self.reply

        import json
        good = json.dumps({
            "root_cause": "secret literal in source",
            "diff": "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-KEY = 'x'\n+KEY = os.environ.get('KEY', '')\n",
        })
        class _Proc:
            exit_code = 0
            timed_out = False

        calls = []

        def _fake_sandbox(argv, cwd, env=None, timeout_seconds=60, **kw):
            calls.append((argv, cwd, kw))
            return _Proc()

        with tempfile.TemporaryDirectory() as tmp:
            store = Store(os.path.join(tmp, "r.db"))
            evidence = EvidenceStore(os.path.join(tmp, "ev"))
            worktree = Path(tmp) / "wt"
            worktree.mkdir()
            (worktree / "app.py").write_text("KEY = 'x'\n", encoding="utf-8")
            try:
                worker = RemediationWorker(
                    store, evidence, None, gateway=_Gateway(good), sandbox_runner=_fake_sandbox
                )
                result = worker._review_specialist_proposal(
                    {"finding_id": "f"}, "KEY = 'x'\n", "app.py", "rem_1", worktree=worktree
                )
                self.assertEqual(result["status"], "ACCEPTED_ADVISORY")
                self.assertFalse(result["applied"])
                self.assertEqual(result["files"], ["app.py"])
                self.assertTrue(result["sandbox_tested"])
                self.assertTrue(any(argv[:3] == ["python3", "-m", "py_compile"] for argv, _cwd, _kw in calls))
                self.assertTrue(all(kw.get("network") == "none" for _argv, _cwd, kw in calls))

                # Without a worktree the advisory diff is not accepted even if it applies.
                worker_no_wt = RemediationWorker(
                    store, evidence, None, gateway=_Gateway(good), sandbox_runner=_fake_sandbox
                )
                no_wt = worker_no_wt._review_specialist_proposal(
                    {"finding_id": "f"}, "KEY = 'x'\n", "app.py", "rem_1b"
                )
                self.assertEqual(no_wt["status"], "REJECTED")
                self.assertIn("SPECIALIST_SANDBOX_UNAVAILABLE", no_wt["reasons"])

                bad = json.dumps({
                    "root_cause": "touch another file",
                    "diff": "--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-a\n+b\n",
                })
                worker2 = RemediationWorker(
                    store, evidence, None, gateway=_Gateway(bad), sandbox_runner=_fake_sandbox
                )
                rejected = worker2._review_specialist_proposal(
                    {"finding_id": "f"}, "x\n", "app.py", "rem_2", worktree=worktree
                )
                self.assertEqual(rejected["status"], "REJECTED")
                self.assertIn("SPECIALIST_TOO_MANY_FILES", rejected["reasons"])
                self.assertFalse(rejected["applied"])
                # An LLM failure is recorded as a rejection and never applied.
                class _Fail:
                    def complete(self, *a, **kw):
                        raise RuntimeError("boom")
                worker3 = RemediationWorker(
                    store, evidence, None, gateway=_Fail(), sandbox_runner=_fake_sandbox
                )
                failed = worker3._review_specialist_proposal(
                    {"finding_id": "f"}, "x\n", "app.py", "rem_3", worktree=worktree
                )
                self.assertEqual(failed["status"], "REJECTED")
                self.assertFalse(failed["applied"])
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
