"""Tests for the supervisor and optional model gateway."""
from __future__ import annotations

import unittest

from aegis.gateway import ModelGateway, ProviderUnavailable
from aegis.models import Action, new_id
from aegis.supervisor import Supervisor, action_fingerprint


def make_action(tool: str = "source.read", params: dict | None = None, *, actor: str = "agent:recon") -> Action:
    return Action(
        id=new_id("act"),
        tenant_id="default",
        engagement_id="eng_test",
        objective_id="obj_1",
        intent_id="int_1",
        tool=tool,
        parameters=params if params is not None else {"asset": "repo:local/lab", "path": "app.py"},
        actor=actor,
    )


class SupervisorTests(unittest.TestCase):
    def test_action_budget_is_a_maximum(self):
        sup = Supervisor(max_actions=2, max_identical_actions=10)
        self.assertFalse(sup.check_action(make_action(params={"asset": "repo:local/lab", "path": "a.py"})).terminate)
        self.assertFalse(sup.check_action(make_action(params={"asset": "repo:local/lab", "path": "b.py"})).terminate)
        decision = sup.check_action(make_action(params={"asset": "repo:local/lab", "path": "c.py"}))
        self.assertTrue(decision.terminate)
        self.assertEqual(decision.reason, "ACTION_BUDGET_EXCEEDED")
        # Once terminated, further checks stay terminated.
        again = sup.check_action(make_action(params={"asset": "repo:local/lab", "path": "d.py"}))
        self.assertTrue(again.terminate)
        self.assertEqual(again.reason, "ACTION_BUDGET_EXCEEDED")

    def test_identical_actions_terminate_after_limit(self):
        sup = Supervisor(max_identical_actions=3, max_actions=20)
        decisions = [sup.check_action(make_action()) for _ in range(3)]
        self.assertTrue(all(not d.terminate for d in decisions))
        self.assertEqual([d.duplicate_count for d in decisions], [1, 2, 3])
        self.assertIsNone(decisions[0].intervention)
        self.assertIsNotNone(decisions[1].intervention)  # 2nd identical attempt logs intervention
        self.assertEqual(len(sup.interventions), 1)
        fourth = sup.check_action(make_action())
        self.assertTrue(fourth.terminate)
        self.assertEqual(fourth.reason, "LOOP_DETECTED")
        self.assertEqual(sup.interventions[-1]["type"], "termination")

    def test_alternating_loop_is_caught(self):
        sup = Supervisor(max_identical_actions=2, max_actions=20)
        a = make_action(params={"asset": "repo:local/lab", "path": "a.py"})
        b = make_action(params={"asset": "repo:local/lab", "path": "b.py"})
        for action in (a, b, a, b):
            self.assertFalse(sup.check_action(action).terminate)
        decision = sup.check_action(a)
        self.assertTrue(decision.terminate)
        self.assertEqual(decision.reason, "LOOP_DETECTED")

    def test_stall_detection_and_unseen_evidence_only(self):
        sup = Supervisor(max_turns_without_progress=2)
        sup.record_progress(None)
        sup.record_progress(None)
        self.assertEqual(sup.turns_without_progress, 2)
        self.assertFalse(sup.check_stall().terminate)
        # A never-seen evidence digest resets progress.
        sup.record_progress("sha-a")
        self.assertEqual(sup.turns_without_progress, 0)
        # A repeated evidence digest (same SHA) does not reset progress.
        sup.record_progress("sha-a")
        sup.record_progress("sha-a")
        self.assertEqual(sup.turns_without_progress, 2)
        self.assertFalse(sup.check_stall().terminate)
        sup.record_progress("sha-a")
        self.assertEqual(sup.turns_without_progress, 3)
        decision = sup.check_stall()
        self.assertTrue(decision.terminate)
        self.assertEqual(decision.reason, "STALL_DETECTED")

    def test_new_evidence_resets_stall_counter(self):
        sup = Supervisor(max_turns_without_progress=1)
        sup.record_progress(None)
        sup.record_progress(None)
        self.assertEqual(sup.turns_without_progress, 2)
        sup.record_progress("sha-new")
        self.assertEqual(sup.turns_without_progress, 0)
        self.assertFalse(sup.check_stall().terminate)

    def test_token_cost_and_wall_limits(self):
        clock = [1000.0]
        sup = Supervisor(max_tokens=100, max_cost_usd=1.0, max_wall_seconds=60, now_fn=lambda: clock[0])
        sup.record_tokens(99)
        self.assertFalse(sup.check_limits().terminate)
        sup.record_tokens(1)
        decision = sup.check_limits()
        self.assertTrue(decision.terminate)
        self.assertEqual(decision.reason, "TOKEN_BUDGET_EXCEEDED")

        sup = Supervisor(max_tokens=1000, max_cost_usd=1.0, max_wall_seconds=60, now_fn=lambda: clock[0])
        sup.record_cost(0.5)
        self.assertFalse(sup.check_limits().terminate)
        sup.record_cost(0.5)
        self.assertEqual(sup.check_limits().reason, "COST_BUDGET_EXCEEDED")

        clock = [1000.0]
        sup = Supervisor(max_tokens=1000, max_cost_usd=1.0, max_wall_seconds=60, now_fn=lambda: clock[0])
        clock[0] = 1059.0
        self.assertFalse(sup.check_limits().terminate)
        clock[0] = 1060.0
        self.assertEqual(sup.check_limits().reason, "WALL_TIME_EXCEEDED")

    def test_state_persists_across_restore(self):
        saved: dict = {}
        sup = Supervisor(max_identical_actions=2, max_actions=10, persist_hook=lambda d: saved.update(d))
        action = make_action()
        sup.check_action(action)
        sup.check_action(action)
        self.assertTrue(saved)
        restored = Supervisor.from_dict(saved, persist_hook=lambda d: saved.update(d))
        decision = restored.check_action(action)
        self.assertTrue(decision.terminate)
        self.assertEqual(decision.reason, "LOOP_DETECTED")
        self.assertGreaterEqual(len(restored.interventions), 2)
        self.assertEqual(restored.actions_seen, 2)

    def test_fingerprint_is_stable_and_parameter_sensitive(self):
        a1 = make_action(params={"asset": "repo:local/lab", "path": "app.py"}, actor="agent:a")
        a2 = make_action(params={"asset": "repo:local/lab", "path": "app.py"}, actor="agent:b")
        a3 = make_action(params={"asset": "repo:local/lab", "path": "other.py"}, actor="agent:a")
        self.assertNotEqual(a1.id, a2.id)
        self.assertEqual(action_fingerprint(a1), action_fingerprint(a2))
        self.assertNotEqual(action_fingerprint(a1), action_fingerprint(a3))


class _FakeProvider:
    def __init__(self, name: str, reply: str | None = None, fail: bool = False):
        self.name = name
        self.reply = reply
        self.fail = fail
        self.calls = 0

    def complete(self, messages: list[dict], *, max_tokens: int) -> str:
        self.calls += 1
        if self.fail:
            raise RuntimeError("provider down")
        return self.reply or "ok"


class GatewayTests(unittest.TestCase):
    def test_failover_and_circuit_breaker(self):
        bad = _FakeProvider("bad", fail=True)
        good = _FakeProvider("good", reply="hello")
        gw = ModelGateway(
            tier_map={"HIGH": ["bad", "good"], "LOW": ["bad", "good"]},
            providers={"bad": bad, "good": good},
            max_failures=2,
        )
        self.assertEqual(gw.complete("high", [{"role": "user", "content": "hi"}]), "hello")
        self.assertEqual(gw.failures("bad"), 1)
        self.assertFalse(gw.is_open("bad"))
        # Second failure opens the circuit.
        self.assertEqual(gw.complete("HIGH", [{"role": "user", "content": "hi"}]), "hello")
        self.assertTrue(gw.is_open("bad"))
        self.assertEqual(gw.complete("high", [{"role": "user", "content": "hi"}]), "hello")
        self.assertEqual(bad.calls, 2)  # open circuit is skipped
        self.assertEqual(good.calls, 3)
        self.assertGreater(gw.tokens_estimated, 0)

    def test_unavailable_when_nothing_works(self):
        bad = _FakeProvider("bad", fail=True)
        gw = ModelGateway(tier_map={"HIGH": ["bad", "missing"]}, providers={"bad": bad}, max_failures=5)
        with self.assertRaises(ProviderUnavailable):
            gw.complete("HIGH", [{"role": "user", "content": "x"}])
        with self.assertRaises(ProviderUnavailable):
            gw.complete("???", [{"role": "user", "content": "x"}])
        with self.assertRaises(ProviderUnavailable):
            gw.complete("LOW", [])


if __name__ == "__main__":
    unittest.main()
