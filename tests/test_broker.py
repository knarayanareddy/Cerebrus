"""Tests for the ActionBroker: signed approvals, audit, budget, fail-closed."""
from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from aegis.broker import ActionBroker
from aegis.egress import EgressGuard
from aegis.evidence import EvidenceStore
from aegis.models import (
    Action,
    Approval,
    BudgetState,
    RoE,
    ToolManifest,
    new_id,
    utc_now,
)
from aegis.policy import action_hash
from aegis.roe import approve_roe, generate_key, revoke_roe
from aegis.scope import ScopeMatcher
from aegis.store import Store
from aegis.tools import default_registry

ALL_TOOLS = ["source.list", "source.read", "code.scan", "http.observe", "lab.active"]


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_roe(key: bytes, *, include=None, maximum_risk="R1", tools=None, max_requests=200) -> RoE:
    now = datetime.now(timezone.utc)
    roe = RoE(
        engagement_id="eng_test",
        tenant_id="default",
        assets_include=list(include if include is not None else ["repo:local/lab", "127.0.0.1"]),
        assets_exclude=[],
        starts_at=iso(now - timedelta(minutes=5)),
        ends_at=iso(now + timedelta(hours=2)),
        maximum_risk=maximum_risk,
        allowed_tools=list(tools if tools is not None else ALL_TOOLS),
        max_requests_per_run=max_requests,
    )
    return approve_roe(roe, key, "user_ops")


def make_action(tool: str, params: dict, *, engagement_id: str = "eng_test", tenant_id: str = "default") -> Action:
    return Action(
        id=new_id("act"),
        tenant_id=tenant_id,
        engagement_id=engagement_id,
        objective_id="obj_1",
        intent_id="int_1",
        tool=tool,
        parameters=params,
        actor="agent:code_auditor",
    )


class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / "lab"
        self.root.mkdir()
        (self.root / "app.py").write_text("x = 1\n")
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.evidence = EvidenceStore(self.base / "evidence")
        self.key = generate_key()
        self.roe = make_roe(self.key)
        self.registry = default_registry()
        self.registry.register(
            ToolManifest(
                name="lab.active",
                version="1.0",
                description="test-only R2 action",
                risk_tier="R2",
                permissions=["net.egress"],
                input_schema={},
                resource_ceiling={},
            ),
            lambda ctx, params: {"ok": True},
        )
        self.egress = EgressGuard(ScopeMatcher(self.roe.assets_include, self.roe.assets_exclude))

    def broker(self, *, roe=None, key=None, store=None, budget=None):
        return ActionBroker(
            store=store or self.store,
            evidence_store=self.evidence,
            roe=roe or self.roe,
            signing_key=self.key if key is None else key,
            registry=self.registry,
            asset_roots={"repo:local/lab": str(self.root)},
            budget=budget,
            egress=self.egress,
        )

    def event_types(self, engagement_id="eng_test"):
        return [e["type"] for e in self.store.events(engagement_id)]

    # -- basic flow ----------------------------------------------------------

    def test_allow_executes_evidence_and_audit_order(self):
        broker = self.broker()
        action = make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"})
        result = broker.execute(action, trace_id="trace-1")
        self.assertEqual(result.status, "executed")
        self.assertEqual(result.decision.decision, "ALLOW")
        self.assertIn("R0_ALLOWED", result.decision.reason_codes)
        self.assertEqual(result.output["content"], "x = 1\n")
        self.assertTrue(result.evidence_id)
        artifact = self.store.get("evidence", result.evidence_id)
        self.assertIsInstance(artifact, dict)
        self.assertEqual(artifact["source"]["action_id"], action.id)
        self.assertTrue(self.evidence.verify(artifact))
        types = self.event_types()
        self.assertLess(types.index("action.decision.recorded"), types.index("action.executed"))
        decision_event = [e for e in self.store.events("eng_test") if e["type"] == "action.decision.recorded"][0]
        self.assertEqual(decision_event["payload"]["actor"], action.actor)
        self.assertEqual(decision_event["payload"]["tool"], "source.read")
        self.assertEqual(decision_event["payload"]["tool_version"], "1.0")
        self.assertEqual(self.store.get("decisions", action.id)["decision"], "ALLOW")

    def test_out_of_scope_is_denied_without_execution(self):
        broker = self.broker()
        action = make_action("source.read", {"asset": "repo:other/x", "path": "app.py"})
        result = broker.execute(action)
        self.assertEqual(result.status, "denied")
        self.assertIn("OUT_OF_SCOPE", result.decision.reason_codes)
        self.assertIsNone(result.evidence_id)
        self.assertNotIn("action.executed", self.event_types())

    def test_kill_switch_blocks_actions(self):
        broker = self.broker()
        broker.set_kill_switch(True)
        action = make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"})
        result = broker.execute(action)
        self.assertEqual(result.status, "denied")
        self.assertIn("KILL_SWITCH_ACTIVE", result.decision.reason_codes)

    def test_audit_failure_prevents_execution(self):
        broker = self.broker()
        action = make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"})

        def boom(*args, **kwargs):
            raise RuntimeError("audit disk full")

        self.store.record_decision = boom  # type: ignore[method-assign]
        result = broker.execute(action)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "AUDIT_WRITE_FAILED")
        self.assertIsNone(result.evidence_id)
        self.assertNotIn("action.executed", self.event_types())
        self.assertEqual(self.store.list("evidence"), [])

    def test_tool_error_is_recorded_and_budget_counted(self):
        broker = self.broker()
        action = make_action("source.read", {"asset": "repo:local/lab", "path": "missing.py"})
        result = broker.execute(action)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "FILE_NOT_FOUND")
        self.assertIn("action.failed", self.event_types())
        self.assertEqual(self.store.load_budget("eng_test").total_requests, 1)

    def test_unverified_or_draft_roe_denies_everything(self):
        now = datetime.now(timezone.utc)
        draft = RoE(
            engagement_id="eng_test",
            assets_include=["repo:local/lab"],
            starts_at=iso(now - timedelta(minutes=5)),
            ends_at=iso(now + timedelta(hours=1)),
            allowed_tools=ALL_TOOLS,
        )
        broker = self.broker(roe=draft)
        self.assertFalse(broker.roe_verified)
        result = broker.execute(make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"}))
        self.assertEqual(result.status, "denied")
        self.assertIn("ROE_NOT_APPROVED", result.decision.reason_codes)

        wrong_key = generate_key()
        broker = self.broker(key=wrong_key)
        self.assertFalse(broker.roe_verified)
        result = broker.execute(make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"}))
        self.assertEqual(result.status, "denied")
        self.assertIn("ROE_SIGNATURE_INVALID", result.decision.reason_codes)

    # -- approvals -----------------------------------------------------------

    def _r2_broker(self):
        roe = make_roe(self.key, include=["repo:local/lab", "127.0.0.1"], maximum_risk="R2")
        return self.broker(roe=roe)

    def test_r2_requires_signed_approval_and_consumes_it_once(self):
        broker = self._r2_broker()
        params = {"url": "http://127.0.0.1:9/"}
        first = make_action("lab.active", params)
        pending = broker.execute(first)
        self.assertEqual(pending.status, "pending_approval")
        self.assertIn("R2_APPROVAL_REQUIRED", pending.decision.reason_codes)

        approval = broker.create_approval(first, approved_by="user_ops")
        self.assertEqual(approval.action_hash, action_hash(first))
        self.assertIn("approval.created", self.event_types())

        second = make_action("lab.active", params)  # different id, same normalized action
        result = broker.execute(second)
        self.assertEqual(result.status, "executed", result.decision.reason_codes)
        self.assertIn("APPROVAL_PRESENT", result.decision.reason_codes)
        self.assertEqual(result.decision.approval_id, approval.approval_id)
        stored = self.store.get("approvals", approval.approval_id)
        self.assertIsNotNone(stored["consumed_at"])
        self.assertIn("approval.consumed", self.event_types())

        replay = broker.execute(make_action("lab.active", params))
        self.assertEqual(replay.status, "pending_approval")
        self.assertIn("R2_APPROVAL_REQUIRED", replay.decision.reason_codes)
        self.assertIn("APPROVAL_INVALID", replay.decision.reason_codes)

    def test_approval_from_other_tenant_does_not_authorize(self) -> None:
        broker_a = self._r2_broker()
        params = {"url": "http://127.0.0.1:9/"}
        action_a = make_action("lab.active", params, tenant_id="default")
        broker_a.create_approval(action_a, approved_by="user_ops")
        roe_b = approve_roe(replace(broker_a.roe, tenant_id="tenant_b"), self.key, "user_ops")
        broker_b = self.broker(roe=roe_b)
        action_b = make_action("lab.active", params, tenant_id="tenant_b")
        result = broker_b.execute(action_b)
        self.assertEqual(result.status, "pending_approval")
        self.assertIn("R2_APPROVAL_REQUIRED", result.decision.reason_codes)
        stored = self.store.list("approvals", engagement_id="eng_test")
        self.assertFalse(any(doc.get("consumed_at") for doc in stored))

    def test_create_approval_requires_approved_status(self) -> None:
        revoked = revoke_roe(self.roe, self.key, "user_ops")
        broker = self.broker(roe=revoked)
        action = make_action("lab.active", {"url": "http://127.0.0.1:9/"})
        with self.assertRaises(RuntimeError) as ctx:
            broker.create_approval(action, approved_by="user_ops")
        self.assertEqual(str(ctx.exception), "ROE_NOT_APPROVED")

    def test_approval_is_bound_to_exact_action_hash(self):
        broker = self._r2_broker()
        original = make_action("lab.active", {"url": "http://127.0.0.1:9/a"})
        broker.create_approval(original, approved_by="user_ops")
        changed = make_action("lab.active", {"url": "http://127.0.0.1:9/b"})
        result = broker.execute(changed)
        self.assertEqual(result.status, "pending_approval")

    def test_forged_or_wrong_key_approval_is_rejected(self):
        broker = self._r2_broker()
        action = make_action("lab.active", {"url": "http://127.0.0.1:9/"})
        forged = Approval(
            approval_id=new_id("apr"),
            engagement_id="eng_test",
            action_hash=action_hash(action),
            roe_revision=broker.roe.revision,
            approved_by="user_ops",
            created_at=utc_now(),
            expires_at=iso(datetime.now(timezone.utc) + timedelta(minutes=10)),
            strength="strong",
            key_id="hmac-sha256:deadbeef",
            signature="hmac-sha256:" + "0" * 64,
        )
        self.store.put("approvals", forged.approval_id, forged.to_dict(), tenant_id="default", engagement_id="eng_test")
        result = broker.execute(action)
        self.assertEqual(result.status, "pending_approval")
        self.assertIn("APPROVAL_INVALID", result.decision.reason_codes)
        self.assertIn("R2_APPROVAL_REQUIRED", result.decision.reason_codes)

        # Approval signed by a different key is also invalid.
        other = self._r2_broker()
        other_action = make_action("lab.active", {"url": "http://127.0.0.1:9/x"})
        forged2 = Approval(
            approval_id=new_id("apr"),
            engagement_id="eng_test",
            action_hash=action_hash(other_action),
            roe_revision=broker.roe.revision,
            approved_by="user_ops",
            expires_at=iso(datetime.now(timezone.utc) + timedelta(minutes=10)),
            strength="strong",
        )
        from aegis.roe import sign_approval

        signed_foreign = sign_approval(forged2, generate_key())
        self.store.put("approvals", signed_foreign.approval_id, signed_foreign.to_dict(), tenant_id="default", engagement_id="eng_test")
        result2 = broker.execute(other_action)
        self.assertEqual(result2.status, "pending_approval")
        self.assertIn("APPROVAL_INVALID", result2.decision.reason_codes)

    def test_kill_switch_beats_valid_approval(self):
        broker = self._r2_broker()
        action = make_action("lab.active", {"url": "http://127.0.0.1:9/"})
        broker.create_approval(action, approved_by="user_ops")
        broker.set_kill_switch(True)
        result = broker.execute(action)
        self.assertEqual(result.status, "denied")
        self.assertIn("KILL_SWITCH_ACTIVE", result.decision.reason_codes)

    def test_create_approval_requires_verified_roe(self):
        draft = RoE(engagement_id="eng_test", assets_include=["repo:local/lab"])
        broker = self.broker(roe=draft)
        with self.assertRaises(RuntimeError):
            broker.create_approval(make_action("lab.active", {"url": "http://127.0.0.1:9/"}), approved_by="user_ops")

    def test_create_approval_rejects_foreign_engagement_and_tenant(self):
        broker = self._r2_broker()
        foreign_engagement = make_action("lab.active", {"url": "http://127.0.0.1:9/"}, engagement_id="eng_other")
        with self.assertRaises(ValueError) as err:
            broker.create_approval(foreign_engagement, approved_by="user_ops")
        self.assertEqual(str(err.exception), "ENGAGEMENT_MISMATCH")
        foreign_tenant = make_action("lab.active", {"url": "http://127.0.0.1:9/"}, tenant_id="tenant_other")
        with self.assertRaises(ValueError) as err2:
            broker.create_approval(foreign_tenant, approved_by="user_ops")
        self.assertEqual(str(err2.exception), "TENANT_MISMATCH")
        self.assertEqual(self.store.list("approvals"), [])

    # -- budget --------------------------------------------------------------

    def test_budget_persists_across_brokers_and_exhausts(self):
        roe = make_roe(self.key, max_requests=2)
        broker = self.broker(roe=roe)
        r1 = broker.execute(make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"}))
        self.assertEqual(r1.status, "executed")
        self.assertEqual(self.store.load_budget("eng_test").total_requests, 1)

        broker2 = self.broker(roe=roe)  # loads budget from the store
        r2 = broker2.execute(make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"}))
        self.assertEqual(r2.status, "executed")
        r3 = broker2.execute(make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"}))
        self.assertEqual(r3.status, "denied")
        self.assertIn("BUDGET_EXCEEDED", r3.decision.reason_codes)
        self.assertEqual(self.store.load_budget("eng_test").total_requests, 2)

    def test_reusing_action_id_is_audit_failure(self):
        broker = self.broker()
        action = make_action("source.read", {"asset": "repo:local/lab", "path": "app.py"})
        self.assertEqual(broker.execute(action).status, "executed")
        replay = broker.execute(action)
        self.assertEqual(replay.status, "error")
        self.assertEqual(replay.error, "AUDIT_WRITE_FAILED")


if __name__ == "__main__":
    unittest.main()
