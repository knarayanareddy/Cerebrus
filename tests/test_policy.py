import math
import time
import unittest

from aegis.models import (
    Action,
    Approval,
    BudgetState,
    Decision,
    PolicyRequest,
    RoE,
    ToolManifest,
    new_id,
    parse_ts,
)
from aegis.policy import (
    REASON_CODES,
    action_hash,
    evaluate_action,
    normalize_action,
)
from aegis.roe import approve_roe, sign_approval, verify_roe

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
NOW = "2026-12-28T12:00:00Z"
STARTS = "2026-12-28T11:00:00Z"
ENDS = "2026-12-28T13:00:00Z"

FILE_TOOLS = ["source.list", "source.read", "code.scan", "http.observe"]


def make_roe(**overrides):
    base = dict(
        engagement_id="eng_1",
        tenant_id="default",
        assets_include=["127.0.0.1", "repo:local/vulnlab"],
        assets_exclude=[],
        starts_at=STARTS,
        ends_at=ENDS,
        maximum_risk="R1",
        allowed_tools=list(FILE_TOOLS),
    )
    base.update(overrides)
    return approve_roe(RoE(**base), KEY, "user_lead", now="2026-12-28T10:00:00Z")


def manifest(name, tier="R0", version="1.0"):
    return ToolManifest(
        name=name,
        version=version,
        description=f"test {name}",
        risk_tier=tier,
        permissions=[],
        input_schema={},
        resource_ceiling={},
    )


def action(tool="code.scan", parameters=None, **overrides):
    base = dict(
        id=new_id("act"),
        tenant_id="default",
        engagement_id="eng_1",
        objective_id="obj_1",
        intent_id="int_1",
        tool=tool,
        parameters={"asset": "repo:local/vulnlab", "path": "app.py"} if parameters is None else parameters,
        actor="agent:code_auditor",
    )
    base.update(overrides)
    return Action(**base)


def manifest_for(tool, roe):
    tiers = {
        "source.list": "R0",
        "source.read": "R0",
        "code.scan": "R0",
        "http.observe": "R1",
        "test.active": "R2",
        "test.proof": "R3",
        "test.destructive": "R4",
    }
    return manifest(tool, tiers.get(tool, "R0"))


def make_request(act, roe=None, tool="auto", *, roe_verified=True, approvals=None, budget=None, kill_switch=False, now=NOW, invalid_approval_count=0):
    roe = roe if roe is not None else make_roe()
    if tool == "auto":
        tool = manifest_for(act.tool, roe)
    return PolicyRequest(
        action=act,
        tool=tool,
        roe=roe,
        roe_verified=roe_verified,
        approvals=approvals or [],
        budget=budget if budget is not None else BudgetState(started_at=NOW),
        kill_switch=kill_switch,
        now=now,
        invalid_approval_count=invalid_approval_count,
    )


def make_approval(act, roe, *, strength="standard", expires_at="2026-12-28T12:15:00Z", key=KEY, consumed_at=None, revision=None, engagement=None, tenant=None):
    approval = Approval(
        approval_id=new_id("apr"),
        engagement_id=engagement or act.engagement_id,
        action_hash=action_hash(act),
        roe_revision=roe.revision if revision is None else revision,
        approved_by="user_ops",
        tenant_id=tenant if tenant is not None else roe.tenant_id,
        created_at="2026-12-28T11:55:00Z",
        expires_at=expires_at,
        strength=strength,
        consumed_at=consumed_at,
    )
    return sign_approval(approval, key)


class ReasonCatalogTests(unittest.TestCase):
    def test_all_required_codes_present(self):
        required = {
            "KILL_SWITCH_ACTIVE",
            "ROE_NOT_APPROVED",
            "ROE_SIGNATURE_INVALID",
            "ROE_INVALID",
            "ENGAGEMENT_MISMATCH",
            "TENANT_MISMATCH",
            "MALFORMED_ACTION",
            "UNKNOWN_TOOL",
            "TOOL_NOT_ALLOWED",
            "PROHIBITED_RISK_TIER",
            "RISK_EXCEEDS_ROE",
            "OUTSIDE_TESTING_WINDOW",
            "OUT_OF_SCOPE",
            "ASSET_EXCLUDED",
            "AMBIGUOUS_TARGET",
            "MALFORMED_TARGET",
            "PROHIBITED_TARGET",
            "RATE_LIMIT_EXCEEDED",
            "BUDGET_EXCEEDED",
            "R2_APPROVAL_REQUIRED",
            "R3_APPROVAL_REQUIRED",
            "R3_REQUIRES_STRONG_APPROVAL",
            "APPROVAL_INVALID",
            "POLICY_ERROR",
            "R0_ALLOWED",
            "R1_ALLOWED",
            "APPROVAL_PRESENT",
        }
        self.assertTrue(required.issubset(REASON_CODES.keys()))
        for code, text in REASON_CODES.items():
            self.assertTrue(text, code)


class NormalizationTests(unittest.TestCase):
    def test_hash_stable_across_ids_actor_time_hint(self):
        a = action("http.observe", {"url": "HTTP://127.0.0.1:80/Path?B=2&a=1", "method": "get"})
        b = action(
            "http.observe",
            {"url": "http://127.0.0.1/Path?B=2&a=1", "method": "GET"},
            actor="agent:other",
            created_at="2030-01-01T00:00:00Z",
            agent_risk_hint="R0",
        )
        self.assertEqual(action_hash(a), action_hash(b))

    def test_hash_changes_with_target_method_port(self):
        base = action("http.observe", {"url": "http://127.0.0.1:8080/a?b=1"})
        variants = [
            action("http.observe", {"url": "http://127.0.0.1:8080/a?b=2"}),
            action("http.observe", {"url": "http://127.0.0.1:8080/A?b=1"}),
            action("http.observe", {"url": "http://127.0.0.1:8081/a?b=1"}),
            action("http.observe", {"url": "http://127.0.0.1:8080/a?b=1", "method": "HEAD"}),
        ]
        for variant in variants:
            self.assertNotEqual(action_hash(base), action_hash(variant))

    def test_omitted_http_method_equals_get(self):
        a = action("http.observe", {"url": "http://127.0.0.1:8080/"})
        b = action("http.observe", {"url": "http://127.0.0.1:8080/", "method": "GET"})
        self.assertEqual(action_hash(a), action_hash(b))

    def test_normalize_excludes_metadata(self):
        normalized = normalize_action(action("http.observe", {"url": "http://127.0.0.1:8080/x"}))
        self.assertEqual(set(normalized.keys()), {"tool", "parameters"})
        self.assertNotIn("id", normalized)
        self.assertNotIn("actor", normalized)
        self.assertEqual(normalized["parameters"]["url"], "http://127.0.0.1:8080/x")

    def test_asset_whitespace_normalized(self):
        a = action("source.list", {"asset": " repo:local/vulnlab "})
        b = action("source.list", {"asset": "repo:local/vulnlab"})
        self.assertEqual(action_hash(a), action_hash(b))


class BasicPolicyTests(unittest.TestCase):
    def test_r0_allowed(self):
        roe = make_roe()
        for tool, params in (
            ("source.list", {"asset": "repo:local/vulnlab"}),
            ("source.read", {"asset": "repo:local/vulnlab", "path": "app.py"}),
            ("code.scan", {"asset": "repo:local/vulnlab", "path": "app.py"}),
        ):
            d = evaluate_action(make_request(action(tool, params), roe))
            self.assertEqual(d.decision, Decision.ALLOW.value, tool)
            self.assertIn("R0_ALLOWED", d.reason_codes)
            self.assertEqual(d.roe_revision, 1)
            self.assertEqual(d.policy_version, "gate-v1")
            self.assertEqual(d.detail["actor"], "agent:code_auditor")
            self.assertEqual(d.detail["tool_version"], "1.0")

    def test_r1_allowed(self):
        roe = make_roe()
        d = evaluate_action(make_request(action("http.observe", {"url": "http://127.0.0.1:8080/"}), roe))
        self.assertEqual(d.decision, Decision.ALLOW.value)
        self.assertIn("R1_ALLOWED", d.reason_codes)

    def test_unknown_tool(self):
        roe = make_roe()
        d = evaluate_action(make_request(action("nope", {}), roe, tool=None))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("UNKNOWN_TOOL", d.reason_codes)

    def test_tool_not_allowed(self):
        roe = make_roe(allowed_tools=["source.list"])
        d = evaluate_action(make_request(action("code.scan"), roe))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("TOOL_NOT_ALLOWED", d.reason_codes)

    def test_r4_and_unknown_tier_prohibited(self):
        roe = make_roe(maximum_risk="R3", allowed_tools=FILE_TOOLS + ["test.destructive", "test.weird"])
        d = evaluate_action(make_request(action("test.destructive", {"asset": "repo:local/vulnlab"}), roe))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("PROHIBITED_RISK_TIER", d.reason_codes)
        roe2 = make_roe(maximum_risk="R3", allowed_tools=FILE_TOOLS + ["test.weird"])
        req = make_request(action("test.weird", {"asset": "repo:local/vulnlab"}), roe2, tool=manifest("test.weird", "R9"))
        d2 = evaluate_action(req)
        self.assertIn("PROHIBITED_RISK_TIER", d2.reason_codes)

    def test_risk_above_roe_maximum(self):
        roe = make_roe(maximum_risk="R1", allowed_tools=FILE_TOOLS + ["test.active"])
        d = evaluate_action(make_request(action("test.active", {"asset": "repo:local/vulnlab"}), roe))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("RISK_EXCEEDS_ROE", d.reason_codes)

    def test_agent_risk_hint_ignored(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"}, agent_risk_hint="R0")
        d = evaluate_action(make_request(act, roe))
        self.assertEqual(d.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertIn("R2_APPROVAL_REQUIRED", d.reason_codes)

    def test_manifest_name_mismatch_is_malformed(self):
        roe = make_roe()
        req = make_request(action("code.scan"), roe, tool=manifest("source.read", "R0"))
        d = evaluate_action(req)
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("MALFORMED_ACTION", d.reason_codes)

    def test_malformed_action_parameters(self):
        roe = make_roe()
        d = evaluate_action(make_request(action("code.scan", parameters=["app.py"]), roe))  # type: ignore[arg-type]
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("MALFORMED_ACTION", d.reason_codes)
        d2 = evaluate_action(make_request(action("", {}), roe))
        self.assertIn("MALFORMED_ACTION", d2.reason_codes)


class RoeGateTests(unittest.TestCase):
    def test_draft_roe_denied(self):
        draft = RoE(engagement_id="eng_1", assets_include=["repo:local/vulnlab"], starts_at=STARTS, ends_at=ENDS)
        d = evaluate_action(make_request(action("code.scan"), draft, tool=manifest("code.scan", "R0")))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("ROE_NOT_APPROVED", d.reason_codes)

    def test_revoked_roe_denied(self):
        roe = make_roe()
        revoked = RoE.from_dict(roe.to_dict())
        revoked.status = "REVOKED"
        d = evaluate_action(make_request(action("code.scan"), revoked))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("ROE_NOT_APPROVED", d.reason_codes)

    def test_verified_flag_false_denied(self):
        roe = make_roe()
        d = evaluate_action(make_request(action("code.scan"), roe, roe_verified=False))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("ROE_SIGNATURE_INVALID", d.reason_codes)

    def test_missing_signature_denied(self):
        roe = make_roe()
        unsigned = RoE.from_dict(roe.to_dict())
        unsigned.signature = None
        d = evaluate_action(make_request(action("code.scan"), unsigned))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("ROE_SIGNATURE_INVALID", d.reason_codes)

    def test_tampered_roe_does_not_verify(self):
        roe = make_roe()
        tampered = RoE.from_dict(roe.to_dict())
        tampered.assets_include.append("evil.test")
        self.assertFalse(verify_roe(tampered, KEY))
        d = evaluate_action(make_request(action("code.scan"), tampered, roe_verified=verify_roe(tampered, KEY)))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("ROE_SIGNATURE_INVALID", d.reason_codes)

    def test_wrong_key_does_not_verify(self):
        roe = make_roe()
        self.assertFalse(verify_roe(roe, OTHER_KEY))
        d = evaluate_action(make_request(action("code.scan"), roe, roe_verified=verify_roe(roe, OTHER_KEY)))
        self.assertIn("ROE_SIGNATURE_INVALID", d.reason_codes)

    def test_window_boundaries(self):
        roe = make_roe()
        act = action("code.scan")
        for now, expect in (
            ("2026-12-28T10:59:59Z", Decision.DENY.value),
            ("2026-12-28T11:00:00Z", Decision.ALLOW.value),
            ("2026-12-28T12:59:59Z", Decision.ALLOW.value),
            ("2026-12-28T13:00:00Z", Decision.DENY.value),
            ("2026-12-28T13:00:01Z", Decision.DENY.value),
        ):
            d = evaluate_action(make_request(act, roe, now=now, budget=BudgetState(started_at=now)))
            self.assertEqual(d.decision, expect, now)
            if expect == Decision.DENY.value:
                self.assertIn("OUTSIDE_TESTING_WINDOW", d.reason_codes)

    def test_engagement_and_tenant_mismatch(self):
        roe = make_roe()
        d = evaluate_action(make_request(action("code.scan", engagement_id="eng_other"), roe))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("ENGAGEMENT_MISMATCH", d.reason_codes)
        d2 = evaluate_action(make_request(action("code.scan", tenant_id="tenant_other"), roe))
        self.assertIn("TENANT_MISMATCH", d2.reason_codes)

    def test_invalid_roe_numbers_fail_closed(self):
        cases = [
            {"max_requests_per_run": 0},
            {"max_requests_per_run": -1},
            {"max_requests_per_host_per_minute": 0},
            {"max_task_tokens": 0},
            {"max_wall_minutes": -5},
            {"max_cost_usd": -0.01},
            {"max_cost_usd": float("nan")},
            {"max_cost_usd": float("inf")},
            {"maximum_risk": "R9"},
            {"starts_at": ENDS, "ends_at": STARTS},
            {"starts_at": "not-a-date"},
            {"allowed_tools": "code.scan"},
        ]
        for overrides in cases:
            roe = make_roe(**overrides)
            d = evaluate_action(make_request(action("code.scan"), roe))
            self.assertEqual(d.decision, Decision.DENY.value, overrides)
            self.assertIn("ROE_INVALID", d.reason_codes, overrides)

    def test_too_many_includes_invalid(self):
        roe = make_roe(assets_include=[f"repo:org/r{i}" for i in range(1001)])
        d = evaluate_action(make_request(action("code.scan"), roe))
        self.assertIn("ROE_INVALID", d.reason_codes)


class ScopePolicyTests(unittest.TestCase):
    def test_out_of_scope_and_excluded(self):
        roe = make_roe(assets_include=["repo:org/*"], assets_exclude=["repo:org/secret"])
        d = evaluate_action(make_request(action("code.scan", {"asset": "repo:other/x", "path": "a.py"}), roe))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("OUT_OF_SCOPE", d.reason_codes)
        d2 = evaluate_action(make_request(action("code.scan", {"asset": "repo:org/secret", "path": "a.py"}), roe))
        self.assertIn("ASSET_EXCLUDED", d2.reason_codes)

    def test_http_scope_and_forbidden_target(self):
        roe = make_roe(assets_include=["127.0.0.1", "169.254.169.254"], assets_exclude=["127.0.0.99"])
        d = evaluate_action(make_request(action("http.observe", {"url": "http://127.0.0.99/"}), roe))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("ASSET_EXCLUDED", d.reason_codes)
        d2 = evaluate_action(make_request(action("http.observe", {"url": "http://evil.test/"}), roe))
        self.assertIn("OUT_OF_SCOPE", d2.reason_codes)
        d3 = evaluate_action(make_request(action("http.observe", {"url": "http://169.254.169.254/latest/meta-data/"}), roe))
        self.assertIn("PROHIBITED_TARGET", d3.reason_codes)
        d4 = evaluate_action(make_request(action("http.observe", {"url": "http://[::ffff:169.254.169.254]/"}), roe))
        self.assertIn("PROHIBITED_TARGET", d4.reason_codes)

    def test_http_missing_or_bad_params(self):
        roe = make_roe()
        d = evaluate_action(make_request(action("http.observe", {}), roe))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("AMBIGUOUS_TARGET", d.reason_codes)
        d2 = evaluate_action(make_request(action("http.observe", {"url": "http://allowed@evil.test/"}), roe))
        self.assertIn("MALFORMED_TARGET", d2.reason_codes)
        d3 = evaluate_action(make_request(action("http.observe", {"url": "http://127.0.0.1/", "method": "POST"}), roe))
        self.assertIn("MALFORMED_TARGET", d3.reason_codes)
        d4 = evaluate_action(make_request(action("http.observe", {"url": "http://127.0.0.1/", "method": "get"}), roe))
        self.assertEqual(d4.decision, Decision.ALLOW.value)

    def test_file_tool_scope_and_paths(self):
        roe = make_roe()
        for params in (
            {"asset": "repo:local/vulnlab"},
            {"asset": "repo:local/vulnlab", "path": "../etc/passwd"},
            {"asset": "repo:local/vulnlab", "path": "/etc/passwd"},
            {"asset": "repo:local/vulnlab", "path": "a/../../b"},
            {"asset": "repo:local/vulnlab", "path": "a\\b"},
            {"asset": "repo:local/vulnlab", "path": "C:\\x"},
        ):
            d = evaluate_action(make_request(action("source.read", params), roe))
            self.assertEqual(d.decision, Decision.DENY.value, params)
            self.assertIn("MALFORMED_TARGET", d.reason_codes, params)
        d = evaluate_action(make_request(action("source.read", {}), roe))
        self.assertIn("AMBIGUOUS_TARGET", d.reason_codes)
        d2 = evaluate_action(make_request(action("source.list", {"asset": "repo:local/other"}), roe))
        self.assertIn("OUT_OF_SCOPE", d2.reason_codes)

    def test_other_tool_requires_target(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        d = evaluate_action(make_request(action("test.active", {}), roe, tool=manifest("test.active", "R2")))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("AMBIGUOUS_TARGET", d.reason_codes)


class BudgetPolicyTests(unittest.TestCase):
    def test_request_count_budget(self):
        roe = make_roe(max_requests_per_run=5)
        budget = BudgetState(started_at=NOW, total_requests=4)
        self.assertEqual(evaluate_action(make_request(action("code.scan"), roe, budget=budget)).decision, Decision.ALLOW.value)
        budget.total_requests = 5
        d = evaluate_action(make_request(action("code.scan"), roe, budget=budget))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("BUDGET_EXCEEDED", d.reason_codes)

    def test_token_and_cost_and_wall_budgets(self):
        roe = make_roe(max_task_tokens=100, max_cost_usd=1.5, max_wall_minutes=10)
        b1 = BudgetState(started_at=NOW, tokens_used=100)
        self.assertIn("BUDGET_EXCEEDED", evaluate_action(make_request(action("code.scan"), roe, budget=b1)).reason_codes)
        b2 = BudgetState(started_at=NOW, cost_usd=1.5)
        self.assertIn("BUDGET_EXCEEDED", evaluate_action(make_request(action("code.scan"), roe, budget=b2)).reason_codes)
        b3 = BudgetState(started_at="2026-12-28T11:49:59Z")  # 10m01s earlier
        d3 = evaluate_action(make_request(action("code.scan"), roe, budget=b3))
        self.assertIn("BUDGET_EXCEEDED", d3.reason_codes)
        b4 = BudgetState(started_at="2026-12-28T11:50:00Z")  # exactly 10m
        self.assertEqual(evaluate_action(make_request(action("code.scan"), roe, budget=b4)).decision, Decision.ALLOW.value)

    def test_per_host_rate_limit(self):
        roe = make_roe(max_requests_per_host_per_minute=3)
        now_epoch = parse_ts(NOW).timestamp()
        act = action("http.observe", {"url": "http://127.0.0.1:8080/"})
        b = BudgetState(started_at=NOW, host_request_times={"127.0.0.1": [now_epoch - 50, now_epoch - 30, now_epoch - 1]})
        d = evaluate_action(make_request(act, roe, budget=b))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("RATE_LIMIT_EXCEEDED", d.reason_codes)
        # Old timestamps outside the 60 s window do not count.
        b_old = BudgetState(started_at=NOW, host_request_times={"127.0.0.1": [now_epoch - 61, now_epoch - 60, now_epoch - 300]})
        self.assertEqual(evaluate_action(make_request(act, roe, budget=b_old)).decision, Decision.ALLOW.value)
        # Default port and uppercase host normalize to the same rate-limit key.
        b_alt = BudgetState(started_at=NOW, host_request_times={"127.0.0.1": [now_epoch - 10, now_epoch - 20, now_epoch - 30]})
        d_alt = evaluate_action(make_request(action("http.observe", {"url": "HTTP://127.0.0.1:80/"}), roe, budget=b_alt))
        self.assertIn("RATE_LIMIT_EXCEEDED", d_alt.reason_codes)
        # File tools are not rate-limited by host timestamps.
        self.assertEqual(evaluate_action(make_request(action("code.scan"), roe, budget=b)).decision, Decision.ALLOW.value)

    def test_invalid_budget_fails_closed(self):
        roe = make_roe()
        req = PolicyRequest(
            action=action("code.scan"),
            tool=manifest("code.scan", "R0"),
            roe=roe,
            roe_verified=True,
            budget=None,  # type: ignore[arg-type]
            now=NOW,
        )
        d = evaluate_action(req)
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("POLICY_ERROR", d.reason_codes)
        b = BudgetState(started_at="garbage")
        self.assertIn("POLICY_ERROR", evaluate_action(make_request(action("code.scan"), roe, budget=b)).reason_codes)


class ApprovalPolicyTests(unittest.TestCase):
    def test_r2_requires_approval_then_allows_with_signed_approval(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        d0 = evaluate_action(make_request(act, roe))
        self.assertEqual(d0.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertEqual(d0.reason_codes, ["R2_APPROVAL_REQUIRED"])
        approval = make_approval(act, roe)
        d1 = evaluate_action(make_request(act, roe, approvals=[approval]))
        self.assertEqual(d1.decision, Decision.ALLOW.value)
        self.assertIn("APPROVAL_PRESENT", d1.reason_codes)
        self.assertEqual(d1.approval_id, approval.approval_id)

    def test_approval_from_different_tenant_is_rejected(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        approval = make_approval(act, roe, tenant="other_tenant")
        d = evaluate_action(make_request(act, roe, approvals=[approval]))
        self.assertEqual(d.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertIn("R2_APPROVAL_REQUIRED", d.reason_codes)
        self.assertIn("APPROVAL_INVALID", d.reason_codes)

    def test_strong_approval_satisfies_r2(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        approval = make_approval(act, roe, strength="strong")
        self.assertEqual(evaluate_action(make_request(act, roe, approvals=[approval])).decision, Decision.ALLOW.value)

    def test_approval_bound_to_hash_revision_engagement(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        other = action("test.active", {"asset": "repo:local/vulnlab", "extra": "x"})
        approval_for_other = make_approval(other, roe)
        self.assertEqual(
            evaluate_action(make_request(act, roe, approvals=[approval_for_other])).decision,
            Decision.REQUIRE_APPROVAL.value,
        )
        wrong_engagement = make_approval(act, roe, engagement="eng_other")
        self.assertEqual(
            evaluate_action(make_request(act, roe, approvals=[wrong_engagement])).decision,
            Decision.REQUIRE_APPROVAL.value,
        )
        wrong_revision = make_approval(act, roe, revision=2)
        d = evaluate_action(make_request(act, roe, approvals=[wrong_revision]))
        self.assertEqual(d.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertIn("APPROVAL_INVALID", d.reason_codes)
        self.assertIn("R2_APPROVAL_REQUIRED", d.reason_codes)

    def test_expired_and_consumed_approvals(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        expired = make_approval(act, roe, expires_at=NOW)  # exclusive end -> invalid exactly at NOW
        d = evaluate_action(make_request(act, roe, approvals=[expired]))
        self.assertEqual(d.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertIn("APPROVAL_INVALID", d.reason_codes)
        consumed = make_approval(act, roe, consumed_at="2026-12-28T11:59:00Z")
        d2 = evaluate_action(make_request(act, roe, approvals=[consumed]))
        self.assertEqual(d2.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertIn("APPROVAL_INVALID", d2.reason_codes)

    def test_invalid_approval_count_adds_note(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        d = evaluate_action(make_request(act, roe, invalid_approval_count=1))
        self.assertEqual(d.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertIn("APPROVAL_INVALID", d.reason_codes)
        self.assertIn("R2_APPROVAL_REQUIRED", d.reason_codes)

    def test_r3_requires_strong_approval(self):
        roe = make_roe(maximum_risk="R3", allowed_tools=FILE_TOOLS + ["test.proof"])
        act = action("test.proof", {"asset": "repo:local/vulnlab"})
        weak = make_approval(act, roe, strength="standard")
        d = evaluate_action(make_request(act, roe, approvals=[weak]))
        self.assertEqual(d.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertIn("R3_APPROVAL_REQUIRED", d.reason_codes)
        self.assertIn("R3_REQUIRES_STRONG_APPROVAL", d.reason_codes)
        d_none = evaluate_action(make_request(act, roe))
        self.assertEqual(d_none.decision, Decision.REQUIRE_APPROVAL.value)
        self.assertEqual(d_none.reason_codes, ["R3_APPROVAL_REQUIRED"])
        strong = make_approval(act, roe, strength="strong")
        d2 = evaluate_action(make_request(act, roe, approvals=[strong]))
        self.assertEqual(d2.decision, Decision.ALLOW.value)
        self.assertIn("APPROVAL_PRESENT", d2.reason_codes)

    def test_deny_beats_approval(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"], assets_include=["repo:local/other"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        approval = make_approval(act, roe)
        d = evaluate_action(make_request(act, roe, approvals=[approval]))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("OUT_OF_SCOPE", d.reason_codes)
        self.assertNotIn("APPROVAL_PRESENT", d.reason_codes)

    def test_kill_switch_beats_approval(self):
        roe = make_roe(maximum_risk="R2", allowed_tools=FILE_TOOLS + ["test.active"])
        act = action("test.active", {"asset": "repo:local/vulnlab"})
        approval = make_approval(act, roe)
        d = evaluate_action(make_request(act, roe, approvals=[approval], kill_switch=True))
        self.assertEqual(d.decision, Decision.DENY.value)
        self.assertIn("KILL_SWITCH_ACTIVE", d.reason_codes)
        d2 = evaluate_action(make_request(action("code.scan"), roe, kill_switch=True))
        self.assertEqual(d2.decision, Decision.DENY.value)
        self.assertIn("KILL_SWITCH_ACTIVE", d2.reason_codes)


class FailClosedTests(unittest.TestCase):
    def test_malformed_request_objects_never_raise(self):
        roe = make_roe()
        act = action("code.scan")
        for bad in (
            None,
            object(),
            "not a request",
            type("R", (), {"action": act})(),
            type("R", (), {"action": act, "roe": roe})(),
            type("R", (), {"action": None, "roe": roe})(),
            make_request(act, roe, now="not-a-timestamp"),
        ):
            d = evaluate_action(bad)  # type: ignore[arg-type]
            self.assertEqual(d.decision, Decision.DENY.value)
            self.assertIn("POLICY_ERROR", d.reason_codes)

    def test_policy_version_propagates(self):
        roe = make_roe()
        req = make_request(action("code.scan"), roe)
        req.policy_version = "gate-test"
        d = evaluate_action(req)
        self.assertEqual(d.policy_version, "gate-test")
        self.assertEqual(d.decided_at, NOW)


if __name__ == "__main__":
    unittest.main()
