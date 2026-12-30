"""Tests for port, protocol and method scope in scope, policy and egress."""
from __future__ import annotations

import unittest

from aegis.egress import EgressGuard
from aegis.models import Action, BudgetState, Decision, PolicyRequest, RoE, ToolManifest, new_id
from aegis.policy import evaluate_action
from aegis.roe import approve_roe
from aegis.scope import ScopeMatcher

KEY = bytes(range(32))
NOW = "2026-12-28T12:00:00Z"
STARTS = "2026-12-28T11:00:00Z"
ENDS = "2026-12-28T13:00:00Z"


def make_roe(include, exclude=None, *, allowed_tools=None, maximum_risk="R1"):
    roe = RoE(
        engagement_id="eng_ports",
        tenant_id="default",
        assets_include=list(include),
        assets_exclude=list(exclude or []),
        starts_at=STARTS,
        ends_at=ENDS,
        maximum_risk=maximum_risk,
        allowed_tools=list(allowed_tools or ["http.observe"]),
    )
    return approve_roe(roe, KEY, "user_lead", now="2026-12-28T10:00:00Z")


def make_action(url, method=None):
    params = {"url": url}
    if method is not None:
        params["method"] = method
    return Action(
        id=new_id("act"),
        tenant_id="default",
        engagement_id="eng_ports",
        objective_id="obj_1",
        intent_id="int_1",
        tool="http.observe",
        parameters=params,
        actor="agent:web_tester",
    )


def evaluate(url, method=None, *, include=None, exclude=None):
    roe = make_roe(include or ["http://127.0.0.1:8080"], exclude)
    tool = ToolManifest(
        name="http.observe",
        version="1.0",
        description="test",
        risk_tier="R1",
        permissions=["net.egress"],
        input_schema={},
        resource_ceiling={},
    )
    request = PolicyRequest(
        action=make_action(url, method),
        tool=tool,
        roe=roe,
        roe_verified=True,
        approvals=[],
        budget=BudgetState(started_at=NOW),
        now=NOW,
    )
    return evaluate_action(request)


class UrlAndPortScopeTests(unittest.TestCase):
    def test_url_pattern_limits_scheme_host_and_port(self):
        m = ScopeMatcher(["http://127.0.0.1:8080"], [])
        self.assertEqual(m.check_url("http://127.0.0.1:8080/x", method="GET").reason_code, None)
        self.assertEqual(m.check_url("https://127.0.0.1:8080/x").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check_url("http://127.0.0.1:9090/x").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check_url("http://127.0.0.2:8080/x").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check("http://127.0.0.1:8080/x").allowed, True)
        self.assertEqual(m.check("http://127.0.0.1:9090/x").allowed, False)

    def test_url_pattern_default_ports(self):
        http_m = ScopeMatcher(["http://app.test"], [])
        self.assertTrue(http_m.check_url("http://app.test/").allowed)
        self.assertEqual(http_m.check_url("https://app.test/").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(http_m.check_url("http://app.test:8080/").reason_code, "OUT_OF_SCOPE")
        https_m = ScopeMatcher(["https://app.test"], [])
        self.assertTrue(https_m.check_url("https://app.test:443/").allowed)
        self.assertEqual(https_m.check_url("http://app.test/").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(https_m.check_url("https://app.test:8443/").reason_code, "OUT_OF_SCOPE")

    def test_url_pattern_with_wildcard_host(self):
        m = ScopeMatcher(["https://*.lab.test:8443"], [])
        self.assertTrue(m.check_url("https://api.lab.test:8443/x").allowed)
        self.assertEqual(m.check_url("http://api.lab.test:8443/x").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check_url("https://api.lab.test:443/x").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check_url("https://lab.test:8443/x").reason_code, "OUT_OF_SCOPE")

    def test_hostport_patterns_scheme_agnostic(self):
        m = ScopeMatcher(["app.test:8443"], [])
        self.assertTrue(m.check_url("http://app.test:8443/").allowed)
        self.assertTrue(m.check_url("https://app.test:8443/").allowed)
        self.assertEqual(m.check_url("http://app.test:8444/").reason_code, "OUT_OF_SCOPE")
        # A host-only target has no port; a port-scoped entry does not include it.
        self.assertEqual(m.check("app.test").reason_code, "OUT_OF_SCOPE")

    def test_ipv6_hostport_and_url_patterns(self):
        m = ScopeMatcher(["[::1]:8080"], [])
        self.assertTrue(m.check_url("http://[::1]:8080/").allowed)
        self.assertEqual(m.check_url("http://[::1]:9090/").reason_code, "OUT_OF_SCOPE")
        m2 = ScopeMatcher(["http://[::1]:8080"], [])
        self.assertTrue(m2.check_url("http://[::1]:8080/a").allowed)
        self.assertEqual(m2.check_url("https://[::1]:8080/a").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m2.check_url("http://[::2]:8080/a").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(
            ScopeMatcher(["[::1]:notaport"], []).check_url("http://[::1]:8080/").reason_code,
            "MALFORMED_TARGET",
        )
        self.assertEqual(
            ScopeMatcher(["[::1]:99999"], []).check_url("http://[::1]:8080/").reason_code,
            "MALFORMED_TARGET",
        )

    def test_wildcard_port_pattern(self):
        m = ScopeMatcher(["*.lab.test:9000"], [])
        self.assertTrue(m.check_url("http://api.lab.test:9000/").allowed)
        self.assertEqual(m.check_url("http://api.lab.test:9001/").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check_url("http://lab.test:9000/").reason_code, "OUT_OF_SCOPE")

    def test_exclusions_apply_to_specific_scheme_and_port(self):
        m = ScopeMatcher(["app.test"], ["https://app.test", "app.test:9000"])
        self.assertTrue(m.check_url("http://app.test/").allowed)
        self.assertTrue(m.check_url("http://app.test:8080/").allowed)
        self.assertEqual(m.check_url("https://app.test/").reason_code, "ASSET_EXCLUDED")
        self.assertEqual(m.check_url("http://app.test:9000/").reason_code, "ASSET_EXCLUDED")
        # Plain host exclusion still blocks every port and scheme.
        m2 = ScopeMatcher(["app.test"], ["app.test"])
        self.assertEqual(m2.check_url("http://app.test:1234/").reason_code, "ASSET_EXCLUDED")

    def test_legacy_scope_still_allows_any_port_when_unrestricted(self):
        m = ScopeMatcher(["127.0.0.0/8"], [])
        self.assertTrue(m.check_url("http://127.0.0.5:12345/").allowed)
        m2 = ScopeMatcher(["*.lab.test"], [])
        self.assertTrue(m2.check_url("https://api.lab.test:8443/").allowed)

    def test_url_cidr_still_checked_in_egress(self):
        guard = EgressGuard(ScopeMatcher(["http://lab.test:8080", "127.0.0.0/8"], []), resolver=lambda h, p: ["127.0.0.1"])
        self.assertTrue(guard.check_url("http://lab.test:8080/").allowed)


class MethodScopeTests(unittest.TestCase):
    def test_method_allowlist_include_and_default(self):
        m = ScopeMatcher(["http://app.test:8080", "method:GET,HEAD"], [])
        self.assertTrue(m.check_url("http://app.test:8080/x", method="GET").allowed)
        self.assertTrue(m.check_url("http://app.test:8080/x", method="HEAD").allowed)
        self.assertTrue(m.check_url("http://app.test:8080/x", method="get").allowed)
        self.assertEqual(m.check_url("http://app.test:8080/x", method="POST").reason_code, "METHOD_NOT_ALLOWED")
        self.assertEqual(m.check_url("http://app.test:8080/x").reason_code, "MALFORMED_TARGET")
        self.assertEqual(m.check("http://app.test:8080/x").reason_code, "MALFORMED_TARGET")
        self.assertEqual(m.check_url("http://app.test:8080/x", method="BAD METHOD").reason_code, "MALFORMED_TARGET")
        self.assertEqual(m.method_allowlist, frozenset({"GET", "HEAD"}))

    def test_method_denylist(self):
        m = ScopeMatcher(["http://app.test:8080"], ["method:DELETE,POST"])
        self.assertTrue(m.check_url("http://app.test:8080/x", method="GET").allowed)
        self.assertEqual(m.check_url("http://app.test:8080/x", method="delete").reason_code, "ASSET_EXCLUDED")
        self.assertEqual(m.check_url("http://app.test:8080/x", method="POST").reason_code, "ASSET_EXCLUDED")
        self.assertEqual(m.method_denylist, frozenset({"DELETE", "POST"}))
        # A generic check without a method cannot evaluate a method scope entry.
        self.assertEqual(m.check("http://app.test:8080/x").reason_code, "MALFORMED_TARGET")
        self.assertTrue(m.check_url("http://app.test:8080/x", method="GET").allowed)

    def test_invalid_new_scope_entries_fail_closed_for_urls(self):
        for bad in (
            "http://",
            "http://app.test/path",
            "http://app.test?q=1",
            "https://app.test:0",
            "https://app.test:99999",
            "app.test:0",
            "app.test:70000",
            "*.lab.test:0",
            "method:",
            "method:get",
            "method:GET,",
            "method:G3T",
        ):
            m = ScopeMatcher(["127.0.0.1", bad], [])
            result = m.check_url("http://127.0.0.1:8080/", method="GET")
            self.assertFalse(result.allowed, bad)
            self.assertEqual(result.reason_code, "MALFORMED_TARGET", bad)
            # Host-level checks keep legacy behaviour.
            self.assertTrue(m.check("127.0.0.1").allowed, bad)

    def test_legacy_malformed_patterns_still_ignored(self):
        m = ScopeMatcher(["127.0.0.1", "not a host pattern", "****", "10.0.0.0/999"], [])
        self.assertTrue(m.check_url("http://127.0.0.1:8080/").allowed)


class PolicyPortScopeTests(unittest.TestCase):
    def test_policy_url_pattern_enforced(self):
        allow = evaluate("http://127.0.0.1:8080/", include=["http://127.0.0.1:8080"])
        self.assertEqual(allow.decision, Decision.ALLOW.value, allow.reason_codes)
        wrong_port = evaluate("http://127.0.0.1:9090/", include=["http://127.0.0.1:8080"])
        self.assertEqual(wrong_port.decision, Decision.DENY.value)
        self.assertIn("OUT_OF_SCOPE", wrong_port.reason_codes)
        wrong_scheme = evaluate("https://127.0.0.1:8080/", include=["http://127.0.0.1:8080"])
        self.assertEqual(wrong_scheme.decision, Decision.DENY.value)
        self.assertIn("OUT_OF_SCOPE", wrong_scheme.reason_codes)

    def test_policy_hostport_and_protocol_patterns(self):
        allow = evaluate("https://127.0.0.1:8443/x", include=["127.0.0.1:8443"])
        self.assertEqual(allow.decision, Decision.ALLOW.value, allow.reason_codes)
        deny = evaluate("https://127.0.0.1:9443/x", include=["127.0.0.1:8443"])
        self.assertIn("OUT_OF_SCOPE", deny.reason_codes)

    def test_policy_method_scope(self):
        roe_include = ["http://127.0.0.1:8080", "method:HEAD"]
        head = evaluate("http://127.0.0.1:8080/", method="HEAD", include=roe_include)
        self.assertEqual(head.decision, Decision.ALLOW.value, head.reason_codes)
        get = evaluate("http://127.0.0.1:8080/", method="GET", include=roe_include)
        self.assertEqual(get.decision, Decision.DENY.value)
        self.assertIn("METHOD_NOT_ALLOWED", get.reason_codes)
        # Excluded method.
        denied = evaluate("http://127.0.0.1:8080/", method="HEAD", include=["http://127.0.0.1:8080"], exclude=["method:HEAD"])
        self.assertEqual(denied.decision, Decision.DENY.value)
        self.assertIn("ASSET_EXCLUDED", denied.reason_codes)
        # Invalid method scope fails closed even for GET.
        invalid = evaluate("http://127.0.0.1:8080/", method="GET", include=["http://127.0.0.1:8080", "method:g3t"])
        self.assertEqual(invalid.decision, Decision.DENY.value)
        self.assertIn("MALFORMED_TARGET", invalid.reason_codes)

    def test_policy_reason_code_documented(self):
        from aegis.policy import REASON_CODES

        self.assertIn("METHOD_NOT_ALLOWED", REASON_CODES)
        self.assertIn("PROXY_BIND_DENIED", REASON_CODES)


def make_guard(include, exclude, answers):
    answers = {k: list(v) for k, v in answers.items()}

    def resolver(host, port):
        if host not in answers:
            raise OSError("NXDOMAIN")
        return answers[host]

    return EgressGuard(ScopeMatcher(include, exclude), resolver=resolver), answers


class EgressPortScopeTests(unittest.TestCase):
    def test_egress_protocol_and_port_enforced(self):
        guard, _ = make_guard(
            ["http://lab.test:8080", "https://lab.test:8443"],
            [],
            {"lab.test": ["127.0.0.1"]},
        )
        ok = guard.check_url("http://lab.test:8080/x", method="GET")
        self.assertTrue(ok.allowed, ok.reason_code)
        self.assertEqual(ok.detail["port"], 8080)
        self.assertEqual(ok.detail["scheme"], "http")
        self.assertEqual(ok.detail["method"], "GET")
        self.assertEqual(guard.check_url("https://lab.test:8080/x").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(guard.check_url("http://lab.test:8443/x").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(guard.check_url("http://lab.test:9090/x").reason_code, "OUT_OF_SCOPE")

    def test_egress_method_scope_and_redirects(self):
        guard, _ = make_guard(
            ["http://lab.test:8080", "method:GET"],
            [],
            {"lab.test": ["127.0.0.1"]},
        )
        self.assertTrue(guard.check_url("http://lab.test:8080/").allowed)
        self.assertEqual(guard.check_url("http://lab.test:8080/", method="POST").reason_code, "METHOD_NOT_ALLOWED")
        # Redirect to a different port, scheme or method fails at connection time.
        redirect = guard.check_redirect("http://lab.test:8080/start", "/next", method="GET")
        self.assertTrue(redirect.allowed, redirect.reason_code)
        self.assertEqual(redirect.url, "http://lab.test:8080/next")
        self.assertEqual(
            guard.check_redirect("http://lab.test:8080/start", "http://lab.test:9090/next", method="GET").reason_code,
            "OUT_OF_SCOPE",
        )
        self.assertEqual(
            guard.check_redirect("http://lab.test:8080/start", "https://lab.test:8080/next", method="GET").reason_code,
            "OUT_OF_SCOPE",
        )
        self.assertEqual(
            guard.check_redirect("http://lab.test:8080/start", "/next", method="POST").reason_code,
            "METHOD_NOT_ALLOWED",
        )
        # Invalid method value fails closed.
        self.assertEqual(guard.check_url("http://lab.test:8080/", method="GET /").reason_code, "MALFORMED_TARGET")

    def test_egress_dns_change_with_port_scope_fails_closed(self):
        guard, answers = make_guard(
            ["http://lab.test:8080"],
            ["10.0.0.9"],
            {"lab.test": ["10.0.0.5"]},
        )
        self.assertTrue(guard.check_url("http://lab.test:8080/").allowed)
        answers["lab.test"] = ["10.0.0.9"]
        self.assertEqual(guard.check_url("http://lab.test:8080/").reason_code, "RESOLVED_IP_EXCLUDED")
        answers["lab.test"] = ["169.254.169.254"]
        self.assertEqual(guard.check_url("http://lab.test:8080/").reason_code, "PROHIBITED_TARGET")
        answers["lab.test"] = ["not-an-ip"]
        self.assertEqual(guard.check_url("http://lab.test:8080/").reason_code, "UNRESOLVED_HOST")

    def test_egress_invalid_scope_fails_closed(self):
        guard, _ = make_guard(["http://lab.test:8080", "method:get"], [], {"lab.test": ["127.0.0.1"]})
        decision = guard.check_url("http://lab.test:8080/", method="GET")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "MALFORMED_TARGET")
        guard2, _ = make_guard(["lab.test:99999"], [], {"lab.test": ["127.0.0.1"]})
        self.assertEqual(guard2.check_url("http://lab.test/").reason_code, "MALFORMED_TARGET")

    def test_proxy_bind_must_be_loopback_and_checks_target(self):
        guard, _ = make_guard(["http://lab.test:8080", "method:GET"], [], {"lab.test": ["127.0.0.1"]})
        bind_v4 = guard.check_proxy_bind("127.0.0.1", 3128)
        self.assertTrue(bind_v4.allowed, bind_v4.reason_code)
        self.assertEqual(bind_v4.detail["proxy_bind"], "127.0.0.1:3128")
        self.assertTrue(guard.check_proxy_bind("::1", 3128).allowed)
        self.assertTrue(guard.check_proxy_bind("localhost", 3128).allowed)
        denied = guard.check_proxy_bind("0.0.0.0", 3128)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "PROXY_BIND_DENIED")
        self.assertEqual(guard.check_proxy_bind("192.168.1.5", 3128).reason_code, "PROXY_BIND_DENIED")
        self.assertEqual(guard.check_proxy_bind("127.0.0.1", 0).reason_code, "MALFORMED_TARGET")
        self.assertEqual(guard.check_proxy_bind("127.0.0.1", 70000).reason_code, "MALFORMED_TARGET")
        # Target checks through the proxy keep port/protocol/method scope.
        via_ok = guard.check_proxy_bind("127.0.0.1", 3128, target_url="http://lab.test:8080/x", method="GET")
        self.assertTrue(via_ok.allowed, via_ok.reason_code)
        self.assertEqual(via_ok.detail["proxy_bind"], "127.0.0.1:3128")
        via_bad_port = guard.check_proxy_bind("127.0.0.1", 3128, target_url="http://lab.test:9090/x", method="GET")
        self.assertEqual(via_bad_port.reason_code, "OUT_OF_SCOPE")
        via_bad_method = guard.check_proxy_bind("127.0.0.1", 3128, target_url="http://lab.test:8080/x", method="HEAD")
        self.assertEqual(via_bad_method.reason_code, "METHOD_NOT_ALLOWED")


if __name__ == "__main__":
    unittest.main()
