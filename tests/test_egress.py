import unittest

from aegis.egress import EgressGuard
from aegis.scope import ScopeMatcher


def make_guard(include, exclude, answers, now_fn=None):
    answers = {k: list(v) for k, v in answers.items()}

    def resolver(host, port):
        if host not in answers:
            raise OSError("NXDOMAIN")
        return answers[host]

    guard = EgressGuard(ScopeMatcher(include, exclude), resolver=resolver, now_fn=now_fn)
    return guard, answers


class EgressGuardTests(unittest.TestCase):
    def test_allows_in_scope_loopback_literal(self):
        guard, _ = make_guard(["127.0.0.1"], [], {})
        d = guard.check_url("http://127.0.0.1:8080/lab")
        self.assertTrue(d.allowed)
        self.assertIsNone(d.reason_code)
        self.assertEqual(d.pinned_ip, "127.0.0.1")
        self.assertEqual(d.resolved_ips, ["127.0.0.1"])
        self.assertEqual(d.port, 8080)
        self.assertEqual(d.host, "127.0.0.1")

    def test_hostname_resolution_allowed(self):
        guard, _ = make_guard(["lab.test"], [], {"lab.test": ["127.0.0.1"]})
        d = guard.check_url("http://lab.test/")
        self.assertTrue(d.allowed)
        self.assertEqual(d.pinned_ip, "127.0.0.1")
        self.assertEqual(d.resolved_ips, ["127.0.0.1"])

    def test_out_of_scope_host_denied(self):
        guard, _ = make_guard(["lab.test"], [], {"evil.test": ["127.0.0.1"]})
        d = guard.check_url("http://evil.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "OUT_OF_SCOPE")

    def test_excluded_host_denied(self):
        guard, _ = make_guard(["*.lab.test"], ["secret.lab.test"], {"secret.lab.test": ["127.0.0.1"]})
        d = guard.check_url("http://secret.lab.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "ASSET_EXCLUDED")

    def test_malformed_url_denied(self):
        guard, _ = make_guard(["lab.test"], [], {})
        for raw in ("http://allowed@evil.test/", "ftp://lab.test/", "http://", "http://2130706433/"):
            d = guard.check_url(raw)
            self.assertFalse(d.allowed, raw)
            self.assertEqual(d.reason_code, "MALFORMED_TARGET", raw)

    def test_forbidden_literal_never_resolved_or_allowed(self):
        calls = []

        def resolver(host, port):
            calls.append(host)
            return ["127.0.0.1"]

        guard = EgressGuard(ScopeMatcher(["169.254.169.254", "169.254.0.0/16"], []), resolver=resolver)
        for url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/",
            "http://100.100.100.200/",
        ):
            d = guard.check_url(url)
            self.assertFalse(d.allowed, url)
            self.assertEqual(d.reason_code, "PROHIBITED_TARGET", url)
        self.assertEqual(calls, [])

    def test_mixed_answers_with_forbidden_ip_denied(self):
        guard, _ = make_guard(["lab.test"], [], {"lab.test": ["10.0.0.5", "169.254.169.254"]})
        d = guard.check_url("http://lab.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "PROHIBITED_TARGET")

    def test_mixed_answers_with_excluded_ip_denied(self):
        guard, _ = make_guard(["lab.test"], ["10.0.0.9"], {"lab.test": ["10.0.0.5", "10.0.0.9"]})
        d = guard.check_url("http://lab.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "RESOLVED_IP_EXCLUDED")

    def test_ipv4_mapped_forbidden_answer_denied(self):
        guard, _ = make_guard(["lab.test"], [], {"lab.test": ["::ffff:169.254.169.254"]})
        d = guard.check_url("http://lab.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "PROHIBITED_TARGET")

    def test_cidr_include_requires_all_answers_inside(self):
        guard, _ = make_guard(["lab.test", "127.0.0.0/8"], [], {"lab.test": ["127.0.0.5", "10.0.0.5"]})
        d = guard.check_url("http://lab.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "RESOLVED_IP_EXCLUDED")

        guard2, _ = make_guard(["lab.test", "127.0.0.0/8"], [], {"lab.test": ["127.0.0.5"]})
        self.assertTrue(guard2.check_url("http://lab.test/").allowed)

        guard3, _ = make_guard(["lab.test", "127.0.0.0/8"], ["127.0.0.1"], {"lab.test": ["127.0.0.1"]})
        self.assertEqual(guard3.check_url("http://lab.test/").reason_code, "RESOLVED_IP_EXCLUDED")

    def test_unresolvable_and_empty_answers(self):
        guard, _ = make_guard(["lab.test"], [], {})
        self.assertEqual(guard.check_url("http://lab.test/").reason_code, "UNRESOLVED_HOST")
        guard2, _ = make_guard(["lab.test"], [], {"lab.test": []})
        self.assertEqual(guard2.check_url("http://lab.test/").reason_code, "UNRESOLVED_HOST")
        guard3, _ = make_guard(["lab.test"], [], {"lab.test": ["not-an-ip"]})
        self.assertEqual(guard3.check_url("http://lab.test/").reason_code, "UNRESOLVED_HOST")

    def test_resolver_exception_fails_closed(self):
        def resolver(host, port):
            raise RuntimeError("dns down")

        guard = EgressGuard(ScopeMatcher(["lab.test"], []), resolver=resolver)
        d = guard.check_url("http://lab.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "UNRESOLVED_HOST")

    def test_dns_change_between_calls_fails_closed(self):
        guard, answers = make_guard(["lab.test"], ["10.0.0.9"], {"lab.test": ["10.0.0.5"]})
        self.assertTrue(guard.check_url("http://lab.test/").allowed)
        answers["lab.test"] = ["10.0.0.9"]
        d = guard.check_url("http://lab.test/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "RESOLVED_IP_EXCLUDED")

    def test_redirects(self):
        guard, _ = make_guard(["lab.test", "alt.lab.test"], [], {"lab.test": ["127.0.0.1"], "alt.lab.test": ["127.0.0.2"], "evil.test": ["127.0.0.3"]})
        # relative redirect stays in scope
        self.assertTrue(guard.check_redirect("http://lab.test/start", "/next").allowed)
        self.assertEqual(guard.check_redirect("http://lab.test/start", "/next").url, "http://lab.test/next")
        # same-scope absolute redirect
        self.assertTrue(guard.check_redirect("http://lab.test/start", "http://alt.lab.test/x").allowed)
        # metadata redirect denied
        d = guard.check_redirect("http://lab.test/start", "http://169.254.169.254/")
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "PROHIBITED_TARGET")
        # excluded/out-of-scope host
        self.assertEqual(guard.check_redirect("http://lab.test/start", "http://evil.test/").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(guard.check_redirect("http://lab.test/start", "//evil.test/x").reason_code, "OUT_OF_SCOPE")
        # bad schemes and mangled targets
        self.assertEqual(guard.check_redirect("http://lab.test/start", "file:///etc/passwd").reason_code, "MALFORMED_TARGET")
        self.assertEqual(guard.check_redirect("http://lab.test/start", "javascript:alert(1)").reason_code, "MALFORMED_TARGET")
        self.assertEqual(guard.check_redirect("http://lab.test/start", "http://lab.test\\@evil.test/").reason_code, "MALFORMED_TARGET")
        self.assertEqual(guard.check_redirect("http://lab.test/start", "").reason_code, "MALFORMED_TARGET")
        self.assertEqual(guard.check_redirect("http://lab.test/start", "http://lab.test/a b").reason_code, "MALFORMED_TARGET")


if __name__ == "__main__":
    unittest.main()
