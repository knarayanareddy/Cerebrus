import unittest

from aegis.scope import (
    ScopeMatcher,
    canonical_host,
    extract_host,
    is_forbidden_ip,
    is_ip_literal,
    parse_url,
    validate_relative_path,
)


class CanonicalHostTests(unittest.TestCase):
    def test_valid_hosts(self):
        cases = {
            "LOCALHOST": "localhost",
            "localhost.": "localhost",
            "App.Test.Internal": "app.test.internal",
            "example.com": "example.com",
            "127.0.0.1": "127.0.0.1",
            "127.0.0.1": "127.0.0.1",
            "[::1]": "::1",
            "::1": "::1",
            "0:0:0:0:0:0:0:1": "::1",
            "::ffff:169.254.169.254": "169.254.169.254",
            "::ffff:127.0.0.1": "127.0.0.1",
            "sub_1.example.com": "sub_1.example.com",
        }
        for raw, expected in cases.items():
            self.assertEqual(canonical_host(raw), expected, raw)

    def test_malformed_and_numeric_hosts_rejected(self):
        for raw in (
            "",
            None,
            " localhost",
            "localhost ",
            "local host",
            "localhost\n",
            "example.com..",
            ".",
            "2130706433",
            "0x7f.1",
            "127.1",
            "0177.0.0.1",
            "0x7f000001",
            "017700000001",
            "exämple.com",
            "example.com:80",
            "user@example.com",
            "a\\b",
            "a/b",
            "-bad.example.com",
            "bad-.example.com",
            "fe80::1%eth0",
            "a" * 64 + ".com",
        ):
            self.assertIsNone(canonical_host(raw), repr(raw))


class ParseUrlTests(unittest.TestCase):
    def test_canonicalization(self):
        p = parse_url("HTTP://App.Test.Internal:80/a?B=2&a=1")
        self.assertIsNotNone(p)
        self.assertEqual(p.scheme, "http")
        self.assertEqual(p.host, "app.test.internal")
        self.assertEqual(p.port, 80)
        self.assertEqual(p.path, "/a")
        self.assertEqual(p.query, "B=2&a=1")
        self.assertEqual(p.url, "http://app.test.internal/a?B=2&a=1")

        self.assertEqual(parse_url("https://app.test.internal:443/").url, "https://app.test.internal/")
        self.assertEqual(parse_url("https://app.test.internal:8443/").url, "https://app.test.internal:8443/")
        self.assertEqual(parse_url("http://app.test.internal:8080/").url, "http://app.test.internal:8080/")
        self.assertNotEqual(
            parse_url("http://app.test.internal:80/").url,
            parse_url("http://app.test.internal:8080/").url,
        )
        self.assertEqual(parse_url("http://host").path, "/")
        self.assertEqual(parse_url("http://host#frag").url, "http://host/")
        self.assertEqual(parse_url("http://host/p#frag").url, "http://host/p")
        self.assertEqual(parse_url("http://localhost./").url, "http://localhost/")
        self.assertEqual(parse_url("http://[::1]:8080/").url, "http://[::1]:8080/")
        self.assertEqual(parse_url("http://[::1]:8080/").host, "::1")
        self.assertEqual(parse_url("http://host/Case?Q=A&b=2").url, "http://host/Case?Q=A&b=2")

    def test_malformed_urls_rejected(self):
        for raw in (
            "",
            None,
            "http://",
            "ftp://host/",
            "file:///etc/passwd",
            "//host/path",
            "host/path",
            "http://allowed@evil.test/",
            "http://user:pass@host/",
            "http://evil.test\\@allowed.test/",
            "http://host\\path/",
            "http://host/path with space",
            "http://host/\x00",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://127.1/",
            "http://169.254.169.254\\@allowed.test/",
            "http://exämple.com/",
            "http://host:99999/",
            "http://host:abc/",
            "http://[::1/",
            "http://[fe80::1%25eth0]/",
            "http://:80/",
        ):
            self.assertIsNone(parse_url(raw), repr(raw))

    def test_extract_host(self):
        self.assertEqual(extract_host("http://app.test.internal:8080/x"), "app.test.internal")
        self.assertEqual(extract_host("http://[::ffff:169.254.169.254]/"), "169.254.169.254")
        self.assertIsNone(extract_host("http://x@y/"))
        self.assertIsNone(extract_host("ftp://x/"))


class ForbiddenIpTests(unittest.TestCase):
    def test_forbidden(self):
        for ip in (
            "169.254.169.254",
            "169.254.1.1",
            "100.100.100.200",
            "fd00:ec2::254",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
        ):
            self.assertTrue(is_forbidden_ip(ip), ip)

    def test_allowed(self):
        for ip in ("127.0.0.1", "::1", "10.0.0.5", "192.168.1.10", "8.8.8.8", "2001:4860:4860::8888"):
            self.assertFalse(is_forbidden_ip(ip), ip)

    def test_fail_closed_on_garbage(self):
        for raw in ("", "not-an-ip", "example.com", "127.1"):
            self.assertTrue(is_forbidden_ip(raw), raw)

    def test_ip_literal(self):
        self.assertTrue(is_ip_literal("127.0.0.1"))
        self.assertTrue(is_ip_literal("::1"))
        self.assertTrue(is_ip_literal("[::1]"))
        self.assertFalse(is_ip_literal("example.com"))
        self.assertFalse(is_ip_literal("127.1"))
        self.assertFalse(is_ip_literal("fe80::1%eth0"))


class RelativePathTests(unittest.TestCase):
    def test_valid(self):
        for path in ("app.py", "src/app.py", "a/b/c.txt", ".env", "dir/.hidden"):
            self.assertTrue(validate_relative_path(path), path)

    def test_invalid(self):
        for path in (
            "",
            "/etc/passwd",
            "../x",
            "a/../../b",
            "a/./b",
            "a/",
            "a//b",
            "a\\b",
            "C:\\x",
            "C:x",
            "a\x00b",
            "a\nb",
            ".hidden/..",
            None,
        ):
            self.assertFalse(validate_relative_path(path), repr(path))


class ScopeMatcherTests(unittest.TestCase):
    def test_exact_host_and_url(self):
        m = ScopeMatcher(["app.test.internal"], [])
        self.assertTrue(m.check("app.test.internal").allowed)
        self.assertTrue(m.check("http://app.test.internal:80/x").allowed)
        self.assertFalse(m.check("evil.test").allowed)
        self.assertEqual(m.check("evil.test").reason_code, "OUT_OF_SCOPE")
        self.assertTrue(m.check("HTTP://APP.TEST.INTERNAL/").allowed)

    def test_wildcard_boundaries(self):
        m = ScopeMatcher(["*.example.com"], [])
        for allowed in ("sub.example.com", "a.b.example.com", "http://sub.example.com/x"):
            self.assertTrue(m.check(allowed).allowed, allowed)
        for denied in ("example.com", "evil-example.com", "https://example.com/", "evil-example.com.x"):
            self.assertFalse(m.check(denied).allowed, denied)
            self.assertEqual(m.check(denied).reason_code, "OUT_OF_SCOPE")

    def test_exclusion_wins_over_wildcard(self):
        m = ScopeMatcher(["*.example.com"], ["secret.example.com", "10.9.9.9"])
        self.assertTrue(m.check("api.example.com").allowed)
        res = m.check("secret.example.com")
        self.assertFalse(res.allowed)
        self.assertEqual(res.reason_code, "ASSET_EXCLUDED")
        self.assertEqual(m.check("http://secret.example.com/").reason_code, "ASSET_EXCLUDED")

    def test_repo_matching(self):
        m = ScopeMatcher(["repo:local/vulnlab", "repo:org/*"], [])
        self.assertTrue(m.check("repo:local/vulnlab").allowed)
        self.assertFalse(m.check("repo:local/other").allowed)
        self.assertTrue(m.check("repo:org/service").allowed)
        self.assertTrue(m.check("repo:org/a/b").allowed)
        self.assertFalse(m.check("repo:org").allowed)
        self.assertFalse(m.check("repo:orgx/svc").allowed)
        self.assertEqual(m.check("repo:local/vulnlab/../x").reason_code, "MALFORMED_TARGET")
        self.assertEqual(m.check("repo:*").reason_code, "MALFORMED_TARGET")

    def test_repo_exclusion_prefix(self):
        m = ScopeMatcher(["repo:org/*"], ["repo:org/secret"])
        self.assertTrue(m.check("repo:org/app").allowed)
        self.assertEqual(m.check("repo:org/secret").reason_code, "ASSET_EXCLUDED")

    def test_cidr_and_excluded_host(self):
        m = ScopeMatcher(["127.0.0.0/8"], ["127.0.0.1"])
        self.assertTrue(m.check("127.0.0.5").allowed)
        self.assertTrue(m.check("http://127.0.0.5:8080/").allowed)
        self.assertEqual(m.check("127.0.0.1").reason_code, "ASSET_EXCLUDED")
        self.assertEqual(m.check("http://127.0.0.1/").reason_code, "ASSET_EXCLUDED")
        self.assertEqual(m.check("http://127.0.0.1:8080/x").reason_code, "ASSET_EXCLUDED")
        self.assertEqual(m.check("10.1.2.3").reason_code, "OUT_OF_SCOPE")

    def test_forbidden_ip_overrides_include(self):
        m = ScopeMatcher(["169.254.169.254", "169.254.0.0/16"], [])
        self.assertEqual(m.check("169.254.169.254").reason_code, "PROHIBITED_TARGET")
        self.assertEqual(m.check("http://169.254.169.254/latest/meta-data/").reason_code, "PROHIBITED_TARGET")
        self.assertEqual(m.check("http://[::ffff:169.254.169.254]/").reason_code, "PROHIBITED_TARGET")
        self.assertEqual(m.check("100.100.100.200").reason_code, "PROHIBITED_TARGET")

    def test_loopback_requires_include_and_trailing_dot(self):
        m = ScopeMatcher(["repo:local/x"], [])
        self.assertEqual(m.check("127.0.0.1").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check("http://localhost/").reason_code, "OUT_OF_SCOPE")
        m2 = ScopeMatcher(["localhost"], [])
        self.assertTrue(m2.check("http://localhost./").allowed)
        self.assertTrue(m2.check("LOCALHOST").allowed)

    def test_empty_include_denies_everything(self):
        m = ScopeMatcher([], [])
        self.assertEqual(m.check("127.0.0.1").reason_code, "OUT_OF_SCOPE")
        self.assertEqual(m.check("repo:local/x").reason_code, "OUT_OF_SCOPE")

    def test_malformed_targets(self):
        m = ScopeMatcher(["127.0.0.1", "repo:local/vulnlab"], [])
        for raw in (
            "",
            None,
            123,
            "http://",
            "ftp://x/",
            "http://allowed@evil.test/",
            "http://2130706433/",
            "http://0x7f.1/",
            "127.0.0.1:8080",
            "a b",
            "repo:",
            "repo:noslash",
            "repo:local/vulnlab\x00",
        ):
            res = m.check(raw)
            self.assertFalse(res.allowed, repr(raw))
            self.assertEqual(res.reason_code, "MALFORMED_TARGET", repr(raw))

    def test_malformed_patterns_are_ignored(self):
        m = ScopeMatcher(["127.0.0.1", "not a host pattern", "****", "10.0.0.0/999"], [])
        self.assertTrue(m.check("127.0.0.1").allowed)
        self.assertFalse(m.check("not a host pattern").allowed)

    def test_ipv6_scope(self):
        m = ScopeMatcher(["::1"], [])
        self.assertTrue(m.check("http://[::1]:8080/").allowed)
        self.assertFalse(m.check("http://[::2]/").allowed)


if __name__ == "__main__":
    unittest.main()
