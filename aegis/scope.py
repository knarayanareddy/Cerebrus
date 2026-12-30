"""Scope matching, strict URL/host canonicalization and forbidden IP ranges."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from .models import ScopeResult

DEFAULT_PORTS = {"http": 80, "https": 443}

# Forbidden by policy regardless of any include list (fail closed).
_FORBIDDEN_V4 = (
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
)
_FORBIDDEN_V6 = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("ff00::/8"),
)

_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(frozen=True)
class ParsedURL:
    url: str  # canonical form
    scheme: str
    host: str  # canonical host (IP literals are compressed, IPv4-mapped IPv6 unmapped)
    port: int
    path: str
    query: str


def _canon_ip(value: str) -> str | None:
    """Canonical IP string, with IPv4-mapped IPv6 unmapped to IPv4."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.scope_id:
            return None
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
    return addr.compressed


def is_ip_literal(value: str) -> bool:
    """True when value is a canonical-ish IP literal (not a weird numeric host)."""
    if not isinstance(value, str):
        return False
    candidate = value
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    candidate = candidate.strip().lower()
    if "%" in candidate:
        return False
    return _canon_ip(candidate) is not None


def canonical_host(host: object) -> str | None:
    """Normalize a hostname or IP literal.  None means malformed (fail closed)."""
    if not isinstance(host, str):
        return None
    candidate = host.strip()
    if candidate != host or not candidate:
        return None
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if not candidate:
        return None
    for ch in candidate:
        code = ord(ch)
        if code <= 0x20 or code == 0x7F or code > 0x7E:
            return None
        if ch in "\\/@?#%[]\"'<>`|^":
            return None
    candidate = candidate.lower()
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate or candidate.endswith(".") or ".." in candidate:
        return None

    ip = _canon_ip(candidate)
    if ip is not None:
        return ip

    # Reject non-canonical numeric forms such as 2130706433, 0x7f.1, 127.1, 0177.0.0.1.
    labels = candidate.split(".")
    if all(_NUMERIC_LABEL_RE.match(label) for label in labels):
        return None

    if len(candidate) > 253:
        return None
    for label in labels:
        if not label or len(label) > 63 or not _LABEL_RE.match(label):
            return None
    return candidate


def parse_url(url: object) -> ParsedURL | None:
    """Parse and canonicalize an http(s) URL.  None means malformed (fail closed)."""
    if not isinstance(url, str) or not url:
        return None
    for ch in url:
        code = ord(ch)
        if ch.isspace() or code < 0x20 or code == 0x7F or ch == "\\" or code > 0x7E:
            return None
    trimmed = url.split("#", 1)[0]
    had_fragment = "#" in url
    try:
        parts = urlsplit(trimmed)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        return None
    netloc = parts.netloc
    if not netloc or "@" in netloc:
        return None
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if hostname is None:
        return None
    host = canonical_host(hostname)
    if host is None:
        return None
    default_port = DEFAULT_PORTS[scheme]
    if port is None:
        port = default_port
    elif port < 1 or port > 65535:
        return None
    path = parts.path or "/"
    if not path.startswith("/"):
        return None
    query = parts.query
    host_display = f"[{host}]" if ":" in host else host
    port_part = "" if port == default_port else f":{port}"
    canonical = f"{scheme}://{host_display}{port_part}{path}"
    if query:
        canonical += f"?{query}"
    if had_fragment:
        # A fragment is dropped from the canonical form, never sent to a server.
        pass
    return ParsedURL(url=canonical, scheme=scheme, host=host, port=port, path=path, query=query)


def extract_host(url: object) -> str | None:
    parsed = parse_url(url)
    return parsed.host if parsed else None


def is_forbidden_ip(ip: str) -> bool:
    """True when the address is forbidden metadata/link-local/multicast/unspecified.

    Unparseable input fails closed (True).  Loopback is not forbidden here; it
    must still match the RoE scope.
    """
    if not isinstance(ip, str):
        return True
    canonical = _canon_ip(ip.strip())
    if canonical is None:
        return True
    addr = ipaddress.ip_address(canonical)
    networks = _FORBIDDEN_V4 if addr.version == 4 else _FORBIDDEN_V6
    for network in networks:
        if addr.version == network.version and addr in network:
            return True
    return False


def validate_relative_path(path: object) -> bool:
    """Allow only clean relative POSIX paths (no absolute, no '..', no backslash)."""
    if not isinstance(path, str) or not path:
        return False
    if "\\" in path or _DRIVE_RE.match(path):
        return False
    for ch in path:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return False
    if path.startswith("/") or path.endswith("/"):
        return False
    segments = path.split("/")
    for segment in segments:
        if segment in ("", ".", ".."):
            return False
    return True


_METHOD_TOKEN_RE = re.compile(r"^[A-Z]{1,16}$")
_METHOD_VALUE_RE = re.compile(r"^[A-Za-z]{1,16}$")
_PORT_RE = re.compile(r"^[0-9]{1,5}$")


@dataclass(frozen=True)
class _Pattern:
    raw: str
    kind: str  # repo | cidr | wildcard | host | hostport | wildcardport | url | method
    value: object


def _parse_port(text: str) -> int | None:
    if not isinstance(text, str) or not _PORT_RE.match(text):
        return None
    port = int(text)
    if port < 1 or port > 65535:
        return None
    return port


def _parse_url_pattern(pattern: str) -> _Pattern | None:
    """Parse ``http(s)://host[:port]`` with optional ``*.`` wildcard host."""
    lowered = pattern.lower()
    if lowered.startswith("http://"):
        scheme = "http"
        rest = pattern[len("http://") :]
    elif lowered.startswith("https://"):
        scheme = "https"
        rest = pattern[len("https://") :]
    else:
        return None
    if not rest or any(ch in rest for ch in "?#@\\"):
        return None
    if rest.endswith("/"):
        rest = rest[:-1]
    if not rest or "/" in rest:
        return None
    if rest.startswith("*."):
        hostport = rest[2:]
        if not hostport or "[" in hostport or "]" in hostport:
            return None
        if ":" in hostport:
            suffix, _, port_text = hostport.rpartition(":")
            port = _parse_port(port_text)
            if port is None:
                return None
        else:
            suffix = hostport
            port = DEFAULT_PORTS[scheme]
        suffix_host = canonical_host(suffix)
        if suffix_host is None or is_ip_literal(suffix_host):
            return None
        return _Pattern(
            pattern,
            "url",
            {"scheme": scheme, "host_kind": "wildcard", "host": suffix_host, "port": port},
        )
    parsed = parse_url(f"{scheme}://{rest}")
    if parsed is None:
        return None
    return _Pattern(
        pattern,
        "url",
        {"scheme": scheme, "host_kind": "host", "host": parsed.host, "port": parsed.port},
    )


def _parse_hostport(pattern: str) -> tuple[_Pattern | None, bool]:
    """Parse ``host:port`` / ``[v6]:port``.  Returns (pattern, invalid_port)."""
    if pattern.startswith("["):
        end = pattern.find("]")
        if end < 0:
            return None, False
        host_part = pattern[1:end]
        remainder = pattern[end + 1 :]
        if not remainder.startswith(":"):
            return None, False
        host = canonical_host(host_part)
        if host is None or not is_ip_literal(host):
            return None, False
        port = _parse_port(remainder[1:])
        if port is None:
            return None, True
        return _Pattern(pattern, "hostport", {"host": host, "port": port}), False
    if pattern.count(":") != 1:
        return None, False
    host_part, port_text = pattern.split(":", 1)
    host = canonical_host(host_part)
    if host is None or (":" in host and is_ip_literal(host)):
        return None, False
    port = _parse_port(port_text)
    if port is None:
        return None, True
    return _Pattern(pattern, "hostport", {"host": host, "port": port}), False


def _parse_method_pattern(pattern: str) -> tuple[_Pattern | None, bool]:
    body = pattern[len("method:") :]
    if not body:
        return None, True
    methods: set[str] = set()
    for token in body.split(","):
        if not _METHOD_TOKEN_RE.match(token):
            return None, True
        methods.add(token)
    return _Pattern(pattern, "method", frozenset(methods)), False


def _parse_pattern(pattern: object) -> tuple[_Pattern | None, str | None]:
    """Return ``(pattern, invalid_kind)``.

    Legacy malformed entries (unknown host names, bad CIDRs) are ignored as
    before.  Recognized new-syntax entries (``http(s)://``, ``host:port``,
    ``method:``) with invalid values set ``invalid_kind`` so URL checks fail
    closed instead of silently dropping a scope restriction.
    """
    if not isinstance(pattern, str) or not pattern:
        return None, None
    if pattern.startswith("repo:"):
        name = pattern[5:]
        if not name or any(ch.isspace() for ch in name) or ".." in name:
            return None, None
        if name.endswith("*"):
            prefix = name[:-1]
            if not prefix or "*" in prefix:
                return None, None
            return _Pattern(pattern, "repo", ("prefix", prefix)), None
        if "*" in name:
            return None, None
        return _Pattern(pattern, "repo", ("exact", name)), None
    if pattern.startswith("method:"):
        parsed, invalid = _parse_method_pattern(pattern)
        return parsed, ("method" if invalid else None)
    lowered = pattern.lower()
    if lowered.startswith("http://") or lowered.startswith("https://"):
        parsed = _parse_url_pattern(pattern)
        if parsed is None:
            return None, "url"
        return parsed, None
    if pattern.startswith("*."):
        body = pattern[2:]
        if ":" in body:
            suffix, _, port_text = body.rpartition(":")
            suffix_host = canonical_host(suffix)
            if suffix_host is None or is_ip_literal(suffix_host):
                return None, None
            port = _parse_port(port_text)
            if port is None:
                return None, "port"
            return _Pattern(pattern, "wildcardport", {"host": suffix_host, "port": port}), None
        suffix = canonical_host(body)
        if suffix is None or is_ip_literal(suffix):
            return None, None
        return _Pattern(pattern, "wildcard", suffix), None
    if "/" in pattern:
        try:
            network = ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return None, None
        return _Pattern(pattern, "cidr", network), None
    host = canonical_host(pattern)
    if host is not None:
        return _Pattern(pattern, "host", host), None
    return _parse_hostport(pattern)


class ScopeMatcher:
    """Deterministic include/exclude matcher.  Exclusions always win.

    Legacy entries: host, ``*.wildcard``, CIDR, ``repo:name``.  Optional scope
    restrictions (all optional, backwards compatible when absent):

    - ``host:port`` or ``[v6]:port`` limits that host to one port.
    - ``*.domain:port`` limits a wildcard host to one port.
    - ``http://host[:port]`` / ``https://host[:port]`` limits scheme, host and
      port (default port when omitted).  Wildcard hosts are allowed.
    - ``method:GET`` / ``method:GET,HEAD`` in include sets the allowed HTTP
      methods for URL targets; in exclude it denies those methods.

    Invalid values in the new forms make every URL check fail closed with
    ``MALFORMED_TARGET`` instead of being ignored.
    """

    def __init__(self, include: list[str] | None, exclude: list[str] | None):
        self._invalid: set[str] = set()
        self._includes = self._build(include or [])
        self._excludes = self._build(exclude or [])

    def _build(self, entries: list[str]) -> list[_Pattern]:
        patterns: list[_Pattern] = []
        for entry in entries:
            parsed, invalid = _parse_pattern(entry)
            if parsed is not None:
                patterns.append(parsed)
            if invalid:
                self._invalid.add(invalid)
        return patterns

    @property
    def include_cidrs(self) -> list[ipaddress._BaseNetwork]:
        return [p.value for p in self._includes if p.kind == "cidr"]  # type: ignore[misc]

    @property
    def exclude_cidrs(self) -> list[ipaddress._BaseNetwork]:
        return [p.value for p in self._excludes if p.kind == "cidr"]  # type: ignore[misc]

    @property
    def method_allowlist(self) -> frozenset[str] | None:
        """Allowed HTTP methods from include ``method:`` entries, or None."""
        allowed: set[str] = set()
        for pattern in self._includes:
            if pattern.kind == "method":
                allowed |= pattern.value  # type: ignore[arg-type]
        return frozenset(allowed) if allowed else None

    @property
    def method_denylist(self) -> frozenset[str]:
        denied: set[str] = set()
        for pattern in self._excludes:
            if pattern.kind == "method":
                denied |= pattern.value  # type: ignore[arg-type]
        return frozenset(denied)

    def exclude_contains_ip(self, ip: str) -> bool:
        canonical = _canon_ip(ip)
        if canonical is None:
            return True
        addr = ipaddress.ip_address(canonical)
        for pattern in self._excludes:
            if pattern.kind == "host" and pattern.value == canonical:
                return True
            if pattern.kind == "cidr":
                network = pattern.value
                if addr.version == network.version and addr in network:  # type: ignore[operator]
                    return True
        return False

    def include_contains_ip(self, ip: str) -> bool:
        canonical = _canon_ip(ip)
        if canonical is None:
            return False
        addr = ipaddress.ip_address(canonical)
        for pattern in self._includes:
            if pattern.kind == "cidr":
                network = pattern.value
                if addr.version == network.version and addr in network:  # type: ignore[operator]
                    return True
        return False

    @staticmethod
    def _host_in(patterns: list[_Pattern], host: str, ip: str | None) -> _Pattern | None:
        addr = ipaddress.ip_address(ip) if ip is not None else None
        for pattern in patterns:
            if pattern.kind == "host" and pattern.value == host:
                return pattern
            if pattern.kind == "wildcard" and host.endswith("." + str(pattern.value)):
                return pattern
            if pattern.kind == "cidr" and addr is not None:
                network = pattern.value
                if addr.version == network.version and addr in network:  # type: ignore[operator]
                    return pattern
        return None

    @staticmethod
    def _url_in(patterns: list[_Pattern], parsed: ParsedURL) -> _Pattern | None:
        ip = _canon_ip(parsed.host)
        addr = ipaddress.ip_address(ip) if ip is not None else None
        for pattern in patterns:
            kind = pattern.kind
            if kind == "host" and pattern.value == parsed.host:
                return pattern
            if kind == "wildcard" and parsed.host.endswith("." + str(pattern.value)):
                return pattern
            if kind == "cidr" and addr is not None:
                network = pattern.value
                if addr.version == network.version and addr in network:  # type: ignore[operator]
                    return pattern
            if kind == "hostport":
                value = pattern.value  # type: ignore[assignment]
                if value["host"] == parsed.host and value["port"] == parsed.port:
                    return pattern
            if kind == "wildcardport":
                value = pattern.value  # type: ignore[assignment]
                if parsed.host.endswith("." + value["host"]) and value["port"] == parsed.port:
                    return pattern
            if kind == "url":
                value = pattern.value  # type: ignore[assignment]
                host_ok = (
                    parsed.host == value["host"]
                    if value["host_kind"] == "host"
                    else parsed.host.endswith("." + value["host"])
                )
                if parsed.scheme == value["scheme"] and host_ok and parsed.port == value["port"]:
                    return pattern
        return None

    def _decide_host(self, host: str, kind: str, target: str) -> ScopeResult:
        ip = _canon_ip(host)
        excluded = self._host_in(self._excludes, host, ip)
        if excluded is not None:
            return ScopeResult(False, kind, target, "ASSET_EXCLUDED", excluded.raw, host)
        included = self._host_in(self._includes, host, ip)
        if included is not None:
            return ScopeResult(True, kind, target, None, included.raw, host)
        return ScopeResult(False, kind, target, "OUT_OF_SCOPE", None, host)

    def _decide_repo(self, name: str, target: str) -> ScopeResult:
        def matches(patterns: list[_Pattern]) -> _Pattern | None:
            for pattern in patterns:
                if pattern.kind != "repo":
                    continue
                mode, value = pattern.value  # type: ignore[misc]
                if mode == "exact" and name == value:
                    return pattern
                if mode == "prefix" and name.startswith(value):
                    return pattern
            return None

        excluded = matches(self._excludes)
        if excluded is not None:
            return ScopeResult(False, "repo", target, "ASSET_EXCLUDED", excluded.raw, None)
        included = matches(self._includes)
        if included is not None:
            return ScopeResult(True, "repo", target, None, included.raw, None)
        return ScopeResult(False, "repo", target, "OUT_OF_SCOPE", None, None)

    def _method_verdict(self, method: object) -> str | None:
        allow = self.method_allowlist
        deny = self.method_denylist
        value: str | None = None
        if method is not None:
            if not isinstance(method, str):
                return "MALFORMED_TARGET"
            candidate = method.strip()
            if not _METHOD_VALUE_RE.match(candidate):
                return "MALFORMED_TARGET"
            value = candidate.upper()
        if value is None:
            if allow is not None or deny:
                return "MALFORMED_TARGET"
            return None
        if value in deny:
            return "ASSET_EXCLUDED"
        if allow is not None and value not in allow:
            return "METHOD_NOT_ALLOWED"
        return None

    def check_url(self, url: object, method: object = None) -> ScopeResult:
        """Check an HTTP(S) URL including scheme, port and method scope."""
        if not isinstance(url, str) or not url:
            return ScopeResult(False, "url", str(url), "MALFORMED_TARGET", None, None)
        for ch in url:
            code = ord(ch)
            if ch.isspace() or code < 0x20 or code == 0x7F or ch == "\\":
                return ScopeResult(False, "url", url, "MALFORMED_TARGET", None, None)
        parsed = parse_url(url)
        if parsed is None:
            return ScopeResult(False, "url", url, "MALFORMED_TARGET", None, None)
        if self._invalid:
            # Invalid url/port/method scope entries fail closed for URL targets.
            return ScopeResult(False, "url", url, "MALFORMED_TARGET", None, parsed.host)
        if is_ip_literal(parsed.host) and is_forbidden_ip(parsed.host):
            return ScopeResult(False, "url", url, "PROHIBITED_TARGET", None, parsed.host)
        excluded = self._url_in(self._excludes, parsed)
        if excluded is not None:
            return ScopeResult(False, "url", url, "ASSET_EXCLUDED", excluded.raw, parsed.host)
        method_reason = self._method_verdict(method)
        if method_reason == "MALFORMED_TARGET":
            return ScopeResult(False, "url", url, method_reason, None, parsed.host)
        included = self._url_in(self._includes, parsed)
        if included is None:
            return ScopeResult(False, "url", url, "OUT_OF_SCOPE", None, parsed.host)
        if method_reason is not None:
            return ScopeResult(False, "url", url, method_reason, included.raw, parsed.host)
        return ScopeResult(True, "url", url, None, included.raw, parsed.host)

    def check(self, target: object) -> ScopeResult:
        """Check a repo, hostname/IP, or URL target against the scope."""
        if not isinstance(target, str) or not target:
            return ScopeResult(False, "unknown", str(target), "MALFORMED_TARGET", None, None)
        for ch in target:
            code = ord(ch)
            if ch.isspace() or code < 0x20 or code == 0x7F:
                return ScopeResult(False, "unknown", target, "MALFORMED_TARGET", None, None)
        if target.startswith("repo:"):
            name = target[5:]
            if not name or ".." in name or "/" not in name:
                return ScopeResult(False, "repo", target, "MALFORMED_TARGET", None, None)
            if "*" in name:
                return ScopeResult(False, "repo", target, "MALFORMED_TARGET", None, None)
            return self._decide_repo(name, target)
        lowered = target.lower()
        if lowered.startswith("http://") or lowered.startswith("https://") or "://" in target:
            return self.check_url(target)
        host = canonical_host(target)
        if host is None:
            return ScopeResult(False, "host", target, "MALFORMED_TARGET", None, None)
        if is_ip_literal(host) and is_forbidden_ip(host):
            return ScopeResult(False, "host", target, "PROHIBITED_TARGET", None, host)
        return self._decide_host(host, "host", target)
