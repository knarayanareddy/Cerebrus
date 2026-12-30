"""Scoped egress guard: host scope plus full-answer-set IP checks.

Every check re-resolves the host and fails closed on any forbidden, excluded,
or unparseable answer.  This is the library-level check; a real deployment
also needs a network sidecar (see docs/THREAT_MODEL.md).
"""
from __future__ import annotations

import socket
from typing import Callable
from urllib.parse import urljoin

from .models import EgressDecision
from .scope import (
    ScopeMatcher,
    _canon_ip,
    canonical_host,
    is_forbidden_ip,
    is_ip_literal,
    parse_url,
)

Resolver = Callable[[str, int], list[str]]


class EgressError(Exception):
    """Raised by callers that prefer exceptions over decision objects."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    answers: list[str] = []
    for info in infos:
        address = info[4][0]
        if isinstance(address, str) and address not in answers:
            answers.append(address)
    return answers


class EgressGuard:
    """Deterministic pre-connection decision for http(s) egress."""

    def __init__(self, scope: ScopeMatcher, resolver: Resolver | None = None, now_fn=None):
        self.scope = scope
        self.resolver: Resolver = resolver or _default_resolver
        self.now_fn = now_fn

    def _deny(self, url: str, code: str, **kwargs) -> EgressDecision:
        return EgressDecision(allowed=False, reason_code=code, url=url, **kwargs)

    def check_url(self, url: str, method: str | None = None) -> EgressDecision:
        """Decide whether a URL may be contacted.  Never raises.

        ``method`` is the HTTP method for connection-time method-scope checks.
        When omitted, ``GET`` is assumed (the existing read-only tools).
        """
        try:
            return self._check_url(url, method)
        except Exception:
            return self._deny(url if isinstance(url, str) else "", "UNRESOLVED_HOST")

    def _check_url(self, url: str, method: str | None = None) -> EgressDecision:
        parsed = parse_url(url)
        if parsed is None:
            return self._deny(url, "MALFORMED_TARGET")
        effective_method = "GET" if method is None else method
        if not isinstance(effective_method, str):
            return self._deny(url, "MALFORMED_TARGET")
        candidate = effective_method.strip()
        if candidate != effective_method or not candidate.isascii() or not candidate.isalpha() or not (1 <= len(candidate) <= 16):
            return self._deny(url, "MALFORMED_TARGET")
        effective_method = candidate.upper()
        host = parsed.host
        if is_ip_literal(host) and is_forbidden_ip(host):
            return self._deny(url, "PROHIBITED_TARGET", host=host, port=parsed.port)

        # Resolve every answer; a literal IP needs no DNS.
        if is_ip_literal(host):
            raw_answers = [host]
        else:
            try:
                raw_answers = list(self.resolver(host, parsed.port) or [])
            except Exception:
                return self._deny(url, "UNRESOLVED_HOST", host=host, port=parsed.port)
        if not raw_answers:
            return self._deny(url, "UNRESOLVED_HOST", host=host, port=parsed.port)

        resolved: list[str] = []
        for answer in raw_answers:
            canonical = _canon_ip(answer) if isinstance(answer, str) else None
            if canonical is None:
                return self._deny(url, "UNRESOLVED_HOST", host=host, port=parsed.port)
            if canonical not in resolved:
                resolved.append(canonical)
        if not resolved:
            return self._deny(url, "UNRESOLVED_HOST", host=host, port=parsed.port)

        # Any forbidden answer fails the whole request.
        for ip in resolved:
            if is_forbidden_ip(ip):
                return self._deny(
                    url, "PROHIBITED_TARGET", host=host, port=parsed.port, resolved_ips=resolved
                )

        # Any excluded answer (CIDR) fails the whole request.
        for ip in resolved:
            if self.scope.exclude_contains_ip(ip):
                return self._deny(
                    url, "RESOLVED_IP_EXCLUDED", host=host, port=parsed.port, resolved_ips=resolved
                )

        # Host, scheme, port and method scope (exclusions win; forbidden checked above).
        scope_result = self.scope.check_url(parsed.url, method=effective_method)
        if not scope_result.allowed:
            return self._deny(
                url,
                scope_result.reason_code or "OUT_OF_SCOPE",
                host=host,
                port=parsed.port,
                resolved_ips=resolved,
            )

        # When the RoE includes CIDRs, every answer must fall inside one.
        cidrs = self.scope.include_cidrs
        if cidrs:
            for ip in resolved:
                if not self.scope.include_contains_ip(ip):
                    return self._deny(
                        url,
                        "RESOLVED_IP_EXCLUDED",
                        host=host,
                        port=parsed.port,
                        resolved_ips=resolved,
                    )

        return EgressDecision(
            allowed=True,
            reason_code=None,
            url=parsed.url,
            host=host,
            port=parsed.port,
            resolved_ips=resolved,
            pinned_ip=resolved[0],
            detail={
                "canonical_url": parsed.url,
                "scheme": parsed.scheme,
                "port": parsed.port,
                "method": effective_method,
            },
        )

    def check_redirect(self, from_url: str, to_url: str, method: str | None = None) -> EgressDecision:
        """Re-check a redirect target relative to the current URL.  Never raises.

        The redirect target goes through the same protocol, port, host and
        method scope checks as a direct request (``GET`` when method is omitted).
        """
        try:
            if not isinstance(to_url, str) or not to_url:
                return self._deny(from_url, "MALFORMED_TARGET")
            for ch in to_url:
                code = ord(ch)
                if ch.isspace() or code < 0x20 or code == 0x7F or ch == "\\":
                    return self._deny(from_url, "MALFORMED_TARGET")
            joined = urljoin(from_url, to_url)
            parsed = parse_url(joined)
            if parsed is None:
                return self._deny(joined, "MALFORMED_TARGET")
            decision = self.check_url(joined, method=method)
            decision.detail["redirect_from"] = from_url
            return decision
        except Exception:
            return self._deny(from_url, "MALFORMED_TARGET")

    def check_proxy_bind(
        self,
        proxy_host: str,
        proxy_port: int,
        target_url: str | None = None,
        method: str | None = None,
    ) -> EgressDecision:
        """Check a local proxy listen address before binding it.

        The proxy (for example the V2-10 recording sidecar) must bind a loopback
        address only.  When ``target_url`` is given, the request through the
        proxy must also pass :meth:`check_url` with the same protocol, port and
        method scope.  Never raises.
        """
        try:
            host = canonical_host(proxy_host) if isinstance(proxy_host, str) else None
            if host is None:
                return self._deny(str(proxy_host), "MALFORMED_TARGET")
            loopback = False
            if host == "localhost":
                loopback = True
            elif is_ip_literal(host):
                from ipaddress import ip_address

                addr = ip_address(host)
                loopback = addr.is_loopback
            if not loopback:
                return self._deny(
                    f"bind://{host}:{proxy_port}", "PROXY_BIND_DENIED", host=host
                )
            if isinstance(proxy_port, bool) or not isinstance(proxy_port, int) or not (1 <= proxy_port <= 65535):
                return self._deny(f"bind://{host}:{proxy_port}", "MALFORMED_TARGET", host=host)
            if target_url is None:
                return EgressDecision(
                    allowed=True,
                    reason_code=None,
                    url=f"bind://{host}:{proxy_port}",
                    host=host,
                    port=proxy_port,
                    detail={"proxy_bind": f"{host}:{proxy_port}", "loopback": True},
                )
            decision = self.check_url(target_url, method=method)
            decision.detail["proxy_bind"] = f"{host}:{proxy_port}"
            return decision
        except Exception:
            return self._deny(str(proxy_host), "PROXY_BIND_DENIED")


__all__ = ["EgressGuard", "EgressError", "is_ip_literal", "is_forbidden_ip"]
