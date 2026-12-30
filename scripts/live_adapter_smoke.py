#!/usr/bin/env python3
"""Opt-in live adapter connectivity checks (scheduled CI use).

Only checks adapters whose credentials are present in the environment.  With no
credentials it prints {"ok": true, "skipped": true} and exits 0.  It performs
read-only calls with TLS verification; it never prints keys, tokens or response
bodies.  Provider errors are reported by type/status only.

Environment variables:
  OPENAI_API_KEY      GET https://api.openai.com/v1/models
  ANTHROPIC_API_KEY   GET https://api.anthropic.com/v1/models
  AEGIS_GITHUB_TOKEN  GET https://api.github.com/user (read-only identity check)
  AEGIS_NEO4J_URI     TLS TCP reachability only (no credentials are sent)

Usage: python3 scripts/live_adapter_smoke.py [--strict]
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 15


def _redact(message: str, secrets: list[str]) -> str:
    text = str(message)
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text[:400]


def _get_json(url: str, headers: dict[str, str], secrets: list[str]) -> dict:
    request = urllib.request.Request(url, method="GET", headers={"Accept": "application/json", **headers})
    context = ssl.create_default_context()
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT, context=context) as response:
            status = response.status
            body = response.read(1024 * 1024)
        parsed = json.loads(body or b"{}")
        return {"ok": status == 200, "status": status, "shape_ok": isinstance(parsed, dict)}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "error": f"HTTP {exc.code}"}
    except Exception as exc:  # noqa: BLE001 - report type only
        return {"ok": False, "status": None, "error": _redact(f"{type(exc).__name__}: {exc}", secrets)}


def check_openai(secrets: list[str]) -> dict:
    key = os.environ.get("OPENAI_API_KEY", "")
    result = _get_json("https://api.openai.com/v1/models", {"Authorization": f"Bearer {key}"}, secrets)
    result["adapter"] = "openai"
    return result


def check_anthropic(secrets: list[str]) -> dict:
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    result = _get_json(
        "https://api.anthropic.com/v1/models",
        {"x-api-key": key, "anthropic-version": "2023-06-01"},
        secrets,
    )
    result["adapter"] = "anthropic"
    return result


def check_github(secrets: list[str]) -> dict:
    token = os.environ.get("AEGIS_GITHUB_TOKEN", "")
    result = _get_json(
        "https://api.github.com/user",
        {"Authorization": f"Bearer {token}", "User-Agent": "aegis-live-adapter-smoke"},
        secrets,
    )
    result["adapter"] = "github"
    return result


def check_neo4j(secrets: list[str]) -> dict:
    uri = os.environ.get("AEGIS_NEO4J_URI", "")
    parsed = urllib.parse.urlsplit(uri)
    host = parsed.hostname or ""
    port = parsed.port or (7687)
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme not in ("neo4j", "bolt", "neo4j+s", "bolt+s") or not host:
        return {"adapter": "neo4j", "ok": False, "status": None, "error": "invalid AEGIS_NEO4J_URI"}
    if parsed.username is not None or parsed.password is not None:
        return {"adapter": "neo4j", "ok": False, "status": None, "error": "AEGIS_NEO4J_URI must not contain credentials"}
    if not loopback and parsed.scheme not in ("neo4j+s", "bolt+s"):
        # Non-loopback live checks require TLS in the URI.
        return {"adapter": "neo4j", "ok": False, "status": None, "error": "TLS required for non-loopback Neo4j URI"}
    try:
        context = ssl.create_default_context() if (not loopback or parsed.scheme.endswith("+s")) else None
        raw = socket.create_connection((host, port), timeout=TIMEOUT)
        if context is not None:
            with context.wrap_socket(raw, server_hostname=host):
                pass
        else:
            raw.close()
        return {"adapter": "neo4j", "ok": True, "status": None, "tls": context is not None}
    except Exception as exc:  # noqa: BLE001 - report type only
        return {"adapter": "neo4j", "ok": False, "status": None, "error": _redact(f"{type(exc).__name__}: {exc}", secrets)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="fail when no adapter is configured")
    args = parser.parse_args(argv)
    checks: list[tuple[str, object]] = []
    if os.environ.get("OPENAI_API_KEY"):
        checks.append(("openai", check_openai))
    if os.environ.get("ANTHROPIC_API_KEY"):
        checks.append(("anthropic", check_anthropic))
    if os.environ.get("AEGIS_GITHUB_TOKEN"):
        checks.append(("github", check_github))
    if os.environ.get("AEGIS_NEO4J_URI"):
        checks.append(("neo4j", check_neo4j))
    if not checks:
        print(json.dumps({"ok": not args.strict, "skipped": True, "reason": "no live adapter credentials configured"}))
        return 1 if args.strict else 0
    secrets = [
        os.environ.get(name, "")
        for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AEGIS_GITHUB_TOKEN")
        if os.environ.get(name)
    ]
    results = [fn(secrets) for _, fn in checks]
    ok = all(bool(item.get("ok")) for item in results)
    print(json.dumps({"ok": ok, "skipped": False, "results": results}))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
