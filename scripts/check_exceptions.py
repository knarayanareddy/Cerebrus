#!/usr/bin/env python3
"""Validate security exceptions and generate scan-specific ignore files (V2-14).

Fail closed on malformed, expired or out-of-scope exception entries.  The
registry is one governance source for secret/image exceptions; dependency scans
have no bypass (fix or pin) and are documented in docs/SUPPLY_CHAIN.md.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DEFAULT = Path(__file__).resolve().parents[1]
DEFAULT_REGISTRY = ROOT_DEFAULT / "security" / "exception_registry.json"
ALLOWED_SCOPES = frozenset({"secret-scan", "image-scan"})
REQUIRED_FIELDS = ("id", "rule", "path", "reason", "owner", "expires", "scope")


class ExceptionCheckError(Exception):
    """Invalid exception registry or configuration."""


def load_registry(path: str | Path | None) -> list[dict[str, Any]]:
    if path is None:
        raise ExceptionCheckError("exception registry path is required")
    registry_path = Path(path)
    try:
        raw = json.loads(registry_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ExceptionCheckError(f"exception registry not found: {registry_path}") from exc
    except ValueError as exc:
        raise ExceptionCheckError("exception registry is not valid JSON") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("exceptions"), list):
        raise ExceptionCheckError("exception registry must have an 'exceptions' list")
    today = datetime.now(timezone.utc).date()
    active: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, entry in enumerate(raw["exceptions"]):
        if not isinstance(entry, dict):
            raise ExceptionCheckError(f"exception #{index} must be an object")
        for key in REQUIRED_FIELDS:
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                raise ExceptionCheckError(f"exception #{index} missing string field '{key}'")
        if entry["scope"] not in ALLOWED_SCOPES:
            raise ExceptionCheckError(f"exception {entry['id']!r} has unknown scope")
        if entry["id"] in seen:
            raise ExceptionCheckError(f"duplicate exception id {entry['id']!r}")
        seen.add(entry["id"])
        try:
            expires = date.fromisoformat(entry["expires"])
        except ValueError as exc:
            raise ExceptionCheckError(f"exception {entry['id']!r} has invalid expires date") from exc
        if expires < today:
            raise ExceptionCheckError(
                f"EXPIRED_EXCEPTION: {entry['id']} expired {entry['expires']}"
            )
        active.append(entry)
    return active


def trivy_ignore_lines(exceptions: list[dict[str, Any]]) -> list[str]:
    """Render active image-scan exception rules as a Trivy ignorefile."""
    lines = ["# Generated from security/exception_registry.json by scripts/check_exceptions.py"]
    for entry in exceptions:
        if entry["scope"] != "image-scan":
            continue
        rule = entry["rule"].strip()
        if not rule or any(ch in rule for ch in "\r\n#"):
            raise ExceptionCheckError(f"exception {entry['id']!r} has an unsafe Trivy rule")
        lines.append(rule)
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate security exceptions (fail closed).")
    parser.add_argument("--registry", default=str(DEFAULT_REGISTRY))
    parser.add_argument("--trivy-ignore-out", default="", help="write generated image-scan ignorefile")
    parser.add_argument("--json", default="", help="optional JSON report path")
    args = parser.parse_args(argv)
    try:
        exceptions = load_registry(args.registry)
        ignore_lines = trivy_ignore_lines(exceptions)
        if args.trivy_ignore_out:
            Path(args.trivy_ignore_out).write_text("\n".join(ignore_lines) + "\n", encoding="utf-8")
    except ExceptionCheckError as exc:
        print(f"EXCEPTION_CHECK_ERROR: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"EXCEPTION_CHECK_ERROR: cannot write output: {type(exc).__name__}", file=sys.stderr)
        return 1
    report = {
        "ok": True,
        "active": len(exceptions),
        "secret_scan": sum(1 for e in exceptions if e["scope"] == "secret-scan"),
        "image_scan": sum(1 for e in exceptions if e["scope"] == "image-scan"),
        "trivy_ignore_written": bool(args.trivy_ignore_out),
    }
    output = json.dumps(report, sort_keys=True)
    if args.json:
        try:
            Path(args.json).write_text(output + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"EXCEPTION_CHECK_ERROR: cannot write report: {type(exc).__name__}", file=sys.stderr)
            return 1
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
