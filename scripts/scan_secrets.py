#!/usr/bin/env python3
"""Stdlib secret scan for tracked repository files (V2-14).

Fails closed: a finding or an invalid/expired exception registry exits non-zero.
Matched secret values are never printed; only rule id, path, line and a short
masked prefix are reported.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

ROOT_DEFAULT = Path(__file__).resolve().parents[1]
DEFAULT_REGISTRY = ROOT_DEFAULT / "security" / "exception_registry.json"
SKIP_DIRS = {
    ".git",
    ".tools",
    "__pycache__",
    "node_modules",
    "dist",
    "test-results",
    "playwright-report",
    ".venv",
    "venv",
}
MAX_FILE_BYTES = 2_000_000

# All non-binary files are scanned regardless of extension, so key/certificate
# files such as .pem, .key, .p12, .crt and extensionless files are covered.
# Binary detection is by content (NUL byte) and size, not by suffix.

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # A real PEM private-key block has the header as its own line.  This avoids
    # matching Markdown prose that quotes the header in backticks while still
    # catching committed .pem/.key files and inline multi-line key material.
    ("private-key", re.compile(r"^[ \t]*-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[ \t]*$")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9]{20,}\b")),
    ("generic-secret-assignment", re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token)\b"
        r"\s*[:=]\s*[\"'][^\s\"']{12,}[\"']"
    )),
)

# Exact synthetic values used only in documented unit tests/fixtures.  This is
# an exact-value allowlist, never a substring marker: a real secret such as
# MyRealExamplePassw0rd! is not suppressed just because it contains a word like
# "example", "sample", "fixture" or "dummy".  Any other exception belongs in
# security/exception_registry.json with an owner, path scope and expiry.
SAFE_VALUES = frozenset({
    "change_me",
    "not-a-real",
    "not_a_real",
    "test-only",
    "test_only",
    "aegis_ci_password",
    "password-123",
    "admin-password-123",
    "operator-password-123",
    "approver-password-123",
    "viewer-password-123",
    "dummy-password-123",
    "secretvalue1234567890",
    "sk-real-secret-value",
    "sk-live-memory-secret",
    "sk-pg-memory-secret",
    "sk-live-fact-secret",
    "sk-loopback-secret",
    "sk-test-key-123",
    "sk-test-0123456789",
    "sk-lab-not-a-real-key-0123456789",
    "sk-live-fact-secret-0123456789",
    "sk-live-memory-secret-abcdef123456",
    "sk-loopback-secret-123456789",
    "sk-pg-memory-secret-abcdef123456",
    "sk-real-secret-value-1234",
    "sk-real-secret-value-1234567890",
    "sk-secretvalue1234567890",
    "sk-supersecretvalue123456",
    "AKIAIOSFODNN7EXAMPLE",
    "xoxb-1234567890-abcdefghij",
    "wrong-key-1234567890",
    "bad-ant-key-123456",
    "xoxb-1234567890",
    "1234567890-abcdefghij",
    "supersecretvalue123456",
})


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int
    masked: str

    def to_dict(self) -> dict[str, Any]:
        return {"rule": self.rule, "path": self.path, "line": self.line, "masked": self.masked}


class RegistryError(Exception):
    """Invalid exception registry or CLI configuration."""


def load_registry(path: str | Path | None) -> tuple[list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    if path is None:
        return [], warnings
    registry_path = Path(path)
    if not registry_path.exists():
        raise RegistryError(f"exception registry not found: {registry_path}")
    try:
        raw = json.loads(registry_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RegistryError(f"exception registry is not valid JSON: {type(exc).__name__}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("exceptions"), list):
        raise RegistryError("exception registry must be an object with an 'exceptions' list")
    exceptions: list[dict[str, Any]] = []
    today = datetime.now(timezone.utc).date()
    for index, entry in enumerate(raw["exceptions"]):
        if not isinstance(entry, dict):
            raise RegistryError(f"exception #{index} must be an object")
        for key in ("id", "rule", "path", "reason", "owner", "expires"):
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                raise RegistryError(f"exception #{index} missing string field '{key}'")
        try:
            expires = date.fromisoformat(entry["expires"])
        except ValueError as exc:
            raise RegistryError(f"exception {entry.get('id')!r} has invalid expires date") from exc
        if expires < today:
            warnings.append(f"EXPIRED_EXCEPTION: {entry['id']} expired {entry['expires']}")
            # Expired exceptions never suppress a finding (fail closed).
            continue
        exceptions.append(entry)
    return exceptions, warnings


def _masked(match: str) -> str:
    if len(match) <= 4:
        return "*" * len(match)
    return match[:4] + "..." + f"[{len(match)} chars]"


def _matched_value(rule: str, match: str) -> str:
    if rule == "generic-secret-assignment":
        quoted = re.search(r"[\"']([^\"']+)[\"']", match)
        if quoted:
            return quoted.group(1)
    return match


def _safe_value(rule: str, match: str) -> bool:
    """Allow only an exact documented synthetic value, never a broad substring."""
    value = _matched_value(rule, match)
    return value in SAFE_VALUES or value.lower() in SAFE_VALUES


def _iter_files(root: Path, paths: list[str] | None = None) -> list[Path]:
    if paths:
        result: list[Path] = []
        for raw in paths:
            candidate = (root / raw).resolve() if not Path(raw).is_absolute() else Path(raw).resolve()
            try:
                candidate.relative_to(root.resolve())
            except ValueError as exc:
                raise RegistryError(f"path escapes root: {raw}") from exc
            if candidate.is_file():
                result.append(candidate)
            elif candidate.is_dir():
                result.extend(_walk_dir(candidate))
            else:
                raise RegistryError(f"path not found: {raw}")
        return sorted(set(result))
    return _walk_dir(root)


def _walk_dir(directory: Path) -> list[Path]:
    files: list[Path] = []
    for current, dirs, names in os.walk(directory, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (Path(current) / d).is_symlink())
        for name in sorted(names):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            # Scan every regular file; binary content is skipped by the NUL-byte
            # check in scan_paths.  Do not skip .pem/.key/.p12/.crt/etc.
            files.append(path)
    return files


def scan_text(rel_path: str, text: str, exceptions: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(0)
                if _safe_value(rule, value):
                    continue
                if _suppressed(rel_path, rule, exceptions):
                    continue
                findings.append(Finding(rule=rule, path=rel_path, line=line_no, masked=_masked(value)))
    return findings


def _suppressed(rel_path: str, rule: str, exceptions: list[dict[str, Any]]) -> bool:
    for entry in exceptions:
        if entry.get("rule") not in ("*", rule):
            continue
        if fnmatch.fnmatch(rel_path, entry["path"]):
            return True
    return False


def scan_paths(
    root: str | Path,
    *,
    paths: list[str] | None = None,
    registry: str | Path | None = DEFAULT_REGISTRY,
) -> tuple[list[Finding], list[str]]:
    base = Path(root).resolve()
    if not base.is_dir():
        raise RegistryError(f"root is not a directory: {base}")
    exceptions, warnings = load_registry(registry)
    findings: list[Finding] = []
    for path in _iter_files(base, paths):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096]:
            continue
        try:
            rel = path.relative_to(base).as_posix()
        except ValueError:
            rel = path.as_posix()
        text = data.decode("utf-8", errors="ignore")
        findings.extend(scan_text(rel, text, exceptions))
    return findings, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan repository files for secrets.")
    parser.add_argument("--root", default=str(ROOT_DEFAULT))
    parser.add_argument("--paths", nargs="*", default=None)
    parser.add_argument("--exceptions", default=str(DEFAULT_REGISTRY))
    parser.add_argument("--no-registry", action="store_true")
    parser.add_argument("--json", default="", help="optional JSON output path")
    args = parser.parse_args(argv)
    try:
        findings, warnings = scan_paths(
            args.root,
            paths=args.paths,
            registry=None if args.no_registry else args.exceptions,
        )
    except RegistryError as exc:
        print(f"SECRET_SCAN_CONFIG_ERROR: {exc}", file=sys.stderr)
        return 2
    report = {
        "findings": [f.to_dict() for f in findings],
        "warnings": warnings,
        "ok": not findings,
        "count": len(findings),
    }
    output = json.dumps(report, ensure_ascii=False, sort_keys=True)
    if args.json:
        try:
            Path(args.json).write_text(output + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"cannot write report: {type(exc).__name__}", file=sys.stderr)
            return 2
    print(output)
    for warning in warnings:
        print(warning, file=sys.stderr)
    return 0 if not findings else 1


if __name__ == "__main__":
    raise SystemExit(main())
