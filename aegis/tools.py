"""Typed tools behind the action broker.

Built-in tools here are R0 (local read) and R1 (passive HTTP observation); R2/R3 tools
live in aegis/tools_active.py and run in the OS sandbox.
Every handler validates its own parameter schema and fails closed.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import socket
import ssl
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin

from aegis.models import RoE, ToolManifest
from aegis.redaction import redact_text, truncate_text
from aegis.scope import ParsedURL, parse_url, validate_relative_path
from aegis.static_analysis import AST_RULESET_VERSION, scan_python_ast

RULESET_VERSION = AST_RULESET_VERSION

MAX_SOURCE_LIST_ENTRIES = 200
MAX_SOURCE_LIST_DEPTH = 12
MAX_SOURCE_WALK_ENTRIES = 50_000
MAX_SOURCE_WALK_SECONDS = 10.0
MAX_SOURCE_FILE_BYTES = 1_048_576
SOURCE_READ_DEFAULT = 262_144
SOURCE_READ_CAP = 262_144
HTTP_DEFAULT_MAX_BYTES = 65_536
HTTP_MAX_BYTES = 65_536
HTTP_TIMEOUT_SECONDS = 10
HTTP_MAX_REDIRECTS = 3
HTTP_MAX_HEADERS = 100
HTTP_MAX_HEADER_CHARS = 65_536

EXCLUDED_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build", ".mypy_cache", ".pytest_cache"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class ToolError(Exception):
    """A tool refused or failed; the code is stable and machine-readable."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


@dataclass
class ToolContext:
    roe: RoE
    engagement_id: str
    asset_roots: dict[str, str]
    evidence_store: Any
    egress: Any  # EgressGuard
    tenant_id: str = "default"
    store: Any = None  # optional session/audit store for v1.0 session tools
    run_id: str = ""  # active run id for coverage accounting when invoked inside a run


# ---------------------------------------------------------------------------
# Parameter validation
# ---------------------------------------------------------------------------


def _check_params(
    parameters: Any,
    required: dict[str, type | tuple[type, ...]],
    optional: dict[str, type | tuple[type, ...]] | None = None,
) -> dict:
    if not isinstance(parameters, dict):
        raise ToolError("MALFORMED_ACTION", "parameters must be an object")
    optional = optional or {}
    allowed = set(required) | set(optional)
    unknown = [key for key in parameters if key not in allowed]
    if unknown:
        raise ToolError("MALFORMED_ACTION", f"unknown parameter(s): {', '.join(sorted(map(str, unknown)))}")
    for name, expected in required.items():
        if name not in parameters:
            raise ToolError("MALFORMED_ACTION", f"missing parameter: {name}")
        if not _type_ok(parameters[name], expected):
            raise ToolError("MALFORMED_ACTION", f"bad type for parameter: {name}")
    for name, expected in optional.items():
        if name in parameters and not _type_ok(parameters[name], expected):
            raise ToolError("MALFORMED_ACTION", f"bad type for parameter: {name}")
    return parameters


def _type_ok(value: Any, expected: type | tuple[type, ...]) -> bool:
    kinds = expected if isinstance(expected, tuple) else (expected,)
    if bool in kinds:
        return isinstance(value, kinds)
    if isinstance(value, bool):
        return False
    return isinstance(value, kinds)


# ---------------------------------------------------------------------------
# Path containment
# ---------------------------------------------------------------------------


def _asset_root(context: ToolContext, asset: str) -> Path:
    raw = context.asset_roots.get(asset) if isinstance(context.asset_roots, dict) else None
    if not raw or not isinstance(raw, str):
        raise ToolError("ASSET_ROOT_UNKNOWN", asset)
    root = Path(raw)
    try:
        resolved = root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ToolError("ASSET_ROOT_UNKNOWN", asset) from exc
    if not resolved.is_dir():
        raise ToolError("ASSET_ROOT_UNKNOWN", asset)
    return resolved


def _resolve_in_root(root: Path, rel_path: str) -> Path:
    if not validate_relative_path(rel_path):
        raise ToolError("MALFORMED_PATH", rel_path)
    candidate = root / rel_path
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ToolError("FILE_NOT_FOUND", rel_path) from exc
    except (OSError, RuntimeError) as exc:
        raise ToolError("MALFORMED_PATH", rel_path) from exc
    if not resolved.is_relative_to(root):
        raise ToolError("MALFORMED_PATH", rel_path)
    if not resolved.is_file():
        raise ToolError("NOT_A_FILE", rel_path)
    return resolved


def _read_source_file(context: ToolContext, asset: str, rel_path: str, max_bytes: int) -> tuple[bytes, bool, Path]:
    root = _asset_root(context, asset)
    resolved = _resolve_in_root(root, rel_path)
    try:
        with open(resolved, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ToolError("FILE_UNREADABLE", rel_path) from exc
    truncated = len(data) > max_bytes
    return data[:max_bytes], truncated, resolved


# ---------------------------------------------------------------------------
# Tools: source.list, source.read
# ---------------------------------------------------------------------------


def list_source_tree(
    root: Path,
    *,
    max_entries: int = MAX_SOURCE_LIST_ENTRIES,
    max_depth: int = MAX_SOURCE_LIST_DEPTH,
    max_file_bytes: int = MAX_SOURCE_FILE_BYTES,
    max_walk_entries: int = MAX_SOURCE_WALK_ENTRIES,
    max_walk_seconds: float = MAX_SOURCE_WALK_SECONDS,
) -> dict:
    """List source files under ``root`` with explicit skipped-scope accounting.

    Every non-zero skip class (cap, too_large, unreadable, max_depth, symlink,
    walk_budget) means part of the tree was not listed and must make the scan
    incomplete.  ``MAX_SOURCE_WALK_ENTRIES``/``MAX_SOURCE_WALK_SECONDS`` bound the
    full-tree walk so a huge or slow tree cannot stall the in-process R0 tool.
    Non-code files are listed like other files; the code-scan agent counts them as
    ``non_code`` and they do not by themselves make a scan incomplete.
    Excluded directories (VCS, dependencies, build output) are not part of the
    source surface and are not counted as skips.
    """
    eligible: list[str] = []
    skipped = {
        "symlink": 0,
        "too_large": 0,
        "unreadable": 0,
        "max_depth": 0,
        "cap": 0,
        "walk_budget": 0,
    }
    discovered = 0
    visited = 0
    walk_budget_hit = False
    deadline = time.monotonic() + max_walk_seconds if max_walk_seconds and max_walk_seconds > 0 else None
    for current_dir, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(current_dir)
        rel_dir = current.relative_to(root)
        depth = 0 if rel_dir == Path(".") else len(rel_dir.parts)
        visited += len(dirnames) + len(filenames)
        if visited > max_walk_entries or (deadline is not None and time.monotonic() > deadline):
            # The rest of this directory and the rest of the tree are not walked.
            skipped["walk_budget"] += 1
            walk_budget_hit = True
            break
        pruned: list[str] = []
        for name in sorted(dirnames):
            if name in EXCLUDED_DIRS:
                continue
            candidate = current / name
            if candidate.is_symlink():
                skipped["symlink"] += 1
                continue
            if depth >= max_depth:
                # The directory entry is counted as skipped; its whole subtree is
                # not walked, so it is unscanned scope.
                skipped["max_depth"] += 1
                continue
            pruned.append(name)
        dirnames[:] = pruned
        for name in sorted(filenames):
            candidate = current / name
            if candidate.is_symlink():
                skipped["symlink"] += 1
                continue
            discovered += 1
            try:
                if candidate.stat().st_size > max_file_bytes:
                    skipped["too_large"] += 1
                    continue
            except OSError:
                skipped["unreadable"] += 1
                continue
            eligible.append((current / name).relative_to(root).as_posix())
    eligible.sort()
    entries = eligible[:max_entries]
    skipped["cap"] = len(eligible) - len(entries)
    unscanned = sum(int(value) for value in skipped.values())
    # ``truncated`` keeps its v1 meaning: the list cap cut eligible files.  Other
    # skip classes (size, depth, symlink, walk budget) are reported separately in
    # ``skipped`` and set ``incomplete``; callers must use both to fail closed.
    truncated = skipped["cap"] > 0
    incomplete = unscanned > 0
    counts = {
        "discovered": discovered,
        "selected": len(eligible),
        "scanned": len(entries),
        "unscanned": unscanned,
        "truncated": incomplete,
        "incomplete": incomplete,
        "walk_budget_hit": walk_budget_hit,
        "walk_entries": visited,
        "skipped": skipped,
    }
    return {
        "files": entries,
        "truncated": truncated,
        "incomplete": incomplete,
        "unscanned": unscanned,
        "walk_budget_hit": walk_budget_hit,
        "counts": counts,
    }


def _source_list(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(parameters, {"asset": str})
    asset = params["asset"]
    root = _asset_root(context, asset)
    output = list_source_tree(root)
    output["asset"] = asset
    return output


def _source_read(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(
        parameters,
        {"asset": str, "path": str},
        {"max_bytes": int},
    )
    asset = params["asset"]
    rel_path = params["path"]
    max_bytes = params.get("max_bytes", SOURCE_READ_DEFAULT)
    if max_bytes <= 0 or max_bytes > SOURCE_READ_CAP:
        raise ToolError("MALFORMED_ACTION", f"max_bytes must be in 1..{SOURCE_READ_CAP}")
    data, truncated, _ = _read_source_file(context, asset, rel_path, max_bytes)
    content = data.decode("utf-8", errors="replace")
    return {
        "asset": asset,
        "path": rel_path,
        "content": content,
        "bytes": len(data),
        "truncated": truncated,
    }


# ---------------------------------------------------------------------------
# Static rules for code.scan
# ---------------------------------------------------------------------------

_DEF_LINE_RE = re.compile(r"^\s*(async\s+)?def\s+")
_NON_SINK_LINE_RE = re.compile(
    r"^\s*(?:(?:async\s+)?(?:def|class)\s+|(?:from\s+[\w.]+\s+import\b|import\s+)|#|//|\*)"
)
_STRING_LITERAL_RE = re.compile(r"^(?:[rRbBuU]{0,2})(['\"])(?:(?!\1).)*\1$")
_EVAL_RE = re.compile(r"\b(eval|exec)\s*\(")
_SQL_KEYWORD_RE = re.compile(r"\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.IGNORECASE)
_FORMAT_MARK_RE = re.compile(r"(\bf[\"']|\.format\s*\(|%\s*\(|%\s+[\w(]|\"\s*\+|\'\s*\+)")
_EXEC_FSTRING_RE = re.compile(r"\.(execute|executemany|query|rawQuery)\s*\(\s*f[\"']")
_SECRET_RE = re.compile(
    r"(?i)(?P<key>\b(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)\b\s*[:=]\s*)(?P<q>[\"'])(?P<val>[^\"']{6,})(?P=q)"
)
_DEBUG_RE = re.compile(r"(?i)\bdebug\s*=\s*true\b|\bFLASK_DEBUG\s*=\s*[\"']?1\b")
_SHELL_RE = re.compile(r"shell\s*=\s*True\b")
_OS_EXEC_RE = re.compile(r"\bos\.(system|popen)\s*\(")
_SUBPROCESS_FSTRING_RE = re.compile(r"subprocess\.\w+\s*\(\s*f[\"']")
_OPEN_CALL_RE = re.compile(r"\b(open|send_file|send_from_directory|readFileSync|readFile|createReadStream)\s*\(")
_PATH_TAINT_RE = re.compile(r"(\brequest\.\w+|\breq\.\w+|\binput\s*\(|\bf[\"']|\.format\s*\(|%\s*\(|%\s+[\w(])")
# (pattern, kind) where kind is "call" (skip when all args are string
# literals), "assign" (skip when the right-hand side is a string literal), or
# "plain" (always a sink when matched).
_XSS_RES = (
    (re.compile(r"\|\s*safe\b"), "plain"),
    (re.compile(r"\.innerHTML\s*="), "assign"),
    (re.compile(r"dangerouslySetInnerHTML"), "plain"),
    (re.compile(r"document\.write\s*\("), "call"),
    (re.compile(r"render_template_string\s*\("), "call"),
)
_TLS_RE = re.compile(r"verify\s*=\s*False\b|CERT_NONE|check_hostname\s*=\s*False")
_PICKLE_RE = re.compile(r"(pickle|marshal)\.loads?\s*\(|\byaml\.load\s*\(")


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip())


def _hit_text(text: str) -> tuple[str, str]:
    """Return (sink, snippet): redacted, single-line, truncated."""
    cleaned, _ = redact_text(text)
    cleaned = _norm(cleaned)
    return cleaned[:240], cleaned[:240]


def _rule_cmd(line_no: int, line: str) -> list[tuple[str, str]]:
    if _DEF_LINE_RE.match(line):
        return []
    match = _EVAL_RE.search(line)
    if match:
        return [_hit_text(line)]
    return []


def _rule_sql(line_no: int, line: str) -> list[tuple[str, str]]:
    if _EXEC_FSTRING_RE.search(line):
        return [_hit_text(line)]
    if _SQL_KEYWORD_RE.search(line) and _FORMAT_MARK_RE.search(line):
        return [_hit_text(line)]
    return []


def _rule_secret(line_no: int, line: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for match in _SECRET_RE.finditer(line):
        value = match.group("val")
        if value.startswith("{") or value.startswith("$") or value.isupper() is False and value in ("changeme", "placeholder"):
            continue
        redacted_line = line[: match.start("val")] + "[REDACTED]" + line[match.end("val") :]
        key = re.sub(r"\s*[:=]\s*$", "", match.group("key")).strip().lower()
        snippet = _norm(redacted_line)[:240]
        sink = _norm(f"{key}=[secret]")
        hits.append((sink[:80], snippet))
    return hits


def _rule_debug(line_no: int, line: str) -> list[tuple[str, str]]:
    if _DEBUG_RE.search(line):
        return [_hit_text(line)]
    return []


def _rule_shell(line_no: int, line: str) -> list[tuple[str, str]]:
    if _SHELL_RE.search(line) or _SUBPROCESS_FSTRING_RE.search(line):
        return [_hit_text(line)]
    if _OS_EXEC_RE.search(line) and _FORMAT_MARK_RE.search(line):
        return [_hit_text(line)]
    return []


def _rule_path(line_no: int, line: str) -> list[tuple[str, str]]:
    if _OPEN_CALL_RE.search(line) and _PATH_TAINT_RE.search(line):
        return [_hit_text(line)]
    return []


def _call_args_are_literals(line: str, open_idx: int) -> bool:
    """True when every argument of the call starting at open_idx is a string literal."""
    if open_idx < 0 or open_idx >= len(line) or line[open_idx] != "(":
        return False
    depth = 0
    quote: str | None = None
    current: list[str] = []
    args: list[str] = []
    i = open_idx
    closed = False
    while i < len(line):
        ch = line[i]
        if quote is not None:
            current.append(ch)
            if ch == "\\" and i + 1 < len(line):
                current.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
            current.append(ch)
        elif ch in "([{":
            depth += 1
            if depth > 1:
                current.append(ch)
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append("".join(current))
                closed = True
                break
            current.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(current))
            current = []
        else:
            current.append(ch)
        i += 1
    if not closed:
        return False
    stripped = [arg.strip() for arg in args if arg.strip()]
    if not stripped:
        return False
    return all(_STRING_LITERAL_RE.match(arg) for arg in stripped)


def _rule_xss(line_no: int, line: str) -> list[tuple[str, str]]:
    if _NON_SINK_LINE_RE.match(line):
        return []
    for pattern, kind in _XSS_RES:
        match = pattern.search(line)
        if not match:
            continue
        if kind == "call":
            open_idx = line.find("(", match.start())
            if _call_args_are_literals(line, open_idx):
                continue
        elif kind == "assign":
            rhs = line[match.end() :].strip().rstrip(";").strip()
            if _STRING_LITERAL_RE.match(rhs):
                continue
        return [_hit_text(line)]
    return []


def _rule_tls(line_no: int, line: str) -> list[tuple[str, str]]:
    if _TLS_RE.search(line):
        return [_hit_text(line)]
    return []


def _rule_pickle(line_no: int, line: str) -> list[tuple[str, str]]:
    match = _PICKLE_RE.search(line)
    if match:
        if "yaml.load" in line and ("SafeLoader" in line or "safe_load" in line):
            return []
        return [_hit_text(line)]
    return []


RULES: tuple[tuple[str, str, str, str, str, Callable[[int, str], list[tuple[str, str]]]], ...] = (
    (
        "AEGIS-CMD-001",
        "Dynamic code execution of untrusted input (eval/exec)",
        "high",
        "code_injection",
        "Remove eval/exec on untrusted data. Use a literal parser or an allowlisted dispatch table.",
        _rule_cmd,
    ),
    (
        "AEGIS-SQL-001",
        "SQL statement built by string formatting or concatenation",
        "high",
        "sql_injection",
        "Use parameterized queries (placeholders and bound parameters) instead of formatted SQL strings.",
        _rule_sql,
    ),
    (
        "AEGIS-SECRET-001",
        "Hardcoded secret or password literal in source",
        "high",
        "hardcoded_secret",
        "Move the value to a secret manager or environment variable and rotate the exposed value.",
        _rule_secret,
    ),
    (
        "AEGIS-DEBUG-001",
        "Debug mode enabled in application code or configuration",
        "medium",
        "security_misconfiguration",
        "Disable debug mode by default; enable it only through a local, non-production flag.",
        _rule_debug,
    ),
    (
        "AEGIS-SHELL-001",
        "Shell command execution with dynamic or shell=True input",
        "high",
        "command_injection",
        "Avoid shell=True and formatted commands. Pass an argument list to subprocess without a shell.",
        _rule_shell,
    ),
    (
        "AEGIS-PATH-001",
        "File path built from request or user input",
        "high",
        "path_traversal",
        "Resolve the path against a fixed base directory and reject results that escape it; use an allowlist.",
        _rule_path,
    ),
    (
        "AEGIS-XSS-001",
        "Unescaped user input rendered into HTML",
        "high",
        "cross_site_scripting",
        "Escape template output by default. Remove |safe, innerHTML, document.write, and unescaped template strings.",
        _rule_xss,
    ),
    (
        "AEGIS-TLS-001",
        "TLS certificate verification disabled",
        "medium",
        "transport_security",
        "Keep certificate verification enabled and check hostnames. Never set verify=False or CERT_NONE.",
        _rule_tls,
    ),
    (
        "AEGIS-PICKLE-001",
        "Unsafe deserialization of data",
        "high",
        "insecure_deserialization",
        "Use a safe data format (for example JSON) or yaml.safe_load; never unpickle untrusted input.",
        _rule_pickle,
    ),
)


def scan_text(text: str) -> list[dict]:
    """Run the deterministic rule set over source text and return rule hits.

    Line/regex rules run first; the Python AST rules (``AEGIS-AST-*``) run on
    parseable Python and use distinct rule IDs and sink fingerprints.  Results
    are sorted by line with the original rule order as the stable tie-breaker.
    """
    findings: list[dict] = []
    occurrence_counts: dict[tuple[str, str], int] = {}
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule_id, title, severity, vuln_class, remediation, matcher in RULES:
            for sink, snippet in matcher(line_no, line):
                key = (rule_id, sink)
                occurrence = occurrence_counts.get(key, 0)
                occurrence_counts[key] = occurrence + 1
                findings.append(
                    {
                        "rule_id": rule_id,
                        "title": title,
                        "severity": severity,
                        "vulnerability_class": vuln_class,
                        "line": line_no,
                        "snippet": snippet,
                        "sink_fingerprint": sink,
                        "occurrence": occurrence,
                        "description": (
                            f"Rule {rule_id} matched at line {line_no}: {title}. "
                            "This is a static rule hit; it needs independent verification."
                        ),
                        "remediation": remediation,
                        "proof_level": "OBSERVED",
                    }
                )
    for hit in scan_python_ast(text):
        key = (str(hit["rule_id"]), str(hit["sink_fingerprint"]))
        occurrence = occurrence_counts.get(key, 0)
        occurrence_counts[key] = occurrence + 1
        hit = dict(hit)
        hit["occurrence"] = occurrence
        findings.append(hit)
    findings.sort(key=lambda item: int(item.get("line", 0) or 0))
    return findings


_SANDBOX_SCAN_MODULES = (
    "__init__.py",
    "models.py",
    "redaction.py",
    "scope.py",
    "static_analysis.py",
    "taint_analysis.py",
    "tools.py",
)


def sandboxed_scan_text(text: str) -> list[dict]:
    """Run the untrusted-source parser in a separate read-only sandbox child.

    ``scan_text`` performs regex, ``ast.parse`` and taint analysis on untrusted
    repository content.  The R0 ``code.scan`` tool must not run that parser in
    the trusted worker process: a crash, deep recursion or resource-exhaustion
    input must fail closed without taking down the worker.  Only the minimal
    scanner modules and the bounded input text are copied into a disposable
    working directory.  Production mode requires the namespace/seccomp sandbox;
    development mode may use the labelled rlimit-only subprocess fallback so
    unit tests still run on hosts without unshare.
    """
    from aegis import sandbox as sandbox_module

    package_dir = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="aegis-scan-") as tmp:
        root = Path(tmp)
        package = root / "aegis"
        package.mkdir()
        for name in _SANDBOX_SCAN_MODULES:
            source = package_dir / name
            if not source.is_file():
                raise ToolError("PARSER_SANDBOX_FAILED", f"scanner module missing: {name}")
            shutil.copy2(source, package / name)
        (root / "input.txt").write_text(text, encoding="utf-8", errors="replace")
        script = (
            "import json, os, sys\n"
            "sys.path.insert(0, os.getcwd())\n"
            "from aegis.tools import scan_text\n"
            "with open('input.txt', 'r', encoding='utf-8', errors='replace') as handle:\n"
            "    data = handle.read()\n"
            "print(json.dumps({'findings': scan_text(data)}))\n"
        )
        allow_insecure = sandbox_module.sandbox_mode() != "production"
        try:
            result = sandbox_module.run_sandboxed(
                [sandbox_module.sandbox_python(), "-I", "-S", "-B", "-c", script],
                cwd=root,
                timeout_seconds=5,
                network="none",
                writable=False,
                allow_insecure=allow_insecure,
                seccomp=None,
                max_output_bytes=2 * 1024 * 1024,
                max_memory_mb=256,
                max_cpu_seconds=5,
                max_pids=32,
            )
        except sandbox_module.SandboxUnavailable as exc:
            raise ToolError("PARSER_SANDBOX_UNAVAILABLE", f"{exc.code}: {exc.message}") from exc
        if result.timed_out:
            raise ToolError("PARSER_TIMEOUT", "static parser timed out in sandbox")
        if result.exit_code != 0 or result.truncated:
            raise ToolError(
                "PARSER_SANDBOX_FAILED",
                f"static parser child failed (exit={result.exit_code}, truncated={result.truncated})",
            )
        try:
            payload = json.loads(result.stdout)
            findings = payload.get("findings") if isinstance(payload, dict) else None
            if not isinstance(findings, list):
                raise ValueError("findings missing")
        except (ValueError, TypeError) as exc:
            raise ToolError("PARSER_SANDBOX_FAILED", "static parser returned invalid output") from exc
        return findings


def _code_scan(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(parameters, {"asset": str, "path": str})
    asset = params["asset"]
    rel_path = params["path"]
    data, truncated, _ = _read_source_file(context, asset, rel_path, MAX_SOURCE_FILE_BYTES)
    if b"\x00" in data[:4096]:
        return {
            "asset": asset,
            "path": rel_path,
            "findings": [],
            "binary": True,
            "truncated": truncated,
            "bytes": len(data),
            "ruleset_version": RULESET_VERSION,
        }
    text = data.decode("utf-8", errors="replace")
    return {
        "asset": asset,
        "path": rel_path,
        "findings": sandboxed_scan_text(text),
        "binary": False,
        "truncated": truncated,
        "bytes": len(data),
        "ruleset_version": RULESET_VERSION,
    }


# ---------------------------------------------------------------------------
# Tool: http.observe
# ---------------------------------------------------------------------------


def _redact_cookie_header(value: str) -> str:
    parts = value.split(";")
    first = parts[0]
    if "=" in first:
        name = first.split("=", 1)[0].strip()
        first = f"{name}=[REDACTED]"
    else:
        first = "[REDACTED]"
    return "; ".join([first] + parts[1:])


def _cookie_metadata(set_cookie_value: str) -> list[dict]:
    """Cookie names and security flags without cookie values (safe for redacted evidence)."""
    cookies: list[dict] = []
    for raw in re.split(r"\n|,(?=\s*[A-Za-z0-9_.-]+=)", set_cookie_value or ""):
        parts = [part.strip() for part in raw.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        flags = [part.lower() for part in parts[1:]]
        cookies.append(
            {
                "name": name[:128],
                "httponly": "httponly" in flags,
                "secure": "secure" in flags,
                "flags": flags[:20],
            }
        )
    return cookies


def _sanitize_headers(raw_headers: list[tuple[str, str]], base_url: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    total_chars = 0
    count = 0
    for name, value in raw_headers:
        count += 1
        if count > HTTP_MAX_HEADERS:
            break
        lowered = str(name).strip().lower()
        text = str(value).strip()
        total_chars += len(lowered) + len(text)
        if total_chars > HTTP_MAX_HEADER_CHARS:
            break
        if lowered in ("set-cookie", "set-cookie2"):
            redacted = "\n".join(_redact_cookie_header(part.strip()) for part in text.split("\n") if part.strip())
            # Cookies are separated by commas in some servers; keep the raw
            # value redacted as a whole per-cookie only when newline separated.
            text = redacted
        elif lowered in ("authorization", "proxy-authorization", "cookie", "www-authenticate"):
            text = "[REDACTED]"
        if lowered in headers:
            headers[lowered] = headers[lowered] + "\n" + text
        else:
            headers[lowered] = text
    return headers


def _single_request(
    parsed: ParsedURL,
    pinned_ip: str,
    method: str,
    max_bytes: int,
) -> tuple[int, list[tuple[str, str]], bytes, bool]:
    """One HTTP exchange to the pinned IP with the original Host header/TLS SNI."""
    default_port = 443 if parsed.scheme == "https" else 80
    host_header = f"[{parsed.host}]" if ":" in parsed.host else parsed.host
    if parsed.port != default_port:
        host_header += f":{parsed.port}"
    target = parsed.path + ("?" + parsed.query if parsed.query else "")
    request_headers = {
        "Host": host_header,
        "User-Agent": "aegis/0.1",
        "Accept": "*/*",
        "Connection": "close",
    }
    conn: http.client.HTTPConnection
    if parsed.scheme == "http":
        conn = http.client.HTTPConnection(pinned_ip, parsed.port, timeout=HTTP_TIMEOUT_SECONDS)
    else:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        try:
            raw_sock = socket.create_connection((pinned_ip, parsed.port), timeout=HTTP_TIMEOUT_SECONDS)
            tls_sock = context.wrap_socket(raw_sock, server_hostname=parsed.host)
        except (OSError, ssl.SSLError) as exc:
            raise ToolError("TLS_ERROR", str(exc)) from exc
        conn = http.client.HTTPSConnection(parsed.host, parsed.port, timeout=HTTP_TIMEOUT_SECONDS, context=context)
        conn.sock = tls_sock
    try:
        try:
            conn.request(method, target, body=None, headers=request_headers)
            response = conn.getresponse()
            raw_headers = response.getheaders()
            status = int(response.status)
            if method == "HEAD":
                body = b""
            else:
                body = response.read(max_bytes + 1)
        except ToolError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise ToolError("HTTP_ERROR", str(exc)) from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass
    truncated = len(body) > max_bytes
    return status, raw_headers, body[:max_bytes], truncated


def _http_observe(context: ToolContext, parameters: dict) -> dict:
    params = _check_params(parameters, {"url": str}, {"method": str, "max_bytes": int})
    url = params["url"]
    method = str(params.get("method", "GET")).upper()
    if method not in ("GET", "HEAD"):
        raise ToolError("METHOD_NOT_ALLOWED", method)
    max_bytes = params.get("max_bytes", HTTP_DEFAULT_MAX_BYTES)
    if max_bytes <= 0 or max_bytes > HTTP_MAX_BYTES:
        raise ToolError("MALFORMED_ACTION", f"max_bytes must be in 1..{HTTP_MAX_BYTES}")

    decision = context.egress.check_url(url, method=method)
    if not decision.allowed:
        raise ToolError(decision.reason_code or "OUT_OF_SCOPE")
    first_parsed = parse_url(url)
    if first_parsed is None:
        raise ToolError("MALFORMED_TARGET")
    if not decision.pinned_ip:
        raise ToolError("UNRESOLVED_HOST")

    original_url = first_parsed.url
    current_url = original_url
    current_parsed = first_parsed
    current_decision = decision
    hops: list[str] = []
    status = 0
    raw_headers: list[tuple[str, str]] = []
    body = b""
    truncated = False

    while True:
        status, raw_headers, body, truncated = _single_request(
            current_parsed, current_decision.pinned_ip, method, max_bytes
        )
        if method != "GET" or status not in REDIRECT_STATUSES:
            break
        location = None
        for name, value in raw_headers:
            if str(name).strip().lower() == "location":
                location = str(value).strip()
                break
        if not location:
            break
        if len(hops) >= HTTP_MAX_REDIRECTS:
            raise ToolError("TOO_MANY_REDIRECTS", f"more than {HTTP_MAX_REDIRECTS} redirects")
        next_decision = context.egress.check_redirect(current_url, location, method=method)
        if not next_decision.allowed:
            raise ToolError(next_decision.reason_code or "OUT_OF_SCOPE", location)
        next_parsed = parse_url(urljoin(current_url, location))
        if next_parsed is None:
            raise ToolError("MALFORMED_TARGET", location)
        hops.append(next_parsed.url)
        current_url = next_parsed.url
        current_parsed = next_parsed
        current_decision = next_decision

    headers = _sanitize_headers(raw_headers, current_url)
    body_text = body.decode("utf-8", errors="replace")
    body_text, _changed = redact_text(body_text)
    if len(body_text) > max_bytes:
        body_text = truncate_text(body_text, max_bytes)

    return {
        "url": original_url,
        "final_url": current_parsed.url,
        "status": status,
        "headers": headers,
        "cookies": _cookie_metadata(headers.get("set-cookie", "")),
        "body_text": body_text,
        "bytes": len(body),
        "truncated": truncated,
        "resolved_ip": current_decision.pinned_ip,
        "redirects": hops,
    }


# ---------------------------------------------------------------------------
# Registry and manifests
# ---------------------------------------------------------------------------


def _manifest(
    name: str,
    description: str,
    risk_tier: str,
    permissions: list[str],
    input_schema: dict,
    resource_ceiling: dict,
) -> ToolManifest:
    return ToolManifest(
        name=name,
        version="1.0",
        description=description,
        risk_tier=risk_tier,
        permissions=list(permissions),
        input_schema=input_schema,
        resource_ceiling=dict(resource_ceiling),
    )


class ToolRegistry:
    """Trusted table of tool manifests and handlers."""

    def __init__(self) -> None:
        self._manifests: dict[str, ToolManifest] = {}
        self._handlers: dict[str, Callable[[ToolContext, dict], dict]] = {}

    def register(self, manifest: ToolManifest, handler: Callable[[ToolContext, dict], dict]) -> None:
        if manifest.name in self._manifests:
            raise ValueError(f"tool already registered: {manifest.name}")
        self._manifests[manifest.name] = manifest
        self._handlers[manifest.name] = handler

    def get(self, name: str) -> ToolManifest | None:
        if not isinstance(name, str):
            return None
        return self._manifests.get(name)

    def manifests(self) -> list[ToolManifest]:
        return [self._manifests[name] for name in sorted(self._manifests)]

    def names(self) -> list[str]:
        return sorted(self._manifests)

    def execute(self, name: str, context: ToolContext, parameters: dict) -> dict:
        manifest = self.get(name)
        handler = self._handlers.get(name)
        if manifest is None or handler is None:
            raise ToolError("UNKNOWN_TOOL", str(name))
        result = handler(context, parameters)
        if not isinstance(result, dict):
            raise ToolError("TOOL_ERROR", "tool returned a non-object result")
        return result


def default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(
        _manifest(
            "source.list",
            "List readable files under a registered source asset.",
            "R0",
            ["fs.read"],
            {"type": "object", "required": ["asset"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}}},
            {
                "max_entries": MAX_SOURCE_LIST_ENTRIES,
                "max_depth": MAX_SOURCE_LIST_DEPTH,
                "max_walk_entries": MAX_SOURCE_WALK_ENTRIES,
                "max_walk_seconds": MAX_SOURCE_WALK_SECONDS,
            },
        ),
        _source_list,
    )
    registry.register(
        _manifest(
            "source.read",
            "Read one relative file from a registered source asset.",
            "R0",
            ["fs.read"],
            {"type": "object", "required": ["asset", "path"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}, "path": {"type": "string"},
                            "max_bytes": {"type": "integer", "minimum": 1, "maximum": SOURCE_READ_CAP}}},
            {"max_bytes": SOURCE_READ_CAP},
        ),
        _source_read,
    )
    registry.register(
        _manifest(
            "code.scan",
            "Run deterministic static rules over one source file.",
            "R0",
            ["fs.read"],
            {"type": "object", "required": ["asset", "path"], "additionalProperties": False,
             "properties": {"asset": {"type": "string"}, "path": {"type": "string"}}},
            {"max_bytes": MAX_SOURCE_FILE_BYTES},
        ),
        _code_scan,
    )
    registry.register(
        _manifest(
            "http.observe",
            "Passive GET/HEAD observation of one in-scope URL (no request body).",
            "R1",
            ["net.egress"],
            {"type": "object", "required": ["url"], "additionalProperties": False,
             "properties": {"url": {"type": "string"}, "method": {"type": "string", "enum": ["GET", "HEAD"]},
                            "max_bytes": {"type": "integer", "minimum": 1, "maximum": HTTP_MAX_BYTES}}},
            {"max_bytes": HTTP_MAX_BYTES, "timeout_seconds": HTTP_TIMEOUT_SECONDS, "max_redirects": HTTP_MAX_REDIRECTS},
        ),
        _http_observe,
    )
    from aegis.tools_active import register_active_tools

    register_active_tools(registry)
    return registry


__all__ = [
    "ToolContext",
    "ToolError",
    "ToolRegistry",
    "default_registry",
    "scan_text",
    "sandboxed_scan_text",
    "RULES",
    "RULESET_VERSION",
    "EXCLUDED_DIRS",
]
