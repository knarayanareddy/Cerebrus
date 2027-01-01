"""Constrained remediation worker for AEGIS (Phase 08).

The worker works on a fresh copy of the source tree.  It applies narrow,
deterministic fixers for a small set of rules, checks the patch against hard
constraints, generates a regression test from the finding evidence, runs the
tests in the OS sandbox, and only then moves the finding to ``FIX_READY``.

The original source tree is never modified.  Unsupported rules are rejected
honestly; no broad rewrite or dependency install is attempted.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .evidence import save_artifact
from .findings import FindingError
from .models import (
    Finding,
    FindingStatus,
    REMEDIATION_STATUSES,
    RoE,
    RunEvent,
    canonical_json,
    new_id,
    sha256_hex,
    sha256_prefixed,
    utc_now,
)
from .redaction import redact_text
from .tools import sandboxed_scan_text

SOURCE_TREE_EXCLUDES = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build"}
_DEP_MANIFEST_RE = re.compile(
    r"^(?:requirements.*\.txt|package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|pyproject\.toml|"
    r"go\.mod|go\.sum|Gemfile|Gemfile\.lock|pom\.xml|build\.gradle|composer\.json|Cargo\.toml|Cargo\.lock)$"
)
_SECRET_SINK_RE = re.compile(
    r"(?i)(?P<key>\b(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)\b\s*[:=]\s*)"
    r"(?P<q>[\"'])(?P<val>[^\"']{6,})(?P=q)"
)
_DEBUG_TOKEN_RE = re.compile(r"(?i)(\bdebug\s*=\s*)(true)\b")
_FLASK_DEBUG_RE = re.compile(r"(?i)(\bFLASK_DEBUG\s*=\s*[\"']?)(1)\b")
_TLS_RE = re.compile(r"\bverify\s*=\s*False\b")
_SAFE_RE = re.compile(r"\|\s*safe\b")
_INNERHTML_RE = re.compile(r"\.innerHTML(\s*=)")
_RTS_RE = re.compile(
    r"render_template_string\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\)"
)
_SECRET_ENV_LINE_RE = re.compile(
    r"(?i)\b(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)\s*[:=]\s*"
    r"os\.environ(?:\.get\([^)]*\)|\[[^\]]*\])"
)
_CODE_EXTENSIONS = (
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".java", ".php", ".yml", ".yaml", ".json",
    ".env", ".ini", ".cfg", ".toml", ".sh", ".html", ".jinja", ".j2", ".sql",
)
SUPPORTED_RULES = ("AEGIS-SECRET-001", "AEGIS-DEBUG-001", "AEGIS-TLS-001", "AEGIS-XSS-001")

_ROOT_CAUSES = {
    "AEGIS-SECRET-001": "A secret literal is embedded directly in source code instead of being loaded from a secret store.",
    "AEGIS-DEBUG-001": "Debug mode is enabled by default in the source, exposing detailed diagnostics.",
    "AEGIS-TLS-001": "TLS certificate verification is disabled for this request, allowing man-in-the-middle interception.",
    "AEGIS-XSS-001": "User-controlled input reaches an HTML sink without escaping, enabling script injection.",
}


class RemediationError(Exception):
    """Raised for remediation preconditions and workflow errors."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


@dataclass
class PatchConstraints:
    max_files: int = 3
    max_changed_lines: int = 80
    max_new_lines: int = 120
    max_attempts: int = 1
    allow_new_dependencies: bool = False
    allowed_extensions: tuple[str, ...] = _CODE_EXTENSIONS


@dataclass(frozen=True)
class _FixResult:
    new_line: str
    imports: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    behavior_changes: tuple[str, ...] = ()
    residual_risk: str = ""


def source_tree_digest(
    root: str | Path,
    max_files: int = 500,
    max_bytes: int = 20_000_000,
    *,
    details: dict | None = None,
) -> str:
    """Stable digest of a source tree (same rules as the runner).

    When ``details`` is given, it is filled with cap/skip accounting so callers
    can see when the digest covers only part of a tree.
    """
    info: dict = {
        "discovered": 0,
        "hashed": 0,
        "unscanned": 0,
        "truncated": False,
        "skipped": {
            "over_file_size_cap": 0,
            "over_total_byte_cap": 0,
            "max_files_cap": 0,
            "unreadable": 0,
        },
    }
    base = Path(root)
    if not base.is_dir():
        if details is not None:
            details.clear()
            details.update(info)
        return ""
    entries: list[str] = []
    total = 0
    skipped = info["skipped"]
    for current, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SOURCE_TREE_EXCLUDES and not (Path(current) / d).is_symlink())
        for name in sorted(files):
            candidate = Path(current) / name
            if candidate.is_symlink() or not candidate.is_file():
                continue
            info["discovered"] += 1
            try:
                size = candidate.stat().st_size
            except OSError:
                skipped["unreadable"] += 1
                continue
            if size > 1_000_000:
                skipped["over_file_size_cap"] += 1
                continue
            if total + size > max_bytes:
                skipped["over_total_byte_cap"] += 1
                continue
            if len(entries) >= max_files:
                skipped["max_files_cap"] += 1
                continue
            try:
                data = candidate.read_bytes()
            except OSError:
                skipped["unreadable"] += 1
                continue
            total += size
            rel = candidate.relative_to(base).as_posix()
            entries.append(f"{rel}:{sha256_hex(data)}")
    info["hashed"] = len(entries)
    info["unscanned"] = sum(int(value) for value in skipped.values())
    info["truncated"] = info["unscanned"] > 0
    if details is not None:
        details.clear()
        details.update(info)
    return sha256_prefixed(canonical_json(entries))


def _inside_string(line: str, index: int) -> bool:
    """Best-effort check whether ``index`` sits inside a quoted literal on one line."""
    quote: str | None = None
    escaped = False
    for ch in line[:index]:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quote is not None:
            escaped = True
            continue
        if quote is None:
            if ch in ("'", '"'):
                quote = ch
        elif ch == quote:
            quote = None
    return quote is not None


def _copy_tree(src: Path, dst: Path) -> list[str]:
    """Copy regular files from ``src`` to ``dst``.  Symlinks are skipped."""
    copied: list[str] = []
    dst.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dst, 0o700)
    except OSError:
        pass
    for current, dirs, files in os.walk(src, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(
            d for d in dirs if d not in SOURCE_TREE_EXCLUDES and not (current_path / d).is_symlink()
        )
        rel_dir = current_path.relative_to(src)
        target_dir = dst / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in sorted(files):
            candidate = current_path / name
            if candidate.is_symlink() or not candidate.is_file():
                continue
            rel = candidate.relative_to(src).as_posix()
            target = target_dir / name
            target.write_bytes(candidate.read_bytes())
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
            copied.append(rel)
    return copied


def _ensure_import(lines: list[str], module: str) -> tuple[list[str], bool]:
    """Add ``import <module>`` near the top if it is not already imported."""
    import_re = re.compile(r"^\s*(?:import\s+" + re.escape(module) + r"\b|from\s+" + re.escape(module) + r"\b)")
    if any(import_re.match(line) for line in lines):
        return lines, False
    import_line_re = re.compile(r"^(?:import\s+\w|from\s+\w)")
    first_import = next((i for i, line in enumerate(lines) if import_line_re.match(line)), None)
    if first_import is None:
        insert_at = 0
        if lines and lines[0].lstrip().startswith(('"""', "'''")):
            quote = lines[0].lstrip()[:3]
            if lines[0].count(quote) >= 2:
                insert_at = 1
            else:
                for idx in range(1, len(lines)):
                    if quote in lines[idx]:
                        insert_at = idx + 1
                        break
        if insert_at == 0 and lines and lines[0].startswith("#!"):
            insert_at = 1
    else:
        last_import = first_import
        idx = first_import
        while idx < len(lines):
            line = lines[idx]
            if import_line_re.match(line):
                last_import = idx
                idx += 1
                continue
            if not line.strip() or line.lstrip().startswith("#"):
                idx += 1
                continue
            break
        insert_at = last_import + 1
    new_lines = list(lines)
    new_lines.insert(insert_at, f"import {module}")
    return new_lines, True


def _normalize_line(line: str) -> str:
    return re.sub(r"\s+", " ", line.strip()).lower()


def _apply_unified_diff(original_text: str, diff: str, rel_path: str) -> str | None:
    """Strictly apply a single-file unified diff to ``original_text``.

    Returns the patched text, or None when the diff is malformed, touches
    another path, or does not apply cleanly.  No fuzz, no shell ``patch``
    binary and no file writes happen here.
    """
    if not isinstance(diff, str) or not diff.strip():
        return None
    lines = diff.splitlines()
    if len(lines) < 3:
        return None
    old_header = lines[0]
    new_header = lines[1]
    if not old_header.startswith("--- ") or not new_header.startswith("+++ "):
        return None

    def _header_path(line: str) -> str:
        name = line[4:].strip().split("\t", 1)[0]
        if name.startswith(("a/", "b/")):
            name = name[2:]
        return name

    old_name = _header_path(old_header)
    new_name = _header_path(new_header)
    if old_name != new_name or old_name != rel_path:
        return None
    if old_name in ("", "/dev/null"):
        return None
    original_lines = original_text.splitlines()
    result: list[str] = []
    source_idx = 0
    i = 2
    while i < len(lines):
        line = lines[i]
        if line.startswith("\\"):
            i += 1
            continue
        if not line.startswith("@@"):
            return None
        match = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
        if not match:
            return None
        old_start = int(match.group(1))
        old_count = int(match.group(2) or 1)
        new_count = int(match.group(4) or 1)
        start_idx = old_start - 1 if old_count > 0 else old_start
        i += 1
        old_block: list[str] = []
        new_block: list[str] = []
        old_seen = new_seen = 0
        while i < len(lines) and not lines[i].startswith("@@"):
            hunk_line = lines[i]
            if hunk_line.startswith("\\"):
                i += 1
                continue
            if hunk_line.startswith(" "):
                old_block.append(hunk_line[1:])
                new_block.append(hunk_line[1:])
                old_seen += 1
                new_seen += 1
            elif hunk_line.startswith("-"):
                old_block.append(hunk_line[1:])
                old_seen += 1
            elif hunk_line.startswith("+"):
                new_block.append(hunk_line[1:])
                new_seen += 1
            else:
                return None
            i += 1
        if old_seen != old_count or new_seen != new_count:
            return None
        if start_idx < source_idx or start_idx > len(original_lines):
            return None
        if original_lines[start_idx : start_idx + len(old_block)] != old_block:
            return None
        result.extend(original_lines[source_idx:start_idx])
        result.extend(new_block)
        source_idx = start_idx + len(old_block)
    if i != len(lines):
        return None
    result.extend(original_lines[source_idx:])
    trailing = "\n" if original_text.endswith("\n") else ""
    return "\n".join(result) + trailing


_BEHAVIOR_SPEC_SCRIPT = r'''
import ast, json, re
with open("spec_input.json", "r", encoding="utf-8") as handle:
    data = json.load(handle)
rule_id = data["rule_id"]
new_text = data["new_text"]
fixed_norm = data["fixed_norm"]
try:
    # Runs only inside the disposable sandbox child, never in the worker.
    tree = getattr(ast, "parse")(new_text)
except SyntaxError:
    print(json.dumps(None))
    raise SystemExit(0)
lines = new_text.splitlines()
def enclosing(line_no):
    best = None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        start = getattr(node, "lineno", 0)
        end = getattr(node, "end_lineno", start)
        if start <= line_no <= end:
            if best is None or (end - start) < (getattr(best, "end_lineno", start) - getattr(best, "lineno", start)):
                best = node
    return best
def one_arg(name):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            positional = list(getattr(node.args, "posonlyargs", [])) + list(node.args.args)
            defaults = len(node.args.defaults)
            required = len(positional) - defaults
            return len(positional) >= 1 and required <= 1
    return False
result = None
if rule_id == "AEGIS-XSS-001" and "html.escape" in new_text:
    for idx, line in enumerate(lines, start=1):
        if "html.escape" in line:
            fn = enclosing(idx)
            if fn is not None and one_arg(fn.name):
                result = {"kind": "xss", "func": fn.name}
                break
elif rule_id == "AEGIS-SECRET-001":
    for line in lines:
        if "os.environ" not in line or "AEGIS_SECRET_" not in line:
            continue
        var_match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        env_match = re.search(r"AEGIS_SECRET_[A-Za-z0-9_]+", line)
        if var_match and env_match:
            result = {"kind": "secret", "var": var_match.group(1), "env": env_match.group(0)}
            break
elif rule_id == "AEGIS-DEBUG-001":
    for line in lines:
        if re.sub(r"\s+", " ", line.strip()).lower() != fixed_norm:
            continue
        var_match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if var_match:
            result = {"kind": "debug", "var": var_match.group(1)}
            break
elif rule_id == "AEGIS-TLS-001":
    for idx, line in enumerate(lines, start=1):
        if "verify=True" not in line:
            continue
        fn = enclosing(idx)
        if fn is not None and one_arg(fn.name):
            result = {"kind": "tls", "func": fn.name}
            break
print(json.dumps(result))
'''


def _behavior_spec(rule_id: str, new_text: str, sink: str, fixed_norm: str) -> dict | None:
    """Describe a small runtime behavior check for the patched source in the sandbox."""
    from aegis import sandbox as sandbox_module

    payload = {"rule_id": rule_id, "new_text": new_text, "fixed_norm": fixed_norm}
    production = sandbox_module.sandbox_mode() == "production"
    with tempfile.TemporaryDirectory(prefix="aegis-behavior-") as tmp:
        root = Path(tmp)
        (root / "spec_input.json").write_text(json.dumps(payload), encoding="utf-8")
        try:
            result = sandbox_module.run_sandboxed(
                [sandbox_module.sandbox_python(), "-I", "-S", "-B", "-c", _BEHAVIOR_SPEC_SCRIPT],
                cwd=root,
                timeout_seconds=5,
                network="none",
                writable=False,
                allow_insecure=not production,
                seccomp=None,
                max_output_bytes=1 * 1024 * 1024,
                max_memory_mb=128,
                max_cpu_seconds=5,
                max_pids=16,
            )
        except sandbox_module.SandboxUnavailable as exc:
            if production:
                raise RemediationError("PARSER_SANDBOX_UNAVAILABLE", f"{exc.code}: {exc.message}") from exc
            return None
        except RemediationError:
            raise
        except Exception as exc:
            if production:
                raise RemediationError("PARSER_SANDBOX_FAILED", type(exc).__name__) from exc
            return None
        if result.timed_out:
            if production:
                raise RemediationError("PARSER_TIMEOUT", "behavior parser timed out in sandbox")
            return None
        if result.exit_code != 0 or result.truncated:
            if production:
                raise RemediationError("PARSER_SANDBOX_FAILED", f"behavior parser failed (exit={result.exit_code})")
            return None
        try:
            parsed = json.loads(result.stdout)
        except (ValueError, TypeError) as exc:
            if production:
                raise RemediationError("PARSER_SANDBOX_FAILED", "behavior parser returned invalid output") from exc
            return None
        return parsed if isinstance(parsed, dict) else None


def _fix_secret(line: str, sink: str, rel_path: str) -> _FixResult | None:
    if not rel_path.endswith(".py"):
        return None
    for match in _SECRET_SINK_RE.finditer(line):
        value = match.group("val")
        if value.startswith("{") or value.startswith("$"):
            continue
        key = re.sub(r"\s*[:=]\s*$", "", match.group("key")).strip().lower()
        if f"{key}=[secret]" != sink:
            continue
        env_name = re.sub(r"[^A-Za-z0-9]+", "_", key).strip("_").upper() or "VALUE"
        replacement = match.group("key") + f'os.environ.get("AEGIS_SECRET_{env_name}", "")'
        new_line = line[: match.start()] + replacement + line[match.end() :]
        return _FixResult(
            new_line=new_line,
            imports=("os",),
            assumptions=(
                "The environment variable is supplied by the deployment secret store.",
                "An empty fallback preserves startup when the variable is absent; callers must configure it.",
            ),
            behavior_changes=(
                "The hardcoded literal is removed from source.",
                "The value is read from the environment at runtime; a missing value yields an empty string.",
            ),
            residual_risk="The exposed literal must still be rotated in any real deployment. The empty fallback can hide misconfiguration.",
        )
    return None


def _fix_debug(line: str) -> _FixResult | None:
    for pattern, replacement in ((_DEBUG_TOKEN_RE, "False"), (_FLASK_DEBUG_RE, "0")):
        match = pattern.search(line)
        if not match:
            continue
        if _inside_string(line, match.start()):
            continue
        new_line = line[: match.start()] + match.group(1) + replacement + line[match.end() :]
        return _FixResult(
            new_line=new_line,
            assumptions=("Debug mode is not required for normal operation of this asset.",),
            behavior_changes=("Debug mode defaults to off; diagnostics are no longer exposed by default.",),
            residual_risk="Operators who need debug output must enable it explicitly in a non-production environment.",
        )
    return None


def _fix_tls(line: str) -> _FixResult | None:
    match = _TLS_RE.search(line)
    if not match or _inside_string(line, match.start()):
        return None
    new_line = line[: match.start()] + "verify=True" + line[match.end() :]
    return _FixResult(
        new_line=new_line,
        assumptions=("The target presents a certificate the system trust store can validate.",),
        behavior_changes=("TLS certificate verification is enforced for this request.",),
        residual_risk="Requests to hosts with self-signed or broken certificates will now fail until trust is configured correctly.",
    )


def _fix_xss(line: str, full_text: str) -> _FixResult | None:
    if _SAFE_RE.search(line):
        new_line = _SAFE_RE.sub("", line, count=1)
        if new_line != line:
            return _FixResult(
                new_line=new_line,
                assumptions=("The template engine auto-escapes output when the safe filter is removed.",),
                behavior_changes=("The automatic HTML escaping of this value is restored.",),
                residual_risk="Confirm that the value is plain text; rendering trusted HTML fragments may need a dedicated sanitizer.",
            )
    if _INNERHTML_RE.search(line):
        new_line = _INNERHTML_RE.sub(r".textContent\1", line, count=1)
        return _FixResult(
            new_line=new_line,
            assumptions=("The value is inserted as text, not as markup.",),
            behavior_changes=("The DOM API writes the value as text content instead of HTML.",),
            residual_risk="If rich markup was intended, a reviewed sanitizer is needed; plain text is preserved.",
        )
    match = _RTS_RE.search(line)
    if match:
        template_name, kw_name, value_name = match.group(1), match.group(2), match.group(3)
        if kw_name != value_name:
            return None
        if "{" + kw_name + "}" not in full_text:
            return None
        replacement = f'{template_name}.replace("{{{kw_name}}}", html.escape({value_name}))'
        new_line = line[: match.start()] + replacement + line[match.end() :]
        return _FixResult(
            new_line=new_line,
            imports=("html",),
            assumptions=(
                f"The template variable {template_name} contains the placeholder {{{kw_name}}}.",
                "The value is plain text and should be HTML-escaped before insertion.",
            ),
            behavior_changes=(
                "The unescaped template renderer call is replaced with placeholder substitution using html.escape.",
                "The value is HTML-escaped before it reaches the page.",
            ),
            residual_risk="Template placeholders other than the fixed one and trusted HTML fragments are out of scope for this narrow fix.",
        )
    return None


def _apply_fixer(rule_id: str, line: str, sink: str, full_text: str, rel_path: str) -> _FixResult | None:
    if rule_id == "AEGIS-SECRET-001":
        return _fix_secret(line, sink, rel_path)
    if rule_id == "AEGIS-DEBUG-001":
        return _fix_debug(line)
    if rule_id == "AEGIS-TLS-001":
        return _fix_tls(line)
    if rule_id == "AEGIS-XSS-001":
        return _fix_xss(line, full_text)
    return None


def _hit_keys(hits: list[dict]) -> set[tuple[str, str, int]]:
    keys: set[tuple[str, str, int]] = set()
    for hit in hits:
        try:
            occurrence = int(hit.get("occurrence", 0) or 0)
        except (TypeError, ValueError):
            occurrence = 0
        keys.add((str(hit.get("rule_id") or ""), str(hit.get("sink_fingerprint") or ""), occurrence))
    return keys


def _added_line_violations(rel_path: str, added_lines: list[str], allow_new_dependencies: bool = False) -> list[str]:
    """Return stable violation codes for added diff lines."""
    violations: list[str] = []
    base = Path(rel_path).name
    if _DEP_MANIFEST_RE.match(base):
        violations.append("DEPENDENCY_MANIFEST_CHANGED")
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    for raw in added_lines:
        line = raw[1:] if raw.startswith("+") else raw
        stripped = line.strip()
        if not stripped:
            continue
        lowered = stripped.lower()
        if any(token in lowered for token in ("pip install", "npm install", "yarn add", "pnpm add", "gem install", "go get ", "apt-get install")):
            violations.append("NEW_DEPENDENCY_LINE")
            break
        if re.search(r"\brequire\s*\(", stripped) or re.search(r"\bfrom\s+['\"][^'\"]+['\"]", stripped) and stripped.startswith("import "):
            violations.append("NEW_DEPENDENCY_LINE")
            break
        import_match = re.match(r"^(?:from\s+([A-Za-z_][\w.]*)\s+import\b|import\s+([A-Za-z_][\w.]*))", stripped)
        if import_match:
            module = (import_match.group(1) or import_match.group(2) or "").split(".")[0]
            if module and module not in stdlib and module not in {"os", "html"}:
                if not allow_new_dependencies:
                    violations.append("NEW_DEPENDENCY_IMPORT")
                    break
        # Secret check after ignoring the approved environment lookup shape and
        # the placeholder sink text that generated regression tests quote.
        candidate = _SECRET_ENV_LINE_RE.sub("", stripped).replace("[secret]", "[REDACTED]")
        _redacted, changed = redact_text(candidate)
        if changed:
            violations.append("NEW_SECRET_LITERAL")
            break
    # Preserve order while removing duplicates.
    seen: set[str] = set()
    unique = [code for code in violations if not (code in seen or seen.add(code))]
    return unique


def _scan_hit_key(hit: dict) -> tuple[str, str, int]:
    return (
        str(hit.get("rule_id") or ""),
        str(hit.get("sink_fingerprint") or ""),
        int(hit.get("occurrence", 0) or 0),
    )


class RemediationWorker:
    """Generate, verify and publish constrained patches for validated findings."""

    def __init__(
        self,
        store: Any,
        evidence_store: Any,
        findings: Any,
        *,
        sandbox_runner: Callable[..., Any] | None = None,
        gateway: Any = None,
        forge: Any = None,
        constraints: PatchConstraints | None = None,
        work_root: str | Path | None = None,
        now_fn: Callable[[], str] | None = None,
    ) -> None:
        self.store = store
        self.evidence_store = evidence_store
        self.findings = findings
        self._sandbox_runner = sandbox_runner
        self.gateway = gateway
        self.forge = forge
        self.constraints = constraints or PatchConstraints()
        self.work_root = Path(work_root) if work_root else None
        self.now_fn = now_fn or utc_now

    # -- helpers -------------------------------------------------------------

    def _now(self) -> str:
        return self.now_fn() if self.now_fn else utc_now()

    def _review_specialist_proposal(
        self, finding: Any, original_text: str, rel_path: str, remediation_id: str,
        *, worktree: Path | None = None,
    ) -> dict:
        """Ask PatchSpecialist for an advisory diff and check it against PatchConstraints.

        An accepted advisory proposal is applied only to an isolated temporary
        copy of the worktree and must pass sandbox compilation/tests there.  It
        is never applied over the deterministic fixer, which remains authoritative.
        """
        result: dict = {"status": "REJECTED", "reasons": [], "applied": False}
        try:
            from aegis.specialists import PatchSpecialist, SpecialistError

            specialist = PatchSpecialist(self.gateway)
            proposal = specialist.propose(finding, original_text[:8000])
        except SpecialistError as exc:
            result["reasons"] = [exc.code]
            return result
        except Exception as exc:
            result["reasons"] = [f"SPECIALIST_FAILED:{type(exc).__name__}"]
            return result
        diff = str(proposal.get("diff") or "")
        root_cause = str(proposal.get("root_cause") or "")
        reasons: list[str] = []
        files: list[str] = []
        added_lines: list[str] = []
        removed = 0
        for line in diff.splitlines():
            if line.startswith("--- ") or line.startswith("+++ "):
                name = line[4:].strip()
                if name.startswith("a/") or name.startswith("b/"):
                    name = name[2:]
                if name and name not in files and name != "/dev/null":
                    files.append(name)
            elif line.startswith("+") and not line.startswith("+++"):
                added_lines.append(line[1:])
            elif line.startswith("-") and not line.startswith("---"):
                removed += 1
        if not diff.strip():
            reasons.append("EMPTY_DIFF")
        if not files:
            reasons.append("DIFF_FILES_MISSING")
        if len(files) > self.constraints.max_files:
            reasons.append("TOO_MANY_FILES")
        if files and any(name != rel_path for name in files):
            reasons.append("SPECIALIST_TOO_MANY_FILES")
        _redacted_diff, diff_changed = redact_text(diff)
        if diff_changed:
            reasons.append("SPECIALIST_SECRET_LEAK")
        if len(added_lines) > self.constraints.max_new_lines:
            reasons.append("TOO_MANY_NEW_LINES")
        if len(added_lines) + removed > self.constraints.max_changed_lines:
            reasons.append("TOO_MANY_CHANGED_LINES")
        dep = _added_line_violations(rel_path, added_lines, self.constraints.allow_new_dependencies)
        if dep:
            reasons.extend(dep)
        if reasons:
            result["reasons"] = sorted(set(reasons))
            result["root_cause"] = root_cause[:200]
            return result
        candidate_text = _apply_unified_diff(original_text, diff, rel_path)
        if candidate_text is None or candidate_text == original_text:
            result["reasons"] = ["SPECIALIST_DIFF_APPLY_FAILED"]
            result["root_cause"] = root_cause[:200]
            return result
        if worktree is None or not worktree.is_dir():
            result["reasons"] = ["SPECIALIST_SANDBOX_UNAVAILABLE"]
            result["root_cause"] = root_cause[:200]
            return result
        check_dir = Path(tempfile.mkdtemp(prefix="specialist-check-", dir=str(worktree.parent)))
        try:
            _copy_tree(worktree, check_dir)
            target = check_dir / rel_path
            if not target.is_file() or target.is_symlink() or not target.resolve().is_relative_to(check_dir.resolve()):
                result["reasons"] = ["SPECIALIST_SANDBOX_TEST_FAILED"]
                result["root_cause"] = root_cause[:200]
                return result
            target.write_text(candidate_text, encoding="utf-8")
            sandbox_env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
            commands: list[list[str]] = [["python3", "-m", "py_compile", rel_path]]
            tests_dir = check_dir / "tests"
            if tests_dir.is_dir() and any(tests_dir.glob("**/test_*.py")):
                discover = ["python3", "-m", "unittest", "discover", "-s", "tests", "-t", "."]
                if not (tests_dir / "__init__.py").is_file():
                    discover = ["python3", "-m", "unittest", "discover", "-s", "tests"]
                commands.append(discover)
            for command in commands:
                env = dict(sandbox_env)
                if command[1] == "-m" and command[2] == "unittest":
                    env["PYTHONPATH"] = str(check_dir)
                try:
                    proc = self._sandbox(command, cwd=check_dir, env=env, timeout_seconds=60)
                except Exception as exc:
                    code = getattr(exc, "code", "SPECIALIST_SANDBOX_TEST_FAILED")
                    result["reasons"] = [code if code == "SANDBOX_UNAVAILABLE" else "SPECIALIST_SANDBOX_TEST_FAILED"]
                    result["root_cause"] = root_cause[:200]
                    return result
                if int(getattr(proc, "exit_code", 1)) != 0 or bool(getattr(proc, "timed_out", False)):
                    result["reasons"] = ["SPECIALIST_SANDBOX_TEST_FAILED"]
                    result["root_cause"] = root_cause[:200]
                    return result
        finally:
            shutil.rmtree(check_dir, ignore_errors=True)
        result["status"] = "ACCEPTED_ADVISORY"
        result["changed_lines"] = len(added_lines) + removed
        result["files"] = files
        result["root_cause"] = root_cause[:500]
        result["sandbox_tested"] = True
        self._event(
            finding,
            "remediation.created",
            "system",
            {"remediation_id": remediation_id, "patch_specialist": "ACCEPTED_ADVISORY"},
        )
        return result

    def _sandbox(self, argv: list[str], cwd: Path, env: dict | None = None, timeout_seconds: int = 60) -> Any:
        runner = self._sandbox_runner
        if runner is None:
            try:
                from aegis.sandbox import run_sandboxed  # lazy: parallel workstream owns this module
            except Exception as exc:  # pragma: no cover - exercised when sandbox missing
                raise RemediationError("SANDBOX_UNAVAILABLE", "OS sandbox module is not available") from exc
            runner = run_sandboxed
        return runner(
            argv,
            cwd=str(cwd),
            env=env,
            timeout_seconds=timeout_seconds,
            network="none",
            writable=False,
        )

    def _event(self, finding: Finding, event_type: str, actor: str, payload: dict) -> None:
        try:
            self.store.append_event(
                RunEvent(
                    event_id=new_id("evt"),
                    tenant_id=finding.tenant_id,
                    engagement_id=finding.engagement_id,
                    type=event_type,
                    actor={"kind": "agent", "id": actor},
                    payload=payload,
                )
            )
        except Exception:
            pass

    def _save(self, record: dict) -> None:
        record["updated_at"] = self._now()
        self.store.put(
            "remediations",
            record["remediation_id"],
            record,
            tenant_id=record["tenant_id"],
            engagement_id=record["engagement_id"],
        )

    def _worktree_path(self, remediation_id: str) -> Path:
        base = self.work_root if self.work_root is not None else Path(tempfile.gettempdir()) / "aegis-remediation"
        return base / remediation_id / "worktree"

    def _reject(
        self,
        record: dict,
        finding: Finding,
        reason: str,
        *,
        actor: str,
        verification: dict | None = None,
        discard: bool = True,
    ) -> dict:
        previous = record.get("status") or "DRAFT"
        worktree = record.get("worktree_dir") or ""
        if discard and worktree:
            shutil.rmtree(Path(worktree), ignore_errors=True)
            record["worktree_dir"] = ""
        record["status"] = "REJECTED"
        record["reason"] = reason
        if verification is not None:
            record["verification"] = verification
        record.setdefault("history", []).append(
            {"from": previous, "to": "REJECTED", "actor": actor, "at": self._now(), "reason": reason}
        )
        self._save(record)
        self._event(
            finding,
            "remediation.rejected",
            actor,
            {
                "remediation_id": record["remediation_id"],
                "finding_id": finding.finding_id,
                "rule_id": record.get("rule_id", ""),
                "reason": reason,
            },
        )
        return record

    @staticmethod
    def _find_hit(finding: Finding, hits: list[dict]) -> dict | None:
        location = dict(finding.location or {})
        rule_id = str(location.get("rule_id") or "")
        sink = str(location.get("sink_fingerprint") or "")
        try:
            occurrence = int(location.get("occurrence", 0) or 0)
        except (TypeError, ValueError):
            occurrence = 0
        for hit in hits:
            if (
                hit.get("rule_id") == rule_id
                and hit.get("sink_fingerprint") == sink
                and int(hit.get("occurrence", 0) or 0) == occurrence
            ):
                return hit
        return None

    def _regression_test(self, *, remediation_id: str, finding: Finding, rel_path: str, sink: str,
                         rule_id: str, fixed_norm: str, new_text: str,
                         behavior_spec: dict | None = None) -> str:
        sink = _normalize_line(sink)
        lines = [
            '"""Generated regression test derived from AEGIS finding evidence."""',
            "import importlib.util",
            "import os",
            "import re",
            "import unittest",
            "from pathlib import Path",
            "",
            "ROOT = Path(__file__).resolve().parent.parent",
            f"SOURCE = ROOT / {rel_path!r}",
            "",
            "",
            "class AegisRegressionTest(unittest.TestCase):",
            "    def test_fix_is_present(self) -> None:",
            '        text = SOURCE.read_text(encoding="utf-8")',
            '        normalized = [re.sub(r"\\s+", " ", line.strip()).lower() for line in text.splitlines()]',
            f"        self.assertNotIn({sink!r}, normalized)",
            f"        self.assertIn({fixed_norm!r}, normalized)",
        ]
        if rule_id == "AEGIS-SECRET-001":
            env_name = re.sub(r"[^A-Za-z0-9]+", "_", sink.split("=", 1)[0]).strip("_").upper()
            lines.append(f'        self.assertIn("AEGIS_SECRET_{env_name}", text)')
        elif rule_id == "AEGIS-XSS-001" and "html.escape" in new_text:
            lines.append('        self.assertIn("html.escape", text)')
        if behavior_spec is not None:
            lines += [
                "",
                "    def _load_target(self):",
                "        spec = importlib.util.spec_from_file_location('aegis_target_under_test', SOURCE)",
                "        module = importlib.util.module_from_spec(spec)",
                "        spec.loader.exec_module(module)",
                "        return module",
                "",
                "    def test_behavioral_fix(self) -> None:",
            ]
            kind = behavior_spec.get("kind")
            if kind == "xss":
                func = behavior_spec["func"]
                lines += [
                    "        module = self._load_target()",
                    '        payload = "<script>alert(1)</script>"',
                    f"        result = getattr(module, {func!r})(payload)",
                    "        self.assertIsInstance(result, str)",
                    "        self.assertNotIn(payload, result)",
                    '        self.assertIn("&lt;script&gt;", result)',
                ]
            elif kind == "secret":
                var = behavior_spec["var"]
                env = behavior_spec["env"]
                lines += [
                    f"        env_name = {env!r}",
                    f"        var_name = {var!r}",
                    '        sentinel = "aegis-env-test-value"',
                    "        prior = os.environ.get(env_name)",
                    "        os.environ[env_name] = sentinel",
                    "        try:",
                    "            module = self._load_target()",
                    "            self.assertEqual(getattr(module, var_name, None), sentinel)",
                    "        finally:",
                    "            if prior is None:",
                    "                os.environ.pop(env_name, None)",
                    "            else:",
                    "                os.environ[env_name] = prior",
                ]
            elif kind == "debug":
                var = behavior_spec["var"]
                lines += [
                    "        module = self._load_target()",
                    f"        value = getattr(module, {var!r}, None)",
                    '        self.assertIn(value, (False, 0, "0"))',
                ]
            elif kind == "tls":
                func = behavior_spec["func"]
                lines += [
                    "        module = self._load_target()",
                    "        calls = {}",
                    "        class _FakeRequests:",
                    "            @staticmethod",
                    "            def get(*args, **kwargs):",
                    "                calls.update(kwargs)",
                    "                return kwargs",
                    "        module.requests = _FakeRequests()",
                    f"        getattr(module, {func!r})(\"http://example.invalid/\")",
                    '        self.assertIs(calls.get("verify"), True)',
                ]
        lines += [
            "",
            "",
            'if __name__ == "__main__":',
            "    unittest.main()",
            "",
        ]
        return "\n".join(lines)

    def _diff(self, rel_path: str, old_text: str, new_text: str, test_rel: str, test_text: str) -> str:
        old_lines = old_text.splitlines(keepends=True)
        new_lines = new_text.splitlines(keepends=True)
        parts = list(
            difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel_path}", tofile=f"b/{rel_path}")
        )
        parts += list(
            difflib.unified_diff([], test_text.splitlines(keepends=True), fromfile="/dev/null", tofile=f"b/{test_rel}")
        )
        return "".join(parts)

    @staticmethod
    def _diff_stats(diff_text: str) -> tuple[int, int, list[str]]:
        added = 0
        removed = 0
        added_lines: list[str] = []
        for line in diff_text.splitlines():
            if line.startswith("+++") or line.startswith("---"):
                continue
            if line.startswith("+"):
                added += 1
                added_lines.append(line)
            elif line.startswith("-"):
                removed += 1
        return added, removed, added_lines

    # -- generate ------------------------------------------------------------

    def generate(
        self,
        finding_id: str,
        *,
        source_root: str | Path,
        source_asset: str,
        actor: str = "agent:remediator",
    ) -> dict:
        finding = self.findings.get(finding_id)
        if finding.status != FindingStatus.VALIDATED.value:
            raise RemediationError("FINDING_NOT_VALIDATED", f"status is {finding.status}")

        location = dict(finding.location or {})
        rule_id = str(location.get("rule_id") or "")
        rel_path = str(location.get("file") or "")
        sink = str(location.get("sink_fingerprint") or "")
        root = Path(source_root).resolve()
        if not root.is_dir():
            raise RemediationError("SOURCE_ROOT_NOT_FOUND", str(root))
        if not rel_path or Path(rel_path).is_absolute() or ".." in Path(rel_path).parts or "\\" in rel_path:
            raise RemediationError("INVALID_SOURCE_PATH", rel_path)
        source_file = root / rel_path
        if source_file.is_symlink() or not source_file.is_file():
            raise RemediationError("SOURCE_FILE_NOT_FOUND", rel_path)
        if not source_file.resolve().is_relative_to(root):
            raise RemediationError("INVALID_SOURCE_PATH", rel_path)
        if Path(rel_path).suffix.lower() not in self.constraints.allowed_extensions:
            raise RemediationError("UNSUPPORTED_FILE_TYPE", rel_path)

        remediation_id = new_id("rem")
        now = self._now()
        original_bytes = source_file.read_bytes()
        base_sha = sha256_hex(original_bytes)
        digest_details: dict = {}
        record: dict = {
            "remediation_id": remediation_id,
            "finding_id": finding.finding_id,
            "engagement_id": finding.engagement_id,
            "tenant_id": finding.tenant_id,
            "rule_id": rule_id,
            "source_asset": source_asset,
            "source_file": rel_path,
            "source_root_digest": source_tree_digest(root, details=digest_details),
            "source_digest_accounting": digest_details,
            "base_sha256": base_sha,
            "status": "DRAFT",
            "reason": "",
            "root_cause": "",
            "assumptions": [],
            "behavior_changes": [],
            "tests_added": [],
            "residual_risk": "",
            "diff": "",
            "patch_sha256": "",
            "files_changed": [],
            "verification": {},
            "worktree_dir": "",
            "branch_name": f"aegis/fix-{finding.finding_id[-8:]}-{remediation_id[-8:]}",
            "evidence_refs": [],
            "created_by": actor,
            "created_at": now,
            "updated_at": now,
            "history": [{"from": "", "to": "DRAFT", "actor": actor, "at": now, "reason": "CREATED"}],
        }
        self._save(record)
        self._event(
            finding,
            "remediation.created",
            actor,
            {"remediation_id": remediation_id, "finding_id": finding.finding_id, "rule_id": rule_id},
        )

        original_text = original_bytes.decode("utf-8", errors="replace")
        old_hits = sandboxed_scan_text(original_text)
        hit = self._find_hit(finding, old_hits)
        if hit is None:
            return self._reject(record, finding, "FINDING_NOT_REPRODUCIBLE", actor=actor)
        if rule_id not in SUPPORTED_RULES:
            return self._reject(record, finding, "UNSUPPORTED_RULE", actor=actor)
        if digest_details.get("truncated"):
            # A digest of only part of the tree cannot prove the retest compares
            # the same inputs; reject instead of producing FIX_READY.
            return self._reject(
                record, finding, "SOURCE_TREE_TRUNCATED", actor=actor,
                verification={"source_digest_accounting": digest_details},
            )

        worktree = self._worktree_path(remediation_id)
        if worktree.exists():
            shutil.rmtree(worktree, ignore_errors=True)
        try:
            _copy_tree(root, worktree)
        except OSError as exc:
            return self._reject(record, finding, f"WORKTREE_COPY_FAILED:{type(exc).__name__}", actor=actor)
        record["worktree_dir"] = str(worktree)
        self._save(record)

        work_file = worktree / rel_path
        if not work_file.is_file():
            return self._reject(record, finding, "WORKTREE_COPY_FAILED", actor=actor)

        try:
            original_text.encode("utf-8")
        except UnicodeEncodeError:
            return self._reject(record, finding, "UNSUPPORTED_ENCODING", actor=actor)

        lines = original_text.splitlines()
        line_index = int(hit.get("line", 0) or 0) - 1
        if line_index < 0 or line_index >= len(lines):
            return self._reject(record, finding, "FINDING_NOT_REPRODUCIBLE", actor=actor)
        if self.gateway is not None:
            record["patch_specialist"] = self._review_specialist_proposal(
                finding, original_text, rel_path, remediation_id, worktree=worktree,
            )
            self._save(record)

        fix = _apply_fixer(rule_id, lines[line_index], sink, original_text, rel_path)
        if fix is None:
            return self._reject(record, finding, "UNSUPPORTED_RULE", actor=actor)

        new_lines = list(lines)
        new_lines[line_index] = fix.new_line
        for module in fix.imports:
            new_lines, _added = _ensure_import(new_lines, module)
        trailing_newline = original_text.endswith("\n")
        new_text = "\n".join(new_lines) + ("\n" if trailing_newline else "")

        old_keys = _hit_keys(old_hits)
        new_hits = sandboxed_scan_text(new_text)
        new_keys = _hit_keys(new_hits)
        finding_key = (rule_id, sink, int(location.get("occurrence", 0) or 0))
        original_sink_removed = finding_key not in new_keys
        new_rule_hits = sorted(new_keys - old_keys)

        fixed_norm = _normalize_line(fix.new_line)
        behavior_spec = _behavior_spec(rule_id, new_text, sink, fixed_norm)
        test_rel = f"tests/test_aegis_regression_{remediation_id}.py"
        test_text = self._regression_test(
            remediation_id=remediation_id,
            finding=finding,
            rel_path=rel_path,
            sink=sink,
            rule_id=rule_id,
            fixed_norm=fixed_norm,
            new_text=new_text,
            behavior_spec=behavior_spec,
        )
        test_path = worktree / test_rel
        test_path.parent.mkdir(parents=True, exist_ok=True)
        test_path.write_text(test_text, encoding="utf-8")

        raw_diff = self._diff(rel_path, original_text, new_text, test_rel, test_text)
        added_count, removed_count, added_lines = self._diff_stats(raw_diff)
        changed_files = [rel_path, test_rel]
        changed_lines = added_count + removed_count
        dep_violations = _added_line_violations(rel_path, added_lines, self.constraints.allow_new_dependencies)

        failures: list[str] = []
        if len(changed_files) > self.constraints.max_files:
            failures.append("TOO_MANY_FILES")
        if changed_lines > self.constraints.max_changed_lines:
            failures.append("TOO_MANY_CHANGED_LINES")
        if added_count > self.constraints.max_new_lines:
            failures.append("TOO_MANY_NEW_LINES")
        failures.extend(dep_violations)
        if not original_sink_removed:
            failures.append("ORIGINAL_SINK_REMAINS")
        if new_rule_hits:
            failures.append("NEW_RULE_HITS")
        if any(code.startswith("NEW_SECRET") for code in dep_violations):
            failures.append("NEW_SECRET")
        if original_text.encode("utf-8") == new_text.encode("utf-8"):
            failures.append("NO_CHANGE")

        verification: dict = {
            "changed_files": changed_files,
            "changed_lines": changed_lines,
            "added_lines": added_count,
            "removed_lines": removed_count,
            "no_new_dependencies": not any(c.startswith("NEW_DEPENDENCY") or c == "DEPENDENCY_MANIFEST_CHANGED" for c in dep_violations),
            "no_new_secrets": not any(c.startswith("NEW_SECRET") for c in dep_violations),
            "original_sink_removed": original_sink_removed,
            "no_new_rule_hits": not new_rule_hits,
            "new_rule_hits": [list(k) for k in new_rule_hits],
            "regression_test_failed_on_original": False,
            "regression_test_passed": False,
            "regression_test_behavioral": behavior_spec is not None,
            "regression_test_behavioral_kind": (
                behavior_spec.get("kind") if isinstance(behavior_spec, dict) else "source_assertion"
            ),
            "project_tests_ran": False,
            "tests_passed": None,
            "success": False,
            "failures": list(failures),
        }
        if failures:
            return self._reject(record, finding, failures[0], actor=actor, verification=verification)

        sandbox_env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "LANG": "C.UTF-8"}
        # Behavioral regression test: it must fail on the unpatched clean copy
        # for the same rule reason, then pass after the fix is applied.
        try:
            original_proc = self._sandbox(
                ["python3", test_rel],
                cwd=worktree,
                env=sandbox_env,
                timeout_seconds=60,
            )
        except RemediationError as exc:
            return self._reject(record, finding, exc.code, actor=actor, verification=verification)
        except Exception as exc:
            if getattr(exc, "code", "") == "SANDBOX_UNAVAILABLE":
                return self._reject(record, finding, "SANDBOX_UNAVAILABLE", actor=actor, verification=verification)
            return self._reject(record, finding, "SANDBOX_FAILED", actor=actor, verification=verification)
        original_failed = int(getattr(original_proc, "exit_code", 1)) != 0 and not bool(
            getattr(original_proc, "timed_out", False)
        )
        verification["regression_test_failed_on_original"] = original_failed
        if not original_failed:
            failures.append("REGRESSION_TEST_PASSED_ON_ORIGINAL")
            verification["failures"] = list(failures)
            return self._reject(
                record, finding, "REGRESSION_TEST_PASSED_ON_ORIGINAL", actor=actor, verification=verification
            )

        work_file.write_text(new_text, encoding="utf-8")

        # Run the generated regression test and any existing project tests in the sandbox.
        try:
            regression_proc = self._sandbox(
                ["python3", test_rel],
                cwd=worktree,
                env=sandbox_env,
                timeout_seconds=60,
            )
        except RemediationError as exc:
            return self._reject(record, finding, exc.code, actor=actor, verification=verification)
        except Exception as exc:
            if getattr(exc, "code", "") == "SANDBOX_UNAVAILABLE":
                return self._reject(record, finding, "SANDBOX_UNAVAILABLE", actor=actor, verification=verification)
            return self._reject(record, finding, "SANDBOX_FAILED", actor=actor, verification=verification)
        regression_ok = int(getattr(regression_proc, "exit_code", 1)) == 0 and not bool(getattr(regression_proc, "timed_out", False))
        verification["regression_test_passed"] = regression_ok
        if not regression_ok:
            failures.append("REGRESSION_TEST_FAILED")
            verification["failures"] = list(failures)
            return self._reject(record, finding, "REGRESSION_TEST_FAILED", actor=actor, verification=verification)

        existing_tests = [
            p.relative_to(worktree).as_posix()
            for p in sorted((worktree / "tests").glob("**/test_*.py"))
            if p.relative_to(worktree).as_posix() != test_rel
        ]
        tests_passed: bool | None = None
        if existing_tests:
            discover_cmd = ["python3", "-m", "unittest", "discover", "-s", "tests", "-t", "."]
            if not (worktree / "tests" / "__init__.py").is_file():
                discover_cmd = ["python3", "-m", "unittest", "discover", "-s", "tests"]
            try:
                project_proc = self._sandbox(
                    discover_cmd,
                    cwd=worktree,
                    env={**sandbox_env, "PYTHONPATH": str(worktree)},
                    timeout_seconds=120,
                )
            except RemediationError as exc:
                return self._reject(record, finding, exc.code, actor=actor, verification=verification)
            except Exception:
                return self._reject(record, finding, "SANDBOX_FAILED", actor=actor, verification=verification)
            tests_passed = int(getattr(project_proc, "exit_code", 1)) == 0 and not bool(getattr(project_proc, "timed_out", False))
            verification["project_tests_ran"] = True
            verification["tests_passed"] = tests_passed
            if not tests_passed:
                failures.append("PROJECT_TESTS_FAILED")
                verification["failures"] = list(failures)
                return self._reject(record, finding, "PROJECT_TESTS_FAILED", actor=actor, verification=verification)
        else:
            verification["project_tests_ran"] = False
            verification["tests_passed"] = None

        verification["success"] = True
        verification["failures"] = []

        redacted_diff, diff_changed = redact_text(raw_diff)
        patch_sha = "sha256:" + sha256_hex(redacted_diff)
        record.update(
            {
                "status": "VERIFIED",
                "reason": "",
                "root_cause": _ROOT_CAUSES.get(rule_id, ""),
                "assumptions": list(fix.assumptions),
                "behavior_changes": list(fix.behavior_changes),
                "tests_added": [test_rel],
                "residual_risk": fix.residual_risk,
                "diff": redacted_diff,
                "diff_redacted": bool(diff_changed),
                "patch_sha256": patch_sha,
                "files_changed": changed_files,
                "verification": verification,
                "tests_added_ran": True,
            }
        )
        record["history"].append(
            {"from": "DRAFT", "to": "VERIFIED", "actor": actor, "at": self._now(), "reason": "PATCH_VERIFIED"}
        )

        evidence_payload = {
            "remediation_id": remediation_id,
            "finding_id": finding.finding_id,
            "rule_id": rule_id,
            "source_file": rel_path,
            "diff": redacted_diff,
            "patch_sha256": patch_sha,
            "files_changed": changed_files,
            "verification": verification,
            "root_cause": record["root_cause"],
            "assumptions": record["assumptions"],
            "behavior_changes": record["behavior_changes"],
            "tests_added": record["tests_added"],
            "residual_risk": record["residual_risk"],
        }
        try:
            artifact = self.evidence_store.put(
                json.dumps(evidence_payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"),
                kind="remediation_patch",
                media_type="application/json",
                engagement_id=finding.engagement_id,
                actor=actor,
                tenant_id=finding.tenant_id,
                source={"action_id": f"remediation:{remediation_id}", "tool": "remediation", "remediation_id": remediation_id},
                redact=True,
            )
            save_artifact(self.store, artifact)
            record["evidence_refs"] = [artifact.evidence_id]
        except Exception:
            return self._reject(record, finding, "EVIDENCE_WRITE_FAILED", actor=actor, verification=verification, discard=False)

        self._save(record)
        self._event(
            finding,
            "remediation.verified",
            actor,
            {
                "remediation_id": remediation_id,
                "finding_id": finding.finding_id,
                "rule_id": rule_id,
                "patch_sha256": patch_sha,
                "files_changed": changed_files,
            },
        )

        try:
            transition_run = finding.discovered_run_id or finding.validated_run_id
            updated = self.findings.transition(
                finding.finding_id,
                FindingStatus.FIX_READY.value,
                actor=actor,
                reason="REMEDIATION_VERIFIED",
                run_id=transition_run,
            )
            record["finding_status"] = updated.status
        except FindingError as exc:
            record["finding_transition_error"] = exc.code
            self._save(record)
            raise RemediationError(exc.code, exc.message) from exc
        self._save(record)
        return record

    # -- publish -------------------------------------------------------------

    def _find_record(self, finding_id: str, remediation_id: str | None) -> dict:
        finding = self.findings.get(finding_id)
        records = self.store.list("remediations", engagement_id=finding.engagement_id)
        records = [r for r in records if r.get("tenant_id", finding.tenant_id) == finding.tenant_id]
        if remediation_id:
            for record in records:
                if record.get("remediation_id") == remediation_id:
                    return record
            raise RemediationError("REMEDIATION_NOT_FOUND", remediation_id)
        candidates = [r for r in records if r.get("finding_id") == finding_id and r.get("status") == "VERIFIED"]
        if not candidates:
            raise RemediationError("REMEDIATION_NOT_VERIFIED", finding_id)
        return candidates[-1]

    def publish(
        self,
        finding_id: str,
        *,
        remediation_id: str | None = None,
        repo: str | None = None,
        base_branch: str = "main",
        actor: str = "agent:remediator",
    ) -> dict:
        finding = self.findings.get(finding_id)
        record = self._find_record(finding_id, remediation_id)
        if record.get("status") != "VERIFIED":
            raise RemediationError("REMEDIATION_NOT_VERIFIED", str(record.get("status")))
        if self.forge is None:
            raise RemediationError("FORGE_NOT_CONFIGURED", "no forge adapter configured")
        worktree = Path(str(record.get("worktree_dir") or ""))
        if not worktree.is_dir():
            raise RemediationError("WORKTREE_NOT_FOUND", str(worktree))
        forge_repo = getattr(self.forge, "repo", None)
        if repo and forge_repo and repo != forge_repo:
            raise RemediationError("FORGE_REPO_MISMATCH", "forge is bound to a different repository")

        body_lines = [
            f"## AEGIS remediation {record['remediation_id']}",
            "",
            f"- Finding: `{finding_id}` ({record.get('rule_id', '')}, severity {finding.severity})",
            f"- Asset: `{record.get('source_asset', '')}` file `{record.get('source_file', '')}`",
            "- **Draft only.** A human owns review, merge, deployment and accepted risk.",
            "",
            "### Root cause",
            str(record.get("root_cause") or ""),
            "",
            "### Patch assumptions",
            *[f"- {item}" for item in record.get("assumptions", [])],
            "",
            "### Behavior changes",
            *[f"- {item}" for item in record.get("behavior_changes", [])],
            "",
            "### Tests added",
            *[f"- `{item}`" for item in record.get("tests_added", [])],
            "",
            "### Verification",
            f"- regression test passed: `{record.get('verification', {}).get('regression_test_passed')}`",
            f"- project tests ran: `{record.get('verification', {}).get('project_tests_ran')}`",
            f"- tests passed: `{record.get('verification', {}).get('tests_passed')}`",
            "",
            "### Residual risk",
            str(record.get("residual_risk") or ""),
            "",
            "### Evidence",
            *[f"- `{item}`" for item in record.get("evidence_refs", [])],
            "",
            f"Patch digest: `{record.get('patch_sha256', '')}`",
            "",
        ]
        body, _ = redact_text("\n".join(body_lines))
        title, _ = redact_text(f"AEGIS remediation: {record.get('rule_id', '')} in {record.get('source_file', '')}")
        try:
            pr = self.forge.create_draft_pr(
                remediation_id=record["remediation_id"],
                worktree_dir=worktree,
                files=list(record.get("files_changed") or []),
                branch_name=record.get("branch_name"),
                base_branch=base_branch,
                title=title,
                body=body,
            )
        except Exception as exc:
            record["publish_error"] = getattr(exc, "code", type(exc).__name__)
            self._save(record)
            raise
        if not isinstance(pr, dict) or pr.get("draft") is not True or pr.get("merged") not in (False, None):
            record["publish_error"] = "NOT_DRAFT"
            self._save(record)
            raise RemediationError("NOT_DRAFT", "forge did not return a draft pull request")
        record["pr"] = pr
        record["status"] = "PUBLISHED"
        record.setdefault("history", []).append(
            {"from": "VERIFIED", "to": "PUBLISHED", "actor": actor, "at": self._now(), "reason": "DRAFT_PR_CREATED"}
        )
        self._save(record)
        self._event(
            finding,
            "pr.draft_created",
            actor,
            {
                "remediation_id": record["remediation_id"],
                "finding_id": finding_id,
                "provider": pr.get("provider"),
                "branch": pr.get("branch"),
                "draft": True,
                "pr_number": pr.get("pr_number"),
                "pr_url": pr.get("pr_url"),
            },
        )
        return record


__all__ = [
    "PatchConstraints",
    "RemediationError",
    "RemediationWorker",
    "SUPPORTED_RULES",
    "source_tree_digest",
]
