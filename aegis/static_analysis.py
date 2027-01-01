"""AST-based static rules for AEGIS v2 (V2-11).

The regex rules in ``aegis.tools`` remain the default line-oriented scanner.
This module adds stdlib ``ast`` rules for Python sources.  It fails closed on
syntax errors (returns no AST hits) and uses distinct ``AEGIS-AST-*`` rule IDs
so existing rule counts and dedup keys do not change.

Rules:
- ``AEGIS-AST-EVAL-001``: ``eval``/``exec`` called with a non-literal argument.
- ``AEGIS-AST-DESER-001``: ``pickle.load(s)`` or ``yaml.load`` without a safe
  loader.
- ``AEGIS-AST-WEAK-HASH-001``: ``hashlib.md5``/``sha1`` without
  ``usedforsecurity=False``.
- ``AEGIS-AST-TLS-001``: unverified TLS context or ``CERT_NONE`` assignment.
"""
from __future__ import annotations

import ast
from typing import Any

from aegis.redaction import redact_text
from aegis.taint_analysis import scan_python_taint

AST_RULESET_VERSION = "1.1"
# V3-05: the code audit now also runs the bounded stdlib taint rules.  The
# published AST ruleset version stays 1.1 so existing consumers keep the same
# rule IDs; taint hits carry their own ``AEGIS-TAINT-*`` IDs and provenance.
CODE_AUDIT_ENGINES = ("aegis-ast-v1.1", "aegis-taint-v1.0")

# rule_id -> (title, severity, vulnerability_class, remediation)
AST_RULE_META: dict[str, tuple[str, str, str, str]] = {
    "AEGIS-AST-EVAL-001": (
        "Dynamic code execution of a non-literal expression (eval/exec)",
        "high",
        "code_injection",
        "Remove eval/exec on computed data. Use a literal parser or an allowlisted dispatch table.",
    ),
    "AEGIS-AST-DESER-001": (
        "Unsafe deserialization call (pickle or unsafe yaml.load)",
        "high",
        "insecure_deserialization",
        "Use JSON or yaml.safe_load, and never unpickle data from untrusted sources.",
    ),
    "AEGIS-AST-WEAK-HASH-001": (
        "Weak hash algorithm (MD5/SHA1) used without a non-security opt-out",
        "medium",
        "weak_cryptography",
        "Use SHA-256 or a stronger hash for security-sensitive values.",
    ),
    "AEGIS-AST-TLS-001": (
        "TLS certificate verification disabled by an unverified context",
        "medium",
        "transport_security",
        "Keep certificate verification and hostname checking enabled.",
    ),
}

_FUNC_NAMES = {
    ("eval",),
    ("exec",),
    ("pickle", "load"),
    ("pickle", "loads"),
    ("yaml", "load"),
    ("hashlib", "md5"),
    ("hashlib", "sha1"),
    ("ssl", "_create_unverified_context"),
}


def _dotted(node: ast.AST) -> tuple[str, ...] | None:
    """Return a dotted name tuple for Name/Attribute chains, or None."""
    parts: list[str] = []
    current: ast.AST | None = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return tuple(reversed(parts))
    return None


def _is_literal(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(value, ast.Constant) for value in node.values)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_is_literal(item) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (key is None or _is_literal(key)) and _is_literal(value)
            for key, value in zip(node.keys, node.values)
        )
    return False


def _yaml_loader_is_safe(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if keyword.arg == "Loader":
            name = _dotted(keyword.value)
            if name and name[-1] in ("SafeLoader", "CSafeLoader", "BaseLoader"):
                return True
    if len(call.args) >= 2:
        name = _dotted(call.args[1])
        if name and name[-1] in ("SafeLoader", "CSafeLoader", "BaseLoader"):
            return True
    return False


def _has_non_security_opt_out(call: ast.Call) -> bool:
    for keyword in call.keywords:
        if keyword.arg == "usedforsecurity" and isinstance(keyword.value, ast.Constant):
            if keyword.value.value is False:
                return True
    return False


def _hit(rule_id: str, line_no: int, lines: list[str], sink: str) -> dict[str, Any]:
    title, severity, vuln_class, remediation = AST_RULE_META[rule_id]
    line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
    snippet, _ = redact_text(line_text.strip())
    snippet = " ".join(snippet.split())[:240]
    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "vulnerability_class": vuln_class,
        "line": line_no,
        "snippet": snippet,
        "sink_fingerprint": sink[:80],
        "occurrence": 0,
        "description": (
            f"AST rule {rule_id} matched at line {line_no}: {title}. "
            "This is a static rule hit; it needs independent verification."
        ),
        "remediation": remediation,
        "proof_level": "OBSERVED",
    }


def _call_hit(node: ast.Call, lines: list[str]) -> tuple[str, str] | None:
    name = _dotted(node.func)
    if name is None or name not in _FUNC_NAMES:
        return None
    if name in (("eval",), ("exec",)):
        if node.args and _is_literal(node.args[0]):
            return None
        return "AEGIS-AST-EVAL-001", f"ast:{name[0]}"
    if name in (("pickle", "load"), ("pickle", "loads")):
        return "AEGIS-AST-DESER-001", f"ast:{name[0]}.{name[1]}"
    if name == ("yaml", "load"):
        if _yaml_loader_is_safe(node):
            return None
        return "AEGIS-AST-DESER-001", "ast:yaml.load"
    if name in (("hashlib", "md5"), ("hashlib", "sha1")):
        if _has_non_security_opt_out(node):
            return None
        return "AEGIS-AST-WEAK-HASH-001", f"ast:{name[0]}.{name[1]}"
    if name == ("ssl", "_create_unverified_context"):
        return "AEGIS-AST-TLS-001", "ast:ssl._create_unverified_context"
    return None


class _Visitor(ast.NodeVisitor):
    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.hits: list[dict[str, Any]] = []

    def visit_Call(self, node: ast.Call) -> None:
        result = _call_hit(node, self.lines)
        if result is not None:
            rule_id, sink = result
            self.hits.append(_hit(rule_id, int(getattr(node, "lineno", 0) or 0), self.lines, sink))
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if not isinstance(target, ast.Attribute):
                continue
            if target.attr == "verify_mode":
                value = node.value
                if isinstance(value, ast.Attribute) and value.attr == "CERT_NONE":
                    self.hits.append(
                        _hit("AEGIS-AST-TLS-001", int(getattr(node, "lineno", 0) or 0), self.lines, "ast:ssl.verify_mode_none")
                    )
            if target.attr == "check_hostname" and isinstance(node.value, ast.Constant) and node.value.value is False:
                self.hits.append(
                    _hit("AEGIS-AST-TLS-001", int(getattr(node, "lineno", 0) or 0), self.lines, "ast:ssl.check_hostname_false")
                )
        self.generic_visit(node)


def scan_python_ast(text: str) -> list[dict[str, Any]]:
    """Return Python code-audit hits (AST rules plus bounded taint rules).

    A syntax error fails closed for Python parsing (no AST/taint hits).
    Taint hits use ``AEGIS-TAINT-*`` rule IDs and carry their own ruleset
    provenance; they are still ``OBSERVED`` static observations only.
    """
    hits = [hit for hit in _scan_ast_only(text)]
    if isinstance(text, str) and text.strip():
        hits.extend(scan_python_taint(text))
    hits.sort(key=lambda item: int(item.get("line", 0) or 0))
    return hits


def _scan_ast_only(text: str) -> list[dict[str, Any]]:
    if not isinstance(text, str) or not text.strip():
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return []
    lines = text.splitlines()
    visitor = _Visitor(lines)
    try:
        visitor.visit(tree)
    except (RecursionError, ValueError):
        return []
    return visitor.hits


__all__ = [
    "AST_RULE_META",
    "AST_RULESET_VERSION",
    "CODE_AUDIT_ENGINES",
    "scan_python_ast",
]
