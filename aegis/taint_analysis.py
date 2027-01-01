"""Bounded intra-procedural Python taint analysis for AEGIS V3-05.

This is a stdlib-only, deterministic taint-style rule set that runs next to the
Python AST rules.  It tracks taint from request-like sources and function
parameters to five sink families and emits ``OBSERVED`` findings only; every
hit still needs independent verification through the normal evidence path.

Bounded model (documented limits):

- Intra-procedural: every function parameter is treated as untrusted input.
  Cross-function call graphs are not followed.
- Known sanitizers (``html.escape``, ``shlex.quote``, ``int``, ``os.path.basename``"
  etc.) clear taint.
- The pinned external Semgrep binary and the rule pack under
  ``deploy/docker/tools/semgrep-rules/taint-rules.yml`` are NOT executed in this
  VM.  Semgrep JSON output is handled by ``aegis.tool_parsers``; this module is
  the stdlib fallback used by the default R0/R1 code audit.
"""
from __future__ import annotations

import ast
from typing import Any

from aegis.redaction import redact_text

TAINT_RULESET_VERSION = "1.0"
TAINT_ENGINE_PROVENANCE = {
    "engine": "python-ast-taint",
    "ruleset": "aegis-taint-v1",
    "version": TAINT_RULESET_VERSION,
    "external_semgrep": "not-run",
}

TAINT_RULE_META: dict[str, tuple[str, str, str, str]] = {
    "AEGIS-TAINT-SQL-001": (
        "Untrusted data reaches a SQL execution sink",
        "high",
        "sql_injection",
        "Use parameterized queries and pass values as bound parameters, never string formatting.",
    ),
    "AEGIS-TAINT-CMD-001": (
        "Untrusted data reaches a shell command sink",
        "high",
        "command_injection",
        "Use an argument list with shell=False and an allowlist; never concatenate request data into a shell string.",
    ),
    "AEGIS-TAINT-PATH-001": (
        "Untrusted data reaches a filesystem path sink",
        "medium",
        "path_traversal",
        "Resolve paths under a fixed base directory with os.path.basename/realpath checks.",
    ),
    "AEGIS-TAINT-XSS-001": (
        "Untrusted data reaches an unescaped HTML rendering sink",
        "high",
        "cross_site_scripting",
        "Escape untrusted values with an autoescaping template engine (html.escape for this lab pattern).",
    ),
    "AEGIS-TAINT-SSRF-001": (
        "Untrusted data reaches an outbound HTTP request URL",
        "medium",
        "server_side_request_forgery",
        "Validate the destination against an allowlist before making the request.",
    ),
}

_REQUEST_ATTRS = {
    "args", "form", "json", "data", "values", "get_json", "query_params",
    "params", "headers", "cookies", "body", "path", "query_string", "GET", "POST",
}
_SOURCE_ROOT_HINTS = ("request", "req", "http_request", "event", "input_data")

_SANITIZERS = {
    ("html", "escape"), ("markupsafe", "escape"), ("werkzeug", "utils", "secure_filename"),
    ("shlex", "quote"), ("os", "path", "basename"),
    ("int",), ("float",), ("bool",), ("len",), ("hashlib", "sha256"),
}

_PASSTHROUGH_ATTRS = {
    "strip", "lstrip", "rstrip", "lower", "upper", "replace", "format", "join",
    "encode", "decode", "split", "splitlines", "get", "getlist", "getvalue",
    "decode", "read", "copy", "__str__", "title", "capitalize", "removesuffix",
    "removeprefix", "partition", "rpartition", "rsplit",
}

_SQL_ATTRS = {"execute", "executemany", "executescript", "raw"}
_SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}
_HTTP_ATTRS = {"get", "post", "put", "patch", "delete", "head", "request"}


def _dotted(node: ast.AST) -> tuple[str, ...] | None:
    parts: list[str] = []
    current: ast.AST | None = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return tuple(reversed(parts))
    return None


def _root_name(node: ast.AST) -> str:
    root = node
    while isinstance(root, (ast.Attribute, ast.Subscript, ast.Call)):
        if isinstance(root, ast.Call):
            root = root.func
        elif isinstance(root, ast.Subscript):
            root = root.value
        else:
            root = root.value
    return root.id.lower() if isinstance(root, ast.Name) else ""


def _is_source_chain(node: ast.AST) -> bool:
    """True when the node reads request-like input (request.args.get, form[...])."""
    current: ast.AST | None = node
    saw_request_attr = False
    while isinstance(current, (ast.Attribute, ast.Subscript, ast.Call)):
        if isinstance(current, ast.Call):
            func = current.func
            if isinstance(func, ast.Attribute) and func.attr in _PASSTHROUGH_ATTRS:
                if _is_source_chain(func.value):
                    return True
                root_name = _root_name(func.value)
                if func.attr in ("get", "getlist", "getvalue") and any(
                    hint in root_name for hint in _SOURCE_ROOT_HINTS
                ):
                    return True
                current = func.value
                continue
            current = func
            continue
        if isinstance(current, ast.Subscript):
            if _is_source_chain(current.value):
                return True
            current = current.value
            continue
        attr = current.attr
        if attr in _REQUEST_ATTRS:
            saw_request_attr = True
        root = current
        while isinstance(root, ast.Attribute):
            root = root.value
        root_name = root.id.lower() if isinstance(root, ast.Name) else ""
        if attr in _REQUEST_ATTRS and any(hint in root_name for hint in _SOURCE_ROOT_HINTS):
            return True
        if saw_request_attr and any(hint in root_name for hint in _SOURCE_ROOT_HINTS):
            return True
        current = current.value
    return False


class _TaintVisitor(ast.NodeVisitor):
    def __init__(self, lines: list[str]) -> None:
        self.lines = lines
        self.hits: list[dict[str, Any]] = []
        self._scopes: list[set[str]] = [set()]
        self._seen: set[tuple[str, int, str]] = set()

    # -- taint state ---------------------------------------------------------

    def _tainted(self) -> set[str]:
        return self._scopes[-1]

    def _all_tainted(self) -> set[str]:
        merged: set[str] = set()
        for scope in self._scopes:
            merged |= scope
        return merged

    def is_tainted(self, node: ast.AST | None) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return node.id in self._all_tainted()
        if isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(self.is_tainted(value) for value in node.values)
        if isinstance(node, ast.FormattedValue):
            return self.is_tainted(node.value)
        if isinstance(node, ast.BinOp):
            return self.is_tainted(node.left) or self.is_tainted(node.right)
        if isinstance(node, ast.BoolOp):
            return any(self.is_tainted(value) for value in node.values)
        if isinstance(node, ast.IfExp):
            return self.is_tainted(node.body) or self.is_tainted(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return any(self.is_tainted(item) for item in node.elts)
        if isinstance(node, ast.Dict):
            return any(self.is_tainted(value) for value in node.values)
        if isinstance(node, (ast.Subscript, ast.Attribute)):
            if _is_source_chain(node):
                return True
            return self.is_tainted(node.value)
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name in _SANITIZERS or (name and name[-1] in ("escape", "quote", "secure_filename")):
                return False
            if name == ("input",):
                return True
            if _is_source_chain(node):
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in _PASSTHROUGH_ATTRS:
                return self.is_tainted(node.func.value) or any(
                    self.is_tainted(arg) for arg in node.args
                ) or any(self.is_tainted(kw.value) for kw in node.keywords)
            if any(self.is_tainted(arg) for arg in node.args):
                return True
            if any(self.is_tainted(kw.value) for kw in node.keywords):
                return True
            return False
        if isinstance(node, ast.Await):
            return self.is_tainted(node.value)
        return False

    def _mark_target(self, target: ast.AST, tainted: bool) -> None:
        if isinstance(target, ast.Name):
            if tainted:
                self._tainted().add(target.id)
            else:
                self._tainted().discard(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._mark_target(element, tainted)

    # -- findings ------------------------------------------------------------

    def _add(self, rule_id: str, node: ast.AST, sink: str) -> None:
        line_no = int(getattr(node, "lineno", 0) or 0)
        key = (rule_id, line_no, sink)
        if key in self._seen:
            return
        self._seen.add(key)
        title, severity, vuln_class, remediation = TAINT_RULE_META[rule_id]
        line_text = self.lines[line_no - 1] if 0 < line_no <= len(self.lines) else ""
        snippet, _ = redact_text(line_text.strip())
        snippet = " ".join(snippet.split())[:240]
        self.hits.append(
            {
                "rule_id": rule_id,
                "title": title,
                "severity": severity,
                "vulnerability_class": vuln_class,
                "line": line_no,
                "snippet": snippet,
                "sink_fingerprint": f"taint:{sink}"[:80],
                "occurrence": 0,
                "description": (
                    f"Taint rule {rule_id} matched at line {line_no}: {title}. "
                    "This is a bounded static taint observation (parameters treated as untrusted); "
                    "it needs independent verification."
                ),
                "remediation": remediation,
                "proof_level": "OBSERVED",
                "ruleset_provenance": dict(TAINT_ENGINE_PROVENANCE),
            }
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        params = {
            arg.arg
            for arg in list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            if arg.arg not in ("self", "cls")
        }
        if node.args.vararg is not None:
            params.add(node.args.vararg.arg)
        if node.args.kwarg is not None:
            params.add(node.args.kwarg.arg)
        self._scopes.append(params)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Assign(self, node: ast.Assign) -> None:
        tainted = self.is_tainted(node.value)
        for target in node.targets:
            self._mark_target(target, tainted)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._mark_target(node.target, self.is_tainted(node.value))
        self.generic_visit(node)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self._mark_target(node.target, self.is_tainted(node.value))
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> None:
        tainted = self.is_tainted(node.iter)
        self._mark_target(node.target, tainted)
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            if item.optional_vars is not None:
                self._mark_target(item.optional_vars, self.is_tainted(item.context_expr))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _dotted(node.func)
        # SQL sinks
        if isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_ATTRS:
            if node.args and self.is_tainted(node.args[0]):
                self._add("AEGIS-TAINT-SQL-001", node, f"{node.func.attr}(tainted)")
        # Command sinks
        if name and len(name) >= 2 and name[-2] == "subprocess" and name[-1] in _SUBPROCESS_FUNCS:
            shell = any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell and node.args and self.is_tainted(node.args[0]):
                self._add("AEGIS-TAINT-CMD-001", node, f"subprocess.{name[-1]}(shell=True)")
        if name in (("os", "system"), ("os", "popen")) and node.args and self.is_tainted(node.args[0]):
            self._add("AEGIS-TAINT-CMD-001", node, f"{name[0]}.{name[1]}(tainted)")
        # Filesystem path sinks
        if name in (("open",), ("io", "open"), ("pathlib", "Path")):
            if node.args and self.is_tainted(node.args[0]):
                self._add("AEGIS-TAINT-PATH-001", node, f"{'.'.join(name)}(tainted)")
        # XSS rendering sinks: any tainted template argument after the template itself
        if name and name[-1] in ("render_template_string", "render_template") and (
            any(self.is_tainted(arg) for arg in node.args[1:])
            or any(self.is_tainted(kw.value) for kw in node.keywords)
        ):
            self._add("AEGIS-TAINT-XSS-001", node, f"{name[-1]}(tainted)")
        # Outbound HTTP sinks
        if name and len(name) >= 2 and name[-2] in ("requests", "httpx", "session") and name[-1] in _HTTP_ATTRS:
            if node.args and self.is_tainted(node.args[0]):
                self._add("AEGIS-TAINT-SSRF-001", node, f"{name[-1]}(tainted-url)")
        if name == ("urllib", "request", "urlopen") or name in (("urllib2", "urlopen"),):
            if node.args and self.is_tainted(node.args[0]):
                self._add("AEGIS-TAINT-SSRF-001", node, "urlopen(tainted-url)")
        self.generic_visit(node)


def scan_python_taint(text: str) -> list[dict[str, Any]]:
    """Return bounded taint findings for Python source; syntax errors fail closed."""
    if not isinstance(text, str) or not text.strip():
        return []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, TypeError, MemoryError, RecursionError):
        return []
    lines = text.splitlines()
    visitor = _TaintVisitor(lines)
    try:
        visitor.visit(tree)
    except (RecursionError, ValueError):
        return []
    return visitor.hits


__all__ = [
    "TAINT_ENGINE_PROVENANCE",
    "TAINT_RULE_META",
    "TAINT_RULESET_VERSION",
    "scan_python_taint",
]
