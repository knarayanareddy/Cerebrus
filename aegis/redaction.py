"""Secret redaction and UTF-8 safe truncation for untrusted or sensitive text.

Redaction runs before text is stored as redacted evidence, in findings,
observations, or reports.  Raw evidence is kept separately by EvidenceStore.
"""
from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_ASSIGN_KEYS = (
    r"password|passwd|secret|token|api_key|apikey|access_token|refresh_token"
    r"|client_secret|private_key"
)
_SENSITIVE_QUOTED_KEYS = (
    _SENSITIVE_ASSIGN_KEYS + r"|authorization|set-cookie|cookie"
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "authorization",
        "set-cookie",
        "cookie",
    }
)

# --- pattern helpers -------------------------------------------------------

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_COOKIE_HEADER_RE = re.compile(
    r"(?im)^([ \t]*(set-cookie|cookie)[ \t]*:[ \t]*)([^\r\n]+)$"
)


def _redact_cookie_header(match: re.Match) -> str:
    prefix, header_name, value = match.group(1), match.group(2).lower(), match.group(3)
    parts = [p.strip() for p in value.split(";")]
    out: list[str] = []
    for index, part in enumerate(parts):
        if not part:
            continue
        if "=" in part:
            name, _, _val = part.partition("=")
            if index == 0 or header_name == "cookie":
                out.append(f"{name.strip()}={REDACTED}")
            else:
                out.append(part)
        else:
            out.append(part)
    return prefix + "; ".join(out)


_URL_CRED_RE = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s:@\"'<>]+):([^/\s@\"'<>]+)@"
)

_AUTH_RE = re.compile(
    r"(?i)\b(authorization\s*[:=]\s*[\"']?(?:bearer|basic)\s+)([A-Za-z0-9._~+/=\-]{4,})"
)

_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=\-]{8,})")

_JSON_ASSIGN_RE = re.compile(
    r'(?i)("(?:' + _SENSITIVE_QUOTED_KEYS + r')"\s*:\s*")(?:[^"\\]|\\.)*(")'
)

_ESCAPED_JSON_ASSIGN_RE = re.compile(
    r'(?i)(\\"(?:' + _SENSITIVE_QUOTED_KEYS + r')\\"\s*:\s*\\")(?:[^"\\]|\\.)*?(\\")'
)

_ASSIGN_RE = re.compile(
    r"(?i)\b(" + _SENSITIVE_ASSIGN_KEYS + r")(\s*[:=]\s*)([\"']?)(?!\[REDACTED\])([^\s\"',;&}\]]+)"
)

_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")
_GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\b")


def _sub(pattern: re.Pattern, replacement: str, text: str) -> str:
    return pattern.sub(replacement, text)


def redact_text(text: str) -> tuple[str, bool]:
    """Redact known secret shapes in ``text``. Returns ``(redacted, changed)``."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    result = text
    result = _sub(_PRIVATE_KEY_RE, "[REDACTED PRIVATE KEY]", result)
    result = _COOKIE_HEADER_RE.sub(_redact_cookie_header, result)
    result = _URL_CRED_RE.sub(r"\1[REDACTED]@", result)
    result = _AUTH_RE.sub(r"\1[REDACTED]", result)
    result = _sub(_JSON_ASSIGN_RE, r'\1[REDACTED]\2', result)
    result = _sub(_ESCAPED_JSON_ASSIGN_RE, r"\1[REDACTED]\2", result)
    result = _sub(_BEARER_RE, r"\1[REDACTED]", result)
    result = _sub(_ASSIGN_RE, r"\1\2\3[REDACTED]", result)
    result = _sub(_AWS_KEY_RE, "[REDACTED_AWS_KEY]", result)
    result = _sub(_GITHUB_TOKEN_RE, "[REDACTED_GITHUB_TOKEN]", result)
    result = _sub(_SLACK_TOKEN_RE, "[REDACTED_SLACK_TOKEN]", result)
    result = _sub(_JWT_RE, "[REDACTED_JWT]", result)
    result = _sub(_GOOGLE_KEY_RE, "[REDACTED_API_KEY]", result)
    result = _sub(_OPENAI_KEY_RE, "[REDACTED_API_KEY]", result)
    return result, result != text


def truncate_text(text: str, max_bytes: int) -> str:
    """Truncate UTF-8 text to at most ``max_bytes`` bytes, adding a marker."""
    if max_bytes <= 0:
        return ""
    data = text.encode("utf-8")
    if len(data) <= max_bytes:
        return text
    marker = "\n[truncated]"
    marker_bytes = marker.encode("utf-8")
    if max_bytes <= len(marker_bytes):
        return marker_bytes[:max_bytes].decode("utf-8", errors="ignore")
    cut = data[: max_bytes - len(marker_bytes)]
    while cut:
        try:
            prefix = cut.decode("utf-8")
            break
        except UnicodeDecodeError:
            cut = cut[:-1]
    else:
        prefix = ""
    return prefix + marker


def _redact_struct(obj: Any) -> tuple[Any, bool]:
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, dict):
        changed = False
        out: dict = {}
        for key, value in obj.items():
            if (
                isinstance(key, str)
                and key.lower() in _SENSITIVE_KEY_NAMES
                and isinstance(value, (str, int, float))
                and not isinstance(value, bool)
                and str(value) not in ("", REDACTED)
            ):
                out[key] = REDACTED
                changed = True
                continue
            new_value, child_changed = _redact_struct(value)
            out[key] = new_value
            changed = changed or child_changed
        return out, changed
    if isinstance(obj, (list, tuple)):
        changed = False
        items = []
        for item in obj:
            new_item, child_changed = _redact_struct(item)
            items.append(new_item)
            changed = changed or child_changed
        return items, changed
    return obj, False


def redact_structure(obj: Any) -> Any:
    """Return a copy of ``obj`` with sensitive strings/keys redacted."""
    return _redact_struct(obj)[0]


def redact_structure_with_flag(obj: Any) -> tuple[Any, bool]:
    """Like ``redact_structure`` but also returns whether anything changed."""
    return _redact_struct(obj)
