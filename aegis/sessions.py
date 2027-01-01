"""Terminal, Python and browser sessions executed inside the OS sandbox.

Session records are stored in the ``sessions`` collection when a store is
available.  Output is redacted before it is stored or returned, capped, and
recorded as a session_output evidence artifact.  Terminal and Python sessions
never run on the host: they use :func:`aegis.sandbox.run_sandboxed` and fail
closed with ``SANDBOX_UNAVAILABLE`` when isolation is not available.

V3-04/V3-06 additions (honest caps):
- Persistent shell sessions (:meth:`SessionManager.persistent_terminal`)
  preserve shell state (working directory relative to ``/work`` and an
  allowlisted set of environment variables) across turns and reconnects, with
  prompt-marker detection and cancellation.  Each command still runs in a new
  one-shot OS sandbox namespace, so long-lived OS processes, PTY file
  descriptors, and files written inside one command do NOT survive to the next
  command.  A true tmux/PTY daemon backend is not implemented; no host process
  is ever started outside the sandbox runner.
- Browser authenticated hand-off stores only cookie/header names and SHA-256
  digests plus a one-time hashed token; raw cookie values are never persisted
  and are not replayed automatically.  Operator takeover/hand-back records
  control state for the browser session and refuses agent browser actions while
  the state is OPERATOR; the console live-view UI is outside this module and was
  not verified here.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import shlex
from datetime import datetime, timedelta, timezone
from typing import Any

from aegis.models import new_id, utc_now
from aegis.redaction import redact_text, truncate_text
from aegis.sandbox import SandboxError, SandboxUnavailable, run_sandboxed
from aegis.scope import parse_url
from aegis.tools import ToolError

SESSION_OUTPUT_CAP = 65536
MAX_TERMINAL_COMMAND_BYTES = 4096
MAX_PYTHON_CODE_BYTES = 65536
MAX_BROWSER_SCREENSHOT_BYTES = 5 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 60
PERSISTENT_ENV_ALLOWLIST = frozenset({"PATH", "HOME", "LANG", "USER", "SHELL", "TERM"})
MAX_PERSISTENT_ENV_VARS = 16
PROMPT_MARKER = "__AEGIS_PROMPT__"
STATE_MARKER = "__AEGIS_STATE__:"
ENV_MARKER = "__AEGIS_ENV__:"
HANDOFF_TOKEN_TTL_SECONDS = 300
MAX_HANDOFF_ITEMS = 50

BROWSER_DRIVER_PROTOCOL = (
    "BROWSER_DRIVER must be an executable available inside the sandbox. It is "
    "called as '<driver> <text|screenshot> <url>' and must print one JSON "
    "object: {\"text\": str} and, for screenshots, {\"screenshot_base64\": str}."
)


def _cap_text(text: str, limit: int = SESSION_OUTPUT_CAP) -> str:
    redacted, _changed = redact_text(str(text))
    return truncate_text(redacted, limit)


def _host_display(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _origin_for(parsed: Any) -> str:
    default_port = 443 if parsed.scheme == "https" else 80
    port_part = "" if parsed.port == default_port else f":{parsed.port}"
    return f"{parsed.scheme}://{_host_display(parsed.host)}{port_part}"


def _redacted_url(parsed: Any) -> tuple[str, str]:
    """Redacted URL (no query values) plus the query SHA-256, or empty string."""
    safe = _origin_for(parsed) + (parsed.path or "/")
    query_sha = hashlib.sha256(parsed.query.encode("utf-8")).hexdigest() if parsed.query else ""
    return safe, query_sha


class SessionManager:
    """Run sandboxed session commands and persist redacted transcripts."""

    def __init__(self, store: Any = None, evidence_store: Any = None, sandbox_runner=None, browser_driver: str | None = None):
        self.store = store
        self.evidence_store = evidence_store
        self.sandbox_runner = sandbox_runner or run_sandboxed
        self.browser_driver = browser_driver
        self._memory: dict[str, dict] = {}

    # -- persistence ---------------------------------------------------------

    def _store_ok(self) -> bool:
        return self.store is not None and hasattr(self.store, "get") and hasattr(self.store, "put")

    def _get_doc(self, session_id: str) -> dict | None:
        if self._store_ok():
            doc = self.store.get("sessions", session_id)
            return doc if isinstance(doc, dict) else None
        return self._memory.get(session_id)

    def _put_doc(self, doc: dict) -> None:
        if self._store_ok():
            self.store.put(
                "sessions",
                doc["session_id"],
                doc,
                tenant_id=doc["tenant_id"],
                engagement_id=doc["engagement_id"],
            )
        else:
            self._memory[doc["session_id"]] = doc

    def _open_session(
        self,
        session_id: str | None,
        *,
        session_type: str,
        engagement_id: str,
        tenant_id: str,
        asset: str,
        actor: str,
        extra: dict | None = None,
    ) -> dict:
        now = utc_now()
        if session_id:
            doc = self._get_doc(session_id)
            if not isinstance(doc, dict):
                raise ToolError("SESSION_NOT_FOUND", str(session_id))
            if (
                doc.get("session_type") != session_type
                or doc.get("engagement_id") != engagement_id
                or doc.get("tenant_id") != tenant_id
            ):
                raise ToolError("SESSION_INVALID", "session belongs to another context")
            if doc.get("status") == "CANCELLED":
                raise ToolError("SESSION_CANCELLED", str(session_id))
            return doc
        doc = {
            "session_id": new_id("ses"),
            "session_type": session_type,
            "engagement_id": engagement_id,
            "tenant_id": tenant_id,
            "asset": asset,
            "status": "ACTIVE",
            "cursor": 0,
            "chunks": [],
            "created_by": actor,
            "created_at": now,
            "updated_at": now,
        }
        if extra:
            doc.update(extra)
        return doc

    def _record_evidence(self, payload: dict, *, engagement_id: str, tenant_id: str, actor: str, session_type: str, session_id: str) -> str | None:
        if self.evidence_store is None:
            return None
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        try:
            artifact = self.evidence_store.put(
                data,
                kind="session_output",
                media_type="application/json",
                engagement_id=engagement_id,
                tenant_id=tenant_id,
                actor=actor,
                source={"tool": f"{session_type}.session", "session_id": session_id, "action_id": ""},
                redact=True,
            )
        except Exception as exc:
            raise ToolError("EVIDENCE_WRITE_FAILED", type(exc).__name__) from exc
        if self._store_ok():
            self.store.put(
                "evidence",
                artifact.evidence_id,
                artifact.to_dict(),
                tenant_id=tenant_id,
                engagement_id=engagement_id,
            )
        return artifact.evidence_id

    # -- command sessions ----------------------------------------------------

    def _run_command(
        self,
        session_type: str,
        session_id: str | None,
        *,
        engagement_id: str,
        tenant_id: str,
        asset: str,
        source_root: str,
        argv: list[str],
        timeout_seconds: int | float,
        actor: str,
        network: str,
        input_summary: dict,
    ) -> dict:
        try:
            timeout = float(timeout_seconds)
        except (TypeError, ValueError) as exc:
            raise ToolError("MALFORMED_ACTION", "timeout_seconds must be a number") from exc
        if timeout < 1 or timeout > MAX_TIMEOUT_SECONDS:
            raise ToolError("MALFORMED_ACTION", f"timeout_seconds must be in 1..{MAX_TIMEOUT_SECONDS}")
        if network not in ("none", "loopback"):
            raise ToolError("MALFORMED_ACTION", "invalid network mode")
        if not source_root or not os.path.isdir(source_root):
            raise ToolError("ASSET_ROOT_UNKNOWN", str(asset))

        doc = self._open_session(
            session_id,
            session_type=session_type,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            asset=asset,
            actor=actor,
        )
        try:
            result = self.sandbox_runner(
                argv,
                cwd=source_root,
                timeout_seconds=timeout,
                network=network,
                writable=False,
                max_output_bytes=SESSION_OUTPUT_CAP,
                allow_insecure=False,
            )
        except SandboxUnavailable as exc:
            raise ToolError("SANDBOX_UNAVAILABLE", exc.message) from exc
        except SandboxError as exc:
            raise ToolError(exc.code, exc.message) from exc
        except ValueError as exc:
            raise ToolError("SANDBOX_ERROR", str(exc)[:200]) from exc

        seq = int(doc.get("cursor", 0))
        now = utc_now()
        stdout = _cap_text(result.stdout)
        stderr = _cap_text(result.stderr)
        chunk = {
            "seq": seq,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": int(result.exit_code),
            "timed_out": bool(result.timed_out),
            "truncated": bool(result.truncated),
            "at": now,
        }
        doc.setdefault("chunks", []).append(chunk)
        doc["cursor"] = seq + 1
        doc["updated_at"] = now
        self._put_doc(doc)

        evidence_id = self._record_evidence(
            {
                "session_id": doc["session_id"],
                "session_type": session_type,
                "asset": asset,
                "input": input_summary,
                "chunk": chunk,
                "backend": result.backend,
                "network": result.network,
                "cleanup": result.cleanup,
            },
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            actor=actor,
            session_type=session_type,
            session_id=doc["session_id"],
        )
        return {
            "session_id": doc["session_id"],
            "session_type": session_type,
            "asset": asset,
            "status": doc["status"],
            "cursor": doc["cursor"],
            "chunk": chunk,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": int(result.exit_code),
            "timed_out": bool(result.timed_out),
            "truncated": bool(result.truncated),
            "backend": result.backend,
            "network": result.network,
            "cleanup": result.cleanup,
            "evidence_id": evidence_id,
            "sessions": len(doc.get("chunks", [])),
        }

    def terminal(
        self,
        session_id: str | None = None,
        *,
        engagement_id: str,
        tenant_id: str = "default",
        asset: str,
        source_root: str,
        command: str,
        timeout_seconds: int = 30,
        actor: str = "agent:session",
        network: str = "none",
    ) -> dict:
        if not isinstance(command, str) or not command.strip():
            raise ToolError("MALFORMED_ACTION", "command must be a non-empty string")
        if len(command.encode("utf-8")) > MAX_TERMINAL_COMMAND_BYTES:
            raise ToolError("MALFORMED_ACTION", "command is too long")
        return self._run_command(
            "terminal",
            session_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            asset=asset,
            source_root=source_root,
            argv=["/bin/sh", "-c", command],
            timeout_seconds=timeout_seconds,
            actor=actor,
            network=network,
            input_summary={"command": command[:512]},
        )

    def python(
        self,
        session_id: str | None = None,
        *,
        engagement_id: str,
        tenant_id: str = "default",
        asset: str,
        source_root: str,
        code: str,
        timeout_seconds: int = 30,
        actor: str = "agent:session",
        network: str = "none",
    ) -> dict:
        if not isinstance(code, str) or not code.strip():
            raise ToolError("MALFORMED_ACTION", "code must be a non-empty string")
        if len(code.encode("utf-8")) > MAX_PYTHON_CODE_BYTES:
            raise ToolError("MALFORMED_ACTION", "code is too long")
        return self._run_command(
            "python",
            session_id,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            asset=asset,
            source_root=source_root,
            argv=["python3", "-I", "-S", "-B", "-c", code],
            timeout_seconds=timeout_seconds,
            actor=actor,
            network=network,
            input_summary={"code_bytes": len(code.encode("utf-8"))},
        )

    # -- persistent shell session (V3-06 session slice) ---------------------

    def persistent_terminal(
        self,
        session_id: str | None = None,
        *,
        engagement_id: str,
        tenant_id: str = "default",
        asset: str,
        source_root: str,
        command: str,
        timeout_seconds: int | float = 30,
        actor: str = "agent:session",
        network: str = "none",
    ) -> dict:
        """Run one command in a persistent sandboxed shell session.

        Persists the working directory relative to ``/work`` and allowlisted
        environment variables in the session record; output is redacted and
        capped.  State markers are accepted only after a per-run random footer
        delimiter so command output cannot spoof persisted state.  Each command
        still uses the one-shot OS sandbox runner.
        """
        if not isinstance(command, str) or not command.strip():
            raise ToolError("MALFORMED_ACTION", "command must be a non-empty string")
        if len(command.encode("utf-8")) > MAX_TERMINAL_COMMAND_BYTES:
            raise ToolError("MALFORMED_ACTION", "command is too long")
        try:
            timeout = float(timeout_seconds)
        except (TypeError, ValueError) as exc:
            raise ToolError("MALFORMED_ACTION", "timeout_seconds must be a number") from exc
        if timeout < 1 or timeout > MAX_TIMEOUT_SECONDS:
            raise ToolError("MALFORMED_ACTION", f"timeout_seconds must be in 1..{MAX_TIMEOUT_SECONDS}")
        if network not in ("none", "loopback"):
            raise ToolError("MALFORMED_ACTION", "invalid network mode")
        if not source_root or not os.path.isdir(source_root):
            raise ToolError("ASSET_ROOT_UNKNOWN", str(asset))
        doc = self._open_session(
            session_id,
            session_type="terminal_persistent",
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            asset=asset,
            actor=actor,
            extra={"cwd_rel": ".", "env": {}, "prompt_ready": False, "pty_backend": "sandbox-one-shot"},
        )
        stored_env = doc.get("env") if isinstance(doc.get("env"), dict) else {}
        cwd_rel = doc.get("cwd_rel") if isinstance(doc.get("cwd_rel"), str) else "."
        if not cwd_rel or cwd_rel.startswith("/") or ".." in cwd_rel.split("/"):
            cwd_rel = "."
        env_lines = []
        for key in sorted(PERSISTENT_ENV_ALLOWLIST):
            value = stored_env.get(key)
            if isinstance(value, str) and value:
                env_lines.append(f"export {key}={shlex.quote(value)}")
        footer_marker = f"__AEGIS_FOOTER_{secrets.token_hex(12)}__"
        script = (
            "cd /work 2>/dev/null || exit 97\n"
            f"cd {shlex.quote(cwd_rel)} 2>/dev/null || cd /work\n"
            + "\n".join(env_lines)
            + ("\n" if env_lines else "")
            + "set +e\n"
            + command
            + "\n__aegis_rc=$?\n"
            + f"printf '\\n{footer_marker}\\n'\n"
            + f"printf '{STATE_MARKER}%s\\n' \"$(pwd)\"\n"
            + "for __aegis_k in PATH HOME LANG USER SHELL TERM; do eval \"__aegis_val=\\${$__aegis_k}\"; "
            + f"if [ -n \"$__aegis_val\" ]; then printf '{ENV_MARKER}%s=%s\\n' \"$__aegis_k\" \"$__aegis_val\"; fi; done\n"
            + f"printf '{PROMPT_MARKER}\\n'\n"
            + "exit $__aegis_rc"
        )
        try:
            result = self.sandbox_runner(
                ["/bin/sh", "-c", script],
                cwd=source_root,
                timeout_seconds=timeout,
                network=network,
                writable=False,
                max_output_bytes=SESSION_OUTPUT_CAP,
                allow_insecure=False,
            )
        except SandboxUnavailable as exc:
            raise ToolError("SANDBOX_UNAVAILABLE", exc.message) from exc
        except SandboxError as exc:
            raise ToolError(exc.code, exc.message) from exc
        except ValueError as exc:
            raise ToolError("SANDBOX_ERROR", str(exc)[:200]) from exc

        raw_stdout = result.stdout or ""
        raw_lines = raw_stdout.splitlines()
        footer_idx = next((i for i, line in enumerate(raw_lines) if line == footer_marker), None)
        output_lines = raw_lines if footer_idx is None else raw_lines[:footer_idx]
        marker_lines = [] if footer_idx is None else raw_lines[footer_idx + 1:]
        new_cwd = cwd_rel
        new_env = dict(stored_env)
        prompt_ready = False
        kept_lines = [
            line for line in output_lines
            if not (line.startswith(STATE_MARKER) or line.startswith(ENV_MARKER)
                    or line.strip() == PROMPT_MARKER)
        ]
        for line in marker_lines:
            if line.startswith(STATE_MARKER):
                sandbox_pwd = line[len(STATE_MARKER):].strip()
                if sandbox_pwd == "/work":
                    new_cwd = "."
                elif sandbox_pwd.startswith("/work/"):
                    candidate = sandbox_pwd[len("/work/"):].strip("/")
                    if candidate and not candidate.startswith("/") and ".." not in candidate.split("/"):
                        new_cwd = candidate
                continue
            if line.startswith(ENV_MARKER):
                item = line[len(ENV_MARKER):]
                if "=" in item:
                    key, value = item.split("=", 1)
                    if key in PERSISTENT_ENV_ALLOWLIST and len(new_env) < MAX_PERSISTENT_ENV_VARS:
                        if value:
                            safe_value = _cap_text(value, 256)
                            if safe_value:
                                new_env[key] = safe_value
                        else:
                            new_env.pop(key, None)
                continue
            if line.strip() == PROMPT_MARKER:
                prompt_ready = True
                continue
        cleaned_stdout = "\n".join(kept_lines)
        if raw_stdout.endswith("\n") and cleaned_stdout:
            cleaned_stdout += "\n"
        stdout = _cap_text(cleaned_stdout)
        stderr = _cap_text(result.stderr)
        seq = int(doc.get("cursor", 0))
        now = utc_now()
        chunk = {
            "seq": seq,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": int(result.exit_code),
            "timed_out": bool(result.timed_out),
            "truncated": bool(result.truncated),
            "prompt_ready": prompt_ready,
            "cwd_rel": new_cwd,
            "at": now,
        }
        doc.setdefault("chunks", []).append(chunk)
        doc["cursor"] = seq + 1
        doc["cwd_rel"] = new_cwd
        doc["env"] = new_env
        doc["prompt_ready"] = prompt_ready
        doc["updated_at"] = now
        self._put_doc(doc)
        evidence_id = self._record_evidence(
            {
                "session_id": doc["session_id"],
                "session_type": "terminal_persistent",
                "asset": asset,
                "chunk": chunk,
                "backend": result.backend,
                "network": result.network,
                "cleanup": result.cleanup,
                "pty_backend": "sandbox-one-shot",
            },
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            actor=actor,
            session_type="terminal_persistent",
            session_id=doc["session_id"],
        )
        return {
            "session_id": doc["session_id"],
            "session_type": "terminal_persistent",
            "asset": asset,
            "status": doc["status"],
            "cursor": doc["cursor"],
            "chunk": chunk,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": int(result.exit_code),
            "timed_out": bool(result.timed_out),
            "truncated": bool(result.truncated),
            "prompt_ready": prompt_ready,
            "cwd_rel": new_cwd,
            "pty_backend": "sandbox-one-shot",
            "backend": result.backend,
            "network": result.network,
            "cleanup": result.cleanup,
            "evidence_id": evidence_id,
            "sessions": len(doc.get("chunks", [])),
        }

    # -- browser session -----------------------------------------------------

    def browser(
        self,
        session_id: str | None = None,
        *,
        engagement_id: str,
        tenant_id: str = "default",
        asset: str,
        source_root: str,
        url: str,
        action: str = "text",
        timeout_seconds: int = 30,
        actor: str = "agent:session",
        handoff_token: str | None = None,
    ) -> dict:
        if action not in ("text", "screenshot"):
            raise ToolError("MALFORMED_ACTION", "action must be 'text' or 'screenshot'")
        parsed = parse_url(url) if isinstance(url, str) else None
        if parsed is None:
            raise ToolError("MALFORMED_TARGET", "url must be http(s)")
        safe_url, query_sha = _redacted_url(parsed)
        if not source_root or not os.path.isdir(source_root):
            raise ToolError("ASSET_ROOT_UNKNOWN", str(asset))
        driver = self.browser_driver or os.environ.get("BROWSER_DRIVER", "").strip()
        if not driver:
            raise ToolError(
                "BROWSER_UNAVAILABLE",
                "no browser driver configured; set BROWSER_DRIVER. " + BROWSER_DRIVER_PROTOCOL,
            )
        """Run a sandboxed browser driver action.

        Operator takeover is enforced: while ``operator_control.state`` is
        ``OPERATOR``, agent browser actions are refused until ``handback()``.
        Hand-off tokens are single-use and required only when supplied.
        """
        doc = self._open_session(
            session_id,
            session_type="browser",
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            asset=asset,
            actor=actor,
        )
        control = doc.get("operator_control") if isinstance(doc.get("operator_control"), dict) else {}
        if control.get("state") == "OPERATOR":
            raise ToolError("BROWSER_OPERATOR_CONTROL", "operator has taken over this browser session")
        handoff_used = False
        if handoff_token is not None:
            if not isinstance(handoff_token, str) or not handoff_token.strip():
                raise ToolError("MALFORMED_ACTION", "handoff_token must be a non-empty string")
            handoff_used = self._consume_handoff_token(doc, handoff_token)
            if not handoff_used:
                raise ToolError("BROWSER_HANDOFF_INVALID", "handoff token is invalid, expired or already used")
            self._put_doc(doc)
        try:
            result = self.sandbox_runner(
                [driver, action, parsed.url],
                cwd=source_root,
                timeout_seconds=float(timeout_seconds),
                network="loopback",
                writable=False,
                max_output_bytes=SESSION_OUTPUT_CAP,
                allow_insecure=False,
            )
        except SandboxUnavailable as exc:
            raise ToolError("SANDBOX_UNAVAILABLE", exc.message) from exc
        except SandboxError as exc:
            raise ToolError(exc.code, exc.message) from exc
        except ValueError as exc:
            raise ToolError("SANDBOX_ERROR", str(exc)[:200]) from exc
        if result.timed_out:
            raise ToolError("BROWSER_TIMEOUT", "browser driver timed out")
        try:
            parsed_output = json.loads(result.stdout)
        except (TypeError, ValueError) as exc:
            raise ToolError("BROWSER_ERROR", "driver output was not JSON") from exc
        if not isinstance(parsed_output, dict):
            raise ToolError("BROWSER_ERROR", "driver output must be a JSON object")
        if parsed_output.get("error") or result.exit_code != 0:
            code = str(parsed_output.get("error") or "BROWSER_ERROR")
            if not isinstance(code, str) or not code or not code.replace("_", "").isalnum():
                code = "BROWSER_ERROR"
            raise ToolError(code, str(parsed_output.get("detail") or "browser driver failed to run")[:300])
        text = _cap_text(parsed_output.get("text", ""))
        screenshot_evidence_id = None
        if action == "screenshot":
            encoded = parsed_output.get("screenshot_base64")
            if isinstance(encoded, str) and encoded:
                try:
                    raw = base64.b64decode(encoded, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ToolError("BROWSER_ERROR", "screenshot_base64 is not valid base64") from exc
                if len(raw) > MAX_BROWSER_SCREENSHOT_BYTES:
                    raise ToolError("BROWSER_ERROR", "screenshot is too large")
                if self.evidence_store is not None:
                    artifact = self.evidence_store.put(
                        raw,
                        kind="browser_screenshot",
                        media_type="image/png",
                        engagement_id=engagement_id,
                        tenant_id=tenant_id,
                        actor=actor,
                        source={"tool": "browser.session", "session_id": doc["session_id"], "action_id": ""},
                        redact=False,
                    )
                    if self._store_ok():
                        self.store.put(
                            "evidence",
                            artifact.evidence_id,
                            artifact.to_dict(),
                            tenant_id=tenant_id,
                            engagement_id=engagement_id,
                        )
                    screenshot_evidence_id = artifact.evidence_id
        seq = int(doc.get("cursor", 0))
        now = utc_now()
        chunk = {
            "seq": seq,
            "stdout": text,
            "stderr": _cap_text(result.stderr),
            "exit_code": int(result.exit_code),
            "timed_out": False,
            "truncated": bool(result.truncated),
            "at": now,
        }
        doc.setdefault("chunks", []).append(chunk)
        doc["cursor"] = seq + 1
        doc["updated_at"] = now
        doc["last_url"] = safe_url
        doc["last_url_query_sha256"] = query_sha
        self._put_doc(doc)
        evidence_id = self._record_evidence(
            {
                "session_id": doc["session_id"],
                "session_type": "browser",
                "asset": asset,
                "url": safe_url,
                "query_sha256": query_sha,
                "action": action,
                "text": text,
                "screenshot_evidence_id": screenshot_evidence_id,
                "backend": result.backend,
                "network": result.network,
                "cleanup": result.cleanup,
            },
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            actor=actor,
            session_type="browser",
            session_id=doc["session_id"],
        )
        if self._store_ok():
            try:
                event_id = new_id("bev")
                self.store.put(
                    "browser_events",
                    event_id,
                    {
                        "event_id": event_id,
                        "tenant_id": tenant_id,
                        "engagement_id": engagement_id,
                        "session_id": doc["session_id"],
                        "action": action,
                        "url_sha256": hashlib.sha256(parsed.url.encode("utf-8")).hexdigest(),
                        "status": "completed",
                        "evidence_id": evidence_id,
                        "screenshot_evidence_id": screenshot_evidence_id,
                        "live_view": False,
                        "created_at": now,
                    },
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                )
            except Exception as exc:
                raise ToolError(
                    "AUDIT_WRITE_FAILED",
                    f"browser event audit write failed: {type(exc).__name__}",
                ) from exc
        return {
            "session_id": doc["session_id"],
            "session_type": "browser",
            "asset": asset,
            "url": safe_url,
            "query_sha256": query_sha,
            "action": action,
            "status": doc["status"],
            "cursor": doc["cursor"],
            "text": text,
            "screenshot_evidence_id": screenshot_evidence_id,
            "chunk": chunk,
            "backend": result.backend,
            "network": result.network,
            "cleanup": result.cleanup,
            "evidence_id": evidence_id,
        }

    # -- browser auth hand-off and operator takeover (V3-04) -----------------

    def _consume_handoff_token(self, doc: dict, token: str) -> bool:
        handoff = doc.get("auth_handoff")
        if not isinstance(handoff, dict) or handoff.get("used"):
            return False
        stored_sha = handoff.get("token_sha256")
        if not isinstance(stored_sha, str) or len(stored_sha) != 64:
            return False
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(digest, stored_sha):
            return False
        expires_at = handoff.get("expires_at")
        if isinstance(expires_at, str):
            try:
                expiry = datetime.fromisoformat(expires_at)
            except ValueError:
                return False
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) > expiry:
                return False
        handoff["used"] = True
        handoff["used_at"] = utc_now()
        doc["auth_handoff"] = handoff
        return True

    def handoff_auth(
        self,
        session_id: str,
        *,
        tenant_id: str,
        engagement_id: str,
        cookies: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        actor: str = "agent:session",
        ttl_seconds: int = HANDOFF_TOKEN_TTL_SECONDS,
    ) -> dict:
        """Create a one-time hand-off token for a browser session.

        Only names and SHA-256 digests of cookie/header values are stored; raw
        values are never persisted or returned.  The plaintext token is
        returned once and only its digest is kept in the session record.
        """
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not (1 <= ttl_seconds <= 3600):
            raise ToolError("MALFORMED_ACTION", "ttl_seconds must be in 1..3600")
        doc = self._get_doc(str(session_id))
        if not isinstance(doc, dict):
            raise ToolError("SESSION_NOT_FOUND", str(session_id))
        if doc.get("session_type") != "browser" or doc.get("tenant_id") != tenant_id or doc.get("engagement_id") != engagement_id:
            raise ToolError("SESSION_INVALID", "session belongs to another context")
        if doc.get("status") == "CANCELLED":
            raise ToolError("SESSION_CANCELLED", str(session_id))
        for label, mapping in (("cookies", cookies), ("headers", headers)):
            if mapping is None:
                continue
            if not isinstance(mapping, dict) or len(mapping) > MAX_HANDOFF_ITEMS:
                raise ToolError("MALFORMED_ACTION", f"{label} must be a dict of at most {MAX_HANDOFF_ITEMS} items")
            for key, value in mapping.items():
                if not isinstance(key, str) or not key.strip() or not isinstance(value, str):
                    raise ToolError("MALFORMED_ACTION", f"{label} keys and values must be strings")
        cookie_names = sorted(cookies or {})
        header_names = sorted(headers or {})
        digests: dict[str, str] = {}
        for key, value in (cookies or {}).items():
            digests["cookie:" + key] = hashlib.sha256(value.encode("utf-8")).hexdigest()
        for key, value in (headers or {}).items():
            digests["header:" + key] = hashlib.sha256(value.encode("utf-8")).hexdigest()
        token = new_id("hnd")
        now = datetime.now(timezone.utc)
        doc["auth_handoff"] = {
            "cookie_names": cookie_names,
            "header_names": header_names,
            "value_sha256": digests,
            "token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
            "created_at": now.isoformat(),
            "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
            "used": False,
            "created_by": actor,
        }
        doc["updated_at"] = utc_now()
        self._put_doc(doc)
        return {
            "session_id": doc["session_id"],
            "handoff_token": token,
            "cookie_names": cookie_names,
            "header_names": header_names,
            "expires_at": doc["auth_handoff"]["expires_at"],
            "raw_values_stored": False,
        }

    def takeover(self, session_id: str, *, operator: str, tenant_id: str, engagement_id: str) -> dict:
        """Record operator takeover; refuses agent browser actions while OPERATOR."""
        return self._set_operator_control(
            session_id, operator=operator, tenant_id=tenant_id, engagement_id=engagement_id, state="OPERATOR",
        )

    def handback(self, session_id: str, *, operator: str, tenant_id: str, engagement_id: str) -> dict:
        """Return browser session control to the agent and record the event."""
        return self._set_operator_control(
            session_id, operator=operator, tenant_id=tenant_id, engagement_id=engagement_id, state="AGENT",
        )

    def _set_operator_control(self, session_id: str, *, operator: str, tenant_id: str,
                              engagement_id: str, state: str) -> dict:
        if not isinstance(operator, str) or not operator.strip() or len(operator) > 128:
            raise ToolError("MALFORMED_ACTION", "operator must be a non-empty string")
        doc = self._get_doc(str(session_id))
        if not isinstance(doc, dict):
            raise ToolError("SESSION_NOT_FOUND", str(session_id))
        if doc.get("session_type") != "browser" or doc.get("tenant_id") != tenant_id or doc.get("engagement_id") != engagement_id:
            raise ToolError("SESSION_INVALID", "session belongs to another context")
        if doc.get("status") == "CANCELLED":
            raise ToolError("SESSION_CANCELLED", str(session_id))
        now = utc_now()
        if self._store_ok():
            try:
                event_id = new_id("bev")
                self.store.put(
                    "browser_events",
                    event_id,
                    {
                        "event_id": event_id,
                        "tenant_id": tenant_id,
                        "engagement_id": engagement_id,
                        "session_id": doc["session_id"],
                        "action": "takeover" if state == "OPERATOR" else "handback",
                        "status": state,
                        "live_view": state == "OPERATOR",
                        "actor": operator.strip(),
                        "created_at": now,
                    },
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                )
            except ToolError:
                raise
            except Exception as exc:
                raise ToolError("AUDIT_WRITE_FAILED", f"browser event audit write failed: {type(exc).__name__}") from exc
        doc["operator_control"] = {"state": state, "operator": operator.strip(), "changed_at": now}
        doc["updated_at"] = now
        self._put_doc(doc)
        return {
            "session_id": doc["session_id"],
            "control_state": state,
            "operator": operator.strip(),
            "changed_at": now,
        }

    def history(self, session_id: str, *, tenant_id: str, engagement_id: str) -> dict:
        """Return a persisted session transcript scoped to tenant and engagement."""
        doc = self._get_doc(str(session_id))
        if not isinstance(doc, dict):
            raise ToolError("SESSION_NOT_FOUND", str(session_id))
        if doc.get("tenant_id") != tenant_id or doc.get("engagement_id") != engagement_id:
            raise ToolError("SESSION_INVALID", "session belongs to another context")
        result = {
            "session_id": doc["session_id"],
            "session_type": doc.get("session_type"),
            "status": doc.get("status"),
            "cursor": int(doc.get("cursor", 0)),
            "chunks": list(doc.get("chunks") or []),
            "created_at": doc.get("created_at"),
            "updated_at": doc.get("updated_at"),
        }
        if doc.get("session_type") == "terminal_persistent":
            result["cwd_rel"] = doc.get("cwd_rel", ".")
            result["env"] = dict(doc.get("env") or {})
            result["prompt_ready"] = bool(doc.get("prompt_ready"))
            result["pty_backend"] = doc.get("pty_backend", "sandbox-one-shot")
        if doc.get("session_type") == "browser":
            handoff = doc.get("auth_handoff")
            if isinstance(handoff, dict):
                result["auth_handoff"] = {
                    "cookie_names": list(handoff.get("cookie_names") or []),
                    "header_names": list(handoff.get("header_names") or []),
                    "used": bool(handoff.get("used")),
                    "expires_at": handoff.get("expires_at"),
                }
            if isinstance(doc.get("operator_control"), dict):
                result["operator_control"] = dict(doc["operator_control"])
        return result

    def cancel(self, session_id: str) -> dict:
        doc = self._get_doc(str(session_id))
        if not isinstance(doc, dict):
            raise ToolError("SESSION_NOT_FOUND", str(session_id))
        if doc.get("status") != "CANCELLED":
            doc["status"] = "CANCELLED"
            doc["updated_at"] = utc_now()
            self._put_doc(doc)
        return doc


__all__ = [
    "BROWSER_DRIVER_PROTOCOL",
    "HANDOFF_TOKEN_TTL_SECONDS",
    "PERSISTENT_ENV_ALLOWLIST",
    "PROMPT_MARKER",
    "SESSION_OUTPUT_CAP",
    "SessionManager",
]
