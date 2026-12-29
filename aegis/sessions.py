"""Terminal, Python and browser sessions executed inside the OS sandbox.

Session records are stored in the ``sessions`` collection when a store is
available.  Output is redacted before it is stored or returned, capped, and
recorded as a session_output evidence artifact.  Terminal and Python sessions
never run on the host: they use :func:`aegis.sandbox.run_sandboxed` and fail
closed with ``SANDBOX_UNAVAILABLE`` when isolation is not available.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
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

BROWSER_DRIVER_PROTOCOL = (
    "BROWSER_DRIVER must be an executable available inside the sandbox. It is "
    "called as '<driver> <text|screenshot> <url>' and must print one JSON "
    "object: {\"text\": str} and, for screenshots, {\"screenshot_base64\": str}."
)


def _cap_text(text: str, limit: int = SESSION_OUTPUT_CAP) -> str:
    redacted, _changed = redact_text(str(text))
    return truncate_text(redacted, limit)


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
    ) -> dict:
        if action not in ("text", "screenshot"):
            raise ToolError("MALFORMED_ACTION", "action must be 'text' or 'screenshot'")
        parsed = parse_url(url) if isinstance(url, str) else None
        if parsed is None:
            raise ToolError("MALFORMED_TARGET", "url must be http(s)")
        if not source_root or not os.path.isdir(source_root):
            raise ToolError("ASSET_ROOT_UNKNOWN", str(asset))
        driver = self.browser_driver or os.environ.get("BROWSER_DRIVER", "").strip()
        if not driver:
            raise ToolError(
                "BROWSER_UNAVAILABLE",
                "no browser driver configured; set BROWSER_DRIVER. " + BROWSER_DRIVER_PROTOCOL,
            )
        doc = self._open_session(
            session_id,
            session_type="browser",
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            asset=asset,
            actor=actor,
        )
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
        doc["last_url"] = parsed.url
        self._put_doc(doc)
        evidence_id = self._record_evidence(
            {
                "session_id": doc["session_id"],
                "session_type": "browser",
                "asset": asset,
                "url": parsed.url,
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
        return {
            "session_id": doc["session_id"],
            "session_type": "browser",
            "asset": asset,
            "url": parsed.url,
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

    def cancel(self, session_id: str) -> dict:
        doc = self._get_doc(str(session_id))
        if not isinstance(doc, dict):
            raise ToolError("SESSION_NOT_FOUND", str(session_id))
        if doc.get("status") != "CANCELLED":
            doc["status"] = "CANCELLED"
            doc["updated_at"] = utc_now()
            self._put_doc(doc)
        return doc


__all__ = ["BROWSER_DRIVER_PROTOCOL", "SESSION_OUTPUT_CAP", "SessionManager"]
