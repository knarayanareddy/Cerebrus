#!/usr/bin/env python3
"""Loopback fake control plane for the Playwright console E2E suite.

Serves the built console (``console/dist``) plus the subset of the control-plane
HTTP API and SSE stream that the console uses.  Loopback only: bind address is
fixed to 127.0.0.1.  Deterministic users and fixture data exist only for E2E
tests; nothing here talks to a real target, database, model or GitHub.

Usage:
    python3 tests/e2e/fake_controlplane.py --port 4173 --dist console/dist

Test-control endpoints (never present in the real control plane):
    POST /api/v1/__test/reset        reset fixture state and emit log
    POST /api/v1/__test/emit         {"type": "...", "data": {...}} append an event
    POST /api/v1/__test/disconnect   close active SSE streams and block reconnects
    POST /api/v1/__test/resume       allow SSE reconnects again
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import pathlib
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "admin": {"user_id": "usr_admin", "username": "admin", "password": "admin-password-123", "role": "admin"},
    "operator": {"user_id": "usr_operator", "username": "operator", "password": "operator-password-123", "role": "operator"},
    "approver": {"user_id": "usr_approver", "username": "approver", "password": "approver-password-123", "role": "approver"},
    "viewer": {"user_id": "usr_viewer", "username": "viewer", "password": "viewer-password-123", "role": "viewer"},
}

ENGAGEMENT_ID = "eng_lab"
NOW = "2026-12-29T23:30:00.000Z"


def _finding(finding_id: str, status: str, title: str, proof: str = "REPRODUCED") -> dict:
    return {
        "finding_id": finding_id,
        "engagement_id": ENGAGEMENT_ID,
        "run_id": "run_lab",
        "title": title,
        "severity": "high",
        "status": status,
        "proof_level": proof,
        "vulnerability_class": "xss",
        "asset": "repo:local/vulnlab",
        "description": "Fixture finding for console E2E tests.",
        "recommendation": "Use the constrained remediation flow.",
        "created_by": "agent:scanner",
        "created_at": NOW,
        "updated_at": NOW,
        "discovered_run_id": "run_lab",
        "validated_run_id": "run_lab" if status != "DRAFT" else None,
        "validated_by": "agent:verifier" if status != "DRAFT" else None,
        "retest_run_id": None,
        "history": [
            {"at": NOW, "from": "DRAFT", "to": status, "actor": "agent:verifier", "reason": "fixture"},
        ],
        "evidence_refs": ["raw/run_lab/finding.json"],
        "verification_evidence_refs": [],
    }


def _initial_state() -> dict:
    findings = [
        _finding("fnd_validated", "VALIDATED", "Reflected XSS in lab search"),
        _finding("fnd_retest", "RETEST_REQUIRED", "Missing security header (CSP)"),
        _finding("fnd_draft", "DRAFT", "Sample draft finding", proof="OBSERVED"),
    ]
    runs = [
        {
            "run_id": "run_lab",
            "engagement_id": ENGAGEMENT_ID,
            "tenant_id": "default",
            "status": "RUNNING",
            "exit_code": None,
            "counts": {"confirmed": 1, "candidates": 2},
            "started_at": NOW,
            "finished_at": None,
            "roe_revision": 1,
            "roe_hash": "sha256:" + "a" * 64,
            "coverage": {"repo:local/vulnlab": {"source": "covered", "web": "covered"}},
            "denied_actions": [],
            "pending_approvals": [],
            "incomplete_reasons": [],
            "limitations": ["Loopback lab only."],
            "coverage_unaccounted": [],
        }
    ]
    remediations = [
        {
            "remediation_id": "rem_1",
            "engagement_id": ENGAGEMENT_ID,
            "finding_id": "fnd_validated",
            "rule_id": "AEGIS-XSS-001",
            "status": "VERIFIED",
            "created_at": NOW,
            "updated_at": NOW,
            "root_cause": "Unescaped query parameter rendered in HTML.",
            "reason": "Constrained patch verified in sandbox.",
            "diff": "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-html = query\n+html = escape(query)\n",
            "patch_sha256": "b" * 64,
            "checks": {"tests_passed": True},
            "pr": {
                "provider": "local",
                "draft": True,
                "merged": False,
                "branch": "aegis/fix-fnd_validated",
                "base_branch": "main",
                "commit": "c" * 40,
            },
        }
    ]
    actions = [
        {
            "id": "act_pending",
            "tenant_id": "default",
            "engagement_id": ENGAGEMENT_ID,
            "tool": "http.probe.reflection",
            "actor": "agent:prober",
            "outcome": "pending_approval",
            "parameters": {"finding_id": "fnd_validated"},
            "created_at": NOW,
        },
        {
            "id": "act_executed",
            "tenant_id": "default",
            "engagement_id": ENGAGEMENT_ID,
            "tool": "code.scan",
            "actor": "agent:scanner",
            "outcome": "executed",
            "parameters": {"asset": "repo:local/vulnlab"},
            "created_at": NOW,
            "evidence_id": "ev_1",
        },
    ]
    approvals = [
        {
            "approval_id": "apr_1",
            "engagement_id": ENGAGEMENT_ID,
            "approved_by": "usr_approver",
            "strength": "standard",
            "expires_at": "2026-12-30T00:00:00.000Z",
            "consumed_at": None,
            "action_hash": "sha256:" + "d" * 64,
        }
    ]
    events = [
        {
            "seq": 1,
            "event_id": "evt_1",
            "type": "run.started",
            "occurred_at": NOW,
            "engagement_id": ENGAGEMENT_ID,
            "run_id": "run_lab",
        }
    ]
    return {
        "findings": {item["finding_id"]: item for item in findings},
        "runs": {item["run_id"]: item for item in runs},
        "remediations": {item["remediation_id"]: item for item in remediations},
        "actions": {item["id"]: item for item in actions},
        "approvals": {item["approval_id"]: item for item in approvals},
        "events": events,
        "jobs": {},
        "tokens": {},
        "users": list(USERS.values()),
        "seq": 1,
        "job_counter": 0,
        "disconnect_epoch": 0,
        "block_sse": False,
        "stream_tickets": {},
    }


class State:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)
        self.data = _initial_state()

    def reset(self) -> None:
        with self.cond:
            self.data = _initial_state()
            self.cond.notify_all()

    def issue_token(self, username: str) -> str:
        token = f"tok_{username}_{secrets.token_hex(12)}"
        user = USERS[username]
        with self.lock:
            self.data["tokens"][token] = {
                "user_id": user["user_id"],
                "username": user["username"],
                "role": user["role"],
                "tenant_id": "default",
            }
        return token

    def user_for(self, token: str | None) -> dict | None:
        if not token:
            return None
        with self.lock:
            return self.data["tokens"].get(token)

    def issue_stream_ticket(self, user: dict, engagement: str) -> str:
        raw = "st_" + secrets.token_hex(16)
        now = time.time()
        with self.lock:
            tickets = self.data["stream_tickets"]
            for key in [k for k, v in tickets.items() if v["expires_at"] <= now]:
                tickets.pop(key, None)
            tickets[raw] = {
                "user": dict(user),
                "engagement_id": engagement,
                "expires_at": now + 30.0,
            }
        return raw

    def consume_stream_ticket(self, ticket: str | None) -> dict | None:
        if not ticket:
            return None
        with self.lock:
            item = self.data["stream_tickets"].pop(ticket, None)
        if item is None or item["expires_at"] <= time.time():
            return None
        return item

    def add_event(self, event_type: str, data: dict | None = None) -> dict:
        with self.cond:
            self.data["seq"] += 1
            seq = self.data["seq"]
            event = {
                "seq": seq,
                "event_id": f"evt_{seq}",
                "type": event_type,
                "occurred_at": time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime()),
                "engagement_id": (data or {}).get("engagement_id", ENGAGEMENT_ID),
            }
            if data:
                event.update(data)
            self.data["events"].append(event)
            self.cond.notify_all()
            return event

    def queue_job(self, kind: str) -> dict:
        with self.lock:
            self.data["job_counter"] += 1
            job_id = f"job_{self.data['job_counter']}"
            job = {
                "job_id": job_id,
                "kind": kind,
                "status": "DONE",
                "attempts": 1,
                "started_at": NOW,
                "finished_at": NOW,
            }
            self.data["jobs"][job_id] = job
            return job


STATE = State()


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())


class Handler(BaseHTTPRequestHandler):
    server_version = "AegisFakeControlPlane/1.0"
    dist_dir: pathlib.Path = pathlib.Path("console/dist")

    def log_message(self, fmt: str, *args) -> None:  # keep CI output quiet
        if os.environ.get("AEGIS_E2E_VERBOSE"):
            super().log_message(fmt, *args)

    # -- helpers ---------------------------------------------------------
    def _send_json(self, status: int, payload=None) -> None:
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _error(self, status: int, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message}})

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > 1_000_000:
            raise ValueError("body too large")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("body must be an object")
        return value

    def _bearer(self) -> str | None:
        header = self.headers.get("Authorization") or ""
        if header.lower().startswith("bearer "):
            return header[7:].strip()
        return None

    def _require(self, roles: tuple[str, ...] | None = None) -> dict | None:
        user = STATE.user_for(self._bearer())
        if user is None:
            self._error(401, "UNAUTHORIZED", "authentication required")
            return None
        if roles is not None and user["role"] not in roles:
            self._error(403, "FORBIDDEN", "role not allowed for this action")
            return None
        return user

    def _items(self, values) -> dict:
        items = list(values)
        return {"items": items, "total": len(items)}

    def _path_and_query(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlsplit(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query)

    # -- HTTP verbs ------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        try:
            self._handle_get()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self) -> None:  # noqa: N802
        path, _ = self._path_and_query()
        try:
            body = self._body()
        except (ValueError, UnicodeDecodeError) as exc:
            self._error(400, "BAD_REQUEST", str(exc))
            return
        try:
            self._handle_post(path, body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_DELETE(self) -> None:  # noqa: N802
        path, _ = self._path_and_query()
        if path.startswith("/api/v1/tokens/"):
            user = self._require(("admin",))
            if user is None:
                return
            token_id = path.rsplit("/", 1)[-1]
            self._send_json(200, {"ok": True, "token_id": token_id})
            return
        self._error(404, "NOT_FOUND", "unknown route")

    # -- GET routes ------------------------------------------------------
    def _handle_get(self) -> None:
        path, query = self._path_and_query()
        if path in ("/healthz", "/readyz"):
            self._send_json(200, {"status": "ok", "version": "e2e-fake"})
            return
        if path == "/api/v1/events/stream":
            self._handle_sse(query)
            return
        if not path.startswith("/api/v1/"):
            self._serve_static(path)
            return

        user = self._require()
        if user is None:
            return
        data = STATE.data
        with STATE.lock:
            if path == "/api/v1/me":
                self._send_json(
                    200,
                    {
                        "user_id": user["user_id"],
                        "username": user["username"],
                        "role": user["role"],
                        "tenant_id": user["tenant_id"],
                    },
                )
                return
            if path == "/api/v1/engagements":
                self._send_json(
                    200,
                    {
                        "items": [{"engagement_id": ENGAGEMENT_ID, "name": "Local lab"}],
                        "total": 1,
                    },
                )
                return
            if path == f"/api/v1/engagements/{ENGAGEMENT_ID}":
                self._send_json(
                    200,
                    {
                        "engagement": {"engagement_id": ENGAGEMENT_ID, "name": "Local lab"},
                        "runs": list(data["runs"].values()),
                        "remediations": list(data["remediations"].values()),
                    },
                )
                return
            if path == f"/api/v1/engagements/{ENGAGEMENT_ID}/graph":
                self._send_json(
                    200,
                    {
                        "engagement_id": ENGAGEMENT_ID,
                        "nodes": [
                            {"id": "goal_1", "type": "goal", "label": "Assess lab"},
                            {"id": "run_lab", "type": "run", "label": "Run run_lab"},
                            {"id": "finding_1", "type": "finding", "label": "Reflected XSS in lab search"},
                        ],
                        "edges": [
                            {"id": "e1", "source": "goal_1", "target": "run_lab", "type": "ran"},
                            {"id": "e2", "source": "run_lab", "target": "finding_1", "type": "found"},
                        ],
                    },
                )
                return
            if path == f"/api/v1/engagements/{ENGAGEMENT_ID}/coverage":
                self._send_json(
                    200,
                    {
                        "items": [
                            {"asset": "repo:local/vulnlab", "direction": "source", "state": "covered"},
                            {"asset": "http://127.0.0.1:8080/", "direction": "web", "state": "covered"},
                        ],
                        "total": 2,
                    },
                )
                return
            if path == "/api/v1/runs":
                self._send_json(200, self._items(data["runs"].values()))
                return
            if path.startswith("/api/v1/runs/"):
                run_id = path.split("/api/v1/runs/", 1)[1]
                run = data["runs"].get(run_id)
                if run is None:
                    self._error(404, "NOT_FOUND", "run not found")
                else:
                    self._send_json(200, {"run": run})
                return
            if path == "/api/v1/findings":
                self._send_json(200, self._items(data["findings"].values()))
                return
            if path.startswith("/api/v1/findings/"):
                finding_id = path.split("/api/v1/findings/", 1)[1]
                finding = data["findings"].get(finding_id)
                if finding is None:
                    self._error(404, "NOT_FOUND", "finding not found")
                else:
                    self._send_json(200, {"finding": finding})
                return
            if path == "/api/v1/remediations":
                self._send_json(200, self._items(data["remediations"].values()))
                return
            if path == "/api/v1/actions":
                self._send_json(200, self._items(data["actions"].values()))
                return
            if path == "/api/v1/approvals":
                self._send_json(200, self._items(data["approvals"].values()))
                return
            if path.startswith("/api/v1/jobs/"):
                job_id = path.split("/api/v1/jobs/", 1)[1]
                job = data["jobs"].get(job_id)
                if job is None:
                    self._error(404, "NOT_FOUND", "job not found")
                else:
                    self._send_json(200, {"job": job})
                return
            if path == "/api/v1/events":
                events = list(data["events"])
                self._send_json(200, {"items": events, "total": len(events)})
                return
            if path == "/api/v1/users":
                if user["role"] != "admin":
                    self._error(403, "FORBIDDEN", "admin role required")
                    return
                self._send_json(200, self._items(data["users"]))
                return
            if path == "/api/v1/tokens":
                if user["role"] != "admin":
                    self._error(403, "FORBIDDEN", "admin role required")
                    return
                self._send_json(200, self._items([]))
                return
            if path == "/api/v1/__test/state":
                self._send_json(200, {"seq": data["seq"], "events": len(data["events"])})
                return
        self._error(404, "NOT_FOUND", "unknown route")

    # -- POST routes -----------------------------------------------------
    def _handle_post(self, path: str, body: dict) -> None:
        if path.startswith("/api/v1/__test/"):
            self._handle_test_post(path, body)
            return
        if path == "/api/v1/auth/login":
            username = str(body.get("username") or "")
            password = str(body.get("password") or "")
            record = USERS.get(username)
            if record is None or record["password"] != password:
                self._error(401, "INVALID_CREDENTIALS", "invalid username or password")
                return
            token = STATE.issue_token(username)
            self._send_json(
                200,
                {
                    "token": token,
                    "token_type": "Bearer",
                    "expires_at": "2026-12-30T11:30:00.000Z",
                    "user": {
                        "user_id": record["user_id"],
                        "username": record["username"],
                        "role": record["role"],
                        "tenant_id": "default",
                    },
                },
            )
            return
        if path == "/api/v1/auth/logout":
            self._send_json(204, None)
            return

        user = self._require()
        if user is None:
            return
        data = STATE.data
        role = user["role"]
        if path == "/api/v1/runs":
            if role not in ("operator", "admin"):
                self._error(403, "FORBIDDEN", "operator or admin role required")
                return
            with STATE.lock:
                job = STATE.queue_job("run")
                run_id = f"run_e2e_{data['job_counter']}"
                data["runs"][run_id] = {
                    "run_id": run_id,
                    "engagement_id": ENGAGEMENT_ID,
                    "tenant_id": "default",
                    "status": "QUEUED",
                    "exit_code": None,
                    "counts": {},
                    "started_at": _iso_now(),
                    "finished_at": None,
                    "roe_revision": 1,
                }
            STATE.add_event("run.created", {"run_id": run_id})
            self._send_json(202, {"run_id": run_id, "job_id": job["job_id"]})
            return
        if path.startswith("/api/v1/runs/") and path.rsplit("/", 1)[-1] in ("pause", "resume", "cancel"):
            if role not in ("operator", "admin"):
                self._error(403, "FORBIDDEN", "operator or admin role required")
                return
            parts = path.split("/")
            run_id, action = parts[4], parts[5]
            with STATE.lock:
                run = data["runs"].get(run_id)
                if run is None:
                    self._error(404, "NOT_FOUND", "run not found")
                    return
                job = STATE.queue_job(f"run.{action}")
                run["status"] = {"pause": "PAUSED", "resume": "RUNNING", "cancel": "CANCELLED"}[action]
            STATE.add_event(f"run.{action}ed" if action != "resume" else "run.started", {"run_id": run_id})
            self._send_json(202, {"job_id": job["job_id"], "run_id": run_id})
            return
        if path.startswith("/api/v1/findings/"):
            parts = path.split("/")
            if len(parts) == 6 and parts[5] in ("transition", "remediate", "retest"):
                finding_id, action = parts[4], parts[5]
                required = ("operator", "approver", "admin") if action == "transition" else ("operator", "admin")
                if role not in required:
                    self._error(403, "FORBIDDEN", "role not allowed for this finding action")
                    return
                with STATE.lock:
                    finding = data["findings"].get(finding_id)
                    if finding is None:
                        self._error(404, "NOT_FOUND", "finding not found")
                        return
                    job = STATE.queue_job(f"finding.{action}")
                    if action == "transition":
                        target = str(body.get("to_status") or "")
                        finding["status"] = target or finding["status"]
                    elif action == "remediate":
                        finding["status"] = "FIX_READY"
                    elif action == "retest":
                        finding["status"] = "FIXED"
                STATE.add_event("finding.transitioned", {"finding_id": finding_id})
                self._send_json(202, {"job_id": job["job_id"], "finding_id": finding_id})
                return
        if path.startswith("/api/v1/actions/") and path.endswith("/approve"):
            if role not in ("approver", "admin"):
                self._error(403, "FORBIDDEN", "approver or admin role required")
                return
            action_id = path.split("/")[4]
            with STATE.lock:
                action = data["actions"].get(action_id)
                if action is None:
                    self._error(404, "NOT_FOUND", "action not found")
                    return
                job = STATE.queue_job("approve")
                action["outcome"] = "pending_approval"
            STATE.add_event("approval.created", {"action_id": action_id})
            self._send_json(202, {"job_id": job["job_id"], "action_id": action_id})
            return
        if path.startswith("/api/v1/jobs/") and path.endswith("/retry"):
            if role not in ("operator", "admin"):
                self._error(403, "FORBIDDEN", "operator or admin role required")
                return
            job_id = path.split("/")[4]
            with STATE.lock:
                if job_id not in data["jobs"]:
                    self._error(404, "NOT_FOUND", "job not found")
                    return
                data["jobs"][job_id]["status"] = "QUEUED"
            self._send_json(202, {"job_id": job_id})
            return
        if path == "/api/v1/users":
            if role != "admin":
                self._error(403, "FORBIDDEN", "admin role required")
                return
            self._send_json(201, {"user_id": "usr_new", "username": body.get("username"), "role": body.get("role")})
            return
        if path == "/api/v1/tokens":
            if role != "admin":
                self._error(403, "FORBIDDEN", "admin role required")
                return
            self._send_json(201, {"token": "aegis_e2e_once", "token_id": "tok_new"})
            return
        if path == "/api/v1/events/ticket":
            engagement = str(body.get("engagement_id") or "")
            if len(engagement) > 128 or any(ch in engagement for ch in " \t\r\n/\\"):
                self._error(400, "INVALID_INPUT", "invalid engagement_id")
                return
            if engagement and engagement != ENGAGEMENT_ID:
                self._error(404, "ENGAGEMENT_NOT_FOUND", "engagement not found")
                return
            ticket = STATE.issue_stream_ticket(user, engagement)
            self._send_json(
                201,
                {
                    "ticket": ticket,
                    "token_type": "StreamTicket",
                    "engagement_id": engagement,
                    "expires_at": _iso_now(),
                },
            )
            return
        self._error(404, "NOT_FOUND", "unknown route")

    def _handle_test_post(self, path: str, body: dict) -> None:
        if path == "/api/v1/__test/reset":
            STATE.reset()
            self._send_json(200, {"ok": True})
            return
        if path == "/api/v1/__test/emit":
            event = STATE.add_event(str(body.get("type") or "test.event"), body.get("data") if isinstance(body.get("data"), dict) else {})
            self._send_json(200, {"ok": True, "seq": event["seq"]})
            return
        if path == "/api/v1/__test/disconnect":
            with STATE.cond:
                STATE.data["disconnect_epoch"] += 1
                STATE.data["block_sse"] = True
                STATE.cond.notify_all()
            self._send_json(200, {"ok": True, "blocked": True})
            return
        if path == "/api/v1/__test/resume":
            with STATE.cond:
                STATE.data["block_sse"] = False
                STATE.cond.notify_all()
            self._send_json(200, {"ok": True, "blocked": False})
            return
        self._error(404, "NOT_FOUND", "unknown test route")

    # -- SSE -------------------------------------------------------------
    def _handle_sse(self, query: dict[str, list[str]]) -> None:
        if (query.get("token") or [""])[0]:
            self._error(401, "TOKEN_IN_QUERY_FORBIDDEN", "tokens are not accepted in URLs")
            return
        engagement = (query.get("engagement_id") or [""])[0]
        ticket = (query.get("ticket") or [None])[0]
        if ticket:
            item = STATE.consume_stream_ticket(ticket)
            if item is None:
                self._error(401, "STREAM_TICKET_INVALID", "ticket is invalid, expired, or already used")
                return
            if engagement != item["engagement_id"]:
                self._error(401, "STREAM_TICKET_BINDING_MISMATCH", "ticket is bound to a different engagement")
                return
            user = item["user"]
        else:
            user = STATE.user_for(self._bearer())
            if user is None:
                self._error(401, "UNAUTHORIZED", "authentication required")
                return
        try:
            raw_last = self.headers.get("Last-Event-ID") or (query.get("after_seq") or ["0"])[0] or "0"
            last_id = int(raw_last)
        except ValueError:
            last_id = 0
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        epoch = STATE.data["disconnect_epoch"]
        sent = last_id
        try:
            while True:
                with STATE.cond:
                    while STATE.data["block_sse"] and STATE.data["disconnect_epoch"] == epoch:
                        STATE.cond.wait(timeout=0.2)
                    if STATE.data["disconnect_epoch"] != epoch:
                        break
                    def _matches(event: dict) -> bool:
                        if event["seq"] <= sent:
                            return False
                        if engagement:
                            return event.get("engagement_id") in (engagement, "", None)
                        return True

                    pending = [event for event in STATE.data["events"] if _matches(event)]
                    if not pending:
                        STATE.cond.wait(timeout=5.0)
                        pending = [event for event in STATE.data["events"] if _matches(event)]
                for event in pending:
                    payload = dict(event)
                    payload.setdefault("data", {})
                    frame = (
                        f"id: {event['seq']}\n"
                        f"event: {event['type']}\n"
                        f"data: {json.dumps(payload)}\n\n"
                    )
                    self.wfile.write(frame.encode("utf-8"))
                    self.wfile.flush()
                    sent = max(sent, int(event["seq"]))
                with STATE.lock:
                    if STATE.data["disconnect_epoch"] != epoch:
                        break
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        self.close_connection = True

    # -- static console --------------------------------------------------
    def _serve_static(self, path: str) -> None:
        rel = path.lstrip("/")
        if not rel:
            rel = "index.html"
        base = self.dist_dir.resolve()
        candidate = (base / rel).resolve()
        if not str(candidate).startswith(str(base) + os.sep) and candidate != base:
            self._error(403, "FORBIDDEN", "path outside console dist")
            return
        if not candidate.is_file():
            candidate = base / "index.html"
        if not candidate.is_file():
            self._error(404, "CONSOLE_NOT_BUILT", "console/dist/index.html not found; run npm run build in console/")
            return
        content = candidate.read_bytes()
        ctype = mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=4173)
    parser.add_argument("--dist", default=str(pathlib.Path(__file__).resolve().parents[2] / "console" / "dist"))
    args = parser.parse_args(argv)
    if args.port < 1 or args.port > 65535:
        print("invalid port", file=sys.stderr)
        return 2
    Handler.dist_dir = pathlib.Path(args.dist).resolve()
    if not (Handler.dist_dir / "index.html").is_file():
        print(f"warning: console dist not built at {Handler.dist_dir}", file=sys.stderr)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    print(f"fake control plane on http://127.0.0.1:{args.port}/ (dist={Handler.dist_dir})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
