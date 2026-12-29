#!/usr/bin/env python3
"""Optional Go control plane + real PostgreSQL integration smoke.

Runs only when a database is available:
  - if AEGIS_TEST_DATABASE_URL is set, uses that database (it applies
    migrations/0001_init.sql, so point it at a disposable database);
  - otherwise tries the pgserver package from the test venv
    (.tools/venv/bin/python) and starts a temporary PostgreSQL 16 + pgvector.

It builds the Go binary, starts it on loopback with a bootstrap admin, and
exercises login, users, run enqueue, finding/event reads, graph, GraphQL,
transition enqueue, pause control file, and SSE replay. Secrets are never
printed. Not part of `go test`.

Usage (from the repository root):
  .tools/venv/bin/python controlplane/scripts/integration_smoke.py
"""
from __future__ import annotations

import http.client
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
GO = ROOT / ".tools" / "go" / "bin" / "go"


def call(base, method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def main() -> int:
    srv = None
    dsn = os.environ.get("AEGIS_TEST_DATABASE_URL", "").strip()
    if not dsn:
        try:
            import pgserver  # type: ignore

            srv = pgserver.get_server(tempfile.mkdtemp(prefix="aegis_pg_"), cleanup_mode="stop")
            dsn = srv.get_uri()
        except Exception as exc:
            print("SKIP: no AEGIS_TEST_DATABASE_URL and pgserver unavailable:", type(exc).__name__)
            return 0
    try:
        with tempfile.TemporaryDirectory() as tmp:
            binary = os.path.join(tmp, "aegis-controlplane")
            env = dict(os.environ, PATH=str(GO.parent) + os.pathsep + os.environ.get("PATH", ""),
                       GOPATH=os.environ.get("GOPATH", "/tmp/go-path"),
                       GOCACHE=os.environ.get("GOCACHE", "/tmp/go-cache"))
            subprocess.run([str(GO), "build", "-o", binary, "./cmd/aegis-controlplane"],
                           cwd=ROOT / "controlplane", env=env, check=True)
            runs_dir = os.path.join(tmp, "runs")
            console_dir = os.path.join(tmp, "console")
            os.makedirs(console_dir)
            pathlib.Path(console_dir, "index.html").write_text("<html>console</html>")
            port = 18093
            srv_env = dict(os.environ, AEGIS_DATABASE_URL=dsn, AEGIS_LISTEN_ADDR=f"127.0.0.1:{port}",
                           AEGIS_RUNS_DIR=runs_dir, AEGIS_CONSOLE_DIR=console_dir,
                           AEGIS_BOOTSTRAP_ADMIN_USER="admin",
                           AEGIS_BOOTSTRAP_ADMIN_PASSWORD="admin-password-123",
                           AEGIS_MIGRATIONS_PATH=str(ROOT / "migrations" / "0001_init.sql"))
            proc = subprocess.Popen([binary], env=srv_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                base = f"http://127.0.0.1:{port}"
                for _ in range(80):
                    try:
                        urllib.request.urlopen(base + "/healthz", timeout=1).read()
                        break
                    except Exception:
                        time.sleep(0.1)
                else:
                    print("FAIL: server did not start")
                    return 1
                status, health = call(base, "GET", "/readyz")
                assert status == 200 and health.get("status") == "ready", health
                status, login = call(base, "POST", "/api/v1/auth/login",
                                     {"username": "admin", "password": "admin-password-123"})
                assert status == 200, login
                token = login["token"]
                assert call(base, "GET", "/api/v1/me", token=token)[1]["role"] == "admin"
                status, _ = call(base, "POST", "/api/v1/users",
                                 {"username": "viewer1", "password": "viewer-password-123", "role": "viewer"}, token)
                assert status == 201
                status, run = call(base, "POST", "/api/v1/runs", {
                    "roe": {"engagement_id": "eng_lab", "status": "APPROVED"},
                    "source_asset": "repo:local/vulnlab", "source_root": "/tmp/vulnlab"}, token)
                assert status == 202 and run.get("run_id", "").startswith("run_"), run
                run_id = run["run_id"]

                import psycopg  # type: ignore

                with psycopg.connect(dsn) as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT status, kind FROM jobs WHERE job_id = %s", (run["job_id"],))
                        assert cur.fetchone() == ("QUEUED", "run")
                        cur.execute("INSERT INTO documents(collection, obj_id, tenant_id, engagement_id, json) "
                                    "VALUES ('engagements', 'eng_lab', 'default', 'eng_lab', %s::jsonb) "
                                    "ON CONFLICT (collection, obj_id) DO NOTHING",
                                    (json.dumps({"engagement_id": "eng_lab", "name": "Lab"}),))
                        cur.execute("INSERT INTO documents(collection, obj_id, tenant_id, engagement_id, json) "
                                    "VALUES ('runs', %s, 'default', 'eng_lab', %s::jsonb) "
                                    "ON CONFLICT (collection, obj_id) DO UPDATE SET json = EXCLUDED.json",
                                    (run_id, json.dumps({"run_id": run_id, "engagement_id": "eng_lab", "status": "RUNNING"})))
                        cur.execute("INSERT INTO documents(collection, obj_id, tenant_id, engagement_id, json) "
                                    "VALUES ('findings', 'fnd_smoke', 'default', 'eng_lab', %s::jsonb) "
                                    "ON CONFLICT (collection, obj_id) DO UPDATE SET json = EXCLUDED.json",
                                    (json.dumps({"finding_id": "fnd_smoke", "engagement_id": "eng_lab",
                                                 "status": "VALIDATED", "severity": "medium",
                                                 "discovered_run_id": run_id, "asset": "repo:local/vulnlab"}),))
                        cur.execute("INSERT INTO events(event_id, tenant_id, engagement_id, type, occurred_at, json) "
                                    "VALUES ('evt_smoke_1', 'default', 'eng_lab', 'run.created', now(), %s::jsonb) "
                                    "ON CONFLICT (event_id) DO NOTHING",
                                    (json.dumps({"event_id": "evt_smoke_1", "type": "run.created", "marker": "first"}),))
                    conn.commit()
                assert call(base, "GET", f"/api/v1/runs/{run_id}", token=token)[0] == 200
                status, page = call(base, "GET", "/api/v1/findings?engagement_id=eng_lab&status=VALIDATED", token=token)
                assert status == 200 and page["total"] == 1, page
                status, graph = call(base, "GET", "/api/v1/engagements/eng_lab/graph", token=token)
                assert status == 200 and len(graph["nodes"]) >= 3, graph
                status, gql = call(base, "POST", "/api/v1/graphql",
                                   {"query": '{ summary(engagementId: "eng_lab") }'}, token)
                assert status == 200 and gql["data"]["summary"]["findings_total"] == 1, gql
                status, _ = call(base, "POST", "/api/v1/findings/fnd_smoke/transition",
                                 {"to_status": "FIX_READY", "reason": "smoke"}, token)
                assert status == 202
                # Automation-only edges are rejected before a job is queued.
                with psycopg.connect(dsn) as conn:
                    with conn.cursor() as cur:
                        cur.execute("INSERT INTO documents(collection, obj_id, tenant_id, engagement_id, json) "
                                    "VALUES ('findings', 'fnd_triage', 'default', 'eng_lab', %s::jsonb) "
                                    "ON CONFLICT (collection, obj_id) DO UPDATE SET json = EXCLUDED.json",
                                    (json.dumps({"finding_id": "fnd_triage", "engagement_id": "eng_lab",
                                                 "status": "TRIAGE", "discovered_run_id": run_id}),))
                        cur.execute("INSERT INTO jobs(job_id, kind, tenant_id, engagement_id, payload, status, attempts, error) "
                                    "VALUES ('job_smoke_failed', 'run', 'default', 'eng_lab', '{}'::jsonb, 'FAILED', 2, 'SMOKE') "
                                    "ON CONFLICT (job_id) DO UPDATE SET status='FAILED', attempts=2, error='SMOKE'")
                    conn.commit()
                status, body = call(base, "POST", "/api/v1/findings/fnd_triage/transition",
                                    {"to_status": "VALIDATED", "reason": "smoke"}, token)
                assert status == 409 and body["error"]["code"] == "TRANSITION_REQUIRES_AUTOMATION", body
                # Failed job read + retry against real PostgreSQL.
                status, job = call(base, "GET", "/api/v1/jobs/job_smoke_failed", token=token)
                assert status == 200 and job["job"]["status"] == "FAILED" and job["job"]["attempts"] == 2, job
                status, retried = call(base, "POST", "/api/v1/jobs/job_smoke_failed/retry", token=token)
                assert status == 202 and retried["status"] == "QUEUED", retried
                status, job = call(base, "GET", "/api/v1/jobs/job_smoke_failed", token=token)
                assert status == 200 and job["job"]["status"] == "QUEUED" and job["job"]["attempts"] == 0 and job["job"]["error"] == "", job
                status, body = call(base, "POST", "/api/v1/jobs/job_smoke_failed/retry", token=token)
                assert status == 409 and body["error"]["code"] == "JOB_NOT_FAILED", body
                status, _ = call(base, "POST", f"/api/v1/runs/{run_id}/pause", token=token)
                assert status == 202 and pathlib.Path(runs_dir, run_id, ".control.json").exists()
                assert pathlib.Path(runs_dir, run_id, ".control.json").read_text().find('"pause"') >= 0

                # SSE replay over a real connection.
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", f"/api/v1/events/stream?engagement_id=eng_lab&token={token}")
                resp = conn.getresponse()
                assert resp.status == 200 and resp.getheader("Content-Type", "").startswith("text/event-stream")
                saw_event = False
                deadline = time.time() + 4
                while time.time() < deadline and not saw_event:
                    line = resp.fp.readline().decode("utf-8", "replace")
                    if "evt_smoke_1" in line or '"marker": "first"' in line or '"marker":"first"' in line:
                        saw_event = True
                conn.close()
                assert saw_event, "SSE replay did not deliver the seeded event"
                print("OK: Go control plane integration smoke passed against real PostgreSQL")
                return 0
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
    finally:
        if srv is not None:
            srv.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
