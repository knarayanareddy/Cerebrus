#!/usr/bin/env python3
"""Full-stack smoke: Go control plane + PostgreSQL + Python worker + lab scan + console.

Requires the test venv (.tools/venv/bin/python) with pgserver and psycopg, and the
Go toolchain under .tools/go. Loopback only. Not part of the default test suite.

Usage: .tools/venv/bin/python scripts/full_stack_smoke.py
"""
from __future__ import annotations

import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.crypto import generate_signing_key, save_signing_key  # noqa: E402
from aegis.models import RoE  # noqa: E402
from aegis.roe import approve_roe  # noqa: E402

GO = ROOT / ".tools" / "go" / "bin" / "go"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def call(base: str, method: str, path: str, body=None, token=None, raw: bool = False):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(base + path, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = resp.read()
            return resp.status, (payload.decode("utf-8", "replace") if raw else json.loads(payload or b"{}"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def wait_http(url: str, tries: int = 120) -> None:
    for _ in range(tries):
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("service did not become ready: " + url)


def main() -> int:
    import pgserver  # type: ignore

    srv = pgserver.get_server(tempfile.mkdtemp(prefix="aegis_full_pg_"), cleanup_mode="stop")
    dsn = srv.get_uri()
    procs: list[subprocess.Popen] = []
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            binary = tmp_path / "aegis-controlplane"
            env = dict(
                os.environ,
                PATH=str(GO.parent) + os.pathsep + os.environ.get("PATH", ""),
                GOPATH=os.environ.get("GOPATH", "/tmp/go-path"),
                GOCACHE=os.environ.get("GOCACHE", "/tmp/go-cache"),
            )
            subprocess.run(
                [str(GO), "build", "-o", str(binary), "./cmd/aegis-controlplane"],
                cwd=ROOT / "controlplane",
                env=env,
                check=True,
            )

            lab_port = free_port()
            lab = subprocess.Popen(
                [sys.executable, str(ROOT / "labs" / "vulnerable_app" / "app.py"), "--port", str(lab_port)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(lab)
            wait_http(f"http://127.0.0.1:{lab_port}/health")

            key = generate_signing_key("ed25519")
            key_path = tmp_path / "operator.key"
            save_signing_key(key_path, key)
            now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
            end = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() + 3600))
            roe = RoE(
                engagement_id="eng_fullstack",
                assets_include=["repo:local/vulnlab", "127.0.0.1"],
                starts_at=now,
                ends_at=end,
                maximum_risk="R1",
                allowed_tools=["source.list", "source.read", "code.scan", "http.observe"],
            )
            roe = approve_roe(roe, key, "user_operator")

            runs_dir = tmp_path / "runs"
            runs_dir.mkdir()
            port = free_port()
            base = f"http://127.0.0.1:{port}"
            cp_env = dict(
                os.environ,
                AEGIS_DATABASE_URL=dsn,
                AEGIS_LISTEN_ADDR=f"127.0.0.1:{port}",
                AEGIS_RUNS_DIR=str(runs_dir),
                AEGIS_CONSOLE_DIR=str(ROOT / "console" / "dist"),
                AEGIS_BOOTSTRAP_ADMIN_USER="admin",
                AEGIS_BOOTSTRAP_ADMIN_PASSWORD="admin-password-123",
                AEGIS_MIGRATIONS_PATH=str(ROOT / "migrations" / "0001_init.sql"),
            )
            cp = subprocess.Popen([str(binary)], env=cp_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(cp)
            wait_http(base + "/healthz")

            worker = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "aegis",
                    "worker",
                    "--dsn",
                    dsn,
                    "--key",
                    str(key_path),
                    "--out-root",
                    str(runs_dir),
                    "--poll-interval",
                    "0.2",
                ],
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            procs.append(worker)

            status, login = call(base, "POST", "/api/v1/auth/login",
                                 {"username": "admin", "password": "admin-password-123"})
            assert status == 200, login
            token = login["token"]

            status, run = call(
                base,
                "POST",
                "/api/v1/runs",
                {
                    "roe": roe.to_dict(),
                    "source_asset": "repo:local/vulnlab",
                    "source_root": str(ROOT / "labs" / "vulnerable_app"),
                    "target_url": f"http://127.0.0.1:{lab_port}/",
                    "engagement_name": "full-stack-lab",
                    "fail_on": "high",
                },
                token,
            )
            assert status == 202, run
            run_id = run["run_id"]

            findings = []
            deadline = time.time() + 90
            while time.time() < deadline:
                status, page = call(base, "GET", f"/api/v1/findings?engagement_id=eng_fullstack", token=token)
                if status == 200:
                    findings = page.get("items", [])
                    confirmed = [f for f in findings if f.get("status") in ("VALIDATED", "FIX_READY")]
                    if len(confirmed) >= 5:
                        break
                time.sleep(0.5)
            confirmed = [f for f in findings if f.get("status") == "VALIDATED"]
            assert len(confirmed) >= 5, f"expected validated findings, got {len(findings)} items"

            status, events = call(base, "GET", "/api/v1/events?engagement_id=eng_fullstack&limit=200", token=token)
            assert status == 200 and events.get("items"), events
            status, graph = call(base, "GET", "/api/v1/engagements/eng_fullstack/graph", token=token)
            assert status == 200 and len(graph.get("nodes", [])) >= 4, graph
            status, html = call(base, "GET", "/", raw=True, token=None)
            assert status == 200 and "root" in html.lower(), "console index not served"
            status, asset = call(base, "GET", "/assets/index.js", raw=True)
            # asset name is hashed; just check the directory has one js asset
            dist_assets = list((ROOT / "console" / "dist" / "assets").glob("*.js"))
            assert dist_assets, "console dist assets missing"

            print(json.dumps({
                "ok": True,
                "run_id": run_id,
                "findings_total": len(findings),
                "validated": len(confirmed),
                "events": len(events["items"]),
                "graph_nodes": len(graph["nodes"]),
            }))
            return 0
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        srv.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
