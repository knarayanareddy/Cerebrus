#!/usr/bin/env python3
"""Docker Compose smoke test from a clean workspace (CI use).

Requires a Docker daemon with Compose v2.  This script was NOT run in the
development VM (no Docker daemon); it is exercised by the CI ``compose-smoke``
job.  It only talks to loopback ports bound by deploy/docker-compose.yml.

Steps:
  1. Refuse to overwrite an existing deploy/.env or deploy/secrets/operator.key.
  2. Generate local throwaway passwords and an Ed25519 operator key.
  3. docker compose up -d --build
  4. Wait for control plane /healthz, log in as bootstrap admin, call
     /api/v1/engagements and fetch the console index.
  5. docker compose down -v --remove-orphans (unless --keep) and remove the
     generated local files.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _run(cmd: list[str], cwd: Path, env: dict | None = None, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr[-1500:]}")
    return proc


def _http_json(url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request_headers = {"Content-Type": "application/json"} if body is not None else {}
    if headers:
        request_headers.update(headers)
    req = urllib.request.Request(url, method="POST" if body is not None else "GET", data=data, headers=request_headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            raw = response.read()
            return response.status, json.loads(raw or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def _wait(url: str, timeout: float) -> None:
    deadline = time.time() + timeout
    last_error = ""
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return
                last_error = f"status {response.status}"
        except Exception as exc:  # noqa: BLE001 - retry loop
            last_error = f"{type(exc).__name__}: {exc}"
        time.sleep(1.0)
    raise RuntimeError(f"service did not become ready at {url}: {last_error}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deploy-dir", default=str(ROOT / "deploy"))
    parser.add_argument("--timeout", type=float, default=240.0)
    parser.add_argument("--keep", action="store_true", help="leave the stack running and files in place")
    args = parser.parse_args(argv)
    deploy = Path(args.deploy_dir).resolve()
    compose_file = deploy / "docker-compose.yml"
    if not compose_file.is_file():
        print(f"error: compose file not found: {compose_file}", file=sys.stderr)
        return 2
    env_path = deploy / ".env"
    secrets_dir = deploy / "secrets"
    key_path = secrets_dir / "operator.key"
    if env_path.exists() or key_path.exists():
        print("error: deploy/.env or deploy/secrets/operator.key already exists; refusing to overwrite", file=sys.stderr)
        return 2
    if shutil.which("docker") is None:
        print("error: docker is not installed; compose smoke requires a Docker daemon", file=sys.stderr)
        return 2
    probe = subprocess.run(["docker", "compose", "version"], capture_output=True, text=True)
    if probe.returncode != 0:
        print("error: docker compose v2 is not available", file=sys.stderr)
        return 2

    db_password = secrets.token_urlsafe(24)
    admin_password = secrets.token_urlsafe(24)
    env_text = (deploy / ".env.example").read_text(encoding="utf-8")
    replacements = {
        "CHANGE_ME_strong_db_password": db_password,
        "CHANGE_ME_strong_admin_password": admin_password,
    }
    for old, new in replacements.items():
        env_text = env_text.replace(old, new)
    env_text = env_text.replace("\r\n", "\n")
    env_path.write_text(env_text, encoding="utf-8")
    env_path.chmod(0o600)
    secrets_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    from aegis.crypto import generate_signing_key, save_signing_key

    save_signing_key(key_path, generate_signing_key("ed25519"))
    # Draft RoE is not needed for the smoke; the worker only needs the key file.
    compose = ["docker", "compose", "--env-file", str(env_path), "-f", str(compose_file)]
    env = dict(os.environ)
    up_ok = False
    try:
        _run(compose + ["up", "-d", "--build"], deploy, env)
        up_ok = True
        base = "http://127.0.0.1:8080"
        _wait(base + "/healthz", args.timeout)
        _wait("http://127.0.0.1:3000/", min(args.timeout, 60.0))
        status, login = _http_json(
            base + "/api/v1/auth/login",
            {"username": "admin", "password": admin_password},
        )
        if status != 200 or not login.get("token"):
            raise RuntimeError(f"login failed: status={status}")
        token = login["token"]
        status, engagements = _http_json(base + "/api/v1/engagements", headers={"Authorization": f"Bearer {token}"})
        if status != 200 or "items" not in engagements:
            raise RuntimeError(f"engagements call failed: status={status}")
        with urllib.request.urlopen(base + "/", timeout=10) as response:
            html = response.read().decode("utf-8", "replace")
        if "<div id=\"root\"" not in html and "root" not in html.lower():
            raise RuntimeError("console index not served by the control plane")
        print(
            json.dumps(
                {
                    "ok": True,
                    "health": "ok",
                    "login": "ok",
                    "engagements": len(engagements.get("items", [])),
                    "console": "ok",
                }
            )
        )
        return 0
    except Exception as exc:  # noqa: BLE001 - report then clean up
        if up_ok:
            logs = _run(compose + ["logs", "--no-color", "--tail", "80"], deploy, check=False)
            print(logs.stdout[-4000:], file=sys.stderr)
            print(logs.stderr[-2000:], file=sys.stderr)
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}), file=sys.stderr)
        return 1
    finally:
        if not args.keep:
            if up_ok:
                _run(compose + ["down", "-v", "--remove-orphans"], deploy, check=False)
            for cleanup in (env_path, key_path):
                try:
                    cleanup.unlink(missing_ok=True)
                except OSError:
                    pass
            try:
                secrets_dir.rmdir()
            except OSError:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
