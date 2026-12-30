#!/usr/bin/env python3
"""Kind (Kubernetes-in-Docker) deployment smoke test (CI use).

Requires a Docker daemon, kind, kubectl and a built console (console/dist).
NOT run in the development VM; exercised by the CI ``kind`` job.  It creates a
throwaway kind cluster, builds the images, loads them into the cluster, applies
deploy/k8s/overlays/kind, waits for rollouts, and checks the control plane
/healthz and console through a loopback port-forward.  The cluster is deleted
unless --keep is passed.

Usage:
  python3 scripts/kind_smoke.py [--cluster aegis-ci] [--keep] [--timeout 300]
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

NAMESPACE = "aegis"


def _run(cmd: list[str], cwd: Path | None = None, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=capture, text=True)
    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "")[-1500:]
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(cmd)}\n{detail}")
    return proc


def _require_tools(names: tuple[str, ...]) -> None:
    missing = [name for name in names if shutil.which(name) is None]
    if missing:
        raise RuntimeError(f"missing required tools: {', '.join(missing)}")


def _diagnostics() -> str:
    chunks: list[str] = []
    proc = _run(
        ["kubectl", "-n", NAMESPACE, "get", "pods,deploy,statefulset,pvc", "-o", "wide"],
        check=False,
    )
    chunks.append((proc.stdout + proc.stderr).strip())
    pods = _run(["kubectl", "-n", NAMESPACE, "get", "pods", "-o", "name"], check=False).stdout.split()
    for pod in pods[:6]:
        proc = _run(
            ["kubectl", "-n", NAMESPACE, "logs", pod, "--all-containers=true", "--tail=80"],
            check=False,
        )
        chunks.append(f"--- logs {pod} ---\n{(proc.stdout + proc.stderr).strip()}")
    return "\n".join(chunks)[-4000:]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cluster", default="aegis-ci")
    parser.add_argument("--timeout", type=float, default=300.0)
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args(argv)
    created_cluster = False
    port_forward: subprocess.Popen | None = None
    try:
        _require_tools(("docker", "kind", "kubectl"))
        if not (ROOT / "console" / "dist" / "index.html").is_file():
            raise RuntimeError("console/dist is not built; run 'npm ci && npm run build' in console/ first")
        existing = _run(["kind", "get", "clusters"], check=False).stdout.split()
        if args.cluster not in existing:
            _run(["kind", "create", "cluster", "--name", args.cluster])
            created_cluster = True

        images = (
            ("aegis-controlplane:ci", "deploy/docker/controlplane.Dockerfile"),
            ("aegis-worker:ci", "deploy/docker/worker.Dockerfile"),
        )
        for tag, dockerfile in images:
            _run(["docker", "build", "-f", dockerfile, "-t", tag, "."], cwd=ROOT)
        _run(["kind", "load", "docker-image", "aegis-controlplane:ci", "aegis-worker:ci", "--name", args.cluster])

        # Namespace first so the Secret can be created before kustomize apply.
        ns_yaml = _run(["kubectl", "create", "namespace", NAMESPACE, "--dry-run=client", "-o", "yaml"]).stdout
        ns_proc = subprocess.run(["kubectl", "apply", "-f", "-"], input=ns_yaml, text=True, capture_output=True)
        if ns_proc.returncode != 0:
            raise RuntimeError(f"kubectl apply namespace failed: {ns_proc.stderr[-800:]}")

        db_password = secrets.token_urlsafe(24)
        admin_password = secrets.token_urlsafe(24)
        from aegis.crypto import generate_signing_key, save_signing_key

        with tempfile.TemporaryDirectory(prefix="aegis-kind-") as tmp:
            key_path = Path(tmp) / "operator.key"
            save_signing_key(key_path, generate_signing_key("ed25519"))
            secret_args = [
                "kubectl", "-n", NAMESPACE, "create", "secret", "generic", "aegis-secrets",
                f"--from-literal=POSTGRES_USER=aegis",
                f"--from-literal=POSTGRES_DB=aegis",
                f"--from-literal=POSTGRES_PASSWORD={db_password}",
                f"--from-literal=AEGIS_DATABASE_URL=postgresql://aegis:{db_password}@postgres:5432/aegis?sslmode=disable",
                "--from-literal=AEGIS_BOOTSTRAP_ADMIN_USER=admin",
                f"--from-literal=AEGIS_BOOTSTRAP_ADMIN_PASSWORD={admin_password}",
                f"--from-file=operator.key={key_path}",
                "--dry-run=client", "-o", "yaml",
            ]
            secret_yaml = _run(secret_args).stdout
            applied = subprocess.run(["kubectl", "apply", "-f", "-"], input=secret_yaml, text=True, capture_output=True)
            if applied.returncode != 0:
                raise RuntimeError(f"kubectl apply secret failed: {applied.stderr[-800:]}")

        overlay = ROOT / "deploy" / "k8s" / "overlays" / "kind"
        manifest = _run(
            ["kubectl", "kustomize", "--load-restrictor", "LoadRestrictionsNone", str(overlay)], cwd=ROOT
        ).stdout
        applied = subprocess.run(["kubectl", "apply", "-f", "-"], input=manifest, text=True, capture_output=True)
        if applied.returncode != 0:
            raise RuntimeError(f"kubectl apply kustomize failed: {applied.stderr[-1200:]}")

        for deployment in ("aegis-controlplane", "aegis-worker"):
            try:
                _run(
                    ["kubectl", "-n", NAMESPACE, "rollout", "status", f"deployment/{deployment}",
                     f"--timeout={int(args.timeout)}s"]
                )
            except RuntimeError as exc:
                raise RuntimeError(f"{exc}\n{_diagnostics()}") from exc

        port_forward = subprocess.Popen(
            ["kubectl", "-n", NAMESPACE, "port-forward", "svc/aegis-controlplane", f"{args.port}:80"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        base = f"http://127.0.0.1:{args.port}"
        deadline = time.time() + 60
        last_error = ""
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(base + "/healthz", timeout=2) as response:
                    if response.status == 200:
                        last_error = ""
                        break
            except Exception as exc:  # noqa: BLE001 - retry loop
                last_error = f"{type(exc).__name__}: {exc}"
            time.sleep(1.0)
        if last_error:
            raise RuntimeError(f"control plane not reachable via port-forward: {last_error}")
        print(
            json.dumps(
                {
                    "ok": True,
                    "cluster": args.cluster,
                    "namespace": NAMESPACE,
                    "deployments": ["aegis-controlplane", "aegis-worker"],
                    "health": "ok",
                    "ingress_console": "unverified in kind (no TLS ingress controller)",
                }
            )
        )
        return 0
    except Exception as exc:  # noqa: BLE001 - report and clean up
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}), file=sys.stderr)
        return 1
    finally:
        if port_forward is not None:
            port_forward.terminate()
            try:
                port_forward.wait(timeout=5)
            except Exception:  # noqa: BLE001
                port_forward.kill()
        if not args.keep and created_cluster:
            subprocess.run(["kind", "delete", "cluster", "--name", args.cluster], capture_output=True, text=True)


if __name__ == "__main__":
    raise SystemExit(main())
