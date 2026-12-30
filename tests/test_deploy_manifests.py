"""Structural checks for deployment assets (no Docker/kubectl needed)."""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"

REQUIRED_FILES = [
    "docker/controlplane.Dockerfile",
    "docker/worker.Dockerfile",
    "docker/console.Dockerfile",
    "docker/console-nginx.conf",
    "docker-compose.yml",
    ".env.example",
    "README.md",
    "k8s/00-namespace.yaml",
    "k8s/01-configmap.yaml",
    "k8s/02-secret.example.yaml",
    "k8s/03-postgres.yaml",
    "k8s/04-controlplane.yaml",
    "k8s/05-worker.yaml",
    "k8s/06-networkpolicy.yaml",
    "k8s/07-ingress.example.yaml",
    "k8s/kustomization.yaml",
    "observability/otel-collector.yaml",
    "observability/grafana-dashboard.json",
    "observability/prometheus-alerts.yaml",
]

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b[0-9a-fA-F]{64}\b"),
]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _docs(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"^---\s*$", text, flags=re.M) if part.strip()]


class DeployFilesTest(unittest.TestCase):
    def test_required_files_exist(self) -> None:
        missing = [name for name in REQUIRED_FILES if not (DEPLOY / name).is_file()]
        self.assertEqual(missing, [])

    def test_console_build_exists(self) -> None:
        dist = ROOT / "console" / "dist" / "index.html"
        if not dist.is_file():
            self.skipTest("console/dist is not built; run npm run build in console/")
        self.assertTrue((ROOT / "console" / "dist" / "assets").is_dir())

    def test_no_obvious_secrets_committed(self) -> None:
        offenders: list[str] = []
        for path in DEPLOY.rglob("*"):
            if not path.is_file():
                continue
            text = _read(path)
            for pattern in SECRET_PATTERNS:
                match = pattern.search(text)
                if match:
                    offenders.append(f"{path.relative_to(ROOT)}: {match.group(0)[:24]}")
        self.assertEqual(offenders, [])

    def test_env_example_has_only_placeholders(self) -> None:
        text = _read(DEPLOY / ".env.example")
        self.assertIn("CHANGE_ME", text)
        self.assertIn("POSTGRES_PASSWORD", text)
        self.assertIn("AEGIS_BOOTSTRAP_ADMIN_PASSWORD", text)
        self.assertIn("AEGIS_GITHUB_TOKEN=", text)
        self.assertNotIn("ghp_", text)
        # Optional provider keys must be empty by default.
        self.assertRegex(text, r"(?m)^OPENAI_API_KEY=\s*$")
        self.assertRegex(text, r"(?m)^ANTHROPIC_API_KEY=\s*$")


class DockerTest(unittest.TestCase):
    def test_controlplane_dockerfile(self) -> None:
        text = _read(DEPLOY / "docker" / "controlplane.Dockerfile")
        self.assertIn("golang:1.27.5", text)
        self.assertIn("go build", text)
        self.assertIn("USER 10001:10001", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertIn("COPY migrations/ /app/migrations/", text)
        self.assertIn("AEGIS_MIGRATIONS_PATH=/app/migrations", text)
        self.assertIn("COPY console/dist", text)
        self.assertNotRegex(text, r"(?m)^USER\s+(root|0)\b")
        self.assertNotIn("operator.key", text)

    def test_worker_dockerfile(self) -> None:
        text = _read(DEPLOY / "docker" / "worker.Dockerfile")
        self.assertIn("python:3.12-alpine", text)
        self.assertIn("USER 10001:10001", text)
        self.assertIn("psycopg", text)
        self.assertIn("aegis.worker", text)
        self.assertIn("AEGIS_KEY_PATH=/run/secrets/operator.key", text)
        self.assertNotRegex(text, r"(?m)^USER\s+(root|0)\b")
        self.assertNotIn("COPY . ", text)
        self.assertNotIn("COPY .\n", text)
        self.assertNotIn("operator.key /app", text)

    def test_console_dockerfile(self) -> None:
        text = _read(DEPLOY / "docker" / "console.Dockerfile")
        self.assertIn("node:22-alpine", text)
        self.assertIn("nginx-unprivileged", text)
        self.assertIn("USER 101:101", text)
        self.assertIn("HEALTHCHECK", text)
        self.assertIn("npm run build", text)
        # The runtime image upgrades Alpine packages as a temporary build user,
        # then drops to UID 101; the final USER instruction must stay non-root.
        users = re.findall(r"(?m)^USER\s+(\S+)", text)
        self.assertTrue(users, "expected at least one USER instruction")
        self.assertEqual(users[-1], "101:101")

    def test_nginx_conf_disables_sse_buffering(self) -> None:
        text = _read(DEPLOY / "docker" / "console-nginx.conf")
        self.assertIn("proxy_buffering off", text)
        self.assertIn("proxy_pass http://controlplane:8080", text)
        self.assertIn("Content-Security-Policy", text)


class ComposeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read(DEPLOY / "docker-compose.yml")

    def test_services_present(self) -> None:
        for service in ("postgres:", "controlplane:", "worker:", "console:"):
            self.assertIn(service, self.text)
        self.assertIn("pgvector/pgvector:pg16", self.text)

    def test_ports_bind_loopback_only(self) -> None:
        ports = re.findall(r'-\s+"([^"]+)"', self.text)
        published = [p for p in ports if re.match(r"^[0-9.:]+:\d+$", p)]
        self.assertTrue(published, "expected published ports")
        for port in published:
            self.assertTrue(port.startswith("127.0.0.1:"), f"port not loopback-bound: {port}")
        # Compose publishes must never bind all host interfaces. Container-internal
        # listen addresses (for example AEGIS_LISTEN_ADDR: 0.0.0.0:8080) are fine.
        self.assertNotRegex(self.text, r'(?m)^\s+-\s+"0\.0\.0\.0:')

    def test_hardened_containers(self) -> None:
        self.assertGreaterEqual(self.text.count("read_only: true"), 3)
        self.assertGreaterEqual(self.text.count("no-new-privileges:true"), 3)
        self.assertIn("cap_drop:", self.text)
        self.assertIn("- ALL", self.text)
        self.assertIn("healthcheck:", self.text)

    def test_key_stays_on_worker(self) -> None:
        services = self.text.split("  controlplane:")[1].split("  worker:")[0]
        self.assertNotIn("AEGIS_KEY_PATH", services)
        self.assertNotIn("operator_key", services)
        worker = self.text.split("  worker:")[1].split("  console:")[0]
        self.assertIn("AEGIS_KEY_PATH", worker)
        self.assertIn("operator_key", worker)
        self.assertIn("AEGIS_GITHUB_TOKEN", worker)
        self.assertIn("secrets:", self.text)

    def test_passwords_are_required_not_defaulted(self) -> None:
        self.assertIn("${POSTGRES_PASSWORD:?", self.text)
        self.assertIn("${AEGIS_BOOTSTRAP_ADMIN_PASSWORD:?", self.text)


class KubernetesTest(unittest.TestCase):
    def _yaml(self, name: str) -> str:
        return _read(DEPLOY / "k8s" / name)

    def test_all_yaml_docs_have_kind_and_api_version(self) -> None:
        for name in REQUIRED_FILES:
            if not name.startswith("k8s/") or not name.endswith(".yaml"):
                continue
            docs = _docs(self._yaml(Path(name).name))
            self.assertTrue(docs, f"{name} has no documents")
            for doc in docs:
                if name.endswith("kustomization.yaml"):
                    self.assertIn("apiVersion:", doc)
                    self.assertIn("kind: Kustomization", doc)
                    continue
                self.assertIn("apiVersion:", doc, name)
                self.assertIn("kind:", doc, name)

    def test_secret_example_is_placeholder_only(self) -> None:
        text = self._yaml("02-secret.example.yaml")
        self.assertIn("CHANGE_ME", text)
        self.assertIn("REPLACE_WITH", text)
        self.assertIn("TEMPLATE ONLY", text)
        self.assertNotIn("operator.key: \"[0-9a-f]", text)
        kustomization = self._yaml("kustomization.yaml")
        resources = re.findall(r"(?m)^\s+-\s+(\S+)", kustomization)
        self.assertNotIn("02-secret.example.yaml", resources)
        for item in resources:
            self.assertTrue((DEPLOY / "k8s" / item).is_file(), f"kustomization references missing {item}")

    def test_pod_security_restricted(self) -> None:
        combined = "\n".join(
            self._yaml(name)
            for name in (
                "03-postgres.yaml",
                "04-controlplane.yaml",
                "05-worker.yaml",
            )
        )
        self.assertIn("runAsNonRoot: true", combined)
        self.assertIn("readOnlyRootFilesystem: true", combined)
        self.assertIn("allowPrivilegeEscalation: false", combined)
        self.assertIn("seccompProfile:", combined)
        self.assertIn("type: RuntimeDefault", combined)
        self.assertIn("drop:", combined)
        self.assertIn("- ALL", combined)
        self.assertGreaterEqual(combined.count("drop:"), 3)
        namespace = self._yaml("00-namespace.yaml")
        self.assertIn("pod-security.kubernetes.io/enforce: restricted", namespace)

    def test_controlplane_probes_and_limits(self) -> None:
        text = self._yaml("04-controlplane.yaml")
        self.assertIn("path: /readyz", text)
        self.assertIn("path: /healthz", text)
        self.assertIn("readinessProbe:", text)
        self.assertIn("livenessProbe:", text)
        self.assertIn("resources:", text)
        self.assertIn("limits:", text)
        self.assertIn("requests:", text)
        self.assertIn("automountServiceAccountToken: false", text)
        self.assertIn("runAsUser: 10001", text)
        self.assertNotIn("operator.key", text)

    def test_worker_mounts_key_read_only_and_no_automount(self) -> None:
        text = self._yaml("05-worker.yaml")
        self.assertIn("AEGIS_KEY_PATH", text)
        self.assertIn("operator.key", text)
        self.assertIn("readOnly: true", text)
        self.assertIn("defaultMode: 0400", text)
        self.assertIn("automountServiceAccountToken: false", text)
        self.assertIn("runAsUser: 10001", text)
        self.assertIn("resources:", text)

    def test_network_policy_default_deny(self) -> None:
        text = self._yaml("06-networkpolicy.yaml")
        self.assertIn("default-deny-all", text)
        self.assertIn("policyTypes:", text)
        self.assertIn("- Ingress", text)
        self.assertIn("- Egress", text)
        self.assertIn("allow-worker-egress-postgres", text)
        self.assertIn("allow-dns-egress", text)
        self.assertIn("port: 5432", text)
        self.assertIn("port: 8080", text)

    def test_kustomization_lists_resources(self) -> None:
        text = self._yaml("kustomization.yaml")
        self.assertIn("kind: Kustomization", text)
        for name in (
            "00-namespace.yaml",
            "01-configmap.yaml",
            "03-postgres.yaml",
            "04-controlplane.yaml",
            "05-worker.yaml",
            "06-networkpolicy.yaml",
        ):
            self.assertIn(f"- {name}", text)

    def test_no_real_secret_files_in_repo(self) -> None:
        self.assertFalse((DEPLOY / "secrets" / "operator.key").exists())
        self.assertFalse((DEPLOY / ".env").exists())


class ObservabilityTest(unittest.TestCase):
    def test_otel_collector_config(self) -> None:
        text = _read(DEPLOY / "observability" / "otel-collector.yaml")
        for key in ("receivers:", "processors:", "exporters:", "service:", "pipelines:"):
            self.assertIn(key, text)
        self.assertIn("otlp:", text)
        self.assertIn("4318", text)
        self.assertIn("memory_limiter:", text)
        self.assertIn("batch:", text)
        self.assertIn("attributes/redact:", text)

    def test_grafana_dashboard_is_valid_json(self) -> None:
        data = json.loads(_read(DEPLOY / "observability" / "grafana-dashboard.json"))
        self.assertIsInstance(data, dict)
        self.assertIn("title", data)
        self.assertIn("panels", data)
        panels = data["panels"]
        self.assertGreaterEqual(len(panels), 8)
        ids = set()
        exprs: list[str] = []
        for panel in panels:
            self.assertIn("id", panel)
            self.assertIn("title", panel)
            self.assertIn("type", panel)
            self.assertNotIn(panel["id"], ids)
            ids.add(panel["id"])
            targets = panel.get("targets") or []
            self.assertTrue(targets, f"panel without targets: {panel.get('title')}")
            for target in targets:
                self.assertTrue(target.get("expr"))
                exprs.append(target["expr"])
        joined = "\n".join(exprs)
        for metric in (
            "aegis_runs_total",
            "aegis_findings_by_status",
            "aegis_denials_total",
            "aegis_queue_depth",
            "aegis_outbox_lag_seconds",
            "aegis_http_requests_total",
        ):
            self.assertIn(metric, joined)

    def test_prometheus_alerts(self) -> None:
        text = _read(DEPLOY / "observability" / "prometheus-alerts.yaml")
        self.assertIn("kind: PrometheusRule", text)
        self.assertIn("groups:", text)
        for alert in (
            "AegisScopeDenialSpike",
            "AegisQueueBacklog",
            "AegisOutboxLag",
            "AegisHighErrorRate",
            "AegisPendingApprovalsAge",
        ):
            self.assertIn(f"alert: {alert}", text)
        self.assertIn("expr:", text)
        self.assertIn("severity:", text)
        self.assertIn("summary:", text)


if __name__ == "__main__":
    unittest.main()
