# Deploying AEGIS v1.0

This directory holds deployment assets for the Go control plane, the Python
worker, PostgreSQL 16 with pgvector, and the React console.

**Verification status in this repository:** verified here (this VM, 2026-12-30):
the Python test suite, including `tests/test_deploy_manifests.py` (structural
checks for these manifests) and `tests/test_release_artifacts.py` (workflow,
release-artifact, SBOM, verification and fake-control-plane checks).
**Not run in this VM:** `console/node_modules` is absent
so the console `npm run build` was not rerun; there is no Docker daemon, no
`kubectl` and no Kubernetes cluster, so **the images were not built and nothing
here was deployed or run in a cluster**. CI runs these checks; CI run `53199565577` on V4 head `aa3e2e96` passed
`scripts/compose_smoke.py` (Compose smoke), `scripts/kind_smoke.py` (kind
deploy with `deploy/k8s/overlays/kind`), the Playwright console suite under
`tests/e2e/` and the image build/scan job. They remain unverified locally in
this VM (no Docker daemon, no cluster). The control-plane image copies all of `migrations/` and the Go
entry point applies each `*.sql` file in sorted order (`0001_init.sql`,
`0002_job_fence.sql`, `0003_planner.sql`, `0004_identity.sql`). See `docs/RELEASE.md` for the release,
upgrade, rollback and backup/restore procedures and the recorded V2-06 cap; see
`docs/OPERATIONS.md` for MFA, SSE tickets, metrics auth, revocation, key rotation,
retention jobs and TLS. Wave 4 assets (MFA migration 0004, TLS example, metrics token,
retention/key-rotation scripts) are tested locally only and are **unverified** in a live stack here.

V4-03 sandbox boundary, backend selection (`AEGIS_SANDBOX_BACKEND` /
`AEGIS_SANDBOX_IMAGE`) and the AppArmor/SELinux scope decision are in
[`deploy/security/README.md`](security/README.md). CI job `sandbox-adversarial`
ran and passed in CI run `53199565577` on `aa3e2e96` (real Linux
preflight/adversarial checks, real rootless Podman check and real gVisor
check); those container runs were not executed in this VM.

## Components

| Component | Image / source | Notes |
|---|---|---|
| Control plane | `deploy/docker/controlplane.Dockerfile` | Go REST/SSE API, serves the built console from `console/dist`. Holds no operator key. |
| Worker | `deploy/docker/worker.Dockerfile` | Python 3.12, claims jobs from PostgreSQL, holds the operator signing key at `/run/secrets/operator.key`. |
| PostgreSQL | `pgvector/pgvector:pg16` | Shared state, append-only events/decisions, transactional outbox, job queue, pgvector memory. |
| Console (optional standalone) | `deploy/docker/console.Dockerfile` | Non-root nginx proxy. The control plane can serve the same `console/dist` directly. |
| Recording proxy (draft, Wave 3) | `deploy/docker/proxy/Dockerfile` | Loopback-only recording forward proxy (refuses `CONNECT`), enforces egress per request/redirect and writes redacted receipts. Requires `AEGIS_PROXY_SCOPE_INCLUDE`, `AEGIS_STORE_PATH`, `AEGIS_EVIDENCE_DIR`, `AEGIS_TENANT_ID`, `AEGIS_ENGAGEMENT_ID`. **Not built or run here.** |
| Browser driver (draft, Wave 3) | `deploy/docker/browser/Dockerfile` | Pinned Playwright/Chromium driver container implementing `BROWSER_DRIVER`; live view disabled by default. **Not built or run here.** |

The worker image installs `psycopg[binary]` for the PostgreSQL store. The Python
core itself stays standard-library only; `psycopg` is an optional adapter
dependency used at runtime by the worker.

## Wave 3 draft images

Both build from the repository root (they copy `aegis/` and the entrypoint from the repo tree). They were **not built or run here** (no Docker daemon); CI or a real host must build and smoke-test them:

```bash
docker build -f deploy/docker/proxy/Dockerfile -t aegis-proxy:local .
docker build -f deploy/docker/browser/Dockerfile -t aegis-browser:local .
```

The proxy entrypoint fails closed (exit 2) when its scope or persistence environment variables are missing. The browser image installs a pinned Playwright/Chromium at build time (network required) and its driver refuses cross-origin redirects; matrix/Compose wiring for these draft images is not included yet.

## Local evaluation with Compose

```bash
cd deploy
cp .env.example .env            # then edit: set strong local passwords
mkdir -p secrets
python3 -m aegis scope init \
  --out /tmp/draft.json \
  --key secrets/operator.key \
  --source-asset repo:local/vulnlab \
  --url http://127.0.0.1:8080/
chmod 600 secrets/operator.key
docker compose --env-file .env up --build
```

Open `http://127.0.0.1:3000/` for the standalone console or
`http://127.0.0.1:8080/` for the console served by the control plane. Log in
with `AEGIS_BOOTSTRAP_ADMIN_USER` and `AEGIS_BOOTSTRAP_ADMIN_PASSWORD` from your
local `.env`. The admin bootstrap only runs when the `users` table is empty.

All published ports bind to `127.0.0.1`. Do not change them to `0.0.0.0` on a
shared host. The control plane has no operator key; approvals are queued as jobs
and the worker signs them. `AEGIS_INSECURE_HTTP=1` is set for local loopback use
only; put TLS in front of the control plane for any other host.

`deploy/secrets/operator.key` and `deploy/.env` must never be committed.
`.gitignore` excludes key files, `.env`, and the secrets directory.

Create a finding, then exercise the loop:

1. Enqueue a run with `POST /api/v1/runs` and an approved RoE (the worker uses
   `AEGIS_KEY_PATH` to verify the signature).
2. Validate findings through the worker (`POST /api/v1/findings/{id}/transition`).
3. Queue remediation (`POST /api/v1/findings/{id}/remediate`) for a `VALIDATED`
   finding. The worker patches a fresh worktree, verifies it, moves the finding to
   `FIX_READY`, and optionally opens a **draft** pull request. It never merges,
   deploys, or changes review status.
4. Move `FIX_READY` to `RETEST_REQUIRED` and queue `POST /retest` with a clean
   source copy. `FIXED` needs a new completed run, fresh evidence, and a matching
   environment digest.
5. For R2/R3 actions, approve the stored action as an approver
   (`POST /api/v1/actions/{id}/approve`). The worker signs the approval with the
   operator key. Strong strength is required for R3 proof validation.

## Kubernetes

Manifests live in `deploy/k8s/` and are listed in `kustomization.yaml`.
For local/CI clusters, `deploy/k8s/overlays/kind/kustomization.yaml` points the
control-plane and worker Deployments at locally built `:ci` images. The helper
`scripts/kind_smoke.py` builds the images, creates a throwaway kind cluster,
creates the Secret out-of-band, applies the overlay and probes `/healthz`. It
was not run in the development VM (no Docker/kind).

```bash
kubectl apply -f deploy/k8s/00-namespace.yaml
# Create the real secret out-of-band; see 02-secret.example.yaml for the keys.
kubectl -n aegis create secret generic aegis-secrets \
  --from-literal=POSTGRES_USER=aegis \
  --from-literal=POSTGRES_DB=aegis \
  --from-literal=POSTGRES_PASSWORD='<strong-db-password>' \
  --from-literal=AEGIS_DATABASE_URL='postgresql://aegis:<strong-db-password>@postgres:5432/aegis?sslmode=require' \
  --from-literal=AEGIS_BOOTSTRAP_ADMIN_PASSWORD='<strong-admin-password>' \
  --from-file=operator.key=/path/to/operator.key
# Build and push the images, update the image references in 04/05, then:
kubectl apply -k deploy/k8s
```

- `02-secret.example.yaml` is a template only. It is **not** in
  `kustomization.yaml`; every value is a placeholder. Never apply it as-is.
- Replace `ghcr.io/example/aegis-controlplane:1.0.0` and
  `ghcr.io/example/aegis-worker:1.0.0` with images you built from this repository.
- `AEGIS_INSECURE_HTTP=1` is set in the example control plane manifest because
  TLS is expected to terminate at the Ingress (see `07-ingress.example.yaml`).
  Remove it if the control plane serves TLS directly or runs in a trusted
  loopback-only setup.
- The namespace enforces Pod Security `restricted`. Pods run as non-root (uid
  10001), drop all capabilities, set `allowPrivilegeEscalation: false`,
  `readOnlyRootFilesystem: true`, and `seccompProfile: RuntimeDefault`.
- NetworkPolicy defaults to deny all ingress and egress, then allows DNS,
  control plane ingress on 8080, and PostgreSQL traffic from the control plane
  and worker only. External LLM and GitHub access is blocked by default; add an
  explicit 443 allowlist on the worker only if you enable those integrations.
- The bundled PostgreSQL StatefulSet is for evaluation. Use a managed PostgreSQL
  service with TLS, backups, and HA for production. The bundled PVC uses the
  cluster default storage class; set `storageClassName` if your cluster has none.
- Both deployments use `strategy: Recreate` and a ReadWriteOnce PVC for run
  outputs and evidence. Scale the worker carefully: the RWO volume cannot be
  mounted by pods on different nodes. Use a shared ReadWriteMany volume or
  object storage before scaling beyond one replica.
- The worker uses `/tmp` (emptyDir) for sandbox scratch. R2/R3 tools need Linux
  user namespaces on the node (the `unshare` backend); if namespaces are
  blocked, those tools fail closed with `SANDBOX_UNAVAILABLE`.

## Observability

- `observability/otel-collector.yaml` is an OpenTelemetry Collector config with
  OTLP HTTP/gRPC receivers, memory limiter, batch processor, attribute redaction,
  and debug/Prometheus exporters. Set `OTEL_EXPORTER_OTLP_ENDPOINT` on the worker
  or CLI to export spans and metrics. Telemetry is disabled by default.
- **The Go control plane does not emit OTLP spans.** It exports Prometheus
  metrics on `/metrics` and structured request logs (redacted; no secrets).
  Collect spans/metrics from the Python worker and CLI via OTLP, and scrape the
  control plane with Prometheus. `/metrics` requires an admin bearer token or
  the configured `AEGIS_METRICS_TOKEN` (set it as a placeholder in `.env` or in
  the `aegis-secrets` Secret); anonymous scrapes return 401. A sample scrape
  configuration with `authorization.credentials_file` is in
  `observability/prometheus-scrape.example.yaml` (`scrape_configs` job
  `aegis-controlplane`, `metrics_path: /metrics`, target
  `aegis-controlplane:8080`). Put TLS in front and restrict network access too.
- `observability/grafana-dashboard.json` is a valid Grafana dashboard JSON for
  the control plane metrics (`aegis_runs_total`, `aegis_findings_by_status`,
  `aegis_actions_total`, `aegis_denials_total`, `aegis_queue_depth`,
  `aegis_outbox_lag_seconds`, `aegis_http_requests_total`). Import it and select
  your Prometheus data source.
- `observability/prometheus-alerts.yaml` defines alert rules for denial spikes,
  queue backlog, outbox lag, HTTP 5xx rate, stalled approvals, and missing
  telemetry. Thresholds are lab starting points and must be tuned. Some rules
  reference `otelcol_*` metrics from the collector.

Telemetry never replaces the append-only store. Alerts and dashboards are
observability aids; the authoritative decision and evidence records live in
PostgreSQL and the evidence store.

## Honest limitations

- **Not built or deployed here.** No Docker build, `kubectl apply`, or cluster
  run happened in this VM.
- The Compose file references a local `deploy/secrets/operator.key`; create it
  before starting the worker or Compose will fail to mount the secret.
- The control plane supports one tenant (`default`) per deployment in this
  version. Multi-tenant separation relies on tenant columns in the store and must
  be verified before hosting multiple customers on one database.
- No TLS is configured in the manifests; terminate TLS at the Ingress or a
  service mesh. `deploy/tls/` has a structural nginx TLS example (not tested
  against a live nginx/certificate here).
- Browser flows use short-lived single-use SSE stream tickets
  (`POST /api/v1/events/ticket`), and `?token=` URLs are rejected. Stream tickets
  and MFA challenges are held in control-plane process memory: the example
  deployment is single-replica. Multi-replica stream routing is an open cap.
- Local accounts support TOTP MFA (`migrations/0004_identity.sql`). OIDC/SAML
  federation is **not implemented** in this wave (explicit cap).
- Operator retention (`scripts/retention_job.py`) and evidence key rotation
  (`scripts/rotate_keys.py`) jobs exist with dry-run defaults, path/symlink
  checks and tests. Backup/restore, revocation, MFA reset, retention and
  key-rotation drills on a real PostgreSQL/volume/nginx host are documented in
  `docs/OPERATIONS.md` but were not executed here; see `docs/RELEASE.md` and
  `docs/DRILLS.md` for local SQLite-only evidence and caps.
