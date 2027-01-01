# Third-Party Notices

Date: 2026-12-29. Cerebrus — AEGIS is licensed under Apache-2.0 (`LICENSE`). It does not
copy code from Decepticon, PentAGI, ARTEX or Strix (see `docs/LICENSE_DECISION.md` and
`docs/PROVENANCE.md`). The components below are used by the Go control plane, the React
console, the optional PostgreSQL adapters, the deployment examples, and the local test
toolchain. Versions are pinned in `controlplane/go.sum`, `console/package-lock.json` and the
Dockerfile base-image tags. Verify licence texts from the upstream projects before a
production redistribution; this table records the licences as published at the time of
writing.

## Go control plane (`controlplane/`)

| Module | Version | Licence | Use |
|---|---|---|---|
| `github.com/jackc/pgx/v5` | v5.7.2 | MIT | PostgreSQL driver and pool |
| `github.com/jackc/puddle/v2` | v2.2.2 | MIT | Connection pool (pgx dependency) |
| `github.com/jackc/pgpassfile` | v1.0.0 | MIT | pgx dependency |
| `github.com/jackc/pgservicefile` | v0.0.0-20240606120523-5a60cdf6a761 | MIT | pgx dependency |
| `golang.org/x/crypto` | v0.31.0 | BSD-3-Clause | scrypt password hashing |
| `golang.org/x/text` | v0.21.0 | BSD-3-Clause | pgx dependency |
| `golang.org/x/sync` | v0.10.0 | BSD-3-Clause | pgx dependency |
| `github.com/graphql-go/graphql` | v0.8.1 | MIT | Read-only GraphQL endpoint |

## Python optional adapters and tests

| Component | Version | Licence | Use |
|---|---|---|---|
| `psycopg[binary]` | 3.3.x (optional) | LGPL-3.0-only | PostgreSQL store, pgvector memory and worker adapter; imported lazily, not required by the core |
| `pgserver` (test venv only, not shipped) | PostgreSQL 16.2 + pgvector 0.6.2 | PostgreSQL Licence | Real PostgreSQL+pgvector test fixture in this VM |
| `PyYAML` (test venv only, not shipped) | — | MIT | Optional YAML validation in manual checks; tests use stdlib structural checks |

The Python core (`aegis/`, CLI, deterministic agents, crypto, sandbox, remediation, MCP,
skills, baseline, telemetry) uses only the Python 3.12 standard library.

## React console (`console/`)

| Package | Version | Licence | Use |
|---|---|---|---|
| `react`, `react-dom` | ^18.3.1 | MIT | UI runtime |
| `vite` | ^6.0.7 | MIT | Build tool |
| `@vitejs/plugin-react` | ^4.3.4 | MIT | Vite React plugin |
| `typescript` | ^5.7.2 | Apache-2.0 | Type checking and build |
| `@types/react`, `@types/react-dom` | ^18.3.x | MIT | Type definitions |

## Container images and deployment examples (`deploy/`)

| Image | Licence / source | Notes |
|---|---|---|
| `pgvector/pgvector:pg16` | PostgreSQL Licence; pgvector is PostgreSQL Licence | Example database image; pin by digest for production |
| `golang:1.27.5-trixie` (build stage), `gcr.io/distroless/static-debian12:nonroot` (runtime) | Go BSD-3-Clause; Apache-2.0 and Debian DFSG (distroless runtime) | See `deploy/docker/controlplane.Dockerfile`; built in GitHub Actions CI |
| `python:3.12-alpine` | PSF Licence; Alpine image licences (various free licences) | Worker base; built in GitHub Actions CI |
| `node:22-alpine` (build stage), `nginxinc/nginx-unprivileged:1.31.7-alpine3.24` (optional runtime) | MIT; BSD-2-Clause | See `deploy/docker/console.Dockerfile`; built in GitHub Actions CI |
| OpenTelemetry Collector, Prometheus, Grafana | Apache-2.0 / Apache-2.0 / AGPL-3.0 | Only configuration files are in `deploy/observability/`; images are not vendored |

## Upstream projects (inspiration only, no code copied)

Decepticon (Apache-2.0), PentAGI (MIT plus separate EULA), ARTEX (AGPL-3.0), Strix
(Apache-2.0). Their documentation was used as design input. ARTEX code must never be copied
into this repository. See `docs/LICENSE_DECISION.md`, `docs/PROVENANCE.md` and
`docs/pinned-sources.lock` (upstream snapshots pinned by commit SHA, observed 2026-12-29T23:17:26Z; no code, prompt or skill was imported).

## Trademarks

Project names belong to their respective owners. Cerebrus is not affiliated with or endorsed
by any upstream project or third-party vendor.
