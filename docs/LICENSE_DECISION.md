# Licence Decision and Reuse Route

Date: 2026-12-29 (updated for v1.0). Owner: maintainers. Requires qualified legal review
before any code import from upstream projects or any public release.

## Decision

- **Project licence:** Apache License 2.0 (root `LICENSE`).
- **Reuse route:** clean-room implementation. No source code, prompts, skills, or container
  images from Decepticon, PentAGI, ARTEX, or Strix are copied into this repository.
- **What we used:** public README and documentation of the four projects, summarised in the
  AEGIS brief (`roadmap-app/src/data.ts`, `roadmap-app/src/utils/brief.ts`) and the review
  notes of the projects. Ideas, architecture patterns, and interface semantics are not
  copyrightable expression; the code here is written from scratch against our own contracts
  (`docs/ARCHITECTURE_MVP.md`, `docs/ARCHITECTURE_MVP_ADDENDUM.md`, `docs/ARCHITECTURE_V1.md`).

## Upstream licence review

| Project | Licence at review | Route | Notes |
|---|---|---|---|
| Decepticon (BitterSecurity) | Apache-2.0 | Patterns only | Attribution and NOTICE required if any code, prompt, or skill text is copied later. |
| PentAGI (vxcontrol) | MIT plus separate EULA | Patterns only | The additional EULA was reviewed and is **not** relied on. Do not copy files that the EULA covers without legal review. |
| ARTEX (BaaRai) | AGPL-3.0 | Clean-room only | AGPL code must not enter an Apache-2.0 derivative. Gate, egress, evidence, lifecycle, sandbox and retest semantics are re-implemented from the brief's descriptions and our own tests. |
| Strix (usestrix) | Apache-2.0 | Patterns only | Same as Decepticon. Managed-cloud features are not open-source and are not described as available here. |

## Third-party components in v1.0

v1.0 adds optional and separate-subproject dependencies. The full component ledger is in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md):

- Go control plane: `pgx/v5` (MIT), `graphql-go/graphql` (MIT), `golang.org/x/crypto`
  (BSD-3-Clause) and their transitive modules, pinned in `controlplane/go.sum`.
- Optional Python adapter: `psycopg[binary]` (LGPL-3.0-only), imported lazily by the
  PostgreSQL store/worker/pgvector memory. The Python core stays standard-library only.
- React console: React, Vite, TypeScript and type packages (MIT / Apache-2.0), pinned in
  `console/package-lock.json`.
- Deployment examples reference `pgvector/pgvector:pg16`, `python:3.12-alpine`, Node, Go and
  optional nginx-unprivileged images. No images are vendored; pin by digest for production.
- `pgserver` and `PyYAML` are used only in the local test venv and are not shipped.

Apache-2.0 redistribution must include the notices and licence texts for these components.
LGPL-3.0 `psycopg` is an optional, dynamically linked/imported dependency; review LGPL
obligations with counsel before distributing worker images.

## Provenance rules

1. Every module lists its inspiration in `docs/PROVENANCE.md`.
2. Upstream commits that were reviewed are pinned in `docs/pinned-sources.lock`. They are
   reference snapshots, not code reuse; no upstream code was imported. Resolve and record
   any new commit before copying code.
3. If future work copies code or text from an Apache-2.0 or MIT project, add the file to
   `docs/PROVENANCE.md` with the source URL, commit SHA, licence, and modifications, and add
   the required attribution.
4. AGPL-3.0 code must never be copied into this repository. If an AGPL-derived product route
   is ever chosen, that is a new licence decision and a new ADR.

## Signature and cryptographic note

v1.0 signs RoE, approvals, evidence bundles and skill packs with **Ed25519** (default for
new keys) or HMAC-SHA256 (compatibility). Ed25519 and ChaCha20-Poly1305 are implemented in
pure Python in `aegis/crypto.py` (RFC 8032/8439 test vectors) and need no external
dependency. They are not constant-time or side-channel hardened; see ADR-0011. A vetted
native library remains preferable for high-assurance deployments and would require a new
licence/dependency review. Evidence encryption at rest is opt-in and derives its key from
the operator key with HKDF-SHA256.

## Patent and trademark

No patent analysis has been done. Project names Decepticon, PentAGI, ARTEX, Strix and
Cerebrus belong to their respective owners. This project is not affiliated with or endorsed
by the four upstream projects or third-party vendors.
