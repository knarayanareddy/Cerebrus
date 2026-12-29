# Cerebrus — AEGIS Console

React + TypeScript operator console for the AEGIS v1.0 control plane. It uses only
`react`, `react-dom`, Vite, and TypeScript. There is no chart or UI framework.

The console talks to the Go control plane on the same origin under `/api/v1` and
`/api/v1/events/stream` (Server-Sent Events). It never holds the operator signing
key. Approvals, finding transitions, remediation, and retest requests are queued as
jobs; the Python worker holds the key and executes them.

## Build and run

```bash
cd console
npm install
npm run build          # typecheck + production build to console/dist
npm run typecheck      # tsc --noEmit
npm test               # node --test tests/*.test.ts
```

Development (Vite on loopback, proxies `/api` to `http://127.0.0.1:8080`):

```bash
npm run dev
```

The Go control plane serves the built `console/dist` directory when
`AEGIS_CONSOLE_DIR` points at it. If the directory is missing, the server responds
with an honest 503 on `/`; the REST API still works.

## Views

- **Login** — username/password against `POST /api/v1/auth/login`. The session token
  lives in `sessionStorage` for the tab only and is cleared on 401 or logout.
- **Dashboard** — engagement totals, findings by severity and status, recent runs,
  and a live event ticker fed by SSE.
- **Runs** — run manifests with status, exit code, counts, coverage ledger, denied
  actions, pending approvals, incomplete reasons, and limitations. Operators and
  admins can enqueue a run with a pasted approved RoE JSON (`source asset`, `source
  root`, optional target URL, fail-on severity, optional evidence encryption), then
  watch the worker job status. Operators and admins can request pause, resume, or
  cancel.
- **Findings** — filter by status, severity, or text. The detail view shows proof
  level, evidence references, history, human-requestable lifecycle moves for the
  current role, remediation/retest forms, and remediation records. Automated moves
  (`TRIAGE → VALIDATED` from the Verifier and `RETEST_REQUIRED → FIXED` from the
  retest worker) are shown as explained notes, never as manual buttons; the API
  rejects them with `409 TRANSITION_REQUIRES_AUTOMATION`.
- **Approvals** — stored actions with outcomes. Approvers and admins can queue an
  approval job with `standard` or `strong` strength and a TTL of 1–3600 seconds.
  Signed approvals are listed separately. Every queued job shows live status
  (queued/running/done/failed) with the worker error; operators and admins can
  retry a failed job.
- **Users & tokens** (admin only) — list users, create users (password minimum 12
  characters), list API tokens per user, create tokens (raw value shown once and
  never stored in plaintext), and revoke tokens.
- **Agent tree** — the asset and exploration graph from
  `/api/v1/engagements/{id}/graph` rendered as an accessible nested tree (no canvas
  library). Cycles are marked, and the raw edge list is available in a details block.
- **Coverage** — the coverage ledger with counts per state, notes, evidence refs,
  and history.
- **Remediations** — patch records with root cause, assumptions, behavior changes,
  tests added, residual risk, verification checks, the unified diff in an escaped
  `<pre>`, and draft PR data. AEGIS never merges or deploys.

## Job status and automation rules

Actions queued through the console return a `job_id`. `JobStatus` polls
`GET /api/v1/jobs/{id}` (handling both `{job: {...}}` and flat job objects) until the
job reaches `DONE`, `FAILED`, or `CANCELLED`, then refreshes the view. If the status
endpoint is not available the console shows an honest queued state instead of
inventing a result. `POST /api/v1/jobs/{id}/retry` is offered for failed jobs to
operators and admins.

## Safety notes

- React renders all server data as text. The app does not use
  `dangerouslySetInnerHTML` or `eval`.
- The SSE token is the short-lived session token passed as a query parameter because
  `EventSource` cannot set headers. It is not written anywhere except
  `sessionStorage`.
- The UI hides controls a role cannot use, but the server enforces RBAC on every
  route. Hiding a button is not the security boundary.
- Error states show only the API error code and message. The server redacts
  sensitive values before they reach the browser.

## Verified in this environment

`npm run build`, `npm run typecheck`, and `npm test` (8 unit tests) were run in the
chat VM. A partial browser click-through was done against a live Go control plane,
real PostgreSQL 16 + pgvector (`pgserver`) and the Python worker, using the chat
preview hostname:

- Viewed/used: login as bootstrap admin, Dashboard, New run (approved Ed25519 RoE,
source asset/root, loopback URL, evidence encryption enabled) with job status polled
to `DONE` and the run listed `COMPLETED`/exit `2`, Findings list (12 findings) and
detail (proof, evidence, history, remediation form, automation-only moves hidden),
Agent tree after a reload (26 nodes/49 edges), Approvals and Users & tokens views
rendering.
- Found and fixed: the engagement picker stayed empty after a run created the
engagement. `src/App.tsx` now refreshes the engagement list every 4 s while signed
in. The fix was typechecked, built and unit-tested; the refreshed picker was not
re-clicked in the browser after the rebuild.
- Not verified in the browser: submitting approval/remediation/retest jobs, visual
polish at other screen sizes, and browser-native clicks on table links (JS/hash
navigation worked; the remote browser tool's click coordinates were offset).
