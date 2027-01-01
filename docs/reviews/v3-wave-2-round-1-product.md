# V3 Wave 2 — Round 1 Product, Provenance & Verification Review

Date: 2027-01-01. Reviewer: fresh independent product/provenance/verification
critic. Scope: local commit `68bf7b7d` on branch
`freebuff/186f5358ba4d2835c4843a04` over base `9e82b147` (items V3-03, V3-04,
V3-05, V3-06 of `docs/ROADMAP_V3.md`). The reviewer did not implement this wave.

**VERDICT: CHANGES REQUIRED**

## 1. Ratings

| Area | Rating | Reason |
|---|---|---|
| Claim vs implementation | 5/10 | README still states that the proxy refuses `CONNECT` (no MITM), that no shipped caller enables seccomp, and that only `proof.lab_demo` can reach `IMPACT_DEMONSTRATED`; the Wave 2 tree changes all three. |
| Capability matrix and caps | 6/10 | Roadmap Wave 2 status blocks and `deploy/docker/tools/README.md` state caps clearly, but the top-level README capability matrix and "What Cerebrus does not do" section were not updated. |
| Pinned upstream sources / supply chain | 5/10 | The Semgrep rule pack is called "pinned" but is not wired to any runtime argv and has no version or digest; worker image dependencies use version ranges while the proxy pins an exact version. |
| Docs/release and operator onboarding | 5/10 | New production-mode environment variables and the proxy CA trust-store flow are not documented in README or `docs/OPERATIONS.md`. |
| Deployment, CI and provenance evidence | 5/10 | Wave 2 is committed locally at `68bf7b7d` but not pushed or CI-verified; worker/proxy/tool images are unbuilt. These caps are labeled honestly in the roadmap, but the tracker wording is stale ("uncommitted"). |
| Honest boundary (no production-ready overclaim) | 8/10 | Roadmap, review records and image comments avoid production-ready, parity and best-of-four claims and list most caps explicitly. |

## 2. Findings

### PR2-1 — High — README capability and proof-boundary claims contradict the Wave 2 tree

- **Where:** `README.md:13`, `README.md:17`, `README.md:21`, `README.md:23`,
  `README.md:249`. Changed behavior: `aegis/proxy.py:10-16,272,634-663`,
  `aegis/proof_harnesses.py:57,305-328`, `deploy/docker/worker.Dockerfile:29-38`,
  `deploy/k8s/01-configmap.yaml:12-15`.
- **Evidence (commands):**
  - `grep -n "seccomp\|MITM\|take-over\|persistent" README.md`
  - README line 13: seccomp profile and rootless runner are "not the default; no
    shipped CLI/worker/tool caller enables them yet". The Wave 2 worker image sets
    `AEGIS_SANDBOX_MODE=production`, which forces seccomp and forbids the
    insecure fallback (`aegis/sandbox.py:772-781,826`).
  - README line 17: under `aegis-proof-v2` the harnesses "cannot feed
    `IMPACT_DEMONSTRATED` (only pinned `proof.lab_demo` currently can)". Wave 2
    adds `idor_two_account` and `ssrf_callback` as `IMPACT_HARNESSES`
    (`aegis/proof_harnesses.py:57`) that can reach `IMPACT_DEMONSTRATED` on the
    pinned loopback lab after round-1 security fixes.
  - README line 23: "no MITM/TLS interception recorder (the recording proxy
    refuses `CONNECT`)". The proxy now defaults to `connect_mode="mitm"` and
    terminates `CONNECT` with an ephemeral CA (`aegis/proxy.py:10-16,272`).
  - README line 21 lists "MITM/TLS interception, persistent PTY/tmux sessions and
    operator browser take-over" as "not built"; Wave 2 ships partial MITM,
    persistent shell state (not a PTY daemon) and operator takeover/handback
    controls.
- **Why it matters:** The README is the public claim surface for the trust spine.
  It now understates both new impact-capable proof paths and the MITM capability,
  and it misstates which shipped caller enables seccomp. An assessor or operator
  relying on the README gets the wrong proof and egress boundary. `AGENTS.md`
  requires claims to match implementation.
- **Required fix:** Update the README capability matrix, the Wave 3 additions
  paragraph and the "What Cerebrus does not do" list to match the Wave 2 tree:
  partial MITM with fail-closed crypto default, `idor_two_account` and
  `ssrf_callback` as loopback-only impact-capable harnesses with their caps, the
  worker image enabling production seccomp mode, and persistent shell state
  (not PTY/tmux). Keep the existing cap wording and do not claim production
  readiness or completed V3-04/V3-06.
- **Acceptance check:** Every behavior changed by `68bf7b7d` is either described
  accurately with its cap in README or explicitly deferred; no README sentence
  says the proxy refuses `CONNECT`, that only `proof.lab_demo` can feed
  `IMPACT_DEMONSTRATED`, or that no shipped caller enables seccomp.

### PR2-2 — Medium — New production-mode environment variables and CA trust flow have no operator documentation

- **Where:** `aegis/crypto.py:85`, `aegis/sandbox.py:65-73`,
  `aegis/proxy.py:10-16`, `deploy/docker/proxy/proxy_entry.py:21-42`,
  `deploy/docker/worker.Dockerfile:36-38`, `deploy/k8s/01-configmap.yaml:12-15`.
  Documentation files not changed in the Wave 2 diff: `README.md`,
  `docs/OPERATIONS.md`, `docs/RELEASE.md`.
- **Evidence:** `grep -n "AEGIS_REQUIRE_NATIVE_CRYPTO\|AEGIS_SANDBOX_MODE\|AEGIS_PROXY_CONNECT_MODE\|AEGIS_PROXY_CA_PEM_PATH" README.md docs/OPERATIONS.md docs/RELEASE.md`
  returns no matches. These variables decide whether signing/AEAD and sandboxing
  fail closed, which mode `CONNECT` uses (`mitm` default, `refuse` fallback), and
  where the public CA PEM is written for browser trust-store import.
- **Why it matters:** Operators cannot enable or roll back the new production
  modes from documented steps. A missing CA trust-store step makes browser
  traffic fail TLS validation with no documented remedy; an unexpected
  `MITM_CRYPTO_UNAVAILABLE` or production sandbox refusal has no documented
  explanation. Onboarding and deployment docs are part of the V3-02 truthful
  capability ledger.
- **Required fix:** Add a short, explicit operator section (README deployment /
  `docs/OPERATIONS.md`) listing each new variable, its default, its fail-closed
  behavior, the worker-only application of `AEGIS_REQUIRE_NATIVE_CRYPTO` and
  `AEGIS_SANDBOX_MODE`, how to import the public CA PEM, and how to set
  `AEGIS_PROXY_CONNECT_MODE=refuse` to disable MITM. Label all of it as
  unverified in the local VM until the images build in CI.
- **Acceptance check:** A documented configuration using only repo docs can turn
  on/off each mode and explains the failure codes; docs tests and relative links
  pass.

### PR2-3 — Medium — Semgrep taint rule pack is called "pinned" but is neither wired nor pinned

- **Where:** `deploy/docker/tools/README.md:19-22`,
  `deploy/docker/tools/semgrep-rules/taint-rules.yml:1-7`,
  `aegis/tool_manifests.py:56-70,121-125`,
  `docs/ROADMAP_V3.md:252-265`.
- **Evidence:**
  - `deploy/docker/tools/README.md` says `semgrep-rules/taint-rules.yml` "is the
    pinned taint rule pack input for the Semgrep runtime".
  - `aegis/tool_manifests.py:121-125` builds `semgrep scan --json --quiet
    --config <config> --metrics=off -- <path>` with default config
    `p/security-audit`; nothing references `deploy/docker/tools/semgrep-rules/`.
  - `grep -rn "taint-rules\|semgrep-rules" aegis deploy` finds only comments and
    docs; no runtime caller, image build step, version tag or checksum covers the
    rule pack.
  - `docs/ROADMAP_V3.md:255-260` correctly caps Semgrep as not executed, but the
    tool README and rule-file header still call the pack "pinned".
- **Why it matters:** Provenance wording overstates the state of the rule pack.
  A reviewer or operator could assume the default Semgrep path uses this local
  rule set when it uses a registry config (`p/security-audit`) not recorded in
  `docs/pinned-sources.lock` or any digest. Pinned-version provenance for the
  binary (1.95.0) does not cover the ruleset.
- **Required fix:** Either wire the local rule pack into the Semgrep argv with a
  recorded digest and a pinned image path, or relabel the file and README as an
  "unexecuted draft rule pack, not wired, not digest-pinned", record the
  `p/security-audit` registry dependency as an unpinned external input in the
  cap, and add a Wave 2 cap line to `docs/ROADMAP_V3.md` V3-05 if it is not
  wired.
- **Acceptance check:** No file calls the rule pack "pinned" unless a digest or
  version lock exists and a runtime path references it; the default Semgrep
  config's provenance state is stated in docs and caps.

### PR2-4 — Low — Worker image dependency range and Wave 2 image provenance inconsistent with pinned-image policy

- **Where:** `deploy/docker/worker.Dockerfile:14,27-33`,
  `deploy/docker/proxy/Dockerfile:21`, `deploy/docker/browser/Dockerfile:24`.
- **Evidence:** `worker.Dockerfile` installs `"psycopg[binary]>=3.2,<4"` and
  `"cryptography>=44,<46"` (ranges), while the proxy image pins
  `cryptography==44.0.0` and the browser image pins `playwright==1.49.0`. Base
  images are tag-only (`python:3.12-alpine`, `python:3.12-slim`). The worker
  Dockerfile honestly states it was not built in the development VM; the roadmap
  V3-03 cap states image builds are unverified.
- **Why it matters:** Two Wave 2 images for the same native crypto dependency can
  resolve different versions, and a rebuild is not reproducible without exact
  pins or digests. This weakens SBOM/provenance consistency for the hardened
  runtime path that V3-03 introduces.
- **Required fix:** Use exact version pins (and, where feasible, base image
  digests) for worker/proxy runtime dependencies, record them in the image
  comments or a pinned requirements file, and state that image SBOM/provenance
  is not produced until CI builds them.
- **Acceptance check:** Both Dockerfiles pin the same exact `cryptography`
  version; no range operator remains in the worker runtime `pip install`;
  docs list image provenance as unbuilt/unverified.

### PR2-5 — Low — Roadmap and panel tracker say Wave 2 is "uncommitted" after commit `68bf7b7d`

- **Where:** `docs/ROADMAP_V3.md:579-585`, `docs/EXPERTS_V3.md` §5 Wave 2 row
  (`In progress (local, uncommitted/unpushed)`).
- **Evidence:** `git log --oneline -3` shows the Wave 2 tree is committed as
  `68bf7b7d`; `git status --short` is clean except for review records being
  written by the current critic round. The roadmap text says "uncommitted/unpushed
  at time of writing; not CI-verified".
- **Why it matters:** Provenance records should name the exact commit under
  review. "Uncommitted" misstates the tree and makes CI evidence linkage harder
  once the branch is pushed.
- **Required fix:** Change both entries to cite commit `68bf7b7d`, state the
  push/CI state accurately at the time of the edit, and update the Wave 2 record
  pointer to include all three round-1 critic records once they exist.
- **Acceptance check:** Roadmap §5 and `docs/EXPERTS_V3.md` §5 name `68bf7b7d`
  (or the pushed head) and do not call the tree uncommitted.

### PR2-6 — Low — Fix record uses the wrong harness identifier and point-in-time state

- **Where:** `docs/reviews/v3-wave-2-round-1-fixes.md` ("S2-1 ... `ider_two_account`").
- **Evidence:** `aegis/proof_harnesses.py:57,278-281` registers `idor_two_account`;
  `grep -n "ider_two_account"` matches only the fix record.
- **Why it matters:** A wrong identifier in the fix record makes the evidence
  trace harder to verify.
- **Required fix:** Correct the name to `idor_two_account` and record the local
  commit `68bf7b7d` and the push/CI state.
- **Acceptance check:** The identifier matches the code and tests.

## 3. What was NOT verified

- GitHub push, CI and Security runs for the Wave 2 tree (`68bf7b7d`): the tree
  was committed locally only at review time; no run ID exists for it. Wave 1
  CI/Security evidence (`f57f59a4`, runs 53026607773/53026607802) covers only
  the earlier tree.
- Docker/Compose/Kind image builds, worker/proxy containers in production mode,
  Kubernetes seccomp enforcement, rootless Podman/gVisor, AppArmor/SELinux.
- Native `cryptography` paths (TLS MITM positive handshake and native
  production crypto) — `cryptography` is not installed in this VM.
- Real Nuclei, sqlmap, Semgrep and nmap binaries or tool images; the Semgrep
  taint rule pack was not executed.
- Browser driver container, Playwright session execution, console live view.
- Live LLM, GitHub and Neo4j adapters; release workflow.
- Full Python test suite on `68bf7b7d` was not run by this reviewer; only static
  checks run here: `python3 -m unittest tests.test_release_artifacts` → 39 tests
  OK, and the grep commands cited above. `git diff --stat 9e82b147..68bf7b7d`
  shows 33 files changed, 5130 insertions, 109 deletions.

## 4. Verdict

CHANGES REQUIRED
