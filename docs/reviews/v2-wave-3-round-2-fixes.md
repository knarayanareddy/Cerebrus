# Wave 3 (V2-07..V2-10) — Round 2 fixes record

Date: 2026-12-30. Scope: fixes for round-2 findings in
`v2-wave-3-round-2-{security,assurance,product}.md`. Round-2 Security and Assurance
critics returned `NO FURTHER REQUIRED CHANGES` (optional Low notes only). Product
returned `CHANGES REQUIRED` for three doc-consistency Medium findings; this record
covers those fixes and the optional Low notes.

## Medium findings fixed

| ID | Fix | Evidence |
|---|---|---|
| PROD2-1 (Medium) | `README.md` layer (b) now says a draft container manifest exists under `deploy/docker/browser/` but is unbuilt and unverified here, and that the tool returns `BROWSER_UNAVAILABLE` without a configured driver. | `grep -n "none is shipped\|no browser driver" README.md` returns only the VM environment note ("no configured browser driver"). |
| PROD2-2 (Medium) | `README.md` browser note and `docs/ARCHITECTURE_V2.md` now say "draft browser driver container manifest" and state it is not a claim of hardened runtime posture; the container runtime must supply isolation. `docs/ROADMAP_V2.md` V2-10 plan wording no longer says "hardened" and adds a "Delivered in Wave 3 as" paragraph matching the code. | `grep -rn -i "hardened" README.md docs/ARCHITECTURE_V2.md docs/ROADMAP_V2.md deploy/README.md deploy/docker/browser/Dockerfile` returns only negated disclaimers. |
| PROD2-3 (Medium) | `AGENTS.md` rule 4 now lists the trusted proof tools `proof.lab_demo` and Wave 3 `proof.harness` with all checks (two distinct proof actions and actors, valid evidence, `impact_demonstrated: true`, `cleanup: sandbox_destroyed`, matching rule/asset/finding, never weaken). | `grep -n "proof.lab_demo" AGENTS.md` shows both tools; matches `aegis/findings.py` `PROOF_TOOLS`. |

## Low notes

| ID | Disposition |
|---|---|
| PROD2-L1 | `docs/reviews/v2-wave-3-loop-summary.md` is written before closure/merge, so the README/roadmap links resolve. |
| PROD2-L2 | Resolved with the "Delivered in Wave 3 as" note in `docs/ROADMAP_V2.md` V2-10 (see PROD2-2). |
| PROD2-L3 | `docs/adr/0014-planner-state-models.md` now lists the typed tables in `0003_planner.sql` and states `intent_executions` has no dedicated typed table yet and uses the generic `PgStore` document collection. |
| Security L-1 / L-2 | Recorded as residual Low notes: `intent_executions` stores handler results verbatim without redaction/size cap; `record_execution` is an internal engine method and mints no trust. Neither blocks Wave 3 closure. |
| Security L-3 | Recorded as residual Low: version probe uses substring match; boundary-aware comparison can be added if real tool strings prove ambiguous. |
| Assurance L-1 / L-2 / L-3 | Recorded in the loop summary: crash window before execution record write; no typed PG table for `intent_executions` yet; external operator-supplied browser drivers are trusted for their own origin checks. |
| Assurance L-4 / Security L-4 | PostgreSQL/pgvector execution and Docker/browser/real-tool/CI checks remain explicitly unverified here. |

## Verification after round-2 fixes

- No code or test changed after the round-2 full-suite run (`Ran 989 tests`,
  `OK (skipped=32)`, exit 0 with `/opt/homebrew/bin/python3.13`); only docs and
  `AGENTS.md` changed. The grep acceptance checks above pass.
- PostgreSQL/pgvector, Docker images, real browser/Chromium, external tool binaries,
  live embeddings/providers/Neo4j/GitHub and CI remain **not verified here**.
