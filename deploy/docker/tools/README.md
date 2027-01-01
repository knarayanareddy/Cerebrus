# Pinned external tool metadata (V3-05)

Date: 2026-12-31.

Each `*.json` file in this directory is the manifest metadata for one pinned
external tool wrapper in `aegis/tool_manifests.py`. The wrappers pass strict
argv through `aegis.sandbox.run_sandboxed` and verify the pinned version before
execution. Raw stdout/stderr is parsed by the versioned parsers in
`aegis/tool_parsers.py` (`aegis-tool-parser-v1`); parse errors, truncation and
timeouts mark coverage incomplete.

## Honest status

- The dedicated tool runtime image(s) for Nuclei, sqlmap, Semgrep and nmap are
  **not built in this environment**. These files are metadata only and do not
  claim a built or scanned image.
- No real `nuclei`, `sqlmap`, `semgrep` or `nmap` binary was executed in this
  VM. Tests inject fake sandbox runners and golden output fixtures.
- `semgrep-rules/taint-rules.yml` is an **unexecuted draft taint rule pack**.
  It is not wired to any runtime argv, has no version lock or digest, and is
  not built into an image. The default `semgrep.scan` argv uses the Semgrep
  registry config `p/security-audit`, which is an unpinned external input
  recorded as `ruleset_version: unpinned` in parsed provenance. The stdlib
  rules in `aegis/taint_analysis.py` (`aegis-taint-v1`) run in the default
  R0/R1 code audit; the external Semgrep binary is **not executed** here.
