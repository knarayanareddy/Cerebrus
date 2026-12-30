# AEGIS fuzz harness (V2-14)

Date: 2026-12-30. Stdlib only. Target scope: local parsers and fail-closed
validation paths. No network, no live services, no real targets.

## Layout

- `corpora/` — versioned seed corpora (`corpus_version: 1`). Each file names one
  target and a list of input strings.
- `crashes/` — versioned crash records. A crash file stores the target name,
  the exact input bytes (hex) and a reproduction command. CI replays every
  `fuzz/crashes/*.json` before each fuzz run, so a fixed crash stays fixed.
- `run_fuzz.py` — bounded runner. It replays committed crashes, runs every seed
  corpus entry, then mutates seeds with a deterministic PRNG for a bounded
  wall-clock time and case count.

## Targets

| Target | Code under test | Fail-closed expectation |
|---|---|---|
| `url_scope` | `aegis.scope.parse_url`, `canonical_host`, `validate_relative_path`, `ScopeMatcher.check*` | Malformed input returns `None`/denied; no unhandled exception. |
| `jsonrpc` | `aegis.mcp.MCPServer.handle` JSON-RPC parsing | Invalid requests return JSON-RPC errors or `None`; no unhandled exception. |
| `manifest` | `EvidenceStore.verify_bundle` manifest parsing | Invalid bundles return `valid: false` with errors; never raise. |
| `crypto` | `aegis.crypto.ed25519_verify`, `aead_decrypt` | Bad keys/signatures/ciphertexts return `False` or raise `CryptoError`; nothing else. |

## Commands

```bash
python3 fuzz/run_fuzz.py --seconds 10
python3 fuzz/run_fuzz.py --seconds 0 --max-cases 200 --json /tmp/fuzz.json
python3 fuzz/run_fuzz.py --replay fuzz/crashes/<name>.json
```

Go seed fuzz tests live in `controlplane/internal/api/fuzz_test.go` and
`controlplane/internal/auth/fuzz_test.go`; `go test ./...` runs their seed
corpora, and CI runs bounded `-fuzz` time.

## Crash policy

1. An unexpected exception in a target writes `fuzz/crashes/crash-<hash>.json`
   and makes the runner exit non-zero.
2. Fix the defect in trusted code and add a regression test. Keep the crash
   record versioned so CI replays it on every change.
3. Do not delete a crash record to make CI pass. No crash records are committed
   from the initial run unless a real crash was observed.
4. Longer scheduled runs use the same runner with a larger `--seconds` value;
   bounded per-change runs stay short (see `.github/workflows/ci.yml` and
   `.github/workflows/security.yml`).
