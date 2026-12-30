# Cerebrus — AEGIS local scale benchmark (V2-15)

Date: 2026-12-30. Contract: `aegis-scale-v1`. Script: `scripts/scale_benchmark.py`.
This file records one real local benchmark run. All numbers below come from that
run; they are not copied from another report.

**Honest boundary:** these are local CPU/stdlib/SQLite measurements on a
development Mac (Darwin arm64, 8 logical CPUs, Python 3.13.16) against
deterministic synthetic repositories. They are **not** a PostgreSQL, container,
multi-host or production scale claim, and they are not a vulnerability-discovery
quality score. Live PostgreSQL multi-worker scale remains **unverified**.

## 1. Recorded run

- Date/time (UTC): 2026-12-30T13:19:36Z (`generated_at` in the output JSON).
- Base commit: `0693437eac4eaa082c7f1fed002efc23efb1af23` (`git_dirty: true`;
  measured on the Wave 4 working tree after Round 1 fixes, before commit).
- Interpreter: CPython 3.13.16. Platform: `Darwin-25.2.0-arm64-arm-64bit-Mach-O`
  (8 logical CPUs).
- Command:

```bash
/opt/homebrew/bin/python3.13 scripts/scale_benchmark.py --out /tmp/aegis-scale.json
```

## 2. Repository digest + scan throughput

Method (from the script): one pass computes `source_tree_digest(root)` and reads
plus `scan_text()` on every `.py` file in sorted order. `runs_ms` are three
timings without `tracemalloc`; `median_ms` is their median; peak memory is a
separate pass with `tracemalloc` active. Fixture generation is not timed. The
synthetic fixtures include valid Python plus deliberate rule patterns (some
files contain `eval` and `shell=True` hits), and every fixture stays inside the
500-file / 20 MB digest cap (no truncation).

| Size | Files | Bytes | Rule hits | Timing runs (ms) | Median (ms) | Files/s | MB/s | Peak traced memory (bytes) | Digest truncated |
|---|---:|---:|---:|---|---:|---:|---:|---:|---|
| small | 10 | 21,320 | 6 | 11.717 / 10.075 / 11.122 | 11.122 | 899.12 | 1.917 | 302,872 | false |
| medium | 80 | 330,680 | 36 | 196.392 / 160.462 / 154.560 | 160.462 | 498.56 | 2.061 | 628,055 | false |
| large | 320 | 2,632,205 | 138 | 1257.446 / 1272.462 / 1262.225 | 1262.225 | 253.52 | 2.085 | 1,435,759 | false |

Digests (deterministic fixture identifiers):
small `sha256:5ade9d42cbf32ca3d7f1a6070a653aa7d1589d156c277d535f5bc0865d7bf9eb`;
medium `sha256:2009d617fcac2a4f27e3fca7549e929ffe3b07718f6afe4bbc93863f6d2cc60a`;
large `sha256:98801f980340a2d4b50140a1fd1b969bb119d719fa0f014d5b5017af52ee8674`.

## 3. Concurrent Frontier workers (local SQLite)

Method: one SQLite database file, one `Store` connection per worker thread; all
workers start together and claim/complete 150 `Frontier` intents until none
remain. Each worker has a 1 ms fixed work window per claimed intent so workers
actually overlap. Duration includes barrier wake-up and thread join.

| Worker threads | Intents | Completed | Duration (ms) | Intents/s | Total attempts | Extra attempts | Passed |
|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 150 | 150 | 577.757 | 259.62 | 150 | 0 | true |
| 2 | 150 | 150 | 537.936 | 278.84 | 150 | 0 | true |
| 4 | 150 | 150 | 541.975 | 276.77 | 150 | 0 | true |

`extra_attempts` is `total_attempts - intents` (attempts beyond one per intent). It
is not named "duplicate completions": this no-reclaim run measures attempts, and
actual duplicate remote-object completion is checked separately in the chaos
drill (`docs/DRILLS.md`, scenario 1).

Claim distribution in the recorded run: 1 worker 150/150; 2 workers 75 + 75;
4 workers 4 + 40 + 30 + 76. Throughput varies only modestly with more threads
because SQLite writes serialize through one file/writer; this is the expected
local database behavior, not evidence of linear multi-host scaling.

## 4. Reproduce and limits

- Reproduce: run the command in section 1 on a clean checkout of the recorded
  commit (the working-tree run included the Wave 4 code). Use `--sizes`,
  `--workers` and `--intents` for smaller runs, as `tests/test_scale_chaos.py` does.
- The script is stdlib only and uses temporary directories; it makes no network
  requests and needs no secrets.
- Limits: synthetic repositories only; local SQLite only; one host; CPython
  interpreter; `scan_text` is deterministic regex plus AST rules; no Docker,
  Kubernetes, PostgreSQL/pgvector, multi-host workers, remote GitHub or live
  providers. These remain unverified caps in `docs/ROADMAP_V2.md`.
