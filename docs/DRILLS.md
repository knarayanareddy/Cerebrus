# Cerebrus — AEGIS local chaos and recovery drills (V2-15)

Date: 2026-12-30. Contract: `aegis-chaos-v1`. Script: `scripts/chaos_drill.py`.
This file records one real local drill run: **7 of 7 scenarios passed**.

**Honest boundary:** these drills use local SQLite files, local temporary
directories and one local git repository. They do **not** exercise PostgreSQL,
Docker/Compose, Kubernetes, remote GitHub, live providers or GitHub Actions.
Those stay explicit unverified caps; see section 4.

## 1. Recorded run

- Date/time (UTC): 2026-12-30T13:19:21Z (`generated_at` in the output JSON).
- Base commit: `0693437eac4eaa082c7f1fed002efc23efb1af23` (`git_dirty: true`;
  measured on the Wave 4 working tree after Round 1 fixes, before commit).
- Interpreter/platform: CPython 3.13.16, `Darwin-25.2.0-arm64-arm-64bit-Mach-O`
  (8 logical CPUs).
- Command:

```bash
/opt/homebrew/bin/python3.13 scripts/chaos_drill.py --out /tmp/aegis-chaos.json --pretty
```

## 2. Matrix

| # | Scenario | Result | Duration (ms) | Key evidence |
|---:|---|---|---:|---|
| 1 | `reclaim_storm_concurrent_workers` | pass | 45.541 | 12/12 intents completed, 0 failed, attempts_sum=15 (3 crashed claims reclaimed), 4 workers each completed work, 12 remote objects / 12 unique (0 duplicates), 12 execution records, 1 replayed object, 1 reused execution |
| 2 | `stale_fence_writes_rejected` | pass | 3.727 | 7 stale calls rejected with `STALE_FENCE`; state unchanged while claimed; fence tokens `[1, 2]`; new owner completed; stale writes after completion rejected |
| 3 | `store_reopen_restart` | pass | 8.520 | goal and encrypted evidence verified after close/reopen; active lease survived; reclaim fence 2; completed after reopen; events restored (6) |
| 4 | `clock_skew_leases` | pass | 7.112 | ahead clock reclaimed and fenced old owner (`STALE_FENCE` on old heartbeat); behind clock could not steal a valid lease (`claim` returned None); single completion |
| 5 | `expired_approval_mid_execution` | pass | 16.919 | approval expiring before execution stayed `pending_approval` (0 tool calls); valid approval ran once; replay after expiry blocked; approval expiring during in-flight handler completed once with 1 side effect and consumed approval, and replay/new actions after expiry stayed `pending_approval` with no further side effect |
| 6 | `backup_restore_roundtrip` | pass | 19.476 | SQLite online backup 32,768 bytes + 3 evidence files restored into a fresh directory; goal/run restored; artifact verified; signed encrypted bundle valid with signature; lease survived; resumed and completed |
| 7 | `duplicate_remote_object_guard` | pass | 194.031 | LocalGitForge retry returned the same commit with `replayed: true`, 1 branch, commit count unchanged, draft only, never merged/pushed; SideEffectLedger (`documents` backend) ran the handler once, replay returned the first result, different request hash rejected with `IDEMPOTENCY_KEY_REUSED` |

The output JSON also lists `unverified` items, per-worker counts, backup sizes
and bundle verification flags. No keys or test cipher keys are written to the
JSON or docs.

## 3. What each check covers

- **Reclaim storm:** three intents are claimed and abandoned at different crash
  points (before side effect, after remote object creation, after execution
  record). After lease expiry, four worker threads with separate SQLite
  connections reclaim and complete all 12 intents. A durable
  `Store.atomic_change` remote-object guard plus Frontier execution records keep
  exactly one remote object and one completion per intent.
- **Stale fences:** `Frontier.heartbeat/complete/fail/release` from the old owner
  raise `STALE_FENCE` and leave the new owner's document untouched.
- **Restart:** closing and reopening `Store` and `EvidenceStore` keeps goals,
  intents, encrypted evidence and events; the active lease still blocks a second
  worker until expiry, then reclaim bumps the fence.
- **Clock skew:** an ahead clock can reclaim an active lease, but the old owner's
  writes are fenced; a behind clock sees a valid lease and cannot steal it.
- **Approvals (mid-execution expiry):** an R2 test tool registered behind
  `ActionBroker` checks three cases: (a) an approval that expires before execution
  yields `pending_approval` with no tool call; (b) a valid approval executes once
  and cannot be replayed after expiry; (c) a controlled clock advances past
  `expires_at` inside the handler of an already-authorized action. The action
  completes exactly once with one side effect because the approval was validated
  and consumed at decision time; the approval document records `consumed_at`, and
  both a replay and a new action after expiry return `pending_approval` with no
  additional side effect. The test tool is a local manifest behind the broker; no
  real target is contacted.
- **Backup/restore:** SQLite online backup + evidence directory copy + signed
  bundle copy restored into a fresh directory; artifact hashes, bundle signature,
  state and lease fencing survive.
- **Duplicate remote guard:** local git draft branch/PR retry is idempotent and
  the durable side-effect ledger replays the first result without a second side
  effect. Live GitHub draft-PR idempotency is not run here.

## 4. Reproduce and caps

- Tests: `/opt/homebrew/bin/python3.13 -m unittest tests.test_scale_chaos` ran 4
  tests, `OK` (includes the chaos matrix and a small scale benchmark run).
- Caps (explicit, not hidden): live PostgreSQL multi-worker queue/fencing and
  side-effect ledger, Docker/Compose/kind deployment, remote GitHub draft-PR
  idempotency against a real test repo, live providers/browser/tool binaries and
  GitHub Actions runs were **not** exercised here. `docs/RELEASE.md` section 5
  keeps those as unverified until CI or a real host runs the recorded drill
  procedure.
- A clock that is ahead can trigger an early reclaim (fenced, one writer at a
  time); this drill proves no stale write or duplicate side effect, not that
  clock skew is impossible.
