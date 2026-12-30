#!/usr/bin/env python3
"""Deterministic local scale benchmark for AEGIS v2 (V2-15).

Creates synthetic small/medium/large source repositories under a temporary
directory, measures a full source-tree digest plus deterministic rule scan
(throughput and peak memory) and measures concurrent Frontier claim/complete
throughput on a local SQLite store with 1, 2 and 4 worker threads.

Stdlib only. No network, no external services, no secrets. The numbers are
local CPU/SQLite measurements for the recorded run; they are not a PostgreSQL,
container or production scale claim.

Usage:
    python3 scripts/scale_benchmark.py --out /tmp/aegis-scale.json
    python3 scripts/scale_benchmark.py --out /tmp/aegis-scale.json --sizes small --workers 1,2 --intents 30
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.frontier import Frontier  # noqa: E402
from aegis.planner import GoalStore  # noqa: E402
from aegis.remediation import source_tree_digest  # noqa: E402
from aegis.store import Store  # noqa: E402
from aegis.tools import scan_text  # noqa: E402

CONTRACT = "aegis-scale-v1"
DEFAULT_SIZES: dict[str, tuple[int, int]] = {
    # name: (file_count, approximate bytes per file)
    "small": (10, 2_048),
    "medium": (80, 4_096),
    "large": (320, 8_192),
}
DEFAULT_WORKERS = (1, 2, 4)
DEFAULT_INTENTS = 150
TIMING_REPEATS = 3


class ScaleError(Exception):
    """Structural or environment error for the benchmark."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _git_info() -> tuple[str, bool]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
    }
    commit = os.environ.get("AEGIS_BENCH_COMMIT", "").strip()
    try:
        if not commit:
            commit = subprocess.run(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=5, env=env, check=True,
            ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain"],
            capture_output=True, text=True, timeout=5, env=env, check=True,
        ).stdout.strip()
        dirty = bool(status)
    except Exception:
        commit = commit or "unknown"
        dirty = True
    return commit, dirty


def _synthetic_file_text(index: int, target_bytes: int) -> str:
    """Deterministic valid Python source of roughly ``target_bytes`` bytes."""
    lines = [
        f'"""Synthetic benchmark fixture {index}. Not real application code."""',
        "",
    ]
    if index % 7 == 0:
        # A couple of known rule hits so scanning exercises match paths too.
        lines.extend([
            f"def risky_{index}(user_input):",
            "    return eval(user_input)",
            "",
            f"def shell_{index}(value):",
            '    import subprocess',
            '    return subprocess.run("echo " + value, shell=True)',
            "",
        ])
    counter = 0
    while sum(len(line) + 1 for line in lines) < target_bytes:
        lines.extend([
            f"def handler_{index}_{counter}(value):",
            f'    label = "safe-value-{index}-{counter}"',
            "    return (label, value.strip())",
            "",
            "",
        ])
        counter += 1
    return "\n".join(lines) + "\n"


def build_synthetic_repo(root: Path, *, file_count: int, target_bytes: int) -> dict:
    """Create ``file_count`` deterministic .py files under ``root``."""
    root.mkdir(parents=True, exist_ok=True)
    total_bytes = 0
    for index in range(file_count):
        bucket = f"pkg_{index // 20:02d}"
        directory = root / bucket
        directory.mkdir(exist_ok=True)
        text = _synthetic_file_text(index, target_bytes)
        path = directory / f"module_{index:04d}.py"
        path.write_text(text, encoding="utf-8")
        total_bytes += len(text.encode("utf-8"))
    return {"files_written": file_count, "bytes_written": total_bytes}


def _scan_tree_once(root: Path) -> dict:
    """Run one digest + rule scan pass over all .py files under ``root``."""
    details: dict = {}
    digest = source_tree_digest(root, details=details)
    hits = 0
    files_scanned = 0
    bytes_scanned = 0
    for path in sorted(root.rglob("*.py")):
        data = path.read_bytes()
        bytes_scanned += len(data)
        hits += len(scan_text(data.decode("utf-8", errors="replace")))
        files_scanned += 1
    return {
        "digest": digest,
        "digest_details": details,
        "files_scanned": files_scanned,
        "bytes_scanned": bytes_scanned,
        "rule_hits": hits,
    }


def benchmark_repository(
    name: str,
    *,
    file_count: int,
    target_bytes: int,
    repeats: int = TIMING_REPEATS,
) -> dict:
    """Measure one synthetic repository. Fixture generation is not timed."""
    with tempfile.TemporaryDirectory(prefix=f"aegis-scale-{name}-") as tmp:
        root = Path(tmp) / "repo"
        fixture = build_synthetic_repo(root, file_count=file_count, target_bytes=target_bytes)
        # Timing pass (no tracemalloc overhead).
        runs_ms: list[float] = []
        last: dict = {}
        for _ in range(max(1, repeats)):
            start = time.perf_counter()
            last = _scan_tree_once(root)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            runs_ms.append(round(elapsed_ms, 3))
        # Separate memory pass with tracemalloc active.
        tracemalloc.start()
        try:
            _scan_tree_once(root)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        median_ms = round(statistics.median(runs_ms), 3)
        duration_s = median_ms / 1000.0
        scanned = max(1, int(last.get("files_scanned") or 0))
        scanned_bytes = max(1, int(last.get("bytes_scanned") or 0))
        return {
            "name": name,
            "fixture": fixture,
            "files_scanned": int(last.get("files_scanned") or 0),
            "bytes_scanned": int(last.get("bytes_scanned") or 0),
            "rule_hits": int(last.get("rule_hits") or 0),
            "digest": str(last.get("digest") or ""),
            "digest_truncated": bool((last.get("digest_details") or {}).get("truncated")),
            "runs_ms": runs_ms,
            "median_ms": median_ms,
            "files_per_second": round(scanned / duration_s, 2) if duration_s > 0 else 0.0,
            "mb_per_second": round((scanned_bytes / 1_000_000.0) / duration_s, 3) if duration_s > 0 else 0.0,
            "peak_memory_bytes": int(peak),
        }


def _frontier_worker(
    db_path: str,
    tenant_id: str,
    engagement_id: str,
    worker_id: str,
    ready: threading.Barrier,
    results: dict,
    lock: threading.Lock,
    errors: list[str],
) -> None:
    store: Store | None = None
    try:
        store = Store(db_path)
        frontier = Frontier(store, lease_seconds=60.0, max_attempts=3)
        ready.wait(timeout=30)
        claimed = 0
        completed = 0
        while True:
            intent = frontier.claim(worker_id, tenant_id=tenant_id, engagement_id=engagement_id)
            if intent is None:
                break
            claimed += 1
            # A small fixed work window so concurrent workers overlap instead
            # of one thread draining the queue before others wake up.
            time.sleep(0.001)
            frontier.complete(
                intent["intent_id"], worker_id, int(intent["fence_token"]),
                result={"worker": worker_id, "ok": True},
                tenant_id=tenant_id, engagement_id=engagement_id,
            )
            completed += 1
        with lock:
            results[worker_id] = {"claimed": claimed, "completed": completed}
    except Exception as exc:  # collected and reported, never raised in a thread
        with lock:
            errors.append(f"{worker_id}: {type(exc).__name__}: {exc}")
    finally:
        if store is not None:
            store.close()


def benchmark_workers(
    *,
    workers: int,
    intents: int,
    tenant_id: str = "bench-tenant",
    engagement_id: str = "bench-engagement",
) -> dict:
    """Measure concurrent Frontier claim/complete on one SQLite file."""
    if workers < 1 or intents < 1:
        raise ScaleError("workers and intents must be positive")
    with tempfile.TemporaryDirectory(prefix="aegis-scale-workers-") as tmp:
        db_path = str(Path(tmp) / "frontier.db")
        setup = Store(db_path)
        try:
            goal = GoalStore(setup).create(
                title="scale benchmark goal",
                tenant_id=tenant_id,
                engagement_id=engagement_id,
                activate=True,
            )
            frontier = Frontier(setup, lease_seconds=60.0, max_attempts=3)
            for index in range(intents):
                frontier.add_intent(
                    goal_id=goal["goal_id"],
                    tenant_id=tenant_id,
                    engagement_id=engagement_id,
                    kind="bench",
                    tool="code.scan",
                    description=f"synthetic intent {index}",
                    parameters={},
                )
        finally:
            setup.close()
        ready = threading.Barrier(workers + 1)
        results: dict = {}
        errors: list[str] = []
        lock = threading.Lock()
        threads = [
            threading.Thread(
                target=_frontier_worker,
                args=(db_path, tenant_id, engagement_id, f"w{i}", ready, results, lock, errors),
                daemon=True,
            )
            for i in range(workers)
        ]
        for thread in threads:
            thread.start()
        # Wait until every worker has its own connection and is ready.
        ready.wait(timeout=30)
        # The barrier releases the workers together; measure until all finish.
        start = time.perf_counter()
        for thread in threads:
            thread.join(timeout=120)
        elapsed = time.perf_counter() - start
        alive = [t.name for t in threads if t.is_alive()]
        verify = Store(db_path)
        try:
            docs = verify.list("intents", tenant_id=tenant_id, engagement_id=engagement_id)
        finally:
            verify.close()
        completed = sum(1 for doc in docs if isinstance(doc, dict) and doc.get("status") == "COMPLETED")
        total_attempts = sum(int(doc.get("attempts", 0) or 0) for doc in docs if isinstance(doc, dict))
        extra_attempts = max(0, total_attempts - intents)
        duration_ms = round(elapsed * 1000.0, 3)
        return {
            "workers": workers,
            "intents": intents,
            "completed": completed,
            "duration_ms": duration_ms,
            "intents_per_second": round(intents / elapsed, 2) if elapsed > 0 else 0.0,
            "total_attempts": total_attempts,
            "extra_attempts": extra_attempts,
            "per_worker": results,
            "threads_alive_after_timeout": alive,
            "errors": errors,
            "passed": (
                not errors
                and not alive
                and completed == intents
                and extra_attempts == 0
            ),
        }


def run_scale_benchmark(
    *,
    sizes: list[str] | None = None,
    workers: list[int] | None = None,
    intents: int = DEFAULT_INTENTS,
) -> dict:
    """Run the full local benchmark and return the JSON-serializable result."""
    selected_sizes = list(sizes) if sizes is not None else list(DEFAULT_SIZES)
    selected_workers = list(workers) if workers is not None else list(DEFAULT_WORKERS)
    for size in selected_sizes:
        if size not in DEFAULT_SIZES:
            raise ScaleError(f"unknown size: {size}")
    commit, dirty = _git_info()
    repositories: dict[str, dict] = {}
    for size in selected_sizes:
        file_count, target_bytes = DEFAULT_SIZES[size]
        repositories[size] = benchmark_repository(
            size, file_count=file_count, target_bytes=target_bytes
        )
    worker_rows = [benchmark_workers(workers=count, intents=intents) for count in selected_workers]
    result = {
        "contract": CONTRACT,
        "generated_at": _utc_now(),
        "git_commit": commit,
        "git_dirty": dirty,
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "method": {
            "repository_scan": (
                "One pass computes source_tree_digest(root) and reads + scan_text() "
                "each .py file in sorted order. Timings are the median of "
                f"{TIMING_REPEATS} passes without tracemalloc; peak memory is a "
                "separate pass with tracemalloc active. Fixture generation is not timed."
            ),
            "worker_scaling": (
                "One SQLite database file, one Store connection per worker thread; "
                "all workers start together and claim/complete Frontier intents until "
                "none remain. Duration includes barrier wake-up and thread join."
            ),
            "limits": (
                "Local CPU/stdlib/SQLite only. Synthetic repositories fit inside the "
                "500-file/20 MB digest cap. Not a PostgreSQL, container or production claim."
            ),
        },
        "repositories": repositories,
        "worker_scaling": worker_rows,
    }
    result["worker_scaling_passed"] = all(row.get("passed") for row in worker_rows)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AEGIS local scale benchmark (V2-15).")
    parser.add_argument("--out", help="path to write the JSON result (default: stdout)")
    parser.add_argument("--sizes", default=",".join(DEFAULT_SIZES),
                        help="comma-separated repository sizes: small,medium,large")
    parser.add_argument("--workers", default=",".join(str(w) for w in DEFAULT_WORKERS),
                        help="comma-separated worker thread counts")
    parser.add_argument("--intents", type=int, default=DEFAULT_INTENTS,
                        help="intents per worker-scaling run")
    parser.add_argument("--pretty", action="store_true", help="indent JSON output")
    args = parser.parse_args(argv)
    try:
        sizes = [item.strip() for item in args.sizes.split(",") if item.strip()]
        workers = [int(item.strip()) for item in args.workers.split(",") if item.strip()]
        result = run_scale_benchmark(sizes=sizes, workers=workers, intents=args.intents)
    except (ScaleError, ValueError) as exc:
        print(f"scale benchmark error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(result, ensure_ascii=False, indent=2 if args.pretty else None, sort_keys=True)
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if not result.get("worker_scaling_passed", False):
        print("worker scaling check failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
