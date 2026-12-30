#!/usr/bin/env python3
"""Report drift between docs/pinned-sources.lock and live upstream default branches.

Read-only: this script never modifies the lock file. It runs
`git ls-remote <url> HEAD refs/heads/<branch>` for each pinned source and compares the
observed SHAs with the pinned commit.

Usage:
    python3 scripts/check_pin_drift.py            # check all sources (network)
    python3 scripts/check_pin_drift.py --offline  # print the pinned snapshot only
    python3 scripts/check_pin_drift.py --lock PATH

Exit codes: 0 when every pinned source matches (or --offline), 1 on drift, unpinned or
lookup error, 2 on an unreadable or invalid lock file.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCK = ROOT / "docs" / "pinned-sources.lock"

# runner(url, branch, timeout) -> stdout of `git ls-remote <url> HEAD refs/heads/<branch>`
Runner = Callable[[str, str, float], str]


def load_lock(path: Path) -> list[dict]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    sources = data.get("source", [])
    if not isinstance(sources, list):
        raise ValueError("lock file has no [[source]] entries")
    return sources


def parse_ls_remote(stdout: str) -> dict[str, str]:
    refs: dict[str, str] = {}
    for line in stdout.splitlines():
        parts = line.strip().split("\t")
        if len(parts) == 2:
            refs[parts[1]] = parts[0]
    return refs


def default_runner(url: str, branch: str, timeout: float) -> str:
    proc = subprocess.run(
        ["git", "ls-remote", url, "HEAD", f"refs/heads/{branch}"],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout or "git ls-remote failed").strip()[:200])
    return proc.stdout


def check_source(source: dict, *, runner: Runner, timeout: float = 30.0) -> dict:
    name = str(source.get("name", "UNKNOWN"))
    url = str(source.get("url", ""))
    branch = str(source.get("branch", "main"))
    expected = str(source.get("commit", "")).strip()
    row = {
        "name": name,
        "url": url,
        "branch": branch,
        "expected": expected,
        "head": "",
        "branch_sha": "",
        "status": "OK",
        "detail": "",
    }
    if not expected or expected.upper() == "UNPINNED":
        row["status"] = "UNPINNED"
        row["detail"] = "no commit SHA recorded in the lock"
        return row
    try:
        stdout = runner(url, branch, timeout)
    except Exception as exc:  # noqa: BLE001 - report any lookup failure as a row
        row["status"] = "ERROR"
        row["detail"] = f"{type(exc).__name__}: {exc}"[:200]
        return row
    refs = parse_ls_remote(stdout)
    row["head"] = refs.get("HEAD", "")
    row["branch_sha"] = refs.get(f"refs/heads/{branch}", "")
    if not row["head"] or not row["branch_sha"]:
        row["status"] = "ERROR"
        row["detail"] = "git ls-remote returned no HEAD or branch ref"
    elif row["head"] != expected or row["branch_sha"] != expected:
        row["status"] = "DRIFT"
        row["detail"] = "upstream default branch moved or HEAD differs from the pinned snapshot"
    else:
        row["detail"] = "matches pinned snapshot"
    return row


def check_sources(sources: list[dict], *, runner: Runner, timeout: float = 30.0) -> list[dict]:
    return [check_source(source, runner=runner, timeout=timeout) for source in sources]


def format_report(rows: list[dict]) -> str:
    lines = []
    for row in rows:
        lines.append(f"{row['name']}: {row['status']}")
        lines.append(f"  expected: {row['expected'] or '(none)'}")
        lines.append(f"  HEAD:     {row['head'] or '(not observed)'}")
        lines.append(f"  {row['branch']}:     {row['branch_sha'] or '(not observed)'}")
        if row["detail"]:
            lines.append(f"  detail:   {row['detail']}")
    return "\n".join(lines)


def format_snapshot(sources: list[dict]) -> str:
    lines = []
    for source in sources:
        lines.append(
            f"{source.get('name', 'UNKNOWN')}: {source.get('commit', '(none)')} "
            f"({source.get('branch', 'main')}, observed {source.get('observed', 'unknown')})"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None, *, runner: Runner | None = None) -> int:
    parser = argparse.ArgumentParser(description="Report upstream pin drift (read-only).")
    parser.add_argument("--lock", default=str(DEFAULT_LOCK), help="path to pinned-sources.lock")
    parser.add_argument("--offline", action="store_true", help="print pinned snapshot; do not run git ls-remote")
    parser.add_argument("--timeout", type=float, default=30.0, help="timeout in seconds per lookup")
    args = parser.parse_args(argv)

    try:
        sources = load_lock(Path(args.lock))
    except Exception as exc:  # noqa: BLE001 - clear error, fail closed
        print(f"check_pin_drift: cannot read lock {args.lock}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    if args.offline:
        print("Pinned snapshot (offline; drift not checked):")
        print(format_snapshot(sources))
        return 0

    rows = check_sources(sources, runner=runner or default_runner, timeout=args.timeout)
    print(format_report(rows))
    bad = [row for row in rows if row["status"] != "OK"]
    if bad:
        print(
            f"\n{len(bad)} of {len(rows)} source(s) do not match the pinned snapshot: "
            + ", ".join(f"{row['name']}={row['status']}" for row in bad),
            file=sys.stderr,
        )
        print(
            "The lock was NOT modified. Re-pin deliberately with a new UTC observation "
            "timestamp if the compared claims are re-verified against the new commit.",
            file=sys.stderr,
        )
        return 1
    print(f"\nAll {len(rows)} source(s) match the pinned snapshot.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
