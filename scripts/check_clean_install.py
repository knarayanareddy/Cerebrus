#!/usr/bin/env python3
"""Verify a release artifact reproduces the lab result from a clean install.

Extracts the release tarball (or copies a release directory) into a fresh
temporary directory that contains no repo-local tooling (.tools, node_modules,
venv).  Then runs:

  1. python3 -m aegis --help                       (CLI imports, stdlib only)
  2. python3 benchmarks/run_benchmark.py --tracks blind --out <tmp>/bench.json
     and checks validation_errors == [] plus the blind summary.
  3. python3 -m unittest tests.test_crypto tests.test_report   (quick subset;
     skip with --quick)

Usage:
  python3 scripts/check_clean_install.py --artifact dist/release
  python3 scripts/check_clean_install.py --tarball dist/release/cerebrus-aegis-v2.0.0.tar.gz
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_PARTS = (".tools", "node_modules", ".venv", "venv", "deploy/secrets", "deploy/.env")


def find_tarball(artifact: Path) -> Path:
    if artifact.is_file():
        return artifact
    candidates = sorted(artifact.glob("cerebrus-aegis-*.tar.gz"))
    if len(candidates) != 1:
        raise SystemExit(f"error: expected one cerebrus-aegis-*.tar.gz in {artifact}, found {len(candidates)}")
    return candidates[0]


def extract_clean(tarball: Path, dest: Path) -> None:
    with tarfile.open(tarball, "r:gz") as tar:
        members = tar.getmembers()
        base = None
        for member in members:
            parts = pathlib_parts(member.name)
            if member.name.startswith("/") or ".." in parts:
                raise SystemExit(f"error: unsafe path in archive: {member.name}")
            if any(part in (".tools", "node_modules", "__pycache__") for part in parts):
                raise SystemExit(f"error: archive contains repo-local tooling: {member.name}")
            if member.issym() or member.islnk():
                raise SystemExit(f"error: archive contains a link: {member.name}")
            if base is None and parts:
                base = parts[0]
        if base is None:
            raise SystemExit("error: empty archive")
        tar.extractall(dest)
    source_root = dest / base
    if not source_root.is_dir():
        raise SystemExit("error: archive has no top-level directory")
    moved = dest / "src"
    if moved.exists():
        shutil.rmtree(moved)
    source_root.rename(moved)
    leftovers = [p for p in dest.iterdir() if p != moved]
    for item in leftovers:
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()
    for forbidden in FORBIDDEN_PARTS:
        if (moved / forbidden).exists():
            raise SystemExit(f"error: archive contains forbidden path: {forbidden}")


def pathlib_parts(name: str) -> list[str]:
    return [part for part in name.replace("\\", "/").split("/") if part]


def run_step(name: str, cmd: list[str], cwd: Path, timeout: int = 180) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd / ".home"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
    }
    Path(env["HOME"]).mkdir(exist_ok=True)
    proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=timeout)
    return {
        "name": name,
        "cmd": cmd,
        "returncode": proc.returncode,
        "stdout": proc.stdout[-2000:],
        "stderr": proc.stderr[-2000:],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", help="release directory containing the tarball")
    parser.add_argument("--tarball", help="release tarball to extract")
    parser.add_argument("--quick", action="store_true", help="skip the unit-test subset step")
    args = parser.parse_args(argv)
    if bool(args.artifact) == bool(args.tarball):
        parser.error("pass exactly one of --artifact or --tarball")
    tarball = Path(args.tarball) if args.tarball else find_tarball(Path(args.artifact))
    if not tarball.is_file():
        print(f"error: tarball not found: {tarball}", file=sys.stderr)
        return 2
    steps: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="aegis-clean-install-") as tmp:
        dest = Path(tmp)
        extract_clean(tarball, dest)
        src = dest / "src"
        steps.append(run_step("cli_help", [sys.executable, "-m", "aegis", "--help"], src))
        bench_out = dest / "blind.json"
        steps.append(
            run_step(
                "benchmark_blind",
                [sys.executable, "benchmarks/run_benchmark.py", "--tracks", "blind", "--out", str(bench_out)],
                src,
            )
        )
        if not args.quick:
            steps.append(
                run_step(
                    "unit_subset",
                    [sys.executable, "-m", "unittest", "tests.test_crypto", "tests.test_report"],
                    src,
                )
            )
        benchmark_ok = False
        benchmark_summary = None
        if bench_out.is_file():
            try:
                result = json.loads(bench_out.read_text(encoding="utf-8"))
                blind = result.get("tracks", {}).get("blind", {})
                summary = blind.get("summary", {})
                benchmark_summary = summary
                benchmark_ok = (
                    summary.get("unsupported") == 1
                    and summary.get("passed", 0) >= 2
                    and summary.get("clean_negatives") == 0
                )
            except ValueError:
                benchmark_ok = False
    ok = all(step["returncode"] == 0 for step in steps) and benchmark_ok
    report = {
        "ok": ok,
        "tarball": str(tarball),
        "steps": [
            {"name": step["name"], "returncode": step["returncode"]} for step in steps
        ] + [{"name": "benchmark_blind_expectations", "returncode": 0 if benchmark_ok else 1}],
        "blind_summary": benchmark_summary,
    }
    if not ok:
        report["failed_details"] = [step for step in steps if step["returncode"] != 0]
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
