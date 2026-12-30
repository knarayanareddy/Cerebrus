#!/usr/bin/env python3
"""Check Go package statement coverage against reviewed thresholds (V2-14).

Parses a ``go test -coverprofile=coverage.out`` file and fails closed when a
critical package is missing or below its documented minimum.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT_DEFAULT = Path(__file__).resolve().parents[1]
DEFAULT_THRESHOLDS = ROOT_DEFAULT / "security" / "coverage_thresholds.json"


class CoverageError(Exception):
    """Invalid profile or threshold configuration."""


def load_thresholds(path: str | Path) -> dict[str, dict[str, Any]]:
    target = Path(path)
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CoverageError(f"cannot read thresholds: {type(exc).__name__}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("packages"), dict):
        raise CoverageError("thresholds file must contain a 'packages' object")
    packages: dict[str, dict[str, Any]] = {}
    for name, spec in raw["packages"].items():
        if not isinstance(name, str) or not name:
            raise CoverageError("package names must be non-empty strings")
        if not isinstance(spec, dict):
            raise CoverageError(f"threshold for {name} must be an object")
        minimum = spec.get("minimum_percent")
        if isinstance(minimum, bool) or not isinstance(minimum, (int, float)) or not (0 <= float(minimum) <= 100):
            raise CoverageError(f"invalid minimum_percent for {name}")
        if not isinstance(spec.get("justification"), str) or not spec["justification"].strip():
            raise CoverageError(f"missing justification for {name}")
        packages[name] = spec
    if not packages:
        raise CoverageError("no package thresholds configured")
    return packages


def parse_profile(path: str | Path) -> dict[str, dict[str, int]]:
    target = Path(path)
    try:
        lines = target.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise CoverageError(f"cannot read coverprofile: {type(exc).__name__}") from exc
    stats: dict[str, dict[str, int]] = {}
    saw_mode = False
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        if line.startswith("mode:"):
            saw_mode = True
            continue
        # Go cover profile block: file.go:startLine.startCol,endLine.endCol numStmt count
        if ":" not in line:
            raise CoverageError("malformed coverprofile line")
        file_part, rest = line.rsplit(":", 1)
        fields = rest.split()
        if len(fields) != 3:
            # The file path itself may contain ':' only on unusual platforms;
            # fall back to splitting on whitespace from the right.
            parts = line.split()
            if len(parts) < 3:
                raise CoverageError("malformed coverprofile line")
            file_part = " ".join(parts[:-2])
            fields = parts[-2:]
            num_stmt, count = fields[0], fields[1]
        else:
            num_stmt, count = fields[1], fields[2]
        try:
            stmt = int(num_stmt)
            hits = int(count)
        except ValueError as exc:
            raise CoverageError("malformed coverprofile counts") from exc
        if stmt < 0 or hits < 0:
            raise CoverageError("negative coverprofile counts")
        package = Path(file_part).parent.as_posix()
        bucket = stats.setdefault(package, {"total": 0, "covered": 0})
        bucket["total"] += stmt
        if hits > 0:
            bucket["covered"] += stmt
    if not saw_mode:
        raise CoverageError("coverprofile is missing the mode line")
    return stats


def evaluate(
    profile: str | Path,
    thresholds: dict[str, dict[str, Any]],
    *,
    prefix: str = "",
) -> dict[str, Any]:
    stats = parse_profile(profile)
    if prefix:
        normalized: dict[str, dict[str, int]] = {}
        for package, bucket in stats.items():
            name = package
            if prefix and name.startswith(prefix):
                name = name[len(prefix):].lstrip("/")
            normalized[name] = bucket
        stats = normalized
    results: list[dict[str, Any]] = []
    ok = True
    for name in sorted(thresholds):
        spec = thresholds[name]
        bucket = stats.get(name)
        if bucket is None or bucket["total"] == 0:
            results.append(
                {
                    "package": name,
                    "percent": None,
                    "minimum_percent": float(spec["minimum_percent"]),
                    "ok": False,
                    "error": "MISSING_PACKAGE",
                }
            )
            ok = False
            continue
        percent = round(100.0 * bucket["covered"] / bucket["total"], 2)
        passed = percent >= float(spec["minimum_percent"])
        results.append(
            {
                "package": name,
                "covered_statements": bucket["covered"],
                "total_statements": bucket["total"],
                "percent": percent,
                "minimum_percent": float(spec["minimum_percent"]),
                "ok": passed,
            }
        )
        ok = ok and passed
    return {"ok": ok, "packages": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate Go coverage for critical packages.")
    parser.add_argument("--profile", required=True, help="path to go coverprofile output")
    parser.add_argument("--thresholds", default=str(DEFAULT_THRESHOLDS))
    parser.add_argument("--prefix", default="", help="optional package path prefix to strip")
    parser.add_argument("--json", default="", help="optional JSON report path")
    args = parser.parse_args(argv)
    try:
        thresholds = load_thresholds(args.thresholds)
        report = evaluate(args.profile, thresholds, prefix=args.prefix)
    except CoverageError as exc:
        print(f"COVERAGE_CONFIG_ERROR: {exc}", file=sys.stderr)
        return 2
    output = json.dumps(report, ensure_ascii=False, sort_keys=True)
    if args.json:
        try:
            Path(args.json).write_text(output + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"cannot write report: {type(exc).__name__}", file=sys.stderr)
            return 2
    print(output)
    if not report["ok"]:
        for item in report["packages"]:
            if not item["ok"]:
                print(
                    f"COVERAGE_BELOW_THRESHOLD: {item['package']} "
                    f"percent={item.get('percent')} minimum={item['minimum_percent']}",
                    file=sys.stderr,
                )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
