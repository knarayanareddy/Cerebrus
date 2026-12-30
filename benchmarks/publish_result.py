#!/usr/bin/env python3
"""Publish a frozen, checksummed AEGIS evaluation result (V2-12).

Takes one result JSON produced by ``benchmarks/run_benchmark.py``, validates it
against ``benchmarks/schema.json``, re-checks the per-track summary counts
(unsupported/incomplete/error stay visible), and writes an immutable copy plus
a ``.sha256`` sidecar under::

    releases/benchmarks/<version>/<suite_id>-<commit>.json

The target file is created with exclusive create (``xb``): an existing frozen
result or checksum is never overwritten.  ``--check`` verifies an existing
published result and its checksum.

Standard library only.  No network, no external targets.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.run_benchmark import summarize_cases, validate_instance  # noqa: E402

SCHEMA_PATH = ROOT / "benchmarks" / "schema.json"
DEFAULT_OUT_ROOT = ROOT / "releases" / "benchmarks"
VERSION_RE = re.compile(r"^v\d+\.\d+\.\d+(?:-rc\.\d+)?$")
COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
SUITE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
TRACK_NAMES = ("blind", "hinted")


class PublishError(Exception):
    """Raised when a result cannot be published or fails verification."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


def _is_safe_segment(value: str) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value not in (".", "..")
        and "/" not in value
        and "\\" not in value
        and "\x00" not in value
    )


def _load_schema(schema_path: Path) -> dict:
    try:
        schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PublishError("SCHEMA_UNAVAILABLE", type(exc).__name__) from exc
    if not isinstance(schema, dict):
        raise PublishError("SCHEMA_UNAVAILABLE", "schema is not an object")
    return schema


def _read_regular_json(path: Path) -> tuple[bytes, Any]:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise PublishError("RESULT_INVALID", "result path must be a regular file")
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise PublishError("RESULT_INVALID", type(exc).__name__) from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PublishError("RESULT_INVALID", "result is not valid UTF-8 JSON") from exc
    if not isinstance(data, dict):
        raise PublishError("RESULT_INVALID", "result must be a JSON object")
    return raw, data


def _validate_result(result: dict, schema: dict, *, require_clean_provenance: bool = False) -> None:
    errors = validate_instance(result, schema)
    if errors:
        raise PublishError("SCHEMA_VALIDATION_FAILED", "; ".join(errors[:5]))
    provenance = result.get("provenance")
    if not isinstance(provenance, dict):
        raise PublishError("PROVENANCE_MISSING", "result has no provenance object")
    if require_clean_provenance:
        if provenance.get("dirty") is not False:
            raise PublishError("DIRTY_TREE_REFUSED", "frozen results require a clean source tree")
        source_commit = provenance.get("source_commit")
        if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", source_commit):
            raise PublishError("PROVENANCE_INVALID", "source_commit must be a full 40-hex commit")
    suite_id = result.get("suite_id")
    if not isinstance(suite_id, str) or not SUITE_ID_RE.match(suite_id):
        raise PublishError("INVALID_SUITE_ID", str(suite_id))
    requested = result.get("tracks_requested")
    tracks = result.get("tracks")
    if not isinstance(requested, list) or not isinstance(tracks, dict):
        raise PublishError("TRACK_MISMATCH", "tracks/tracks_requested missing")
    if set(requested) != set(tracks):
        raise PublishError("TRACK_MISMATCH", "tracks_requested and tracks differ")
    for name in TRACK_NAMES:
        if name not in tracks:
            continue
        track = tracks[name]
        cases = track.get("cases") if isinstance(track, dict) else None
        if not isinstance(cases, list):
            raise PublishError("TRACK_MISMATCH", f"track {name} has no case list")
        for case in cases:
            if not isinstance(case, dict) or case.get("track") != name:
                raise PublishError("TRACK_MISMATCH", f"case track mismatch in {name}")
        expected = summarize_cases(cases)
        stored = track.get("summary")
        if stored != expected:
            raise PublishError(
                "SUMMARY_MISMATCH",
                f"track {name} summary does not match its cases",
            )
    # No aggregate score may hide unsupported/incomplete/error classes.
    for forbidden in ("score", "combined", "overall", "total_score"):
        if forbidden in result:
            raise PublishError("AGGREGATE_SCORE_FORBIDDEN", forbidden)


def _ensure_safe_out_root(out_root: Path) -> Path:
    root = Path(out_root)
    if root.is_symlink():
        raise PublishError("UNSAFE_OUT_PATH", "out root must not be a symlink")
    resolved = root.resolve()
    return resolved


def _destination(out_root: Path, version: str, suite_id: str, commit: str) -> tuple[Path, Path]:
    if not VERSION_RE.match(version):
        raise PublishError("INVALID_VERSION", version)
    if not COMMIT_RE.match(commit):
        raise PublishError("INVALID_COMMIT", commit)
    if not SUITE_ID_RE.match(suite_id):
        raise PublishError("INVALID_SUITE_ID", suite_id)
    root = _ensure_safe_out_root(out_root)
    version_dir = root / version
    if version_dir.is_symlink():
        raise PublishError("UNSAFE_OUT_PATH", "version directory must not be a symlink")
    dest = version_dir / f"{suite_id}-{commit}.json"
    sha_path = version_dir / f"{suite_id}-{commit}.json.sha256"
    for candidate in (version_dir, dest, sha_path):
        try:
            resolved = candidate.resolve(strict=False)
        except OSError as exc:
            raise PublishError("UNSAFE_OUT_PATH", type(exc).__name__) from exc
        if not resolved.is_relative_to(root):
            raise PublishError("UNSAFE_OUT_PATH", str(candidate))
    return dest, sha_path


def _summary(result: dict) -> dict:
    tracks = result.get("tracks", {})
    totals = {"unsupported": 0, "incomplete": 0, "error": 0, "failed": 0}
    per_track = {}
    for name, track in tracks.items():
        summary = track.get("summary", {})
        per_track[name] = summary
        for key in totals:
            totals[key] += int(summary.get(key, 0))
    return {"tracks": per_track, **totals}


def publish_result(
    result_path: str | Path,
    *,
    version: str,
    commit: str,
    out_root: str | Path = DEFAULT_OUT_ROOT,
    schema_path: str | Path = SCHEMA_PATH,
) -> dict:
    """Validate and publish one frozen result. Never overwrites."""
    schema_file = Path(schema_path)
    schema = _load_schema(schema_file)
    raw, result = _read_regular_json(Path(result_path))
    _validate_result(result, schema)
    suite_id = str(result["suite_id"])
    # Validate version/commit/suite path segments before provenance comparison so
    # malformed commit/version values report INVALID_* rather than a mismatch.
    dest, sha_path = _destination(Path(out_root), version, suite_id, commit)
    _validate_result(result, schema, require_clean_provenance=True)
    provenance = result["provenance"]
    source_commit = str(provenance["source_commit"])
    if not source_commit.startswith(commit):
        raise PublishError("PROVENANCE_MISMATCH", "result source_commit does not match --commit")
    expected_schema_sha = hashlib.sha256(schema_file.read_bytes()).hexdigest()
    if provenance.get("schema_sha256") != expected_schema_sha:
        raise PublishError("PROVENANCE_MISMATCH", "result schema_sha256 does not match current schema")
    runner_file = ROOT / "benchmarks" / "run_benchmark.py"
    expected_runner_sha = hashlib.sha256(runner_file.read_bytes()).hexdigest()
    if provenance.get("runner_sha256") != expected_runner_sha:
        raise PublishError("PROVENANCE_MISMATCH", "result runner_sha256 does not match current runner")
    dest, sha_path = _destination(Path(out_root), version, suite_id, source_commit[: len(commit)])
    if dest.exists() or dest.is_symlink() or sha_path.exists() or sha_path.is_symlink():
        raise PublishError("RESULT_ALREADY_PUBLISHED", str(dest))
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Re-check after mkdir in case a parent component changed.
    if dest.parent.is_symlink() or not dest.parent.resolve().is_relative_to(Path(out_root).resolve()):
        raise PublishError("UNSAFE_OUT_PATH", str(dest))
    digest = hashlib.sha256(raw).hexdigest()
    try:
        with dest.open("xb") as handle:
            handle.write(raw)
        with sha_path.open("xb") as handle:
            handle.write(f"{digest}  {dest.name}\n".encode("utf-8"))
    except FileExistsError as exc:
        # Clean up only the file this call created if the sidecar raced.
        if dest.exists() and not sha_path.exists():
            try:
                dest.unlink()
            except OSError:
                pass
        raise PublishError("RESULT_ALREADY_PUBLISHED", str(dest)) from exc
    report = {
        "result": str(dest),
        "sha256_file": str(sha_path),
        "sha256": digest,
        "version": version,
        "commit": source_commit,
        "dirty": False,
        "suite_id": suite_id,
        "contract": result["contract"],
        "tracks_requested": result["tracks_requested"],
        "summary": _summary(result),
        "immutable": True,
    }
    return report


def check_result(path: str | Path, *, schema_path: str | Path = SCHEMA_PATH) -> dict:
    """Verify a published frozen result against the schema and its .sha256."""
    schema = _load_schema(Path(schema_path))
    target = Path(path)
    raw, result = _read_regular_json(target)
    _validate_result(result, schema, require_clean_provenance=True)
    sha_path = target.with_name(target.name + ".sha256")
    if sha_path.is_symlink() or not sha_path.is_file():
        raise PublishError("CHECKSUM_MISSING", str(sha_path))
    try:
        line = sha_path.read_text(encoding="utf-8").strip().splitlines()[0]
        expected, name = line.split(None, 1)
    except (OSError, UnicodeDecodeError, ValueError, IndexError) as exc:
        raise PublishError("CHECKSUM_INVALID", "malformed checksum file") from exc
    if name.strip() != target.name:
        raise PublishError("CHECKSUM_INVALID", "checksum file names another file")
    actual = hashlib.sha256(raw).hexdigest()
    if expected != actual:
        raise PublishError("CHECKSUM_MISMATCH", f"{path}: expected {expected}, got {actual}")
    return {
        "result": str(target),
        "sha256": actual,
        "commit": result["provenance"]["source_commit"],
        "dirty": False,
        "suite_id": result["suite_id"],
        "contract": result["contract"],
        "tracks_requested": result["tracks_requested"],
        "summary": _summary(result),
        "valid": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Publish or verify a frozen AEGIS benchmark result.")
    parser.add_argument("--result", help="path to a result JSON produced by run_benchmark.py")
    parser.add_argument("--version", help="release version tag, for example v2.0.0-rc.0")
    parser.add_argument("--commit", help="git commit SHA (7-40 lowercase hex characters)")
    parser.add_argument("--out-root", default=str(DEFAULT_OUT_ROOT), help="frozen results root")
    parser.add_argument("--check", help="verify an already-published result JSON and .sha256")
    args = parser.parse_args(argv)
    try:
        if args.check:
            report = check_result(args.check)
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0
        if not args.result or not args.version or not args.commit:
            parser.error("--result, --version and --commit are required to publish")
        report = publish_result(
            args.result,
            version=args.version,
            commit=args.commit,
            out_root=args.out_root,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except PublishError as exc:
        print(json.dumps({"error": {"code": exc.code, "message": exc.message}}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
