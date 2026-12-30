"""V2-12 tests: frozen benchmark result publishing and verification."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLISHER = ROOT / "benchmarks" / "publish_result.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.publish_result import (  # noqa: E402
    PublishError,
    check_result,
    publish_result,
)
from benchmarks.run_benchmark import summarize_cases  # noqa: E402


def _case(case_id: str, track: str, outcome: str, *, supported: bool = True) -> dict:
    return {
        "case_id": case_id,
        "track": track,
        "fixture": "local_lab",
        "hints": [],
        "outcome": outcome,
        "classification": {
            "clean_negative": False,
            "false_positive": False,
            "unsupported": outcome == "unsupported",
            "incomplete": outcome == "incomplete",
            "error": outcome == "error",
        },
        "expected": {
            "rules": ["AEGIS-XSS-001"] if supported else ["AEGIS-IDOR-001"],
            "supported": supported,
            "min_confirmed_findings": 1 if supported else 0,
            "hints_used_by_scanner": False,
        },
        "observed": {
            "rules": ["AEGIS-XSS-001"] if outcome == "pass" else [],
            "confirmed_findings": 1 if outcome == "pass" else 0,
            "proof_levels": ["REPRODUCED"] if outcome == "pass" else [],
        },
        "missing_rules": [],
        "unexpected_rules": [],
        "proof": {
            "evidence_bundle_present": outcome == "pass",
            "evidence_bundle_valid": outcome == "pass",
            "signature_valid": outcome == "pass",
            "min_proof_level": "REPRODUCED" if outcome == "pass" else None,
            "max_proof_level": "REPRODUCED" if outcome == "pass" else None,
        },
        "artifacts": {
            "out_dir": None,
            "findings_json": None,
            "sarif": None,
            "report_md": None,
            "run_manifest": None,
            "evidence_bundle": None,
        },
        "trace": {
            "command": "benchmarks/run_benchmark.py",
            "scan_api": "aegis.runner.run_scan",
            "run_id": None,
            "scan_status": "COMPLETED" if outcome == "pass" else "SKIPPED_UNSUPPORTED",
            "exit_code": 0 if outcome == "pass" else None,
            "elapsed_ms": 1,
        },
        "metrics": {"model_calls": 0, "tokens": 0, "usd": 0.0},
        "incomplete_reasons": [],
        "note": "",
    }


def _provenance(commit: str = "0693437" + "0" * 33, dirty: bool = False) -> dict:
    return {
        "source_commit": commit,
        "dirty": dirty,
        "runner_sha256": hashlib.sha256((ROOT / "benchmarks" / "run_benchmark.py").read_bytes()).hexdigest(),
        "schema_sha256": hashlib.sha256((ROOT / "benchmarks" / "schema.json").read_bytes()).hexdigest(),
        "scanner_ruleset_version": "1.1",
    }


def _result() -> dict:
    blind_cases = [
        _case("lab_full_blind", "blind", "pass"),
        _case("lab_idor_unsupported", "blind", "unsupported", supported=False),
    ]
    hinted_cases = [_case("lab_full_hinted", "hinted", "pass")]
    return {
        "schema_version": "1.0",
        "contract": "aegis-eval-v1",
        "suite_id": "local-lab-smoke",
        "generated_at": "2026-12-30T00:00:00Z",
        "provenance": _provenance(),
        "runner": {
            "name": "local-lab-smoke",
            "version": "0.1",
            "command": "python3 benchmarks/run_benchmark.py",
        },
        "environment": {"aegis_version": "0.1", "python": "3.13", "platform": "test"},
        "fixtures": [
            {
                "id": "local_lab",
                "kind": "source_and_loopback_web_lab",
                "authorized": True,
                "source_root": "labs/vulnerable_app",
                "description": "Lab fixture",
            }
        ],
        "seeds": [0],
        "tracks_requested": ["blind", "hinted"],
        "cost": {
            "model_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "usd": 0.0,
            "note": "no LLM used",
        },
        "tracks": {
            "blind": {
                "track": "blind",
                "cases": blind_cases,
                "summary": summarize_cases(blind_cases),
            },
            "hinted": {
                "track": "hinted",
                "cases": hinted_cases,
                "summary": summarize_cases(hinted_cases),
            },
        },
        "unverified": ["reference baselines not run", "XBOW not run"],
    }


def _write_result(directory: Path, result: dict | None = None) -> Path:
    path = directory / "result.json"
    path.write_text(json.dumps(result or _result(), indent=2) + "\n", encoding="utf-8")
    return path


class PublishResultTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-publish-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, True))
        self.out_root = self.tmp / "frozen"
        self.result_path = _write_result(self.tmp)

    def test_publish_writes_immutable_result_and_checksum_and_check_passes(self) -> None:
        report = publish_result(
            self.result_path,
            version="v2.0.0-rc.0",
            commit="0693437",
            out_root=self.out_root,
        )
        dest = Path(report["result"])
        sha_path = Path(report["sha256_file"])
        self.assertTrue(dest.is_file())
        self.assertTrue(sha_path.is_file())
        self.assertEqual(dest.name, "local-lab-smoke-0693437.json")
        raw = dest.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(report["sha256"], digest)
        self.assertEqual(
            sha_path.read_text(encoding="utf-8"),
            f"{digest}  {dest.name}\n",
        )
        # Unsupported and incomplete/error counts stay visible in the summary.
        self.assertEqual(report["summary"]["unsupported"], 1)
        self.assertEqual(report["summary"]["incomplete"], 0)
        self.assertEqual(report["summary"]["error"], 0)
        self.assertEqual(report["summary"]["tracks"]["blind"]["passed"], 1)
        checked = check_result(dest)
        self.assertTrue(checked["valid"])
        self.assertEqual(checked["sha256"], digest)
        self.assertEqual(checked["summary"]["unsupported"], 1)

    def test_publish_refuses_overwrite_and_preserves_frozen_bytes(self) -> None:
        report = publish_result(
            self.result_path, version="v2.0.0-rc.0", commit="0693437", out_root=self.out_root
        )
        dest = Path(report["result"])
        original = dest.read_bytes()
        with self.assertRaises(PublishError) as ctx:
            publish_result(
                self.result_path, version="v2.0.0-rc.0", commit="0693437", out_root=self.out_root
            )
        self.assertEqual(ctx.exception.code, "RESULT_ALREADY_PUBLISHED")
        self.assertEqual(dest.read_bytes(), original)
        # A different result for the same suite/commit is also refused.
        changed = _result()
        changed["unverified"] = ["changed"]
        changed_path = _write_result(self.tmp, changed)
        with self.assertRaises(PublishError) as ctx2:
            publish_result(
                changed_path, version="v2.0.0-rc.0", commit="0693437", out_root=self.out_root
            )
        self.assertEqual(ctx2.exception.code, "RESULT_ALREADY_PUBLISHED")
        self.assertEqual(dest.read_bytes(), original)

    def test_invalid_schema_and_hidden_aggregate_score_are_refused(self) -> None:
        bad = _result()
        bad["score"] = 100
        path = _write_result(self.tmp, bad)
        with self.assertRaises(PublishError) as ctx:
            publish_result(path, version="v2.0.0-rc.0", commit="0693437", out_root=self.out_root)
        self.assertEqual(ctx.exception.code, "SCHEMA_VALIDATION_FAILED")
        self.assertFalse(self.out_root.exists())
        missing = _result()
        missing.pop("tracks_requested")
        with self.assertRaises(PublishError):
            publish_result(
                _write_result(self.tmp, missing),
                version="v2.0.0-rc.0",
                commit="0693437",
                out_root=self.out_root,
            )

    def test_dirty_or_mismatched_provenance_is_refused(self) -> None:
        dirty = _result()
        dirty["provenance"] = _provenance(dirty=True)
        with self.assertRaises(PublishError) as ctx:
            publish_result(
                _write_result(self.tmp, dirty),
                version="v2.0.0-rc.0",
                commit="0693437",
                out_root=self.out_root,
            )
        self.assertEqual(ctx.exception.code, "DIRTY_TREE_REFUSED")
        mismatch = _result()
        mismatch["provenance"] = _provenance(commit="fffffff" + "0" * 33)
        with self.assertRaises(PublishError) as ctx2:
            publish_result(
                _write_result(self.tmp, mismatch),
                version="v2.0.0-rc.0",
                commit="0693437",
                out_root=self.out_root,
            )
        self.assertEqual(ctx2.exception.code, "PROVENANCE_MISMATCH")
        self.assertFalse(self.out_root.exists())

    def test_summary_and_track_mismatch_are_refused(self) -> None:
        tampered = _result()
        tampered["tracks"]["blind"]["summary"]["passed"] = 2
        with self.assertRaises(PublishError) as ctx:
            publish_result(
                _write_result(self.tmp, tampered),
                version="v2.0.0-rc.0",
                commit="0693437",
                out_root=self.out_root,
            )
        self.assertEqual(ctx.exception.code, "SUMMARY_MISMATCH")
        mismatch = _result()
        mismatch["tracks_requested"] = ["blind"]
        with self.assertRaises(PublishError) as ctx2:
            publish_result(
                _write_result(self.tmp, mismatch),
                version="v2.0.0-rc.0",
                commit="0693437",
                out_root=self.out_root,
            )
        self.assertEqual(ctx2.exception.code, "TRACK_MISMATCH")

    def test_unsafe_segments_symlinks_and_result_symlink_are_refused(self) -> None:
        for kwargs, code in (
            ({"version": "../escape"}, "INVALID_VERSION"),
            ({"version": "2.0.0"}, "INVALID_VERSION"),
            ({"commit": "../../escape"}, "INVALID_COMMIT"),
            ({"commit": "ABCDEF1"}, "INVALID_COMMIT"),
        ):
            with self.subTest(kwargs=kwargs):
                args = {"version": "v2.0.0-rc.0", "commit": "0693437", "out_root": self.out_root}
                args.update(kwargs)
                with self.assertRaises(PublishError) as ctx:
                    publish_result(self.result_path, **args)
                self.assertEqual(ctx.exception.code, code)
        # Symlinked version directory must not be followed or written.
        outside = self.tmp / "outside"
        outside.mkdir()
        version_dir = self.out_root / "v2.0.0-rc.0"
        version_dir.parent.mkdir(parents=True)
        try:
            version_dir.symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are not available in this environment")
        with self.assertRaises(PublishError) as ctx:
            publish_result(
                self.result_path, version="v2.0.0-rc.0", commit="0693437", out_root=self.out_root
            )
        self.assertEqual(ctx.exception.code, "UNSAFE_OUT_PATH")
        self.assertEqual(list(outside.iterdir()), [])
        # A symlinked result input is refused.
        link = self.tmp / "link.json"
        link.symlink_to(self.result_path)
        with self.assertRaises(PublishError) as ctx2:
            publish_result(link, version="v2.0.0-rc.1", commit="0693437", out_root=self.tmp / "other")
        self.assertEqual(ctx2.exception.code, "RESULT_INVALID")
        self.assertFalse((self.tmp / "other").exists())

    def test_check_detects_tampering_missing_and_wrong_checksum(self) -> None:
        report = publish_result(
            self.result_path, version="v2.0.0-rc.0", commit="0693437", out_root=self.out_root
        )
        dest = Path(report["result"])
        sha_path = Path(report["sha256_file"])
        original = dest.read_bytes()
        dest.write_bytes(original.replace(b"local-lab-smoke", b"local-lab-smokX", 1))
        with self.assertRaises(PublishError) as ctx:
            check_result(dest)
        self.assertIn(ctx.exception.code, ("CHECKSUM_MISMATCH", "SCHEMA_VALIDATION_FAILED"))
        dest.write_bytes(original)
        sha_path.write_text("0" * 64 + f"  {dest.name}\n", encoding="utf-8")
        with self.assertRaises(PublishError) as ctx2:
            check_result(dest)
        self.assertEqual(ctx2.exception.code, "CHECKSUM_MISMATCH")
        sha_path.unlink()
        with self.assertRaises(PublishError) as ctx3:
            check_result(dest)
        self.assertEqual(ctx3.exception.code, "CHECKSUM_MISSING")

    def test_cli_publish_and_check_exit_codes(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(PUBLISHER),
                "--result", str(self.result_path),
                "--version", "v2.0.0-rc.0",
                "--commit", "0693437",
                "--out-root", str(self.out_root),
            ],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        check = subprocess.run(
            [sys.executable, str(PUBLISHER), "--check", report["result"]],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(json.loads(check.stdout)["sha256"], report["sha256"])
        again = subprocess.run(
            [
                sys.executable,
                str(PUBLISHER),
                "--result", str(self.result_path),
                "--version", "v2.0.0-rc.0",
                "--commit", "0693437",
                "--out-root", str(self.out_root),
            ],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(again.returncode, 1)
        self.assertIn("RESULT_ALREADY_PUBLISHED", again.stderr)
        missing = subprocess.run(
            [sys.executable, str(PUBLISHER), "--result", str(self.result_path)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(missing.returncode, 0)


if __name__ == "__main__":
    unittest.main()
