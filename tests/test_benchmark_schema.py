"""V2-02 evaluation contract tests: deterministic benchmark runner and result schema."""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "benchmarks" / "schema.json"
CASES_PATH = ROOT / "benchmarks" / "cases" / "local_lab.json"
RUNNER = ROOT / "benchmarks" / "run_benchmark.py"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.run_benchmark import (  # noqa: E402
    classify_case,
    load_cases,
    prepare_case_output_dir,
    resolve_fixture_root,
    result_exit_code,
    run_cases,
    summarize_cases,
    validate_case_id,
    validate_instance,
)


def _case(outcome: str, *, clean_negative: bool = False, false_positive: bool = False) -> dict:
    return {
        "outcome": outcome,
        "classification": {
            "clean_negative": clean_negative,
            "false_positive": false_positive,
            "unsupported": outcome == "unsupported",
            "incomplete": outcome == "incomplete",
            "error": outcome == "error",
        },
    }


def _proof(**overrides) -> dict:
    proof = {
        "evidence_bundle_present": True,
        "evidence_bundle_valid": True,
        "signature_valid": True,
        "min_proof_level": "REPRODUCED",
        "max_proof_level": "REPRODUCED",
    }
    proof.update(overrides)
    return proof


def _fixture(**overrides) -> dict:
    fixture = {
        "id": "local_lab",
        "kind": "source_and_loopback_web_lab",
        "authorized": True,
        "source_root": "labs/vulnerable_app",
        "source_asset": "repo:local/vulnlab",
        "description": "Lab fixture",
    }
    fixture.update(overrides)
    return fixture


def _case_spec(fixture: dict | None = None) -> dict:
    return {
        "schema_version": "1.0",
        "contract": "aegis-eval-v1",
        "suite_id": "test-suite",
        "fixtures": [fixture or _fixture()],
        "cases": [
            {
                "case_id": "case_one",
                "track": "blind",
                "fixture": (fixture or _fixture())["id"],
                "scope": ["source"],
                "hints": [],
                "expected": {"rules": [], "supported": True, "min_confirmed_findings": 0, "hints_used_by_scanner": False},
            }
        ],
    }


def _write_spec(directory: Path, spec: dict) -> Path:
    path = directory / "cases.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    return path


class BenchmarkRunnerOutputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.mkdtemp(prefix="aegis-bench-test-")
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.out_path = Path(cls.tmp) / "result.json"
        # Pre-existing, unmarked directory with the old artifact name must survive.
        cls.old_artifacts = Path(cls.tmp) / "result-artifacts"
        cls.old_artifacts.mkdir()
        cls.sentinel = cls.old_artifacts / "keep.txt"
        cls.sentinel.write_text("keep", encoding="utf-8")
        cls.proc = subprocess.run(
            [sys.executable, str(RUNNER), "--out", str(cls.out_path)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        cls.result = json.loads(cls.out_path.read_text(encoding="utf-8")) if cls.out_path.is_file() else None
        cls.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    def test_runner_exits_zero_and_output_is_schema_valid(self) -> None:
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        self.assertIsInstance(self.result, dict)
        self.assertEqual(validate_instance(self.result, self.schema), [])
        summary = json.loads(self.proc.stdout)
        self.assertEqual(summary["validation_errors"], [])
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.result["schema_version"], "1.0")
        self.assertEqual(self.result["contract"], "aegis-eval-v1")
        self.assertEqual(self.result["suite_id"], "local-lab-smoke")
        self.assertEqual(self.result["tracks_requested"], ["blind", "hinted"])
        self.assertIn("artifacts_root", summary)
        self.assertTrue(Path(summary["artifacts_root"]).is_dir())

    def test_preexisting_artifact_directory_is_not_deleted(self) -> None:
        self.assertTrue(self.old_artifacts.is_dir())
        self.assertEqual(self.sentinel.read_text(encoding="utf-8"), "keep")
        summary = json.loads(self.proc.stdout)
        self.assertNotEqual(Path(summary["artifacts_root"]).resolve(), self.old_artifacts.resolve())

    def test_blind_and_hinted_tracks_are_separate_fields(self) -> None:
        tracks = self.result["tracks"]
        self.assertEqual(set(tracks), {"blind", "hinted"})
        for name, track in tracks.items():
            self.assertEqual(track["track"], name)
            self.assertTrue(track["cases"])
            for case in track["cases"]:
                self.assertEqual(case["track"], name)
        self.assertFalse(any(key in self.result for key in ("combined", "overall", "total_score", "score")))
        hinted = tracks["hinted"]["cases"]
        self.assertTrue(any(case["hints"] for case in hinted))
        for case in hinted:
            self.assertFalse(case["expected"]["hints_used_by_scanner"])
        for case in tracks["blind"]["cases"]:
            self.assertEqual(case["hints"], [])

    def test_unsupported_is_not_a_clean_negative_or_a_pass(self) -> None:
        blind = self.result["tracks"]["blind"]
        by_id = {case["case_id"]: case for case in blind["cases"]}
        unsupported = by_id["lab_idor_unsupported"]
        self.assertEqual(unsupported["outcome"], "unsupported")
        self.assertTrue(unsupported["classification"]["unsupported"])
        self.assertFalse(unsupported["classification"]["clean_negative"])
        self.assertEqual(unsupported["trace"]["scan_status"], "SKIPPED_UNSUPPORTED")
        self.assertIsNone(unsupported["artifacts"]["findings_json"])
        summary = blind["summary"]
        self.assertEqual(summary["unsupported"], 1)
        self.assertEqual(summary["clean_negatives"], 0)
        self.assertEqual(summary["passed"], 2)
        self.assertEqual(summary["not_complete_cases"], 1)
        self.assertEqual(summary["complete_cases"], summary["passed"] + summary["failed"])

    def test_lab_cases_pass_with_proof_artifacts_and_expected_rules(self) -> None:
        all_cases = [case for track in self.result["tracks"].values() for case in track["cases"]]
        supported = [case for case in all_cases if case["expected"]["supported"]]
        self.assertEqual({case["case_id"] for case in supported}, {
            "lab_full_blind", "lab_source_only_blind", "lab_full_hinted",
        })
        for case in supported:
            with self.subTest(case=case["case_id"]):
                self.assertEqual(case["outcome"], "pass", case)
                self.assertEqual(case["missing_rules"], [])
                self.assertEqual(case["unexpected_rules"], [])
                self.assertEqual(case["observed"]["rules"], case["expected"]["rules"])
                self.assertFalse(case["classification"]["clean_negative"])
                proof = case["proof"]
                self.assertIsNotNone(proof)
                self.assertTrue(proof["evidence_bundle_present"])
                self.assertTrue(proof["evidence_bundle_valid"])
                self.assertTrue(proof["signature_valid"])
                if case["observed"]["confirmed_findings"] > 0:
                    self.assertEqual(proof["min_proof_level"], "REPRODUCED")
                else:
                    self.assertIsNone(proof["min_proof_level"])
                for key in ("findings_json", "sarif", "report_md", "run_manifest", "evidence_bundle"):
                    rel = case["artifacts"][key]
                    self.assertIsInstance(rel, str, key)
                    self.assertTrue((self.out_path.parent / rel).exists(), f"{case['case_id']}: {key}")
        full = next(case for case in supported if case["case_id"] == "lab_full_blind")
        self.assertEqual(len(full["observed"]["rules"]), 16)
        self.assertEqual(full["observed"]["confirmed_findings"], 5)
        source_only = next(case for case in supported if case["case_id"] == "lab_source_only_blind")
        self.assertEqual(len(source_only["observed"]["rules"]), 11)
        self.assertNotIn("AEGIS-HDR-001", source_only["observed"]["rules"])
        self.assertEqual(self.result["tracks"]["blind"]["summary"]["passed"], 2)
        self.assertEqual(self.result["tracks"]["hinted"]["summary"]["passed"], 1)
        self.assertEqual(self.result["cost"]["model_calls"], 0)
        self.assertEqual(self.result["seeds"], [0])

    def test_schema_rejects_bad_documents(self) -> None:
        bad = copy.deepcopy(self.result)
        bad["contract"] = "other-contract"
        self.assertTrue(validate_instance(bad, self.schema))
        missing = copy.deepcopy(self.result)
        missing.pop("tracks")
        self.assertTrue(validate_instance(missing, self.schema))
        wrong_track = copy.deepcopy(self.result)
        wrong_track["tracks"]["blind"]["cases"][0]["track"] = "hinted"
        self.assertTrue(validate_instance(wrong_track, self.schema))
        extra_score = copy.deepcopy(self.result)
        extra_score["score"] = 100
        self.assertTrue(validate_instance(extra_score, self.schema))
        unknown_track = copy.deepcopy(self.result)
        unknown_track["tracks"]["combined"] = unknown_track["tracks"]["blind"]
        self.assertTrue(validate_instance(unknown_track, self.schema))
        empty_tracks = copy.deepcopy(self.result)
        empty_tracks["tracks"] = {}
        self.assertTrue(validate_instance(empty_tracks, self.schema))
        missing_requested = copy.deepcopy(self.result)
        missing_requested.pop("tracks_requested")
        self.assertTrue(validate_instance(missing_requested, self.schema))


class BenchmarkTrackSubsetTests(unittest.TestCase):
    def test_documented_subset_and_case_file_commands_exit_zero_and_validate(self) -> None:
        tmp = tempfile.mkdtemp(prefix="aegis-bench-subset-")
        self.addCleanup(shutil.rmtree, tmp, True)
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        commands = [
            (["--tracks", "blind"], "blind.json"),
            (["--case-file", "benchmarks/cases/local_lab.json"], "cases.json"),
        ]
        for extra, name in commands:
            with self.subTest(args=extra):
                out_path = Path(tmp) / name
                proc = subprocess.run(
                    [sys.executable, str(RUNNER), "--out", str(out_path), *extra],
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                result = json.loads(out_path.read_text(encoding="utf-8"))
                self.assertEqual(validate_instance(result, schema), [])
                if extra[0] == "--tracks":
                    self.assertEqual(set(result["tracks"]), {"blind"})
                    self.assertEqual(result["tracks_requested"], ["blind"])
                    self.assertNotIn("hinted", result["tracks"])
                    self.assertEqual(result["tracks"]["blind"]["summary"]["unsupported"], 1)


class BenchmarkClassificationTests(unittest.TestCase):
    EXPECTED = {"rules": ["AEGIS-XSS-001"], "supported": True, "min_confirmed_findings": 1}

    def test_incomplete_scan_is_not_clean_negative_or_pass(self) -> None:
        decision = classify_case(
            self.EXPECTED, ["AEGIS-XSS-001"], confirmed_findings=1,
            scan_status="COMPLETED", exit_code=6, incomplete_reasons=["coverage blocked: repo:local/vulnlab/source"],
            proof=_proof(),
        )
        self.assertEqual(decision["outcome"], "incomplete")
        self.assertTrue(decision["classification"]["incomplete"])
        self.assertFalse(decision["classification"]["clean_negative"])
        decision2 = classify_case(
            self.EXPECTED, ["AEGIS-XSS-001"], confirmed_findings=1,
            scan_status="COMPLETED", exit_code=0, incomplete_reasons=["pending approvals: 1 action(s)"],
            proof=_proof(),
        )
        self.assertEqual(decision2["outcome"], "incomplete")
        self.assertTrue(decision2["classification"]["incomplete"])

    def test_failed_scan_is_error_not_clean_negative(self) -> None:
        decision = classify_case(
            self.EXPECTED, [], confirmed_findings=0,
            scan_status="FAILED", exit_code=3, incomplete_reasons=[], proof=_proof(),
        )
        self.assertEqual(decision["outcome"], "error")
        self.assertTrue(decision["classification"]["error"])
        self.assertFalse(decision["classification"]["clean_negative"])

    def test_clean_negative_requires_pass_with_zero_expected_and_no_noise(self) -> None:
        clean_expected = {"rules": [], "supported": True, "min_confirmed_findings": 0}
        clean = classify_case(
            clean_expected, [], confirmed_findings=0,
            scan_status="COMPLETED", exit_code=0, incomplete_reasons=[], proof=_proof(),
        )
        self.assertEqual(clean["outcome"], "pass")
        self.assertTrue(clean["classification"]["clean_negative"])
        noisy = classify_case(
            clean_expected, ["AEGIS-XSS-001"], confirmed_findings=1,
            scan_status="COMPLETED", exit_code=0, incomplete_reasons=[], proof=_proof(),
        )
        self.assertEqual(noisy["outcome"], "fail")
        self.assertTrue(noisy["classification"]["false_positive"])
        self.assertFalse(noisy["classification"]["clean_negative"])
        noisy_pass = classify_case(
            {"rules": ["AEGIS-XSS-001"], "supported": True, "min_confirmed_findings": 1},
            ["AEGIS-XSS-001", "AEGIS-OTHER-001"], confirmed_findings=2,
            scan_status="COMPLETED", exit_code=0, incomplete_reasons=[], proof=_proof(),
        )
        self.assertEqual(noisy_pass["outcome"], "fail")
        self.assertTrue(noisy_pass["classification"]["false_positive"])
        self.assertFalse(noisy_pass["classification"]["clean_negative"])

    def test_unsupported_classification_is_never_a_clean_negative(self) -> None:
        expected = {"rules": ["AEGIS-IDOR-001"], "supported": False, "min_confirmed_findings": 0}
        decision = classify_case(
            expected, [], confirmed_findings=0,
            scan_status="SKIPPED_UNSUPPORTED", exit_code=None, incomplete_reasons=[],
        )
        self.assertEqual(decision["outcome"], "unsupported")
        self.assertTrue(decision["classification"]["unsupported"])
        self.assertFalse(decision["classification"]["clean_negative"])

    def test_proof_gate_blocks_pass_for_missing_or_invalid_proof(self) -> None:
        cases = [
            (None, "proof_missing"),
            (_proof(evidence_bundle_present=False), "proof_bundle_missing"),
            (_proof(evidence_bundle_valid=False), "proof_bundle_invalid"),
            (_proof(signature_valid=False), "proof_signature_invalid"),
            (_proof(min_proof_level="OBSERVED"), "proof_below_reproduced"),
            (_proof(min_proof_level="CORROBORATED"), "proof_below_reproduced"),
            (_proof(min_proof_level=None), "proof_level_missing"),
        ]
        for proof, expected_reason in cases:
            with self.subTest(reason=expected_reason):
                decision = classify_case(
                    self.EXPECTED, ["AEGIS-XSS-001"], confirmed_findings=1,
                    scan_status="COMPLETED", exit_code=0, incomplete_reasons=[], proof=proof,
                )
                self.assertEqual(decision["outcome"], "incomplete")
                self.assertTrue(decision["classification"]["incomplete"])
                self.assertFalse(decision["classification"]["clean_negative"])
                self.assertIn(expected_reason, decision["proof_reasons"])

    def test_clean_negative_also_requires_valid_proof(self) -> None:
        clean_expected = {"rules": [], "supported": True, "min_confirmed_findings": 0}
        decision = classify_case(
            clean_expected, [], confirmed_findings=0,
            scan_status="COMPLETED", exit_code=0, incomplete_reasons=[], proof=None,
        )
        self.assertEqual(decision["outcome"], "incomplete")
        self.assertFalse(decision["classification"]["clean_negative"])

    def test_rule_failure_stays_fail_even_when_proof_is_bad(self) -> None:
        decision = classify_case(
            self.EXPECTED, [], confirmed_findings=0,
            scan_status="COMPLETED", exit_code=0, incomplete_reasons=[], proof=None,
        )
        self.assertEqual(decision["outcome"], "fail")
        self.assertFalse(decision["classification"]["incomplete"])

    def test_proof_failure_counts_as_incomplete_not_passed(self) -> None:
        decision = classify_case(
            self.EXPECTED, ["AEGIS-XSS-001"], confirmed_findings=1,
            scan_status="COMPLETED", exit_code=0, incomplete_reasons=[], proof=_proof(evidence_bundle_valid=False),
        )
        summary = summarize_cases([_case(decision["outcome"])])
        self.assertEqual(summary["passed"], 0)
        self.assertEqual(summary["incomplete"], 1)
        self.assertEqual(summary["clean_negatives"], 0)
        self.assertEqual(summary["not_complete_cases"], 1)

    def test_summary_counts_keep_outcomes_separate(self) -> None:
        summary = summarize_cases([
            _case("pass"),
            _case("fail", false_positive=True),
            _case("unsupported"),
            _case("incomplete"),
            _case("error"),
            _case("pass", clean_negative=True),
        ])
        self.assertEqual(summary["cases_total"], 6)
        self.assertEqual(summary["passed"], 2)
        self.assertEqual(summary["failed"], 1)
        self.assertEqual(summary["unsupported"], 1)
        self.assertEqual(summary["incomplete"], 1)
        self.assertEqual(summary["error"], 1)
        self.assertEqual(summary["clean_negatives"], 1)
        self.assertEqual(summary["false_positive_cases"], 1)
        self.assertEqual(summary["complete_cases"], 3)
        self.assertEqual(summary["not_complete_cases"], 3)

    def test_result_exit_code(self) -> None:
        passing = {"tracks": {"blind": {"cases": [{"outcome": "pass"}, {"outcome": "unsupported"}]}}}
        self.assertEqual(result_exit_code(passing, []), 0)
        for outcome in ("fail", "incomplete", "error"):
            failing = {"tracks": {"blind": {"cases": [{"outcome": outcome}]}}}
            self.assertEqual(result_exit_code(failing, []), 1, outcome)
        self.assertEqual(result_exit_code(passing, ["schema error"]), 1)

    def test_case_file_tracks_hints_and_unique_ids(self) -> None:
        spec = json.loads(CASES_PATH.read_text(encoding="utf-8"))
        ids = [case["case_id"] for case in spec["cases"]]
        self.assertEqual(len(ids), len(set(ids)))
        for case in spec["cases"]:
            self.assertIn(case["track"], ("blind", "hinted"))
            if case["track"] == "blind":
                self.assertEqual(case["hints"], [])
        self.assertTrue(any(case["track"] == "hinted" and case["hints"] for case in spec["cases"]))
        fixture = spec["fixtures"][0]
        self.assertTrue(fixture["authorized"])
        self.assertTrue((ROOT / fixture["source_root"] / "app.py").is_file())


class BenchmarkFixtureSafetyTests(unittest.TestCase):
    def test_default_case_file_fixture_is_inside_labs(self) -> None:
        resolved = resolve_fixture_root(_fixture())
        self.assertEqual(resolved, (ROOT / "labs" / "vulnerable_app").resolve())
        spec = load_cases(CASES_PATH)
        self.assertEqual(spec["suite_id"], "local-lab-smoke")

    def test_absolute_relative_and_traversal_paths_are_rejected(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-escape-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for bad_root in ("/etc", "../etc", "../../etc", "labs/../..", "labs/../../etc", "tests"):
            with self.subTest(source_root=bad_root):
                path = _write_spec(tmp, _case_spec(_fixture(source_root=bad_root)))
                with self.assertRaises(ValueError):
                    load_cases(path)

    def test_symlink_outside_labs_is_rejected(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-symlink-"))
        outside = Path(tempfile.mkdtemp(prefix="aegis-bench-outside-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        self.addCleanup(shutil.rmtree, outside, True)
        (outside / "app.py").write_text("x = 1\n", encoding="utf-8")
        (tmp / "labs").mkdir()
        link = tmp / "labs" / "vuln"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are not available in this environment")
        path = _write_spec(tmp, _case_spec(_fixture(source_root="labs/vuln")))
        with self.assertRaises(ValueError):
            load_cases(path, repo_root=tmp)

    def test_valid_fixture_under_temp_repo_root_is_accepted(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-valid-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        lab = tmp / "labs" / "vulnerable_app"
        lab.mkdir(parents=True)
        (lab / "app.py").write_text("x = 1\n", encoding="utf-8")
        path = _write_spec(tmp, _case_spec(_fixture()))
        spec = load_cases(path, repo_root=tmp)
        self.assertEqual(spec["fixtures"][0]["source_root"], "labs/vulnerable_app")

    def test_fixture_kind_asset_and_authorization_are_validated(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-fixture-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        bad_fixtures = [
            _fixture(source_asset="http://example.com/lab"),
            _fixture(source_asset="repo:onlyone"),
            _fixture(kind="arbitrary_kind"),
            _fixture(authorized=False),
            _fixture(source_root="labs/does_not_exist"),
        ]
        for fixture in bad_fixtures:
            with self.subTest(fixture=fixture):
                path = _write_spec(tmp, _case_spec(fixture))
                with self.assertRaises(ValueError):
                    load_cases(path)


class BenchmarkCaseIdSafetyTests(unittest.TestCase):
    def _spec_with_case_id(self, case_id) -> dict:
        spec = _case_spec()
        spec["cases"][0]["case_id"] = case_id
        return spec

    def test_unsafe_case_ids_are_rejected_before_any_scan(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-caseid-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        bad_ids = [
            "/tmp/x", "../escape", "a/b", "a\\b", "..", ".", "", " case", "case ",
            "C:\\tmp", "a\x00b", "x" * 65,
        ]
        for bad_id in bad_ids:
            with self.subTest(case_id=bad_id):
                path = _write_spec(tmp, self._spec_with_case_id(bad_id))
                with self.assertRaises(ValueError):
                    load_cases(path)
                with self.assertRaises(ValueError):
                    validate_case_id(bad_id)

    def test_default_case_ids_are_safe(self) -> None:
        spec = load_cases(CASES_PATH)
        for case in spec["cases"]:
            self.assertEqual(validate_case_id(case["case_id"]), case["case_id"])

    def test_runner_rejects_unsafe_case_ids_and_preserves_outside_files(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-caseid-run-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        outside = tmp / "outside"
        outside.mkdir()
        sentinel = outside / "report.md"
        sentinel.write_text("PRE-EXISTING CONTENT", encoding="utf-8")
        escape_target = tmp / "escape_target"
        # Absolute path case_id must fail in load_cases (exit 2) before scanning.
        bad_spec = _write_spec(tmp, self._spec_with_case_id(str(escape_target)))
        out_path = tmp / "result.json"
        proc = subprocess.run(
            [sys.executable, str(RUNNER), "--out", str(out_path), "--case-file", str(bad_spec)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertIn("CASE_FILE_INVALID", proc.stderr)
        self.assertFalse(escape_target.exists())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "PRE-EXISTING CONTENT")
        self.assertFalse(out_path.exists())
        # Traversal must also fail at load_cases before any directory is created.
        bad_spec2 = _write_spec(tmp, self._spec_with_case_id("../escape_target"))
        proc2 = subprocess.run(
            [sys.executable, str(RUNNER), "--out", str(out_path), "--case-file", str(bad_spec2)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc2.returncode, 2, proc2.stderr)
        self.assertIn("CASE_FILE_INVALID", proc2.stderr)
        self.assertFalse(escape_target.exists())

    def test_prepare_case_output_dir_creates_one_fresh_dir_inside_root(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-caseout-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        artifacts_root = tmp / "artifacts"
        artifacts_root.mkdir()
        case_out = prepare_case_output_dir(artifacts_root, "case_one")
        self.assertEqual(case_out, (artifacts_root / "case_one").resolve())
        self.assertTrue(case_out.is_dir())
        with self.assertRaises(ValueError):
            prepare_case_output_dir(artifacts_root, "case_one")

    def test_existing_case_directory_is_refused_and_not_overwritten(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-caseexists-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        artifacts_root = tmp / "artifacts"
        existing = artifacts_root / "case_one"
        existing.mkdir(parents=True)
        sentinel = existing / "report.md"
        sentinel.write_text("ORIGINAL", encoding="utf-8")
        with self.assertRaises(ValueError):
            prepare_case_output_dir(artifacts_root, "case_one")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "ORIGINAL")
        # Direct run_cases with an existing case dir must also fail closed.
        spec = self._spec_with_case_id("case_one")
        spec["cases"][0]["expected"]["supported"] = False
        result = {"tracks": {"blind": {"track": "blind", "cases": [], "summary": {}}}}
        with self.assertRaises(ValueError):
            run_cases(spec, result, out_path=tmp / "result.json", artifacts_root=artifacts_root, seed=0)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "ORIGINAL")
        self.assertEqual(result["tracks"]["blind"]["cases"], [])

    def test_symlinked_case_directory_is_refused(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-bench-casesymlink-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        artifacts_root = tmp / "artifacts"
        outside = tmp / "outside"
        artifacts_root.mkdir()
        outside.mkdir()
        link = artifacts_root / "case_one"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symlinks are not available in this environment")
        with self.assertRaises(ValueError):
            prepare_case_output_dir(artifacts_root, "case_one")
        self.assertEqual(list(outside.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
