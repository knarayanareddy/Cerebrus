"""Tests for the V2-14 fuzz harness and supply-chain helper scripts."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_script(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"aegis_script_{name}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load script {name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


scan_secrets = _load_script("scan_secrets")
check_go_coverage = _load_script("check_go_coverage")
check_exceptions = _load_script("check_exceptions")

from fuzz import run_fuzz  # noqa: E402


class FuzzCorpusTests(unittest.TestCase):
    def test_versioned_corpora_cover_all_targets(self) -> None:
        corpora = run_fuzz.load_corpora(run_fuzz.DEFAULT_CORPORA_DIR)
        targets = {item["target"] for item in corpora}
        self.assertEqual(targets, set(run_fuzz.TARGETS))
        for item in corpora:
            self.assertEqual(item["corpus_version"], 1)
            self.assertTrue(item["cases"], item["file"])

    def test_bounded_run_has_no_crashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary = run_fuzz.run(
                seconds=0.0,
                max_cases=120,
                crashes_dir=Path(tmp) / "crashes",
                replay_committed=False,
            )
        self.assertTrue(summary["ok"], summary)
        self.assertEqual(summary["crashes"], [])
        self.assertGreaterEqual(summary["seeds_run"], 100)
        self.assertLessEqual(summary["cases_run"], 120)

    def test_malformed_inputs_fail_closed_without_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            crashes = Path(tmp) / "crashes"
            for target in sorted(run_fuzz.TARGETS):
                run_fuzz.TARGETS[target](b"\x00\xff{not-json")
            summary = run_fuzz.run(
                seconds=0.0,
                max_cases=120,
                crashes_dir=crashes,
                replay_committed=False,
            )
            self.assertTrue(summary["ok"], summary)
            self.assertEqual(summary["crashes"], [])
            self.assertEqual(list(crashes.glob("crash-*.json")), [])

    def test_crash_record_is_saved_and_replayed(self) -> None:
        def explode(payload: bytes) -> None:
            raise RuntimeError(f"boom on {len(payload)} bytes")

        targets = {name: explode for name in run_fuzz.TARGETS}
        with tempfile.TemporaryDirectory() as tmp:
            crashes = Path(tmp) / "crashes"
            summary = run_fuzz.run(
                seconds=0.0,
                max_cases=1,
                crashes_dir=crashes,
                target_map=targets,
                replay_committed=True,
            )
            self.assertFalse(summary["ok"])
            self.assertEqual(len(summary["crashes"]), 1)
            files = sorted(crashes.glob("crash-*.json"))
            self.assertEqual(len(files), 1)
            record = json.loads(files[0].read_text(encoding="utf-8"))
            self.assertEqual(record["corpus_version"], 1)
            self.assertIn(record["target"], run_fuzz.TARGETS)
            self.assertIn("payload_hex", record)
            self.assertIn("--replay", record["reproduce"])
            # Replay detects the same failure and a fixed target passes.
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(run_fuzz.replay_file(files[0], target_map=targets), 1)
                self.assertEqual(
                    run_fuzz.replay_file(files[0], target_map={name: (lambda b: None) for name in run_fuzz.TARGETS}),
                    0,
                )
                replayed, failed = run_fuzz.replay_crashes(crashes, targets)
            self.assertEqual((replayed, failed), (1, 1))

    def test_cli_zero_budget_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "summary.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "fuzz" / "run_fuzz.py"),
                    "--seconds",
                    "0",
                    "--max-cases",
                    "150",
                    "--crashes-dir",
                    str(Path(tmp) / "crashes"),
                    "--json",
                    str(out),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(out.read_text(encoding="utf-8"))
            self.assertTrue(summary["ok"])


class SecretScanTests(unittest.TestCase):
    def test_clean_repo_has_no_findings(self) -> None:
        findings, warnings = scan_secrets.scan_paths(ROOT, registry=scan_secrets.DEFAULT_REGISTRY)
        self.assertEqual([f.to_dict() for f in findings], [])
        self.assertEqual(warnings, [])

    def test_leaked_token_is_found_and_masked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.txt").write_text("placeholder\n", encoding="utf-8")
            token = "ghp_" + "A" * 30
            (root / "leak.py").write_text(f"TOKEN = \"{token}\"\n", encoding="utf-8")
            findings, _ = scan_secrets.scan_paths(root, registry=None)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, "github-token")
            self.assertNotIn(token, findings[0].masked)
            self.assertIn("...", findings[0].masked)

    def test_expired_exception_does_not_suppress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry = base / "registry.json"
            registry.write_text(
                json.dumps(
                    {
                        "exceptions": [
                            {
                                "id": "OLD-1",
                                "rule": "github-token",
                                "path": "leak.py",
                                "reason": "expired test exception",
                                "owner": "test",
                                "expires": "2020-01-01",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            token = "ghp_" + "B" * 30
            (base / "leak.py").write_text(f"token = \"{token}\"\n", encoding="utf-8")
            findings, warnings = scan_secrets.scan_paths(base, registry=registry)
            self.assertEqual(len(findings), 1)
            self.assertTrue(any("EXPIRED_EXCEPTION" in w for w in warnings))

    def test_valid_exception_suppresses_matching_rule_and_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry = base / "registry.json"
            registry.write_text(
                json.dumps(
                    {
                        "exceptions": [
                            {
                                "id": "TEST-1",
                                "rule": "github-token",
                                "path": "fixture.txt",
                                "reason": "synthetic test token",
                                "owner": "test",
                                "expires": "2999-01-01",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            token = "ghp_" + "C" * 30
            (base / "fixture.txt").write_text(f"token = \"{token}\"\n", encoding="utf-8")
            findings, warnings = scan_secrets.scan_paths(base, registry=registry)
            self.assertEqual(findings, [])
            self.assertEqual(warnings, [])

    def test_missing_registry_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(scan_secrets.RegistryError):
                scan_secrets.scan_paths(tmp, registry=Path(tmp) / "missing.json")

    def test_private_key_extensions_are_scanned_and_masked(self) -> None:
        header = "-----BEGIN " + "PRIVATE KEY-----"
        body = "MIIB" + "A" * 60
        key_text = header + "\n" + body + "\n-----END " + "PRIVATE KEY-----\n"
        for suffix in (".pem", ".key", ".p12", ".crt", ""):
            with self.subTest(suffix=suffix or "extensionless"):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / f"leaked{suffix}").write_text(key_text, encoding="utf-8")
                    findings, _ = scan_secrets.scan_paths(root, registry=None)
                    self.assertEqual([f.rule for f in findings], ["private-key"])
                    self.assertNotIn(body, findings[0].masked)

    def test_realistic_example_value_is_not_suppressed(self) -> None:
        value = "MyReal" + "ExamplePassw0rd!"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.txt").write_text("password = '" + value + "'\n", encoding="utf-8")
            findings, _ = scan_secrets.scan_paths(root, registry=None)
            self.assertEqual([f.rule for f in findings], ["generic-secret-assignment"])
            self.assertNotIn(value, findings[0].masked)

    def test_bare_markdown_header_prose_is_not_flagged(self) -> None:
        header = "-----BEGIN " + "PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "notes.md").write_text(f"The header `{header}` is documented here.\n", encoding="utf-8")
            findings, _ = scan_secrets.scan_paths(root, registry=None)
            self.assertEqual(findings, [])

    def test_exact_safe_values_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.txt").write_text('password = "aegis_ci_password"\n', encoding="utf-8")
            findings, _ = scan_secrets.scan_paths(root, registry=None)
            self.assertEqual(findings, [])


class ExceptionCheckTests(unittest.TestCase):
    def _registry(self, path: Path, entries: list[dict]) -> None:
        path.write_text(json.dumps({"exceptions": entries}), encoding="utf-8")

    def _entry(self, **overrides: object) -> dict:
        entry = {
            "id": "TEST-1",
            "scope": "secret-scan",
            "rule": "github-token",
            "path": "fixture.txt",
            "reason": "synthetic test token",
            "owner": "test",
            "expires": "2999-01-01",
        }
        entry.update(overrides)
        return entry

    def test_default_registry_is_valid(self) -> None:
        active = check_exceptions.load_registry(check_exceptions.DEFAULT_REGISTRY)
        self.assertGreaterEqual(len(active), 1)
        lines = check_exceptions.trivy_ignore_lines(active)
        self.assertTrue(lines and lines[0].startswith("#"))
        self.assertEqual([line for line in lines if not line.startswith("#")], [])

    def test_expired_and_malformed_entries_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry = base / "registry.json"
            self._registry(registry, [self._entry(expires="2020-01-01")])
            with self.assertRaises(check_exceptions.ExceptionCheckError):
                check_exceptions.load_registry(registry)
            self._registry(registry, [self._entry(scope="unknown")])
            with self.assertRaises(check_exceptions.ExceptionCheckError):
                check_exceptions.load_registry(registry)
            self._registry(registry, [{"id": "MISSING"}])
            with self.assertRaises(check_exceptions.ExceptionCheckError):
                check_exceptions.load_registry(registry)

    def test_trivy_ignore_generation_only_includes_image_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registry = base / "registry.json"
            out = base / "trivyignore"
            self._registry(
                registry,
                [
                    self._entry(id="SEC-X", scope="secret-scan", rule="github-token"),
                    self._entry(id="IMG-X", scope="image-scan", rule="CVE-2099-0001"),
                ],
            )
            code = check_exceptions.main(["--registry", str(registry), "--trivy-ignore-out", str(out)])
            self.assertEqual(code, 0)
            lines = [line for line in out.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]
            self.assertEqual(lines, ["CVE-2099-0001"])


class GoCoverageScriptTests(unittest.TestCase):
    def _profile(self, path: Path, api_hits: int, auth_hits: int) -> None:
        lines = [
            "mode: set",
            "aegis-controlplane/internal/api/server.go:1.1,2.1 10 1",
            f"aegis-controlplane/internal/api/handlers.go:1.1,2.1 10 {api_hits}",
            "aegis-controlplane/internal/auth/auth.go:1.1,2.1 10 1",
            f"aegis-controlplane/internal/auth/auth.go:3.1,4.1 10 {auth_hits}",
        ]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def _thresholds(self, path: Path) -> None:
        path.write_text(
            json.dumps(
                {
                    "packages": {
                        "aegis-controlplane/internal/api": {
                            "minimum_percent": 70,
                            "justification": "test threshold",
                        },
                        "aegis-controlplane/internal/auth": {
                            "minimum_percent": 80,
                            "justification": "test threshold",
                        },
                    }
                }
            ),
            encoding="utf-8",
        )

    def test_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            thresholds_path = base / "thresholds.json"
            profile_path = base / "cover.out"
            self._thresholds(thresholds_path)
            self._profile(profile_path, api_hits=1, auth_hits=1)
            result = check_go_coverage.evaluate(profile_path, check_go_coverage.load_thresholds(thresholds_path))
            self.assertTrue(result["ok"], result)

            self._profile(profile_path, api_hits=0, auth_hits=1)
            result = check_go_coverage.evaluate(profile_path, check_go_coverage.load_thresholds(thresholds_path))
            self.assertFalse(result["ok"])
            self.assertEqual(result["packages"][0]["percent"], 50.0)

    def test_missing_package_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            thresholds_path = base / "thresholds.json"
            profile_path = base / "cover.out"
            self._thresholds(thresholds_path)
            profile_path.write_text(
                "mode: set\naegis-controlplane/internal/auth/auth.go:1.1,2.1 10 1\n",
                encoding="utf-8",
            )
            result = check_go_coverage.evaluate(profile_path, check_go_coverage.load_thresholds(thresholds_path))
            self.assertFalse(result["ok"])
            self.assertTrue(any(p.get("error") == "MISSING_PACKAGE" for p in result["packages"]))


if __name__ == "__main__":
    unittest.main()
