"""Runner v1.0 additions: store injection, Ed25519, encrypted evidence, baseline, FileRunControl, telemetry."""
from __future__ import annotations

import contextlib
import json
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import crypto_info, derive_key, generate_signing_key
from aegis.evidence import EvidenceStore
from aegis.models import EXIT_CANCELLED, EXIT_FINDINGS, EXIT_INVALID, EXIT_PAUSED, EXIT_POLICY, SEVERITY_ORDER
from aegis.runner import FileRunControl, run_scan
from aegis.store import Store
from tests.test_runner import LabServer, SOURCE_ASSET, SOURCE_ROOT, make_roe

LAB_SECRET = "sk-lab-not-a-real-key-0123456789"
ACTIVE_AEAD_LABEL = crypto_info()["aead"]["active_label"]


class _StubTelemetry:
    def __init__(self) -> None:
        self.spans: list[tuple[str, dict]] = []
        self.metrics: list[tuple[str, float, dict]] = []
        self.flushed = 0

    @contextlib.contextmanager
    def span(self, name: str, *, attributes: dict | None = None):
        self.spans.append((name, dict(attributes or {})))
        yield {"name": name, "attributes": dict(attributes or {})}

    def record_metric(self, name: str, value: float, *, attributes: dict | None = None) -> None:
        self.metrics.append((name, value, dict(attributes or {})))

    def flush(self) -> dict:
        self.flushed += 1
        return {"enabled": True}


class StoreInjectionAndKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = generate_signing_key("ed25519")

    def test_injected_store_is_used_not_closed_and_no_sqlite_written(self) -> None:
        store = Store(":memory:")
        self.addCleanup(store.close)
        roe = make_roe(self.key, engagement_id="eng_v2_store", include=[SOURCE_ASSET])
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(
                roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical", store=store,
            )
            self.assertEqual(result.status, "COMPLETED")
            self.assertEqual(result.exit_code, 0)
            self.assertFalse((Path(out) / "aegis.db").exists())
            # Store stays usable after the run (the runner did not close it).
            self.assertTrue(store.get("runs", result.run_id))
            self.assertTrue(store.list("findings", engagement_id="eng_v2_store"))
            self.assertTrue(store.get("roes", "eng_v2_store"))
            payload = store.get("runs", f"payload:{result.run_id}")
            self.assertIsInstance(payload, dict)
            self.assertEqual(payload["roe"]["engagement_id"], "eng_v2_store")
            self.assertEqual(payload["source_asset"], SOURCE_ASSET)

    def test_ed25519_signed_roe_runs_and_wrong_key_denies(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_v2_ed", include=[SOURCE_ASSET])
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(
                roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical",
            )
            self.assertEqual(result.status, "COMPLETED")
            self.assertEqual(result.exit_code, 0)
        wrong = generate_signing_key("ed25519")
        with tempfile.TemporaryDirectory() as out:
            denied = run_scan(
                roe=roe, signing_key=wrong, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT,
            )
            self.assertEqual(denied.exit_code, EXIT_POLICY)
            self.assertEqual(denied.error, "ROE_SIGNATURE_INVALID")

    def test_encrypted_evidence_at_rest_and_bundle_verification(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_v2_enc", include=[SOURCE_ASSET])
        cipher_key = derive_key(self.key.material, "aegis-evidence-v1")
        with tempfile.TemporaryDirectory() as out:
            out_path = Path(out)
            result = run_scan(
                roe=roe, signing_key=self.key, store_path=None, out_dir=out, encrypt_evidence=True,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical",
            )
            self.assertEqual(result.status, "COMPLETED", result.error)
            manifest = json.loads((out_path / "run-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["encryption"], "chacha20-poly1305")
            raw_files = list((out_path / "evidence-store").rglob("raw/*"))
            self.assertTrue(raw_files)
            for raw in raw_files:
                self.assertTrue(raw.read_bytes().startswith(b"AEGIS2"), raw.name)
            # Plaintext secret is not stored on disk anywhere outside nothing.
            for path in out_path.rglob("*"):
                if path.is_file() and path.suffix not in (".db", ".json", ".md", ".sarif"):
                    self.assertNotIn(LAB_SECRET.encode(), path.read_bytes(), path.name)
            store = Store(out_path / "aegis.db")
            try:
                findings = store.list("findings", engagement_id="eng_v2_enc")
                self.assertTrue(findings)
                artifact = store.get("evidence", findings[0]["evidence_refs"][0])
                self.assertTrue(artifact["encrypted"])
                self.assertEqual(artifact["encryption"], ACTIVE_AEAD_LABEL)
                plain_store = EvidenceStore(out_path / "evidence-store", cipher_key=cipher_key)
                self.assertTrue(plain_store.verify(artifact))
                raw_bytes = plain_store.get_raw(artifact)
                self.assertIn(b"asset", raw_bytes)
                with self.assertRaises(Exception):
                    EvidenceStore(out_path / "evidence-store", cipher_key=b"1" * 32).get_raw(artifact)
            finally:
                store.close()
            bundle = out_path / "evidence-bundle"
            ok = EvidenceStore.verify_bundle(bundle, key=self.key, cipher_key=cipher_key)
            self.assertTrue(ok["valid"], ok)
            self.assertTrue(ok["signature_valid"])
            self.assertGreater(ok["encrypted_artifacts"], 0)
            integrity_only = EvidenceStore.verify_bundle(bundle, key=self.key)
            self.assertTrue(integrity_only["valid"])
            wrong_cipher = EvidenceStore.verify_bundle(bundle, key=self.key, cipher_key=b"2" * 32)
            self.assertFalse(wrong_cipher["valid"])
            self.assertTrue(any("DECRYPT_FAILED" in e for e in wrong_cipher["errors"]))
            # Bundle ciphertext does not contain the plaintext lab secret.
            for path in bundle.rglob("*"):
                if path.is_file():
                    self.assertNotIn(LAB_SECRET.encode(), path.read_bytes(), str(path))


class BaselineRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = generate_signing_key("ed25519")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_baseline_suppresses_matching_dedup_keys_and_changes_exit(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_v2_base", include=[SOURCE_ASSET])
        first = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=self.root / "first",
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="low",
        )
        self.assertEqual(first.exit_code, EXIT_FINDINGS)
        findings_doc = json.loads((self.root / "first" / "findings.json").read_text(encoding="utf-8"))
        failing = [
            f for f in findings_doc["findings"]
            if SEVERITY_ORDER.get(f["severity"], 0) >= SEVERITY_ORDER["low"]
        ]
        self.assertTrue(failing)
        entries = [
            {"dedup_key": f["dedup_key"], "finding_id": f["finding_id"], "status": "FALSE_POSITIVE",
             "reason": "reviewed"}
            for f in failing
        ]
        baseline = {"schema_version": "1.0", "engagement_id": "eng_v2_base", "entries": entries}
        second = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=self.root / "second",
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="low", baseline=baseline,
        )
        self.assertEqual(second.exit_code, 0, second.error)
        manifest = json.loads((self.root / "second" / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["baseline"]["suppressed"], len(failing))
        self.assertEqual(sorted(manifest["baseline"]["suppressed_dedup_keys"]),
                         sorted({f["dedup_key"] for f in failing}))
        second_findings = json.loads((self.root / "second" / "findings.json").read_text(encoding="utf-8"))
        kept_keys = {f["dedup_key"] for f in second_findings["findings"]}
        self.assertTrue(kept_keys.isdisjoint({f["dedup_key"] for f in failing}))
        self.assertEqual(len(second_findings["baseline_suppressed"]), len(failing))
        self.assertEqual(second_findings["counts"]["confirmed"], 0)
        sarif = json.loads((self.root / "second" / "findings.sarif").read_text(encoding="utf-8"))
        suppressed_results = [
            r for r in sarif["runs"][0]["results"] if r.get("suppressions")
        ]
        self.assertEqual(len(suppressed_results), len(failing))
        report = (self.root / "second" / "report.md").read_text(encoding="utf-8")
        self.assertIn("Baselined findings (suppressed)", report)

    def test_nonmatching_baseline_does_not_suppress(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_v2_nomatch", include=[SOURCE_ASSET])
        baseline = {"entries": [
            {"dedup_key": "sha256:" + "0" * 64, "finding_id": "f_other", "status": "FALSE_POSITIVE"}
        ]}
        result = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=self.root / "nomatch",
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="low", baseline=baseline,
        )
        self.assertEqual(result.exit_code, EXIT_FINDINGS)
        manifest = json.loads((self.root / "nomatch" / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["baseline"]["suppressed"], 0)

    def test_invalid_baseline_is_rejected_as_invalid_input(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_v2_badbase", include=[SOURCE_ASSET])
        for bad in (
            {"entries": [{"dedup_key": "sha256:x", "status": "VALIDATED"}]},
            {"entries": [{"status": "FALSE_POSITIVE"}]},
            {"not_entries": []},
            "nope",
        ):
            with tempfile.TemporaryDirectory() as out:
                result = run_scan(
                    roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                    source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, baseline=bad,  # type: ignore[arg-type]
                )
                self.assertEqual(result.exit_code, EXIT_INVALID)
                self.assertEqual(result.status, "invalid")
                self.assertTrue(str(result.error).startswith("INVALID_BASELINE"))


class SignedBaselineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = generate_signing_key("ed25519")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_tampered_signed_baseline_fails_closed(self) -> None:
        from aegis.baseline import create_baseline, sign_baseline

        roe = make_roe(self.key, engagement_id="eng_v2_signedbase", include=[SOURCE_ASSET])
        signed = sign_baseline(create_baseline([
            {"finding_id": "f1", "status": "FALSE_POSITIVE", "dedup_key": "sha256:" + "a" * 64}
        ]), self.key)
        with tempfile.TemporaryDirectory() as out:
            ok = run_scan(
                roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="low", baseline=signed,
            )
            self.assertEqual(ok.exit_code, EXIT_FINDINGS, ok.error)
        tampered = dict(signed)
        tampered["entries"] = [dict(signed["entries"][0], status="ACCEPTED_RISK")]
        with tempfile.TemporaryDirectory() as out:
            bad = run_scan(
                roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, baseline=tampered,
            )
            self.assertEqual(bad.exit_code, EXIT_INVALID)
            self.assertEqual(bad.status, "invalid")
            self.assertIn("BASELINE_SIGNATURE_INVALID", bad.error)
        with tempfile.TemporaryDirectory() as out:
            no_key = run_scan(
                roe=roe, signing_key=None, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, baseline=signed,
            )
            self.assertEqual(no_key.exit_code, EXIT_INVALID)
            self.assertIn("BASELINE_SIGNATURE_INVALID", no_key.error)


class FileRunControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = generate_signing_key("ed25519")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_missing_and_corrupt_control_files_mean_run(self) -> None:
        path = self.root / ".control.json"
        control = FileRunControl(path)
        self.assertEqual(control.check(), "run")
        path.write_text("{not json", encoding="utf-8")
        self.assertEqual(control.check(), "run")
        path.write_text(json.dumps({"state": "bogus"}), encoding="utf-8")
        self.assertEqual(control.check(), "run")
        control.pause()
        self.assertEqual(control.check(), "pause")
        self.assertEqual(FileRunControl(path).check(), "pause")
        control.resume()
        self.assertEqual(control.check(), "run")
        control.cancel()
        self.assertEqual(control.check(), "cancel")

    def test_pause_then_cli_style_resume_and_cancel(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_v2_ctl", include=[SOURCE_ASSET])
        out = self.root / "run"
        control = FileRunControl(out / ".control.json")
        control.pause()
        first = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=out,
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical", control=control,
        )
        self.assertEqual(first.exit_code, EXIT_PAUSED)
        self.assertEqual(first.status, "PAUSED")
        # The control file is intact and the paused run can be resumed with the
        # same run id and out dir: the resume invocation consumes the pause marker.
        self.assertEqual(control.check(), "pause")
        resumed = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=out,
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical",
            run_id=first.run_id, control=control,
        )
        self.assertEqual(resumed.exit_code, 0, resumed.error)
        self.assertEqual(resumed.status, "COMPLETED")
        self.assertEqual(control.check(), "run")

        cancel_out = self.root / "cancel"
        cancel_control = FileRunControl(cancel_out / ".control.json")
        cancel_control.cancel()
        cancelled = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=cancel_out,
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical", control=cancel_control,
        )
        self.assertEqual(cancelled.exit_code, EXIT_CANCELLED)
        again = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=cancel_out,
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical",
            run_id=cancelled.run_id, control=FileRunControl(cancel_out / ".control.json"),
        )
        self.assertEqual(again.exit_code, EXIT_CANCELLED)
        self.assertEqual(again.error, "RUN_CANCELLED_CANNOT_RESUME")

    def test_control_file_parameter_is_used(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_v2_ctlfile", include=[SOURCE_ASSET])
        out = self.root / "ctlfile"
        control_path = self.root / "elsewhere" / "control.json"
        FileRunControl(control_path).pause()
        result = run_scan(
            roe=roe, signing_key=self.key, store_path=None, out_dir=out,
            source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="critical",
            control_file=control_path,
        )
        self.assertEqual(result.exit_code, EXIT_PAUSED)
        # FileRunControl writes atomically and owner-only.
        import os
        import stat

        self.assertEqual(stat.S_IMODE(os.stat(control_path).st_mode), 0o600)
        self.assertEqual(FileRunControl(control_path).check(), "pause")


class RunnerTelemetryTests(unittest.TestCase):
    def test_telemetry_spans_and_metrics_are_recorded(self) -> None:
        key = generate_signing_key("ed25519")
        roe = make_roe(key, engagement_id="eng_v2_tel", include=[SOURCE_ASSET, "127.0.0.1"])
        telemetry = _StubTelemetry()
        with LabServer() as lab, tempfile.TemporaryDirectory() as out:
            result = run_scan(
                roe=roe, signing_key=key, store_path=None, out_dir=out,
                source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                fail_on="critical", telemetry=telemetry,
            )
            self.assertEqual(result.status, "COMPLETED")
        names = [name for name, _attrs in telemetry.spans]
        self.assertIn("agent.run", names)
        self.assertIn("report.write", names)
        agent_roles = {attrs.get("agent") for name, attrs in telemetry.spans if name == "agent.run"}
        self.assertEqual(agent_roles, {"recon", "code_audit", "web_test", "verify"})
        self.assertTrue(any(m[0] == "aegis.run.exit_code" for m in telemetry.metrics))
        self.assertGreaterEqual(telemetry.flushed, 1)
        # Telemetry attributes never contain raw secrets.
        self.assertNotIn(LAB_SECRET, json.dumps([(n, a) for n, a in telemetry.spans]))


if __name__ == "__main__":
    unittest.main()
