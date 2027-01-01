"""Runner behaviour tests (impl D): pre-flight policy, exit codes, resume."""
from __future__ import annotations

import json
import shutil
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aegis.evidence import EvidenceStore
from aegis.models import (
    EXIT_CANCELLED,
    EXIT_CLEAN,
    EXIT_FINDINGS,
    EXIT_INCOMPLETE,
    EXIT_INVALID,
    EXIT_PAUSED,
    EXIT_POLICY,
    RoE,
)
from aegis.roe import approve_roe, generate_key, roe_hash, verify_roe
from aegis.runner import RunControl, run_scan
from aegis.store import Store
from labs.vulnerable_app.app import make_server

ALL_TOOLS = [
    "source.list", "source.read", "code.scan", "http.observe",
    "http.active_probe", "terminal.session", "python.session", "browser.session", "proof.lab_demo",
]
SOURCE_ASSET = "repo:local/vulnlab"
SOURCE_ROOT = Path(__file__).resolve().parent.parent / "labs" / "vulnerable_app"


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def make_roe(
    key: bytes,
    *,
    engagement_id: str = "eng_test",
    include: list[str] | None = None,
    allowed_tools: list[str] | None = None,
    max_risk: str = "R1",
    starts_delta_min: int = -5,
    ends_delta_min: int = 60,
) -> RoE:
    now = datetime.now(timezone.utc)
    roe = RoE(
        engagement_id=engagement_id,
        assets_include=list(include if include is not None else [SOURCE_ASSET, "127.0.0.1"]),
        starts_at=iso(now + timedelta(minutes=starts_delta_min)),
        ends_at=iso(now + timedelta(minutes=ends_delta_min)),
        allowed_tools=list(allowed_tools if allowed_tools is not None else ALL_TOOLS),
        maximum_risk=max_risk,
    )
    return approve_roe(roe, key, "user_ops")


class LabServer:
    """Context manager for the vulnerable lab app on an ephemeral port."""

    def __enter__(self) -> "LabServer":
        self.server = make_server("127.0.0.1", 0)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        return self

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def __exit__(self, *exc) -> None:
        try:
            self.server.shutdown()
        finally:
            self.server.server_close()


class _CountingHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        self.server.hit_count += 1  # type: ignore[attr-defined]
        body = b"<html><body>counting server</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class CountingServer:
    def __enter__(self) -> "CountingServer":
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _CountingHandler)
        self.server.hit_count = 0  # type: ignore[attr-defined]
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        return self

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    @property
    def hits(self) -> int:
        return int(self.server.hit_count)  # type: ignore[attr-defined]

    def __exit__(self, *exc) -> None:
        try:
            self.server.shutdown()
        finally:
            self.server.server_close()


class RunnerPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = generate_key()

    def test_invalid_fail_on_exits_5(self) -> None:
        roe = make_roe(self.key)
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="extreme")
        self.assertEqual(result.exit_code, EXIT_INVALID)
        self.assertEqual(result.status, "invalid")

    def test_missing_source_root_exits_5(self) -> None:
        roe = make_roe(self.key)
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=None)
        self.assertEqual(result.exit_code, EXIT_INVALID)
        self.assertEqual(result.error, "SOURCE_ROOT_REQUIRED")

    def test_out_of_scope_target_exits_3_with_zero_requests(self) -> None:
        roe = make_roe(self.key, include=[SOURCE_ASSET])
        with CountingServer() as server, tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              target_url=server.url, fail_on="high")
            self.assertEqual(server.hits, 0)
            self.assertEqual(result.exit_code, EXIT_POLICY)
            self.assertEqual(result.status, "DENIED")
            manifest = json.loads((Path(out) / "run-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "DENIED")
            self.assertEqual(manifest["exit_code"], EXIT_POLICY)
            self.assertEqual(manifest["denied_actions"], [])

    def test_tampered_roe_is_denied_with_zero_requests(self) -> None:
        roe = make_roe(self.key, include=["127.0.0.1"])
        roe.assets_include.append("evil.example")
        self.assertFalse(verify_roe(roe, self.key))
        with CountingServer() as server, tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              target_url=server.url, fail_on="high")
            self.assertEqual(server.hits, 0)
        self.assertEqual(result.exit_code, EXIT_POLICY)
        self.assertEqual(result.error, "ROE_SIGNATURE_INVALID")

    def test_wrong_key_is_denied(self) -> None:
        roe = make_roe(self.key)
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=generate_key(), store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT)
        self.assertEqual(result.exit_code, EXIT_POLICY)

    def test_outside_window_is_denied(self) -> None:
        roe = make_roe(self.key, starts_delta_min=-120, ends_delta_min=-60)
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT)
        self.assertEqual(result.exit_code, EXIT_POLICY)
        self.assertEqual(result.error, "OUTSIDE_TESTING_WINDOW")

    def test_nothing_to_test_is_invalid(self) -> None:
        roe = make_roe(self.key)
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out)
        self.assertEqual(result.exit_code, EXIT_INVALID)

    def test_cancel_exits_4_and_cannot_resume(self) -> None:
        roe = make_roe(self.key)
        control = RunControl()
        control.cancel()
        with LabServer() as lab, tempfile.TemporaryDirectory() as out:
            first = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                             source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                             fail_on="critical", control=control)
            self.assertEqual(first.exit_code, EXIT_CANCELLED)
            self.assertEqual(first.status, "CANCELLED")
            self.assertTrue(Path(out, "run-manifest.json").is_file())
            second = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                              fail_on="critical", run_id=first.run_id, control=RunControl())
            self.assertEqual(second.exit_code, EXIT_CANCELLED)
            self.assertEqual(second.error, "RUN_CANCELLED_CANNOT_RESUME")

    def test_pause_resume_has_no_duplicate_findings(self) -> None:
        with LabServer() as lab, tempfile.TemporaryDirectory() as ref_out, tempfile.TemporaryDirectory() as out:
            reference = run_scan(
                roe=make_roe(self.key, engagement_id="eng_ref"), signing_key=self.key, store_path=None,
                out_dir=ref_out, source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                fail_on="critical",
            )
            self.assertEqual(reference.exit_code, EXIT_CLEAN)
            ref_doc = json.loads(Path(ref_out, "findings.json").read_text(encoding="utf-8"))
            self.assertGreaterEqual(ref_doc["counts"]["confirmed"], 5)
            self.assertGreaterEqual(ref_doc["counts"]["total"], 8)

            control = RunControl()
            control.pause()
            roe = make_roe(self.key, engagement_id="eng_resume")
            paused = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                              fail_on="critical", control=control)
            self.assertEqual(paused.exit_code, EXIT_PAUSED)
            self.assertEqual(paused.status, "PAUSED")
            self.assertEqual(json.loads(Path(out, "run-manifest.json").read_text(encoding="utf-8"))["status"], "PAUSED")

            resumed = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                               source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                               fail_on="critical", run_id=paused.run_id, control=RunControl())
            self.assertEqual(resumed.exit_code, EXIT_CLEAN)
            self.assertEqual(resumed.status, "COMPLETED")
            doc = json.loads(Path(out, "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["counts"]["total"], ref_doc["counts"]["total"])
            self.assertEqual(doc["counts"]["confirmed"], ref_doc["counts"]["confirmed"])
            ids = [f["finding_id"] for f in doc["findings"]]
            self.assertEqual(len(ids), len(set(ids)))
            def _identity(item: dict) -> tuple:
                loc = item.get("location") or {}
                return (item["asset"], loc.get("rule_id"), loc.get("file"), loc.get("condition"), loc.get("occurrence"), loc.get("sink_fingerprint"))

            ref_ids = sorted(_identity(f) for f in ref_doc["findings"])
            resumed_ids = sorted(_identity(f) for f in doc["findings"])
            self.assertEqual(resumed_ids, ref_ids)
            self.assertEqual(len(resumed_ids), len(set(resumed_ids)))
            self.assertEqual([f["status"] for f in doc["findings"]], [f["status"] for f in ref_doc["findings"]])
            self.assertTrue(all(f["status"] in ("VALIDATED", "TRIAGE") for f in doc["findings"]))
            self.assertTrue(any(f["status"] == "TRIAGE" for f in doc["findings"]))

    def test_resume_with_changed_roe_revision_is_denied(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_rev")
        control = RunControl()
        control.pause()
        with LabServer() as lab, tempfile.TemporaryDirectory() as out:
            paused = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                              control=control)
            self.assertEqual(paused.exit_code, EXIT_PAUSED)
            changed = make_roe(self.key, engagement_id="eng_rev", max_risk="R0")
            self.assertNotEqual(roe_hash(changed), roe_hash(roe))
            again = run_scan(roe=changed, signing_key=self.key, store_path=None, out_dir=out,
                             source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                             run_id=paused.run_id)
            self.assertEqual(again.exit_code, EXIT_POLICY)
            self.assertEqual(again.error, "ROE_REVISION_CHANGED")

    def test_blocked_coverage_exits_6_not_0(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_incomplete", include=[SOURCE_ASSET], allowed_tools=["source.list"])
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="high")
            self.assertEqual(result.exit_code, EXIT_INCOMPLETE)
            self.assertEqual(result.status, "COMPLETED")
            manifest = json.loads(Path(out, "run-manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(manifest["incomplete_reasons"])
            self.assertEqual(manifest["counts"]["confirmed"], 0)
            sarif = json.loads(Path(out, "findings.sarif").read_text(encoding="utf-8"))
            self.assertEqual(sarif["runs"][0]["results"], [])
            self.assertTrue(any("coverage blocked" in r for r in manifest["incomplete_reasons"]))

    def test_fail_on_threshold_controls_findings_exit(self) -> None:
        with LabServer() as lab, tempfile.TemporaryDirectory() as out:
            roe = make_roe(self.key, engagement_id="eng_threshold")
            result = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                              fail_on="critical")
            self.assertEqual(result.exit_code, EXIT_CLEAN)
            confirmed = result.confirmed_findings
            self.assertGreater(confirmed, 0)
            sev = json.loads(Path(out, "findings.json").read_text(encoding="utf-8"))["counts"]["by_severity_confirmed"]
            self.assertEqual(sev.get("critical", 0), 0)


class RunnerResumeProvenanceTests(unittest.TestCase):
    """Fix round 1: resume environment provenance, denied-id reuse, input validation."""

    def setUp(self) -> None:
        self.key = generate_key()

    def test_non_roe_object_exits_5(self) -> None:
        with tempfile.TemporaryDirectory() as out:
            result = run_scan(roe={"engagement_id": "eng_x"}, signing_key=None, store_path=None, out_dir=out)  # type: ignore[arg-type]
        self.assertEqual(result.exit_code, EXIT_INVALID)
        self.assertEqual(result.status, "invalid")
        self.assertEqual(result.error, "INVALID_ROE_OBJECT")

    def test_resume_after_source_edit_is_denied_without_new_actions(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_env_edit")
        control = RunControl()
        control.pause()
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            shutil.copytree(SOURCE_ROOT, src, ignore=shutil.ignore_patterns("__pycache__"))
            out = Path(tmp) / "out"
            paused = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=src, fail_on="critical", control=control)
            self.assertEqual(paused.exit_code, EXIT_PAUSED)
            store = Store(out / "aegis.db")
            before_record = store.get("runs", paused.run_id)
            before_actions = len(store.list("actions"))
            store.close()
            self.assertEqual(before_record["status"], "PAUSED")

            app = src / "app.py"
            app.write_text(app.read_text(encoding="utf-8") + "\n# edited after pause\n", encoding="utf-8")
            again = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                             source_asset=SOURCE_ASSET, source_root=src, fail_on="critical", run_id=paused.run_id)
            self.assertEqual(again.exit_code, EXIT_POLICY)
            self.assertEqual(again.error, "ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED")

            store = Store(out / "aegis.db")
            after_record = store.get("runs", paused.run_id)
            after_actions = len(store.list("actions"))
            store.close()
            self.assertEqual(after_record["status"], "PAUSED")
            self.assertEqual(after_actions, before_actions)
            manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["status"], "PAUSED")

    def test_resume_with_different_url_is_denied(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_env_url")
        control = RunControl()
        control.pause()
        with LabServer() as lab1, LabServer() as lab2, tempfile.TemporaryDirectory() as out:
            paused = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab1.url,
                              fail_on="critical", control=control)
            self.assertEqual(paused.exit_code, EXIT_PAUSED)
            again = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                             source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab2.url,
                             fail_on="critical", run_id=paused.run_id)
            self.assertEqual(again.exit_code, EXIT_POLICY)
            self.assertEqual(again.error, "ENVIRONMENT_CHANGED_NEW_RUN_REQUIRED")

    def test_resume_unchanged_completes_with_same_digest(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_env_ok")
        control = RunControl()
        control.pause()
        with LabServer() as lab, tempfile.TemporaryDirectory() as out:
            paused = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                              fail_on="critical", control=control)
            self.assertEqual(paused.exit_code, EXIT_PAUSED)
            out_path = Path(out)
            store = Store(out_path / "aegis.db")
            before = store.get("runs", paused.run_id)
            store.close()
            resumed = run_scan(roe=roe, signing_key=self.key, store_path=None, out_dir=out,
                               source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=lab.url,
                               fail_on="critical", run_id=paused.run_id, control=RunControl())
            self.assertEqual(resumed.exit_code, EXIT_CLEAN, resumed.error)
            store = Store(out_path / "aegis.db")
            after = store.get("runs", paused.run_id)
            store.close()
            self.assertEqual(after["status"], "COMPLETED")
            self.assertEqual(after["environment_digest"], before["environment_digest"])

    def test_denied_run_id_reuse_is_refused(self) -> None:
        with CountingServer() as server, tempfile.TemporaryDirectory() as out:
            bad_roe = make_roe(self.key, engagement_id="eng_denied_reuse", include=[SOURCE_ASSET, "10.0.0.0/8"])
            denied = run_scan(roe=bad_roe, signing_key=self.key, store_path=None, out_dir=out,
                              source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=server.url)
            self.assertEqual(denied.exit_code, EXIT_POLICY)
            self.assertEqual(server.hits, 0)
            good_roe = make_roe(self.key, engagement_id="eng_denied_reuse")
            again = run_scan(roe=good_roe, signing_key=self.key, store_path=None, out_dir=out,
                             source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, target_url=server.url,
                             run_id=denied.run_id)
            self.assertEqual(again.exit_code, EXIT_POLICY)
            self.assertEqual(again.error, "RUN_WAS_DENIED_USE_NEW_RUN_ID")
            self.assertEqual(server.hits, 0)


class RunnerMultiRunScopingTests(unittest.TestCase):
    """Fix round 1: run-scoped bundles and findings with a shared store."""

    def setUp(self) -> None:
        self.key = generate_key()

    def test_two_runs_shared_store_different_out_dirs_bundles_verify(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_multi_bundle")
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "shared.db"
            out1, out2 = Path(tmp) / "out1", Path(tmp) / "out2"
            r1 = run_scan(roe=roe, signing_key=self.key, store_path=store_path, out_dir=out1,
                          source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="high")
            self.assertEqual(r1.exit_code, EXIT_FINDINGS, r1.error)
            r2 = run_scan(roe=roe, signing_key=self.key, store_path=store_path, out_dir=out2,
                          source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="high")
            self.assertEqual(r2.exit_code, EXIT_FINDINGS, r2.error)
            self.assertEqual(r2.status, "COMPLETED")
            for out in (out1, out2):
                check = EvidenceStore.verify_bundle(out / "evidence-bundle", key=self.key)
                self.assertTrue(check["valid"], check["errors"])
                self.assertTrue(check["signature_valid"])

    def test_second_run_clean_source_exits_0_with_carried_over(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_multi_clean")
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "shared.db"
            out1, out2 = Path(tmp) / "out1", Path(tmp) / "out2"
            clean = Path(tmp) / "clean"
            clean.mkdir()
            (clean / "app.py").write_text("print('hello world')\n", encoding="utf-8")
            r1 = run_scan(roe=roe, signing_key=self.key, store_path=store_path, out_dir=out1,
                          source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="high")
            self.assertEqual(r1.exit_code, EXIT_FINDINGS, r1.error)
            first = json.loads((out1 / "findings.json").read_text(encoding="utf-8"))
            confirmed_first = first["counts"]["confirmed"]
            total_first = first["counts"]["total"]
            self.assertEqual(confirmed_first, 0)  # source-only scan has no dynamic HTTP validation
            self.assertGreaterEqual(total_first, 6)

            r2 = run_scan(roe=roe, signing_key=self.key, store_path=store_path, out_dir=out2,
                          source_asset=SOURCE_ASSET, source_root=clean, run_id="run_two_clean", fail_on="high")
            self.assertEqual(r2.exit_code, EXIT_CLEAN, r2.error)
            self.assertEqual(r2.confirmed_findings, 0)
            doc = json.loads((out2 / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["counts"]["confirmed"], 0)
            self.assertEqual(doc["findings"], [])
            self.assertEqual(len(doc["carried_over"]), total_first)
            for carried in doc["carried_over"]:
                if carried["status"] == "VALIDATED":
                    self.assertEqual(carried["validated_run_id"], r1.run_id)
                else:
                    self.assertEqual(carried["status"], "TRIAGE")
                    self.assertEqual(carried["proof_level"], "CORROBORATED")
            sarif = json.loads((out2 / "findings.sarif").read_text(encoding="utf-8"))
            self.assertEqual(sarif["runs"][0]["results"], [])
            report = (out2 / "report.md").read_text(encoding="utf-8")
            self.assertIn("Carried over from earlier runs", report)
            self.assertIn("Confirmed findings: **0**", report)
            manifest = json.loads((out2 / "run-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["counts"]["confirmed"], 0)
            self.assertEqual(len(manifest["carried_over"]), total_first)
            check = EvidenceStore.verify_bundle(out2 / "evidence-bundle", key=self.key)
            self.assertTrue(check["valid"], check["errors"])

    def test_second_run_vulnerable_revalidates_in_new_run(self) -> None:
        roe = make_roe(self.key, engagement_id="eng_multi_vuln")
        with tempfile.TemporaryDirectory() as tmp:
            store_path = Path(tmp) / "shared.db"
            out1, out2 = Path(tmp) / "out1", Path(tmp) / "out2"
            r1 = run_scan(roe=roe, signing_key=self.key, store_path=store_path, out_dir=out1,
                          source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, fail_on="high")
            self.assertEqual(r1.exit_code, EXIT_FINDINGS, r1.error)
            r2 = run_scan(roe=roe, signing_key=self.key, store_path=store_path, out_dir=out2,
                          source_asset=SOURCE_ASSET, source_root=SOURCE_ROOT, run_id="run_two_vuln", fail_on="high")
            self.assertEqual(r2.status, "COMPLETED", r2.error)
            self.assertEqual(r2.exit_code, EXIT_FINDINGS, r2.error)
            doc = json.loads((out2 / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(doc["counts"]["confirmed"], 0)
            self.assertGreaterEqual(doc["counts"]["total"], 6)
            run_two_ids = {f["finding_id"] for f in doc["findings"]}
            for item in doc["findings"]:
                if item["status"] == "VALIDATED":
                    self.assertEqual(item["validated_run_id"], "run_two_vuln")
                else:
                    self.assertEqual(item["status"], "TRIAGE")
                    self.assertEqual(item["proof_level"], "CORROBORATED")
                    self.assertIsNone(item.get("validated_run_id"))
            self.assertTrue(all(c["finding_id"] not in run_two_ids for c in doc["carried_over"]))
            check = EvidenceStore.verify_bundle(out2 / "evidence-bundle", key=self.key)
            self.assertTrue(check["valid"], check["errors"])


if __name__ == "__main__":
    unittest.main()
