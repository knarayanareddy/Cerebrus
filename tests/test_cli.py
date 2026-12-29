"""CLI tests (impl D): subcommands, JSON output, exit codes."""
from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis.cli import AUTHORIZED_USE, main
from aegis.models import Action, RoE
from aegis.roe import approve_roe, generate_key, verify_approval
from aegis.store import Store
from tests.test_runner import LabServer, SOURCE_ASSET, SOURCE_ROOT, make_roe

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "aegis", *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=90,
    )


class CliHelpAndInputTests(unittest.TestCase):
    def test_help_contains_authorized_use(self) -> None:
        for argv in (["--help"], ["scope", "--help"], ["run", "--help"], ["view", "--help"], ["evidence", "verify", "--help"], ["approve", "--help"]):
            proc = run_cli(*argv)
            self.assertEqual(proc.returncode, 0, (argv, proc.stderr))
            self.assertIn(AUTHORIZED_USE, proc.stdout, argv)

    def test_invalid_input_exits_5_without_traceback(self) -> None:
        proc = run_cli("run")
        self.assertEqual(proc.returncode, 5)
        self.assertNotIn("Traceback", proc.stderr)
        proc = run_cli("bogus-command")
        self.assertEqual(proc.returncode, 5)
        self.assertNotIn("Traceback", proc.stderr)
        proc = run_cli("scope", "validate", "--roe", "/nonexistent/roe.json", "--key", "/nonexistent/key")
        self.assertEqual(proc.returncode, 5)
        self.assertNotIn("Traceback", proc.stderr)

    def test_main_returns_5_for_invalid_args(self) -> None:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["run", "--fail-on"])
        self.assertEqual(code, 5)


class CliScopeTests(unittest.TestCase):
    def test_scope_init_approve_validate_revoke_flow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = root / "keyfile"
            draft = root / "draft.json"
            approved = root / "approved.json"
            revoked = root / "revoked.json"
            proc = run_cli(
                "scope", "init", "--out", str(draft), "--key", str(key),
                "--engagement-id", "eng_cli", "--source-asset", SOURCE_ASSET,
                "--url", "http://127.0.0.1:8080/", "--hours", "2",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(draft.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "DRAFT")
            self.assertEqual(data["assets"]["include"], [SOURCE_ASSET, "127.0.0.1"])
            self.assertEqual(data["permissions"]["allowed_tools"], ["source.list", "source.read", "code.scan", "http.observe"])
            self.assertEqual(data["permissions"]["maximum_risk"], "R1")
            self.assertEqual(stat.S_IMODE(os.stat(key).st_mode) & 0o077, 0)

            proc = run_cli("scope", "validate", "--roe", str(draft), "--key", str(key))
            self.assertEqual(proc.returncode, 3, proc.stderr)
            self.assertFalse(json.loads(proc.stdout)["valid"])

            proc = run_cli("scope", "approve", "--roe-in", str(draft), "--roe-out", str(approved),
                           "--key", str(key), "--approved-by", "user_ops")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(json.loads(approved.read_text(encoding="utf-8"))["status"], "APPROVED")

            proc = run_cli("scope", "validate", "--roe", str(approved), "--key", str(key))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["valid"])
            self.assertTrue(payload["signature_valid"])
            self.assertTrue(payload["window_valid"])
            self.assertEqual(payload["errors"], [])

            # Tamper with the approved scope: validation must fail closed.
            tampered = json.loads(approved.read_text(encoding="utf-8"))
            tampered["assets"]["include"].append("attacker.example")
            tampered_path = root / "tampered.json"
            tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
            proc = run_cli("scope", "validate", "--roe", str(tampered_path), "--key", str(key))
            self.assertEqual(proc.returncode, 3)
            self.assertIn("ROE_SIGNATURE_INVALID", json.loads(proc.stdout)["errors"])

            proc = run_cli("scope", "revoke", "--roe-in", str(approved), "--roe-out", str(revoked),
                           "--key", str(key), "--revoked-by", "user_ops")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            proc = run_cli("scope", "validate", "--roe", str(revoked), "--key", str(key))
            self.assertEqual(proc.returncode, 3)
            self.assertEqual(json.loads(proc.stdout)["status"], "REVOKED")

    def test_scope_init_requires_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli("scope", "init", "--out", str(Path(tmp) / "d.json"), "--key", str(Path(tmp) / "k"))
            self.assertEqual(proc.returncode, 5)


class CliRunAndEvidenceTests(unittest.TestCase):
    def test_run_and_evidence_verify_with_exit_codes(self) -> None:
        key = generate_key()
        with LabServer() as lab, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roe = make_roe(key, engagement_id="eng_cli_run", include=[SOURCE_ASSET, "127.0.0.1"])
            roe_path = root / "roe.json"
            roe_path.write_text(json.dumps(roe.to_dict()), encoding="utf-8")
            key_path = root / "keyfile"
            from aegis.roe import save_key

            save_key(key_path, key)
            out = root / "out"
            proc = run_cli(
                "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
                "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
                "--url", lab.url, "--fail-on", "critical",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            summary = json.loads(proc.stdout)
            self.assertEqual(summary["status"], "COMPLETED")
            self.assertEqual(summary["exit_code"], 0)
            self.assertGreater(summary["confirmed_findings"], 0)
            self.assertTrue((out / "findings.sarif").is_file())

            proc = run_cli("evidence", "verify", "--bundle", str(out / "evidence-bundle"), "--key", str(key_path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            result = json.loads(proc.stdout)
            self.assertTrue(result["valid"])
            self.assertTrue(result["signature_valid"])

            # Tamper one artifact: verification must fail with exit 1.
            manifest = json.loads((out / "evidence-bundle" / "manifest.json").read_text(encoding="utf-8"))
            rel = next(path for path in manifest["files"] if path.startswith("artifacts/redacted/"))
            target = out / "evidence-bundle" / rel
            target.write_bytes(target.read_bytes() + b"tampered")
            proc = run_cli("evidence", "verify", "--bundle", str(out / "evidence-bundle"), "--key", str(key_path))
            self.assertEqual(proc.returncode, 1)
            self.assertFalse(json.loads(proc.stdout)["valid"])

    def test_run_with_tampered_roe_exits_3(self) -> None:
        key = generate_key()
        with LabServer() as lab, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roe = make_roe(key, engagement_id="eng_cli_tamper", include=[SOURCE_ASSET, "127.0.0.1"])
            data = roe.to_dict()
            data["assets"]["include"].append("evil.example")
            roe_path = root / "roe.json"
            roe_path.write_text(json.dumps(data), encoding="utf-8")
            from aegis.roe import save_key

            key_path = root / "keyfile"
            save_key(key_path, key)
            proc = run_cli("run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(root / "out"),
                           "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--url", lab.url)
            self.assertEqual(proc.returncode, 3, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["status"], "DENIED")

    def test_run_with_invalid_fail_on_exits_5(self) -> None:
        key = generate_key()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roe = make_roe(key, engagement_id="eng_cli_bad_failon")
            roe_path = root / "roe.json"
            roe_path.write_text(json.dumps(roe.to_dict()), encoding="utf-8")
            from aegis.roe import save_key

            key_path = root / "keyfile"
            save_key(key_path, key)
            proc = run_cli("run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(root / "out"),
                           "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "nope")
            self.assertEqual(proc.returncode, 5)


class CliApprovalTests(unittest.TestCase):
    def test_approve_action_creates_signed_approval(self) -> None:
        key = generate_key()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roe = make_roe(key, engagement_id="eng_cli_approve")
            roe_path = root / "roe.json"
            roe_path.write_text(json.dumps(roe.to_dict()), encoding="utf-8")
            from aegis.roe import save_key

            key_path = root / "keyfile"
            save_key(key_path, key)
            store_path = root / "aegis.db"
            store = Store(store_path)
            action = Action(
                id="act_approve_1",
                tenant_id="default",
                engagement_id="eng_cli_approve",
                objective_id="obj_1",
                intent_id="int_1",
                tool="http.observe",
                parameters={"url": "http://127.0.0.1:8080/", "method": "GET"},
                actor="agent:web_tester",
            )
            store.put("actions", action.id, action.to_dict(), tenant_id="default", engagement_id="eng_cli_approve")
            store.close()

            proc = run_cli("approve", "--store", str(store_path), "--roe", str(roe_path), "--key", str(key_path),
                           "--action-id", action.id, "--approved-by", "user_ops", "--strength", "strong", "--ttl", "600")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["approval_id"].startswith("apr_"))
            self.assertTrue(payload["action_hash"].startswith("sha256:"))
            store = Store(store_path)
            try:
                doc = store.get("approvals", payload["approval_id"])
            finally:
                store.close()
            self.assertIsInstance(doc, dict)
            from aegis.broker import _approval_from_dict

            approval = _approval_from_dict(doc)
            self.assertIsNotNone(approval)
            self.assertTrue(verify_approval(approval, key))
            self.assertEqual(approval.strength, "strong")
            self.assertEqual(approval.approved_by, "user_ops")

            # Wrong key for the RoE is a policy failure (exit 3).
            other_key_path = root / "other_key"
            save_key(other_key_path, generate_key())
            proc = run_cli("approve", "--store", str(store_path), "--roe", str(roe_path), "--key", str(other_key_path),
                           "--action-id", action.id, "--approved-by", "user_ops")
            self.assertEqual(proc.returncode, 3)

            # Unknown action is invalid input (exit 5).
            proc = run_cli("approve", "--store", str(store_path), "--roe", str(roe_path), "--key", str(key_path),
                           "--action-id", "act_missing", "--approved-by", "user_ops")
            self.assertEqual(proc.returncode, 5)


if __name__ == "__main__":
    unittest.main()
