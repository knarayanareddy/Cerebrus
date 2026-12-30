"""CLI v1.0 tests: Ed25519 default, encryption, pause/cancel, baseline, skill, MCP, watch, plan."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aegis.cli import AUTHORIZED_USE
from aegis.crypto import crypto_info, generate_signing_key, save_signing_key
from aegis.runner import FileRunControl
from tests.test_runner import SOURCE_ASSET, SOURCE_ROOT, make_roe

REPO_ROOT = Path(__file__).resolve().parent.parent
ACTIVE_AEAD_LABEL = crypto_info()["aead"]["active_label"]


def run_cli(*args: str, input_text: str | None = None, timeout: int = 120,
            env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "aegis", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        input=input_text,
        timeout=timeout,
        env=env,
    )


def write_key(path: Path):
    key = generate_signing_key("ed25519")
    save_signing_key(path, key)
    return key


def write_roe(root: Path, *, engagement_id: str, include: list[str] | None = None,
              key=None, max_risk: str = "R1") -> tuple[Path, Path, object]:
    key = key or generate_signing_key("ed25519")
    key_path = root / "roe.key"
    if not key_path.exists():
        save_signing_key(key_path, key)
    roe = make_roe(key, engagement_id=engagement_id, include=include or [SOURCE_ASSET], max_risk=max_risk)
    roe_path = root / f"{engagement_id}.roe.json"
    roe_path.write_text(json.dumps(roe.to_dict()), encoding="utf-8")
    return roe_path, key_path, key


class CliV2HelpTests(unittest.TestCase):
    def test_new_commands_help_contains_authorized_use(self) -> None:
        for argv in (
            ["pause", "--help"], ["cancel", "--help"], ["resume", "--help"],
            ["remediate", "--help"], ["retest", "--help"], ["prove", "--help"],
            ["watch", "--help"], ["baseline", "--help"], ["skill", "--help"],
            ["mcp", "--help"], ["plan", "--help"],
            ["memory", "--help"], ["graph", "--help"], ["triage", "--help"],
        ):
            proc = run_cli(*argv)
            self.assertEqual(proc.returncode, 0, (argv, proc.stderr))
            self.assertIn(AUTHORIZED_USE, proc.stdout, argv)


class CliEd25519AndEncryptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_scope_init_defaults_to_ed25519_and_full_flow(self) -> None:
        key = self.root / "aegis.key"
        draft = self.root / "draft.json"
        approved = self.root / "roe.json"
        proc = run_cli(
            "scope", "init", "--out", str(draft), "--key", str(key),
            "--engagement-id", "eng_cli_ed", "--source-asset", SOURCE_ASSET,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["key_scheme"], "ed25519")
        key_doc = json.loads(key.read_text(encoding="utf-8"))
        self.assertEqual(key_doc["scheme"], "ed25519")
        self.assertEqual(stat.S_IMODE(os.stat(key).st_mode), 0o600)

        proc = run_cli("scope", "approve", "--roe-in", str(draft), "--roe-out", str(approved),
                       "--key", str(key), "--approved-by", "user_ops")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        roe_doc = json.loads(approved.read_text(encoding="utf-8"))
        self.assertTrue(roe_doc["approval"]["signature"].startswith("ed25519:"))
        proc = run_cli("scope", "validate", "--roe", str(approved), "--key", str(key))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["valid"])

        out = self.root / "out"
        proc = run_cli(
            "run", "--roe", str(approved), "--key", str(key), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "critical",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["status"], "COMPLETED")
        self.assertEqual(summary["encryption"], "none")
        self.assertTrue((out / "run-manifest.json").is_file())

        proc = run_cli("evidence", "verify", "--bundle", str(out / "evidence-bundle"), "--key", str(key))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["valid"])
        self.assertTrue(result["signature_valid"])

    def test_hushmac_scheme_is_still_available(self) -> None:
        key = self.root / "hmac.key"
        draft = self.root / "draft.json"
        proc = run_cli("scope", "init", "--out", str(draft), "--key", str(key),
                       "--source-asset", SOURCE_ASSET, "--key-scheme", "hmac-sha256")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["key_scheme"], "hmac-sha256")
        self.assertEqual(len(key.read_text(encoding="utf-8").strip()), 64)

    def test_encrypted_evidence_verify_and_decrypt(self) -> None:
        roe_path, key_path, _key = write_roe(self.root, engagement_id="eng_cli_enc")
        out = self.root / "out"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
            "--fail-on", "critical", "--encrypt-evidence",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["encryption"], "chacha20-poly1305")
        manifest = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["encryption"], "chacha20-poly1305")
        raw_files = list((out / "evidence-store").rglob("raw/*"))
        self.assertTrue(raw_files)
        for raw in raw_files:
            self.assertTrue(raw.read_bytes().startswith(b"AEGIS2"))

        proc = run_cli("evidence", "verify", "--bundle", str(out / "evidence-bundle"), "--key", str(key_path))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["valid"])
        self.assertGreater(result["encrypted_artifacts"], 0)

        # Without a key the bundle hash-integrity still verifies but is not authenticated.
        proc = run_cli("evidence", "verify", "--bundle", str(out / "evidence-bundle"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        unsigned = json.loads(proc.stdout)
        self.assertTrue(unsigned["valid"])
        self.assertIsNone(unsigned["signature_valid"])

        dest = self.root / "decrypted"
        proc = run_cli("evidence", "verify", "--bundle", str(out / "evidence-bundle"),
                       "--key", str(key_path), "--decrypt-to", str(dest))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        decrypted = json.loads(proc.stdout)
        self.assertGreater(decrypted["decrypted"]["files"], 0)
        files = list(dest.iterdir())
        self.assertTrue(files)
        for path in files:
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertTrue(any(b"repo:local/vulnlab" in path.read_bytes() for path in files))

        # Wrong key fails signature and decryption checks.
        other_key = self.root / "other.key"
        write_key(other_key)
        proc = run_cli("evidence", "verify", "--bundle", str(out / "evidence-bundle"),
                       "--key", str(other_key), "--decrypt-to", str(self.root / "bad-decrypt"))
        self.assertEqual(proc.returncode, 1)
        bad = json.loads(proc.stdout)
        self.assertFalse(bad["valid"])
        self.assertFalse(bad["signature_valid"])

    def test_evidence_previous_key_and_rekey(self) -> None:
        from aegis.crypto import derive_key
        from aegis.evidence import EvidenceArtifact, EvidenceIntegrityError, EvidenceStore

        roe_path, key_path, key = write_roe(self.root, engagement_id="eng_cli_rot")
        out = self.root / "rot"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
            "--fail-on", "critical", "--encrypt-evidence",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        store_dir = out / "evidence-store"
        metas = sorted(store_dir.glob("*/meta/*.json"))
        self.assertTrue(metas)
        old_art = EvidenceArtifact.from_dict(json.loads(metas[0].read_text(encoding="utf-8")))
        self.assertEqual(old_art.encryption, ACTIVE_AEAD_LABEL)
        old_cipher = derive_key(key.material, "aegis-evidence-v1")
        plain = EvidenceStore(store_dir, cipher_key=old_cipher).get_raw(old_art)

        new_key_path = self.root / "new.key"
        new_key = write_key(new_key_path)
        proc = run_cli(
            "evidence", "rekey", "--dir", str(store_dir),
            "--key", str(key_path), "--new-key", str(new_key_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertGreater(summary["rekeyed"], 0)
        self.assertEqual(summary["encryption_labels"], [ACTIVE_AEAD_LABEL])
        rotated = EvidenceArtifact.from_dict(json.loads(metas[0].read_text(encoding="utf-8")))
        self.assertEqual(rotated.encryption, ACTIVE_AEAD_LABEL)
        new_cipher = derive_key(new_key.material, "aegis-evidence-v1")
        new_store = EvidenceStore(store_dir, cipher_key=new_cipher)
        self.assertTrue(new_store.verify(rotated))
        self.assertEqual(new_store.get_raw(rotated), plain)
        with self.assertRaises(EvidenceIntegrityError):
            EvidenceStore(store_dir, cipher_key=old_cipher).get_raw(rotated)

        # Previous-key option: bundle ciphertext under the old key, signed by the new key.
        legacy_store = EvidenceStore(self.root / "legacy-evidence", cipher_key=old_cipher)
        art = legacy_store.put(
            "status ok", kind="tool_output", media_type="text/plain",
            engagement_id="eng_old", tenant_id="t1", actor="agent",
        )
        bundle = legacy_store.export_bundle(self.root / "old-bundle", "eng_old", [art], key=new_key)
        dest = self.root / "prev-decrypt"
        proc = run_cli(
            "evidence", "verify", "--bundle", str(bundle), "--key", str(new_key_path),
            "--previous-key", str(key_path), "--decrypt-to", str(dest),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["valid"], result.get("errors"))
        self.assertTrue(result["signature_valid"])
        self.assertGreater(result["decrypted"]["files"], 0)
        self.assertTrue(any(b"status ok" in path.read_bytes() for path in dest.iterdir()))
        # Without the previous key, the old ciphertext cannot be read.
        proc = run_cli("evidence", "verify", "--bundle", str(bundle), "--key", str(new_key_path))
        self.assertEqual(proc.returncode, 1)
        missing = json.loads(proc.stdout)
        self.assertFalse(missing["valid"])
        self.assertTrue(any(e.startswith("DECRYPT_FAILED") for e in missing["errors"]))

    def test_evidence_rekey_with_store_updates_legacy_persisted_record(self) -> None:
        from aegis.crypto import AEAD_LABEL_LEGACY, aead_encrypt, derive_key
        from aegis.evidence import _aad, EvidenceArtifact, EvidenceStore
        from aegis.store import Store

        roe_path, key_path, key = write_roe(self.root, engagement_id="eng_cli_rekey_store")
        out = self.root / "rekey-store"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
            "--fail-on", "critical", "--encrypt-evidence",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        store_dir = out / "evidence-store"
        db_path = out / "aegis.db"
        db = Store(db_path)
        self.addCleanup(db.close)
        metas = sorted(store_dir.glob("*/meta/*.json"))
        self.assertTrue(metas)
        old_art = EvidenceArtifact.from_dict(json.loads(metas[0].read_text(encoding="utf-8")))
        old_cipher = derive_key(key.material, "aegis-evidence-v1")
        reader = EvidenceStore(store_dir, cipher_key=old_cipher)
        plain_raw = reader.get_raw(old_art)
        plain_red = reader.get_redacted(old_art)
        # Rewrite this artifact to the legacy AEGIS1 format and label in files, meta and DB.
        raw_file = store_dir / old_art.engagement_id / "raw" / old_art.sha256
        red_file = store_dir / old_art.engagement_id / "redacted" / old_art.redacted_sha256
        for path, plain, part in (
            (raw_file, plain_raw, "raw"),
            (red_file, plain_red, "redacted"),
        ):
            os.chmod(path, 0o600)
            path.write_bytes(aead_encrypt(old_cipher, plain, aad=_aad(part), algorithm=AEAD_LABEL_LEGACY))
        legacy = EvidenceArtifact.from_dict(dict(old_art.to_dict(), encryption=AEAD_LABEL_LEGACY))
        meta_file = store_dir / old_art.engagement_id / "meta" / f"{old_art.evidence_id}.json"
        os.chmod(meta_file, 0o600)
        meta_file.write_text(json.dumps(legacy.to_dict()), encoding="utf-8")
        db.put(
            "evidence", legacy.evidence_id, legacy.to_dict(),
            tenant_id=legacy.tenant_id, engagement_id=legacy.engagement_id,
        )
        self.assertTrue(reader.verify(legacy))
        self.assertEqual(db.get("evidence", legacy.evidence_id)["encryption"], AEAD_LABEL_LEGACY)

        new_key_path = self.root / "rekey-new.key"
        new_key = write_key(new_key_path)
        proc = run_cli(
            "evidence", "rekey", "--dir", str(store_dir),
            "--key", str(key_path), "--new-key", str(new_key_path),
            "--store", str(db_path),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertTrue(summary["store_updated"])
        updated_doc = db.get("evidence", legacy.evidence_id)
        self.assertEqual(updated_doc["encryption"], ACTIVE_AEAD_LABEL)
        new_cipher = derive_key(new_key.material, "aegis-evidence-v1")
        new_store = EvidenceStore(store_dir, cipher_key=new_cipher)
        self.assertTrue(new_store.verify(updated_doc))
        self.assertEqual(new_store.get_raw(updated_doc), plain_raw)
        # The stale legacy record is not silently accepted under the new key.
        self.assertFalse(new_store.verify(legacy))


class CliControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.roe_path, self.key_path, self.key = write_roe(self.root, engagement_id="eng_cli_ctl")

    def _run_args(self, out: Path, run_id: str) -> list[str]:
        return [
            "run", "--roe", str(self.roe_path), "--key", str(self.key_path), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
            "--fail-on", "critical", "--run-id", run_id,
        ]

    def test_pause_then_resume_then_pause_already_finished(self) -> None:
        out = self.root / "paused"
        out.mkdir()
        FileRunControl(out / ".control.json").pause()
        proc = run_cli(*self._run_args(out, "run_pause_cli"))
        self.assertEqual(proc.returncode, 7, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["status"], "PAUSED")
        self.assertEqual(FileRunControl(out / ".control.json").check(), "pause")
        # Re-running with the same run id consumes the pause marker and completes.
        proc = run_cli(*self._run_args(out, "run_pause_cli"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["status"], "COMPLETED")
        # pause/cancel on a finished run reports already_finished and writes nothing new.
        proc = run_cli("pause", "--run-id", "run_pause_cli", "--out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["already_finished"])

    def test_cancel_and_resume_commands(self) -> None:
        out = self.root / "cancelled"
        proc = run_cli("cancel", "--run-id", "run_cancel_cli", "--out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(FileRunControl(out / ".control.json").check(), "cancel")
        proc = run_cli(*self._run_args(out, "run_cancel_cli"))
        self.assertEqual(proc.returncode, 4, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["status"], "CANCELLED")
        proc = run_cli("resume", "--run-id", "run_cancel_cli", "--out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(FileRunControl(out / ".control.json").check(), "run")
        # Cancelled runs cannot resume.
        proc = run_cli(*self._run_args(out, "run_cancel_cli"))
        self.assertEqual(proc.returncode, 4, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["error"], "RUN_CANCELLED_CANNOT_RESUME")

    def test_custom_control_file_is_honoured(self) -> None:
        out = self.root / "custom"
        ctl = self.root / "ctl" / "state.json"
        FileRunControl(ctl).pause()
        proc = run_cli(*self._run_args(out, "run_custom_ctl"), "--control-file", str(ctl))
        # argparse treats unknown option after values: place --control-file before? run_cli order still parses.
        self.assertEqual(proc.returncode, 7, proc.stderr)
        self.assertEqual(FileRunControl(ctl).check(), "pause")


class CliBaselineAndPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_baseline_create_verify_and_run_suppression(self) -> None:
        roe_path, key_path, _key = write_roe(self.root, engagement_id="eng_cli_base")
        first_out = self.root / "first"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(first_out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "low",
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        findings_doc = json.loads((first_out / "findings.json").read_text(encoding="utf-8"))

        # Triaged-only baseline creation from a synthetic findings document.
        draft = self.root / "triaged-findings.json"
        draft.write_text(json.dumps({"engagement_id": "eng_cli_base", "findings": [
            {"finding_id": "f1", "status": "FALSE_POSITIVE", "dedup_key": "sha256:" + "a" * 64},
            {"finding_id": "f2", "status": "VALIDATED", "dedup_key": "sha256:" + "b" * 64},
            {"finding_id": "f3", "status": "ACCEPTED_RISK", "dedup_key": "sha256:" + "c" * 64},
        ]}), encoding="utf-8")
        baseline_path = self.root / "baseline.json"
        proc = run_cli("baseline", "create", "--findings", str(draft), "--out", str(baseline_path),
                       "--key", str(key_path))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        created = json.loads(proc.stdout)
        self.assertEqual(created["entries"], 2)
        self.assertTrue(created["signed"])
        baseline_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
        self.assertEqual([e["finding_id"] for e in baseline_doc["entries"]], ["f1", "f3"])

        proc = run_cli("baseline", "verify", "--file", str(baseline_path), "--key", str(key_path))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["valid"])
        tampered = dict(baseline_doc)
        tampered["entries"] = [dict(baseline_doc["entries"][0], status="ACCEPTED_RISK"), baseline_doc["entries"][1]]
        tampered_path = self.root / "tampered-baseline.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        proc = run_cli("baseline", "verify", "--file", str(tampered_path), "--key", str(key_path))
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(json.loads(proc.stdout)["signature_valid"])
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(self.root / "tampered-run"),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--baseline", str(tampered_path),
        )
        self.assertEqual(proc.returncode, 5, proc.stderr)
        self.assertIn("BASELINE_SIGNATURE_INVALID", json.loads(proc.stdout)["error"])

        # Build a baseline for all findings at/above low and rerun with --baseline.
        from aegis.models import SEVERITY_ORDER

        entries = [
            {"dedup_key": f["dedup_key"], "finding_id": f["finding_id"], "status": "FALSE_POSITIVE"}
            for f in findings_doc["findings"]
            if SEVERITY_ORDER.get(f["severity"], 0) >= SEVERITY_ORDER["low"]
        ]
        run_baseline = self.root / "run-baseline.json"
        run_baseline.write_text(json.dumps({"schema_version": "1.0", "engagement_id": "eng_cli_base",
                                            "entries": entries}), encoding="utf-8")
        second_out = self.root / "second"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(second_out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "low",
            "--baseline", str(run_baseline),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        manifest = json.loads((second_out / "run-manifest.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(manifest["baseline"]["suppressed"], 1)

    def test_plan_is_deterministic_and_never_persisted(self) -> None:
        roe_path, key_path, _key = write_roe(self.root, engagement_id="eng_cli_plan")
        proc = run_cli("plan", "--roe", str(roe_path), "--key", str(key_path),
                       "--source-asset", SOURCE_ASSET, "--url", "http://127.0.0.1:8080/")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["persisted"])
        roles = [o["role"] for o in payload["objectives"]]
        self.assertEqual(roles, ["recon", "code_audit", "web_test", "verify", "report"])
        self.assertNotIn("proposals", payload)


class CliSkillAndMcpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_skill_sign_verify_untrusted_and_tamper(self) -> None:
        script = REPO_ROOT / "scripts" / "sign_example_skill.py"
        out = self.root / "pack"
        key = self.root / "publisher.key"
        proc = subprocess.run([sys.executable, str(script), "--out", str(out), "--key", str(key)],
                              cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        info = json.loads(proc.stdout)
        trust = Path(info["trust_file"])
        proc = run_cli("skill", "verify", "--dir", str(out), "--trust-file", str(trust))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["valid"])
        self.assertTrue(payload["trusted"])

        untrusted = self.root / "untrusted.pub"
        untrusted.write_text("1" * 64 + "\n", encoding="utf-8")
        proc = run_cli("skill", "verify", "--dir", str(out), "--trust-key", str(untrusted))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["error"], "SKILL_UNTRUSTED_PUBLISHER")

        (out / "methodology.md").write_text("# tampered\n", encoding="utf-8")
        proc = run_cli("skill", "verify", "--dir", str(out), "--trust-file", str(trust))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["error"], "SKILL_FILE_HASH_MISMATCH")

    def test_skill_verify_requires_trust_anchor(self) -> None:
        script = REPO_ROOT / "scripts" / "sign_example_skill.py"
        out = self.root / "pack"
        key = self.root / "publisher.key"
        proc = subprocess.run([sys.executable, str(script), "--out", str(out), "--key", str(key)],
                              cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = run_cli("skill", "verify", "--dir", str(out))
        self.assertEqual(proc.returncode, 3, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["valid"])
        self.assertEqual(payload["error"], "SKILL_TRUST_REQUIRED")
        proc = run_cli("skill", "verify", "--dir", str(out), "--allow-untrusted")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["valid"])
        self.assertFalse(payload["trusted"])
        self.assertIn("UNTRUSTED_PUBLISHER", payload["warning"])

    def test_mcp_serve_cli_over_stdio(self) -> None:
        roe_path, key_path, _key = write_roe(self.root, engagement_id="eng_cli_mcp")
        out = self.root / "out"
        proc = run_cli("run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
                       "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "critical")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        store_path = out / "aegis.db"
        requests = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                        "params": {"name": "source.list", "arguments": {"asset": SOURCE_ASSET}}}),
        ]) + "\n"
        proc = run_cli(
            "mcp", "serve", "--roe", str(roe_path), "--key", str(key_path), "--store", str(store_path),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), input_text=requests, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 3, proc.stdout)
        responses = [json.loads(line) for line in lines]
        self.assertEqual([r["id"] for r in responses], [1, 2, 3])
        names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertEqual(names, {"source.list", "source.read", "code.scan"})
        call_result = responses[2]["result"]
        self.assertFalse(call_result["isError"])
        payload = json.loads(call_result["content"][0]["text"])
        self.assertEqual(payload["status"], "executed")
        self.assertIn("app.py", payload["output"]["files"])
        self.assertEqual(proc.stderr.strip(), "")


class CliWatchTests(unittest.TestCase):
    def test_watch_single_cycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roe_path, key_path, _key = write_roe(root, engagement_id="eng_cli_watch")
            out = root / "watch"
            proc = run_cli(
                "watch", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
                "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT),
                "--fail-on", "critical", "--interval", "0.1", "--max-cycles", "1",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            entries = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["cycle"], 1)
            self.assertTrue(entries[0]["changed"])
            self.assertEqual(entries[0]["result"]["status"], "COMPLETED")
            self.assertTrue((out / "cycle-1" / "run-manifest.json").is_file())

    def test_watch_invalid_cycles_exits_5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            roe_path, key_path, _key = write_roe(root, engagement_id="eng_cli_watch_bad")
            proc = run_cli(
                "watch", "--roe", str(roe_path), "--key", str(key_path), "--out", str(root / "w"),
                "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--max-cycles", "0",
            )
            self.assertEqual(proc.returncode, 5)


class CliAdvisoryCommandsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_memory_add_search_redacts_and_isolates_tenants(self) -> None:
        store_path = self.root / "memory.db"
        proc = run_cli(
            "memory", "add", "--store", str(store_path), "--tenant", "acme",
            "--kind", "procedure",
            "--content", "Rotate lab keys; old token=sk-lab-not-a-real-key-0123456789 must be replaced.",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        added = json.loads(proc.stdout)
        self.assertTrue(added["advisory"])
        self.assertNotIn("sk-lab-not-a-real-key-0123456789", added["memory"]["content"])
        self.assertIn("REDACTED", added["memory"]["content"])
        proc = run_cli("memory", "search", "--store", str(store_path), "--tenant", "acme",
                       "--query", "rotate lab keys", "--top-k", "3")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        found = json.loads(proc.stdout)
        self.assertGreaterEqual(found["count"], 1)
        self.assertNotIn("sk-lab-not-a-real-key-0123456789", json.dumps(found))
        proc = run_cli("memory", "search", "--store", str(store_path), "--tenant", "other",
                       "--query", "rotate lab keys")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["count"], 0)

    def test_graph_export_and_missing_store(self) -> None:
        roe_path, key_path, _key = write_roe(self.root, engagement_id="eng_cli_graph")
        out = self.root / "graph-run"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "critical",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        graph_path = self.root / "graph.json"
        proc = run_cli("graph", "export", "--store", str(out / "aegis.db"),
                       "--engagement", "eng_cli_graph", "--out", str(graph_path))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertGreaterEqual(payload["nodes"], 2)
        self.assertGreaterEqual(payload["edges"], 1)
        self.assertEqual(len(json.loads(graph_path.read_text(encoding="utf-8"))["nodes"]), payload["nodes"])
        proc = run_cli("graph", "export", "--store", str(self.root / "missing.db"),
                       "--engagement", "eng_cli_graph")
        self.assertEqual(proc.returncode, 5)

    def test_graph_sync_without_url_is_unavailable(self) -> None:
        roe_path, key_path, _key = write_roe(self.root, engagement_id="eng_cli_graph2")
        out = self.root / "graph-run2"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "critical",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_NEO4J_")}
        proc = run_cli("graph", "sync", "--store", str(out / "aegis.db"),
                       "--engagement", "eng_cli_graph2", env=env)
        self.assertEqual(proc.returncode, 6, proc.stderr)
        self.assertIn("AEGIS_NEO4J_URL", proc.stderr)

    def test_triage_deterministic_and_llm_needs_provider(self) -> None:
        roe_path, key_path, _key = write_roe(self.root, engagement_id="eng_cli_triage")
        out = self.root / "triage-run"
        proc = run_cli(
            "run", "--roe", str(roe_path), "--key", str(key_path), "--out", str(out),
            "--source-asset", SOURCE_ASSET, "--source-root", str(SOURCE_ROOT), "--fail-on", "critical",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        findings_doc = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        finding = findings_doc["findings"][0]
        store_path = out / "aegis.db"
        proc = run_cli("triage", "--roe", str(roe_path), "--key", str(key_path), "--store", str(store_path),
                       "--finding-id", finding["finding_id"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["changed_state"])
        self.assertFalse(payload["persisted"])
        self.assertIn(finding["title"], payload["deterministic"]["summary"])
        self.assertNotIn("llm", payload)
        no_provider_env = {
            k: v for k, v in os.environ.items()
            if not k.startswith(("OPENAI_", "ANTHROPIC_", "OLLAMA_", "AEGIS_PROVIDER_"))
        }
        proc = run_cli("triage", "--roe", str(roe_path), "--key", str(key_path), "--store", str(store_path),
                       "--finding-id", finding["finding_id"], "--llm", env=no_provider_env)
        self.assertEqual(proc.returncode, 6, proc.stderr)
        proc = run_cli("plan", "--roe", str(roe_path), "--key", str(key_path),
                       "--source-asset", SOURCE_ASSET, "--llm", env=no_provider_env)
        self.assertEqual(proc.returncode, 6, proc.stderr)


if __name__ == "__main__":
    unittest.main()
