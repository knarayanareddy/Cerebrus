"""Tests for V2-13 operator-driven retention and key-rotation scripts."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import derive_key, generate_signing_key, load_signing_key, save_signing_key
from aegis.evidence import EvidenceError, EvidenceStore

ROOT = Path(__file__).resolve().parent.parent


def _load_script(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"aegis_script_{name}", path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


retention_job = _load_script("retention_job")
rotate_keys = _load_script("rotate_keys")


def _run_main(module, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = module.main(argv)
    return code, out.getvalue(), err.getvalue()


def _put(store: EvidenceStore, *, engagement: str = "eng_1", tenant: str = "t1") -> object:
    return store.put(
        b'{"note": "safe lab record"}',
        kind="tool_output",
        media_type="application/json",
        engagement_id=engagement,
        tenant_id=tenant,
        actor="agent:tester",
        source={"action_id": "act_1", "tool": "code.scan"},
    )


def _age(store: EvidenceStore, artifact, created_at: str) -> None:
    meta = store.meta_path(artifact.engagement_id, artifact.evidence_id)
    data = json.loads(meta.read_text(encoding="utf-8"))
    data["created_at"] = created_at
    meta.write_text(json.dumps(data), encoding="utf-8")


class RetentionPlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.store = EvidenceStore(self.base / "evidence")

    def test_policy_defaults_and_roe_override_validation(self) -> None:
        policy = EvidenceStore.retention_policy_days()
        self.assertEqual(policy, {"raw": 30, "redacted": 90, "meta": 365})
        self.assertEqual(EvidenceStore.retention_policy_days(roe={"raw_evidence_retention_days": 7})["raw"], 7)
        self.assertEqual(
            EvidenceStore.retention_policy_days(roe={"raw_evidence_retention_days": 7})["redacted"], 90
        )
        for bad in (True, 0, -1, "7", 4000):
            with self.assertRaises(EvidenceError) as ctx:
                EvidenceStore.retention_policy_days(roe={"raw_evidence_retention_days": bad})
            self.assertEqual(ctx.exception.code, "INVALID_RETENTION_OVERRIDE")

    def test_plan_is_read_only_and_shared_blob_uses_newest_artifact(self) -> None:
        old = _put(self.store)
        same = _put(self.store)  # same content/hash, newer metadata
        _age(self.store, old, "2020-01-01T00:00:00Z")
        _age(self.store, same, "2026-12-01T00:00:00Z")
        plan = self.store.retention_plan(now="2027-01-05T00:00:00Z")
        paths = {c["relative_path"] for c in plan["candidates"]}
        # The raw/redacted blob is shared and its newest reference is 35 days old:
        # expired only for raw (30 d), not for redacted (90 d). The old meta (7 years)
        # is expired; the recent meta (35 d) is not.
        self.assertIn(f"{old.engagement_id}/raw/{old.sha256}", paths)
        self.assertNotIn(f"{old.engagement_id}/redacted/{old.redacted_sha256}", paths)
        self.assertIn(f"{old.engagement_id}/meta/{old.evidence_id}.json", paths)
        self.assertNotIn(f"{old.engagement_id}/meta/{same.evidence_id}.json", paths)
        self.assertIn(old.evidence_id, next(
            c for c in plan["candidates"]
            if c["relative_path"] == f"{old.engagement_id}/raw/{old.sha256}"
        )["evidence_ids"])
        # Dry plan did not delete anything.
        self.assertTrue(self.store.raw_path(old.engagement_id, old.sha256).exists())

    def test_filters_by_engagement_and_tenant(self) -> None:
        a = _put(self.store, engagement="eng_1", tenant="t1")
        b = _put(self.store, engagement="eng_2", tenant="t1")
        c = _put(self.store, engagement="eng_1", tenant="t2")
        for art in (a, b, c):
            _age(self.store, art, "2020-01-01T00:00:00Z")
        by_eng = self.store.retention_plan(now="2030-01-01T00:00:00Z", engagement_id="eng_1")
        self.assertTrue(all(item["engagement_id"] == "eng_1" for item in by_eng["candidates"]))
        by_tenant = self.store.retention_plan(now="2030-01-01T00:00:00Z", tenant_id="t2")
        self.assertTrue(all(item["engagement_id"] == "eng_1" for item in by_tenant["candidates"]))
        self.assertTrue(all(set(item["evidence_ids"]) == {c.evidence_id} for item in by_tenant["candidates"]))

    def test_corrupt_or_symlinked_metadata_blocks_engagement_fail_closed(self) -> None:
        old = _put(self.store)
        same = _put(self.store)  # same shared raw/redacted blob
        _age(self.store, old, "2020-01-01T00:00:00Z")
        _age(self.store, same, "2026-12-01T00:00:00Z")
        newer_meta = self.store.meta_path(same.engagement_id, same.evidence_id)
        newer_meta.write_text("{not valid json", encoding="utf-8")
        plan = self.store.retention_plan(now="2027-01-05T00:00:00Z")
        self.assertGreaterEqual(plan["skipped_invalid"], 1)
        self.assertIn(same.engagement_id, plan["blocked_engagements"])
        self.assertTrue(any(item["reason"] == "INVALID_METADATA" for item in plan["skipped"]))
        # No raw/redacted/meta candidate is emitted for the blocked engagement,
        # so a shared blob still referenced by the unreadable artifact cannot be
        # deleted.
        for candidate in plan["candidates"]:
            self.assertNotEqual(candidate["engagement_id"], same.engagement_id)
        result = self.store.apply_retention(plan["candidates"])
        self.assertEqual(result["deleted_count"], 0)
        self.assertTrue(self.store.raw_path(same.engagement_id, same.sha256).exists())
        self.assertTrue(newer_meta.exists())

        # CLI apply refuses a blocked plan entirely.
        argv = ["--root", str(self.store.root), "--now", "2027-01-05T00:00:00Z"]
        code, out, err = _run_main(retention_job, argv)
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["blocked"])
        code, out, err = _run_main(retention_job, argv + ["--apply", "--yes"])
        self.assertEqual(code, 2)
        self.assertIn("RETENTION_PLAN_BLOCKED", err)
        self.assertTrue(self.store.raw_path(same.engagement_id, same.sha256).exists())

    def test_symlinked_metadata_blocks_engagement(self) -> None:
        art = _put(self.store)
        _age(self.store, art, "2020-01-01T00:00:00Z")
        meta = self.store.meta_path(art.engagement_id, art.evidence_id)
        target = self.base / "outside-meta.json"
        target.write_text(meta.read_text(encoding="utf-8"), encoding="utf-8")
        meta.unlink()
        os.symlink(target, meta)
        plan = self.store.retention_plan(now="2030-01-01T00:00:00Z")
        self.assertGreaterEqual(plan["skipped_symlinks"], 1)
        self.assertIn(art.engagement_id, plan["blocked_engagements"])
        self.assertEqual(plan["candidates"], [])
        self.assertTrue(self.store.raw_path(art.engagement_id, art.sha256).exists())

    def test_invalid_timestamp_fails_closed(self) -> None:
        with self.assertRaises(EvidenceError) as ctx:
            self.store.retention_plan(now="not-a-date")
        self.assertEqual(ctx.exception.code, "INVALID_RETENTION_TIME")

    def test_apply_refuses_traversal_and_symlinks(self) -> None:
        outside = self.base / "outside.txt"
        outside.write_text("keep", encoding="utf-8")
        art = _put(self.store)
        _age(self.store, art, "2020-01-01T00:00:00Z")
        link = self.store.root / art.engagement_id / "raw" / ("f" * 64)
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(outside, link)
        result = self.store.apply_retention([
            {"relative_path": "../outside.txt"},
            {"relative_path": f"{art.engagement_id}/raw/{'f' * 64}"},
            {"relative_path": f"{art.engagement_id}/meta/not-json.txt"},
        ])
        self.assertEqual(result["deleted_count"], 0)
        reasons = {item["reason"] for item in result["refused"]}
        self.assertEqual(reasons, {"INVALID_PATH", "SYMLINK_REFUSED"})
        self.assertTrue(outside.exists())

    def test_cli_dry_run_requires_confirmation_and_apply_deletes(self) -> None:
        art = _put(self.store)
        argv = ["--root", str(self.store.root), "--now", "2030-01-01T00:00:00Z"]
        code, out, err = _run_main(retention_job, argv)
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["dry_run"])
        self.assertFalse(payload["applied"])
        self.assertTrue(payload["candidates"])
        self.assertTrue(self.store.raw_path(art.engagement_id, art.sha256).exists())

        code, out, err = _run_main(retention_job, argv + ["--apply"])
        self.assertEqual(code, 2)
        self.assertIn("--apply requires --yes", err)
        self.assertTrue(self.store.raw_path(art.engagement_id, art.sha256).exists())

        code, out, err = _run_main(retention_job, argv + ["--apply", "--yes"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertEqual(payload["result"]["deleted_count"], len(payload["candidates"]))
        self.assertFalse(self.store.raw_path(art.engagement_id, art.sha256).exists())

    def test_cli_refuses_symlinked_root(self) -> None:
        link = self.base / "evidence-link"
        os.symlink(self.store.root, link)
        code, out, err = _run_main(retention_job, ["--root", str(link)])
        self.assertEqual(code, 2)
        self.assertIn("symlink", err)


class RotateKeysScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.old_key = generate_signing_key("ed25519")
        self.new_key = generate_signing_key("ed25519")
        self.old_path = self.base / "old.key"
        self.new_path = self.base / "new.key"
        save_signing_key(self.old_path, self.old_key)
        save_signing_key(self.new_path, self.new_key)
        os.chmod(self.old_path, 0o600)
        os.chmod(self.new_path, 0o600)
        self.old_cipher = derive_key(load_signing_key(self.old_path).material, "aegis-evidence-v1")
        self.new_cipher = derive_key(load_signing_key(self.new_path).material, "aegis-evidence-v1")
        self.store = EvidenceStore(self.base / "evidence", cipher_key=self.old_cipher)
        self.artifact = _put(self.store)

    def test_dry_run_then_apply_rotates_without_printing_keys(self) -> None:
        base_args = [
            "--dir", str(self.store.root),
            "--key", str(self.old_path),
            "--new-key", str(self.new_path),
        ]
        code, out, err = _run_main(rotate_keys, base_args)
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["dry_run"])
        self.assertFalse(payload["applied"])
        for secret in (
            self.old_key.material.hex(),
            self.new_key.material.hex(),
            self.old_cipher.hex(),
            self.new_cipher.hex(),
        ):
            self.assertNotIn(secret, out)
            self.assertNotIn(secret, err)

        code, out, err = _run_main(rotate_keys, base_args + ["--apply"])
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["applied"])
        self.assertEqual(payload["rekeyed"], 1)

        new_store = EvidenceStore(self.base / "evidence", cipher_key=self.new_cipher)
        self.assertTrue(new_store.verify(self.artifact))
        self.assertEqual(
            json.loads(new_store.get_redacted_text(self.artifact)),
            {"note": "safe lab record"},
        )
        old_store = EvidenceStore(self.base / "evidence", cipher_key=self.old_cipher)
        self.assertFalse(old_store.verify(self.artifact))

    def test_permission_check_and_root_symlink_fail_closed(self) -> None:
        os.chmod(self.old_path, 0o644)
        code, out, err = _run_main(rotate_keys, [
            "--dir", str(self.store.root),
            "--key", str(self.old_path),
            "--new-key", str(self.new_path),
        ])
        self.assertEqual(code, 2)
        self.assertIn("KEY_FILE_PERMISSIONS", err)
        os.chmod(self.old_path, 0o600)
        link = self.base / "root-link"
        os.symlink(self.store.root, link)
        code, out, err = _run_main(rotate_keys, [
            "--dir", str(link),
            "--key", str(self.old_path),
            "--new-key", str(self.new_path),
        ])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
