"""Ed25519 RoE and approval signing tests (with HMAC compatibility checks)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.crypto import generate_signing_key, load_signing_key, save_signing_key
from aegis.models import Approval, RoE
from aegis.roe import (
    approval_key_id,
    approve_roe,
    load_key,
    revise_roe,
    revoke_roe,
    sign_approval,
    sign_roe,
    verify_approval,
    verify_roe,
)

START = "2026-12-28T10:00:00Z"
END = "2026-12-28T14:00:00Z"


def make_roe(**overrides):
    base = dict(
        engagement_id="eng_ed",
        tenant_id="tenant_a",
        assets_include=["127.0.0.1", "repo:local/vulnlab"],
        assets_exclude=["payments.test.internal"],
        starts_at=START,
        ends_at=END,
        allowed_tools=["source.list", "source.read", "code.scan", "http.observe"],
        maximum_risk="R1",
    )
    base.update(overrides)
    return RoE(**base)


def make_approval(**overrides):
    base = dict(
        approval_id="apr_ed",
        engagement_id="eng_ed",
        action_hash="sha256:" + "a" * 64,
        roe_revision=1,
        approved_by="user_ops",
        created_at="2026-12-28T11:55:00Z",
        expires_at="2026-12-28T12:10:00Z",
        strength="strong",
    )
    base.update(overrides)
    return Approval(**base)


class Ed25519RoeTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_signing_key("ed25519")
        self.other = generate_signing_key("ed25519")
        self.hmac_bytes = bytes(range(32))

    def test_approve_signs_and_verifies_with_ed25519(self):
        roe = approve_roe(make_roe(), self.key, "user_lead", now="2026-12-28T09:00:00Z")
        self.assertEqual(roe.status, "APPROVED")
        self.assertRegex(roe.signature or "", r"^ed25519:[0-9a-f]{128}$")
        self.assertTrue(verify_roe(roe, self.key))
        self.assertFalse(verify_roe(roe, self.other))
        # Round trip through the JSON document keeps the signature valid.
        rebuilt = RoE.from_dict(roe.to_dict())
        self.assertTrue(verify_roe(rebuilt, self.key))

    def test_tampered_fields_break_ed25519_signature(self):
        roe = approve_roe(make_roe(), self.key, "user_lead")
        for mutate in (
            lambda r: setattr(r, "assets_include", ["*"]),
            lambda r: setattr(r, "status", "REVOKED"),
            lambda r: setattr(r, "approved_by", "user_attacker"),
            lambda r: setattr(r, "maximum_risk", "R3"),
        ):
            tampered = RoE.from_dict(roe.to_dict())
            mutate(tampered)
            self.assertFalse(verify_roe(tampered, self.key))
        self.assertTrue(verify_roe(roe, self.key))

    def test_scheme_mixing_is_rejected(self):
        ed_roe = approve_roe(make_roe(), self.key, "user_lead")
        self.assertFalse(verify_roe(ed_roe, self.hmac_bytes))
        self.assertFalse(verify_roe(ed_roe, bytes(self.key.public_key() or b"")))
        hmac_roe = approve_roe(make_roe(), self.hmac_bytes, "user_lead")
        self.assertRegex(hmac_roe.signature or "", r"^hmac-sha256:[0-9a-f]{64}$")
        self.assertFalse(verify_roe(hmac_roe, self.key))
        self.assertTrue(verify_roe(hmac_roe, self.hmac_bytes))

    def test_ed25519_revoke_and_revise(self):
        roe = approve_roe(make_roe(), self.key, "user_lead")
        revoked = revoke_roe(roe, self.key, "user_lead", now="2026-12-28T11:30:00Z")
        self.assertEqual(revoked.status, "REVOKED")
        self.assertTrue(verify_roe(revoked, self.key))
        self.assertFalse(verify_roe(revoked, self.other))
        stripped = RoE.from_dict(revoked.to_dict())
        stripped.status = "APPROVED"
        self.assertFalse(verify_roe(stripped, self.key))
        revised = revise_roe(revoked, assets_include=["127.0.0.1"])
        self.assertEqual(revised.revision, 2)
        self.assertIsNone(revised.signature)
        self.assertFalse(verify_roe(revised, self.key))

    def test_sign_draft_and_bad_signature_formats(self):
        draft = make_roe()
        signed = sign_roe(draft, self.key)
        self.assertEqual(signed.status, "DRAFT")
        self.assertTrue(verify_roe(signed, self.key))
        for bad in (
            None,
            "",
            "ed25519:abc",
            "ed25519:" + "G" * 128,
            "hmac-sha256:" + "0" * 64,
            "sha256:" + "0" * 128,
            "ed25519:" + "0" * 126,
        ):
            broken = RoE.from_dict(signed.to_dict())
            broken.signature = bad
            self.assertFalse(verify_roe(broken, self.key), bad)
        self.assertFalse(verify_roe(signed, b"short"))
        self.assertFalse(verify_roe(signed, "not-a-key"))

    def test_key_file_round_trip_verifies_existing_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ed.key"
            save_signing_key(path, self.key)
            loaded = load_signing_key(path)
            roe = approve_roe(make_roe(), loaded, "user_lead")
            self.assertTrue(verify_roe(roe, self.key))
            self.assertTrue(verify_roe(roe, loaded))
            self.assertFalse(verify_roe(roe, generate_signing_key("hmac-sha256")))

    def test_hmac_files_still_work_with_load_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hmac.key"
            save_signing_key(path, generate_signing_key("hmac-sha256"))
            raw = load_key(path)
            self.assertEqual(len(raw), 32)


class Ed25519ApprovalTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_signing_key("ed25519")
        self.other = generate_signing_key("ed25519")
        self.hmac_bytes = bytes(range(32))

    def test_sign_and_verify_approval(self):
        approval = sign_approval(make_approval(), self.key)
        self.assertEqual(approval.key_id, approval_key_id(self.key))
        self.assertRegex(approval.key_id, r"^ed25519:[0-9a-f]{8}$")
        self.assertRegex(approval.signature or "", r"^ed25519:[0-9a-f]{128}$")
        self.assertTrue(verify_approval(approval, self.key))
        self.assertFalse(verify_approval(approval, self.other))
        self.assertFalse(verify_approval(approval, self.hmac_bytes))

    def test_consumed_at_does_not_break_signature(self):
        approval = sign_approval(make_approval(), self.key)
        consumed = Approval(**{**approval.to_dict(), "consumed_at": "2026-12-28T12:00:00Z"})
        self.assertTrue(verify_approval(consumed, self.key))

    def test_tamper_detection(self):
        approval = sign_approval(make_approval(), self.key)
        for field_name, value in (
            ("action_hash", "sha256:" + "b" * 64),
            ("strength", "standard"),
            ("expires_at", "2030-01-01T00:00:00Z"),
            ("roe_revision", 2),
            ("approved_by", "user_attacker"),
            ("engagement_id", "eng_other"),
            ("key_id", approval_key_id(self.other)),
            ("key_id", approval_key_id(self.hmac_bytes)),
            ("signature", None),
            ("signature", "ed25519:" + "0" * 128),
            ("signature", "hmac-sha256:" + "0" * 64),
        ):
            tampered = Approval(**{**approval.to_dict(), field_name: value})
            self.assertFalse(verify_approval(tampered, self.key), f"{field_name}={value!r}")

    def test_hmac_approval_still_verifies_and_scheme_mix_fails(self):
        approval = sign_approval(make_approval(), self.hmac_bytes)
        self.assertRegex(approval.signature or "", r"^hmac-sha256:[0-9a-f]{64}$")
        self.assertTrue(verify_approval(approval, self.hmac_bytes))
        self.assertFalse(verify_approval(approval, self.key))
        self.assertFalse(verify_approval(make_approval(), self.key))
        self.assertFalse(verify_approval(make_approval(), b"short"))


if __name__ == "__main__":
    unittest.main()
