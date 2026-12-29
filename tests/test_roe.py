import os
import stat
import tempfile
import unittest
from pathlib import Path

from aegis.models import Approval, RoE, parse_ts
from aegis.roe import (
    approval_hash,
    approval_key_id,
    approve_roe,
    canonical_roe_body,
    generate_key,
    load_key,
    revise_roe,
    revoke_roe,
    roe_hash,
    save_key,
    sign_approval,
    sign_roe,
    verify_approval,
    verify_roe,
)

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
START = "2026-12-28T10:00:00Z"
END = "2026-12-28T14:00:00Z"


def make_roe(**overrides):
    base = dict(
        engagement_id="eng_roe",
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


class KeyFileTests(unittest.TestCase):
    def test_generate_key_is_32_random_bytes(self):
        a = generate_key()
        b = generate_key()
        self.assertEqual(len(a), 32)
        self.assertNotEqual(a, b)

    def test_save_and_load_round_trip_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sub" / "operator.key"
            save_key(path, KEY)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(load_key(path), KEY)

    def test_load_rejects_group_or_other_readable_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "operator.key"
            save_key(path, KEY)
            os.chmod(path, 0o644)
            with self.assertRaises(ValueError) as ctx:
                load_key(path)
            self.assertIn("KEY_PERMISSIONS_TOO_OPEN", str(ctx.exception))

    def test_load_rejects_short_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "short.key"
            path.write_text("00" * 16 + "\n")
            os.chmod(path, 0o600)
            with self.assertRaises(ValueError):
                load_key(path)

    def test_save_and_sign_reject_short_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                save_key(Path(tmp) / "k", b"short")
        with self.assertRaises(ValueError):
            sign_roe(make_roe(), b"short")


class RoeSignatureTests(unittest.TestCase):
    def test_approve_signs_and_verifies(self):
        roe = approve_roe(make_roe(), KEY, "user_lead", now="2026-12-28T09:00:00Z")
        self.assertEqual(roe.status, "APPROVED")
        self.assertEqual(roe.approved_by, "user_lead")
        self.assertEqual(roe.approved_at, "2026-12-28T09:00:00Z")
        self.assertRegex(roe.signature or "", r"^hmac-sha256:[0-9a-f]{64}$")
        self.assertTrue(verify_roe(roe, KEY))
        self.assertFalse(verify_roe(roe, OTHER_KEY))

    def test_approve_requires_approver(self):
        with self.assertRaises(ValueError):
            approve_roe(make_roe(), KEY, "   ")

    def test_tampered_field_breaks_signature(self):
        roe = approve_roe(make_roe(), KEY, "user_lead")
        tampered = RoE.from_dict(roe.to_dict())
        tampered.assets_include = ["*", "evil.test"]
        self.assertFalse(verify_roe(tampered, KEY))
        rebuilt = RoE.from_dict(roe.to_dict())
        self.assertTrue(verify_roe(rebuilt, KEY))

    def test_tampered_status_breaks_signature(self):
        roe = approve_roe(make_roe(), KEY, "user_lead")
        tampered = RoE.from_dict(roe.to_dict())
        tampered.status = "REVOKED"
        self.assertFalse(verify_roe(tampered, KEY))

    def test_signature_format_checks(self):
        roe = approve_roe(make_roe(), KEY, "user_lead")
        for bad in (None, "", "hmac-sha256:abc", "sha256:" + "0" * 64, "hmac-sha256:" + "G" * 64, "HMAC-SHA256:" + "0" * 64):
            broken = RoE.from_dict(roe.to_dict())
            broken.signature = bad
            self.assertFalse(verify_roe(broken, KEY), bad)
        self.assertFalse(verify_roe(roe, b"short"))

    def test_draft_and_unsigned_do_not_verify(self):
        draft = make_roe()
        self.assertIsNone(draft.signature)
        self.assertFalse(verify_roe(draft, KEY))
        signed_draft = sign_roe(draft, KEY)
        self.assertTrue(verify_roe(signed_draft, KEY))
        self.assertEqual(signed_draft.status, "DRAFT")

    def test_revoke_re_signs_and_blocks_stripping(self):
        roe = approve_roe(make_roe(), KEY, "user_lead")
        revoked = revoke_roe(roe, KEY, "user_lead", now="2026-12-28T11:30:00Z")
        self.assertEqual(revoked.status, "REVOKED")
        self.assertEqual(revoked.revoked_by, "user_lead")
        self.assertEqual(revoked.revoked_at, "2026-12-28T11:30:00Z")
        self.assertTrue(verify_roe(revoked, KEY))
        stripped = RoE.from_dict(revoked.to_dict())
        stripped.status = "APPROVED"
        self.assertFalse(verify_roe(stripped, KEY))

    def test_revoke_requires_revoker(self):
        roe = approve_roe(make_roe(), KEY, "user_lead")
        with self.assertRaises(ValueError):
            revoke_roe(roe, KEY, "")

    def test_roe_hash_ignores_signature_but_not_fields(self):
        roe = make_roe()
        signed = sign_roe(roe, KEY)
        self.assertEqual(roe_hash(roe), roe_hash(signed))
        self.assertNotIn("signature", canonical_roe_body(roe)["approval"])
        changed = make_roe(max_requests_per_run=10)
        self.assertNotEqual(roe_hash(roe), roe_hash(changed))

    def test_revise_roe_creates_draft_revision(self):
        roe = approve_roe(make_roe(), KEY, "user_lead")
        revised = revise_roe(roe, assets_include=["127.0.0.1"])
        self.assertEqual(revised.revision, 2)
        self.assertEqual(revised.status, "DRAFT")
        self.assertIsNone(revised.signature)
        self.assertIsNone(revised.approved_by)
        self.assertEqual(revised.assets_include, ["127.0.0.1"])
        self.assertEqual(roe.revision, 1)
        self.assertEqual(roe.status, "APPROVED")
        self.assertFalse(verify_roe(revised, KEY))

    def test_revise_roe_rejects_immutable_and_unknown_fields(self):
        roe = make_roe()
        for field_name in ("engagement_id", "tenant_id", "schema_version", "revision", "status", "signature"):
            with self.assertRaises(ValueError):
                revise_roe(roe, **{field_name: "x"})
        with self.assertRaises(ValueError):
            revise_roe(roe, nonexistent_field=1)


class ApprovalSignatureTests(unittest.TestCase):
    def make_approval(self, **overrides):
        base = dict(
            approval_id="apr_1",
            engagement_id="eng_1",
            action_hash="sha256:" + "a" * 64,
            roe_revision=1,
            approved_by="user_ops",
            created_at="2026-12-28T11:55:00Z",
            expires_at="2026-12-28T12:10:00Z",
            strength="standard",
        )
        base.update(overrides)
        return Approval(**base)

    def test_sign_and_verify(self):
        approval = sign_approval(self.make_approval(), KEY)
        self.assertEqual(approval.key_id, approval_key_id(KEY))
        self.assertRegex(approval.signature or "", r"^hmac-sha256:[0-9a-f]{64}$")
        self.assertTrue(verify_approval(approval, KEY))
        self.assertFalse(verify_approval(approval, OTHER_KEY))

    def test_body_excludes_signature_and_consumed_at(self):
        approval = sign_approval(self.make_approval(), KEY)
        body = approval.body_dict()
        self.assertNotIn("signature", body)
        self.assertNotIn("consumed_at", body)
        consumed = Approval(**{**approval.to_dict(), "consumed_at": "2026-12-28T12:00:00Z"})
        self.assertEqual(approval_hash(approval), approval_hash(consumed))
        self.assertTrue(verify_approval(consumed, KEY))

    def test_tamper_detection(self):
        approval = sign_approval(self.make_approval(), KEY)
        for field_name, value in (
            ("action_hash", "sha256:" + "b" * 64),
            ("strength", "strong"),
            ("expires_at", "2030-01-01T00:00:00Z"),
            ("roe_revision", 2),
            ("approved_by", "user_attacker"),
            ("engagement_id", "eng_other"),
            ("key_id", approval_key_id(OTHER_KEY)),
            ("signature", None),
            ("signature", "hmac-sha256:" + "0" * 64),
        ):
            tampered = Approval(**{**approval.to_dict(), field_name: value})
            self.assertFalse(verify_approval(tampered, KEY), f"{field_name}={value!r}")

    def test_unsigned_approval_never_verifies(self):
        self.assertFalse(verify_approval(self.make_approval(), KEY))
        self.assertFalse(verify_approval(self.make_approval(), b"short"))

    def test_approval_expiry_is_exclusive(self):
        approval = sign_approval(self.make_approval(expires_at="2026-12-28T12:10:00Z"), KEY)
        self.assertTrue(approval.is_active("2026-12-28T12:09:59Z"))
        self.assertFalse(approval.is_active("2026-12-28T12:10:00Z"))
        self.assertFalse(approval.is_active("2026-12-28T12:10:01Z"))
        consumed = Approval(**{**approval.to_dict(), "consumed_at": "2026-12-28T12:00:00Z"})
        self.assertFalse(consumed.is_active("2026-12-28T12:00:01Z"))
        self.assertEqual(parse_ts("2026-12-28T12:09:59Z").year, 2026)


if __name__ == "__main__":
    unittest.main()
