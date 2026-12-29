"""Signed skill pack tests: signing, trust, tamper rejection, no code execution."""
from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from aegis.crypto import generate_signing_key, save_signing_key
from aegis.models import ToolManifest, sha256_hex
from aegis.roe import RoE
from aegis.skills import (
    SkillError,
    load_skill,
    load_trust_keys,
    sign_skill,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_PACK = REPO_ROOT / "skills" / "examples" / "aegis-baseline"


class _Registry:
    def __init__(self, tools: dict[str, str]) -> None:
        self._tools = {
            name: ToolManifest(name=name, version="1.0", description="t", risk_tier=tier, permissions=[])
            for name, tier in tools.items()
        }

    def get(self, name: str) -> ToolManifest | None:
        return self._tools.get(name)


def _write_pack(root: Path, *, files: dict[str, str] | None = None, manifest_extra: dict | None = None,
                key=None, publisher_public_key: str | None = None) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    contents = files or {
        "methodology.md": "# Method\n\nRead evidence first. Authorization is required.\n",
        "patterns/headers.json": json.dumps({"headers": ["content-security-policy"]}),
        "fixtures/README.md": "# Fixtures\n",
    }
    hashed: dict[str, str] = {}
    for rel, text in contents.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        hashed[rel] = sha256_hex(text.encode("utf-8"))
    if publisher_public_key is None:
        publisher_public_key = key.public.hex() if key is not None and key.public else "1" * 64
    manifest = {
        "schema_version": "1.0",
        "name": "test-pack",
        "version": "1.2.3",
        "description": "A harmless test skill pack.",
        "publisher": "test-publisher",
        "publisher_public_key": publisher_public_key,
        "compatibility": {
            "aegis_min_version": "0.1.0",
            "allowed_tools": ["source.list", "code.scan", "http.observe"],
        },
        "files": hashed,
        "entrypoints": ["methodology.md"],
        "regression_fixtures": [],
    }
    if manifest_extra:
        manifest.update(manifest_extra)
    (root / "skill.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


class SkillSigningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "pack"
        self.key = generate_signing_key("ed25519")
        _write_pack(self.root, key=self.key)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_sign_then_load_with_trusted_key(self) -> None:
        signed = sign_skill(self.root, self.key)
        self.assertTrue(signed["signature"].startswith("ed25519:"))
        self.assertEqual(stat.S_IMODE(os.stat(self.root / "skill.sig").st_mode), 0o644)
        pack = load_skill(self.root, trusted_keys={self.key.public.hex()}, registry=_Registry({"source.list": "R0"}),
                          aegis_version="0.1.0", roe=None)
        self.assertTrue(pack.signature_verified)
        self.assertTrue(pack.trusted)
        self.assertEqual(pack.name, "test-pack")
        self.assertEqual(pack.version, "1.2.3")
        self.assertIn("Read evidence first", pack.methodology)
        self.assertIn("patterns/headers.json", pack.patterns)
        # Registry and RoE intersection: only known + allowed tools remain.
        roe = RoE(engagement_id="eng", assets_include=["repo:x"], allowed_tools=["source.list", "code.scan"])
        pack2 = load_skill(self.root, trusted_keys=[self.key.public], registry=_Registry({"source.list": "R0"}), roe=roe)
        self.assertEqual(pack2.effective_allowed_tools, ["source.list"])
        self.assertEqual(pack2.compatibility["allowed_tools"], ["source.list"])
        # Tools unknown to the supplied registry are dropped by intersection.
        self.assertEqual(pack.effective_allowed_tools, ["source.list"])

    def test_untrusted_publisher_is_rejected(self) -> None:
        sign_skill(self.root, self.key)
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys={"2" * 64})
        self.assertEqual(ctx.exception.code, "SKILL_UNTRUSTED_PUBLISHER")
        # Without a trust list the signature is verified but not pinned.
        pack = load_skill(self.root, trusted_keys=None)
        self.assertFalse(pack.trusted)
        self.assertTrue(pack.signature_verified)

    def test_tampered_file_signature_missing_signature_are_rejected(self) -> None:
        sign_skill(self.root, self.key)
        (self.root / "methodology.md").write_text("# Changed\n", encoding="utf-8")
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys=[self.key.public])
        self.assertEqual(ctx.exception.code, "SKILL_FILE_HASH_MISMATCH")
        (self.root / "methodology.md").write_text("# Method\n\nRead evidence first. Authorization is required.\n", encoding="utf-8")
        (self.root / "skill.sig").write_text("ed25519:" + "0" * 128 + "\n", encoding="utf-8")
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys=[self.key.public])
        self.assertEqual(ctx.exception.code, "SKILL_SIGNATURE_INVALID")
        (self.root / "skill.sig").unlink()
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys=[self.key.public])
        self.assertEqual(ctx.exception.code, "SKILL_SIGNATURE_MISSING")

    def test_tampered_manifest_is_rejected(self) -> None:
        sign_skill(self.root, self.key)
        manifest = json.loads((self.root / "skill.json").read_text(encoding="utf-8"))
        manifest["version"] = "9.9.9"
        (self.root / "skill.json").write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys=[self.key.public])
        self.assertEqual(ctx.exception.code, "SKILL_SIGNATURE_INVALID")

    def test_publisher_key_mismatch_is_rejected_when_signing(self) -> None:
        other = generate_signing_key("ed25519")
        with self.assertRaises(SkillError) as ctx:
            sign_skill(self.root, other)
        self.assertEqual(ctx.exception.code, "SKILL_KEY_MISMATCH")

    def test_hmac_keys_are_not_allowed_for_skill_signing(self) -> None:
        from aegis.crypto import SigningKey

        with self.assertRaises(SkillError) as ctx:
            sign_skill(self.root, SigningKey("hmac-sha256", b"k" * 32))
        self.assertEqual(ctx.exception.code, "SKILL_ED25519_REQUIRED")

    def test_key_file_input_and_trust_file(self) -> None:
        key_path = Path(self.tmp.name) / "publisher.key"
        save_signing_key(key_path, self.key)
        signed = sign_skill(self.root, key_path)
        self.assertTrue(signed["signature"].startswith("ed25519:"))
        trust = Path(self.tmp.name) / "trusted_keys.json"
        trust.write_text(json.dumps({"trusted_keys": [self.key.public.hex()]}), encoding="utf-8")
        loaded = load_trust_keys(trust)
        self.assertEqual(loaded, {self.key.public.hex()})
        pack = load_skill(self.root, trusted_keys=loaded)
        self.assertTrue(pack.trusted)


class SkillStructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "pack"
        self.key = generate_signing_key("ed25519")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_missing_and_unlisted_files_are_rejected(self) -> None:
        _write_pack(self.root, key=self.key)
        sign_skill(self.root, self.key)
        (self.root / "extra.txt").write_text("not listed\n", encoding="utf-8")
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys=[self.key.public])
        self.assertEqual(ctx.exception.code, "SKILL_FILE_UNLISTED")
        (self.root / "extra.txt").unlink()
        (self.root / "fixtures" / "README.md").unlink()
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys=[self.key.public])
        self.assertEqual(ctx.exception.code, "SKILL_FILE_MISSING")

    def test_symlinks_are_rejected(self) -> None:
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("outside\n", encoding="utf-8")
        _write_pack(self.root, key=self.key)
        os.symlink(outside, self.root / "linked.txt")
        with self.assertRaises(SkillError) as ctx:
            load_skill(self.root, trusted_keys=None)
        self.assertEqual(ctx.exception.code, "SKILL_SYMLINK_FORBIDDEN")

    def test_unknown_and_forbidden_fields_are_rejected(self) -> None:
        _write_pack(self.root, key=self.key, manifest_extra={"scope": ["*"]})
        with self.assertRaises(SkillError) as ctx:
            sign_skill(self.root, self.key)
        self.assertEqual(ctx.exception.code, "SKILL_FORBIDDEN_FIELD")
        for key_name in ("tools", "allowed_tools", "approvals", "autonomy", "maximum_risk"):
            root2 = Path(self.tmp.name) / f"pack-{key_name}"
            _write_pack(root2, key=self.key, manifest_extra={key_name: "anything"})
            with self.assertRaises(SkillError) as ctx:
                load_skill(root2, trusted_keys=None)
            self.assertEqual(ctx.exception.code, "SKILL_FORBIDDEN_FIELD", key_name)
        root3 = Path(self.tmp.name) / "pack-unknown"
        _write_pack(root3, key=self.key, manifest_extra={"mystery": 1})
        with self.assertRaises(SkillError) as ctx:
            load_skill(root3, trusted_keys=None)
        self.assertEqual(ctx.exception.code, "SKILL_UNKNOWN_FIELD")

    def test_bad_versions_and_incompatible_min_version(self) -> None:
        root = Path(self.tmp.name) / "badver"
        _write_pack(root, key=self.key, manifest_extra={"version": "1.2"})
        with self.assertRaises(SkillError) as ctx:
            load_skill(root, trusted_keys=None)
        self.assertEqual(ctx.exception.code, "SKILL_INVALID_VERSION")
        root2 = Path(self.tmp.name) / "newer"
        _write_pack(root2, key=self.key, manifest_extra={
            "compatibility": {"aegis_min_version": "9.0.0", "allowed_tools": []},
        })
        sign_skill(root2, self.key)
        with self.assertRaises(SkillError) as ctx:
            load_skill(root2, trusted_keys=[self.key.public], aegis_version="0.1.0")
        self.assertEqual(ctx.exception.code, "SKILL_INCOMPATIBLE")

    def test_r4_tools_are_forbidden_and_unknown_tools_rejected(self) -> None:
        root = Path(self.tmp.name) / "r4"
        _write_pack(root, key=self.key, manifest_extra={
            "compatibility": {"aegis_min_version": "0.1.0", "allowed_tools": ["danger.tool"]},
        })
        registry = _Registry({"danger.tool": "R4"})
        with self.assertRaises(SkillError) as ctx:
            load_skill(root, trusted_keys=None, registry=registry)
        self.assertEqual(ctx.exception.code, "SKILL_R4_TOOL_FORBIDDEN")
        sign_skill(root, self.key)
        pack = load_skill(root, trusted_keys=[self.key.public], registry=_Registry({"source.list": "R0"}))
        self.assertEqual(pack.effective_allowed_tools, [])

    def test_loader_never_executes_pack_files(self) -> None:
        marker = Path(self.tmp.name) / "executed.marker"
        payload = f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n"
        root = Path(self.tmp.name) / "execpack"
        _write_pack(root, key=self.key, files={
            "methodology.md": "# Method\n",
            "payload.py": payload,
        })
        sign_skill(root, self.key)
        pack = load_skill(root, trusted_keys=[self.key.public])
        self.assertEqual(pack.name, "test-pack")
        self.assertFalse(marker.exists())
        self.assertNotIn("__pycache__", [p.name for p in root.rglob("*")])

    def test_example_pack_template_is_valid_but_needs_re_signing(self) -> None:
        self.assertTrue((EXAMPLE_PACK / "skill.json").is_file())
        manifest = json.loads((EXAMPLE_PACK / "skill.json").read_text(encoding="utf-8"))
        for rel, digest in manifest["files"].items():
            self.assertEqual(sha256_hex((EXAMPLE_PACK / rel).read_bytes()), digest)
        # A copied template bound to a real key can be signed and loaded.
        copy_root = Path(self.tmp.name) / "example-copy"
        import shutil

        shutil.copytree(EXAMPLE_PACK, copy_root)
        manifest["publisher_public_key"] = self.key.public.hex()
        (copy_root / "skill.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        sign_skill(copy_root, self.key)
        pack = load_skill(copy_root, trusted_keys=[self.key.public], registry=_Registry({
            "source.list": "R0", "source.read": "R0", "code.scan": "R0", "http.observe": "R1",
        }))
        self.assertEqual(pack.name, "aegis-baseline-method")
        self.assertEqual(len(pack.effective_allowed_tools), 4)


if __name__ == "__main__":
    unittest.main()
