"""V3-03 runtime hardening tests: production crypto mode and sandbox policy.

These tests exercise what can be verified in a plain Linux VM without the
optional ``cryptography`` package or a container runtime.  Docker image builds,
rootless Podman/gVisor and Kubernetes seccomp enforcement are not verified here.
"""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aegis import crypto, sandbox
from aegis.crypto import (
    ED25519_LABEL_PURE,
    CryptoError,
    SigningKey,
    aead_decrypt,
    aead_encrypt,
    crypto_info,
    crypto_mode,
    ed25519_sign,
    ed25519_verify,
    generate_signing_key,
    native_available,
    require_native_crypto,
)
from aegis.sandbox import (
    SANDBOX_MODE_ENV,
    SECCOMP_PROFILE,
    SandboxUnavailable,
    isolation_policy,
    run_sandboxed,
    sandbox_mode,
)

UNSHARE_OK = sandbox.probe_sandbox().get("backend") == "unshare"


class ProductionCryptoModeTests(unittest.TestCase):
    def test_default_is_development_mode_with_visible_label(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(crypto.REQUIRE_NATIVE_CRYPTO_ENV, None)
            self.assertEqual(crypto_mode(), "development")
            self.assertFalse(require_native_crypto())
            info = crypto_info()
            self.assertEqual(info["mode"], "development")
            self.assertFalse(info["require_native"])
            # Pure-Python path stays available for dev/test.
            key = generate_signing_key("ed25519", backend="pure")
            self.assertEqual(key.algorithm, ED25519_LABEL_PURE)
            self.assertTrue(key.verify(b"m", key.sign(b"m")))

    def test_production_mode_fails_closed_without_native_backend(self):
        env = {crypto.REQUIRE_NATIVE_CRYPTO_ENV: "1"}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "aegis.crypto._load_native_ed25519", return_value=None
        ), mock.patch("aegis.crypto._load_native_aead", return_value=None):
            self.assertEqual(crypto_mode(), "production")
            with self.assertRaises(CryptoError) as ctx:
                generate_signing_key("ed25519", backend="auto")
            self.assertEqual(ctx.exception.code, "NATIVE_BACKEND_REQUIRED")
            with self.assertRaises(CryptoError) as ctx:
                generate_signing_key("ed25519", backend="pure")
            self.assertEqual(ctx.exception.code, "PURE_BACKEND_FORBIDDEN")
            with self.assertRaises(CryptoError) as ctx:
                aead_encrypt(b"k" * 32, b"payload")
            self.assertEqual(ctx.exception.code, "NATIVE_BACKEND_REQUIRED")
            with self.assertRaises(CryptoError) as ctx:
                aead_encrypt(b"k" * 32, b"payload", algorithm="chacha20-poly1305:v2:pure")
            self.assertEqual(ctx.exception.code, "PURE_BACKEND_FORBIDDEN")
            with self.assertRaises(CryptoError) as ctx:
                ed25519_sign(os.urandom(32), b"msg", backend="pure")
            self.assertEqual(ctx.exception.code, "PURE_BACKEND_FORBIDDEN")
            # Verification fails closed instead of silently using pure math.
            seed = bytes.fromhex(
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
            )
            self.assertFalse(
                ed25519_verify(bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), b"msg", b"\x00" * 64)
            )
            with self.assertRaises(CryptoError) as ctx:
                SigningKey("ed25519", seed, None, algorithm=ED25519_LABEL_PURE)
            self.assertEqual(ctx.exception.code, "PURE_BACKEND_FORBIDDEN")
            info = crypto_info()
            self.assertEqual(info["mode"], "production")
            self.assertTrue(info["require_native"])
            self.assertEqual(info["ed25519"]["active_backend"], "unavailable")
            self.assertEqual(info["aead"]["active_backend"], "unavailable")

    def test_production_mode_rejects_pure_signing_on_loaded_key(self):
        # Build a valid pure key in development mode, then switch to production.
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(crypto.REQUIRE_NATIVE_CRYPTO_ENV, None)
            key = generate_signing_key("ed25519", backend="pure")
            message = b"payload"
            signature = key.sign(message)
        env = {crypto.REQUIRE_NATIVE_CRYPTO_ENV: "1"}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "aegis.crypto._load_native_ed25519", return_value=None
        ):
            with self.assertRaises(CryptoError) as ctx:
                key.sign(b"payload")
            self.assertEqual(ctx.exception.code, "PURE_BACKEND_FORBIDDEN")
            # Production refuses the pure verifier too.
            self.assertFalse(key.verify(message, signature))

    @unittest.skipUnless(native_available("ed25519") and native_available("aead"), "cryptography not installed")
    def test_production_mode_uses_native_when_available(self):
        env = {crypto.REQUIRE_NATIVE_CRYPTO_ENV: "1"}
        with mock.patch.dict(os.environ, env, clear=False):
            key = generate_signing_key("ed25519")
            self.assertEqual(key.algorithm, "ed25519:v1:native")
            self.assertTrue(key.verify(b"m", key.sign(b"m")))
            blob = aead_encrypt(b"k" * 32, b"data")
            self.assertEqual(aead_decrypt(b"k" * 32, blob), b"data")


class ProductionSandboxPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-sb-prod-"))
        (self.tmp / "hello.txt").write_text("hi", encoding="utf-8")

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_policy_defaults_to_development_and_reports_production(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(SANDBOX_MODE_ENV, None)
            self.assertEqual(sandbox_mode(), "development")
            policy = isolation_policy()
            self.assertEqual(policy["mode"], "development")
            self.assertFalse(policy["seccomp_required"])
            self.assertTrue(policy["insecure_fallback_allowed"])
        with mock.patch.dict(os.environ, {SANDBOX_MODE_ENV: "production"}, clear=False):
            self.assertEqual(sandbox_mode(), "production")
            policy = isolation_policy()
            self.assertTrue(policy["seccomp_required"])
            self.assertFalse(policy["insecure_fallback_allowed"])
        with mock.patch.dict(os.environ, {SANDBOX_MODE_ENV: "strict"}, clear=False):
            with self.assertRaises(SandboxUnavailable) as ctx:
                sandbox_mode()
            self.assertEqual(ctx.exception.code, "SANDBOX_MODE_INVALID")
            with self.assertRaises(SandboxUnavailable):
                run_sandboxed(["true"], cwd=self.tmp)
            self.assertEqual(isolation_policy()["mode"], "invalid")

    def test_production_forces_seccomp_and_fails_closed_when_unavailable(self):
        env = {SANDBOX_MODE_ENV: "production"}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "aegis.sandbox.seccomp_available", return_value=False
        ):
            # Even without seccomp=True, production requires the filter.
            with self.assertRaises(SandboxUnavailable) as ctx:
                run_sandboxed(["true"], cwd=self.tmp)
            self.assertEqual(ctx.exception.code, "SECCOMP_UNAVAILABLE")
            with self.assertRaises(SandboxUnavailable) as ctx2:
                run_sandboxed(["true"], cwd=self.tmp, seccomp=False)
            self.assertEqual(ctx2.exception.code, "SECCOMP_UNAVAILABLE")

    def test_production_forbids_insecure_fallback(self):
        env = {SANDBOX_MODE_ENV: "production"}
        with mock.patch.dict(os.environ, env, clear=False):
            with self.assertRaises(SandboxUnavailable) as ctx:
                run_sandboxed(["true"], cwd=self.tmp, allow_insecure=True)
            self.assertEqual(ctx.exception.code, "SANDBOX_INSECURE_FORBIDDEN")
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "aegis.sandbox.shutil.which", return_value=None
        ):
            with self.assertRaises(SandboxUnavailable) as ctx2:
                run_sandboxed(["true"], cwd=self.tmp, allow_insecure=True)
            self.assertIn(ctx2.exception.code, ("SANDBOX_INSECURE_FORBIDDEN", "SANDBOX_UNAVAILABLE"))

    @unittest.skipUnless(UNSHARE_OK and sandbox.seccomp_available(), "unshare/seccomp unavailable")
    def test_production_blocks_ptrace_and_mount_by_default(self):
        env = {SANDBOX_MODE_ENV: "production"}
        code = (
            "import ctypes;"
            "libc=ctypes.CDLL(None, use_errno=True);"
            "r=libc.ptrace(0, 0, 0, 0); print('ptrace', r, ctypes.get_errno());"
            "m=libc.mount(None, b'/tmp', None, 0, None); print('mount', m, ctypes.get_errno())"
        )
        with mock.patch.dict(os.environ, env, clear=False):
            result = run_sandboxed(
                ["python3", "-I", "-S", "-B", "-c", code], cwd=self.tmp, timeout_seconds=10
            )
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(result.seccomp, SECCOMP_PROFILE)
        self.assertEqual(result.isolation_mode, "production")
        self.assertEqual(result.to_dict()["isolation_mode"], "production")
        self.assertIn("ptrace -1 1", result.stdout)
        self.assertIn("mount -1 1", result.stdout)

    @unittest.skipUnless(UNSHARE_OK and sandbox.seccomp_available(), "unshare/seccomp unavailable")
    def test_production_timeout_kills_child_process_group(self):
        code = (
            "import subprocess, time;"
            "p=subprocess.Popen(['sleep', '37.4242']);"
            "print(p.pid, flush=True); time.sleep(30)"
        )
        env = {SANDBOX_MODE_ENV: "production"}
        with mock.patch.dict(os.environ, env, clear=False):
            result = run_sandboxed(
                ["python3", "-I", "-S", "-B", "-c", code],
                cwd=self.tmp,
                timeout_seconds=1.2,
            )
        self.assertTrue(result.timed_out)
        self.assertEqual(result.seccomp, SECCOMP_PROFILE)
        self.assertEqual(result.isolation_mode, "production")
        # The child process group is killed: no 'sleep 37.4242' remains on the host.
        ps = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True, timeout=10)
        self.assertNotIn("sleep 37.4242", ps.stdout)

    def test_development_default_has_no_seccomp_unless_requested(self):
        env = {SANDBOX_MODE_ENV: "development"}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "aegis.sandbox.seccomp_available", return_value=False
        ):
            # Development mode without seccomp still runs (or fails on unshare);
            # it must not raise SECCOMP_UNAVAILABLE spuriously.
            try:
                result = run_sandboxed(["python3", "-I", "-S", "-B", "-c", "print(1)"], cwd=self.tmp, timeout_seconds=10)
            except SandboxUnavailable as exc:
                self.assertNotEqual(exc.code, "SECCOMP_UNAVAILABLE")
            else:
                self.assertEqual(result.seccomp, "disabled")
                self.assertEqual(result.isolation_mode, "development")


if __name__ == "__main__":
    unittest.main()
