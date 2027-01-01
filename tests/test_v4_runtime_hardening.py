"""V4-03 runtime hardening tests: startup preflight and manifest invariants."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aegis import cli, crypto, sandbox, worker
from aegis.crypto import CryptoError, ensure_native_crypto_ready
from aegis.sandbox import (
    SANDBOX_MODE_ENV,
    SandboxUnavailable,
    ensure_sandbox_ready,
)

ROOT = Path(__file__).resolve().parent.parent


class RuntimePreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-v4-preflight-"))

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_crypto_mode_rejects_unknown_value(self) -> None:
        with mock.patch.dict(os.environ, {crypto.REQUIRE_NATIVE_CRYPTO_ENV: "maybe"}, clear=False):
            with self.assertRaises(CryptoError) as ctx:
                crypto.crypto_mode()
            self.assertEqual(ctx.exception.code, "CRYPTO_MODE_INVALID")

    def test_ensure_native_crypto_ready_noop_in_development(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(crypto.REQUIRE_NATIVE_CRYPTO_ENV, None)
            with mock.patch("aegis.crypto.native_available", return_value=False):
                ensure_native_crypto_ready()

    def test_ensure_native_crypto_ready_fails_closed_in_production(self) -> None:
        env = {crypto.REQUIRE_NATIVE_CRYPTO_ENV: "1"}
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch("aegis.crypto.native_available", return_value=False):
                with self.assertRaises(CryptoError) as ctx:
                    ensure_native_crypto_ready()
                self.assertEqual(ctx.exception.code, "NATIVE_BACKEND_REQUIRED")
            with mock.patch("aegis.crypto.native_available", return_value=True):
                ensure_native_crypto_ready()

    def test_ensure_sandbox_ready_noop_in_development(self) -> None:
        with mock.patch.dict(os.environ, {SANDBOX_MODE_ENV: "development"}, clear=False):
            with mock.patch("aegis.sandbox.seccomp_available", return_value=False):
                ensure_sandbox_ready()

    def test_ensure_sandbox_ready_fails_closed_in_production(self) -> None:
        env = {SANDBOX_MODE_ENV: "production"}
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch("aegis.sandbox.platform.system", return_value="Darwin"):
                with self.assertRaises(SandboxUnavailable) as ctx:
                    ensure_sandbox_ready()
                self.assertEqual(ctx.exception.code, "SANDBOX_PLATFORM_UNSUPPORTED")
            with mock.patch("aegis.sandbox.platform.system", return_value="Linux"), mock.patch(
                "aegis.sandbox.shutil.which", return_value=None
            ):
                with self.assertRaises(SandboxUnavailable) as ctx:
                    ensure_sandbox_ready()
                self.assertEqual(ctx.exception.code, "SANDBOX_UNAVAILABLE")
            with mock.patch("aegis.sandbox.platform.system", return_value="Linux"), mock.patch(
                "aegis.sandbox.shutil.which", return_value="/usr/bin/unshare"
            ), mock.patch("aegis.sandbox.seccomp_available", return_value=False):
                with self.assertRaises(SandboxUnavailable) as ctx:
                    ensure_sandbox_ready()
                self.assertEqual(ctx.exception.code, "SECCOMP_UNAVAILABLE")
            with mock.patch("aegis.sandbox.platform.system", return_value="Linux"), mock.patch(
                "aegis.sandbox.shutil.which", return_value="/usr/bin/unshare"
            ), mock.patch("aegis.sandbox.seccomp_available", return_value=True), mock.patch(
                "aegis.sandbox.probe_sandbox_isolation", return_value=(False, "AEGIS_SANDBOX_WEAK:False:0:0")
            ):
                with self.assertRaises(SandboxUnavailable) as ctx:
                    ensure_sandbox_ready()
                self.assertEqual(ctx.exception.code, "SANDBOX_SELFTEST_FAILED")
            with mock.patch("aegis.sandbox.platform.system", return_value="Linux"), mock.patch(
                "aegis.sandbox.shutil.which", return_value="/usr/bin/unshare"
            ), mock.patch("aegis.sandbox.seccomp_available", return_value=True), mock.patch(
                "aegis.sandbox.probe_sandbox_isolation", return_value=(True, "AEGIS_SANDBOX_OK")
            ):
                ensure_sandbox_ready()

    def test_probe_sandbox_isolation_real_linux(self) -> None:
        import platform
        import shutil

        from aegis.sandbox import probe_sandbox_isolation, seccomp_available

        if platform.system() != "Linux" or not shutil.which("unshare") or not seccomp_available():
            self.skipTest("real unshare/seccomp sandbox unavailable on this host")
        ok, detail = probe_sandbox_isolation()
        # Platform/tool prerequisites were checked above. A probe failure here
        # is a real preflight failure and must not be silently skipped.
        self.assertTrue(ok, detail)
        self.assertIn("AEGIS_SANDBOX_OK", detail)

    def test_worker_main_runs_preflight_before_database(self) -> None:
        env = {crypto.REQUIRE_NATIVE_CRYPTO_ENV: "1", SANDBOX_MODE_ENV: "development"}
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "aegis.crypto.native_available", return_value=False
        ), mock.patch("aegis.worker._log") as log:
            rc = worker.main(["--dsn", "postgresql://u:p@127.0.0.1:1/db", "--key", str(self.tmp / "key")])
            self.assertEqual(rc, 2)
            self.assertTrue(any("runtime preflight failed" in str(call) for call in log.call_args_list))

    def test_cli_main_runs_preflight_before_command(self) -> None:
        with mock.patch("aegis.cli.ensure_native_crypto_ready", side_effect=CryptoError("NATIVE_BACKEND_REQUIRED")):
            rc = cli.main(["view", "--run-dir", str(self.tmp)])
            self.assertEqual(rc, 5)

    def test_deploy_manifests_keep_production_hardening(self) -> None:
        dockerfile = (ROOT / "deploy/docker/worker.Dockerfile").read_text(encoding="utf-8")
        self.assertIn("cryptography==51.0.1", dockerfile)
        self.assertIn("util-linux", dockerfile)
        self.assertIn("AEGIS_REQUIRE_NATIVE_CRYPTO=1", dockerfile)
        self.assertIn("AEGIS_SANDBOX_MODE=production", dockerfile)
        configmap = (ROOT / "deploy/k8s/01-configmap.yaml").read_text(encoding="utf-8")
        self.assertIn('AEGIS_SANDBOX_BACKEND: "unshare"', configmap)
        for name in ("04-controlplane.yaml", "05-worker.yaml"):
            manifest = (ROOT / "deploy/k8s" / name).read_text(encoding="utf-8")
            for field in ("hostNetwork: false", "hostPID: false", "hostIPC: false", "type: RuntimeDefault"):
                self.assertIn(field, manifest, name)
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for needle in (
            "sandbox-adversarial:",
            "AEGIS_REQUIRE_REAL_SANDBOX: \"1\"",
            "AEGIS_TEST_ROOTLESS_CONTAINER: \"1\"",
            "AEGIS_TEST_GVISOR_CONTAINER: \"1\"",
            "tests.test_sandbox_adversarial",
            "runsc --version",
        ):
            self.assertIn(needle, ci)
        security = (ROOT / "deploy/security/README.md").read_text(encoding="utf-8")
        for needle in ("Runtime & Crypto", "AppArmor and SELinux scope decision", "sandbox-adversarial"):
            self.assertIn(needle, security)


if __name__ == "__main__":
    unittest.main()
