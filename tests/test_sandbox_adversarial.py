"""V4-03 real Linux sandbox adversarial tests and rootless container wiring.

The real tests skip only when the host lacks Linux/unshare/seccomp (or the
explicit rootless container test flag).  CI sets ``AEGIS_REQUIRE_REAL_SANDBOX=1``
so a missing Linux sandbox fails instead of silently skipping.
"""
from __future__ import annotations

import os
import platform
import shutil
import signal
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from aegis import sandbox
from aegis.sandbox import (
    SANDBOX_BACKEND_ENV,
    SANDBOX_IMAGE_ENV,
    SANDBOX_MODE_ENV,
    SandboxUnavailable,
    ensure_sandbox_ready,
    probe_sandbox_isolation,
    run_sandboxed,
)


def _real_sandbox_available() -> bool:
    return (
        platform.system() == "Linux"
        and shutil.which("unshare") is not None
        and sandbox.seccomp_available()
    )


def _skip_or_fail_real(test: unittest.TestCase, reason: str) -> None:
    if os.environ.get("AEGIS_REQUIRE_REAL_SANDBOX") == "1":
        test.fail(reason)
    test.skipTest(reason)


class AdversarialSandboxTests(unittest.TestCase):
    """Execute hostile code inside the real unshare+seccomp sandbox."""

    def setUp(self) -> None:
        if not _real_sandbox_available():
            _skip_or_fail_real(self, "real unshare/seccomp sandbox unavailable on this host")
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-adversarial-"))
        (self.tmp / "hello.txt").write_text("hi", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, code: str, **kwargs):
        return run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", code],
            cwd=self.tmp,
            timeout_seconds=kwargs.pop("timeout_seconds", 10),
            network=kwargs.pop("network", "none"),
            **kwargs,
        )

    def test_blocked_syscalls_are_denied(self) -> None:
        numbers = {
            "x86_64": {"mount": 165, "unshare": 272, "ptrace": 101, "sethostname": 170},
            "aarch64": {"mount": 40, "unshare": 97, "ptrace": 117, "sethostname": 161},
        }
        table = numbers.get(platform.machine())
        if table is None:
            self.skipTest("unsupported architecture for syscall table")
        code = r"""
import ctypes, json, platform
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
numbers = %r
def call(name, *args):
    ctypes.set_errno(0)
    rc = libc.syscall(ctypes.c_long(numbers[name]), *args)
    return [int(rc), int(ctypes.get_errno())]
out = {}
out["mount"] = call("mount", ctypes.c_char_p(None), ctypes.c_char_p(b"/tmp/aegis-x"),
                    ctypes.c_char_p(b"tmpfs"), ctypes.c_ulong(0), ctypes.c_void_p(None))
out["unshare"] = call("unshare", ctypes.c_int(0x10000000))
out["ptrace"] = call("ptrace", ctypes.c_long(0), ctypes.c_long(0),
                     ctypes.c_void_p(None), ctypes.c_void_p(None))
out["sethostname"] = call("sethostname", ctypes.c_char_p(b"x"), ctypes.c_size_t(1))
print(json.dumps(out))
""" % (table,)
        result = self._run(code, seccomp=True)
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(result.seccomp, sandbox.SECCOMP_PROFILE)
        import json

        observed = json.loads(result.stdout.strip())
        for name, (rc, errno) in observed.items():
            with self.subTest(syscall=name):
                self.assertEqual(rc, -1, observed)
                self.assertIn(errno, (1, 13, 22, 38), observed)

    def test_escape_and_secret_reads_fail(self) -> None:
        host_dir = Path(tempfile.mkdtemp(prefix="aegis-host-secret-"))
        self.addCleanup(shutil.rmtree, host_dir, True)
        host_secret = host_dir / ("host-secret-" + os.urandom(4).hex())
        host_secret.write_text("HOST-CANARY-" + os.urandom(8).hex(), encoding="utf-8")
        os.environ["AEGIS_HOST_SECRET_CANARY"] = "env-canary-must-not-leak"
        try:
            code = (
                "import json, os\n"
                "out = {}\n"
                "out['host_secret_exists'] = os.path.exists(%r)\n"
                "out['etc_shadow_exists'] = os.path.exists('/etc/shadow')\n"
                "out['workspace_exists'] = os.path.exists('/workspace')\n"
                "out['root_visible'] = os.path.exists('/root')\n"
                "out['work_files'] = sorted(os.listdir('/work'))\n"
                "out['env_canary'] = os.environ.get('AEGIS_HOST_SECRET_CANARY')\n"
                "for key, path in (('secret_read', %r), ('etc_shadow_read', '/etc/shadow'),\n"
                "                  ('proc1_environ', '/proc/1/environ')):\n"
                "    try:\n"
                "        with open(path, 'rb') as h:\n"
                "            h.read(32)\n"
                "        out[key] = 'readable'\n"
                "    except OSError as exc:\n"
                "        out[key] = type(exc).__name__\n"
                "print(json.dumps(out))\n" % (str(host_secret), str(host_secret))
            )
            result = self._run(code, seccomp=True)
            self.assertEqual(result.exit_code, 0, result.stderr)
            import json

            observed = json.loads(result.stdout.strip())
            self.assertFalse(observed["host_secret_exists"], observed)
            self.assertFalse(observed["etc_shadow_exists"], observed)
            self.assertFalse(observed["workspace_exists"], observed)
            self.assertFalse(observed["root_visible"], observed)
            self.assertIsNone(observed["env_canary"], observed)
            self.assertNotEqual(observed["secret_read"], "readable", observed)
            self.assertNotEqual(observed["etc_shadow_read"], "readable", observed)
            # /proc/1/environ is the confined target itself, never a host PID.
            self.assertNotIn("HOST-CANARY-", result.stdout)
            self.assertNotIn("env-canary-must-not-leak", result.stdout)
        finally:
            os.environ.pop("AEGIS_HOST_SECRET_CANARY", None)
            host_secret.unlink(missing_ok=True)

    def test_dns_rebinding_and_outbound_network_are_blocked(self) -> None:
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        stop = threading.Event()

        def _accept() -> None:
            server.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                    conn.close()
                except OSError:
                    continue

        thread = threading.Thread(target=_accept, daemon=True)
        thread.start()
        try:
            code = (
                "import json, socket\n"
                "out = {}\n"
                "out['loopback'] = socket.socket().connect_ex(('127.0.0.1', %d))\n"
                "s = socket.socket(); s.settimeout(0.5); out['public_ip'] = s.connect_ex(('1.1.1.1', 80))\n"
                "try:\n"
                "    out['dns'] = sorted({x[4][0] for x in socket.getaddrinfo('example.com', 80)})\n"
                "except OSError as exc:\n"
                "    out['dns'] = type(exc).__name__\n"
                "print(json.dumps(out))\n" % port
            )
            result = self._run(code, seccomp=True)
            self.assertEqual(result.exit_code, 0, result.stderr)
            import json

            observed = json.loads(result.stdout.strip())
            self.assertNotEqual(observed["loopback"], 0, observed)
            self.assertNotEqual(observed["public_ip"], 0, observed)
            self.assertFalse(
                isinstance(observed["dns"], list) and observed["dns"],
                "DNS/rebinding lookup must not resolve in the no-network sandbox",
            )
        finally:
            stop.set()
            server.close()

    def test_fork_and_memory_exhaustion_are_bounded(self) -> None:
        started = time.monotonic()
        fork_code = (
            "import os, time\n"
            "for _ in range(100):\n"
            "    try:\n"
            "        os.fork()\n"
            "    except OSError:\n"
            "        pass\n"
            "time.sleep(10)\n"
        )
        forked = self._run(fork_code, seccomp=True, timeout_seconds=1.5, max_pids=16)
        elapsed = time.monotonic() - started
        self.assertTrue(forked.timed_out, forked)
        self.assertLess(elapsed, 8.0)
        # The parent worker is still alive and can run another sandbox child.
        alive = self._run("print('parent-alive')", seccomp=True, timeout_seconds=5)
        self.assertEqual(alive.exit_code, 0, alive.stderr)
        self.assertIn("parent-alive", alive.stdout)

        memory = self._run(
            "x = bytearray(512 * 1024 * 1024)\nprint(len(x))\n",
            seccomp=True,
            timeout_seconds=5,
            max_memory_mb=64,
        )
        self.assertTrue(memory.exit_code != 0 or "MemoryError" in memory.stderr, memory)

    def test_disk_exhaustion_is_bounded_and_cleaned(self) -> None:
        before = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-sb-*")}
        code = (
            "chunk = b'x' * (1024 * 1024)\n"
            "with open('/scratch/fill.bin', 'wb') as h:\n"
            "    for _ in range(80):\n"
            "        h.write(chunk)\n"
            "print('disk-fill-finished')\n"
        )
        result = self._run(code, seccomp=True, timeout_seconds=15, max_memory_mb=256)
        self.assertNotEqual(result.exit_code, 0, result)
        self.assertEqual(result.cleanup, "destroyed")
        after = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-sb-*")}
        self.assertEqual(after - before, set(), "sandbox temp directories leaked")
        self.assertFalse((self.tmp / "fill.bin").exists())

    def test_child_crash_and_timeout_cleanup(self) -> None:
        before = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-sb-*")}
        crashed = self._run(
            "import os\nos._exit(139)\n",
            seccomp=True,
            timeout_seconds=5,
        )
        self.assertNotEqual(crashed.exit_code, 0)
        self.assertFalse(crashed.timed_out)
        self.assertEqual(crashed.cleanup, "destroyed")
        timed_out = self._run(
            "import time\ntime.sleep(30)\n",
            seccomp=True,
            timeout_seconds=0.7,
        )
        self.assertTrue(timed_out.timed_out)
        self.assertEqual(timed_out.cleanup, "destroyed")
        after = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-sb-*")}
        self.assertEqual(after - before, set(), "sandbox temp directories leaked")


class BackendSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-backend-test-"))
        (self.tmp / "hello.txt").write_text("hi", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fake_bin(self, name: str, output: str = "") -> Path:
        bindir = self.tmp / "bin"
        bindir.mkdir(exist_ok=True)
        capture = self.tmp / f"{name}-args.txt"
        path = bindir / name
        path.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" > \"{capture}\"\n"
            f"printf '%s' \"{output}\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return capture

    def _fake_podman(
        self,
        output: str = "",
        *,
        sleep_run: bool = False,
        cleanup_rc: int = 0,
        on_mount: str = "",
    ) -> tuple[Path, Path]:
        """Create a fake podman that records run and cleanup calls."""
        bindir = self.tmp / "bin"
        bindir.mkdir(exist_ok=True)
        run_capture = self.tmp / "podman-run-args.txt"
        cleanup_capture = self.tmp / "podman-rm-args.txt"
        mounted = self.tmp / "mounted-path.txt"
        path = bindir / "podman"
        on_mount_line = on_mount or ":"
        path.write_text(
            "#!/bin/sh\n"
            f"if [ \"$1\" = \"rm\" ]; then printf '%s\\n' \"$@\" > \"{cleanup_capture}\"; exit {cleanup_rc}; fi\n"
            f"printf '%s\\n' \"$@\" > \"{run_capture}\"\n"
            "for a in \"$@\"; do\n"
            "  case \"$a\" in *:/work:ro)\n"
            "    dir=\"${a%:/work:ro}\"\n"
            f"    printf '%s' \"$dir\" > \"{mounted}\"\n"
            f"    {on_mount_line}\n"
            "    ;;\n"
            "  esac\n"
            "done\n"
            + ("sleep 10\n" if sleep_run else "")
            + f"printf '%s' \"{output}\"\n"
            "exit 0\n",
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return run_capture, cleanup_capture

    def _env(self, **extra: str) -> dict[str, str]:
        env = {
            "PATH": str(self.tmp / "bin") + os.pathsep + os.environ.get("PATH", ""),
            SANDBOX_MODE_ENV: "development",
            SANDBOX_BACKEND_ENV: "rootless-podman",
            SANDBOX_IMAGE_ENV: "aegis-worker:test",
        }
        env.update(extra)
        return env

    def test_invalid_backend_fails_closed(self) -> None:
        with mock.patch.dict(os.environ, self._env(**{SANDBOX_BACKEND_ENV: "docker-rootful"}), clear=False):
            with self.assertRaises(SandboxUnavailable) as ctx:
                sandbox.sandbox_backend()
            self.assertEqual(ctx.exception.code, "SANDBOX_BACKEND_INVALID")
            with self.assertRaises(SandboxUnavailable):
                run_sandboxed(["true"], cwd=self.tmp)

    def test_rootless_backend_requires_image_and_runtime(self) -> None:
        with mock.patch.dict(os.environ, self._env(**{SANDBOX_IMAGE_ENV: ""}), clear=False):
            with self.assertRaises(SandboxUnavailable) as ctx:
                run_sandboxed(["true"], cwd=self.tmp)
            self.assertEqual(ctx.exception.code, "SANDBOX_IMAGE_REQUIRED")
        with mock.patch.dict(os.environ, self._env(), clear=False), mock.patch(
            "aegis.sandbox.shutil.which", return_value=None
        ):
            with self.assertRaises(SandboxUnavailable) as ctx:
                run_sandboxed(["true"], cwd=self.tmp)
            self.assertEqual(ctx.exception.code, "CONTAINER_RUNTIME_UNAVAILABLE")

    def test_run_sandboxed_dispatches_rootless_podman(self) -> None:
        capture, cleanup = self._fake_podman(output="container-ok")
        with mock.patch.dict(os.environ, self._env(), clear=False):
            result = run_sandboxed(["python3", "-c", "print(1)"], cwd=self.tmp, timeout_seconds=5)
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(result.backend, "rootless-podman")
        self.assertEqual(result.seccomp, sandbox.SECCOMP_PROFILE)
        self.assertEqual(result.cleanup, "destroyed")
        self.assertIn("container-ok", result.stdout)
        args = capture.read_text(encoding="utf-8").splitlines()
        self.assertEqual(args[:3], ["run", "--rm", "--read-only"])
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertIn("aegis-worker:test", args)
        self.assertNotIn("--runtime", args)
        self.assertIn("--cap-drop", args)
        self.assertIn("ALL", args)
        self.assertIn("no-new-privileges", args)
        self.assertIn("--pids-limit", args)
        self.assertIn("--memory", args)
        self.assertIn("--ulimit", args)
        self.assertIn(f"PATH={sandbox.CONTAINER_PATH}", args)
        self.assertIn("--name", args)
        name = args[args.index("--name") + 1]
        self.assertTrue(name.startswith("aegis-sb-"))
        rm_args = cleanup.read_text(encoding="utf-8").splitlines()
        self.assertEqual(rm_args[:3], ["rm", "-f", "--ignore"])
        self.assertEqual(rm_args[3], name)

    def test_run_sandboxed_dispatches_gvisor(self) -> None:
        capture, _ = self._fake_podman(output="gvisor-ok")
        self._fake_bin("runsc", output="")
        with mock.patch.dict(
            os.environ, self._env(**{SANDBOX_BACKEND_ENV: "rootless-gvisor"}), clear=False
        ):
            result = run_sandboxed(["true"], cwd=self.tmp, timeout_seconds=5)
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(result.backend, "rootless-gvisor")
        self.assertEqual(result.seccomp, sandbox.SECCOMP_PROFILE)
        args = capture.read_text(encoding="utf-8").splitlines()
        self.assertEqual(args[args.index("--runtime") + 1], str(self.tmp / "bin" / "runsc"))
        self.assertEqual(args[args.index("--runtime-flag") + 1], "ignore-cgroups")
        self.assertLess(args.index("--runtime-flag"), args.index("run"))

    def test_rootless_read_only_uses_readable_disposable_copy(self) -> None:
        work = self.tmp / "private-work"
        work.mkdir(mode=0o700)
        os.chmod(work, 0o700)
        (work / "hello.txt").write_text("hi", encoding="utf-8")
        (work / "link.txt").symlink_to("/etc/hostname")
        listing = self.tmp / "mounted-listing.txt"
        mode_file = self.tmp / "mounted-mode.txt"
        content = self.tmp / "mounted-content.txt"
        on_mount = (
            f"stat -c '%a' \"$dir\" > \"{mode_file}\"; "
            f"ls -A \"$dir\" > \"{listing}\"; "
            f"cat \"$dir/hello.txt\" > \"{content}\""
        )
        _, _ = self._fake_podman(output="ok", on_mount=on_mount)
        with mock.patch.dict(os.environ, self._env(), clear=False):
            result = run_sandboxed(["python3", "-c", "print(1)"], cwd=work, timeout_seconds=5)
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(result.cleanup, "destroyed")
        mounted = Path((self.tmp / "mounted-path.txt").read_text(encoding="utf-8"))
        self.assertNotEqual(mounted, work.resolve())
        self.assertFalse(mounted.exists(), "disposable copy must be removed after run")
        self.assertEqual(mode_file.read_text(encoding="utf-8").strip(), "777")
        names = listing.read_text(encoding="utf-8").splitlines()
        self.assertIn("hello.txt", names)
        self.assertNotIn("link.txt", names)
        self.assertEqual(content.read_text(encoding="utf-8"), "hi")
        self.assertEqual((work / "hello.txt").read_text(encoding="utf-8"), "hi")
        self.assertTrue((work / "link.txt").is_symlink())
        self.assertEqual(oct(work.stat().st_mode & 0o777), "0o700")

    def test_rootless_timeout_forces_container_cleanup(self) -> None:
        capture, cleanup = self._fake_podman(output="", sleep_run=True)
        started = time.monotonic()
        with mock.patch.dict(os.environ, self._env(), clear=False):
            result = run_sandboxed(["true"], cwd=self.tmp, timeout_seconds=0.5)
        elapsed = time.monotonic() - started
        self.assertTrue(result.timed_out)
        self.assertLess(elapsed, 5.0)
        self.assertEqual(result.cleanup, "destroyed")
        self.assertTrue(cleanup.exists(), "podman rm -f --ignore must be called on timeout")
        name = capture.read_text(encoding="utf-8").splitlines()[
            capture.read_text(encoding="utf-8").splitlines().index("--name") + 1
        ]
        self.assertIn(name, cleanup.read_text(encoding="utf-8"))

    def test_rootless_cleanup_failure_is_reported(self) -> None:
        _, _ = self._fake_podman(output="ok", cleanup_rc=1)
        with mock.patch.dict(os.environ, self._env(), clear=False):
            result = run_sandboxed(["true"], cwd=self.tmp, timeout_seconds=5)
        self.assertEqual(result.cleanup, "cleanup_failed")

    def test_production_container_backend_fails_closed_when_probe_fails(self) -> None:
        self._fake_podman(output="AEGIS_SANDBOX_WEAK:False:0:0:seccomp=0")
        env = self._env(**{SANDBOX_MODE_ENV: "production"})
        with mock.patch.dict(os.environ, env, clear=False):
            with self.assertRaises(SandboxUnavailable) as ctx:
                ensure_sandbox_ready()
            self.assertEqual(ctx.exception.code, "SANDBOX_SELFTEST_FAILED")

    def test_production_container_backend_passes_with_hardened_probe(self) -> None:
        self._fake_podman(output="AEGIS_SANDBOX_OK")
        env = self._env(**{SANDBOX_MODE_ENV: "production"})
        with mock.patch.dict(os.environ, env, clear=False):
            ensure_sandbox_ready()
            policy = sandbox.isolation_policy()
        self.assertEqual(policy["backend"], "rootless-podman")
        self.assertTrue(policy["image_configured"])
        self.assertTrue(policy["seccomp_required"])
        self.assertFalse(policy["insecure_fallback_allowed"])

    def test_production_container_backend_requires_seccomp_capability(self) -> None:
        self._fake_podman(output="AEGIS_SANDBOX_OK")
        env = self._env(**{SANDBOX_MODE_ENV: "production"})
        with mock.patch.dict(os.environ, env, clear=False), mock.patch(
            "aegis.sandbox.seccomp_available", return_value=False
        ):
            with self.assertRaises(SandboxUnavailable) as ctx:
                ensure_sandbox_ready()
            self.assertEqual(ctx.exception.code, "SECCOMP_UNAVAILABLE")

    def test_rootless_loopback_is_rejected_not_weakened(self) -> None:
        self._fake_podman()
        with mock.patch.dict(os.environ, self._env(), clear=False):
            with self.assertRaises(SandboxUnavailable) as ctx:
                run_sandboxed(["true"], cwd=self.tmp, network="loopback")
            self.assertEqual(ctx.exception.code, "CONTAINER_LOOPBACK_UNSUPPORTED")

    def test_probe_sandbox_isolation_uses_selected_backend(self) -> None:
        self._fake_podman(output="AEGIS_SANDBOX_OK")
        with mock.patch.dict(os.environ, self._env(), clear=False):
            ok, detail = probe_sandbox_isolation()
        self.assertTrue(ok, detail)
        self.assertIn("AEGIS_SANDBOX_OK", detail)

    def test_probe_rejects_unconfined_seccomp_report(self) -> None:
        weak = sandbox.SandboxResult(
            exit_code=0,
            stdout="AEGIS_SANDBOX_WEAK:True:-1:1:seccomp=0",
            stderr="",
            timed_out=False,
            duration_ms=1,
            backend="rootless-podman",
            network="none",
            truncated=False,
            cleanup="destroyed",
        )
        with mock.patch("aegis.sandbox.run_sandboxed", return_value=weak):
            ok, detail = probe_sandbox_isolation()
        self.assertFalse(ok)
        self.assertIn("seccomp=0", detail)

    def test_probe_ignores_host_sys_executable_outside_usr(self) -> None:
        venv_bin = self.tmp / "venv" / "bin"
        venv_bin.mkdir(parents=True)
        host_python = venv_bin / "python3"
        host_python.symlink_to(sys.executable)
        with mock.patch.object(sandbox.sys, "executable", str(host_python)):
            self.assertEqual(sandbox.sandbox_python(), "python3")
            ok, detail = probe_sandbox_isolation()
        self.assertTrue(ok, detail)
        self.assertIn("AEGIS_SANDBOX_OK", detail)

    def test_parser_uses_sandbox_python_not_host_executable(self) -> None:
        from aegis.remediation import _behavior_spec
        from aegis.tools import sandboxed_scan_text

        venv_bin = self.tmp / "venv" / "bin"
        venv_bin.mkdir(parents=True)
        host_python = venv_bin / "python3"
        host_python.symlink_to(sys.executable)
        with mock.patch.object(sandbox.sys, "executable", str(host_python)):
            findings = sandboxed_scan_text("def view(x):\n    return eval(x)\n")
            spec = _behavior_spec("AEGIS-XSS-001", "x = 1\n", "sink", "x = 1")
        self.assertTrue(any(hit.get("rule_id") == "AEGIS-AST-EVAL-001" for hit in findings), findings)
        self.assertIsInstance(spec, (dict, type(None)))

    def test_probe_requires_seccomp_filter_mode(self) -> None:
        self.assertIn("Seccomp:", sandbox._ISOLATION_PROBE_CODE)
        self.assertIn("seccomp == 2", sandbox._ISOLATION_PROBE_CODE)
        self.assertIn("b'/tmp'", sandbox._ISOLATION_PROBE_CODE)
        if not _real_sandbox_available():
            _skip_or_fail_real(self, "real unshare/seccomp sandbox unavailable on this host")
        code = (
            "status = open('/proc/self/status', encoding='ascii', errors='replace').read()\n"
            "print(next((line.split()[1] for line in status.splitlines() if line.startswith('Seccomp:')), '-1'))\n"
        )
        filtered = run_sandboxed(["python3", "-I", "-S", "-B", "-c", code], cwd=self.tmp, timeout_seconds=5, seccomp=True)
        self.assertEqual(filtered.exit_code, 0, filtered.stderr)
        self.assertEqual(filtered.stdout.strip(), "2")
        unfiltered = run_sandboxed(["python3", "-I", "-S", "-B", "-c", code], cwd=self.tmp, timeout_seconds=5, seccomp=False)
        self.assertEqual(unfiltered.exit_code, 0, unfiltered.stderr)
        self.assertEqual(unfiltered.stdout.strip(), "0")


class RootlessContainerSandboxTests(unittest.TestCase):
    """Real rootless Podman (or gVisor) execution, opt-in for Linux CI."""

    def _require_container(self, backend: str) -> None:
        if os.environ.get("AEGIS_TEST_ROOTLESS_CONTAINER") != "1":
            self.skipTest("set AEGIS_TEST_ROOTLESS_CONTAINER=1 to run real rootless container tests")
        if platform.system() != "Linux" or shutil.which("podman") is None:
            self.fail("rootless container CI requires Linux and podman")
        if backend == "rootless-gvisor" and shutil.which("runsc") is None:
            self.fail("rootless gVisor CI requires runsc")

    def _env(self, backend: str) -> dict[str, str]:
        return {
            SANDBOX_MODE_ENV: "production",
            SANDBOX_BACKEND_ENV: backend,
            SANDBOX_IMAGE_ENV: os.environ.get("AEGIS_TEST_SANDBOX_IMAGE", "aegis-worker:ci"),
        }

    def _podman_container_names(self) -> list[str]:
        podman = shutil.which("podman")
        if not podman:
            return []
        proc = __import__("subprocess").run(
            [podman, "ps", "-a", "--format", "{{.Names}}"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            self.fail(f"podman ps failed: {proc.stderr[-300:]}")
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    def _assert_real_container(self, backend: str) -> None:
        self._require_container(backend)
        tmp = Path(tempfile.mkdtemp(prefix="aegis-rootless-real-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o700)
        (tmp / "hello.txt").write_text("hi", encoding="utf-8")
        host_dir = Path(tempfile.mkdtemp(prefix="aegis-host-only-"))
        self.addCleanup(shutil.rmtree, host_dir, True)
        secret = host_dir / ("host-secret-" + os.urandom(4).hex())
        secret.write_text("HOST-CANARY-" + os.urandom(8).hex(), encoding="utf-8")
        os.environ["AEGIS_HOST_SECRET_CANARY"] = "env-canary-must-not-leak"
        before_work = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-container-work-*")}
        try:
            with mock.patch.dict(os.environ, self._env(backend), clear=False):
                ensure_sandbox_ready()
                ok, detail = probe_sandbox_isolation()
                self.assertTrue(ok, detail)
                # Combined secret/escape/syscall/network/resource check.
                numbers = {
                    "x86_64": {"mount": 165, "unshare": 272, "ptrace": 101, "sethostname": 170},
                    "aarch64": {"mount": 40, "unshare": 97, "ptrace": 117, "sethostname": 161},
                }[platform.machine()]
                code = (
                    "import ctypes, json, os, socket\n"
                    "libc = ctypes.CDLL(None, use_errno=True)\n"
                    "libc.syscall.restype = ctypes.c_long\n"
                    "nums = %r\n"
                    "def call(name, *args):\n"
                    "    ctypes.set_errno(0)\n"
                    "    rc = libc.syscall(ctypes.c_long(nums[name]), *args)\n"
                    "    return [int(rc), int(ctypes.get_errno())]\n"
                    "out = {}\n"
                    "out['secret_host_path'] = os.path.exists(%r)\n"
                    "out['secret_basename_in_work'] = %r in os.listdir('/work')\n"
                    "out['hello'] = open('hello.txt').read()\n"
                    "out['env_canary'] = os.environ.get('AEGIS_HOST_SECRET_CANARY')\n"
                    "status = open('/proc/self/status', encoding='ascii', errors='replace').read()\n"
                    "out['seccomp'] = next((line.split()[1] for line in status.splitlines() if line.startswith('Seccomp:')), None)\n"
                    "out['mount'] = call('mount', ctypes.c_char_p(None), ctypes.c_char_p(b'/tmp'), ctypes.c_char_p(b'tmpfs'), ctypes.c_ulong(0), ctypes.c_void_p(None))\n"
                    "out['unshare'] = call('unshare', ctypes.c_int(0x10000000))\n"
                    "out['ptrace'] = call('ptrace', ctypes.c_long(0), ctypes.c_long(0), ctypes.c_void_p(None), ctypes.c_void_p(None))\n"
                    "out['sethostname'] = call('sethostname', ctypes.c_char_p(b'x'), ctypes.c_size_t(1))\n"
                    "s = socket.socket(); s.settimeout(0.5); out['loopback'] = s.connect_ex(('127.0.0.1', 9))\n"
                    "s = socket.socket(); s.settimeout(0.5); out['public'] = s.connect_ex(('1.1.1.1', 80))\n"
                    "try: out['dns'] = sorted({x[4][0] for x in socket.getaddrinfo('example.com', 80)})\n"
                    "except OSError as exc: out['dns'] = type(exc).__name__\n"
                    "print(json.dumps(out))\n" % (numbers, str(secret), secret.name)
                )
                result = run_sandboxed(
                    ["python3", "-I", "-S", "-B", "-c", code],
                    cwd=tmp, timeout_seconds=30, network="none", seccomp=True,
                )
                self.assertEqual(result.exit_code, 0, result.stderr)
                self.assertEqual(result.isolation_mode, "production")
                self.assertEqual(result.cleanup, "destroyed")
                self.assertEqual(result.backend, backend)
                import json

                observed = json.loads(result.stdout.strip())
                self.assertFalse(observed["secret_host_path"], observed)
                self.assertFalse(observed["secret_basename_in_work"], observed)
                self.assertEqual(observed["hello"], "hi")
                self.assertIsNone(observed["env_canary"])
                self.assertEqual(observed["seccomp"], "2")
                for name in ("mount", "unshare", "ptrace", "sethostname"):
                    with self.subTest(syscall=name):
                        self.assertEqual(observed[name][0], -1, observed)
                        self.assertIn(observed[name][1], (1, 13, 22, 38), observed)
                self.assertNotEqual(observed["loopback"], 0)
                self.assertNotEqual(observed["public"], 0)
                self.assertFalse(isinstance(observed["dns"], list) and observed["dns"], observed)
                self.assertNotIn("HOST-CANARY-", result.stdout)
                self.assertNotIn("env-canary-must-not-leak", result.stdout)
                # Memory exhaustion is bounded inside the container.
                memory = run_sandboxed(
                    ["python3", "-I", "-S", "-B", "-c", "x = bytearray(512 * 1024 * 1024); print(len(x))"],
                    cwd=tmp, timeout_seconds=10, network="none", seccomp=True, max_memory_mb=64,
                )
                self.assertTrue(memory.exit_code != 0 or "MemoryError" in memory.stderr, memory)
                self.assertEqual(memory.cleanup, "destroyed")
                # Fork/process-count exhaustion is bounded (real cgroup pids limit
                # for rootless Podman; guest RLIMIT_NPROC/process cap for gVisor).
                fork_code = (
                    "import json, os, time\n"
                    "ok = fail = 0\n"
                    "for _ in range(32):\n"
                    "    try:\n"
                    "        pid = os.fork()\n"
                    "        if pid == 0:\n"
                    "            time.sleep(2)\n"
                    "            os._exit(0)\n"
                    "        ok += 1\n"
                    "    except OSError:\n"
                    "        fail += 1\n"
                    "print(json.dumps({'ok': ok, 'fail': fail}))\n"
                    "for _ in range(ok):\n"
                    "    try: os.wait()\n"
                    "    except OSError: pass\n"
                )
                forked = run_sandboxed(
                    ["python3", "-I", "-S", "-B", "-c", fork_code],
                    cwd=tmp, timeout_seconds=15, network="none", seccomp=True,
                    max_memory_mb=1024, max_pids=32,
                )
                self.assertEqual(forked.exit_code, 0, forked.stderr)
                fork_obs = json.loads(forked.stdout.strip())
                self.assertGreaterEqual(fork_obs["ok"], 1, fork_obs)
                self.assertLessEqual(fork_obs["ok"], 31, fork_obs)
                self.assertGreater(fork_obs["fail"], 0, fork_obs)
                self.assertEqual(forked.cleanup, "destroyed")
                # gVisor: multiple children are capped and share the memory budget.
                if backend == "rootless-gvisor":
                    multi_code = (
                        "import json, os, time\n"
                        "held = bytearray(80 * 1024 * 1024)\n"
                        "held[::4096] = b'x' * (80 * 1024 // 4)\n"
                        "ok = fail = 0\n"
                        "for _ in range(4):\n"
                        "    try:\n"
                        "        pid = os.fork()\n"
                        "        if pid == 0:\n"
                        "            held[::4096] = b'y' * (80 * 1024 // 4)\n"
                        "            time.sleep(1)\n"
                        "            os._exit(0)\n"
                        "        ok += 1\n"
                        "    except OSError:\n"
                        "        fail += 1\n"
                        "print(json.dumps({'ok': ok, 'fail': fail}))\n"
                        "for _ in range(ok):\n"
                        "    try: os.wait()\n"
                        "    except OSError: pass\n"
                    )
                    multi = run_sandboxed(
                        ["python3", "-I", "-S", "-B", "-c", multi_code],
                        cwd=tmp, timeout_seconds=10, network="none", seccomp=True,
                        max_memory_mb=512, max_pids=8,
                    )
                    self.assertEqual(multi.exit_code, 0, multi.stderr)
                    multi_obs = json.loads(multi.stdout.strip())
                    self.assertGreaterEqual(multi_obs["ok"], 1, multi_obs)
                    self.assertLessEqual(multi_obs["ok"], 3, multi_obs)
                    self.assertGreater(multi_obs["fail"], 0, multi_obs)
                    self.assertLessEqual(4 * 80, 512)
                    self.assertEqual(multi.cleanup, "destroyed")
                # Crash, timeout and disk-fill paths must clean up.
                crashed = run_sandboxed(
                    ["python3", "-I", "-S", "-B", "-c", "import os; os._exit(139)"],
                    cwd=tmp, timeout_seconds=10, network="none", seccomp=True,
                )
                self.assertNotEqual(crashed.exit_code, 0)
                self.assertEqual(crashed.cleanup, "destroyed")
                timed_out = run_sandboxed(
                    ["python3", "-I", "-S", "-B", "-c", "import time; time.sleep(30)"],
                    cwd=tmp, timeout_seconds=1.5, network="none", seccomp=True,
                )
                self.assertTrue(timed_out.timed_out)
                self.assertEqual(timed_out.cleanup, "destroyed")
                disk = run_sandboxed(
                    ["python3", "-I", "-S", "-B", "-c", "chunk=b'x'*1048576\nwith open('/tmp/fill.bin','wb') as h:\n for _ in range(80): h.write(chunk)"],
                    cwd=tmp, timeout_seconds=15, network="none", seccomp=True, max_memory_mb=256,
                )
                self.assertNotEqual(disk.exit_code, 0)
                self.assertEqual(disk.cleanup, "destroyed")
            names = self._podman_container_names()
            self.assertFalse([n for n in names if n.startswith("aegis-sb-")], names)
            after_work = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-container-work-*")}
            self.assertEqual(after_work - before_work, set())
        finally:
            os.environ.pop("AEGIS_HOST_SECRET_CANARY", None)

    def test_rootless_podman_real(self) -> None:
        self._assert_real_container("rootless-podman")

    @unittest.skipUnless(os.environ.get("AEGIS_TEST_GVISOR_CONTAINER") == "1", "gVisor CI flag not set")
    def test_rootless_gvisor_real(self) -> None:
        self._assert_real_container("rootless-gvisor")


if __name__ == "__main__":
    unittest.main()
