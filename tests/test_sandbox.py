"""Tests for the Linux namespace sandbox (:mod:`aegis.sandbox`)."""
from __future__ import annotations

import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from aegis import sandbox
from aegis.sandbox import (
    SandboxError,
    SandboxUnavailable,
    build_docker_command,
    probe_sandbox,
    run_sandboxed,
)

UNSHARE_OK = probe_sandbox().get("backend") == "unshare"


class SandboxTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-sb-test-"))
        (self.tmp / "hello.txt").write_text("hi", encoding="utf-8")

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_probe_reports_isolated_unshare(self) -> None:
        info = probe_sandbox()
        self.assertEqual(info["backend"], "unshare")
        self.assertTrue(info["isolated"])

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_host_files_and_parent_not_visible(self) -> None:
        work = self.tmp / "work"
        work.mkdir()
        (work / "hello.txt").write_text("hi", encoding="utf-8")
        parent_marker = self.tmp / ("aegis-host-marker-" + os.urandom(4).hex())
        parent_marker.write_text("host-secret", encoding="utf-8")
        try:
            code = (
                "import os;"
                "print('marker', os.path.exists(%r));"
                "print('repo', os.path.exists(%r));"
                "print('parent', os.path.exists(%r));"
                "print('cwd', os.getcwd());"
                "print('hello', open('hello.txt').read())"
                % (str(parent_marker), str(Path.cwd()), str(self.tmp))
            )
            result = run_sandboxed(["python3", "-I", "-S", "-B", "-c", code], cwd=work, timeout_seconds=10)
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertIn("marker False", result.stdout)
            self.assertIn("repo False", result.stdout)
            self.assertIn("parent False", result.stdout)
            self.assertIn("cwd /work", result.stdout)
            self.assertIn("hello hi", result.stdout)
            self.assertEqual(result.backend, "unshare")
            self.assertEqual(result.cleanup, "destroyed")
        finally:
            parent_marker.unlink(missing_ok=True)

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_environment_is_replaced(self) -> None:
        os.environ["AEGIS_HOST_CANARY"] = "must-not-leak"
        try:
            result = run_sandboxed(
                ["python3", "-I", "-S", "-B", "-c", "import os; print(os.environ.get('AEGIS_HOST_CANARY'), os.environ.get('CUSTOM'), os.environ.get('HOME'))"],
                cwd=self.tmp,
                env={"CUSTOM": "yes"},
                timeout_seconds=10,
            )
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertIn("None yes /tmp", result.stdout)
        finally:
            os.environ.pop("AEGIS_HOST_CANARY", None)

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_network_none_blocks_loopback(self) -> None:
        import socket

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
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
                "import socket; s=socket.socket(); s.settimeout(0.5);"
                "print(s.connect_ex(('127.0.0.1', %d)))" % port
            )
            result = run_sandboxed(["python3", "-I", "-S", "-B", "-c", code], cwd=self.tmp, timeout_seconds=10, network="none")
            self.assertEqual(result.exit_code, 0, result.stderr)
            self.assertNotEqual(int(result.stdout.strip() or "-1"), 0)
            loop = run_sandboxed(
                ["python3", "-I", "-S", "-B", "-c", code], cwd=self.tmp, timeout_seconds=10, network="loopback"
            )
            self.assertEqual(loop.exit_code, 0, loop.stderr)
            # Loopback is up inside the namespace but the host server is not reachable.
            self.assertEqual(loop.stdout.strip(), "111")
        finally:
            stop.set()
            server.close()

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_read_only_cwd_and_writable_copy(self) -> None:
        ro = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", "open('hello.txt','w').write('x')"],
            cwd=self.tmp,
            timeout_seconds=10,
        )
        self.assertNotEqual(ro.exit_code, 0)
        self.assertEqual((self.tmp / "hello.txt").read_text(encoding="utf-8"), "hi")
        rw = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", "open('new.txt','w').write('new'); print(open('new.txt').read())"],
            cwd=self.tmp,
            writable=True,
            timeout_seconds=10,
        )
        self.assertEqual(rw.exit_code, 0, rw.stderr)
        self.assertIn("new", rw.stdout)
        self.assertFalse((self.tmp / "new.txt").exists())
        self.assertEqual((self.tmp / "hello.txt").read_text(encoding="utf-8"), "hi")

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_scratch_is_writable_and_cleaned(self) -> None:
        code = "open('/scratch/x','w').write('ok'); print(open('/scratch/x').read()); import os; print(os.path.exists('/scratch/x'))"
        result = run_sandboxed(["python3", "-I", "-S", "-B", "-c", code], cwd=self.tmp, timeout_seconds=10)
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertIn("ok", result.stdout)
        self.assertEqual(result.cleanup, "destroyed")

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_timeout_kills_child(self) -> None:
        started = time.monotonic()
        result = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", "import time; time.sleep(10)"],
            cwd=self.tmp,
            timeout_seconds=0.8,
        )
        elapsed = time.monotonic() - started
        self.assertTrue(result.timed_out)
        self.assertLess(elapsed, 5.0)
        self.assertNotEqual(result.exit_code, 0)

    @unittest.skipUnless(UNSHARE_OK, "unshare sandbox unavailable in this environment")
    def test_output_is_truncated_with_marker(self) -> None:
        result = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", "print('x'*5000)"],
            cwd=self.tmp,
            max_output_bytes=1000,
            timeout_seconds=10,
        )
        self.assertTrue(result.truncated)
        self.assertIn("[truncated]", result.stdout)
        self.assertLess(len(result.stdout), 1200)

    def test_fail_closed_when_unshare_missing(self) -> None:
        with mock.patch("aegis.sandbox.shutil.which", return_value=None):
            with self.assertRaises(SandboxUnavailable) as ctx:
                run_sandboxed(["python3", "-I", "-S", "-c", "print('should not run')"], cwd=self.tmp, timeout_seconds=5)
            self.assertEqual(ctx.exception.code, "SANDBOX_UNAVAILABLE")
            result = run_sandboxed(
                ["python3", "-I", "-S", "-c", "import os; print('ran')"],
                cwd=self.tmp,
                timeout_seconds=5,
                allow_insecure=True,
            )
            self.assertEqual(result.backend, "rlimit-only")
            self.assertIn("ran", result.stdout)

    def test_invalid_arguments(self) -> None:
        with self.assertRaises(ValueError):
            run_sandboxed([], cwd=self.tmp)
        with self.assertRaises(ValueError):
            run_sandboxed(["true"], cwd=self.tmp, network="internet")
        with self.assertRaises(ValueError):
            run_sandboxed(["true"], cwd=self.tmp, timeout_seconds=0)
        with self.assertRaises(ValueError):
            run_sandboxed(["true"], cwd=self.tmp / "missing")

    def test_source_tree_too_large_is_rejected(self) -> None:
        big = Path(tempfile.mkdtemp(prefix="aegis-sb-big-"))
        try:
            for index in range(20):
                (big / f"f{index}.bin").write_bytes(b"0" * (2 * 1024 * 1024))
            if not UNSHARE_OK:
                self.skipTest("unshare sandbox unavailable")
            with self.assertRaises(SandboxError) as ctx:
                run_sandboxed(["python3", "-I", "-S", "-B", "-c", "print('no')"], cwd=big, timeout_seconds=15)
            self.assertEqual(ctx.exception.code, "SANDBOX_SOURCE_TOO_LARGE")
        finally:
            import shutil

            shutil.rmtree(big, ignore_errors=True)

    def test_docker_command_is_hardened(self) -> None:
        cmd = build_docker_command(["python3", "-c", "print(1)"], image="aegis-worker:test", cwd=self.tmp, network="none")
        self.assertEqual(cmd[:3], ["docker", "run", "--rm"])
        for required in ("--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                         "--pids-limit", "--memory", "--user", "65534:65534"):
            self.assertIn(required, cmd)
        self.assertIn("none", cmd)
        self.assertIn(f"{self.tmp.resolve()}:/work:ro", cmd)
        self.assertTrue(cmd[-3:] == ["aegis-worker:test", "python3", "-c"] or cmd[-1] == "print(1)")
        with mock.patch("aegis.sandbox.shutil.which", return_value=None):
            with self.assertRaises(SandboxUnavailable) as ctx:
                sandbox.run_docker_sandboxed(["true"], image="aegis-worker:test", cwd=self.tmp)
            self.assertEqual(ctx.exception.code, "DOCKER_UNAVAILABLE")

    def test_docker_loopback_is_rejected(self) -> None:
        with self.assertRaises(SandboxUnavailable) as ctx:
            build_docker_command(["python3", "-c", "print(1)"], image="aegis-worker:test",
                                 cwd=self.tmp, network="loopback")
        self.assertEqual(ctx.exception.code, "DOCKER_LOOPBACK_UNSUPPORTED")
        with self.assertRaises(SandboxUnavailable) as ctx2:
            sandbox.run_docker_sandboxed(["true"], image="aegis-worker:test", cwd=self.tmp,
                                         network="loopback")
        self.assertEqual(ctx2.exception.code, "DOCKER_LOOPBACK_UNSUPPORTED")

    def test_docker_writable_requires_copy_and_never_mounts_host_cwd(self) -> None:
        with self.assertRaises(ValueError):
            build_docker_command(["true"], image="aegis-worker:test", cwd=self.tmp, writable=True)
        copy_dir = self.tmp / "copy-work"
        copy_dir.mkdir()
        cmd = build_docker_command(["true"], image="aegis-worker:test", cwd=self.tmp,
                                   writable=True, host_workdir=copy_dir)
        self.assertIn(f"{copy_dir.resolve()}:/work:rw", cmd)
        self.assertNotIn(f"{self.tmp.resolve()}:/work:rw", cmd)
        self.assertNotIn("bridge", cmd)

    def test_docker_writable_runs_on_disposable_copy(self) -> None:
        import os
        import stat

        src = self.tmp / "src"
        src.mkdir()
        (src / "file.txt").write_text("original", encoding="utf-8")
        (src / "link.txt").symlink_to("/etc/hostname")
        fake_bin = self.tmp / "bin"
        fake_bin.mkdir()
        capture = self.tmp / "args.txt"
        mounted = self.tmp / "mounted.txt"
        listing = self.tmp / "listing.txt"
        docker = fake_bin / "docker"
        docker.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$@\" > \"$CAPTURE\"\n"
            "for a in \"$@\"; do\n"
            "  case \"$a\" in *:/work:rw)\n"
            "    dir=\"${a%:/work:rw}\"\n"
            "    printf '%s' \"$dir\" > \"$MOUNTED\"\n"
            "    ls -A \"$dir\" > \"$LISTING\"\n"
            "    echo written > \"$dir/out.txt\"\n"
            "    ;;\n"
            "  esac\n"
            "done\n"
            "exit 0\n",
            encoding="utf-8",
        )
        docker.chmod(docker.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        env = {
            "PATH": str(fake_bin) + os.pathsep + os.environ.get("PATH", ""),
            "CAPTURE": str(capture),
            "MOUNTED": str(mounted),
            "LISTING": str(listing),
        }
        with mock.patch.dict(os.environ, env, clear=False):
            result = sandbox.run_docker_sandboxed(
                ["python3", "-c", "print(1)"], image="aegis-worker:test", cwd=src,
                writable=True, network="none",
            )
        self.assertEqual(result.backend, "docker")
        args = capture.read_text(encoding="utf-8").splitlines()
        self.assertEqual(args[args.index("--network") + 1], "none")
        copied = Path(mounted.read_text(encoding="utf-8"))
        self.assertNotEqual(copied, src.resolve())
        self.assertFalse(copied.exists(), "disposable copy must be removed after the run")
        names = listing.read_text(encoding="utf-8").splitlines()
        self.assertIn("file.txt", names)
        self.assertNotIn("link.txt", names, "symlinks must not be copied into the work copy")
        self.assertEqual((src / "file.txt").read_text(encoding="utf-8"), "original")
        self.assertFalse((src / "out.txt").exists())
        self.assertTrue((src / "link.txt").is_symlink())

    def test_seccomp_unavailable_fails_closed_even_with_allow_insecure(self) -> None:
        with mock.patch("aegis.sandbox.seccomp_available", return_value=False):
            for allow_insecure in (False, True):
                with self.assertRaises(SandboxUnavailable) as ctx:
                    run_sandboxed(
                        ["python3", "-I", "-S", "-B", "-c", "print('should not run')"],
                        cwd=self.tmp,
                        timeout_seconds=5,
                        allow_insecure=allow_insecure,
                        seccomp=True,
                    )
                self.assertEqual(ctx.exception.code, "SECCOMP_UNAVAILABLE")
        self.assertIsInstance(sandbox.seccomp_available(), bool)
        self.assertEqual(sandbox.SECCOMP_PROFILE, "aegis-seccomp-v1")

    def test_seccomp_profile_lists_mount_api_and_namespace_clone_filter(self) -> None:
        for nr in (428, 429, 430, 431, 432, 433):
            self.assertIn(nr, sandbox._SECCOMP_BLOCKED["x86_64"])
            self.assertIn(nr, sandbox._SECCOMP_BLOCKED["aarch64"])
        compile(sandbox._HELPER_SOURCE, "aegis_sandbox_helper", "exec")
        src = sandbox._HELPER_SOURCE
        for nr in (428, 429, 430, 431, 432, 433, 435):
            self.assertIn(str(nr), src)
        self.assertIn("SECCOMP_NAMESPACE_CLONE_FLAGS", src)
        self.assertIn("SECCOMP_CLONE_SYSCALLS", src)
        self.assertEqual(sandbox.SECCOMP_CLONE_SYSCALLS, {"x86_64": 56, "aarch64": 220})
        self.assertTrue(sandbox.SECCOMP_NAMESPACE_CLONE_FLAGS & 0x00020000)
        self.assertTrue(sandbox.SECCOMP_NAMESPACE_CLONE_FLAGS & 0x10000000)
        self.assertTrue(sandbox.SECCOMP_NAMESPACE_CLONE_FLAGS & 0x40000000)
        self.assertIn("RLIMIT_NPROC", src)
        self.assertIn('cfg.get("max_pids"', src)

    def test_container_seccomp_profile_blocks_escape_and_namespace_clone(self) -> None:
        profile = sandbox._container_seccomp_profile()
        self.assertEqual(profile["defaultAction"], "SCMP_ACT_ALLOW")
        by_names: dict[str, list[dict]] = {}
        for rule in profile["syscalls"]:
            for name in rule["names"]:
                by_names.setdefault(name, []).append(rule)
        for name in sandbox._CONTAINER_BLOCKED_SYSCALLS:
            self.assertIn(name, by_names)
            self.assertEqual(by_names[name][0]["action"], "SCMP_ACT_ERRNO")
            self.assertEqual(by_names[name][0]["errnoRet"], 1)
        self.assertEqual(by_names["clone3"][0]["errnoRet"], 38)
        clone_rules = by_names["clone"]
        self.assertEqual(len(clone_rules), len(sandbox._CLONE_NAMESPACE_FLAGS))
        masked = {r["args"][0]["value"] for r in clone_rules}
        self.assertEqual(masked, set(sandbox._CLONE_NAMESPACE_FLAGS))
        for rule in clone_rules:
            self.assertEqual(rule["args"][0]["op"], "SCMP_CMP_MASKED_EQ")
            self.assertEqual(rule["action"], "SCMP_ACT_ERRNO")

    def test_gvisor_rlimit_bounds_aggregate_guest_memory_and_pids(self) -> None:
        wrapped = sandbox._gvisor_rlimit_argv(
            ["true"], max_memory_mb=256, max_cpu_seconds=30, max_pids=64
        )
        code = wrapped[wrapped.index("-c") + 1]
        self.assertIn(f"RLIMIT_AS, ({64 * 1024 * 1024}, {64 * 1024 * 1024})", code)
        self.assertIn("RLIMIT_NPROC, (4, 4)", code)
        self.assertLessEqual(4 * 64, 256)
        small = sandbox._gvisor_rlimit_argv(
            ["true"], max_memory_mb=64, max_cpu_seconds=30, max_pids=64
        )
        small_code = small[small.index("-c") + 1]
        self.assertIn(f"RLIMIT_AS, ({64 * 1024 * 1024}, {64 * 1024 * 1024})", small_code)
        self.assertIn("RLIMIT_NPROC, (1, 1)", small_code)

    def test_rootless_profile_and_work_copy_cleanup_on_copy_failure(self) -> None:
        tmp_root = Path(tempfile.gettempdir())
        before_profiles = {p.name for p in tmp_root.glob("aegis-seccomp-*")}
        before_work = {p.name for p in tmp_root.glob("aegis-container-work-*")}
        with mock.patch("aegis.sandbox.shutil.which", return_value="/usr/bin/podman"), mock.patch(
            "aegis.sandbox._prepare_container_work_copy",
            side_effect=SandboxError("WORK_COPY_FAILED", "forced copy failure"),
        ):
            with self.assertRaises(SandboxError):
                sandbox.run_rootless_sandboxed(
                    ["true"], image="aegis-worker:test", cwd=self.tmp
                )
        after_profiles = {p.name for p in tmp_root.glob("aegis-seccomp-*")}
        after_work = {p.name for p in tmp_root.glob("aegis-container-work-*")}
        self.assertEqual(after_profiles - before_profiles, set())
        self.assertEqual(after_work - before_work, set())

    @unittest.skipUnless(UNSHARE_OK and sandbox.seccomp_available(), "seccomp sandbox unavailable")
    def test_seccomp_profile_applies_inside_sandbox(self) -> None:
        result = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", "import os; print(os.getcwd())"],
            cwd=self.tmp,
            timeout_seconds=10,
            seccomp=True,
        )
        self.assertEqual(result.exit_code, 0, result.stderr)
        self.assertEqual(result.seccomp, sandbox.SECCOMP_PROFILE)
        self.assertEqual(result.backend, "unshare")
        plain = run_sandboxed(
            ["python3", "-I", "-S", "-B", "-c", "print('x')"], cwd=self.tmp, timeout_seconds=10
        )
        self.assertEqual(plain.seccomp, "disabled")
        self.assertEqual(plain.to_dict()["seccomp"], "disabled")

    def test_seccomp_unshare_runner_does_not_fall_back(self) -> None:
        with mock.patch("aegis.sandbox.seccomp_available", return_value=True), mock.patch(
            "aegis.sandbox.shutil.which", return_value=None
        ):
            with self.assertRaises(SandboxUnavailable) as ctx:
                run_sandboxed(["true"], cwd=self.tmp, allow_insecure=True, seccomp=True)
            self.assertEqual(ctx.exception.code, "SANDBOX_UNAVAILABLE")

    def test_rootless_container_command_is_hardened(self) -> None:
        copy_dir = self.tmp / "copy-work"
        copy_dir.mkdir()
        profile = self.tmp / "seccomp.json"
        profile.write_text("{\"defaultAction\": \"SCMP_ACT_ALLOW\"}", encoding="utf-8")
        cmd = sandbox.build_rootless_command(
            ["python3", "-c", "print(1)"], image="aegis-worker:test", cwd=self.tmp,
            network="none", host_workdir=copy_dir, seccomp_profile=profile,
        )
        self.assertEqual(cmd[:3], ["podman", "run", "--rm"])
        for required in ("--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                         "--pids-limit", "--memory", "--ulimit", "--user", "65534:65534"):
            self.assertIn(required, cmd)
        self.assertIn(f"seccomp={profile.resolve()}", cmd)
        self.assertNotIn("runsc", cmd)
        self.assertIn("none", cmd)
        self.assertIn(f"{copy_dir.resolve()}:/work:ro", cmd)
        self.assertNotIn(f"{self.tmp.resolve()}:/work:ro", cmd)
        self.assertIn("-e", cmd)
        self.assertIn(f"PATH={sandbox.CONTAINER_PATH}", cmd)
        self.assertTrue(any(arg.startswith("cpu=") for arg in cmd))
        self.assertTrue(any(arg.startswith("nproc=") for arg in cmd))
        self.assertTrue(any(arg.startswith("fsize=") for arg in cmd))
        wrapped = sandbox._gvisor_rlimit_argv(
            ["true"], max_memory_mb=64, max_cpu_seconds=30, max_pids=64
        )
        wrapper = wrapped[wrapped.index("-c") + 1]
        for limit in ("RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_NPROC", "RLIMIT_FSIZE"):
            self.assertIn(limit, wrapper)
        gvisor = sandbox.build_rootless_command(
            ["true"], image="aegis-worker:test", cwd=self.tmp, network="none",
            host_workdir=copy_dir, gvisor=True, seccomp_profile=profile,
        )
        self.assertIn("--runtime", gvisor)
        self.assertEqual(gvisor[gvisor.index("--runtime") + 1], "runsc")
        self.assertIn("--runtime-flag", gvisor)
        self.assertEqual(gvisor[gvisor.index("--runtime-flag") + 1], "ignore-cgroups")
        self.assertLess(gvisor.index("--runtime-flag"), gvisor.index("run"))
        absolute = sandbox.build_rootless_command(
            ["true"], image="aegis-worker:test", cwd=self.tmp, network="none",
            host_workdir=copy_dir, gvisor=True, seccomp_profile=profile,
            gvisor_runtime="/usr/local/bin/runsc",
        )
        self.assertEqual(absolute[absolute.index("--runtime") + 1], "/usr/local/bin/runsc")
        with self.assertRaises(SandboxUnavailable) as ctx:
            sandbox.build_rootless_command(
                ["true"], image="aegis-worker:test", cwd=self.tmp, network="loopback",
                host_workdir=copy_dir, seccomp_profile=profile,
            )
        self.assertEqual(ctx.exception.code, "CONTAINER_LOOPBACK_UNSUPPORTED")
        with self.assertRaises(ValueError):
            sandbox.build_rootless_command(["true"], image="", cwd=self.tmp, host_workdir=copy_dir, seccomp_profile=profile)
        with self.assertRaises(ValueError):
            sandbox.build_rootless_command(["true"], image="x", cwd=self.tmp, writable=True, seccomp_profile=profile)
        with self.assertRaises(ValueError):
            sandbox.build_rootless_command(["true"], image="x", cwd=self.tmp, seccomp_profile=profile)
        with self.assertRaises(ValueError):
            sandbox.build_rootless_command(["true"], image="x", cwd=self.tmp, host_workdir=copy_dir)
        rw = sandbox.build_rootless_command(
            ["true"], image="aegis-worker:test", cwd=self.tmp, writable=True, host_workdir=copy_dir,
            seccomp_profile=profile,
        )
        self.assertIn(f"{copy_dir.resolve()}:/work:rw", rw)
        self.assertNotIn(f"{self.tmp.resolve()}:/work:rw", rw)

    def test_rootless_runner_fails_closed_when_runtimes_missing(self) -> None:
        with mock.patch("aegis.sandbox.shutil.which", return_value=None):
            with self.assertRaises(SandboxUnavailable) as ctx:
                sandbox.run_rootless_sandboxed(["true"], image="aegis-worker:test", cwd=self.tmp)
            self.assertEqual(ctx.exception.code, "CONTAINER_RUNTIME_UNAVAILABLE")
            with self.assertRaises(SandboxUnavailable) as ctx2:
                sandbox.run_rootless_sandboxed(
                    ["true"], image="aegis-worker:test", cwd=self.tmp, gvisor=True
                )
            self.assertEqual(ctx2.exception.code, "GVISOR_UNAVAILABLE")
        with mock.patch("aegis.sandbox.shutil.which", side_effect=lambda name: "/usr/bin/podman" if name == "podman" else None):
            with self.assertRaises(SandboxUnavailable) as ctx3:
                sandbox.run_rootless_sandboxed(
                    ["true"], image="aegis-worker:test", cwd=self.tmp, gvisor=True
                )
            self.assertEqual(ctx3.exception.code, "GVISOR_UNAVAILABLE")
        with mock.patch("aegis.sandbox.shutil.which", side_effect=lambda name: "/usr/bin/podman" if name == "podman" else None):
            with self.assertRaises(SandboxUnavailable) as ctx4:
                sandbox.run_rootless_sandboxed(
                    ["true"], image="aegis-worker:test", cwd=self.tmp, network="loopback"
                )
            self.assertEqual(ctx4.exception.code, "CONTAINER_LOOPBACK_UNSUPPORTED")

    def test_scratch_root_directory_is_removed(self) -> None:
        before = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-sb-*")}
        if not UNSHARE_OK:
            self.skipTest("unshare sandbox unavailable")
        run_sandboxed(["python3", "-I", "-S", "-B", "-c", "print(1)"], cwd=self.tmp, timeout_seconds=10)
        after = {p.name for p in Path(tempfile.gettempdir()).glob("aegis-sb-*")}
        self.assertEqual(after - before, set())


if __name__ == "__main__":
    unittest.main()
