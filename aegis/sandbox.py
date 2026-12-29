"""OS-level sandbox for AEGIS v1.0 execution tools.

Uses Linux user, mount, PID, network, IPC and UTS namespaces through
``unshare`` plus resource limits.  The target runs in a fresh root filesystem
built from read-only system runtime directories and a copy of the supplied
working directory, so host keys, project trees and other tenants are not
visible.  If namespaces are unavailable the sandbox fails closed unless the
caller explicitly opts into the non-isolated ``rlimit-only`` fallback.

An optional Docker runner adapter is provided but is not required and is not
verified when the ``docker`` binary is absent.
"""
from __future__ import annotations

import json
import os
import resource
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EXCLUDED_COPY_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build"})
MAX_SOURCE_FILES = 2000
MAX_SOURCE_BYTES = 32 * 1024 * 1024
DEFAULT_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/tmp",
    "LANG": "C.UTF-8",
    "PYTHONNOUSERSITE": "1",
}
UNSHARE_BIN = "unshare"
HELPER_SETUP_EXIT = 97
HELPER_SETUP_MARKER = "AEGIS_SANDBOX_SETUP_ERROR:"


class SandboxUnavailable(RuntimeError):
    """The requested isolation backend is not available."""

    def __init__(self, code: str = "SANDBOX_UNAVAILABLE", message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


class SandboxError(ValueError):
    """The sandbox could not be prepared for this input (e.g. source too large)."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


@dataclass
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int
    backend: str
    network: str
    truncated: bool
    cleanup: str

    def to_dict(self) -> dict:
        return {
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "timed_out": self.timed_out,
            "duration_ms": self.duration_ms,
            "backend": self.backend,
            "network": self.network,
            "truncated": self.truncated,
            "cleanup": self.cleanup,
        }


def _base_env(env: dict | None) -> dict[str, str]:
    clean = dict(DEFAULT_ENV)
    if env:
        for key, value in env.items():
            if isinstance(key, str) and key:
                clean[key] = str(value)
    return clean


def _preexec_limits(
    max_memory_mb: int,
    max_cpu_seconds: int,
    max_pids: int,
    max_output_bytes: int,
):
    def _apply() -> None:
        limits = [
            (resource.RLIMIT_CPU, (int(max_cpu_seconds), int(max_cpu_seconds))),
            (resource.RLIMIT_AS, (int(max_memory_mb) * 1024 * 1024, int(max_memory_mb) * 1024 * 1024)),
            (resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024)),
            (resource.RLIMIT_NOFILE, (128, 128)),
            (resource.RLIMIT_NPROC, (int(max_pids), int(max_pids))),
        ]
        for which, wanted in limits:
            try:
                soft, hard = resource.getrlimit(which)
                if hard != resource.RLIM_INFINITY:
                    value = min(wanted[0], hard)
                else:
                    value = wanted[0]
                resource.setrlimit(which, (value, value))
            except (OSError, ValueError):
                pass
        try:
            os.setsid()
        except OSError:
            pass

    return _apply


def _read_capped(proc: subprocess.Popen, timeout: float, max_output_bytes: int) -> tuple[str, str, bool, bool]:
    """Read stdout/stderr with per-stream caps and a wall-clock timeout."""
    cap = max(1024, int(max_output_bytes))
    out_buf = bytearray()
    err_buf = bytearray()
    truncated = False
    timed_out = False
    deadline = time.monotonic() + max(0.1, float(timeout))
    fds: dict[int, str] = {}
    if proc.stdout is not None:
        fds[proc.stdout.fileno()] = "out"
    if proc.stderr is not None:
        fds[proc.stderr.fileno()] = "err"

    def _store(kind: str, chunk: bytes) -> None:
        nonlocal truncated
        buf = out_buf if kind == "out" else err_buf
        room = cap - len(buf)
        if room > 0:
            buf.extend(chunk[:room])
        if len(chunk) > room:
            truncated = True

    while fds:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            ready, _, _ = select.select(list(fds.keys()), [], [], min(remaining, 0.1))
        except (OSError, ValueError):
            break
        for fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                fds.pop(fd, None)
                continue
            _store(fds[fd], chunk)
        if proc.poll() is not None and not ready:
            # The main process exited.  Give descendants holding the pipes a
            # short grace period, then stop reading.
            if deadline - time.monotonic() <= 0:
                break
            for fd in list(fds.keys()):
                try:
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            fds.pop(fd, None)
                            break
                        _store(fds[fd], chunk)
                except OSError:
                    fds.pop(fd, None)
            break

    if timed_out:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass

    out_text = out_buf.decode("utf-8", errors="replace")
    err_text = err_buf.decode("utf-8", errors="replace")
    if truncated:
        marker = "\n[truncated]"
        if proc.stdout is not None and len(out_text) >= cap:
            out_text = out_text[:cap] + marker
        if proc.stderr is not None and len(err_text) >= cap:
            err_text = err_text[:cap] + marker
    return out_text, err_text, truncated, timed_out


# ---------------------------------------------------------------------------
# Helper executed inside the new namespaces
# ---------------------------------------------------------------------------

_HELPER_SOURCE = r'''"""Rootfs setup helper executed inside new Linux namespaces."""
import ctypes
import json
import os
import shutil
import socket
import sys

SETUP_MARKER = "AEGIS_SANDBOX_SETUP_ERROR:"
MS_BIND = 4096
MS_REC = 16384
MS_REMOUNT = 32
MS_RDONLY = 1
MS_PRIVATE = 1 << 18
MS_NOSUID = 2
MS_NODEV = 4
MS_NOEXEC = 8
MNT_DETACH = 2


def fail(message):
    sys.stderr.write(SETUP_MARKER + str(message) + "\n")
    sys.stderr.flush()
    os._exit(97)


def main():
    if len(sys.argv) != 2:
        fail("config path required")
    try:
        with open(sys.argv[1], "r", encoding="utf-8") as handle:
            cfg = json.load(handle)
    except Exception as exc:
        fail("config: " + type(exc).__name__)
    libc = ctypes.CDLL(None, use_errno=True)
    root = cfg["rootfs"]
    cwd_host = cfg["cwd"]
    writable = bool(cfg.get("writable", False))
    network = cfg.get("network", "none")
    argv = cfg.get("argv") or []
    env = cfg.get("env") or {}
    if not argv:
        fail("empty argv")
    try:
        os.makedirs(root, exist_ok=True)
        # Make mount propagation private so mounts never leak outwards.
        libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None)
        for name in ("usr", "usr/local"):
            src = "/" + name
            if not os.path.isdir(src):
                continue
            dst = os.path.join(root, name)
            os.makedirs(dst, exist_ok=True)
            if libc.mount(src.encode(), dst.encode(), None, MS_BIND | MS_REC, None) != 0:
                fail("bind " + name)
            if libc.mount(None, dst.encode(), None, MS_BIND | MS_REMOUNT | MS_REC | MS_RDONLY, None) != 0:
                fail("readonly " + name)
        for link, target in (("bin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib64"), ("sbin", "usr/sbin")):
            path = os.path.join(root, link)
            if not os.path.lexists(path):
                os.symlink(target, path)
        os.makedirs(os.path.join(root, "etc"), exist_ok=True)
        with open(os.path.join(root, "etc", "passwd"), "w", encoding="utf-8") as h:
            h.write("root:x:0:0:root:/tmp:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n")
        with open(os.path.join(root, "etc", "group"), "w", encoding="utf-8") as h:
            h.write("root:x:0:\nnogroup:x:65534:\n")
        with open(os.path.join(root, "etc", "hosts"), "w", encoding="utf-8") as h:
            h.write("127.0.0.1 localhost\n")
        with open(os.path.join(root, "etc", "nsswitch.conf"), "w", encoding="utf-8") as h:
            h.write("hosts: files\n")
        os.makedirs(os.path.join(root, "dev"), exist_ok=True)
        for dev in ("null", "zero", "urandom", "random"):
            src = "/dev/" + dev
            dst = os.path.join(root, "dev", dev)
            if os.path.exists(src):
                open(dst, "wb").close()
                libc.mount(src.encode(), dst.encode(), None, MS_BIND, None)
        for link, target in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                             ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
            path = os.path.join(root, "dev", link)
            if not os.path.lexists(path):
                os.symlink(target, path)
        os.makedirs(os.path.join(root, "proc"), exist_ok=True)
        os.makedirs(os.path.join(root, "tmp"), exist_ok=True)
        os.makedirs(os.path.join(root, "scratch"), exist_ok=True)
        os.makedirs(os.path.join(root, "work"), exist_ok=True)
        # Copy the working tree into the rootfs.  Never copy symlinks or
        # special files, and bound total size.
        files = 0
        total = 0
        for base, dirs, names in os.walk(cwd_host, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build") and not os.path.islink(os.path.join(base, d)))
            rel_base = os.path.relpath(base, cwd_host)
            target_base = os.path.join(root, "work") if rel_base == "." else os.path.join(root, "work", rel_base)
            os.makedirs(target_base, exist_ok=True)
            for name in sorted(names):
                src = os.path.join(base, name)
                if os.path.islink(src) or not os.path.isfile(src):
                    continue
                try:
                    size = os.path.getsize(src)
                except OSError:
                    continue
                files += 1
                total += size
                if files > 2000 or total > 32 * 1024 * 1024:
                    fail("source tree exceeds sandbox copy limit (2000 files / 32 MB)")
                shutil.copy2(src, os.path.join(target_base, name))
        if not writable:
            if libc.mount(os.path.join(root, "work").encode(), os.path.join(root, "work").encode(), None, MS_BIND | MS_REC, None) != 0:
                fail("bind work")
            if libc.mount(None, os.path.join(root, "work").encode(), None, MS_BIND | MS_REMOUNT | MS_REC | MS_RDONLY, None) != 0:
                fail("readonly work")
        # Small tmpfs scratch spaces (fall back to plain dirs if unavailable).
        for name in ("tmp", "scratch"):
            dst = os.path.join(root, name)
            if libc.mount(b"tmpfs", dst.encode(), b"tmpfs", MS_NOSUID | MS_NODEV, b"size=16m") != 0:
                pass
        if libc.mount(b"proc", os.path.join(root, "proc").encode(), b"proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, None) != 0:
            fail("mount proc")
        if libc.mount(root.encode(), root.encode(), None, MS_BIND | MS_REC, None) != 0:
            fail("bind rootfs")
        os.makedirs(os.path.join(root, ".old_root"), exist_ok=True)
        try:
            pivot = libc.pivot_root
        except AttributeError:
            pivot = None
        if pivot is not None:
            rc = pivot(root.encode(), os.path.join(root, ".old_root").encode())
        else:
            rc = libc.syscall(155, root.encode(), os.path.join(root, ".old_root").encode())
        if rc != 0:
            fail("pivot_root errno=" + str(ctypes.get_errno()))
        os.chdir("/")
        libc.umount2(b"/.old_root", MNT_DETACH)
        try:
            os.rmdir("/.old_root")
        except OSError:
            pass
        if network == "loopback":
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                ifr = ctypes.create_string_buffer(40)
                ifr.raw = b"lo".ljust(16, b"\0") + b"\0" * 24
                siocgifflags = 0x8913
                siocsifflags = 0x8914
                iff_up = 1
                if libc.ioctl(sock.fileno(), siocgifflags, ifr) == 0:
                    flags = int.from_bytes(ifr.raw[16:18], "little")
                    ifr.raw = b"lo".ljust(16, b"\0") + (flags | iff_up).to_bytes(2, "little") + ifr.raw[18:]
                    libc.ioctl(sock.fileno(), siocsifflags, ifr)
            finally:
                sock.close()
        os.chdir("/work")
        os.execvpe(argv[0], argv, env)
    except SystemExit:
        raise
    except Exception as exc:
        fail(type(exc).__name__ + ": " + str(exc)[:300])


main()
'''


def _run_unshare_sandbox(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    stdin: bytes | None,
    timeout_seconds: float,
    network: str,
    writable: bool,
    max_output_bytes: int,
    max_memory_mb: int,
    max_cpu_seconds: int,
    max_pids: int,
) -> SandboxResult:
    unshare = shutil.which(UNSHARE_BIN)
    if not unshare:
        raise SandboxUnavailable("SANDBOX_UNAVAILABLE", "unshare binary not found")
    work = Path(tempfile.mkdtemp(prefix="aegis-sb-"))
    started = time.monotonic()
    try:
        helper = work / "helper.py"
        helper.write_text(_HELPER_SOURCE, encoding="utf-8")
        config_path = work / "config.json"
        rootfs = work / "rootfs"
        config = {
            "rootfs": str(rootfs),
            "cwd": cwd,
            "writable": bool(writable),
            "network": network,
            "argv": argv,
            "env": env,
        }
        config_path.write_text(json.dumps(config), encoding="utf-8")
        try:
            os.chmod(work, 0o700)
        except OSError:
            pass
        cmd = [
            unshare,
            "--user",
            "--map-root-user",
            "--mount",
            "--pid",
            "--fork",
            "--net",
            "--ipc",
            "--uts",
            "--kill-child=SIGKILL",
            sys.executable or "/usr/bin/python3",
            "-I",
            "-S",
            str(helper),
            str(config_path),
        ]
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(work),
            env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "LANG": "C.UTF-8"},
            start_new_session=True,
            preexec_fn=_preexec_limits(max_memory_mb, max_cpu_seconds, max_pids, max_output_bytes),
        )
        if stdin is not None and proc.stdin is not None:
            data = bytes(stdin)[:65536]

            def _feed() -> None:
                try:
                    proc.stdin.write(data)
                    proc.stdin.close()
                except (BrokenPipeError, OSError, ValueError):
                    pass

            threading.Thread(target=_feed, daemon=True).start()
        out, err, truncated, timed_out = _read_capped(proc, timeout_seconds, max_output_bytes)
        duration_ms = int((time.monotonic() - started) * 1000)
        if proc.returncode == HELPER_SETUP_EXIT or HELPER_SETUP_MARKER in err:
            detail = err.split(HELPER_SETUP_MARKER, 1)[-1].strip().splitlines()[0] if HELPER_SETUP_MARKER in err else "setup failed"
            if "exceeds sandbox copy limit" in detail:
                raise SandboxError("SANDBOX_SOURCE_TOO_LARGE", detail)
            raise SandboxUnavailable("SANDBOX_UNAVAILABLE", "sandbox setup failed: " + detail[:200])
        if proc.returncode not in (0, None) and not out and err.lstrip().startswith("unshare:"):
            detail = err.strip().splitlines()[-1][:200] if err.strip() else "unshare failed"
            raise SandboxUnavailable("SANDBOX_UNAVAILABLE", "unshare failed to start: " + detail)
        if proc.returncode not in (0, None) and not out and not err and not timed_out:
            raise SandboxUnavailable("SANDBOX_UNAVAILABLE", "unshare failed to start")
        if timed_out and not err and not out and proc.returncode in (1, 126, 127):
            raise SandboxUnavailable("SANDBOX_UNAVAILABLE", "unshare failed to start")
        return SandboxResult(
            exit_code=int(proc.returncode if proc.returncode is not None else -1),
            stdout=out,
            stderr=err,
            timed_out=timed_out,
            duration_ms=duration_ms,
            backend="unshare",
            network=network,
            truncated=truncated,
            cleanup="destroyed",
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _run_insecure_fallback(
    argv: list[str],
    *,
    cwd: str,
    env: dict[str, str],
    stdin: bytes | None,
    timeout_seconds: float,
    network: str,
    max_output_bytes: int,
    max_memory_mb: int,
    max_cpu_seconds: int,
    max_pids: int,
) -> SandboxResult:
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=_preexec_limits(max_memory_mb, max_cpu_seconds, max_pids, max_output_bytes),
        )
    except OSError as exc:
        raise SandboxUnavailable("SANDBOX_UNAVAILABLE", f"fallback could not start: {type(exc).__name__}") from exc
    if stdin is not None and proc.stdin is not None:
        data = bytes(stdin)[:65536]

        def _feed() -> None:
            try:
                proc.stdin.write(data)
                proc.stdin.close()
            except (BrokenPipeError, OSError, ValueError):
                pass

        threading.Thread(target=_feed, daemon=True).start()
    out, err, truncated, timed_out = _read_capped(proc, timeout_seconds, max_output_bytes)
    return SandboxResult(
        exit_code=int(proc.returncode if proc.returncode is not None else -1),
        stdout=out,
        stderr=err,
        timed_out=timed_out,
        duration_ms=int((time.monotonic() - started) * 1000),
        backend="rlimit-only",
        network=network,
        truncated=truncated,
        cleanup="none",
    )


def run_sandboxed(
    argv: list[str],
    *,
    cwd: str | Path,
    env: dict | None = None,
    stdin: bytes | None = None,
    timeout_seconds: float = 30,
    network: str = "none",
    writable: bool = False,
    max_output_bytes: int = 65536,
    max_memory_mb: int = 256,
    max_cpu_seconds: int = 30,
    max_pids: int = 64,
    allow_insecure: bool = False,
) -> SandboxResult:
    """Run ``argv`` inside a Linux namespace sandbox.

    Fails closed with ``SandboxUnavailable`` when the unshare backend cannot
    start, unless ``allow_insecure`` is True (then a plain subprocess with
    rlimits runs and the result is labelled ``backend="rlimit-only"``).
    """
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("argv must be a non-empty list of strings")
    if network not in ("none", "loopback"):
        raise ValueError("network must be 'none' or 'loopback'")
    cwd_path = Path(cwd)
    if not cwd_path.is_dir():
        raise ValueError("cwd must be an existing directory")
    cwd_resolved = str(cwd_path.resolve())
    timeout = float(timeout_seconds)
    if timeout <= 0:
        raise ValueError("timeout_seconds must be positive")
    if int(max_output_bytes) < 1:
        raise ValueError("max_output_bytes must be positive")
    clean_env = _base_env(env)
    argv_list = list(argv)
    try:
        return _run_unshare_sandbox(
            argv_list,
            cwd=cwd_resolved,
            env=clean_env,
            stdin=stdin,
            timeout_seconds=timeout,
            network=network,
            writable=bool(writable),
            max_output_bytes=int(max_output_bytes),
            max_memory_mb=int(max_memory_mb),
            max_cpu_seconds=int(max_cpu_seconds),
            max_pids=int(max_pids),
        )
    except SandboxError:
        raise
    except SandboxUnavailable:
        if not allow_insecure:
            raise
        return _run_insecure_fallback(
            argv_list,
            cwd=cwd_resolved,
            env=clean_env,
            stdin=stdin,
            timeout_seconds=timeout,
            network=network,
            max_output_bytes=int(max_output_bytes),
            max_memory_mb=int(max_memory_mb),
            max_cpu_seconds=int(max_cpu_seconds),
            max_pids=int(max_pids),
        )


def probe_sandbox() -> dict:
    """Run a small self-test and report which sandbox backend is available."""
    details: dict[str, Any] = {}
    if not shutil.which(UNSHARE_BIN):
        return {"backend": "unavailable", "isolated": False, "details": {"reason": "unshare not found"}}
    tmp = Path(tempfile.mkdtemp(prefix="aegis-sb-probe-"))
    try:
        (tmp / "marker.txt").write_text("probe", encoding="utf-8")
        code = (
            "import os;"
            "print('AEGIS_SANDBOX_OK' if (not os.path.exists('/workspace') and os.path.exists('/work/marker.txt')) else 'AEGIS_SANDBOX_LEAK')"
        )
        try:
            result = run_sandboxed(
                ["/usr/bin/python3", "-I", "-S", "-B", "-c", code],
                cwd=tmp,
                timeout_seconds=10,
                network="none",
            )
        except SandboxUnavailable as exc:
            return {"backend": "unavailable", "isolated": False, "details": {"reason": exc.message}}
        ok = "AEGIS_SANDBOX_OK" in result.stdout and result.exit_code == 0
        details = {"exit_code": result.exit_code, "duration_ms": result.duration_ms,
                   "stdout": result.stdout.strip()[:200], "stderr": result.stderr.strip()[:200]}
        if ok:
            return {"backend": "unshare", "isolated": True, "details": details}
        return {"backend": "unavailable", "isolated": False, "details": details}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------------------
# Optional Docker backend (not verified when docker is absent)
# ---------------------------------------------------------------------------


def build_docker_command(
    argv: list[str],
    *,
    image: str,
    cwd: str | Path,
    env: dict | None = None,
    network: str = "none",
    writable: bool = False,
    host_workdir: str | Path | None = None,
    timeout_seconds: int = 30,
    max_memory_mb: int = 256,
    max_pids: int = 64,
) -> list[str]:
    """Build a hardened ``docker run`` command.  Pure function; no execution.

    Docker cannot provide loopback-only networking for ``network="loopback"``
    (bridge networking would allow external egress), so that mode is rejected.
    ``writable=True`` requires ``host_workdir`` pointing at a disposable copy;
    the host ``cwd`` is never mounted read-write.
    """
    if not isinstance(image, str) or not image.strip():
        raise ValueError("image is required")
    if network == "loopback":
        raise SandboxUnavailable(
            "DOCKER_LOOPBACK_UNSUPPORTED",
            "Docker backend cannot enforce loopback-only networking",
        )
    if network != "none":
        raise ValueError("network must be 'none' or 'loopback'")
    if writable:
        if host_workdir is None:
            raise ValueError("writable Docker mode requires a copied host_workdir")
        workdir = Path(host_workdir).resolve()
        mode = "rw"
    else:
        workdir = Path(cwd).resolve()
        mode = "ro"
    cmd = [
        "docker", "run", "--rm",
        "--read-only",
        "--network", "none",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(int(max_pids)),
        "--memory", f"{int(max_memory_mb)}m",
        "--cpus", "1",
        "--user", "65534:65534",
        "-v", f"{workdir}:/work:{mode}",
        "-w", "/work",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
    ]
    for key, value in _base_env(env).items():
        cmd.extend(["-e", f"{key}={value}"])
    cmd.append(image)
    cmd.extend(argv)
    return cmd


def run_docker_sandboxed(
    argv: list[str],
    *,
    image: str,
    cwd: str | Path,
    env: dict | None = None,
    stdin: bytes | None = None,
    timeout_seconds: float = 30,
    network: str = "none",
    writable: bool = False,
    max_output_bytes: int = 65536,
    max_memory_mb: int = 256,
    max_pids: int = 64,
) -> SandboxResult:
    """Run in Docker if available.  Not verified in this environment."""
    if network == "loopback":
        raise SandboxUnavailable(
            "DOCKER_LOOPBACK_UNSUPPORTED",
            "Docker backend cannot enforce loopback-only networking",
        )
    if network != "none":
        raise ValueError("network must be 'none' or 'loopback'")
    if not shutil.which("docker"):
        raise SandboxUnavailable("DOCKER_UNAVAILABLE", "docker binary not found")
    work_copy: Path | None = None
    host_workdir: Path | None = None
    if writable:
        # The host cwd is never mounted read-write: copy it to a disposable
        # directory (skipping symlinks) and mount that copy instead.
        work_copy = Path(tempfile.mkdtemp(prefix="aegis-docker-work-"))
        host_workdir = work_copy / "work"
        src = Path(cwd).resolve()

        def _skip_symlinks(directory: str, names: list[str]) -> list[str]:
            return [name for name in names if (Path(directory) / name).is_symlink()]

        shutil.copytree(src, host_workdir, symlinks=False, ignore=_skip_symlinks)
        # The container runs as uid 65534; make the disposable copy writable.
        for root, dirs, files in os.walk(host_workdir):
            try:
                os.chmod(root, 0o777)
            except OSError:
                pass
            for name in files:
                try:
                    os.chmod(os.path.join(root, name), 0o666)
                except OSError:
                    pass
    try:
        cmd = build_docker_command(
            list(argv),
            image=image,
            cwd=cwd,
            env=env,
            network=network,
            writable=writable,
            host_workdir=host_workdir,
            timeout_seconds=int(timeout_seconds),
            max_memory_mb=max_memory_mb,
            max_pids=max_pids,
        )
        started = time.monotonic()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        out, err, truncated, timed_out = _read_capped(proc, timeout_seconds, max_output_bytes)
        return SandboxResult(
            exit_code=int(proc.returncode if proc.returncode is not None else -1),
            stdout=out,
            stderr=err,
            timed_out=timed_out,
            duration_ms=int((time.monotonic() - started) * 1000),
            backend="docker",
            network=network,
            truncated=truncated,
            cleanup="destroyed",
        )
    finally:
        if work_copy is not None:
            shutil.rmtree(work_copy, ignore_errors=True)


__all__ = [
    "SandboxError",
    "SandboxResult",
    "SandboxUnavailable",
    "build_docker_command",
    "probe_sandbox",
    "run_docker_sandboxed",
    "run_sandboxed",
]
