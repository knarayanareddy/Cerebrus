"""OS-level sandbox for AEGIS v1.0 execution tools.

Uses Linux user, mount, PID, network, IPC and UTS namespaces through
``unshare`` plus resource limits.  The target runs in a fresh root filesystem
built from read-only system runtime directories and a copy of the supplied
working directory, so host keys, project trees and other tenants are not
visible.  If namespaces are unavailable the sandbox fails closed unless the
caller explicitly opts into the non-isolated ``rlimit-only`` fallback.

An optional Docker runner adapter is provided but is not required and is not
verified when the ``docker`` binary is absent.

Optional hardening (opt-in, fail closed when requested but unavailable):

- ``seccomp=True`` installs a small syscall filter (``SECCOMP_PROFILE``) inside
  the namespace helper via ``prctl`` before ``exec``.  Blocked syscalls include
  mount and the new mount API (open_tree/move_mount/fsopen/fsconfig/fsmount/
  fspick), unshare/setns, module loading, ptrace, bpf, keyring, io_uring,
  userfaultfd, perf events and clock/hostname changes.  ``clone3`` returns
  ``ENOSYS`` so libc falls back to ``clone``; ``clone`` with any namespace-
  creating flag (NEWNS/NEWCGROUP/NEWUTS/NEWIPC/NEWUSER/NEWPID/NEWNET) is
  denied.  If the host or architecture cannot apply the filter the run fails
  with ``SECCOMP_UNAVAILABLE``; ``allow_insecure`` never bypasses a requested
  filter.  Local Linux real-unshare adversarial tests exercise blocked
  syscalls, secret/escape reads, DNS/network denial, fork/memory/disk
  exhaustion, crash/timeout cleanup and the preflight; rootless container
  seccomp behavior is exercised by the CI real Podman/gVisor tests.
- ``run_rootless_sandboxed`` / ``build_rootless_command`` run in rootless
  podman, optionally under the gVisor ``runsc`` runtime.  Missing podman or
  runsc, or a loopback-network request, fails closed.  Production selects the
  backend with ``AEGIS_SANDBOX_BACKEND`` and ``AEGIS_SANDBOX_IMAGE``; startup
  preflight probes the selected backend.  Local Linux real-unshare adversarial
  tests run here; rootless Podman/gVisor container execution was run in CI and
  is not run in this VM because podman/runsc are absent.
"""
from __future__ import annotations

import json
import os
import platform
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
SECCOMP_PROFILE = "aegis-seccomp-v1"
_CONTAINER_BLOCKED_SYSCALLS = (
    "acct", "add_key", "bpf", "chroot", "clock_adjtime", "clock_settime",
    "delete_module", "finit_module", "fsconfig", "fsmount", "fsopen",
    "fspick", "init_module", "io_uring_enter", "io_uring_register",
    "io_uring_setup", "kcmp", "kexec_file_load", "kexec_load", "keyctl",
    "mount", "mount_setattr", "move_mount", "open_by_handle_at", "open_tree",
    "perf_event_open", "pivot_root", "process_vm_readv", "process_vm_writev",
    "ptrace", "quotactl", "reboot", "request_key", "setdomainname",
    "sethostname", "setns", "swapoff", "swapon", "umount2", "unshare",
    "userfaultfd",
)
_CLONE_NAMESPACE_FLAGS = (
    0x00020000,  # CLONE_NEWNS
    0x02000000,  # CLONE_NEWCGROUP
    0x04000000,  # CLONE_NEWUTS
    0x08000000,  # CLONE_NEWIPC
    0x10000000,  # CLONE_NEWUSER
    0x20000000,  # CLONE_NEWPID
    0x40000000,  # CLONE_NEWNET
)


def _container_seccomp_profile() -> dict[str, Any]:
    """Return an OCI seccomp profile for rootless container backends.

    Runtime-default seccomp (for example Podman's) still allowed ``unshare``
    and ``ptrace`` in real CI.  This explicit profile denies escape-relevant
    syscalls with EPERM, returns ENOSYS for ``clone3`` so libc can fall back
    to ``clone``, and denies ``clone`` with namespace-creating flags.
    """
    rules: list[dict[str, Any]] = [
        {
            "names": list(_CONTAINER_BLOCKED_SYSCALLS),
            "action": "SCMP_ACT_ERRNO",
            "errnoRet": 1,
        },
        {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38},
    ]
    for flag in _CLONE_NAMESPACE_FLAGS:
        rules.append(
            {
                "names": ["clone"],
                "action": "SCMP_ACT_ERRNO",
                "errnoRet": 1,
                "args": [
                    {
                        "index": 0,
                        "value": flag,
                        "valueTwo": flag,
                        "op": "SCMP_CMP_MASKED_EQ",
                    }
                ],
            }
        )
    return {
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
        "syscalls": rules,
    }
# Trusted local deployment mode.  ``AEGIS_SANDBOX_MODE=production`` (set by the
# worker image and Kubernetes manifests) forces the namespace sandbox plus the
# built-in seccomp profile and forbids the insecure rlimit-only fallback.
# Development mode (the default when unset) keeps the historical defaults so
# direct callers can request ``seccomp=True`` or the explicit ``allow_insecure``
# fallback.  Neither value is read from job payloads, tool parameters or model
# output.
SANDBOX_MODE_ENV = "AEGIS_SANDBOX_MODE"
SANDBOX_MODES = ("production", "development")
# Trusted local backend selection.  ``unshare`` uses the in-process namespace
# helper plus the built-in seccomp profile.  The rootless backends run the R0/R1
# child inside a rootless Podman container; ``rootless-gvisor`` adds runsc.
SANDBOX_BACKEND_ENV = "AEGIS_SANDBOX_BACKEND"
SANDBOX_BACKENDS = ("unshare", "rootless-podman", "rootless-gvisor")
SANDBOX_IMAGE_ENV = "AEGIS_SANDBOX_IMAGE"
# Optional trusted interpreter path/name executed inside the sandbox rootfs or
# container image.  Defaults to "python3" so host-specific paths such as a
# GitHub Actions toolcache or a virtualenv are never used after pivot/container
# entry.
SANDBOX_PYTHON_ENV = "AEGIS_SANDBOX_PYTHON"
CONTAINER_PATH = "/usr/local/bin:/usr/local/sbin:/usr/bin:/bin"


def sandbox_python() -> str:
    value = os.environ.get(SANDBOX_PYTHON_ENV, "").strip()
    return value or "python3"


def _container_env(env: dict | None) -> dict[str, str]:
    clean = _base_env(env)
    clean["PATH"] = CONTAINER_PATH
    return clean


def sandbox_mode() -> str:
    """Return the trusted local sandbox mode; unknown values fail closed."""
    value = os.environ.get(SANDBOX_MODE_ENV, "").strip().lower()
    if not value:
        return "development"
    if value not in SANDBOX_MODES:
        raise SandboxUnavailable("SANDBOX_MODE_INVALID", value)
    return value


def sandbox_backend() -> str:
    """Return the trusted local sandbox backend; unknown values fail closed."""
    value = os.environ.get(SANDBOX_BACKEND_ENV, "").strip().lower()
    if not value:
        return "unshare"
    if value not in SANDBOX_BACKENDS:
        raise SandboxUnavailable("SANDBOX_BACKEND_INVALID", value)
    return value


def sandbox_image() -> str:
    """Return the trusted container image for rootless backends, or empty."""
    return os.environ.get(SANDBOX_IMAGE_ENV, "").strip()


def _require_container_prerequisites(backend: str) -> str:
    """Fail closed unless the selected rootless container runtime is usable."""
    if backend not in ("rootless-podman", "rootless-gvisor"):
        raise SandboxUnavailable("SANDBOX_BACKEND_INVALID", backend)
    image = sandbox_image()
    if not image:
        raise SandboxUnavailable(
            "SANDBOX_IMAGE_REQUIRED",
            "rootless container sandbox requires AEGIS_SANDBOX_IMAGE",
        )
    if backend == "rootless-gvisor" and not shutil.which("runsc"):
        raise SandboxUnavailable("GVISOR_UNAVAILABLE", "runsc binary not found")
    if not shutil.which("podman"):
        raise SandboxUnavailable(
            "CONTAINER_RUNTIME_UNAVAILABLE",
            "rootless container backend requires podman; refusing to substitute rootful docker",
        )
    return image


def isolation_policy() -> dict:
    """Report the effective sandbox policy (no secrets)."""
    try:
        mode = sandbox_mode()
        backend = sandbox_backend()
    except SandboxUnavailable:
        return {
            "mode": "invalid",
            "backend": "invalid",
            "seccomp_required": True,
            "insecure_fallback_allowed": False,
        }
    production = mode == "production"
    return {
        "mode": mode,
        "backend": backend,
        "image_configured": bool(sandbox_image()),
        "seccomp_required": production,
        "insecure_fallback_allowed": not production,
    }


_ISOLATION_PROBE_CODE = (
    "import ctypes, os\n"
    "marker = os.path.exists('/work/marker.txt')\n"
    "status = open('/proc/self/status', encoding='ascii', errors='replace').read()\n"
    "seccomp = next((int(line.split()[1]) for line in status.splitlines() if line.startswith('Seccomp:')), -1)\n"
    "libc = ctypes.CDLL(None, use_errno=True)\n"
    "libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]\n"
    "rc = libc.mount(None, b'/tmp', b'tmpfs', 0, None)\n"
    "errno = ctypes.get_errno()\n"
    "denied = rc == -1 and errno in (1, 13, 30, 38)\n"
    "print('AEGIS_SANDBOX_OK' if marker and denied and seccomp == 2 else f'AEGIS_SANDBOX_WEAK:{marker}:{rc}:{errno}:seccomp={seccomp}')\n"
)


def probe_sandbox_isolation() -> tuple[bool, str]:
    """Actually execute a tiny isolated child to prove isolation and seccomp.

    Returns ``(ok, detail)``.  The child must see its copied marker inside
    ``/work``, must get EPERM/EACCES/ENOSYS when it attempts a seccomp-blocked
    ``mount`` call, and must report ``Seccomp: 2`` (filter mode active) from
    ``/proc/self/status``.  Any missing runtime capability returns False; it
    never allows a silent fallback.  The target uses ``python3`` from the
    sandbox rootfs/image, never a host-only interpreter path.
    """
    tmp = Path(tempfile.mkdtemp(prefix="aegis-sb-preflight-"))
    try:
        (tmp / "marker.txt").write_text("probe", encoding="utf-8")
        code = _ISOLATION_PROBE_CODE
        try:
            result = run_sandboxed(
                [sandbox_python(), "-I", "-S", "-B", "-c", code],
                cwd=tmp,
                timeout_seconds=10,
                network="none",
                writable=False,
                seccomp=True,
                allow_insecure=False,
            )
        except SandboxUnavailable as exc:
            return False, f"{exc.code}: {exc.message}"
        ok = result.exit_code == 0 and "AEGIS_SANDBOX_OK" in result.stdout and not result.timed_out
        detail = result.stdout.strip() or result.stderr.strip()[-200:]
        return ok, detail
    except Exception as exc:  # fail closed on any probe error
        return False, f"{type(exc).__name__}: {str(exc)[:200]}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def ensure_sandbox_ready() -> None:
    """Fail closed at process startup when production sandboxing is unavailable.

    Development mode is a no-op.  In production mode the process must be on
    Linux with ``unshare`` available, a usable built-in seccomp-bpf profile and
    a passing isolated self-test; otherwise startup raises ``SandboxUnavailable``
    before any R2/R3 work can run with a weaker fallback.  This is trusted local
    configuration (``AEGIS_SANDBOX_MODE``), never selected by job payloads or
    model output.
    """
    mode = sandbox_mode()
    if mode != "production":
        return
    if platform.system() != "Linux":
        raise SandboxUnavailable(
            "SANDBOX_PLATFORM_UNSUPPORTED",
            "production sandbox requires Linux",
        )
    backend = sandbox_backend()
    if backend == "unshare":
        if not shutil.which(UNSHARE_BIN):
            raise SandboxUnavailable(
                "SANDBOX_UNAVAILABLE",
                "unshare binary not found",
            )
        if not seccomp_available():
            raise SandboxUnavailable(
                "SECCOMP_UNAVAILABLE",
                "seccomp-bpf profile is not available for this host or architecture",
            )
    else:
        _require_container_prerequisites(backend)
        if not seccomp_available():
            raise SandboxUnavailable(
                "SECCOMP_UNAVAILABLE",
                "seccomp-bpf is not available for this host or architecture",
            )
    ok, detail = probe_sandbox_isolation()
    if not ok:
        raise SandboxUnavailable(
            "SANDBOX_SELFTEST_FAILED",
            f"isolated sandbox self-test failed: {detail}",
        )
# Blocked syscall numbers per architecture for the built-in profile.  The list
# mirrors the privileged/escape-relevant syscalls used by the threat model.
_SECCOMP_BLOCKED: dict[str, tuple[int, ...]] = {
    "x86_64": (
        101,  # ptrace
        165, 166,  # mount, umount2
        169, 170, 171,  # reboot, sethostname, setdomainname
        175, 176,  # init_module, delete_module
        227, 305,  # clock_settime, clock_adjtime
        246, 320,  # kexec_load, kexec_file_load
        248, 249, 250,  # add_key, request_key, keyctl
        272, 308, 442,  # unshare, setns, mount_setattr
        298,  # perf_event_open
        304,  # open_by_handle_at
        310, 311, 312, 313,  # process_vm_readv/writev, kcmp, finit_module
        321, 323,  # bpf, userfaultfd
        425, 426, 427,  # io_uring_setup/enter/register
        428, 429, 430, 431, 432, 433,  # open_tree, move_mount, fsopen, fsconfig, fsmount, fspick
    ),
    "aarch64": (
        39, 40, 449,  # umount2, mount, mount_setattr
        97, 268,  # unshare, setns
        104, 105, 106, 273, 294,  # kexec_load, init/delete/finit_module, kexec_file_load
        112, 266,  # clock_settime, clock_adjtime
        117, 142,  # ptrace, reboot
        161, 162,  # sethostname, setdomainname
        217, 218, 219,  # add_key, request_key, keyctl
        241, 265,  # perf_event_open, open_by_handle_at
        270, 271, 280, 282,  # process_vm_*, bpf, userfaultfd
        425, 426, 427,  # io_uring_*
        428, 429, 430, 431, 432, 433,  # open_tree, move_mount, fsopen, fsconfig, fsmount, fspick
    ),
}
# clone(2) syscall number per architecture; namespace-creating clone flags are
# denied by inspecting seccomp_data.args[0].  clone3 returns ENOSYS so libc
# falls back to clone, where the flag check applies.
SECCOMP_CLONE_SYSCALLS: dict[str, int] = {"x86_64": 56, "aarch64": 220}
SECCOMP_CLONE3_SYSCALL = 435
SECCOMP_NAMESPACE_CLONE_FLAGS = (
    0x00020000  # CLONE_NEWNS
    | 0x02000000  # CLONE_NEWCGROUP
    | 0x04000000  # CLONE_NEWUTS
    | 0x08000000  # CLONE_NEWIPC
    | 0x10000000  # CLONE_NEWUSER
    | 0x20000000  # CLONE_NEWPID
    | 0x40000000  # CLONE_NEWNET
)


def seccomp_available() -> bool:
    """True when the built-in seccomp-bpf profile can be applied on this host."""
    if platform.system() != "Linux" or platform.machine() not in _SECCOMP_BLOCKED:
        return False
    try:
        with open("/proc/sys/kernel/seccomp/actions_avail", "r", encoding="ascii") as handle:
            actions = handle.read().split()
        if actions and "errno" not in actions:
            return False
    except OSError:
        # Older kernels without the proc entry: let the helper fail closed if
        # prctl(SECCOMP) is rejected.
        pass
    return True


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
    seccomp: str = "disabled"
    isolation_mode: str = "development"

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
            "seccomp": self.seccomp,
            "isolation_mode": self.isolation_mode,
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
    *,
    include_nproc: bool = True,
):
    def _apply() -> None:
        limits = [
            (resource.RLIMIT_CPU, (int(max_cpu_seconds), int(max_cpu_seconds))),
            (resource.RLIMIT_AS, (int(max_memory_mb) * 1024 * 1024, int(max_memory_mb) * 1024 * 1024)),
            (resource.RLIMIT_FSIZE, (64 * 1024 * 1024, 64 * 1024 * 1024)),
            (resource.RLIMIT_NOFILE, (128, 128)),
        ]
        if include_nproc:
            # RLIMIT_NPROC counts every process of the host user.  The unshare
            # launcher must not inherit a low limit or it cannot fork the
            # namespace child on a busy host; the helper applies it inside the
            # user namespace instead.
            limits.append((resource.RLIMIT_NPROC, (int(max_pids), int(max_pids))))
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
import platform
import resource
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
BPF_LD = 0x00
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_K = 0x00
BPF_RET = 0x06
BPF_ALU = 0x04
BPF_AND = 0x50
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_CLONE3_SYSCALL = 435
SECCOMP_CLONE_SYSCALLS = {"x86_64": 56, "aarch64": 220}
SECCOMP_NAMESPACE_CLONE_FLAGS = (
    0x00020000 | 0x02000000 | 0x04000000 | 0x08000000 | 0x10000000 | 0x20000000 | 0x40000000
)
SECCOMP_ARCH = {
    "x86_64": (0xC000003E, (101, 165, 166, 169, 170, 171, 175, 176, 227, 246, 248, 249, 250, 272, 298, 304, 305, 308, 310, 311, 312, 313, 320, 321, 323, 425, 426, 427, 428, 429, 430, 431, 432, 433, 442)),
    "aarch64": (0xC00000B7, (39, 40, 97, 104, 105, 106, 112, 117, 142, 161, 162, 217, 218, 219, 241, 265, 266, 268, 270, 271, 273, 280, 282, 294, 425, 426, 427, 428, 429, 430, 431, 432, 433, 449)),
}


def fail(message):
    sys.stderr.write(SETUP_MARKER + str(message) + "\n")
    sys.stderr.flush()
    os._exit(97)


def install_seccomp():
    machine = platform.machine()
    if machine not in SECCOMP_ARCH:
        raise RuntimeError("unsupported architecture " + machine)
    audit_arch, blocked = SECCOMP_ARCH[machine]

    class SockFilter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte), ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.POINTER(SockFilter))]

    insns = []

    def emit(code, jt, jf, k):
        insns.append(SockFilter(code, jt, jf, k))

    # seccomp_data: nr at offset 0, arch at offset 4 (little-endian).
    emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4)
    emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, audit_arch)
    emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | 1)
    emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0)
    # clone3: return ENOSYS so libc falls back to clone, where flags are checked.
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, SECCOMP_CLONE3_SYSCALL)
    emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | 38)
    # clone: deny namespace-creating flags in args[0] (low 32 bits at offset 16).
    emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, SECCOMP_CLONE_SYSCALLS[machine])
    emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16)
    emit(BPF_ALU | BPF_AND | BPF_K, 0, 0, SECCOMP_NAMESPACE_CLONE_FLAGS)
    emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0)
    emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | 1)
    for nr in blocked:
        emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr)
        emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | 1)
    emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW)
    program = (SockFilter * len(insns))(*insns)
    fprog = SockFprog(len(insns), program)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(38, 1, None, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise RuntimeError("no_new_privs errno=" + str(ctypes.get_errno()))
    if libc.prctl(22, 2, ctypes.cast(ctypes.byref(fprog), ctypes.c_void_p), 0, 0) != 0:  # PR_SET_SECCOMP, FILTER
        raise RuntimeError("filter errno=" + str(ctypes.get_errno()))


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
        max_pids = int(cfg.get("max_pids") or 0)
        if max_pids > 0:
            try:
                _soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
                value = max_pids if hard == resource.RLIM_INFINITY else min(max_pids, hard)
                resource.setrlimit(resource.RLIMIT_NPROC, (value, value))
            except (OSError, ValueError) as exc:
                fail("rlimit nproc: " + str(exc)[:100])
        if cfg.get("seccomp"):
            try:
                install_seccomp()
            except Exception as exc:
                fail("seccomp: " + str(exc)[:200])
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
    seccomp: bool = False,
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
            "max_pids": int(max_pids),
            "seccomp": SECCOMP_PROFILE if seccomp else "",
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
            preexec_fn=_preexec_limits(
                max_memory_mb, max_cpu_seconds, max_pids, max_output_bytes, include_nproc=False
            ),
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
        # A child that exits nonzero with no output is a child crash, not a
        # failure to start unshare; only an explicit unshare error line or
        # helper setup marker means the sandbox itself could not start.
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
            seccomp=SECCOMP_PROFILE if seccomp else "disabled",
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
    seccomp: bool | None = None,
) -> SandboxResult:
    """Run ``argv`` inside a Linux namespace sandbox.

    Fails closed with ``SandboxUnavailable`` when the unshare backend cannot
    start, unless ``allow_insecure`` is True (then a plain subprocess with
    rlimits runs and the result is labelled ``backend="rlimit-only"``).
    ``seccomp=True`` requests the built-in filter: it fails closed when
    unavailable and ``allow_insecure`` never bypasses a requested filter.

    ``seccomp=None`` (the default) resolves from trusted local mode
    (``AEGIS_SANDBOX_MODE``): production forces the seccomp profile and forbids
    ``allow_insecure``; development keeps the filter off unless requested.
    """
    mode = sandbox_mode()
    production = mode == "production"
    backend = sandbox_backend()
    if production:
        if allow_insecure:
            raise SandboxUnavailable(
                "SANDBOX_INSECURE_FORBIDDEN",
                "production mode forbids the rlimit-only fallback",
            )
        seccomp_requested = True
    else:
        seccomp_requested = bool(seccomp)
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
    if backend != "unshare":
        # Rootless Podman/gVisor runs the child in a container instead of the
        # host namespace helper.  The image and runtime are trusted local
        # configuration, and missing prerequisites fail closed.
        if production and not seccomp_available():
            raise SandboxUnavailable(
                "SECCOMP_UNAVAILABLE",
                "seccomp-bpf is not available for this host or architecture",
            )
        image = _require_container_prerequisites(backend)
        result = run_rootless_sandboxed(
            argv_list,
            image=image,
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
            gvisor=(backend == "rootless-gvisor"),
        )
        result.isolation_mode = mode
        return result
    if seccomp_requested and not seccomp_available():
        raise SandboxUnavailable(
            "SECCOMP_UNAVAILABLE",
            "seccomp-bpf profile is not available for this host or architecture",
        )
    try:
        result = _run_unshare_sandbox(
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
            seccomp=bool(seccomp_requested),
        )
        result.isolation_mode = mode
        return result
    except SandboxError:
        raise
    except SandboxUnavailable:
        if production or not allow_insecure or seccomp_requested:
            raise
        result = _run_insecure_fallback(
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
        result.isolation_mode = mode
        return result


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
                [sandbox_python(), "-I", "-S", "-B", "-c", code],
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


def _prepare_container_work_copy(cwd: str | Path) -> tuple[Path, Path]:
    """Copy a source tree to a disposable directory for container backends.

    Both read-only and writable container runs use a disposable copy so a
    private 0700 host workdir owned by the runner is readable by container uid
    65534.  Symlinks are skipped (never copied), the original tree is never
    mounted, and the unshare copy limits (2000 files / 32 MB) are enforced.
    Returns ``(work_copy, host_workdir)``.
    """
    work_copy = Path(tempfile.mkdtemp(prefix="aegis-container-work-"))
    host_workdir = work_copy / "work"
    src = Path(cwd).resolve()

    def _skip_symlinks(directory: str, names: list[str]) -> list[str]:
        skipped = []
        for name in names:
            path = Path(directory) / name
            if path.is_symlink() or (path.is_dir() and name in EXCLUDED_COPY_DIRS):
                skipped.append(name)
        return skipped

    files = 0
    total = 0
    bounded = False
    for base, dirs, names in os.walk(src, followlinks=False):
        dirs[:] = [
            d for d in dirs
            if d not in EXCLUDED_COPY_DIRS and not (Path(base) / d).is_symlink()
        ]
        for name in names:
            path = Path(base) / name
            if path.is_symlink() or not path.is_file():
                continue
            files += 1
            try:
                total += path.stat().st_size
            except OSError:
                continue
            if files > MAX_SOURCE_FILES or total > MAX_SOURCE_BYTES:
                bounded = True
                break
        if bounded:
            break
    if bounded:
        shutil.rmtree(work_copy, ignore_errors=True)
        raise SandboxError(
            "SANDBOX_SOURCE_TOO_LARGE",
            "source tree exceeds sandbox copy limit (2000 files / 32 MB)",
        )
    try:
        shutil.copytree(src, host_workdir, symlinks=False, ignore=_skip_symlinks)
    except Exception:
        shutil.rmtree(work_copy, ignore_errors=True)
        raise
    # The container runs as uid 65534 and may be mapped to a different subuid
    # than the host runner; make the disposable copy readable and writable.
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
    return work_copy, host_workdir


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
    for key, value in _container_env(env).items():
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
        work_copy, host_workdir = _prepare_container_work_copy(cwd)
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


# ---------------------------------------------------------------------------
# Optional rootless container / gVisor backend (real checks run in CI; no
# podman/runsc in this local VM)
# ---------------------------------------------------------------------------


def _cleanup_rootless_container(podman: str, name: str) -> str:
    """Force-remove a named container and report the real cleanup result."""
    try:
        proc = subprocess.run(
            [podman, "rm", "-f", "--ignore", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "cleanup_failed"
    return "destroyed" if proc.returncode == 0 else "cleanup_failed"


def build_rootless_command(
    argv: list[str],
    *,
    image: str,
    cwd: str | Path,
    env: dict | None = None,
    network: str = "none",
    writable: bool = False,
    host_workdir: str | Path | None = None,
    gvisor: bool = False,
    max_memory_mb: int = 256,
    max_cpu_seconds: int = 30,
    max_pids: int = 64,
    container_name: str | None = None,
    seccomp_profile: str | Path | None = None,
    gvisor_runtime: str | None = None,
) -> list[str]:
    """Build a rootless ``podman run`` command, optionally under gVisor.

    Rootless mode requires ``podman`` (the daemonless rootless engine).  The
    rootful ``docker`` backend is never silently substituted.  Loopback-only
    networking cannot be enforced by a plain container network namespace, so
    ``network="loopback"`` is rejected.  A disposable ``host_workdir`` copy is
    required for both read-only and writable runs so container uid 65534 can
    read a private 0700 host workdir.  ``gvisor=True`` adds ``--runtime runsc``;
    the binary must be installed for execution.
    """
    if not isinstance(image, str) or not image.strip():
        raise ValueError("image is required")
    if network == "loopback":
        raise SandboxUnavailable(
            "CONTAINER_LOOPBACK_UNSUPPORTED",
            "rootless container backend cannot enforce loopback-only networking",
        )
    if network != "none":
        raise ValueError("network must be 'none' or 'loopback'")
    if host_workdir is None:
        raise ValueError("rootless container mode requires a copied host_workdir")
    if seccomp_profile is None or not Path(seccomp_profile).is_file():
        raise ValueError("rootless container mode requires an existing seccomp_profile")
    profile_path = str(Path(seccomp_profile).resolve())
    workdir = Path(host_workdir).resolve()
    mode = "rw" if writable else "ro"
    cmd = ["podman"]
    if gvisor:
        # --runtime-flag is a global Podman option and must precede ``run``.
        cmd.extend(["--runtime-flag", "ignore-cgroups"])
    cmd.extend([
        "run", "--rm",
        "--read-only",
        "--network", "none",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--security-opt", f"seccomp={profile_path}",
        "--pids-limit", str(int(max_pids)),
        "--memory", f"{int(max_memory_mb)}m",
        "--cpus", "1",
        "--ulimit", f"cpu={int(max_cpu_seconds)}:{int(max_cpu_seconds)}",
        # gVisor with --ignore-cgroups drops cgroup limits; memory limits are
        # also set inside the container by _gvisor_rlimit_argv.
        "--ulimit", f"nproc={int(max_pids)}:{int(max_pids)}",
        "--ulimit", f"fsize={16 * 1024 * 1024}:{16 * 1024 * 1024}",
        "--user", "65534:65534",
    ])
    if container_name:
        cmd.extend(["--name", container_name])
    if gvisor:
        runtime = str(gvisor_runtime or "runsc")
        cmd.extend(["--runtime", runtime])
    cmd.extend([
        "-v", f"{workdir}:/work:{mode}",
        "-w", "/work",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
    ])
    for key, value in _container_env(env).items():
        cmd.extend(["-e", f"{key}={value}"])
    cmd.append(image)
    cmd.extend(argv)
    return cmd


# gVisor with --ignore-cgroups cannot use host cgroup limits.  Bound the
# guest by capping the number of guest processes and splitting max_memory_mb
# across them: each process gets RLIMIT_AS = max_memory_mb // effective_pids,
# so the sum of guest address-space limits is <= max_memory_mb.  Each process
# keeps max_cpu_seconds CPU seconds, so aggregate guest CPU is <= effective_pids
# * max_cpu_seconds and the external wall-clock timeout still kills the run.
# The gVisor Sentry host overhead is outside these guest rlimits.
GVISOR_MAX_GUEST_PROCESSES = 4
GVISOR_MIN_GUEST_MEMORY_MB = 48


def _gvisor_rlimit_argv(
    argv: list[str],
    *,
    max_memory_mb: int,
    max_cpu_seconds: int,
    max_pids: int,
) -> list[str]:
    """Wrap a gVisor command to apply bounded guest rlimits before exec.

    Podman does not accept ``--ulimit as=...`` and gVisor with
    ``--ignore-cgroups`` drops the cgroup memory.  Set RLIMIT_AS (plus CPU,
    bounded process count and file size) inside the sandbox, then exec the
    original command unchanged.  The per-process RLIMIT_AS is ``max_memory_mb``
    divided by the effective guest process count, so total guest address-space
    limits do not exceed ``max_memory_mb``.
    """
    requested_memory = max(1, int(max_memory_mb))
    memory_slots = max(1, requested_memory // GVISOR_MIN_GUEST_MEMORY_MB)
    effective_pids = max(
        1,
        min(max(1, int(max_pids)), GVISOR_MAX_GUEST_PROCESSES, memory_slots),
    )
    memory_bytes = max(1, requested_memory // effective_pids) * 1024 * 1024
    file_bytes = 16 * 1024 * 1024
    code = (
        "import os, resource, sys\n"
        f"resource.setrlimit(resource.RLIMIT_AS, ({memory_bytes}, {memory_bytes}))\n"
        f"resource.setrlimit(resource.RLIMIT_CPU, ({int(max_cpu_seconds)}, {int(max_cpu_seconds)}))\n"
        f"resource.setrlimit(resource.RLIMIT_NPROC, ({effective_pids}, {effective_pids}))\n"
        f"resource.setrlimit(resource.RLIMIT_FSIZE, ({file_bytes}, {file_bytes}))\n"
        "os.execvp(sys.argv[1], sys.argv[1:])\n"
    )
    return [sandbox_python(), "-I", "-S", "-B", "-c", code, *argv]


def run_rootless_sandboxed(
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
    max_cpu_seconds: int = 30,
    max_pids: int = 64,
    gvisor: bool = False,
) -> SandboxResult:
    """Run in rootless podman (optionally gVisor).  Fail closed when absent.

    Every run uses a disposable work copy readable by container uid 65534 and a
    unique container name.  Timeout, crash and normal exits all force-remove
    the container and report the actual cleanup result.
    """
    if not isinstance(argv, (list, tuple)) or not argv or not all(isinstance(a, str) and a for a in argv):
        raise ValueError("argv must be a non-empty list of strings")
    if network == "loopback":
        raise SandboxUnavailable(
            "CONTAINER_LOOPBACK_UNSUPPORTED",
            "rootless container backend cannot enforce loopback-only networking",
        )
    if network != "none":
        raise ValueError("network must be 'none' or 'loopback'")
    runsc_path = shutil.which("runsc") if gvisor else None
    if gvisor and not runsc_path:
        raise SandboxUnavailable("GVISOR_UNAVAILABLE", "runsc binary not found")
    podman = shutil.which("podman")
    if not podman:
        raise SandboxUnavailable(
            "CONTAINER_RUNTIME_UNAVAILABLE",
            "rootless container backend requires podman; refusing to substitute rootful docker",
        )
    container_name = "aegis-sb-" + os.urandom(6).hex()
    work_copy: Path | None = None
    profile_dir: Path | None = None
    result: SandboxResult | None = None
    cleanup_state = "cleanup_failed"
    attempted_run = False
    try:
        work_copy, host_workdir = _prepare_container_work_copy(cwd)
        profile_dir = Path(tempfile.mkdtemp(prefix="aegis-seccomp-"))
        profile_path = profile_dir / "seccomp.json"
        profile_path.write_text(json.dumps(_container_seccomp_profile()), encoding="utf-8")
        os.chmod(profile_path, 0o600)
        command_argv = list(argv)
        if gvisor:
            command_argv = _gvisor_rlimit_argv(
                command_argv,
                max_memory_mb=int(max_memory_mb),
                max_cpu_seconds=int(max_cpu_seconds),
                max_pids=int(max_pids),
            )
        cmd = build_rootless_command(
            command_argv,
            image=image,
            cwd=cwd,
            env=env,
            network=network,
            writable=writable,
            host_workdir=host_workdir,
            gvisor=gvisor,
            max_memory_mb=max_memory_mb,
            max_cpu_seconds=max_cpu_seconds,
            max_pids=max_pids,
            container_name=container_name,
            seccomp_profile=profile_path,
            gvisor_runtime=runsc_path,
        )
        started = time.monotonic()
        attempted_run = True
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        out, err, truncated, timed_out = _read_capped(proc, timeout_seconds, max_output_bytes)
        result = SandboxResult(
            exit_code=int(proc.returncode if proc.returncode is not None else -1),
            stdout=out,
            stderr=err,
            timed_out=timed_out,
            duration_ms=int((time.monotonic() - started) * 1000),
            backend="rootless-gvisor" if gvisor else "rootless-podman",
            network=network,
            truncated=truncated,
            cleanup="cleanup_failed",
            seccomp=SECCOMP_PROFILE,
        )
    finally:
        if attempted_run:
            cleanup_state = _cleanup_rootless_container(podman, container_name)
        if work_copy is not None:
            shutil.rmtree(work_copy, ignore_errors=True)
        if profile_dir is not None:
            shutil.rmtree(profile_dir, ignore_errors=True)
    if result is not None:
        result.cleanup = cleanup_state
    return result


__all__ = [
    "CONTAINER_PATH",
    "SANDBOX_BACKEND_ENV",
    "SANDBOX_BACKENDS",
    "SANDBOX_IMAGE_ENV",
    "SANDBOX_MODE_ENV",
    "SANDBOX_MODES",
    "SANDBOX_PYTHON_ENV",
    "SECCOMP_PROFILE",
    "SandboxError",
    "SandboxResult",
    "SandboxUnavailable",
    "build_docker_command",
    "build_rootless_command",
    "ensure_sandbox_ready",
    "isolation_policy",
    "probe_sandbox",
    "run_docker_sandboxed",
    "run_rootless_sandboxed",
    "run_sandboxed",
    "sandbox_backend",
    "sandbox_image",
    "sandbox_mode",
    "sandbox_python",
    "seccomp_available",
]
