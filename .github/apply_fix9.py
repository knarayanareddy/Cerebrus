from pathlib import Path


def main() -> None:
    sandbox = Path("aegis/sandbox.py")
    text = sandbox.read_text(encoding="utf-8")
    old = (
        '        "--ulimit", f"cpu={int(max_cpu_seconds)}:{int(max_cpu_seconds)}",\n'
        '        # gVisor with --ignore-cgroups drops cgroup limits; enforce memory,\n'
        '        # process count and file size as guest rlimits as well.\n'
        '        "--ulimit", f"as={int(max_memory_mb) * 1024 * 1024}:{int(max_memory_mb) * 1024 * 1024}",\n'
        '        "--ulimit", f"nproc={int(max_pids)}:{int(max_pids)}",\n'
    )
    new = (
        '        "--ulimit", f"cpu={int(max_cpu_seconds)}:{int(max_cpu_seconds)}",\n'
        '        # gVisor with --ignore-cgroups drops cgroup limits; memory limits are\n'
        '        # also set inside the container by _gvisor_rlimit_argv.\n'
        '        "--ulimit", f"nproc={int(max_pids)}:{int(max_pids)}",\n'
    )
    assert text.count(old) == 1
    text = text.replace(old, new)

    wrapper = '''def _gvisor_rlimit_argv(
    argv: list[str],
    *,
    max_memory_mb: int,
    max_cpu_seconds: int,
    max_pids: int,
) -> list[str]:
    """Wrap a gVisor command to apply guest rlimits before exec.

    Podman does not accept ``--ulimit as=...`` and gVisor with
    ``--ignore-cgroups`` drops the cgroup memory limit.  Set RLIMIT_AS (plus
    CPU, process count and file size) inside the sandbox, then exec the
    original command unchanged.
    """
    memory_bytes = int(max_memory_mb) * 1024 * 1024
    file_bytes = 16 * 1024 * 1024
    code = (
        "import os, resource, sys\\n"
        f"resource.setrlimit(resource.RLIMIT_AS, ({memory_bytes}, {memory_bytes}))\\n"
        f"resource.setrlimit(resource.RLIMIT_CPU, ({int(max_cpu_seconds)}, {int(max_cpu_seconds)}))\\n"
        f"resource.setrlimit(resource.RLIMIT_NPROC, ({int(max_pids)}, {int(max_pids)}))\\n"
        f"resource.setrlimit(resource.RLIMIT_FSIZE, ({file_bytes}, {file_bytes}))\\n"
        "os.execvp(sys.argv[1], sys.argv[1:])\\n"
    )
    return [sandbox_python(), "-I", "-S", "-B", "-c", code, *argv]


'''
    marker = "def run_rootless_sandboxed(\n"
    assert text.count(marker) == 1
    text = text.replace(marker, wrapper + marker)

    old = "    try:\n        cmd = build_rootless_command(\n            list(argv),\n"
    new = (
        "    try:\n"
        "        command_argv = list(argv)\n"
        "        if gvisor:\n"
        "            command_argv = _gvisor_rlimit_argv(\n"
        "                command_argv,\n"
        "                max_memory_mb=int(max_memory_mb),\n"
        "                max_cpu_seconds=int(max_cpu_seconds),\n"
        "                max_pids=int(max_pids),\n"
        "            )\n"
        "        cmd = build_rootless_command(\n"
        "            command_argv,\n"
    )
    assert text.count(old) == 1
    sandbox.write_text(text.replace(old, new), encoding="utf-8")

    test_sandbox = Path("tests/test_sandbox.py")
    text = test_sandbox.read_text(encoding="utf-8")
    old = (
        '        self.assertTrue(any(arg.startswith("cpu=") for arg in cmd))\n'
        '        self.assertTrue(any(arg.startswith("as=") for arg in cmd))\n'
        '        self.assertTrue(any(arg.startswith("nproc=") for arg in cmd))\n'
        '        self.assertTrue(any(arg.startswith("fsize=") for arg in cmd))\n'
    )
    new = (
        '        self.assertTrue(any(arg.startswith("cpu=") for arg in cmd))\n'
        '        self.assertTrue(any(arg.startswith("nproc=") for arg in cmd))\n'
        '        self.assertTrue(any(arg.startswith("fsize=") for arg in cmd))\n'
        '        wrapped = sandbox._gvisor_rlimit_argv(\n'
        '            ["true"], max_memory_mb=64, max_cpu_seconds=30, max_pids=64\n'
        '        )\n'
        '        wrapper = wrapped[wrapped.index("-c") + 1]\n'
        '        for limit in ("RLIMIT_AS", "RLIMIT_CPU", "RLIMIT_NPROC", "RLIMIT_FSIZE"):\n'
        '            self.assertIn(limit, wrapper)\n'
    )
    assert text.count(old) == 1
    test_sandbox.write_text(text.replace(old, new), encoding="utf-8")


if __name__ == "__main__":
    main()
