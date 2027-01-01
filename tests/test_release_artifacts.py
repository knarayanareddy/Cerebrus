"""V2-06 release and deployment pipeline checks (static + local stdlib runs).

These tests do not need Docker, Kubernetes, Playwright, network access or a
database. They validate workflow structure, pinned actions, E2E scenario
coverage, the fake control-plane harness protocol, release artifact building,
signing/verification, SBOM contents and the clean-install reproduction check.
Docker/Kind/Playwright/live services stay unverified here and are labeled so.
"""
from __future__ import annotations

import json
import os
import py_compile
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
E2E = ROOT / "tests" / "e2e"
SCRIPTS = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")




def _run_blocks(text: str) -> list[str]:
    """Extract every shell run body from a workflow file."""
    blocks: list[str] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)(?:-\s+)?run:\s*(.*)$", lines[index])
        if not match:
            index += 1
            continue
        indent = len(match.group(1))
        rest = match.group(2).strip()
        if rest in ("|", "|-", ">", ">-"):
            body: list[str] = []
            index += 1
            while index < len(lines):
                line = lines[index]
                if line.strip() and (len(line) - len(line.lstrip())) <= indent:
                    break
                body.append(line)
                index += 1
            blocks.append("\n".join(body))
        else:
            blocks.append(rest)
            index += 1
    return blocks


def _step_run_block(text: str, step_name: str) -> str:
    marker = f"- name: {step_name}"
    start = text.index(marker)
    rest = text[start:]
    next_step = rest.find("\n      - name:", len(marker))
    segment = rest if next_step == -1 else rest[:next_step]
    blocks = _run_blocks(segment)
    if not blocks:
        raise AssertionError(f"no run block for step {step_name}")
    return blocks[0]


def _workflow_jobs(text: str) -> list[str]:
    jobs: list[str] = []
    in_jobs = False
    for line in text.splitlines():
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if in_jobs:
            if line and not line.startswith(" "):
                in_jobs = False
                continue
            match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
            if match:
                jobs.append(match.group(1))
    return jobs


class WorkflowStructureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflows = {
            name: _read(WORKFLOWS / name)
            for name in ("ci.yml", "release.yml", "live-adapters.yml", "security.yml")
        }

    def test_required_workflows_exist_and_parse_as_text(self) -> None:
        for name, text in self.workflows.items():
            with self.subTest(workflow=name):
                self.assertTrue(text.strip(), name)
                self.assertIn("on:", text)
                self.assertIn("jobs:", text)
                self.assertIn("permissions:", text)

    def test_ci_jobs_cover_images_compose_kind_and_e2e(self) -> None:
        jobs = _workflow_jobs(self.workflows["ci.yml"])
        for required in ("python", "postgres", "go", "console", "images", "compose-smoke", "kind", "e2e"):
            self.assertIn(required, jobs)

    def test_all_actions_pinned_to_full_commit_sha(self) -> None:
        uses_pattern = re.compile(r"^\s*(?:-\s+)?uses:\s+(\S+)\s*$")
        sha_pattern = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+@[0-9a-f]{40}$")
        for name, text in self.workflows.items():
            for line in text.splitlines():
                match = uses_pattern.match(line)
                if not match:
                    continue
                value = match.group(1)
                with self.subTest(workflow=name, uses=value):
                    self.assertRegex(value, sha_pattern, f"unpinned action in {name}: {value}")

    def test_no_unsafe_workflow_patterns(self) -> None:
        for name, text in self.workflows.items():
            with self.subTest(workflow=name):
                self.assertNotIn("pull_request_target", text)
                self.assertNotIn("permissions: write-all", text)
                top = text.split("\njobs:", 1)[0]
                self.assertIn("contents: read", top, "top-level permissions must be read-only")
                self.assertNotIn("write", top, "write permissions must be job-scoped")
                self.assertNotIn("echo ${{ secrets.", text)
                for block in _run_blocks(text):
                    self.assertNotIn("${{", block, f"expression interpolation inside run block in {name}")

    def test_ci_pipeline_runs_real_checks(self) -> None:
        ci = self.workflows["ci.yml"]
        self.assertIn("python3 scripts/compose_smoke.py", ci)
        self.assertIn("python3 scripts/kind_smoke.py", ci)
        self.assertIn("npm test", ci)
        self.assertIn("npx playwright install --with-deps chromium", ci)
        self.assertIn("docker build -f deploy/docker/controlplane.Dockerfile", ci)
        self.assertIn("docker build -f deploy/docker/worker.Dockerfile", ci)
        self.assertIn("docker build -f deploy/docker/console.Dockerfile", ci)
        self.assertIn("tests/e2e/package-lock.json", ci)
        # compose-smoke must build console/dist before Compose builds the control-plane image
        compose_job = ci.split("  compose-smoke:", 1)[1].split("\n  kind:", 1)[0]
        self.assertIn("npm ci", compose_job)
        self.assertIn("npm run build", compose_job)
        self.assertLess(compose_job.index("npm run build"), compose_job.index("scripts/compose_smoke.py"))
        # CI exercises the optional native crypto backend (pinned, test-only) and PG fencing tests
        self.assertIn("cryptography==", ci)
        self.assertIn("tests.test_crypto_native", ci)
        postgres_job = ci.split("  postgres:", 1)[1].split("\n  go:", 1)[0]
        self.assertIn("tests.test_job_fence", postgres_job)

    def test_ci_and_security_jobs_publish_success_artifacts(self) -> None:
        ci = self.workflows["ci.yml"]
        security = self.workflows["security.yml"]
        expected_ci = {
            "postgres-tests": "  postgres:",
            "docker-images": "  images:",
            "compose-smoke": "  compose-smoke:",
            "kind-smoke": "  kind:",
        }
        jobs = _workflow_jobs(ci)
        for artifact, header in expected_ci.items():
            job = header.strip().rstrip(":")
            self.assertIn(job, jobs)
            segment = ci.split(header, 1)[1]
            next_job = re.search(r"\n  [A-Za-z0-9_-]+:\s*\n", segment)
            if next_job:
                segment = segment[: next_job.start()]
            self.assertIn(f"name: {artifact}", segment)
            self.assertIn("if-no-files-found: error", segment)
        expected_security = {
            "security-secret-scan": "  secret-scan:",
            "security-dependency-scan": "  dependency-scan:",
            "security-image-scan": "  image-scan:",
            "security-fuzz-long": "  fuzz-long:",
        }
        jobs = _workflow_jobs(security)
        for artifact, header in expected_security.items():
            job = header.strip().rstrip(":")
            self.assertIn(job, jobs)
            segment = security.split(header, 1)[1]
            next_job = re.search(r"\n  [A-Za-z0-9_-]+:\s*\n", segment)
            if next_job:
                segment = segment[: next_job.start()]
            self.assertIn(f"name: {artifact}", segment)
            self.assertIn("if-no-files-found: error", segment)

    def test_release_workflow_is_draft_only_and_signed(self) -> None:
        release = self.workflows["release.yml"]
        self.assertIn("AEGIS_RELEASE_SIGNING_KEY", release)
        self.assertIn('umask 077', release)
        self.assertIn('chmod 600 "$RUNNER_TEMP/release.key"', release)
        self.assertIn('rm -f "$RUNNER_TEMP/release.key"', release)
        self.assertIn("scripts/build_release.py --version", release)
        self.assertIn("scripts/build_release.py --verify", release)
        self.assertIn("scripts/check_clean_install.py", release)
        self.assertIn("actions/attest-build-provenance@", release)
        self.assertIn("--draft", release)
        self.assertNotIn("--draft=false", release)
        self.assertIn("contents: write", release)
        self.assertIn("id-token: write", release)
        self.assertIn('if: always()', release)
        self.assertIn("tags:", release)
        self.assertIn("workflow_dispatch:", release)
        # Signing key secret must never be echoed or uploaded directly.
        self.assertNotIn("${{ secrets.AEGIS_RELEASE_SIGNING_KEY }} \"", release)
        self.assertNotIn("release.key", re.findall(r"path:\s*\n?\s*(\S+)", release))
        self.assertIn("path: dist/release/*", release)
        # Release notes are rendered from the template, never docs/RELEASE.md.
        self.assertIn("scripts/render_release_notes.py", release)
        self.assertIn('--notes-file "$RUNNER_TEMP/release-notes.md"', release)
        self.assertNotIn("--notes-file docs/RELEASE.md", release)
        self.assertIn("REF_NAME: ${{ github.ref_name }}", release)
        self.assertIn("REF_TYPE: ${{ github.ref_type }}", release)
        self.assertIn("INPUT_VERSION: ${{ inputs.version }}", release)

    def test_live_adapter_workflow_is_opt_in_and_scheduled(self) -> None:
        live = self.workflows["live-adapters.yml"]
        self.assertIn("schedule:", live)
        self.assertIn("workflow_dispatch:", live)
        self.assertIn("scripts/live_adapter_smoke.py", live)
        self.assertIn("if [ -z \"$OPENAI_API_KEY$ANTHROPIC_API_KEY$AEGIS_GITHUB_TOKEN$AEGIS_NEO4J_URI\" ]", live)
        self.assertIn("skipping live checks", live)
        self.assertIn("secrets.AEGIS_LIVE_NEO4J_URI", live)
        self.assertNotIn("vars.AEGIS_NEO4J_URI", live)

    def test_release_version_step_rejects_shell_injection(self) -> None:
        release = self.workflows["release.yml"]
        block = _step_run_block(release, "Resolve version")
        self.assertNotIn("${{", block)
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash is not available")
        tmp = Path(tempfile.mkdtemp(prefix="aegis-version-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        injected = tmp / "injected"
        for ref_type, ref_name, version_input in (
            ("tag", "v1.0.0$(id)", ""),
            ("tag", "v1.0.0`touch " + str(injected) + "`", ""),
            ("workflow_dispatch", "", "$(touch " + str(injected) + ")"),
        ):
            env_file = tmp / "env.txt"
            if env_file.exists():
                env_file.unlink()
            env = {
                "PATH": os.environ.get("PATH", ""),
                "REF_TYPE": ref_type,
                "REF_NAME": ref_name,
                "INPUT_VERSION": version_input,
                "GITHUB_ENV": str(env_file),
            }
            proc = subprocess.run([bash, "-c", block], env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0, f"accepted unsafe version: {ref_name}{version_input}")
            self.assertIn("Invalid release version", proc.stderr)
            self.assertFalse(injected.exists(), "shell command executed from untrusted version input")
            self.assertFalse(env_file.exists() and "RELEASE_VERSION" in env_file.read_text(encoding="utf-8"))
        env = {
            "PATH": os.environ.get("PATH", ""),
            "REF_TYPE": "tag",
            "REF_NAME": "v2.0.0",
            "INPUT_VERSION": "",
            "GITHUB_ENV": str(tmp / "good-env.txt"),
        }
        good = subprocess.run([bash, "-c", block], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("RELEASE_VERSION=v2.0.0", (tmp / "good-env.txt").read_text(encoding="utf-8"))

    def test_workflow_version_grammar_matches_release_policy(self) -> None:
        release = self.workflows["release.yml"]
        self.assertIn("^v[0-9]+\\.[0-9]+\\.[0-9]+(-rc\\.[0-9]+)?$", release)
        block = _step_run_block(release, "Resolve version")
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash is not available")
        tmp = Path(tempfile.mkdtemp(prefix="aegis-version-grammar-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        for version in ("v1.2.3", "v1.2.3-rc.1"):
            env = {
                "PATH": os.environ.get("PATH", ""),
                "REF_TYPE": "tag",
                "REF_NAME": version,
                "INPUT_VERSION": "",
                "GITHUB_ENV": str(tmp / "env.txt"),
            }
            if (tmp / "env.txt").exists():
                (tmp / "env.txt").unlink()
            proc = subprocess.run([bash, "-c", block], env=env, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, f"{version}: {proc.stderr}")
        for version in ("2.0.0", "v1.2", "v1.2.3junk", "v1.2.3-test"):
            env = {
                "PATH": os.environ.get("PATH", ""),
                "REF_TYPE": "tag",
                "REF_NAME": version,
                "INPUT_VERSION": "",
                "GITHUB_ENV": str(tmp / "env-bad.txt"),
            }
            proc = subprocess.run([bash, "-c", block], env=env, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0, f"accepted invalid version: {version}")
            self.assertIn("Invalid release version", proc.stderr)


class EndToEndSuiteStructureTests(unittest.TestCase):
    REQUIRED_FILES = (
        "package.json",
        "package-lock.json",
        "playwright.config.ts",
        "fake_controlplane.py",
        "specs/helpers.ts",
        "specs/auth.spec.ts",
        "specs/runs.spec.ts",
        "specs/findings.spec.ts",
        "specs/approvals.spec.ts",
        "specs/sse.spec.ts",
        "specs/rbac.spec.ts",
    )

    def test_package_files_exist_and_have_no_console_dependency_edits(self) -> None:
        for name in self.REQUIRED_FILES:
            self.assertTrue((E2E / name).is_file(), name)
        package = json.loads(_read(E2E / "package.json"))
        self.assertIn("@playwright/test", package.get("devDependencies", {}))
        lock = json.loads(_read(E2E / "package-lock.json"))
        self.assertEqual(lock.get("name"), package["name"])
        console_package = json.loads(_read(ROOT / "console" / "package.json"))
        self.assertNotIn("playwright", json.dumps(console_package))

    def test_required_scenarios_are_covered(self) -> None:
        specs = "\n".join(
            _read(path) for path in sorted((E2E / "specs").glob("*.spec.ts"))
        )
        required = {
            "login": ["Sign in", "wrong-password"],
            "queue_run": ["New run", "Queue run", "queued as job"],
            "pause_resume_cancel": ['"pause", "resume", "cancel"', "requested."],
            "approvals": ["Approve (queue job)", "Approval job"],
            "remediation": ["Queue remediation", "Remediation job"],
            "retest": ["Queue retest", "Retest job"],
            "reload_replay": ["page.reload()", "Recent events"],
            "sse_reconnect": ["/api/v1/__test/disconnect", "retest.completed", "Last-Event-ID"],
            "rbac_denial": ["403", "401", "cannot approve them"],
        }
        for name, needles in required.items():
            for needle in needles:
                with self.subTest(scenario=name, needle=needle):
                    self.assertIn(needle, specs)

    def test_config_covers_desktop_and_mobile_viewports(self) -> None:
        config = _read(E2E / "playwright.config.ts")
        self.assertIn("desktop-chromium", config)
        self.assertIn("mobile-chromium", config)
        self.assertIn("1280", config)
        self.assertIn("390", config)
        self.assertIn("fake_controlplane.py", config)
        self.assertIn("workers: 1", config)

    def test_fake_server_is_stdlib_only_and_compiles(self) -> None:
        source = _read(E2E / "fake_controlplane.py")
        self.assertNotIn("import psycopg", source)
        self.assertNotIn("import requests", source)
        self.assertIn('("127.0.0.1", args.port)', source)
        py_compile.compile(str(E2E / "fake_controlplane.py"), doraise=True)

    def test_fake_server_serves_console_api_sse_and_role_gates(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-e2e-fake-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        dist = tmp / "dist"
        (dist / "assets").mkdir(parents=True)
        (dist / "index.html").write_text('<html><div id="root"></div></html>', encoding="utf-8")
        (dist / "assets" / "app.js").write_text("console.log('ok');", encoding="utf-8")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        proc = subprocess.Popen(
            [sys.executable, str(E2E / "fake_controlplane.py"), "--port", str(port), "--dist", str(dist)],
            cwd=str(ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(lambda: _stop_process(proc))
        base = f"http://127.0.0.1:{port}"
        _wait_http(base + "/healthz", proc)

        def call(method: str, path: str, body=None, token: str | None = None):
            data = json.dumps(body).encode() if body is not None else None
            headers = {"Content-Type": "application/json"} if body is not None else {}
            if token:
                headers["Authorization"] = "Bearer " + token
            request = urllib.request.Request(base + path, method=method, data=data, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=10) as response:
                    raw = response.read()
                    return response.status, (json.loads(raw) if raw and "json" in response.headers.get("Content-Type", "") else raw)
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                return exc.code, (json.loads(raw) if raw else {})

        status, index = call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b'id="root"', index)
        status, _ = call("GET", "/api/v1/runs")
        self.assertEqual(status, 401)
        status, viewer = call("POST", "/api/v1/auth/login", {"username": "viewer", "password": "viewer-password-123"})
        self.assertEqual(status, 200)
        viewer_token = viewer["token"]
        status, _ = call("POST", "/api/v1/runs", {"roe": {"engagement_id": "eng_lab"}}, viewer_token)
        self.assertEqual(status, 403)
        status, operator = call("POST", "/api/v1/auth/login", {"username": "operator", "password": "operator-password-123"})
        operator_token = operator["token"]
        status, run = call("POST", "/api/v1/runs", {"roe": {"engagement_id": "eng_lab"}}, operator_token)
        self.assertEqual(status, 202)
        self.assertIn("run_id", run)
        self.assertIn("job_id", run)
        status, jobs = call("GET", "/api/v1/jobs/" + run["job_id"], token=operator_token)
        self.assertEqual(status, 200)
        self.assertEqual(jobs["job"]["status"], "DONE")
        status, approver = call("POST", "/api/v1/auth/login", {"username": "approver", "password": "approver-password-123"})
        approver_token = approver["token"]
        status, approved = call("POST", "/api/v1/actions/act_pending/approve", {"strength": "standard", "ttl_seconds": 60}, approver_token)
        self.assertEqual(status, 202)
        status, denied = call("POST", "/api/v1/actions/act_pending/approve", {"strength": "standard", "ttl_seconds": 60}, operator_token)
        self.assertEqual(status, 403)

        # SSE: initial replay, disconnect, emit while blocked, resume, Last-Event-ID replay.
        status, emitted = call("POST", "/api/v1/__test/emit", {"type": "run.completed", "data": {}})
        self.assertEqual(status, 200)
        stream_token = operator_token
        first = _open_sse(base, stream_token)
        try:
            frame = _read_sse_frame(first)
            self.assertIsNotNone(frame)
            self.assertIn("event: run.started", frame)
            status, _ = call("POST", "/api/v1/__test/disconnect")
            self.assertEqual(status, 200)
            status, missed = call("POST", "/api/v1/__test/emit", {"type": "retest.completed", "data": {}})
            self.assertEqual(status, 200)
            missed_seq = missed["seq"]
            call("POST", "/api/v1/__test/resume")
            time.sleep(0.3)
        finally:
            first.close()
        second = _open_sse(base, stream_token, last_event_id=str(missed_seq - 1))
        try:
            replay = _read_sse_frame(second)
            self.assertIsNotNone(replay)
            self.assertIn("retest.completed", replay)
            self.assertIn(f"id: {missed_seq}", replay)
        finally:
            second.close()

        # Tokens are rejected in URLs, and a stream ticket is single-use.
        status, _ = call("GET", "/api/v1/events/stream?engagement_id=eng_lab&token=" + stream_token)
        self.assertEqual(status, 401)
        ticket = _mint_sse_ticket(base, stream_token)
        first_stream = urllib.request.urlopen(
            base + f"/api/v1/events/stream?engagement_id=eng_lab&ticket={ticket}", timeout=10
        )
        first_stream.close()
        try:
            urllib.request.urlopen(
                base + f"/api/v1/events/stream?engagement_id=eng_lab&ticket={ticket}", timeout=10
            )
            reused_status = 200
        except urllib.error.HTTPError as exc:
            reused_status = exc.code
        self.assertEqual(reused_status, 401)

    def test_reset_clears_fixture_state(self) -> None:
        source = _read(E2E / "fake_controlplane.py")
        self.assertIn("def reset(", source)
        self.assertIn("/api/v1/__test/reset", source)


def _stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    if proc.stderr is not None:
        proc.stderr.close()


def _wait_http(url: str, proc: subprocess.Popen, tries: int = 100) -> None:
    for _ in range(tries):
        if proc.poll() is not None:
            raise AssertionError(f"fake server exited early: {proc.stderr.read() if proc.stderr else ''}")
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise AssertionError("fake control plane did not start: " + url)


def _mint_sse_ticket(base: str, token: str, engagement: str = "eng_lab") -> str:
    body = json.dumps({"engagement_id": engagement}).encode("utf-8")
    request = urllib.request.Request(
        base + "/api/v1/events/ticket",
        method="POST",
        data=body,
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        payload = json.loads(response.read())
    ticket = payload.get("ticket")
    if not ticket:
        raise AssertionError(f"no stream ticket in response: {payload}")
    return str(ticket)


def _open_sse(base: str, token: str, last_event_id: str | None = None):
    headers = {"Accept": "text/event-stream"}
    if last_event_id is not None:
        headers["Last-Event-ID"] = last_event_id
    ticket = _mint_sse_ticket(base, token)
    request = urllib.request.Request(
        base + f"/api/v1/events/stream?engagement_id=eng_lab&ticket={ticket}", headers=headers
    )
    response = urllib.request.urlopen(request, timeout=10)
    concurrent_read = _ReadableSSE(response)
    return concurrent_read


class _ReadableSSE:
    """Tiny wrapper so the SSE frames can be read without hanging on close."""

    def __init__(self, response) -> None:
        self.response = response

    def readline(self) -> bytes:
        return self.response.readline()

    def close(self) -> None:
        try:
            self.response.close()
        except Exception:
            pass


def _read_sse_frame(stream: _ReadableSSE, max_lines: int = 12) -> str | None:
    lines: list[str] = []
    for _ in range(max_lines):
        line = stream.readline()
        if not line:
            break
        decoded = line.decode("utf-8", "replace")
        lines.append(decoded)
        if decoded.strip() == "":
            break
    text = "".join(lines)
    return text if text.strip() else None


class ReleaseArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = Path(tempfile.mkdtemp(prefix="aegis-release-test-"))
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        from aegis.crypto import generate_signing_key, save_signing_key

        cls.key_path = cls.tmp / "release.key"
        save_signing_key(cls.key_path, generate_signing_key("ed25519"))
        cls.out = cls.tmp / "release"
        cls.proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "build_release.py"),
                "--version", "v2.0.0-rc.1",
                "--out", str(cls.out),
                "--key", str(cls.key_path),
                "--allow-dirty",
            ],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=120,
        )
        cls.summary = json.loads(cls.proc.stdout) if cls.proc.returncode == 0 else None
        cls.tarball = cls.out / "cerebrus-aegis-v2.0.0-rc.1.tar.gz"

    def test_build_outputs_and_verify_pass(self) -> None:
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr)
        self.assertIsNotNone(self.summary)
        self.assertTrue(self.summary["signed"])
        for name in (
            "cerebrus-aegis-v2.0.0-rc.1.tar.gz",
            "sbom.cdx.json",
            "manifest.json",
            "manifest.sig",
            "release-key.json",
            "SHA256SUMS",
        ):
            self.assertTrue((self.out / name).is_file(), name)
        verify = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--verify", str(self.out), "--key", str(self.key_path)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)
        self.assertTrue(json.loads(verify.stdout)["ok"])
        # Public-key verification path without the private key (trusted key supplied out-of-band).
        public_hex = json.loads((self.out / "release-key.json").read_text(encoding="utf-8"))["public_key"]
        verify_pub = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--verify", str(self.out), "--public-key", public_hex],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(verify_pub.returncode, 0, verify_pub.stdout + verify_pub.stderr)
        pub_report = json.loads(verify_pub.stdout)
        self.assertTrue(pub_report["ok"])
        self.assertTrue(pub_report["trusted_key"])
        # No key at all must fail closed.
        verify_none = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--verify", str(self.out)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(verify_none.returncode, 1)
        self.assertFalse(json.loads(verify_none.stdout)["ok"])
        # Bundled key alone is allowed only explicitly and labeled self-consistent.
        verify_bundled = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--verify", str(self.out), "--allow-bundled-key"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(verify_bundled.returncode, 0, verify_bundled.stdout + verify_bundled.stderr)
        bundled_report = json.loads(verify_bundled.stdout)
        self.assertTrue(bundled_report["ok"])
        self.assertFalse(bundled_report["trusted_key"])
        self.assertIn("NOT verified against a trusted key", bundled_report.get("warning", ""))

    def test_tampering_is_detected(self) -> None:
        bad_dir = self.tmp / "tampered"
        shutil.copytree(self.out, bad_dir)
        manifest = json.loads((bad_dir / "manifest.json").read_text(encoding="utf-8"))
        manifest["version"] = "v9.9.9"
        (bad_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        verify = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--verify", str(bad_dir), "--key", str(self.key_path)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(verify.returncode, 0)
        report = json.loads(verify.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(any("checksum" in item or "signature" in item or "hash" in item for item in report["errors"]), report)

    def test_manifest_and_checksums_match_files(self) -> None:
        import hashlib

        manifest = json.loads((self.out / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "1")
        self.assertEqual(manifest["version"], "v2.0.0-rc.1")
        self.assertTrue(manifest["signing"]["signed"])
        self.assertEqual(manifest["signing"]["scheme"], "ed25519")
        self.assertRegex(manifest["commit"], r"^[0-9a-f]{40}$")
        for artifact in manifest["artifacts"]:
            path = self.out / artifact["name"]
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(digest, artifact["sha256"], artifact["name"])
            self.assertEqual(path.stat().st_size, artifact["size"])
        sums = {}
        for line in (self.out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, _, name = line.partition("  ")
            sums[name] = digest
        self.assertEqual(
            set(sums),
            {
                "cerebrus-aegis-v2.0.0-rc.1.tar.gz",
                "sbom.cdx.json",
                "manifest.json",
                "manifest.sig",
                "release-key.json",
            },
        )
        self.assertIn("untracked_files", manifest)
        self.assertIsInstance(manifest["dirty"], bool)
        key_doc = json.loads((self.out / "release-key.json").read_text(encoding="utf-8"))
        self.assertEqual(key_doc["scheme"], "ed25519")
        self.assertEqual(len(key_doc["public_key"]), 64)

    def test_sbom_is_cyclonedx_with_ecosystems_and_files(self) -> None:
        sbom = json.loads((self.out / "sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertTrue(sbom["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(sbom["metadata"]["component"]["name"], "cerebrus-aegis")
        self.assertEqual(sbom["metadata"]["component"]["hashes"][0]["alg"], "SHA-256")
        components = sbom["components"]
        types = {item["type"] for item in components}
        self.assertIn("file", types)
        self.assertIn("container", types)
        go = [item for item in components if item.get("purl", "").startswith("pkg:golang/")]
        self.assertTrue(go, "expected Go module components")
        self.assertTrue(any(item["name"] == "github.com/jackc/pgx/v5" or "pgx" in item["name"] for item in go))
        npm = [item for item in components if item.get("purl", "").startswith("pkg:npm/")]
        self.assertTrue(npm, "expected npm components from console lockfile")
        self.assertTrue(any(item["name"] == "react" for item in npm))
        containers = [item for item in components if item["type"] == "container"]
        names = {item["name"] for item in containers}
        self.assertIn("pgvector/pgvector", names)
        self.assertIn("python", names)
        self.assertIn("golang", names)
        scoped = [item for item in components if item["type"] == "library" and item["name"].startswith("@")]
        self.assertTrue(scoped, "expected scoped npm packages in the lockfile")
        for item in scoped:
            self.assertNotIn("@", item["purl"].split("/")[-1].split("@")[0], f"scope not encoded: {item['purl']}")
            self.assertIn("pkg:npm/%40", item["purl"])
        root_deps = [dep for dep in sbom["dependencies"] if dep["ref"] == "cerebrus-aegis"]
        self.assertEqual(len(root_deps), 1)
        self.assertGreater(len(root_deps[0]["dependsOn"]), 0)
        self.assertTrue(any(ref.startswith("pkg:golang/") for ref in root_deps[0]["dependsOn"]))
        self.assertTrue(any(ref.startswith("pkg:npm/") for ref in root_deps[0]["dependsOn"]))
        sources = {
            item["name"]: next(p["value"] for p in item["properties"] if p["name"] == "aegis:source")
            for item in containers
        }
        self.assertEqual(sources.get("python"), "deploy/docker/worker.Dockerfile")
        self.assertEqual(sources.get("golang"), "deploy/docker/controlplane.Dockerfile")
        self.assertEqual(sources.get("pgvector/pgvector"), "deploy/docker-compose.yml")
        for item in components:
            if item["type"] == "file":
                self.assertRegex(item["hashes"][0]["content"], r"^[0-9a-f]{64}$")

    def test_tarball_is_safe_and_excludes_local_tooling(self) -> None:
        import tarfile

        with tarfile.open(self.tarball, "r:gz") as tar:
            names = tar.getnames()
            self.assertTrue(names)
            self.assertTrue(all(name.startswith("cerebrus-aegis-v2.0.0-rc.1/") for name in names))
            for name in names:
                self.assertNotIn("/.tools/", name)
                self.assertNotIn("node_modules/", name)
                self.assertNotIn("__pycache__", name)
                self.assertNotRegex(name, r"/deploy/\.env$")
                self.assertFalse(name.endswith(".key"), name)
                self.assertTrue(tar.getmember(name).mtime == 0)
            self.assertIn("cerebrus-aegis-v2.0.0-rc.1/aegis/cli.py", names)
            self.assertIn("cerebrus-aegis-v2.0.0-rc.1/benchmarks/run_benchmark.py", names)
            self.assertIn("cerebrus-aegis-v2.0.0-rc.1/deploy/docker-compose.yml", names)

    def test_build_refuses_unsafe_version_and_nonempty_output(self) -> None:
        bad_version = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--version", "../escape", "--out", str(self.tmp / "bad1"), "--allow-dirty"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(bad_version.returncode, 2)
        nonempty = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--version", "v2.0.0-rc.1", "--out", str(self.tmp / "bad2"), "--allow-dirty"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(nonempty.returncode, 0, nonempty.stderr)
        again = subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--version", "v2.0.0-rc.1", "--out", str(self.tmp / "bad2"), "--allow-dirty"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(again.returncode, 2)

    def test_clean_install_reproduces_blind_lab_result(self) -> None:
        quick = subprocess.run(
            [sys.executable, str(SCRIPTS / "check_clean_install.py"), "--artifact", str(self.out), "--quick"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=180,
        )
        self.assertEqual(quick.returncode, 0, quick.stdout + quick.stderr)
        report = json.loads(quick.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["blind_summary"]["passed"], 2)
        self.assertEqual(report["blind_summary"]["unsupported"], 1)
        self.assertEqual(report["blind_summary"]["clean_negatives"], 0)

    def test_release_doc_covers_required_procedures(self) -> None:
        doc = _read(ROOT / "docs" / "RELEASE.md")
        for needle in (
            "Versioning",
            "Release checklist",
            "Signing",
            "SBOM and provenance",
            "Upgrade",
            "Rollback",
            "Backup",
            "Restore",
            "unverified",
            "AEGIS_RELEASE_SIGNING_KEY",
            "kind_smoke.py",
            "compose_smoke.py",
            "tests/e2e",
        ):
            self.assertIn(needle, doc, needle)


class ScriptStructureTests(unittest.TestCase):
    def test_new_scripts_compile_and_are_stdlib_only(self) -> None:
        for name in (
            "build_release.py",
            "check_clean_install.py",
            "compose_smoke.py",
            "kind_smoke.py",
            "live_adapter_smoke.py",
        ):
            path = SCRIPTS / name
            with self.subTest(script=name):
                self.assertTrue(path.is_file(), name)
                py_compile.compile(str(path), doraise=True)
                source = _read(path)
                for forbidden in ("import requests", "import yaml", "import docker"):
                    self.assertNotIn(forbidden, source, f"{name} uses {forbidden}")

    def test_live_adapter_smoke_skips_without_secrets_and_strict_fails(self) -> None:
        env = {k: v for k, v in os.environ.items() if k not in (
            "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AEGIS_GITHUB_TOKEN", "AEGIS_NEO4J_URI"
        )}
        skipped = subprocess.run(
            [sys.executable, str(SCRIPTS / "live_adapter_smoke.py")],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(skipped.returncode, 0, skipped.stderr)
        self.assertTrue(json.loads(skipped.stdout)["skipped"])
        strict = subprocess.run(
            [sys.executable, str(SCRIPTS / "live_adapter_smoke.py"), "--strict"],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(strict.returncode, 1)

    def test_live_adapter_smoke_rejects_insecure_neo4j_and_redacts_tokens(self) -> None:
        source = _read(SCRIPTS / "live_adapter_smoke.py")
        self.assertIn("TLS required for non-loopback Neo4j URI", source)
        self.assertIn("[REDACTED]", source)
        self.assertNotIn("print(key", source)
        self.assertNotIn("print(token", source)

    def test_compose_smoke_refuses_to_overwrite_env(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="aegis-compose-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
        (tmp / ".env").write_text("POSTGRES_PASSWORD=x\n", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "compose_smoke.py"), "--deploy-dir", str(tmp)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("refusing to overwrite", proc.stderr)
        self.assertEqual((tmp / ".env").read_text(encoding="utf-8"), "POSTGRES_PASSWORD=x\n")

    def test_kind_smoke_creates_complete_bootstrap_admin_secret(self) -> None:
        source = _read(SCRIPTS / "kind_smoke.py")
        self.assertIn("--from-literal=AEGIS_BOOTSTRAP_ADMIN_USER=admin", source)
        self.assertIn("--from-literal=AEGIS_BOOTSTRAP_ADMIN_PASSWORD=", source)

    def test_kind_overlay_references_existing_manifests(self) -> None:
        overlay = ROOT / "deploy" / "k8s" / "overlays" / "kind" / "kustomization.yaml"
        self.assertTrue(overlay.is_file())
        text = _read(overlay)
        self.assertIn("kind: Kustomization", text)
        self.assertIn("newName: aegis-controlplane", text)
        self.assertIn("newTag: ci", text)
        self.assertIn("newName: aegis-worker", text)
        for rel in re.findall(r"(?m)^\s+-\s+(\S+\.yaml)\s*$", text):
            target = (overlay.parent / rel).resolve()
            self.assertTrue(target.is_file(), f"missing overlay resource {rel}")
        base = ROOT / "deploy" / "k8s"
        for name in (
            "00-namespace.yaml", "01-configmap.yaml", "03-postgres.yaml",
            "04-controlplane.yaml", "05-worker.yaml", "06-networkpolicy.yaml",
        ):
            self.assertIn(f"../../{name}", text)


def _make_git_repo(test: unittest.TestCase) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix="aegis-release-repo-"))
    test.addCleanup(shutil.rmtree, tmp, True)
    subprocess.run(["git", "init", "-q"], cwd=str(tmp), check=True)
    (tmp / "README.md").write_text("hello\n", encoding="utf-8")
    (tmp / "app.py").write_text("print('ok')\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md", "app.py"], cwd=str(tmp), check=True)
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-q", "-m", "init"],
        cwd=str(tmp), check=True,
    )
    return tmp


class ReleaseTrustAndDirtyTreeTests(unittest.TestCase):
    def _build(self, repo: Path, out: Path, key: Path | None = None, allow_dirty: bool = False, extra_env=None):
        cmd = [
            sys.executable, str(SCRIPTS / "build_release.py"),
            "--version", "v2.0.0-rc.1", "--out", str(out), "--repo-root", str(repo),
        ]
        if key is not None:
            cmd += ["--key", str(key)]
        if allow_dirty:
            cmd += ["--allow-dirty"]
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=120, env=env)

    def test_untracked_files_refused_and_never_packaged(self) -> None:
        repo = _make_git_repo(self)
        work = Path(tempfile.mkdtemp(prefix="aegis-release-work-"))
        self.addCleanup(shutil.rmtree, work, True)
        (repo / "operator-key.json").write_text('{"private_key": "secret"}\n', encoding="utf-8")
        (repo / ".env.production").write_text("PASSWORD=secret\n", encoding="utf-8")
        refused = self._build(repo, work / "out-refused")
        self.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
        self.assertIn("untracked", refused.stderr)
        self.assertFalse((work / "out-refused").exists() and any((work / "out-refused").iterdir()))
        built = self._build(repo, work / "out-dirty", allow_dirty=True)
        self.assertEqual(built.returncode, 0, built.stderr)
        out = work / "out-dirty"
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["dirty"])
        self.assertIn("operator-key.json", manifest["untracked_files"])
        self.assertIn(".env.production", manifest["untracked_files"])
        import tarfile

        with tarfile.open(out / "cerebrus-aegis-v2.0.0-rc.1.tar.gz", "r:gz") as tar:
            names = tar.getnames()
        joined = "\n".join(names)
        self.assertNotIn("operator-key.json", joined)
        self.assertNotIn(".env.production", joined)
        self.assertIn("cerebrus-aegis-v2.0.0-rc.1/README.md", names)
        self.assertIn("cerebrus-aegis-v2.0.0-rc.1/app.py", names)

    def test_source_date_epoch_makes_sbom_and_manifest_reproducible(self) -> None:
        repo = _make_git_repo(self)
        work = Path(tempfile.mkdtemp(prefix="aegis-release-work-"))
        self.addCleanup(shutil.rmtree, work, True)
        env = {"SOURCE_DATE_EPOCH": "1700000000"}
        first = self._build(repo, work / "out1", extra_env=env)
        second = self._build(repo, work / "out2", extra_env=env)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        for name in ("sbom.cdx.json", "manifest.json", "cerebrus-aegis-v2.0.0-rc.1.tar.gz"):
            self.assertEqual(
                (work / "out1" / name).read_bytes(),
                (work / "out2" / name).read_bytes(),
                f"{name} is not reproducible under SOURCE_DATE_EPOCH",
            )
        manifest = json.loads((work / "out1" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["created_at"], "2023-11-14T22:13:20Z")
        sbom = json.loads((work / "out1" / "sbom.cdx.json").read_text(encoding="utf-8"))
        self.assertEqual(sbom["metadata"]["timestamp"], "2023-11-14T22:13:20Z")

    def test_self_signed_replacement_fails_against_trusted_key(self) -> None:
        from aegis.crypto import generate_signing_key, save_signing_key

        repo = _make_git_repo(self)
        work = Path(tempfile.mkdtemp(prefix="aegis-release-work-"))
        self.addCleanup(shutil.rmtree, work, True)
        expected_key = work / "expected.key"
        save_signing_key(expected_key, generate_signing_key("ed25519"))
        attacker_key = work / "attacker.key"
        save_signing_key(attacker_key, generate_signing_key("ed25519"))
        good = self._build(repo, work / "good", key=expected_key)
        self.assertEqual(good.returncode, 0, good.stderr)
        expected_doc = json.loads((work / "good" / "release-key.json").read_text(encoding="utf-8"))
        trusted = work / "trusted-pubkey.json"
        trusted.write_text(json.dumps(expected_doc), encoding="utf-8")

        attacker = self._build(repo, work / "attacker", key=attacker_key)
        self.assertEqual(attacker.returncode, 0, attacker.stderr)
        out = work / "attacker"

        def verify(extra: list[str]):
            return subprocess.run(
                [sys.executable, str(SCRIPTS / "build_release.py"), "--verify", str(out), *extra],
                cwd=str(ROOT), capture_output=True, text=True, timeout=60,
            )

        with_expected = verify(["--public-key", str(trusted)])
        self.assertEqual(with_expected.returncode, 1, with_expected.stdout)
        self.assertFalse(json.loads(with_expected.stdout)["ok"])
        no_key = verify([])
        self.assertEqual(no_key.returncode, 1)
        attacker_doc = json.loads((out / "release-key.json").read_text(encoding="utf-8"))
        with_attacker = verify(["--public-key", attacker_doc["public_key"]])
        self.assertEqual(with_attacker.returncode, 0, with_attacker.stdout + with_attacker.stderr)
        self.assertTrue(json.loads(with_attacker.stdout)["trusted_key"])
        bundled = verify(["--allow-bundled-key"])
        self.assertEqual(bundled.returncode, 0, bundled.stdout + bundled.stderr)
        report = json.loads(bundled.stdout)
        self.assertFalse(report["trusted_key"])
        self.assertIn("NOT verified against a trusted key", report.get("warning", ""))


class ReleaseVerificationAndVersionGrammarTests(unittest.TestCase):
    def _build(self, repo: Path, out: Path, version: str = "v2.0.0-rc.1", key: Path | None = None):
        cmd = [
            sys.executable, str(SCRIPTS / "build_release.py"),
            "--version", version, "--out", str(out), "--repo-root", str(repo),
            "--allow-dirty",
        ]
        if key is not None:
            cmd += ["--key", str(key)]
        return subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=120)

    def _verify(self, out: Path, extra: list[str]):
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "build_release.py"), "--verify", str(out), *extra],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60,
        )

    def test_unsigned_release_fails_closed_and_opt_in_is_labeled(self) -> None:
        from aegis.crypto import generate_signing_key, save_signing_key

        repo = _make_git_repo(self)
        work = Path(tempfile.mkdtemp(prefix="aegis-unsigned-release-"))
        self.addCleanup(shutil.rmtree, work, True)
        out = work / "unsigned"
        built = self._build(repo, out)
        self.assertEqual(built.returncode, 0, built.stderr)
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest["signing"]["signed"])
        key_path = work / "trusted.key"
        signing_key = generate_signing_key("ed25519")
        save_signing_key(key_path, signing_key)
        public_key = signing_key.public_key()
        self.assertIsNotNone(public_key)
        public_hex = public_key.hex()
        no_key = self._verify(out, [])
        self.assertEqual(no_key.returncode, 1, no_key.stdout + no_key.stderr)
        self.assertFalse(json.loads(no_key.stdout)["ok"])
        self.assertTrue(any("unsigned" in item for item in json.loads(no_key.stdout)["errors"]))
        with_public = self._verify(out, ["--public-key", public_hex])
        self.assertEqual(with_public.returncode, 1, with_public.stdout + with_public.stderr)
        self.assertFalse(json.loads(with_public.stdout)["ok"])
        self.assertTrue(any("unsigned" in item for item in json.loads(with_public.stdout)["errors"]))
        with_key = self._verify(out, ["--key", str(key_path)])
        self.assertEqual(with_key.returncode, 1, with_key.stdout + with_key.stderr)
        self.assertFalse(json.loads(with_key.stdout)["ok"])
        opt_in = self._verify(out, ["--allow-unsigned"])
        self.assertEqual(opt_in.returncode, 0, opt_in.stdout + opt_in.stderr)
        report = json.loads(opt_in.stdout)
        self.assertTrue(report["ok"])
        self.assertFalse(report["trusted_key"])
        self.assertIn("NOT verified against a trusted key", report.get("warning", ""))

    def test_malformed_bundled_key_returns_clean_json_error(self) -> None:
        from aegis.crypto import generate_signing_key, save_signing_key

        repo = _make_git_repo(self)
        work = Path(tempfile.mkdtemp(prefix="aegis-bad-key-"))
        self.addCleanup(shutil.rmtree, work, True)
        key_path = work / "release.key"
        save_signing_key(key_path, generate_signing_key("ed25519"))
        out = work / "signed"
        built = self._build(repo, out, key=key_path)
        self.assertEqual(built.returncode, 0, built.stderr)
        key_doc = json.loads((out / "release-key.json").read_text(encoding="utf-8"))
        key_doc["public_key"] = "zz-not-hex"
        (out / "release-key.json").write_text(json.dumps(key_doc) + "\n", encoding="utf-8")
        proc = self._verify(out, ["--allow-bundled-key"])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        self.assertTrue(
            any("bundled release-key.json" in item for item in report["errors"]), report["errors"]
        )

    def test_verify_rejects_path_escape_names(self) -> None:
        import hashlib

        repo = _make_git_repo(self)
        work = Path(tempfile.mkdtemp(prefix="aegis-path-escape-"))
        self.addCleanup(shutil.rmtree, work, True)
        out = work / "rel"
        built = self._build(repo, out)
        self.assertEqual(built.returncode, 0, built.stderr)
        outside = work / "outside.txt"
        outside.write_text("outside\n", encoding="utf-8")
        digest = hashlib.sha256(outside.read_bytes()).hexdigest()
        sums = (out / "SHA256SUMS").read_text(encoding="utf-8")
        (out / "SHA256SUMS").write_text(sums + f"{digest}  ../outside.txt\n", encoding="utf-8")
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        manifest["artifacts"].append({"name": "../outside.txt", "sha256": digest, "size": outside.stat().st_size})
        (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        proc = self._verify(out, ["--allow-unsigned"])
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        errors = json.loads(proc.stdout)["errors"]
        self.assertTrue(any("invalid file name in SHA256SUMS" in item for item in errors), errors)
        self.assertTrue(any("invalid artifact name in manifest" in item for item in errors), errors)

    def test_version_grammar_is_enforced_by_build_and_notes(self) -> None:
        repo = _make_git_repo(self)
        work = Path(tempfile.mkdtemp(prefix="aegis-version-test-"))
        self.addCleanup(shutil.rmtree, work, True)
        for version in ("v1.2.3", "v1.2.3-rc.1"):
            built = self._build(repo, work / f"out-{version}", version=version)
            self.assertEqual(built.returncode, 0, f"{version}: {built.stderr}")
        for version in ("2.0.0", "v1.2", "v1.2.3junk"):
            built = self._build(repo, work / f"bad-{version}", version=version)
            self.assertEqual(built.returncode, 2, f"accepted invalid version {version}")
        for version in ("v1.2.3-rc.1",):
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS / "render_release_notes.py"),
                    "--version", version, "--commit", "abcdef1234567890", "--out", str(work / "notes.md"),
                ],
                cwd=str(ROOT), capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        for version in ("2.0.0", "v1.2", "v1.2.3junk"):
            proc = subprocess.run(
                [
                    sys.executable, str(SCRIPTS / "render_release_notes.py"),
                    "--version", version, "--commit", "abcdef1234567890", "--out", str(work / "bad.md"),
                ],
                cwd=str(ROOT), capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 2, f"accepted invalid version {version}")


class ReleaseNotesAndLiveChecksTests(unittest.TestCase):
    def test_release_notes_template_and_renderer(self) -> None:
        template = ROOT / "docs" / "releases" / "TEMPLATE.md"
        self.assertTrue(template.is_file())
        tmp = Path(tempfile.mkdtemp(prefix="aegis-notes-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        notes = tmp / "notes.md"
        proc = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "render_release_notes.py"),
                "--version", "v2.0.0", "--commit", "abcdef1234567890",
                "--run-url", "https://github.com/knarayanareddy/Cerebrus/actions/runs/42",
                "--out", str(notes),
            ],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        text = notes.read_text(encoding="utf-8")
        self.assertIn("# Cerebrus — AEGIS v2.0.0", text)
        self.assertIn("abcdef1234567890", text)
        self.assertIn("actions/runs/42", text)
        self.assertNotIn("{{", text)
        self.assertNotIn("Status in the development VM", text)
        bad = subprocess.run(
            [
                sys.executable, str(SCRIPTS / "render_release_notes.py"),
                "--version", "v1.0.0$(id)", "--commit", "abcdef1234567890", "--out", str(tmp / "bad.md"),
            ],
            cwd=str(ROOT), capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(bad.returncode, 2)

    def test_live_adapter_rejects_neo4j_credentials(self) -> None:
        env = {k: v for k, v in os.environ.items() if k not in (
            "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AEGIS_GITHUB_TOKEN", "AEGIS_NEO4J_URI"
        )}
        env["AEGIS_NEO4J_URI"] = "neo4j://user:secret@example.com:7687"
        proc = subprocess.run(
            [sys.executable, str(SCRIPTS / "live_adapter_smoke.py")],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertFalse(report["ok"])
        errors = [item.get("error", "") for item in report["results"]]
        self.assertTrue(any("must not contain credentials" in err for err in errors), errors)
        self.assertNotIn("secret", proc.stdout)

    def test_controlplane_image_and_configmap_cover_all_migrations(self) -> None:
        dockerfile = _read(ROOT / "deploy" / "docker" / "controlplane.Dockerfile")
        self.assertIn("COPY migrations/ /app/migrations/", dockerfile)
        self.assertIn("AEGIS_MIGRATIONS_PATH=/app/migrations", dockerfile)
        configmap = _read(ROOT / "deploy" / "k8s" / "01-configmap.yaml")
        self.assertIn('AEGIS_MIGRATIONS_PATH: "/app/migrations"', configmap)
        main_go = _read(ROOT / "controlplane" / "cmd" / "aegis-controlplane" / "main.go")
        self.assertIn("func migrationFiles(", main_go)
        self.assertIn(".sql", main_go)
        self.assertIn("for _, file := range files", main_go)
        self.assertIn("ApplyMigrationsFile(ctx, file)", main_go)


if __name__ == "__main__":
    unittest.main()
