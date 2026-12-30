"""Tests for local and GitHub draft pull-request forges."""
from __future__ import annotations

import json
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aegis.forge import ForgeError, GitHubDraftForge, LocalGitForge

SECRET = "sk-real-secret-value-1234567890"


class LocalGitForgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.worktree = self.root / "worktree"
        self.worktree.mkdir()
        (self.worktree / "app.py").write_text("old line\n", encoding="utf-8")
        (self.worktree / "other.py").write_text("unchanged\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _forge(self, **kwargs) -> LocalGitForge:
        return LocalGitForge(self.root, out_dir=self.root / "out", **kwargs)

    def test_creates_branch_commit_and_pr_body_without_push(self) -> None:
        (self.worktree / "app.py").write_text("fixed line\n", encoding="utf-8")
        result = self._forge().create_draft_pr(
            remediation_id="rem_abc123",
            worktree_dir=self.worktree,
            files=["app.py"],
            branch_name="aegis/fix-rem_abc123",
            title="Fix XSS",
            body=f"Body with api_key = \"{SECRET}\" should be redacted",
        )
        self.assertTrue(result["draft"])
        self.assertEqual(result["provider"], "local")
        self.assertEqual(result["branch"], "aegis/fix-rem_abc123")
        self.assertFalse(result["merged"])
        self.assertFalse(result["pushed"])
        self.assertEqual(result["files"], ["app.py"])
        self.assertRegex(result["commit"], r"^[0-9a-f]{40}$")
        body_path = Path(result["pr_body_path"])
        self.assertTrue(body_path.is_file())
        body = body_path.read_text(encoding="utf-8")
        self.assertNotIn(SECRET, body)
        self.assertIn("[REDACTED]", body)
        branch = subprocess.check_output(
            ["git", "-C", str(self.worktree), "rev-parse", "--abbrev-ref", "HEAD"], text=True
        ).strip()
        self.assertEqual(branch, "aegis/fix-rem_abc123")
        self.assertEqual(subprocess.check_output(["git", "-C", str(self.worktree), "remote", "-v"], text=True).strip(), "")
        # Only the changed file was committed.
        committed = subprocess.check_output(
            ["git", "-C", str(self.worktree), "show", "--name-only", "--format=", "HEAD"], text=True
        ).split()
        self.assertEqual(committed, ["app.py"])

    def test_local_forge_retry_returns_same_pr_without_new_commit(self) -> None:
        (self.worktree / "app.py").write_text("fixed line\n", encoding="utf-8")
        forge = self._forge()
        first = forge.create_draft_pr(
            remediation_id="rem_local_retry", worktree_dir=self.worktree, files=["app.py"],
            branch_name="aegis/fix-rem_local_retry", title="Fix XSS", body="body",
        )
        head_before = subprocess.check_output(
            ["git", "-C", str(self.worktree), "rev-parse", "HEAD"], text=True
        ).strip()
        commits_before = subprocess.check_output(
            ["git", "-C", str(self.worktree), "rev-list", "--count", "HEAD"], text=True
        ).strip()
        second = forge.create_draft_pr(
            remediation_id="rem_local_retry", worktree_dir=self.worktree, files=["app.py"],
            branch_name="aegis/fix-rem_local_retry", title="Fix XSS", body="body",
        )
        self.assertEqual(first["commit"], second["commit"])
        self.assertTrue(second.get("replayed"))
        self.assertEqual(subprocess.check_output(
            ["git", "-C", str(self.worktree), "rev-parse", "HEAD"], text=True
        ).strip(), head_before)
        self.assertEqual(subprocess.check_output(
            ["git", "-C", str(self.worktree), "rev-list", "--count", "HEAD"], text=True
        ).strip(), commits_before)
        self.assertFalse(second["merged"])
        self.assertFalse(second["pushed"])

    def test_existing_base_branch_is_not_modified(self) -> None:
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.root)}
        subprocess.run(["git", "-C", str(self.worktree), "init", "-q", "-b", "main"], check=True, env=env)
        subprocess.run(["git", "-C", str(self.worktree), "config", "user.name", "T"], check=True)
        subprocess.run(["git", "-C", str(self.worktree), "config", "user.email", "t@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(self.worktree), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.worktree), "commit", "-q", "-m", "base"], check=True)
        base_before = subprocess.check_output(["git", "-C", str(self.worktree), "rev-parse", "main"], text=True).strip()
        (self.worktree / "app.py").write_text("fixed line\n", encoding="utf-8")
        result = self._forge().create_draft_pr(
            remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
            branch_name="aegis/fix-rem_1", title="t", body="b",
        )
        base_after = subprocess.check_output(["git", "-C", str(self.worktree), "rev-parse", "main"], text=True).strip()
        self.assertEqual(base_before, base_after)
        base_content = subprocess.check_output(
            ["git", "-C", str(self.worktree), "show", "main:app.py"], text=True
        )
        self.assertEqual(base_content, "old line\n")
        self.assertEqual(result["branch"], "aegis/fix-rem_1")

    def test_protected_branch_and_bad_paths_rejected(self) -> None:
        (self.worktree / "app.py").write_text("fixed\n", encoding="utf-8")
        forge = LocalGitForge(self.root, branch_prefix="main", out_dir=self.root / "out")
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
                branch_name="main", title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "PROTECTED_BRANCH_FORBIDDEN")
        with self.assertRaises(ForgeError) as ctx:
            self._forge().create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["../escape.py"],
                branch_name="aegis/fix-rem_1", title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "INVALID_FILE_PATH")
        with self.assertRaises(ForgeError) as ctx:
            self._forge().create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
                branch_name="main", title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "INVALID_BRANCH_NAME")
        with self.assertRaises(ForgeError) as ctx:
            self._forge().create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["missing.py"],
                branch_name="aegis/fix-rem_1", title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")


class FakeTransport:
    """Minimal GitHub REST fake keyed by (method, path suffix)."""

    def __init__(self, *, draft_in_response: bool = True, fail_on: str | None = None) -> None:
        self.calls: list[dict] = []
        self.draft_in_response = draft_in_response
        self.fail_on = fail_on
        self.prs: list[dict] = []

    def __call__(self, method: str, url: str, headers: dict, body: bytes | None):
        payload = json.loads(body.decode("utf-8")) if body else None
        self.calls.append({"method": method, "url": url, "headers": dict(headers), "payload": payload})
        path = url.split("api.github.test", 1)[-1]
        if self.fail_on and self.fail_on in f"{method} {path}":
            return 500, {}, json.dumps({"message": "boom"}).encode("utf-8")
        if method == "GET" and "/git/ref/heads/" in path:
            return 200, {}, json.dumps({"object": {"sha": "base_sha_1"}}).encode("utf-8")
        if method == "POST" and path.endswith("/git/refs"):
            return 201, {}, json.dumps({"ref": payload["ref"], "object": {"sha": payload["sha"]}}).encode("utf-8")
        if method == "GET" and "/git/commits/base_sha_1" in path:
            return 200, {}, json.dumps({"sha": "base_sha_1", "tree": {"sha": "base_tree_1"}}).encode("utf-8")
        if method == "POST" and path.endswith("/git/blobs"):
            return 201, {}, json.dumps({"sha": f"blob_{len(self.calls)}"}).encode("utf-8")
        if method == "POST" and path.endswith("/git/trees"):
            return 201, {}, json.dumps({"sha": "new_tree_1"}).encode("utf-8")
        if method == "POST" and path.endswith("/git/commits"):
            return 201, {}, json.dumps({"sha": "new_commit_1"}).encode("utf-8")
        if method == "PATCH" and "/git/refs/heads/" in path:
            return 200, {}, json.dumps({"ref": path}).encode("utf-8")
        if method == "GET" and "/pulls" in path and "?" in path:
            return 200, {}, json.dumps(self.prs).encode("utf-8")
        if method == "POST" and path.endswith("/pulls"):
            pr = {
                "number": 42, "html_url": "https://github.example/owner/repo/pull/42",
                "draft": self.draft_in_response, "merged": False, "state": "open",
                "head": {"ref": payload.get("head"), "sha": "new_commit_1"},
                "base": {"ref": payload.get("base")},
            }
            if self.draft_in_response:
                self.prs.append(pr)
            return 201, {}, json.dumps({
                "number": pr["number"], "html_url": pr["html_url"],
                "draft": pr["draft"], "merged": pr["merged"],
            }).encode("utf-8")
        if method == "DELETE" and "/git/refs/heads/" in path:
            return 204, {}, b""
        return 404, {}, json.dumps({"message": "not found"}).encode("utf-8")


class GitHubDraftForgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.worktree = Path(self.tmp.name) / "worktree"
        self.worktree.mkdir()
        (self.worktree / "app.py").write_text("fixed content\n", encoding="utf-8")
        self.token = "ghp_test_token_value_1234567890"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _forge(self, transport: FakeTransport, **kwargs) -> GitHubDraftForge:
        return GitHubDraftForge(self.token, "owner/repo", api_base="https://api.github.test", http=transport, **kwargs)

    def test_draft_pr_flow_and_no_merge_endpoints(self) -> None:
        transport = FakeTransport()
        forge = self._forge(transport)
        result = forge.create_draft_pr(
            remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
            title="Fix issue", body=f"api_key = \"{SECRET}\"",
        )
        self.assertTrue(result["draft"])
        self.assertEqual(result["pr_number"], 42)
        self.assertEqual(result["branch"], "aegis/fix-rem_1")
        self.assertFalse(result["merged"])
        methods_paths = [(c["method"], c["url"].split("api.github.test", 1)[-1]) for c in transport.calls]
        pulls = [c for c in transport.calls if c["url"].endswith("/pulls")]
        self.assertEqual(len(pulls), 1)
        self.assertIs(pulls[0]["payload"]["draft"], True)
        self.assertEqual(pulls[0]["payload"]["head"], "aegis/fix-rem_1")
        self.assertEqual(pulls[0]["payload"]["base"], "main")
        self.assertNotIn(SECRET, pulls[0]["payload"]["body"])
        self.assertIn("[REDACTED]", pulls[0]["payload"]["body"])
        self.assertTrue(all(c["headers"]["Authorization"] == f"Bearer {self.token}" for c in transport.calls))
        for _method, path in methods_paths:
            for forbidden in ("/merge", "/reviews", "/deployments", "/protection"):
                self.assertNotIn(forbidden, path)
        self.assertNotIn("/git/refs/heads/main", [p for _m, p in methods_paths])
        self.assertTrue(any(m == "POST" and p.endswith("/git/blobs") for m, p in methods_paths))

    def test_non_draft_response_is_rejected_and_branch_deleted(self) -> None:
        transport = FakeTransport(draft_in_response=False)
        forge = self._forge(transport)
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "NOT_DRAFT")
        self.assertTrue(any(c["method"] == "DELETE" for c in transport.calls))
        self.assertFalse(any(c["url"].endswith("/merge") for c in transport.calls))

    def test_api_error_is_clean_and_never_leaks_token(self) -> None:
        transport = FakeTransport(fail_on="POST /repos/owner/repo/pulls")
        forge = self._forge(transport)
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "GITHUB_API_ERROR")
        self.assertNotIn(self.token, str(ctx.exception))
        self.assertNotIn(self.token, repr(forge))

    def test_retry_returns_same_draft_pr_without_duplicate_create(self) -> None:
        transport = FakeTransport()
        forge = self._forge(transport)
        first = forge.create_draft_pr(
            remediation_id="rem_retry", worktree_dir=self.worktree, files=["app.py"],
            title="t", body="b",
        )
        second = forge.create_draft_pr(
            remediation_id="rem_retry", worktree_dir=self.worktree, files=["app.py"],
            title="t", body="b",
        )
        self.assertEqual(first["pr_number"], second["pr_number"])
        self.assertTrue(second.get("replayed"))
        create_calls = [
            call for call in transport.calls
            if call["method"] == "POST" and call["url"].endswith("/pulls")
        ]
        self.assertEqual(len(create_calls), 1)
        self.assertFalse(any("/merge" in call["url"] for call in transport.calls))

    def test_existing_closed_or_non_draft_pr_is_refused(self) -> None:
        transport = FakeTransport()
        forge = self._forge(transport)
        forge.create_draft_pr(
            remediation_id="rem_state", worktree_dir=self.worktree, files=["app.py"],
            title="t", body="b",
        )
        transport.prs[0]["state"] = "closed"
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_state", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "PR_CLOSED")
        transport.prs[0]["state"] = "open"
        transport.prs[0]["draft"] = False
        with self.assertRaises(ForgeError) as ctx2:
            forge.create_draft_pr(
                remediation_id="rem_state", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
        self.assertEqual(ctx2.exception.code, "NOT_DRAFT")

    def test_rejects_protected_head_and_bad_repo(self) -> None:
        transport = FakeTransport()
        forge = self._forge(transport)
        with self.assertRaises(ForgeError) as ctx:
            forge.create_draft_pr(
                remediation_id="rem_1", worktree_dir=self.worktree, files=["app.py"],
                branch_name="main", title="t", body="b",
            )
        self.assertEqual(ctx.exception.code, "PROTECTED_BRANCH_FORBIDDEN")
        with self.assertRaises(ForgeError):
            GitHubDraftForge(self.token, "not-a-repo")
        with self.assertRaises(ForgeError):
            GitHubDraftForge("", "owner/repo")
        with self.assertRaises(ForgeError):
            GitHubDraftForge(self.token, "owner/repo", api_base="http://evil.example")

    def test_default_urllib_transport_against_loopback_fake_github(self) -> None:
        received: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send(self, status, obj):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _handle(self, method):
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                path = self.path
                received.append({"method": method, "path": path, "auth": self.headers.get("Authorization")})
                payload = json.loads(body.decode("utf-8")) if body else None
                if method == "GET" and "/git/ref/heads/" in path:
                    return self._send(200, {"object": {"sha": "base1"}})
                if method == "POST" and path.endswith("/git/refs"):
                    return self._send(201, {"ref": payload["ref"]})
                if method == "GET" and "/git/commits/base1" in path:
                    return self._send(200, {"tree": {"sha": "treebase"}})
                if method == "POST" and path.endswith("/git/blobs"):
                    return self._send(201, {"sha": "blob1"})
                if method == "POST" and path.endswith("/git/trees"):
                    return self._send(201, {"sha": "tree1"})
                if method == "POST" and path.endswith("/git/commits"):
                    return self._send(201, {"sha": "commit1"})
                if method == "PATCH" and "/git/refs/heads/" in path:
                    return self._send(200, {"ok": True})
                if method == "POST" and path.endswith("/pulls"):
                    return self._send(201, {"number": 5, "html_url": "http://example/pull/5", "draft": True})
                return self._send(404, {"message": "not found"})

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def do_PATCH(self):
                self._handle("PATCH")

            def do_DELETE(self):
                self._handle("DELETE")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            api_base = f"http://127.0.0.1:{server.server_address[1]}"
            forge = GitHubDraftForge(self.token, "owner/repo", api_base=api_base)
            result = forge.create_draft_pr(
                remediation_id="rem_9", worktree_dir=self.worktree, files=["app.py"],
                title="t", body="b",
            )
            self.assertEqual(result["pr_number"], 5)
            self.assertTrue(result["draft"])
            pulls = [r for r in received if r["path"].endswith("/pulls")]
            self.assertEqual(len(pulls), 1)
            self.assertEqual(pulls[0]["auth"], f"Bearer {self.token}")
            self.assertTrue(any(r["path"].endswith("/git/blobs") for r in received))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
