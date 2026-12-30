"""Draft pull-request adapters for AEGIS remediation.

Humans own review, merge, deployment and accepted risk.  Both adapters here
can only create a *draft* branch/PR: they never push to a base branch, merge,
deploy or change review status.  The GitHub adapter talks to the REST API over
HTTPS and takes an injected transport for offline tests.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .redaction import redact_text

__all__ = [
    "ForgeError",
    "LocalGitForge",
    "GitHubDraftForge",
    "forge_idempotency_key",
    "validate_branch_name",
    "validate_changed_files",
]


def forge_idempotency_key(*parts: object) -> str:
    """Deterministic key for a draft-PR side effect (engagement/run/finding/remediation)."""
    normalized = ["" if p is None else str(p) for p in parts]
    digest = hashlib.sha256(json.dumps(normalized, ensure_ascii=False).encode("utf-8")).hexdigest()
    return "pr_" + digest[:48]


_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,120}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_DEFAULT_PROTECTED = ("main", "master", "production")


class ForgeError(Exception):
    """Raised for forge configuration and API failures."""

    def __init__(self, code: str, message: str = ""):
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {message}" if message else code)


def validate_branch_name(branch: str, protected: tuple[str, ...] | list[str] = _DEFAULT_PROTECTED) -> None:
    if not isinstance(branch, str) or not _BRANCH_RE.match(branch):
        raise ForgeError("INVALID_BRANCH_NAME", "branch name is not allowed")
    if ".." in branch or "//" in branch or branch.endswith("/") or branch.endswith(".lock"):
        raise ForgeError("INVALID_BRANCH_NAME", "branch name is not allowed")
    if branch.lower() in {p.lower() for p in protected}:
        raise ForgeError("PROTECTED_BRANCH_FORBIDDEN", "refusing to write to a protected branch")
    if branch.startswith("-"):
        raise ForgeError("INVALID_BRANCH_NAME", "branch name is not allowed")


def validate_changed_files(worktree: Path, files: list[str]) -> list[Path]:
    """Validate relative paths and return resolved files inside ``worktree``."""
    root = worktree.resolve()
    result: list[Path] = []
    for rel in files:
        if not isinstance(rel, str) or not rel:
            raise ForgeError("INVALID_FILE_PATH", "empty path")
        if "\\" in rel or rel.startswith("/") or re.match(r"^[A-Za-z]:", rel):
            raise ForgeError("INVALID_FILE_PATH", rel)
        parts = rel.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ForgeError("INVALID_FILE_PATH", rel)
        candidate = root / rel
        if candidate.is_symlink():
            raise ForgeError("INVALID_FILE_PATH", f"symlink refused: {rel}")
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise ForgeError("FILE_NOT_FOUND", rel) from exc
        if not resolved.is_relative_to(root) or not resolved.is_file():
            raise ForgeError("INVALID_FILE_PATH", rel)
        result.append(resolved)
    return result


class LocalGitForge:
    """Create a local branch and commit in a worktree.  Never pushes or merges."""

    def __init__(
        self,
        repo_root: str | Path | None = None,
        *,
        branch_prefix: str = "aegis/fix",
        protected_branches: tuple[str, ...] = _DEFAULT_PROTECTED,
        out_dir: str | Path | None = None,
    ) -> None:
        self.repo_root = Path(repo_root) if repo_root else None
        self.branch_prefix = branch_prefix
        self.protected_branches = tuple(protected_branches)
        self.out_dir = Path(out_dir) if out_dir else None

    def _git(self, worktree: Path, args: list[str], *, timeout: int = 30) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(worktree),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "LC_ALL": "C",
        }
        cmd = [
            "git", "-C", str(worktree),
            "-c", "user.name=AEGIS Remediation",
            "-c", "user.email=aegis@example.invalid",
            "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=/dev/null",
            *args,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        except FileNotFoundError as exc:
            raise ForgeError("GIT_UNAVAILABLE", "git is not installed") from exc
        except subprocess.TimeoutExpired as exc:
            raise ForgeError("GIT_TIMEOUT", "git command timed out") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            raise ForgeError("GIT_ERROR", detail[-1][:200] if detail else "git command failed")
        return proc.stdout.strip()

    def create_draft_pr(
        self,
        *,
        remediation_id: str,
        worktree_dir: str | Path,
        files: list[str],
        branch_name: str | None = None,
        base_branch: str = "main",
        title: str,
        body: str,
    ) -> dict:
        worktree = Path(worktree_dir).resolve()
        if not worktree.is_dir():
            raise ForgeError("WORKTREE_NOT_FOUND", str(worktree))
        if self.repo_root is not None:
            allowed_root = self.repo_root.resolve()
            if not worktree.is_relative_to(allowed_root) and worktree != allowed_root:
                raise ForgeError("WORKTREE_OUTSIDE_REPO", "worktree is outside repo_root")
        safe_worktree = "%s-%s" % (self.branch_prefix, remediation_id)
        branch = branch_name or safe_worktree
        if not branch.startswith(self.branch_prefix):
            raise ForgeError("INVALID_BRANCH_NAME", "branch must use the remediation prefix")
        validate_branch_name(branch, self.protected_branches)
        if branch.lower() == str(base_branch).lower():
            raise ForgeError("PROTECTED_BRANCH_FORBIDDEN", "head branch equals base branch")
        resolved_files = validate_changed_files(worktree, list(files))
        rel_files = [p.relative_to(worktree).as_posix() for p in resolved_files]

        # Retry safety: return the previously recorded draft PR for this
        # remediation when the branch and commit still match.
        receipt = self._load_receipt(remediation_id)
        if (
            receipt is not None
            and receipt.get("branch") == branch
            and receipt.get("base_branch") == base_branch
            and receipt.get("files") == rel_files
        ):
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
            }
            check = subprocess.run(
                ["git", "-C", str(worktree), "show-ref", "--verify", "--quiet", f"refs/heads/{branch}"],
                capture_output=True, text=True, timeout=10, env=env,
            )
            if check.returncode == 0:
                rev = subprocess.run(
                    ["git", "-C", str(worktree), "rev-parse", f"refs/heads/{branch}"],
                    capture_output=True, text=True, timeout=10, env=env,
                )
                if rev.returncode == 0 and rev.stdout.strip() == receipt.get("commit"):
                    replayed = dict(receipt)
                    replayed["replayed"] = True
                    return replayed

        git_dir = worktree / ".git"
        if not git_dir.exists():
            self._git(worktree, ["init", "-q"])
            self._git(worktree, ["checkout", "-q", "-b", branch])
        else:
            check = subprocess.run(
                ["git", "-C", str(worktree), "show-ref", "--verify", "--quiet", f"refs/heads/{branch}"],
                capture_output=True, text=True, timeout=10,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
            )
            if check.returncode == 0:
                raise ForgeError("BRANCH_EXISTS", branch)
            self._git(worktree, ["checkout", "-q", "-b", branch])

        self._git(worktree, ["add", "--", *rel_files])
        safe_title, _ = redact_text(str(title))
        message = f"{safe_title[:120]}\n\nAEGIS remediation {remediation_id}; draft only, not merged."
        self._git(worktree, ["commit", "-q", "-m", message, "--", *rel_files])
        commit = self._git(worktree, ["rev-parse", "HEAD"])

        safe_body, _ = redact_text(str(body))
        body_dir = self.out_dir if self.out_dir is not None else worktree.parent
        body_dir.mkdir(parents=True, exist_ok=True)
        body_path = body_dir / "pr_body.md"
        body_path.write_text(safe_body, encoding="utf-8")
        try:
            os.chmod(body_path, 0o600)
        except OSError:
            pass

        result = {
            "provider": "local",
            "draft": True,
            "branch": branch,
            "base_branch": base_branch,
            "commit": commit,
            "files": rel_files,
            "pr_body_path": str(body_path),
            "merged": False,
            "pushed": False,
        }
        self._save_receipt(remediation_id, result, worktree)
        return result

    @staticmethod
    def _receipt_name(remediation_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", str(remediation_id))[:64]
        digest = hashlib.sha256(str(remediation_id).encode("utf-8")).hexdigest()[:12]
        return f"forge-{safe}-{digest}.json"

    def _receipt_path(self, remediation_id: str, worktree: Path | None = None) -> Path:
        if self.out_dir is not None:
            base = self.out_dir
        elif worktree is not None:
            base = worktree.parent
        else:
            base = Path(self.repo_root or ".").resolve()
        return base / self._receipt_name(remediation_id)

    def _load_receipt(self, remediation_id: str, worktree: Path | None = None) -> dict | None:
        path = self._receipt_path(remediation_id, worktree)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _save_receipt(self, remediation_id: str, result: dict, worktree: Path) -> None:
        path = self._receipt_path(remediation_id, worktree)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(result, ensure_ascii=False, sort_keys=True), encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            tmp.replace(path)
        except OSError:
            pass


def _default_http(method: str, url: str, headers: dict, body: bytes | None, timeout: float) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return int(response.status), dict(response.headers.items()), response.read()
    except urllib.error.HTTPError as exc:
        try:
            data = exc.read()
        except Exception:
            data = b""
        return int(exc.code), dict((exc.headers or {}).items()), data
    except Exception as exc:
        raise ForgeError("NETWORK_ERROR", type(exc).__name__) from exc


class GitHubDraftForge:
    """Open a *draft* pull request through the GitHub REST API.

    Only draft PR creation is implemented.  No merge, deployment, review or
    branch-protection endpoint is ever called.
    """

    def __init__(
        self,
        token: str,
        repo: str,
        *,
        api_base: str = "https://api.github.com",
        base_branch: str = "main",
        http: Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]] | None = None,
        timeout: float = 15.0,
    ) -> None:
        if not isinstance(token, str) or not token.strip():
            raise ForgeError("TOKEN_REQUIRED", "a GitHub token is required")
        if not isinstance(repo, str) or not _REPO_RE.match(repo):
            raise ForgeError("INVALID_REPO", "repo must be owner/name")
        if not isinstance(api_base, str) or not api_base.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ForgeError("INVALID_API_BASE", "api_base must be https")
        self._token = token.strip()
        self.repo = repo
        self.api_base = api_base.rstrip("/")
        self.base_branch = base_branch
        self._http = http or _default_http
        self.timeout = float(timeout)
        self._last_http_status = 0

    def __repr__(self) -> str:  # never show the token
        return f"GitHubDraftForge(repo={self.repo!r}, api_base={self.api_base!r})"

    def _call(
        self,
        method: str,
        path: str,
        *,
        payload: dict | None = None,
        expected: tuple[int, ...] = (200, 201),
    ) -> tuple[int, Any]:
        url = f"{self.api_base}{path}"
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "aegis-remediation",
        }
        body: bytes | None = None
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            headers["Content-Type"] = "application/json"
        try:
            if self._http is _default_http:
                status, _resp_headers, raw = self._http(method, url, headers, body, self.timeout)
            else:
                status, _resp_headers, raw = self._http(method, url, headers, body)
        except ForgeError:
            raise
        except Exception as exc:
            raise ForgeError("NETWORK_ERROR", type(exc).__name__) from exc
        data: Any = {}
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8", errors="replace"))
                if isinstance(parsed, (dict, list)):
                    data = parsed
            except ValueError:
                data = {}
        self._last_http_status = status
        if status not in expected:
            message = str(data.get("message") or "")[:200] if isinstance(data, dict) else ""
            # Never include headers or the token in the error.
            raise ForgeError("GITHUB_API_ERROR", f"HTTP {status} {message}".strip())
        return status, data

    def _find_existing_pr(self, head: str, base: str) -> dict | None:
        """Look up an existing pull request for ``head`` into ``base``.

        Returns the newest matching PR, or None when no PR exists.  A 404 (for
        example a loopback fake or an older API shape) is treated as no match;
        other errors still fail closed.
        """
        owner = self.repo.split("/", 1)[0]
        query_head = urllib.parse.quote(f"{owner}:{head}", safe=":")
        query_base = urllib.parse.quote(base, safe="")
        status, data = self._call(
            "GET",
            f"/repos/{self.repo}/pulls?state=all&head={query_head}&base={query_base}",
            expected=(200, 404),
        )
        if status == 404:
            return None
        if not isinstance(data, list):
            raise ForgeError("GITHUB_API_ERROR", "pull request lookup returned unexpected data")
        matches: list[dict] = []
        for pr in data:
            if not isinstance(pr, dict):
                continue
            head_ref = (pr.get("head") or {}).get("ref") if isinstance(pr.get("head"), dict) else None
            base_ref = (pr.get("base") or {}).get("ref") if isinstance(pr.get("base"), dict) else None
            if head_ref is not None and head_ref != head:
                continue
            if base_ref is not None and base_ref != base:
                continue
            matches.append(pr)
        if not matches:
            return None
        try:
            return sorted(matches, key=lambda pr: int(pr.get("number") or 0), reverse=True)[0]
        except (TypeError, ValueError):
            return matches[0]

    def _delete_branch_best_effort(self, head: str) -> None:
        try:
            self._call("DELETE", f"/repos/{self.repo}/git/refs/heads/{urllib.parse.quote(head, safe='')}", expected=(204, 200, 404, 422))
        except Exception:
            pass

    def create_draft_pr(
        self,
        *,
        remediation_id: str,
        worktree_dir: str | Path,
        files: list[str],
        branch_name: str | None = None,
        base_branch: str | None = None,
        title: str,
        body: str,
    ) -> dict:
        base = base_branch or self.base_branch
        head = branch_name or f"aegis/fix-{remediation_id}"
        validate_branch_name(base, ())
        validate_branch_name(head, _DEFAULT_PROTECTED + (base,))
        if head == base:
            raise ForgeError("PROTECTED_BRANCH_FORBIDDEN", "head equals base")
        worktree = Path(worktree_dir).resolve()
        resolved_files = validate_changed_files(worktree, list(files))
        rel_files = [p.relative_to(worktree).as_posix() for p in resolved_files]

        # Retry safety: a previously opened draft PR for this branch is returned
        # as-is; a non-draft PR is refused (never modified).
        existing = self._find_existing_pr(head, base)
        if existing is not None:
            state = str(existing.get("state") or "open").lower()
            if state != "open":
                raise ForgeError("PR_CLOSED", "existing pull request is not open")
            if existing.get("draft") is not True:
                raise ForgeError("NOT_DRAFT", "existing pull request is not a draft")
            head_obj = existing.get("head") if isinstance(existing.get("head"), dict) else {}
            return {
                "provider": "github",
                "draft": True,
                "branch": head,
                "base_branch": base,
                "commit": str(head_obj.get("sha") or ""),
                "files": rel_files,
                "pr_number": existing.get("number"),
                "pr_url": existing.get("html_url"),
                "merged": False,
                "replayed": True,
            }

        _status, ref_data = self._call("GET", f"/repos/{self.repo}/git/ref/heads/{urllib.parse.quote(base, safe='')}")
        base_sha = str(((ref_data.get("object") or {}).get("sha")) or "")
        if not base_sha:
            raise ForgeError("BASE_REF_NOT_FOUND", "base ref has no commit sha")

        branch_created = False
        try:
            self._call(
                "POST",
                f"/repos/{self.repo}/git/refs",
                payload={"ref": f"refs/heads/{head}", "sha": base_sha},
            )
            branch_created = True
        except ForgeError as exc:
            # A partial earlier attempt can leave the branch behind.  Continue
            # and reuse it; the lookup above already confirmed no PR exists.
            if not exc.message.startswith("HTTP 422"):
                raise
            branch_created = False
        pr_opened = False
        try:
            _status, commit_data = self._call("GET", f"/repos/{self.repo}/git/commits/{base_sha}")
            base_tree = str(((commit_data.get("tree") or {}).get("sha")) or "")
            if not base_tree:
                raise ForgeError("GITHUB_API_ERROR", "base commit has no tree")

            tree_entries = []
            for path in resolved_files:
                content = path.read_bytes()
                _status, blob = self._call(
                    "POST",
                    f"/repos/{self.repo}/git/blobs",
                    payload={"content": base64.b64encode(content).decode("ascii"), "encoding": "base64"},
                )
                blob_sha = str(blob.get("sha") or "")
                if not blob_sha:
                    raise ForgeError("GITHUB_API_ERROR", "blob creation returned no sha")
                tree_entries.append(
                    {"path": path.relative_to(worktree).as_posix(), "mode": "100644", "type": "blob", "sha": blob_sha}
                )
            _status, tree = self._call(
                "POST",
                f"/repos/{self.repo}/git/trees",
                payload={"base_tree": base_tree, "tree": tree_entries},
            )
            tree_sha = str(tree.get("sha") or "")
            if not tree_sha:
                raise ForgeError("GITHUB_API_ERROR", "tree creation returned no sha")
            safe_title, _ = redact_text(str(title))
            commit_message = f"{safe_title[:120]}\n\nAEGIS remediation {remediation_id}; draft only, not merged."
            _status, new_commit = self._call(
                "POST",
                f"/repos/{self.repo}/git/commits",
                payload={"message": commit_message, "tree": tree_sha, "parents": [base_sha]},
            )
            commit_sha = str(new_commit.get("sha") or "")
            if not commit_sha:
                raise ForgeError("GITHUB_API_ERROR", "commit creation returned no sha")
            self._call(
                "PATCH",
                f"/repos/{self.repo}/git/refs/heads/{urllib.parse.quote(head, safe='')}",
                payload={"sha": commit_sha, "force": False},
            )
            safe_body, _ = redact_text(str(body))
            try:
                _status, pr_data = self._call(
                    "POST",
                    f"/repos/{self.repo}/pulls",
                    payload={
                        "title": safe_title[:256],
                        "head": head,
                        "base": base,
                        "body": safe_body[:60000],
                        "draft": True,
                    },
                )
            except ForgeError as exc:
                # A concurrent or earlier attempt may have opened the PR between
                # the lookup and this POST.  Return that draft PR instead.
                if not exc.message.startswith("HTTP 422"):
                    raise
                raced = self._find_existing_pr(head, base)
                if raced is None:
                    raise
                raced_state = str(raced.get("state") or "open").lower()
                if raced_state != "open":
                    raise ForgeError("PR_CLOSED", "existing pull request is not open") from exc
                if raced.get("draft") is not True:
                    raise ForgeError("NOT_DRAFT", "existing pull request is not a draft") from exc
                pr_opened = True
                return {
                    "provider": "github",
                    "draft": True,
                    "branch": head,
                    "base_branch": base,
                    "commit": commit_sha,
                    "files": rel_files,
                    "pr_number": raced.get("number"),
                    "pr_url": raced.get("html_url"),
                    "merged": False,
                    "replayed": True,
                }
            if not isinstance(pr_data, dict):
                raise ForgeError("GITHUB_API_ERROR", "pull request creation returned unexpected data")
            if pr_data.get("draft") is not True:
                raise ForgeError("NOT_DRAFT", "GitHub did not return a draft pull request")
            pr_opened = True
        except ForgeError:
            # Remove only a branch this call created when no PR was opened.
            if branch_created and not pr_opened:
                self._delete_branch_best_effort(head)
            raise

        return {
            "provider": "github",
            "draft": True,
            "branch": head,
            "base_branch": base,
            "commit": commit_sha,
            "files": rel_files,
            "pr_number": pr_data.get("number"),
            "pr_url": pr_data.get("html_url"),
            "merged": False,
        }


__all__ = [
    "ForgeError",
    "LocalGitForge",
    "GitHubDraftForge",
    "validate_branch_name",
    "validate_changed_files",
]
