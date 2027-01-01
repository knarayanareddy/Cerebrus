"""Queue worker for the AEGIS control plane.

Claims jobs from the shared PostgreSQL queue (``aegis.pgstore.PostgresStore``)
and executes them with the trusted Python core: scans/resumes, finding
transitions, signed action approvals, remediation, and retests.

The control plane never holds the operator signing key. This worker loads the
key from a local file and signs approvals and evidence here.

Usage:
    python3 -m aegis.worker --dsn postgresql://... --key aegis.key \
        --out-root runs [--once] [--worker-id ID] [--evidence-root DIR] \
        [--encrypt-evidence] [--poll-interval 1.0]

Exit codes: 0 ok (or job completed), 1 job failed / fatal error, 2 bad input.
Secrets (DSN passwords, keys, payload contents) are never logged.

Evidence: run outputs and worker evidence share ``--evidence-root`` (default
``<out-root>/evidence-store``).  The worker derives the at-rest cipher key from
the operator key whenever possible so it can read and verify artifacts from
encrypted runs.  ``--encrypt-evidence`` is the default for run jobs; a job
payload ``encrypt_evidence`` boolean overrides that default.
"""
from __future__ import annotations

import argparse
import inspect
import json
import os
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Callable

from aegis.crypto import CryptoError, ensure_native_crypto_ready
from aegis.models import Action, RoE, RunEvent, new_id, utc_now
from aegis.outbox import SideEffectLedger
from aegis.sandbox import SandboxUnavailable, ensure_sandbox_ready

AUTHORIZED_USE = "Authorized use only: test systems you own or have explicit written permission to assess."

# Recovery semantics per job kind.  A job whose worker vanished is requeued by
# ``reclaim_expired_jobs`` with a new fence token, so the old worker cannot
# finish or write state.  Every kind below is requeue-safe:
RECOVERY_SEMANTICS: dict[str, str] = {
    "run": "requeue-safe; payload names run_id and out_dir; use resume to restart from persisted output",
    "resume": "requeue-safe; resumes from the persisted run manifest and payload",
    "finding_transition": "requeue-safe; optional from_status guard rejects a stale transition",
    "approve_action": "requeue-safe before consumption; a retry may add another signed approval for the same action, and each approval is single-use and bound to the action hash, tenant, engagement and RoE revision",
    "remediate": "requeue-safe; deterministic patch and idempotent draft PR publish (side-effect key plus forge lookup)",
    "retest": "requeue-safe; writes a new retest run and evidence, never mutates the original run",
}


class WorkerError(Exception):
    """A job-level error with a stable code (never contains secrets)."""

    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message or code


def _accepts_keyword(fn: Any, name: str) -> bool:
    """True when ``fn`` accepts keyword ``name`` (or ``**kwargs``)."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _log(level: str, msg: str, **fields: Any) -> None:
    entry = {"ts": utc_now(), "level": level, "msg": msg}
    entry.update(fields)
    try:
        sys.stderr.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def load_signing_key_any(path: str | Path) -> Any:
    """Load an Ed25519 or HMAC key. Returns a SigningKey when crypto is present."""
    try:
        from aegis.crypto import load_signing_key  # type: ignore

        return load_signing_key(path)
    except ImportError:
        from aegis.roe import load_key

        return load_key(path)


class JobRunner:
    """Executes one claimed control-plane job at a time."""

    def __init__(
        self,
        store: Any,
        *,
        signing_key: Any = None,
        key_path: str | Path | None = None,
        out_root: str | Path = "runs",
        evidence_root: str | Path | None = None,
        encrypt_evidence: bool = False,
        worker_id: str | None = None,
        lease_seconds: float = 60.0,
        heartbeat_interval: float | None = None,
        reclaim_max_attempts: int = 3,
        run_scan_fn: Callable[..., Any] | None = None,
        finding_service_factory: Callable[[], Any] | None = None,
        remediation_worker_factory: Callable[..., Any] | None = None,
        retest_worker_factory: Callable[..., Any] | None = None,
        broker_factory: Callable[..., Any] | None = None,
        now_fn: Callable[[], str] = utc_now,
    ) -> None:
        self.store = store
        self._signing_key = signing_key
        self.key_path = Path(key_path) if key_path is not None else None
        self.out_root = Path(out_root)
        self.evidence_root = Path(evidence_root) if evidence_root is not None else self.out_root / "evidence-store"
        self.encrypt_evidence = bool(encrypt_evidence)
        if isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or lease_seconds <= 0:
            raise ValueError("lease_seconds must be a positive number")
        self.lease_seconds = float(lease_seconds)
        if heartbeat_interval is not None:
            if isinstance(heartbeat_interval, bool) or not isinstance(heartbeat_interval, (int, float)) or heartbeat_interval <= 0:
                raise ValueError("heartbeat_interval must be a positive number")
            self.heartbeat_interval: float | None = float(heartbeat_interval)
        else:
            self.heartbeat_interval = None
        if isinstance(reclaim_max_attempts, bool) or not isinstance(reclaim_max_attempts, int) or reclaim_max_attempts < 1:
            raise ValueError("reclaim_max_attempts must be a positive integer")
        self.reclaim_max_attempts = reclaim_max_attempts
        self.worker_id = worker_id or f"worker-{os.getpid()}"
        self.run_scan_fn = run_scan_fn
        self.finding_service_factory = finding_service_factory
        self.remediation_worker_factory = remediation_worker_factory
        self.retest_worker_factory = retest_worker_factory
        self.broker_factory = broker_factory
        self.now_fn = now_fn
        self._cached_key: Any = None
        self._lease_lost: threading.Event | None = None

    # ---- key and core helpers ---------------------------------------------

    def signing_key(self) -> Any:
        if self._signing_key is not None:
            return self._signing_key
        if self._cached_key is not None:
            return self._cached_key
        if self.key_path is None:
            raise WorkerError("SIGNING_KEY_REQUIRED", "no signing key or key path configured")
        try:
            self._cached_key = load_signing_key_any(self.key_path)
        except (OSError, ValueError) as exc:
            raise WorkerError("KEY_INVALID", str(exc)) from exc
        return self._cached_key

    def _derive_cipher_key(self, *, required: bool = False) -> bytes | None:
        """Derive the evidence cipher key from the operator key when possible.

        The key is derived even when ``--encrypt-evidence`` is off so the worker
        can still read and verify artifacts from runs that did request encryption.
        """
        try:
            key = self.signing_key()
        except WorkerError:
            if required:
                raise
            return None
        material = getattr(key, "material", None)
        if material is None:
            material = key if isinstance(key, (bytes, bytearray)) else None
        if material is None:
            if required:
                raise WorkerError("ENCRYPTION_UNAVAILABLE", "cannot derive an evidence key from this key type")
            return None
        try:
            from aegis.crypto import derive_key  # type: ignore
        except ImportError as exc:
            if required:
                raise WorkerError("ENCRYPTION_UNAVAILABLE", "aegis.crypto is not available") from exc
            return None
        return derive_key(bytes(material), "aegis-evidence-v1")

    def evidence_store(self, *, required_encryption: bool = False) -> Any:
        from aegis.evidence import EvidenceStore

        kwargs: dict[str, Any] = {}
        cipher = self._derive_cipher_key(required=required_encryption)
        if cipher is not None:
            kwargs["cipher_key"] = cipher
        try:
            return EvidenceStore(self.evidence_root, **kwargs)
        except TypeError:
            # Older EvidenceStore without cipher_key support.
            if required_encryption:
                raise WorkerError("ENCRYPTION_UNAVAILABLE", "EvidenceStore does not accept cipher_key")
            return EvidenceStore(self.evidence_root)

    def findings_service(self) -> Any:
        if self.finding_service_factory is not None:
            return self.finding_service_factory()
        from aegis.findings import FindingService

        return FindingService(self.store, self.evidence_store())

    def _append_job_event(self, job: dict, ok: bool, extra: dict | None = None) -> None:
        payload = {"job_id": job.get("job_id"), "kind": job.get("kind")}
        if extra:
            payload.update(extra)
        event = RunEvent(
            event_id=new_id("evt"),
            engagement_id=str(job.get("engagement_id") or ""),
            tenant_id=str(job.get("tenant_id") or "default"),
            type="job.completed" if ok else "job.failed",
            payload=payload,
            actor={"kind": "worker", "id": self.worker_id},
        )
        try:
            self.store.append_event(event)
        except Exception:
            pass  # event log is best effort here; job state is already persisted

    # ---- job lifecycle -----------------------------------------------------

    def _claim(self) -> dict | None:
        claim = getattr(self.store, "claim_job", None)
        if not callable(claim):
            raise WorkerError("STORE_UNSUPPORTED", "store does not support claim_job")
        if _accepts_keyword(claim, "lease_seconds"):
            return claim(self.worker_id, lease_seconds=self.lease_seconds)
        # Simple/test stores implement claim_job(worker_id) only.
        return claim(self.worker_id)

    def _reclaim_expired(self) -> dict | None:
        """Requeue jobs whose worker vanished.  Best effort; never crashes the loop."""
        reclaim = getattr(self.store, "reclaim_expired_jobs", None)
        if not callable(reclaim):
            return None
        try:
            if _accepts_keyword(reclaim, "max_attempts"):
                result = reclaim(max_attempts=self.reclaim_max_attempts)
            else:
                result = reclaim()
        except Exception as exc:  # transient DB errors must not stop the worker
            _log("warning", "job reclaim failed", error=type(exc).__name__)
            return None
        if isinstance(result, dict) and (result.get("requeued") or result.get("failed")):
            _log("info", "reclaimed expired job leases",
                 requeued=len(result.get("requeued") or []),
                 failed=len(result.get("failed") or []))
        return result if isinstance(result, dict) else None

    def _start_heartbeat(
        self,
        job_id: str,
        fence_token: int | None = None,
        lost_event: threading.Event | None = None,
    ) -> tuple[threading.Event, threading.Thread] | None:
        renew = getattr(self.store, "renew_job_lease", None)
        if not callable(renew) or not job_id:
            return None
        interval = self.heartbeat_interval if self.heartbeat_interval is not None else self.lease_seconds / 3.0
        # Decide keyword support once from the signature; never retry unfenced
        # after an arbitrary TypeError raised inside the store method.
        use_fence = fence_token is not None and _accepts_keyword(renew, "fence_token")
        use_lease = _accepts_keyword(renew, "lease_seconds")

        def beat() -> None:
            while not stop.wait(interval):
                kwargs: dict[str, Any] = {}
                if use_lease:
                    kwargs["lease_seconds"] = self.lease_seconds
                if use_fence:
                    kwargs["fence_token"] = fence_token
                try:
                    ok = renew(job_id, self.worker_id, **kwargs)
                except Exception as exc:
                    if self._is_stale(exc):
                        if lost_event is not None:
                            lost_event.set()
                        return
                    continue  # transient error: try again until the job ends
                if ok is False:
                    if lost_event is not None:
                        lost_event.set()
                    return  # lease was lost or the job is no longer ours

        stop = threading.Event()
        if lost_event is not None and lost_event.is_set():
            lost_event.clear()
        thread = threading.Thread(target=beat, name=f"aegis-lease-{job_id}", daemon=True)
        thread.start()
        return stop, thread

    @staticmethod
    def _stop_heartbeat(heartbeat: tuple[threading.Event, threading.Thread] | None) -> None:
        if heartbeat is None:
            return
        stop, thread = heartbeat
        stop.set()
        try:
            thread.join(timeout=2.0)
        except Exception:
            pass

    def _fence_guard(self, job_id: str, fence_token: int | None) -> Any:
        fenced = getattr(self.store, "fenced_job", None)
        if callable(fenced) and fence_token is not None:
            return fenced(job_id, fence_token)
        return nullcontext()

    @staticmethod
    def _is_stale(exc: BaseException) -> bool:
        return getattr(exc, "code", None) == "STALE_FENCE_TOKEN" or str(exc) == "STALE_FENCE_TOKEN"

    def _check_lease(self) -> None:
        """Raise when this job attempt lost its lease (fail closed)."""
        lost = self._lease_lost
        if lost is not None and lost.is_set():
            raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease")

    def _stale_outcome(self, job_id: str, kind: str) -> dict:
        _log("warning", "job attempt lost its lease; no state written",
             job_id=job_id, kind=kind, worker_id=self.worker_id, error="STALE_FENCE_TOKEN")
        return {
            "job_id": job_id,
            "kind": kind,
            "status": "FAILED",
            "error": "STALE_FENCE_TOKEN",
            "stale": True,
        }

    def run_once(self) -> dict | None:
        job = self._claim()
        if not job:
            return None
        job_id = str(job.get("job_id") or "")
        kind = str(job.get("kind") or "")
        raw_fence = job.get("fence_token")
        fence_token = raw_fence if isinstance(raw_fence, int) and not isinstance(raw_fence, bool) else None
        heartbeat: tuple[threading.Event, threading.Thread] | None = None
        lost = threading.Event()
        previous_lost = self._lease_lost
        self._lease_lost = lost
        try:
            if not job_id:
                raise WorkerError("JOB_MALFORMED", "job has no job_id")
            heartbeat = self._start_heartbeat(job_id, fence_token, lost)
            # The guard makes every store write check the fence token.  The
            # lost-lease event stops target actions between steps, and the
            # finish call is also token-conditional, so a stale attempt cannot
            # overwrite job, finding, approval, remediation or run state.
            with self._fence_guard(job_id, fence_token):
                self._check_lease()
                result = self.dispatch(job)
                self._check_lease()
                self._stop_heartbeat(heartbeat)
                heartbeat = None
                self._finish(job_id, "DONE", None, fence_token=fence_token)
            self._append_job_event(job, True, {"result": result})
            _log("info", "job done", job_id=job_id, kind=kind, worker_id=self.worker_id)
            return {"job_id": job_id, "kind": kind, "status": "DONE", "result": result}
        except WorkerError as exc:
            self._stop_heartbeat(heartbeat)
            if exc.code == "STALE_FENCE_TOKEN":
                return self._stale_outcome(job_id, kind)
            return self._fail_job(job, job_id, kind, exc.code, f"{exc.code}: {exc.message}"[:1000], fence_token)
        except Exception as exc:  # never crash the loop; never leak details
            self._stop_heartbeat(heartbeat)
            if self._is_stale(exc):
                return self._stale_outcome(job_id, kind)
            code = type(exc).__name__
            return self._fail_job(job, job_id, kind, code, code[:200], fence_token)
        finally:
            self._lease_lost = previous_lost

    def _fail_job(self, job: dict, job_id: str, kind: str, code: str, error_text: str,
                  fence_token: int | None) -> dict:
        try:
            self._finish(job_id, "FAILED", error_text, fence_token=fence_token)
        except Exception as exc:
            if self._is_stale(exc):
                return self._stale_outcome(job_id, kind)
            _log("error", "could not mark job failed", job_id=job_id, kind=kind, error=type(exc).__name__)
            return {"job_id": job_id, "kind": kind, "status": "FAILED", "error": code}
        self._append_job_event(job, False, {"error": code})
        _log("warning", "job failed", job_id=job_id, kind=kind, error=code)
        return {"job_id": job_id, "kind": kind, "status": "FAILED", "error": code}

    def _finish(self, job_id: str, status: str, error: str | None,
                fence_token: int | None = None) -> None:
        finish = getattr(self.store, "finish_job", None)
        if not callable(finish):
            raise WorkerError("STORE_UNSUPPORTED", "store does not support finish_job")
        if fence_token is not None and _accepts_keyword(finish, "fence_token"):
            finish(job_id, status, error=error, fence_token=fence_token)
        else:
            finish(job_id, status, error=error)

    def run_forever(self, *, once: bool = False, sleep: Callable[[float], None] = time.sleep,
                    poll_interval: float = 1.0) -> int:
        self._reclaim_expired()
        while True:
            outcome = self.run_once()
            if outcome is not None:
                if once:
                    return 0 if outcome.get("status") == "DONE" else 1
                continue
            if once:
                return 0
            self._reclaim_expired()
            sleep(poll_interval)

    def dispatch(self, job: dict) -> dict:
        self._check_lease()
        kind = str(job.get("kind") or "")
        payload = job.get("payload")
        if not isinstance(payload, dict):
            payload = {}
        if kind == "run":
            return self._handle_run(job, payload, resume=False)
        if kind == "resume":
            return self._handle_run(job, payload, resume=True)
        if kind == "finding_transition":
            return self._handle_finding_transition(job, payload)
        if kind == "approve_action":
            return self._handle_approve_action(job, payload)
        if kind == "remediate":
            return self._handle_remediate(job, payload)
        if kind == "retest":
            return self._handle_retest(job, payload)
        raise WorkerError("UNKNOWN_JOB_KIND", kind[:64] or "missing")

    # ---- handlers ----------------------------------------------------------

    @staticmethod
    def _require(payload: dict, *keys: str) -> None:
        for key in keys:
            value = payload.get(key)
            if not isinstance(value, str) or not value.strip():
                raise WorkerError("INVALID_PAYLOAD", f"missing or invalid {key}")

    def _handle_run(self, job: dict, payload: dict, *, resume: bool) -> dict:
        self._check_lease()
        roe_doc = payload.get("roe")
        if not isinstance(roe_doc, dict):
            raise WorkerError("ROE_REQUIRED", "run job has no RoE document")
        try:
            roe = RoE.from_dict(roe_doc)
        except (KeyError, TypeError, ValueError) as exc:
            raise WorkerError("ROE_INVALID", str(exc)) from exc
        engagement_id = roe.engagement_id
        if not resume:
            run_id = str(payload.get("run_id") or new_id("run"))
        else:
            run_id = str(payload.get("run_id") or job.get("job_id") or "")
            if not run_id:
                raise WorkerError("INVALID_PAYLOAD", "resume job has no run_id")
        tenant = str(payload.get("tenant_id") or roe.tenant_id or "default")
        out_dir_value = payload.get("out_dir")
        out_dir = Path(out_dir_value) if isinstance(out_dir_value, str) and out_dir_value else self.out_root / run_id
        if ".." in out_dir.parts:
            raise WorkerError("INVALID_PAYLOAD", "out_dir must not contain '..'")
        self.out_root.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)

        # Save the original payload so the control plane can request a resume.
        self._check_lease()
        try:
            stored = dict(payload)
            stored.update({"run_id": run_id, "out_dir": str(out_dir), "tenant_id": tenant})
            self.store.put(
                "runs", f"payload:{run_id}", stored,
                tenant_id=tenant, engagement_id=engagement_id,
            )
        except Exception as exc:
            if self._is_stale(exc):
                raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease") from exc
            pass  # not fatal: the run itself can still proceed

        if self.run_scan_fn is not None:
            scan_fn = self.run_scan_fn
        else:
            from aegis.runner import run_scan as scan_fn  # type: ignore

        try:
            params = inspect.signature(scan_fn).parameters
        except (TypeError, ValueError):
            params = {}
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if params and "store" not in params and not has_var_kw:
            raise WorkerError(
                "RUNNER_STORE_UNSUPPORTED",
                "run_scan must accept a store keyword to run against the shared database",
            )
        kwargs: dict[str, Any] = {
            "roe": roe,
            "signing_key": self.signing_key(),
            "out_dir": out_dir,
            "source_asset": payload.get("source_asset") or None,
            "source_root": payload.get("source_root") or None,
            "target_url": payload.get("target_url") or None,
            "engagement_name": payload.get("engagement_name") or "controlplane-run",
            "tenant_id": tenant,
            "run_id": run_id,
            "fail_on": payload.get("fail_on") or "high",
        }
        if "store_path" in params:
            kwargs["store_path"] = None
        if "store" in params or has_var_kw:
            kwargs["store"] = self.store
        if "control" in params:
            control = self._file_control(out_dir)
            if control is not None:
                kwargs["control"] = control
        effective_encrypt = self.encrypt_evidence
        if "encrypt_evidence" in payload:
            raw_encrypt = payload.get("encrypt_evidence")
            if not isinstance(raw_encrypt, bool):
                raise WorkerError("INVALID_PAYLOAD", "encrypt_evidence must be a boolean")
            effective_encrypt = raw_encrypt
        if "encrypt_evidence" in params or has_var_kw:
            kwargs["encrypt_evidence"] = effective_encrypt
        elif effective_encrypt:
            raise WorkerError("ENCRYPTION_UNSUPPORTED", "run_scan does not accept encrypt_evidence")
        if effective_encrypt:
            # Fail before running the scan if the key cannot derive an evidence key.
            self._derive_cipher_key(required=True)
        if "evidence_root" in params or has_var_kw:
            kwargs["evidence_root"] = str(self.evidence_root)
        if "lease_check" in params or has_var_kw:
            kwargs["lease_check"] = self._check_lease
        if "engine" in params or has_var_kw:
            raw_engine = payload.get("engine")
            if raw_engine is not None:
                if raw_engine not in ("deterministic", "autonomous"):
                    raise WorkerError("INVALID_PAYLOAD", "engine must be deterministic or autonomous")
                kwargs["engine"] = raw_engine
        self._check_lease()
        try:
            result = scan_fn(**kwargs)
        except WorkerError:
            raise
        except (TypeError, ValueError) as exc:
            if self._is_stale(exc):
                raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease") from exc
            raise WorkerError("RUN_INVALID", str(exc)) from exc
        except Exception as exc:
            if self._is_stale(exc):
                raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease") from exc
            raise WorkerError("RUN_FAILED", type(exc).__name__) from exc
        self._check_lease()

        if isinstance(result, dict):
            info = {
                "run_id": result.get("run_id", run_id),
                "status": result.get("status"),
                "exit_code": result.get("exit_code"),
                "confirmed_findings": result.get("confirmed_findings"),
                "finding_ids": result.get("finding_ids", []),
                "error": result.get("error"),
            }
        else:
            info = {
                "run_id": getattr(result, "run_id", run_id),
                "status": getattr(result, "status", None),
                "exit_code": getattr(result, "exit_code", None),
                "confirmed_findings": getattr(result, "confirmed_findings", None),
                "finding_ids": list(getattr(result, "finding_ids", []) or []),
                "error": getattr(result, "error", None),
            }
        # run_scan reports lease loss as a failed result with this marker (it
        # writes no state or outputs after the lost-lease event is set).
        if info.get("error") == "STALE_FENCE_TOKEN":
            raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease")
        exit_code = info.get("exit_code")
        if exit_code in (1, 5) and info.get("status") in ("failed", "invalid", "error"):
            error = getattr(result, "error", None) if not isinstance(result, dict) else result.get("error")
            raise WorkerError("RUN_FAILED", str(error or f"exit_code={exit_code}")[:300])
        return info

    @staticmethod
    def _file_control(out_dir: Path) -> Any:
        """Return a file-backed RunControl when the runner provides one."""
        candidates: list[tuple[str, str]] = [
            ("aegis.runner", "FileRunControl"),
            ("aegis.runner", "ControlFile"),
            ("aegis.control", "FileRunControl"),
        ]
        for module_name, attr in candidates:
            try:
                mod = __import__(module_name, fromlist=[attr])
                cls = getattr(mod, attr, None)
            except Exception:
                cls = None
            if cls is None:
                continue
            control_path = out_dir / ".control.json"
            for attempt in (lambda: cls(control_path), lambda: cls(str(control_path)), lambda: cls(path=control_path)):
                try:
                    return attempt()
                except TypeError:
                    continue
        return None

    def _handle_finding_transition(self, job: dict, payload: dict) -> dict:
        self._require(payload, "finding_id", "to_status", "actor")
        if "from_status" in payload:
            expected_from = payload.get("from_status")
            if not isinstance(expected_from, str) or not expected_from.strip():
                raise WorkerError("INVALID_PAYLOAD", "from_status must be a non-empty string")
            current_doc = None
            try:
                current_doc = self.store.get("findings", str(payload["finding_id"]))
            except Exception:
                current_doc = None
            if isinstance(current_doc, dict) and str(current_doc.get("status") or "") != expected_from:
                raise WorkerError(
                    "STALE_STATE",
                    f"finding status is {current_doc.get('status')}, expected {expected_from}",
                )
        service = self.findings_service()
        try:
            from aegis.findings import FindingError
        except ImportError:  # pragma: no cover - module always exists in this repo
            FindingError = Exception  # type: ignore
        run_id = payload.get("run_id") or None
        if not isinstance(run_id, str) or not run_id.strip():
            run_id = None
        try:
            finding = service.transition(
                str(payload["finding_id"]),
                str(payload["to_status"]),
                actor=str(payload["actor"]),
                reason=str(payload.get("reason") or ""),
                run_id=run_id,
            )
        except FindingError as exc:
            raise WorkerError(getattr(exc, "code", "TRANSITION_FAILED"), str(getattr(exc, "message", exc))) from exc
        except (ValueError, TypeError) as exc:
            raise WorkerError("INVALID_PAYLOAD", str(exc)) from exc
        return {
            "finding_id": getattr(finding, "finding_id", str(payload["finding_id"])),
            "status": getattr(finding, "status", None),
            "proof_level": getattr(finding, "proof_level", None),
        }

    def _load_roe_for_engagement(self, engagement_id: str, tenant_id: str | None = None) -> RoE:
        doc = None
        try:
            doc = self.store.get("roes", engagement_id)
        except Exception:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("roe"), dict):
            doc = doc["roe"]
        if not isinstance(doc, dict):
            # Fall back to the saved payload of a run for this engagement.
            try:
                runs = self.store.list("runs", engagement_id=engagement_id)
            except Exception:
                runs = []
            for item in runs:
                if not isinstance(item, dict):
                    continue
                candidate = item.get("roe")
                if isinstance(candidate, dict):
                    try:
                        if str(candidate.get("engagement_id") or "") == engagement_id:
                            doc = candidate
                            break
                    except Exception:
                        continue
        if not isinstance(doc, dict):
            raise WorkerError("ROE_NOT_FOUND", "no approved RoE document is stored for this engagement")
        try:
            roe = RoE.from_dict(doc)
        except (KeyError, TypeError, ValueError) as exc:
            raise WorkerError("ROE_INVALID", str(exc)) from exc
        if tenant_id and roe.tenant_id != tenant_id:
            raise WorkerError("TENANT_MISMATCH", "RoE tenant does not match action tenant")
        return roe

    def _handle_approve_action(self, job: dict, payload: dict) -> dict:
        self._require(payload, "action_id", "approved_by")
        strength = str(payload.get("strength") or "standard")
        if strength not in ("standard", "strong"):
            raise WorkerError("INVALID_PAYLOAD", "strength must be standard or strong")
        ttl = payload.get("ttl_seconds", 900)
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1 or ttl > 3600:
            raise WorkerError("INVALID_PAYLOAD", "ttl_seconds must be an integer between 1 and 3600")
        try:
            doc = self.store.get("actions", str(payload["action_id"]))
        except Exception:
            doc = None
        if not isinstance(doc, dict):
            raise WorkerError("ACTION_NOT_FOUND", "action not found in the store")
        try:
            action = Action(
                id=str(doc["id"]),
                tenant_id=str(doc["tenant_id"]),
                engagement_id=str(doc["engagement_id"]),
                objective_id=str(doc.get("objective_id") or ""),
                intent_id=str(doc.get("intent_id") or ""),
                tool=str(doc["tool"]),
                parameters=dict(doc.get("parameters") or {}),
                actor=str(doc.get("actor") or "unknown"),
                created_at=str(doc.get("created_at") or utc_now()),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise WorkerError("ACTION_MALFORMED", "stored action is malformed") from exc
        roe = self._load_roe_for_engagement(action.engagement_id, action.tenant_id)
        if self.broker_factory is not None:
            broker = self.broker_factory(roe=roe, action=action)
        else:
            from aegis.broker import ActionBroker
            from aegis.tools import default_registry

            broker = ActionBroker(
                store=self.store,
                evidence_store=self.evidence_store(),
                roe=roe,
                signing_key=self.signing_key(),
                registry=default_registry(),
            )
        try:
            approval = broker.create_approval(
                action,
                approved_by=str(payload["approved_by"]),
                strength=strength,
                expires_in_seconds=ttl,
            )
        except RuntimeError as exc:
            raise WorkerError(str(exc) or "APPROVAL_FAILED", "could not sign approval") from exc
        except (ValueError, TypeError) as exc:
            raise WorkerError("APPROVAL_FAILED", str(exc)) from exc
        return {
            "approval_id": getattr(approval, "approval_id", None),
            "action_id": action.id,
            "action_hash": getattr(approval, "action_hash", None),
            "expires_at": getattr(approval, "expires_at", None),
            "strength": strength,
            "approved_by": str(payload["approved_by"]),
        }

    def _handle_remediate(self, job: dict, payload: dict) -> dict:
        self._require(payload, "finding_id", "source_asset", "source_root")
        actor = str(payload.get("actor") or "agent:remediator")
        finding_id = str(payload["finding_id"])
        source_root = str(payload["source_root"])
        source_asset = str(payload["source_asset"])
        publish = bool(payload.get("publish"))
        provider = str(payload.get("provider") or "local")
        repo = payload.get("repo") or None
        base_branch = str(payload.get("base_branch") or "main")

        if self.remediation_worker_factory is not None:
            worker = self.remediation_worker_factory(
                store=self.store, evidence_store=self.evidence_store(),
                findings=self.findings_service(), forge=None,
            )
        else:
            try:
                from aegis.remediation import RemediationWorker  # type: ignore
            except ImportError as exc:
                raise WorkerError("REMEDIATION_UNAVAILABLE", "aegis.remediation is not available") from exc
            try:
                worker = RemediationWorker(
                    self.store, self.evidence_store(), self.findings_service(),
                    work_root=self.out_root / "remediation",
                )
            except TypeError:
                worker = RemediationWorker(self.store, self.evidence_store(), self.findings_service())
        try:
            record = worker.generate(finding_id, source_root=source_root, source_asset=source_asset, actor=actor)
        except Exception as exc:
            code = getattr(exc, "code", None) or "REMEDIATION_FAILED"
            raise WorkerError(str(code), str(exc)[:300]) from exc
        if not isinstance(record, dict):
            record = dict(record or {})
        result = {
            "remediation_id": record.get("remediation_id"),
            "finding_id": finding_id,
            "status": record.get("status"),
            "files_changed": record.get("files_changed", []),
            "patch_sha256": record.get("patch_sha256"),
        }
        if publish:
            if record.get("status") != "VERIFIED":
                raise WorkerError("REMEDIATION_NOT_VERIFIED", "patch must be VERIFIED before publishing a draft PR")
            # Draft PR creation is an external side effect.  A deterministic
            # key plus a durable ledger makes a retried job return the recorded
            # PR instead of creating a second one.
            ledger = SideEffectLedger(self.store)
            key = ledger.key(
                "forge.publish", provider, str(repo or ""), base_branch,
                finding_id, str(record.get("remediation_id") or ""),
            )
            try:
                claim = ledger.begin(
                    key, "forge.publish",
                    job_id=str(job.get("job_id") or ""),
                    tenant_id=str(job.get("tenant_id") or ""),
                    engagement_id=str(job.get("engagement_id") or ""),
                    request_hash=str(record.get("patch_sha256") or ""),
                )
            except ValueError as exc:
                if getattr(exc, "code", None) == "STALE_FENCE_TOKEN":
                    raise WorkerError("STALE_FENCE_TOKEN", "job attempt lost its lease") from exc
                code = str(exc) if str(exc) in ("IDEMPOTENCY_KEY_REUSED",) else "IDEMPOTENCY_KEY_REUSED"
                raise WorkerError(code, str(exc)[:200]) from exc
            if claim.get("replayed"):
                result["publication"] = claim.get("result")
                result["status"] = "PUBLISHED"
                result["replayed"] = True
                return result
            forge = self._build_forge(provider, payload, record)
            if hasattr(worker, "forge"):
                worker.forge = forge
            try:
                published = worker.publish(
                    finding_id, remediation_id=record.get("remediation_id"),
                    repo=repo, base_branch=base_branch,
                )
                pub = published
            except Exception as exc:
                code = getattr(exc, "code", None) or "PUBLISH_FAILED"
                ledger.fail(key, str(code))
                raise WorkerError(str(code), str(exc)[:300]) from exc
            ledger.complete(key, pub)
            result["publication"] = pub
            result["status"] = "PUBLISHED"
        return result

    def _build_forge(self, provider: str, payload: dict, record: dict) -> Any:
        if provider == "github":
            token = os.environ.get("AEGIS_GITHUB_TOKEN", "")
            if not token:
                raise WorkerError("GITHUB_TOKEN_REQUIRED", "AEGIS_GITHUB_TOKEN is not set on the worker")
            repo = payload.get("repo") or ""
            try:
                from aegis.forge import GitHubDraftForge  # type: ignore
            except ImportError as exc:
                raise WorkerError("FORGE_UNAVAILABLE", "aegis.forge is not available") from exc
            return GitHubDraftForge(
                token=token, repo=str(repo),
                base_branch=str(payload.get("base_branch") or "main"),
            )
        if provider == "local":
            try:
                from aegis.forge import LocalGitForge  # type: ignore
            except ImportError as exc:
                raise WorkerError("FORGE_UNAVAILABLE", "aegis.forge is not available") from exc
            worktree = record.get("worktree_dir") or record.get("worktree") or self.out_root
            try:
                return LocalGitForge(worktree, out_dir=worktree)
            except TypeError:
                return LocalGitForge(worktree)
        raise WorkerError("INVALID_PAYLOAD", "provider must be local or github")

    def _handle_retest(self, job: dict, payload: dict) -> dict:
        self._require(payload, "finding_id", "source_asset", "source_root")
        finding_id = str(payload["finding_id"])
        actor = str(payload.get("actor") or "agent:retester")
        try:
            finding_doc = self.store.get("findings", finding_id)
        except Exception:
            finding_doc = None
        if not isinstance(finding_doc, dict):
            raise WorkerError("FINDING_NOT_FOUND", "finding not found in the store")
        engagement_id = str(finding_doc.get("engagement_id") or "")
        tenant_id = str(finding_doc.get("tenant_id") or "default")
        roe = self._load_roe_for_engagement(engagement_id, tenant_id)
        if self.retest_worker_factory is not None:
            worker = self.retest_worker_factory(
                store=self.store, evidence_store=self.evidence_store(),
                findings=self.findings_service(), roe=roe, signing_key=self.signing_key(),
            )
        else:
            try:
                from aegis.retest import RetestWorker  # type: ignore
            except ImportError as exc:
                raise WorkerError("RETEST_UNAVAILABLE", "aegis.retest is not available") from exc
            worker = RetestWorker(
                self.store, self.evidence_store(), self.findings_service(),
                roe=roe, signing_key=self.signing_key(),
            )
        out_dir = payload.get("out_dir") or str(self.out_root / "retests" / finding_id)
        kwargs: dict[str, Any] = {
            "source_root": str(payload["source_root"]),
            "source_asset": str(payload["source_asset"]),
            "out_dir": out_dir,
            "actor": actor,
        }
        if payload.get("run_id"):
            kwargs["run_id"] = str(payload["run_id"])
        if payload.get("environment_digest"):
            kwargs["environment_digest"] = str(payload["environment_digest"])
        try:
            sig = inspect.signature(worker.retest).parameters
            accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.values())
            if payload.get("target_url") and ("target_url" in sig or accepts_var_kw):
                kwargs["target_url"] = str(payload["target_url"])
        except (TypeError, ValueError):
            pass
        try:
            result = worker.retest(finding_id, **kwargs)
        except Exception as exc:
            code = getattr(exc, "code", None) or "RETEST_FAILED"
            raise WorkerError(str(code), str(exc)[:300]) from exc
        if not isinstance(result, dict):
            result = dict(result or {})
        return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m aegis.worker",
        description="AEGIS control-plane queue worker. " + AUTHORIZED_USE,
    )
    parser.add_argument("--dsn", required=True, help="PostgreSQL connection URL for the shared store")
    parser.add_argument("--key", required=True, help="operator signing key file (0600)")
    parser.add_argument("--out-root", default="runs", help="directory for run outputs and evidence")
    parser.add_argument("--evidence-root", default=None, help="shared evidence store directory (default: <out-root>/evidence-store)")
    parser.add_argument("--worker-id", default=None, help="worker identifier used when claiming jobs")
    parser.add_argument("--once", action="store_true", help="process at most one job and exit")
    parser.add_argument("--poll-interval", type=float, default=1.0, help="seconds between polls when idle")
    parser.add_argument(
        "--encrypt-evidence",
        action="store_true",
        help="default for run jobs: encrypt evidence at rest with a key derived from the signing key "
        "(a job payload encrypt_evidence true/false overrides this default)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "worker":
        args_list = args_list[1:]
    parser = build_parser()
    try:
        args = parser.parse_args(args_list)
    except SystemExit as exc:
        return 2 if exc.code not in (0, None) else 0
    if args.poll_interval <= 0 or args.poll_interval > 60:
        _log("error", "invalid --poll-interval")
        return 2
    # Production preflight: fail closed before opening the database, loading a
    # key, or claiming work when native crypto/seccomp isolation is required but
    # unavailable.  Development/test mode is a no-op.
    try:
        ensure_native_crypto_ready()
        ensure_sandbox_ready()
    except (CryptoError, SandboxUnavailable) as exc:
        _log("error", "runtime preflight failed", error=getattr(exc, "code", type(exc).__name__))
        return 2
    try:
        from aegis.pgstore import PostgresStore  # type: ignore
    except Exception:
        _log("error", "PostgresStore is unavailable (install psycopg and aegis.pgstore)")
        return 2
    try:
        store = PostgresStore(args.dsn)
    except Exception as exc:
        _log("error", "could not open the database", error=type(exc).__name__)
        return 1
    runner: JobRunner | None = None
    try:
        signing_key = load_signing_key_any(args.key)
    except (OSError, ValueError) as exc:
        _log("error", "could not load signing key", error=str(exc)[:120])
        store.close()
        return 2
    try:
        runner = JobRunner(
            store,
            signing_key=signing_key,
            out_root=args.out_root,
            evidence_root=args.evidence_root,
            encrypt_evidence=args.encrypt_evidence,
            worker_id=args.worker_id,
        )
        _log("info", "worker started", worker_id=runner.worker_id, once=args.once)
        return runner.run_forever(once=args.once, poll_interval=args.poll_interval)
    except KeyboardInterrupt:
        _log("info", "worker stopped")
        return 0
    except WorkerError as exc:
        _log("error", "worker failed", error=exc.code)
        return 1
    except Exception as exc:
        _log("error", "worker failed", error=type(exc).__name__)
        return 1
    finally:
        try:
            store.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
