"""Deterministic loop, stall, and hard-budget supervision for AEGIS agents."""
from __future__ import annotations

from typing import Any, Callable

from aegis.models import Action, SupervisionDecision, canonical_json, sha256_hex, utc_now
from aegis.policy import normalize_action


def action_fingerprint(action: Action) -> str:
    """Stable fingerprint of the normalized action (tool + normalized parameters)."""
    try:
        normalized = normalize_action(action)
    except Exception:
        normalized = {
            "tool": getattr(action, "tool", ""),
            "parameters": getattr(action, "parameters", {}),
        }
    return "sha256:" + sha256_hex(canonical_json(normalized))


class Supervisor:
    """Hard limits with persisted state.

    Limits are maxima: at most ``max_actions`` actions are allowed and the
    next ``check_action`` terminates.  At most ``max_identical_actions``
    executions of one fingerprint are allowed; the next attempt terminates.
    Fingerprint frequency is counted across the whole run (not only
    consecutively), so alternating loops are caught too.
    """

    def __init__(
        self,
        *,
        max_identical_actions: int = 3,
        max_actions: int = 100,
        max_turns_without_progress: int = 4,
        max_tokens: int = 250000,
        max_wall_seconds: float = 3600.0,
        max_cost_usd: float = 5.0,
        now_fn: Callable[[], float] | None = None,
        persist_hook: Callable[[dict], None] | None = None,
    ):
        self.max_identical_actions = int(max_identical_actions)
        self.max_actions = int(max_actions)
        self.max_turns_without_progress = int(max_turns_without_progress)
        self.max_tokens = int(max_tokens)
        self.max_wall_seconds = float(max_wall_seconds)
        self.max_cost_usd = float(max_cost_usd)
        self.now_fn = now_fn
        self.persist_hook = persist_hook

        self.started_at: float = self._now()
        self.actions_seen: int = 0  # allowed executions so far
        self.fingerprint_counts: dict[str, int] = {}  # allowed executions per fingerprint
        self.turns_without_progress: int = 0
        self.seen_evidence_digests: list[str] = []
        self.tokens_used: int = 0
        self.cost_usd: float = 0.0
        self.interventions: list[dict] = []
        self.terminated: bool = False
        self.termination_reason: str | None = None
        self._loading: bool = False
        self._persist()

    # -- state helpers -------------------------------------------------------

    def _now(self) -> float:
        if self.now_fn is not None:
            value = self.now_fn()
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return float(value)
            raise TypeError("now_fn must return epoch seconds")
        import time

        return time.time()

    def _persist(self) -> None:
        if self._loading or self.persist_hook is None:
            return
        try:
            self.persist_hook(self.to_dict())
        except Exception:
            # Persistence is the caller's duty to verify; supervision logic
            # must not crash because a hook failed.
            pass

    def _record_intervention(
        self,
        kind: str,
        message: str,
        *,
        reason: str | None = None,
        fingerprint: str = "",
        duplicate_count: int = 0,
    ) -> dict:
        entry = {
            "type": kind,
            "message": message,
            "reason": reason,
            "fingerprint": fingerprint,
            "duplicate_count": duplicate_count,
            "at": utc_now(),
        }
        self.interventions.append(entry)
        return entry

    def _terminate(self, reason: str, message: str, *, fingerprint: str = "", duplicate_count: int = 0) -> SupervisionDecision:
        self.terminated = True
        self.termination_reason = reason
        self._record_intervention(
            "termination",
            message,
            reason=reason,
            fingerprint=fingerprint,
            duplicate_count=duplicate_count,
        )
        self._persist()
        return SupervisionDecision(
            terminate=True,
            reason=reason,
            duplicate_count=duplicate_count,
            intervention=message,
            fingerprint=fingerprint,
        )

    # -- API -----------------------------------------------------------------

    def check_action(self, action: Action) -> SupervisionDecision:
        """Decide whether one more action may run."""
        if self.terminated:
            return SupervisionDecision(
                terminate=True,
                reason=self.termination_reason,
                intervention="supervisor already terminated",
                fingerprint=action_fingerprint(action),
            )
        fingerprint = action_fingerprint(action)
        if self.actions_seen >= self.max_actions:
            return self._terminate(
                "ACTION_BUDGET_EXCEEDED",
                f"action budget reached ({self.max_actions})",
                fingerprint=fingerprint,
                duplicate_count=self.fingerprint_counts.get(fingerprint, 0),
            )
        count = self.fingerprint_counts.get(fingerprint, 0)
        if count >= self.max_identical_actions:
            return self._terminate(
                "LOOP_DETECTED",
                f"identical action repeated more than {self.max_identical_actions} times",
                fingerprint=fingerprint,
                duplicate_count=count + 1,
            )
        new_count = count + 1
        self.fingerprint_counts[fingerprint] = new_count
        self.actions_seen += 1
        intervention: str | None = None
        if new_count == 2:
            intervention = "duplicate action detected (2nd identical attempt)"
            self._record_intervention(
                "intervention",
                intervention,
                fingerprint=fingerprint,
                duplicate_count=new_count,
            )
        self._persist()
        return SupervisionDecision(
            terminate=False,
            reason=None,
            duplicate_count=new_count,
            intervention=intervention,
            fingerprint=fingerprint,
        )

    def record_progress(self, evidence_digest: str | None) -> None:
        """A never-seen evidence digest resets the stall counter; anything else increments it."""
        if isinstance(evidence_digest, str) and evidence_digest and evidence_digest not in self.seen_evidence_digests:
            self.seen_evidence_digests.append(evidence_digest)
            self.turns_without_progress = 0
        else:
            self.turns_without_progress += 1
        self._persist()

    def check_stall(self) -> SupervisionDecision:
        if self.terminated:
            return SupervisionDecision(terminate=True, reason=self.termination_reason, intervention="supervisor already terminated")
        if self.turns_without_progress > self.max_turns_without_progress:
            return self._terminate(
                "STALL_DETECTED",
                f"no new evidence for {self.turns_without_progress} turns (limit {self.max_turns_without_progress})",
            )
        return SupervisionDecision(terminate=False, reason=None)

    def record_tokens(self, count: int) -> None:
        self.tokens_used += max(0, int(count))
        self._persist()

    def record_cost(self, usd: float) -> None:
        self.cost_usd += max(0.0, float(usd))
        self._persist()

    def check_limits(self) -> SupervisionDecision:
        if self.terminated:
            return SupervisionDecision(terminate=True, reason=self.termination_reason, intervention="supervisor already terminated")
        if self.tokens_used >= self.max_tokens:
            return self._terminate("TOKEN_BUDGET_EXCEEDED", f"token budget reached ({self.max_tokens})")
        if self.cost_usd >= self.max_cost_usd:
            return self._terminate("COST_BUDGET_EXCEEDED", f"cost budget reached ({self.max_cost_usd} USD)")
        elapsed = self._now() - self.started_at
        if elapsed >= self.max_wall_seconds:
            return self._terminate("WALL_TIME_EXCEEDED", f"wall time budget reached ({self.max_wall_seconds:.0f}s)")
        return SupervisionDecision(terminate=False, reason=None)

    # -- persistence ---------------------------------------------------------

    def to_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "limits": {
                "max_identical_actions": self.max_identical_actions,
                "max_actions": self.max_actions,
                "max_turns_without_progress": self.max_turns_without_progress,
                "max_tokens": self.max_tokens,
                "max_wall_seconds": self.max_wall_seconds,
                "max_cost_usd": self.max_cost_usd,
            },
            "started_at": self.started_at,
            "actions_seen": self.actions_seen,
            "fingerprint_counts": dict(self.fingerprint_counts),
            "turns_without_progress": self.turns_without_progress,
            "seen_evidence_digests": list(self.seen_evidence_digests),
            "tokens_used": self.tokens_used,
            "cost_usd": self.cost_usd,
            "interventions": list(self.interventions),
            "terminated": self.terminated,
            "termination_reason": self.termination_reason,
        }

    @classmethod
    def from_dict(
        cls,
        data: dict[str, Any],
        *,
        now_fn: Callable[[], float] | None = None,
        persist_hook: Callable[[dict], None] | None = None,
        overrides: dict[str, Any] | None = None,
    ) -> "Supervisor":
        """Restore persisted state.  ``overrides`` can tighten limits."""
        source = dict(data or {})
        limits = dict(source.get("limits") or {})
        if overrides:
            limits.update({k: v for k, v in overrides.items() if v is not None})
        sup = cls(now_fn=now_fn, **{k: limits[k] for k in (
            "max_identical_actions",
            "max_actions",
            "max_turns_without_progress",
            "max_tokens",
            "max_wall_seconds",
            "max_cost_usd",
        ) if k in limits})
        sup._loading = True
        try:
            sup.started_at = float(source.get("started_at", sup.started_at))
            sup.actions_seen = int(source.get("actions_seen", 0))
            sup.fingerprint_counts = {str(k): int(v) for k, v in (source.get("fingerprint_counts") or {}).items()}
            sup.turns_without_progress = int(source.get("turns_without_progress", 0))
            sup.seen_evidence_digests = [str(x) for x in (source.get("seen_evidence_digests") or [])]
            sup.tokens_used = int(source.get("tokens_used", 0))
            sup.cost_usd = float(source.get("cost_usd", 0.0))
            sup.interventions = list(source.get("interventions") or [])
            sup.terminated = bool(source.get("terminated", False))
            sup.termination_reason = source.get("termination_reason")
        finally:
            sup._loading = False
            sup.persist_hook = persist_hook
        return sup


__all__ = ["Supervisor", "action_fingerprint"]
