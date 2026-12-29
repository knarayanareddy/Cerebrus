"""Watch mode: rerun a scan when the watched inputs change.

The loop is deliberately small and synchronous.  ``WatchLoop.run()`` yields one
dict per poll cycle; ``run_once`` only runs on the first cycle and when the
state function returns a new value.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Callable, Iterator


def source_state(root: str | Path) -> str:
    """Digest of a source tree, using the runner's skip rules."""
    try:
        from aegis.runner import _source_digest

        return _source_digest(Path(root))
    except Exception:
        return ""


class WatchLoop:
    """Poll ``state_fn`` and run ``run_once`` on the first cycle and each change."""

    def __init__(
        self,
        run_once: Callable[[], Any],
        *,
        state_fn: Callable[[], str],
        interval: float = 5.0,
        max_cycles: int | None = None,
        sleep: Callable[[float], None] = time.sleep,
        now_fn: Callable[[], str] | None = None,
    ) -> None:
        if interval <= 0:
            raise ValueError("interval must be positive")
        if max_cycles is not None and max_cycles <= 0:
            raise ValueError("max_cycles must be positive or None")
        self.run_once = run_once
        self.state_fn = state_fn
        self.interval = float(interval)
        self.max_cycles = max_cycles
        self.sleep = sleep
        self.now_fn = now_fn

    def run(self) -> Iterator[dict]:
        cycle = 0
        last_state: str | None = None
        while self.max_cycles is None or cycle < self.max_cycles:
            cycle += 1
            changed = cycle == 1
            state_error: str | None = None
            try:
                state = self.state_fn()
            except Exception as exc:  # a broken state probe must not crash watch
                state = None
                state_error = f"{type(exc).__name__}: {exc}"[:200]
            else:
                changed = cycle == 1 or (last_state is not None and state != last_state)
            result: Any = None
            error: str | None = None
            if changed:
                try:
                    result = self.run_once()
                except Exception as exc:  # never crash the loop
                    error = f"{type(exc).__name__}: {exc}"[:300]
            if state is not None:
                last_state = state
            entry: dict[str, Any] = {
                "cycle": cycle,
                "changed": bool(changed),
                "result": result,
                "state": state,
                "at": self.now_fn() if self.now_fn is not None else None,
            }
            if state_error:
                entry["state_error"] = state_error
            if error:
                entry["error"] = error
            yield entry
            if self.max_cycles is None or cycle < self.max_cycles:
                self.sleep(self.interval)


__all__ = ["WatchLoop", "source_state"]
