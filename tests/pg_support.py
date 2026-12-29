"""Shared PostgreSQL test helper for AEGIS v1.0 tests.

Uses ``pgserver`` (PostgreSQL 16 + pgvector) when it is installed, for example with
``.tools/venv/bin/python``.  With the system Python the helper returns ``None`` and
tests skip cleanly.  An existing server can be used with ``AEGIS_TEST_PG_DSN``.
"""
from __future__ import annotations

import atexit
import os
import shutil
import tempfile

try:  # optional test dependencies
    import psycopg  # noqa: F401
    import pgserver  # type: ignore

    PG_AVAILABLE = True
except Exception:  # pragma: no cover - depends on environment
    pgserver = None  # type: ignore
    PG_AVAILABLE = False

_DSN: str | None = None
_STARTED = False
_SERVER = None
_TMPDIR: str | None = None
_FAILED_REASON: str | None = None


def _cleanup() -> None:
    global _SERVER, _TMPDIR
    if _SERVER is not None:
        try:
            _SERVER.cleanup()
        except Exception:
            pass
        _SERVER = None
    if _TMPDIR is not None:
        shutil.rmtree(_TMPDIR, ignore_errors=True)
        _TMPDIR = None


def _start() -> str | None:
    global _DSN, _STARTED, _SERVER, _TMPDIR, _FAILED_REASON
    if _STARTED:
        return _DSN
    _STARTED = True
    env_dsn = os.environ.get("AEGIS_TEST_PG_DSN")
    if env_dsn:
        _DSN = env_dsn
        return _DSN
    if not PG_AVAILABLE or pgserver is None:
        _FAILED_REASON = "pgserver or psycopg is not installed"
        return None
    try:
        os.environ.setdefault("XDG_RUNTIME_DIR", tempfile.gettempdir())
        _TMPDIR = tempfile.mkdtemp(prefix="aegis-pg-")
        pgdata = os.path.join(_TMPDIR, "pgdata")
        _SERVER = pgserver.get_server(pgdata, cleanup_mode="delete")
        _DSN = _SERVER.get_uri()
        atexit.register(_cleanup)
    except Exception as exc:  # pragma: no cover - depends on environment
        _FAILED_REASON = f"{type(exc).__name__}: {exc}"
        _cleanup()
        _DSN = None
    return _DSN


def pg_dsn() -> str | None:
    """Return a DSN for a running test PostgreSQL server, or None if unavailable."""
    return _start()


def get_dsn() -> str | None:
    """Alias for :func:`pg_dsn`."""
    return pg_dsn()


def unavailable_reason() -> str | None:
    """Reason the test server is unavailable, if any."""
    if pg_dsn() is None:
        return _FAILED_REASON or "PostgreSQL test server unavailable"
    return None


def stop_pg() -> None:
    """Stop the test server early (also runs at interpreter exit)."""
    _cleanup()


__all__ = ["PG_AVAILABLE", "pg_dsn", "get_dsn", "stop_pg", "unavailable_reason"]
