#!/usr/bin/env python3
"""Bounded deterministic fuzz runner for AEGIS v2 (V2-14).

Replays every committed crash record, runs the versioned seed corpora, then
applies bounded deterministic mutations until the wall-clock or case budget is
exhausted.  Any unexpected exception is recorded as a crash file under
``fuzz/crashes/`` and makes the process exit non-zero.

Stdlib only. No network. Loopback/local parsers only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

CORPUS_VERSION = 1
DEFAULT_CORPORA_DIR = Path(__file__).resolve().parent / "corpora"
DEFAULT_CRASHES_DIR = Path(__file__).resolve().parent / "crashes"
MAX_CASE_BYTES = 8192
MAX_CASES_DEFAULT = 1000

# Test-only synthetic material for the crypto target. Not secrets.
_FUZZ_SEED = bytes(range(32))
_FUZZ_AEAD_KEY = bytes([0x5A]) * 32


def _url_scope(data: bytes) -> None:
    from aegis.scope import (
        ScopeMatcher,
        canonical_host,
        parse_url,
        validate_relative_path,
    )

    text = data.decode("utf-8", errors="replace")
    parse_url(text)
    canonical_host(text)
    validate_relative_path(text)
    matcher = ScopeMatcher(
        ["127.0.0.1", "localhost", "*.example.test", "repo:local/*", "10.0.0.0/8"],
        ["secret.example.test", "169.254.169.254"],
    )
    matcher.check(text)
    matcher.check_url(text)
    for pattern in (text, "http://" + text, "method:" + text, "repo:" + text):
        try:
            ScopeMatcher([pattern], []).check_url("http://127.0.0.1/")
        except Exception:
            # Invalid pattern syntax is expected to fail closed at construction
            # or check time only via documented error types; re-raise anything
            # unexpected.
            raise


class _RegistryProbe:
    """Minimal registry view for the MCP server target (no broker execution)."""

    def __init__(self) -> None:
        from aegis.tools import default_registry

        self._registry = default_registry()

    def get(self, name: str) -> Any:
        return self._registry.get(name)

    def manifests(self) -> list[Any]:
        return list(self._registry.manifests())


def _build_mcp_server() -> Any:
    from aegis.mcp import MCPServer

    return MCPServer(
        _RegistryProbe(),
        lambda: None,
        ["code.scan"],
        require_initialize=False,
    )


_MCP_SERVER: Any = None


def _jsonrpc(data: bytes) -> None:
    global _MCP_SERVER
    if _MCP_SERVER is None:
        _MCP_SERVER = _build_mcp_server()
    text = data[:1_000_000].decode("utf-8", errors="replace")
    if not text.strip():
        return
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return
    try:
        _MCP_SERVER.handle(parsed)
    except RecursionError:
        # Resource-limit failure closed by the interpreter; not a silent crash.
        return


def _manifest(data: bytes) -> None:
    from aegis.evidence import EvidenceStore

    with tempfile.TemporaryDirectory(prefix="aegis_fuzz_") as tmp:
        root = Path(tmp)
        try:
            (root / "manifest.json").write_bytes(data[:MAX_CASE_BYTES])
        except OSError:
            return
        result = EvidenceStore.verify_bundle(
            root,
            key=_FUZZ_AEAD_KEY,
            cipher_key=_FUZZ_AEAD_KEY,
        )
        if not isinstance(result, dict) or "valid" not in result:
            raise AssertionError("verify_bundle did not return a result object")


def _crypto(data: bytes) -> None:
    from aegis.crypto import CryptoError, aead_decrypt, ed25519_public_key, ed25519_verify

    pub = ed25519_public_key(_FUZZ_SEED, backend="pure")
    ed25519_verify(pub, data[:256], data[:64] if len(data) >= 64 else b"")
    ed25519_verify(pub, data[:256], b"\x00" * 64)
    ed25519_verify(b"", data[:64], b"")
    for key in (b"", b"short", _FUZZ_AEAD_KEY):
        try:
            aead_decrypt(key, data[:512], aad=b"aegis-fuzz")
        except CryptoError:
            pass


TARGETS: dict[str, Callable[[bytes], None]] = {
    "url_scope": _url_scope,
    "jsonrpc": _jsonrpc,
    "manifest": _manifest,
    "crypto": _crypto,
}


class FuzzError(Exception):
    """Structural problem in corpora, crash files, or CLI arguments."""


def load_corpora(corpora_dir: Path) -> list[dict[str, Any]]:
    directory = Path(corpora_dir)
    if not directory.is_dir():
        raise FuzzError(f"corpora directory not found: {directory}")
    items: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise FuzzError(f"invalid corpus file {path.name}: {type(exc).__name__}") from exc
        if not isinstance(raw, dict):
            raise FuzzError(f"corpus file must be an object: {path.name}")
        if raw.get("corpus_version") != CORPUS_VERSION:
            raise FuzzError(f"unsupported corpus_version in {path.name}")
        target = raw.get("target")
        if not isinstance(target, str) or target not in TARGETS:
            raise FuzzError(f"unknown target in {path.name}: {target!r}")
        cases = raw.get("cases")
        if not isinstance(cases, list) or not all(isinstance(c, str) for c in cases):
            raise FuzzError(f"cases must be a list of strings in {path.name}")
        items.append(
            {
                "file": path.name,
                "corpus_version": CORPUS_VERSION,
                "target": target,
                "cases": [c.encode("utf-8") for c in cases],
            }
        )
    if not items:
        raise FuzzError(f"no corpus files in {directory}")
    return items


def save_crash(
    crashes_dir: Path,
    *,
    target: str,
    payload: bytes,
    error: str,
) -> Path:
    directory = Path(crashes_dir)
    directory.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(bytes([0]) + target.encode("utf-8") + payload).hexdigest()[:16]
    path = directory / f"crash-{digest}.json"
    record = {
        "corpus_version": CORPUS_VERSION,
        "target": target,
        "payload_hex": payload.hex(),
        "error": error[:500],
        "reproduce": f"python3 fuzz/run_fuzz.py --replay fuzz/crashes/{path.name}",
    }
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def replay_crashes(crashes_dir: Path, target_map: dict[str, Callable[[bytes], None]] | None = None) -> tuple[int, int]:
    """Replay committed crash records. Returns (replayed, failed)."""
    directory = Path(crashes_dir)
    if not directory.is_dir():
        return 0, 0
    targets = target_map or TARGETS
    replayed = 0
    failed = 0
    for path in sorted(directory.glob("crash-*.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            failed += 1
            print(f"crash record unreadable: {path.name}", file=sys.stderr)
            continue
        target = record.get("target")
        payload_hex = record.get("payload_hex")
        if (
            record.get("corpus_version") != CORPUS_VERSION
            or not isinstance(target, str)
            or target not in targets
            or not isinstance(payload_hex, str)
        ):
            failed += 1
            print(f"crash record invalid: {path.name}", file=sys.stderr)
            continue
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError:
            failed += 1
            print(f"crash record payload invalid: {path.name}", file=sys.stderr)
            continue
        replayed += 1
        try:
            targets[target](payload)
        except Exception as exc:
            failed += 1
            print(
                f"crash replay failed ({path.name}): {target}: {type(exc).__name__}: {exc}",
                file=sys.stderr,
            )
    return replayed, failed


def replay_file(
    crash_file: str | Path, target_map: dict[str, Callable[[bytes], None]] | None = None
) -> int:
    path = Path(crash_file)
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"cannot read crash record: {path}: {type(exc).__name__}", file=sys.stderr)
        return 2
    targets = target_map or TARGETS
    target = record.get("target")
    payload_hex = record.get("payload_hex")
    if (
        record.get("corpus_version") != CORPUS_VERSION
        or not isinstance(target, str)
        or target not in targets
        or not isinstance(payload_hex, str)
    ):
        print("crash record is invalid", file=sys.stderr)
        return 2
    try:
        payload = bytes.fromhex(payload_hex)
    except ValueError:
        print("crash record payload is not hex", file=sys.stderr)
        return 2
    try:
        targets[target](payload)
    except Exception as exc:
        print(f"{path.name}: {target}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(f"{path.name}: replay OK ({target})")
    return 0


_MUTATION_ALPHABET = (
    b" \t\r\n\x00\x7f/\\?#@:%[](){}<>\'\"`|^&;=$*+.-\x80\xff"
)
_MUTATION_FRAGMENTS = (
    b"../",
    b"%2e%2e/",
    b"http://",
    b"https://",
    b"edge:",
    b"\\u0000",
    b"{{",
    b"}}",
    b"\x00" * 8,
    b"A" * 64,
)


def mutate(payload: bytes, rng: random.Random) -> bytes:
    data = bytearray(payload[:MAX_CASE_BYTES])
    operations = rng.randint(1, 4)
    for _ in range(operations):
        choice = rng.randrange(6)
        if choice == 0 and data:
            # Flip one byte.
            idx = rng.randrange(len(data))
            data[idx] ^= 1 << rng.randrange(8)
        elif choice == 1 and data:
            # Delete a slice.
            idx = rng.randrange(len(data))
            end = min(len(data), idx + rng.randint(1, 8))
            del data[idx:end]
        elif choice == 2 and len(data) < MAX_CASE_BYTES:
            # Insert random bytes.
            idx = rng.randrange(len(data) + 1)
            chunk = bytes(rng.choice(_MUTATION_ALPHABET) for _ in range(rng.randint(1, 6)))
            data[idx:idx] = chunk
        elif choice == 3 and len(data) < MAX_CASE_BYTES:
            # Insert a structural fragment.
            idx = rng.randrange(len(data) + 1)
            data[idx:idx] = rng.choice(_MUTATION_FRAGMENTS)
        elif choice == 4 and data:
            # Truncate.
            data = data[: rng.randrange(len(data) + 1)]
        else:
            # Duplicate a slice.
            if data and len(data) < MAX_CASE_BYTES:
                idx = rng.randrange(len(data))
                end = min(len(data), idx + rng.randint(1, 16))
                chunk = bytes(data[idx:end])[: MAX_CASE_BYTES - len(data)]
                data.extend(chunk)
    return bytes(data[:MAX_CASE_BYTES])


def run(
    *,
    seconds: float = 2.0,
    seed: int = 0,
    max_cases: int = MAX_CASES_DEFAULT,
    corpora_dir: str | Path = DEFAULT_CORPORA_DIR,
    crashes_dir: str | Path = DEFAULT_CRASHES_DIR,
    target_map: dict[str, Callable[[bytes], None]] | None = None,
    replay_committed: bool = True,
) -> dict[str, Any]:
    targets = target_map or TARGETS
    corpora = load_corpora(Path(corpora_dir))
    replayed = 0
    replay_failed = 0
    if replay_committed:
        replayed, replay_failed = replay_crashes(Path(crashes_dir), targets)
        if replay_failed:
            return {
                "corpus_version": CORPUS_VERSION,
                "replayed": replayed,
                "replay_failed": replay_failed,
                "cases_run": 0,
                "crashes": [],
                "seconds": 0.0,
                "ok": False,
            }

    crashes: list[dict[str, Any]] = []
    cases_run = 0
    mutations_run = 0
    seeds_run = 0
    started = time.monotonic()

    def execute(target: str, payload: bytes) -> bool:
        nonlocal cases_run
        cases_run += 1
        try:
            targets[target](payload)
            return True
        except Exception as exc:
            path = save_crash(
                Path(crashes_dir),
                target=target,
                payload=payload,
                error=f"{type(exc).__name__}: {exc}",
            )
            crashes.append(
                {
                    "target": target,
                    "error": f"{type(exc).__name__}: {exc}",
                    "payload_hex": payload.hex(),
                    "crash_file": str(path),
                }
            )
            return False

    # Seed corpus always runs, even with a zero time budget.
    for corpus in corpora:
        target = corpus["target"]
        if target not in targets:
            raise FuzzError(f"target {target!r} is not available")
        for payload in corpus["cases"]:
            execute(target, payload)
            seeds_run += 1
            if cases_run >= max_cases:
                break
        if cases_run >= max_cases:
            break

    rng = random.Random(seed)
    deadline = started + max(0.0, float(seconds))
    seed_payloads: list[tuple[str, bytes]] = []
    for corpus in corpora:
        if corpus["target"] in targets:
            seed_payloads.extend((corpus["target"], payload) for payload in corpus["cases"])
    while seed_payloads and cases_run < max_cases and time.monotonic() < deadline:
        target, base = rng.choice(seed_payloads)
        payload = mutate(base, rng)
        execute(target, payload)
        mutations_run += 1

    elapsed = round(time.monotonic() - started, 4)
    return {
        "corpus_version": CORPUS_VERSION,
        "corpora": len(corpora),
        "seeds_run": seeds_run,
        "mutations_run": mutations_run,
        "cases_run": cases_run,
        "replayed": replayed,
        "replay_failed": replay_failed,
        "crashes": crashes,
        "seconds": elapsed,
        "ok": not crashes and not replay_failed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run bounded deterministic AEGIS fuzzing.")
    parser.add_argument("--seconds", type=float, default=2.0, help="mutation time budget in seconds")
    parser.add_argument("--seed", type=int, default=0, help="deterministic PRNG seed")
    parser.add_argument("--max-cases", type=int, default=MAX_CASES_DEFAULT, help="maximum cases to run")
    parser.add_argument("--corpora-dir", default=str(DEFAULT_CORPORA_DIR))
    parser.add_argument("--crashes-dir", default=str(DEFAULT_CRASHES_DIR))
    parser.add_argument("--json", default="", help="optional path for the JSON summary")
    parser.add_argument("--replay", default="", help="replay one crash record and exit")
    args = parser.parse_args(argv)

    if args.max_cases < 1:
        print("max-cases must be >= 1", file=sys.stderr)
        return 2
    if args.seconds < 0:
        print("seconds must be >= 0", file=sys.stderr)
        return 2
    if args.replay:
        return replay_file(args.replay)
    try:
        summary = run(
            seconds=args.seconds,
            seed=args.seed,
            max_cases=args.max_cases,
            corpora_dir=args.corpora_dir,
            crashes_dir=args.crashes_dir,
        )
    except FuzzError as exc:
        print(f"FUZZ_CONFIG_ERROR: {exc}", file=sys.stderr)
        return 2
    output = json.dumps(summary, ensure_ascii=False, sort_keys=True)
    if args.json:
        try:
            Path(args.json).write_text(output + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"cannot write summary: {type(exc).__name__}", file=sys.stderr)
            return 2
    print(output)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
