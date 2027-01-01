"""Command line interface for AEGIS (Cerebrus).

All commands are for authorized testing only.  Machine-readable JSON goes to
stdout; errors go to stderr.  Invalid input exits with code 5.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.broker import ActionBroker
from aegis.crypto import (
    CryptoError,
    SigningKey,
    aead_decrypt,
    derive_key,
    ensure_native_crypto_ready,
    generate_signing_key,
    load_signing_key,
    save_signing_key,
)
from aegis.evidence import EvidenceStore
from aegis.models import EXIT_INCOMPLETE, EXIT_INVALID, RoE, new_id, parse_ts, utc_now
from aegis.roe import approve_roe, revoke_roe, roe_hash, verify_roe
from aegis.runner import FileRunControl, run_scan
from aegis.sandbox import SandboxUnavailable, ensure_sandbox_ready
from aegis.scope import extract_host
from aegis.store import Store
from aegis.telemetry import Telemetry
from aegis.tools import default_registry
from aegis.viewer import start_viewer

AUTHORIZED_USE = "Authorized use only: test systems you own or have explicit written permission to assess."
DEFAULT_TOOLS = ["source.list", "source.read", "code.scan", "http.observe"]
DEFAULT_MCP_TOOLS = ["source.list", "source.read", "code.scan"]
KEY_SCHEMES = ("ed25519", "hmac-sha256")
MAX_JSON_BYTES = 2_000_000


class _Parser(argparse.ArgumentParser):
    """ArgumentParser that exits with EXIT_INVALID (5) on bad input."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("formatter_class", argparse.RawDescriptionHelpFormatter)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_INVALID)


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="python3 -m aegis",
        description="AEGIS: authorized, evidence-first assessment platform.",
        epilog=AUTHORIZED_USE,
    )
    parser.add_argument("--version", action="version", version=f"aegis {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    # ---- scope -------------------------------------------------------------
    scope = sub.add_parser("scope", help="create, approve, revoke, and validate Rules of Engagement", epilog=AUTHORIZED_USE)
    scope_sub = scope.add_subparsers(dest="scope_command", metavar="ACTION")

    p_init = scope_sub.add_parser("init", help="write a DRAFT RoE and create the signing key if missing", epilog=AUTHORIZED_USE)
    p_init.add_argument("--out", required=True, help="path for the DRAFT RoE JSON")
    p_init.add_argument("--key", required=True, help="operator signing key file (created 0600 if missing)")
    p_init.add_argument("--key-scheme", default="ed25519", choices=list(KEY_SCHEMES),
                        help="signing key type for a new key (default: ed25519)")
    p_init.add_argument("--engagement-id", default="eng_lab")
    p_init.add_argument("--tenant", default="default")
    p_init.add_argument("--include", action="append", default=[], help="in-scope pattern (repeatable)")
    p_init.add_argument("--exclude", action="append", default=[], help="out-of-scope pattern (repeatable)")
    p_init.add_argument("--hours", type=int, default=24, help="testing window length in hours")
    p_init.add_argument("--max-risk", default="R1", choices=["R0", "R1", "R2", "R3"])
    p_init.add_argument("--allow-tool", action="append", default=[], help="allowed tool name (repeatable)")
    p_init.add_argument("--source-asset", default=None, help="source asset, e.g. repo:local/vulnlab")
    p_init.add_argument("--url", default=None, help="target URL on loopback, e.g. http://127.0.0.1:8080/")

    p_approve = scope_sub.add_parser("approve", help="sign and approve a DRAFT RoE", epilog=AUTHORIZED_USE)
    p_approve.add_argument("--roe-in", required=True)
    p_approve.add_argument("--roe-out", required=True)
    p_approve.add_argument("--key", required=True)
    p_approve.add_argument("--approved-by", required=True)

    p_revoke = scope_sub.add_parser("revoke", help="revoke an approved RoE", epilog=AUTHORIZED_USE)
    p_revoke.add_argument("--roe-in", required=True)
    p_revoke.add_argument("--roe-out", required=True)
    p_revoke.add_argument("--key", required=True)
    p_revoke.add_argument("--revoked-by", required=True)

    p_validate = scope_sub.add_parser("validate", help="check RoE signature, status, and window", epilog=AUTHORIZED_USE)
    p_validate.add_argument("--roe", required=True)
    p_validate.add_argument("--key", required=True)

    # ---- approve one action ------------------------------------------------
    p_action_approve = sub.add_parser(
        "approve", help="sign an approval for one exact stored action", epilog=AUTHORIZED_USE
    )
    p_action_approve.add_argument("--store", required=True, help="path to the run SQLite store")
    p_action_approve.add_argument("--roe", required=True, help="approved RoE JSON")
    p_action_approve.add_argument("--key", required=True)
    p_action_approve.add_argument("--action-id", required=True)
    p_action_approve.add_argument("--approved-by", required=True)
    p_action_approve.add_argument("--strength", default="standard", choices=["standard", "strong"])
    p_action_approve.add_argument("--ttl", type=int, default=900, help="approval lifetime in seconds")

    # ---- run ---------------------------------------------------------------
    p_run = sub.add_parser(
        "run",
        help="run one authorized single-agent scan",
        epilog=(
            "Exit codes: 0 clean; 2 confirmed findings at or above --fail-on; "
            "6 incomplete or truncated coverage (no clean result); 4 cancelled; 7 paused; "
            "3 policy/RoE denial; 5 invalid input; 1 infrastructure failure. "
            "Precedence: INFRA > POLICY > CANCELLED > PAUSED > INCOMPLETE > FINDINGS > CLEAN.\n\n"
            + AUTHORIZED_USE
        ),
    )
    p_run.add_argument("--roe", required=True, help="approved RoE JSON")
    p_run.add_argument("--key", required=True, help="operator signing key file (HMAC or Ed25519)")
    p_run.add_argument("--out", required=True, help="output directory for reports and evidence")
    p_run.add_argument("--store", default=None, help="SQLite store path (default: <out>/aegis.db)")
    p_run.add_argument("--store-dsn", default=None, help="PostgreSQL DSN (overrides --store; needs psycopg)")
    p_run.add_argument("--source-asset", default=None)
    p_run.add_argument("--source-root", default=None, help="local directory mounted for the source asset")
    p_run.add_argument("--url", default=None, help="target URL to observe passively")
    p_run.add_argument("--fail-on", default="high", help="minimum confirmed severity that exits 2")
    p_run.add_argument("--run-id", default=None, help="reuse a run id to resume a paused run")
    p_run.add_argument("--engagement-name", default="lab-engagement")
    p_run.add_argument("--tenant", default=None)
    p_run.add_argument("--encrypt-evidence", action="store_true", help="encrypt raw/redacted evidence at rest")
    p_run.add_argument("--baseline", default=None, help="baseline JSON file; suppress reviewed dedup keys")
    p_run.add_argument("--control-file", default=None, help="pause/cancel control file (default: <out>/.control.json)")
    p_run.add_argument("--telemetry-endpoint", default=None, help="OTLP/HTTP base URL (or set OTEL_EXPORTER_OTLP_ENDPOINT)")

    # ---- pause / cancel / resume ------------------------------------------
    for name, help_text in (
        ("pause", "request a pause at the next checkpoint"),
        ("cancel", "request cancellation at the next checkpoint"),
        ("resume", "clear a pause marker before resuming a paused run"),
    ):
        p_ctl = sub.add_parser(
            name,
            help=help_text,
            description=(
                "Write the run control marker (default <out>/.control.json). A running scan checks it at "
                "checkpoints and exits 7 when paused or 4 when cancelled. Resume with the same --run-id "
                "and --out after running `aegis resume`; a cancelled run cannot resume."
            ),
            epilog=AUTHORIZED_USE,
        )
        p_ctl.add_argument("--run-id", required=True, help="run id to control")
        p_ctl.add_argument("--out", required=True, help="run output directory")
        p_ctl.add_argument("--control-file", default=None, help="control file path (default: <out>/.control.json)")

    # ---- evidence ----------------------------------------------------------
    evidence = sub.add_parser("evidence", help="evidence bundle tools", epilog=AUTHORIZED_USE)
    evidence_sub = evidence.add_subparsers(dest="evidence_command", metavar="ACTION")
    p_verify = evidence_sub.add_parser("verify", help="verify an evidence bundle offline", epilog=AUTHORIZED_USE)
    p_verify.add_argument("--bundle", required=True, help="path to the evidence-bundle directory")
    p_verify.add_argument("--key", default=None, help="operator key file to check the manifest signature")
    p_verify.add_argument(
        "--previous-key", action="append", default=[], dest="previous_keys",
        help="previous operator key file(s) for evidence encrypted before key rotation (repeatable)",
    )
    p_verify.add_argument("--decrypt-to", default=None, help="optional directory for decrypted plaintext copies (reviewer use)")
    p_rekey = evidence_sub.add_parser(
        "rekey",
        help="re-encrypt stored evidence under a new key",
        description=(
            "Re-encrypt every artifact in an evidence store directory under the cipher key derived from "
            "--new-key. Artifacts still protected by an old key are read with --key/--previous-key first. "
            "Pass --store or --store-dsn to also update persisted evidence records in the run store and "
            "avoid legacy records failing with ENCRYPTION_LABEL_MISMATCH. Run this after switching the "
            "operator key; keep the old key only until rotation completes."
        ),
        epilog=AUTHORIZED_USE,
    )
    p_rekey.add_argument("--dir", required=True, help="evidence store directory (contains <engagement>/raw, redacted, meta)")
    p_rekey.add_argument("--key", required=True, help="operator key file that can decrypt the current evidence")
    p_rekey.add_argument("--new-key", required=True, help="operator key file whose derived cipher key encrypts the evidence")
    p_rekey.add_argument(
        "--previous-key", action="append", default=[], dest="previous_keys",
        help="earlier operator key file(s) that may still decrypt artifacts (repeatable)",
    )
    p_rekey.add_argument("--store", default=None, help="SQLite run-store path whose evidence records to update")
    p_rekey.add_argument("--store-dsn", default=None, help="PostgreSQL run-store DSN whose evidence records to update (needs psycopg)")

    # ---- view --------------------------------------------------------------
    p_view = sub.add_parser("view", help="serve a loopback-only, token-protected run viewer", epilog=AUTHORIZED_USE)
    p_view.add_argument("--run-dir", required=True)
    p_view.add_argument("--port", type=int, default=8765)

    # ---- remediation / retest / proof -------------------------------------
    p_rem = sub.add_parser(
        "remediate",
        help="generate and verify a constrained patch for a validated finding",
        description="Generate, verify and optionally publish a draft fix for a VALIDATED finding. Never merges or deploys.",
        epilog="Exit codes: 0 VERIFIED or PUBLISHED; 5 invalid input or unsupported finding; 3 invalid/denied RoE; 6 rejected or publish failed.\n\n" + AUTHORIZED_USE,
    )
    p_rem.add_argument("--roe", required=True)
    p_rem.add_argument("--key", required=True)
    p_rem.add_argument("--store", required=True, help="SQLite store path")
    p_rem.add_argument("--out", required=True, help="output directory for worktrees, evidence and draft PR files")
    p_rem.add_argument("--finding-id", required=True)
    p_rem.add_argument("--source-asset", required=True)
    p_rem.add_argument("--source-root", required=True)
    p_rem.add_argument("--publish", choices=["local", "github"], default=None)
    p_rem.add_argument("--repo", default=None, help="GitHub repo owner/name for --publish github")
    p_rem.add_argument("--base-branch", default="main")

    p_retest = sub.add_parser(
        "retest",
        help="run a clean retest for a RETEST_REQUIRED finding",
        description="Run a fresh scan on a clean source tree and require an explicit environment comparison before FIXED.",
        epilog="Exit codes: 0 completed outcome (FIXED, STILL_REPRODUCIBLE, CANNOT_CONFIRM); 5 invalid input or precondition; 3 invalid/denied RoE; 1 ERROR.\n\n" + AUTHORIZED_USE,
    )
    p_retest.add_argument("--roe", required=True)
    p_retest.add_argument("--key", required=True)
    p_retest.add_argument("--store", required=True)
    p_retest.add_argument("--out", required=True)
    p_retest.add_argument("--finding-id", required=True)
    p_retest.add_argument("--source-asset", required=True)
    p_retest.add_argument("--source-root", required=True, help="clean rebuilt source tree")
    p_retest.add_argument("--url", default=None)
    p_retest.add_argument("--run-id", default=None)

    p_prove = sub.add_parser("prove", help="prepare or execute the two-action R3 lab proof", epilog=AUTHORIZED_USE)
    prove_sub = p_prove.add_subparsers(dest="prove_command", metavar="ACTION")
    for action_name, help_text, action_desc, action_exit in (
        ("prepare", "create the prover and verifier actions and print hashes",
         "Create two distinct proof actions (prover and proof verifier) bound to the finding and pinned lab app. Approve each action with `aegis approve --strength strong` before executing.",
         "Exit codes: 0 prepared; 5 invalid input; 3 invalid/denied RoE; 6 proof not available or invalid state."),
        ("execute", "execute both approved actions and record IMPACT_DEMONSTRATED",
         "Execute both strongly approved proof actions in the OS sandbox and record IMPACT_DEMONSTRATED only if both proofs verify in the trusted layer.",
         "Exit codes: 0 only when proved; 5 invalid input; 3 invalid/denied RoE; 6 pending approval, denied proof action or not proved."),
    ):
        p_pa = prove_sub.add_parser(
            action_name,
            help=help_text,
            description=action_desc,
            epilog=action_exit + "\n\n" + AUTHORIZED_USE,
        )
        p_pa.add_argument("--roe", required=True)
        p_pa.add_argument("--key", required=True)
        p_pa.add_argument("--store", required=True)
        p_pa.add_argument("--finding-id", required=True)
        p_pa.add_argument("--source-root", required=True, help="local lab source directory")
        p_pa.add_argument("--url", default=None, help="loopback lab URL (default http://127.0.0.1:8080/)")
        if action_name == "execute":
            p_pa.add_argument("--action-id-prover", required=True)
            p_pa.add_argument("--action-id-verifier", required=True)

    # ---- watch -------------------------------------------------------------
    p_watch = sub.add_parser("watch", help="rerun a scan when source changes", epilog=AUTHORIZED_USE)
    p_watch.add_argument("--roe", required=True)
    p_watch.add_argument("--key", required=True)
    p_watch.add_argument("--out", required=True)
    p_watch.add_argument("--source-asset", required=True)
    p_watch.add_argument("--source-root", required=True)
    p_watch.add_argument("--url", default=None)
    p_watch.add_argument("--fail-on", default="high")
    p_watch.add_argument("--interval", type=float, default=5.0)
    p_watch.add_argument("--max-cycles", type=int, default=None)
    p_watch.add_argument("--encrypt-evidence", action="store_true")

    # ---- baseline ----------------------------------------------------------
    p_baseline = sub.add_parser("baseline", help="create or verify a reviewed baseline", epilog=AUTHORIZED_USE)
    baseline_sub = p_baseline.add_subparsers(dest="baseline_command", metavar="ACTION")
    p_bcreate = baseline_sub.add_parser("create", help="create a baseline from triaged findings", epilog=AUTHORIZED_USE)
    p_bcreate.add_argument("--findings", required=True, help="findings.json from an earlier run")
    p_bcreate.add_argument("--out", required=True)
    p_bcreate.add_argument("--engagement-id", default=None)
    p_bcreate.add_argument("--key", default=None, help="optional signing key for the baseline")
    p_bcreate.add_argument("--strict", action="store_true", help="refuse findings that are not FALSE_POSITIVE or ACCEPTED_RISK")
    p_bverify = baseline_sub.add_parser("verify", help="verify a baseline file", epilog=AUTHORIZED_USE)
    p_bverify.add_argument("--file", required=True)
    p_bverify.add_argument("--key", default=None, help="signing key to check the baseline signature")

    # ---- skill -------------------------------------------------------------
    p_skill = sub.add_parser("skill", help="sign or verify a signed skill pack", epilog=AUTHORIZED_USE)
    skill_sub = p_skill.add_subparsers(dest="skill_command", metavar="ACTION")
    p_ssign = skill_sub.add_parser(
        "sign",
        help="sign a skill pack directory with an Ed25519 key",
        description="Sign a skill pack manifest. The key must match the manifest publisher_public_key; for the shipped all-zero template use scripts/sign_example_skill.py.",
        epilog="Exit codes: 0 signed; 5 invalid input or key mismatch.\n\n" + AUTHORIZED_USE,
    )
    p_ssign.add_argument("--dir", required=True)
    p_ssign.add_argument("--key", required=True, help="Ed25519 private key file")
    p_sverify = skill_sub.add_parser(
        "verify",
        help="verify and load a skill pack",
        description="Verify skill files, hashes and Ed25519 signature against a trust anchor. Packs are data only.",
        epilog="Exit codes: 0 verified and trusted (or --allow-untrusted inspection); 3 no trust anchor supplied; 1 invalid pack or signature.\n\n" + AUTHORIZED_USE,
    )
    p_sverify.add_argument("--dir", required=True)
    p_sverify.add_argument("--trust-key", default=None, help="file with a trusted Ed25519 public key")
    p_sverify.add_argument("--trust-file", default=None, help="JSON trust file with trusted public keys")
    p_sverify.add_argument("--allow-untrusted", action="store_true",
                           help="accept a validly self-signed pack without a trust anchor (inspection only; exits 0 with trusted:false)")

    # ---- mcp ---------------------------------------------------------------
    p_mcp = sub.add_parser("mcp", help="MCP adapters", epilog=AUTHORIZED_USE)
    mcp_sub = p_mcp.add_subparsers(dest="mcp_command", metavar="ACTION")
    p_mserve = mcp_sub.add_parser("serve", help="serve allowlisted AEGIS tools over MCP stdio", epilog=AUTHORIZED_USE)
    p_mserve.add_argument("--roe", required=True)
    p_mserve.add_argument("--key", required=True)
    p_mserve.add_argument("--store", required=True)
    p_mserve.add_argument("--source-asset", default=None)
    p_mserve.add_argument("--source-root", default=None)
    p_mserve.add_argument("--url", default=None)
    p_mserve.add_argument("--allow-tool", action="append", default=[], help="allowlisted tool name (repeatable)")

    # ---- plan --------------------------------------------------------------
    p_plan = sub.add_parser("plan", help="print a deterministic OPPLAN; optional LLM proposal with --llm", epilog=AUTHORIZED_USE)
    p_plan.add_argument("--roe", required=True)
    p_plan.add_argument("--key", required=True)
    p_plan.add_argument("--source-asset", default=None)
    p_plan.add_argument("--url", default=None)
    p_plan.add_argument("--llm", action="store_true", help="ask a configured model gateway for a proposal (never persisted)")

    # ---- memory (advisory semantic memory) ---------------------------------
    p_memory = sub.add_parser("memory", help="add or search advisory semantic memory (SQLite store or PostgreSQL DSN)", epilog=AUTHORIZED_USE)
    memory_sub = p_memory.add_subparsers(dest="memory_command", metavar="ACTION")
    for action_name, action_help in (("add", "store a redacted procedure or lesson"),
                                     ("search", "rank reusable memories for a query")):
        p_mem = memory_sub.add_parser(action_name, help=action_help, epilog=AUTHORIZED_USE)
        p_mem.add_argument("--store", default=None, help="SQLite store path (default adapter)")
        p_mem.add_argument("--store-dsn", default=None, help="PostgreSQL DSN for the pgvector adapter (needs psycopg)")
        p_mem.add_argument("--tenant", required=True, help="tenant id (strictly isolated)")
        if action_name == "add":
            p_mem.add_argument("--engagement", default="", help="optional engagement id")
            p_mem.add_argument("--kind", default="procedure", help="memory kind label (<=64 chars)")
            p_mem.add_argument("--content", default="", help="memory text (redacted before storage)")
            p_mem.add_argument("--file", default=None, help="read memory text from a UTF-8 file")
            p_mem.add_argument("--source-run-id", default=None, help="optional source run id")
            p_mem.add_argument("--actor", default="user:operator", help="actor recorded in the audit event")
        else:
            p_mem.add_argument("--engagement", default=None, help="restrict search to one engagement")
            p_mem.add_argument("--query", required=True, help="search text")
            p_mem.add_argument("--top-k", type=int, default=5, help="number of results (1..50)")
            p_mem.add_argument("--actor", default="user:operator", help="actor recorded in the audit event")

    # ---- graph -------------------------------------------------------------
    p_graph = sub.add_parser("graph", help="export the engagement graph or sync it to Neo4j", epilog=AUTHORIZED_USE)
    graph_sub = p_graph.add_subparsers(dest="graph_command", metavar="ACTION")
    p_gexport = graph_sub.add_parser("export", help="build the redacted asset/exploration graph as JSON", epilog=AUTHORIZED_USE)
    p_gexport.add_argument("--store", required=True)
    p_gexport.add_argument("--engagement", required=True)
    p_gexport.add_argument("--tenant", default=None)
    p_gexport.add_argument("--out", default=None, help="optional file for the graph JSON")
    p_gsync = graph_sub.add_parser("sync", help="push the graph to Neo4j (env AEGIS_NEO4J_URL; optional AEGIS_NEO4J_USERNAME/PASSWORD)", epilog=AUTHORIZED_USE)
    p_gsync.add_argument("--store", required=True)
    p_gsync.add_argument("--engagement", required=True)
    p_gsync.add_argument("--tenant", default=None)
    p_gsync.add_argument("--database", default="neo4j", help="Neo4j database name")

    # ---- triage ------------------------------------------------------------
    p_triage = sub.add_parser("triage", help="explain one finding; optional LLM suggestion with --llm (never changes state)", epilog=AUTHORIZED_USE)
    p_triage.add_argument("--roe", required=True)
    p_triage.add_argument("--key", required=True)
    p_triage.add_argument("--store", required=True)
    p_triage.add_argument("--finding-id", required=True)
    p_triage.add_argument("--llm", action="store_true", help="ask the configured model gateway for an explanation (untrusted, never persisted)")

    # ---- worker (arguments are delegated to aegis.worker) ------------------
    p_worker = sub.add_parser("worker", help="run the control-plane queue worker", epilog=AUTHORIZED_USE)
    p_worker.add_argument("worker_args", nargs=argparse.REMAINDER)
    return parser


# ---------------------------------------------------------------------------
# I/O helpers
# ---------------------------------------------------------------------------


def _read_json(path: str) -> dict:
    target = Path(path)
    if not target.is_file():
        raise ValueError(f"file not found: {path}")
    if target.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"file too large: {path}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"JSON object expected in {path}")
    return data


def _write_json_private(path: str, data: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
    sys.stdout.flush()


def _fail(message: str, code: int) -> int:
    sys.stderr.write(f"error: {message}\n")
    return code


def _load_key_file(path: str) -> SigningKey:
    return load_signing_key(path)


def _ensure_key(path: str, scheme: str) -> SigningKey:
    target = Path(path)
    if target.exists():
        return load_signing_key(path)
    key = generate_signing_key(scheme)
    save_signing_key(target, key)
    return key


def _key_cipher(key: SigningKey) -> bytes:
    return derive_key(key.material, "aegis-evidence-v1")


def _load_roe_and_key(roe_path: str, key_path: str) -> tuple[RoE, SigningKey]:
    roe = RoE.from_dict(_read_json(roe_path))
    key = _load_key_file(key_path)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        raise PermissionError("RoE is not valid and approved for this key")
    return roe, key


def _manifest_status(out: Path) -> dict | None:
    try:
        data = json.loads((out / "run-manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------


def _cmd_scope_init(args: argparse.Namespace) -> int:
    if args.hours <= 0 or args.hours > 24 * 90:
        return _fail("--hours must be between 1 and 2160", EXIT_INVALID)
    try:
        key = _ensure_key(args.key, args.key_scheme)
    except (OSError, ValueError) as exc:
        return _fail(f"key error: {exc}", EXIT_INVALID)
    include = [item for item in args.include if item]
    if args.source_asset:
        include.append(args.source_asset)
    if args.url:
        host = extract_host(args.url)
        if not host:
            return _fail("--url is not a valid http(s) URL", EXIT_INVALID)
        include.append(host)
    seen: set[str] = set()
    include = [item for item in include if not (item in seen or seen.add(item))]
    if not include:
        return _fail("provide at least one of --include, --source-asset, or --url", EXIT_INVALID)
    now = datetime.now(timezone.utc)
    tools = args.allow_tool or list(DEFAULT_TOOLS)
    roe = RoE(
        engagement_id=args.engagement_id,
        tenant_id=args.tenant,
        assets_include=include,
        assets_exclude=[item for item in args.exclude if item],
        starts_at=_iso(now),
        ends_at=_iso(now + timedelta(hours=args.hours)),
        maximum_risk=args.max_risk,
        allowed_tools=tools,
    )
    try:
        _write_json_private(args.out, roe.to_dict())
    except OSError as exc:
        return _fail(f"cannot write {args.out}: {exc}", EXIT_INVALID)
    _emit({"roe": args.out, "status": roe.status, "include": roe.assets_include,
           "starts_at": roe.starts_at, "ends_at": roe.ends_at, "roe_hash": roe_hash(roe),
           "key_scheme": key.scheme})
    return 0


def _cmd_scope_approve(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe_in))
        key = _load_key_file(args.key)
        approved = approve_roe(roe, key, args.approved_by)
        _write_json_private(args.roe_out, approved.to_dict())
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    _emit({"roe": args.roe_out, "status": approved.status, "approved_by": approved.approved_by,
           "roe_revision": approved.revision, "roe_hash": roe_hash(approved)})
    return 0


def _cmd_scope_revoke(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe_in))
        key = _load_key_file(args.key)
        revoked = revoke_roe(roe, key, args.revoked_by)
        _write_json_private(args.roe_out, revoked.to_dict())
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    _emit({"roe": args.roe_out, "status": revoked.status, "revoked_by": revoked.revoked_by,
           "roe_revision": revoked.revision, "roe_hash": roe_hash(revoked)})
    return 0


def _cmd_scope_validate(args: argparse.Namespace) -> int:
    errors: list[str] = []
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    signature_valid = verify_roe(roe, key)
    if not signature_valid:
        errors.append("ROE_SIGNATURE_INVALID")
    if roe.status != "APPROVED":
        errors.append("ROE_NOT_APPROVED")
    window_valid = False
    try:
        now = parse_ts(utc_now())
        window_valid = parse_ts(roe.starts_at) <= now < parse_ts(roe.ends_at)
    except ValueError:
        errors.append("ROE_INVALID_WINDOW")
    if not window_valid and "ROE_INVALID_WINDOW" not in errors:
        errors.append("OUTSIDE_TESTING_WINDOW")
    valid = signature_valid and roe.status == "APPROVED" and window_valid
    _emit({
        "valid": valid,
        "status": roe.status,
        "signature_valid": signature_valid,
        "window_valid": window_valid,
        "roe_hash": roe_hash(roe),
        "errors": errors,
    })
    return 0 if valid else 3


def _cmd_approve_action(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        return _fail("RoE is not valid and approved for this key", 3)
    if args.ttl <= 0 or args.ttl > 86400:
        return _fail("--ttl must be between 1 and 86400 seconds", EXIT_INVALID)
    store_path = Path(args.store)
    if not store_path.is_file():
        return _fail(f"store not found: {args.store}", EXIT_INVALID)
    store = Store(store_path)
    try:
        doc = store.get("actions", args.action_id)
        if not isinstance(doc, dict):
            return _fail(f"action not found in store: {args.action_id}", EXIT_INVALID)
        from aegis.models import Action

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
        except (KeyError, TypeError, ValueError):
            return _fail("stored action is malformed", EXIT_INVALID)
        broker = ActionBroker(
            store=store,
            evidence_store=EvidenceStore(store_path.parent / "evidence-store"),
            roe=roe,
            signing_key=key,
            registry=default_registry(),
        )
        try:
            approval = broker.create_approval(
                action,
                approved_by=args.approved_by,
                strength=args.strength,
                expires_in_seconds=args.ttl,
            )
        except (RuntimeError, ValueError) as exc:
            return _fail(str(exc), 3 if str(exc) == "ROE_NOT_VERIFIED" else EXIT_INVALID)
        _emit({"approval_id": approval.approval_id, "action_hash": approval.action_hash,
               "expires_at": approval.expires_at})
        return 0
    finally:
        store.close()


def _cmd_run(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
        baseline = _read_json(args.baseline) if args.baseline else None
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    store_obj: Any = None
    if args.store_dsn:
        try:
            from aegis.pgstore import PostgresStore  # lazy optional dependency
        except Exception as exc:
            return _fail(f"PostgreSQL store unavailable: {exc}", EXIT_INVALID)
        try:
            store_obj = PostgresStore(args.store_dsn)
        except Exception as exc:
            return _fail(f"cannot open PostgreSQL store: {type(exc).__name__}", EXIT_INVALID)
    telemetry = Telemetry(args.telemetry_endpoint) if args.telemetry_endpoint else Telemetry.from_env()
    control = FileRunControl(Path(args.control_file)) if args.control_file else None
    try:
        result = run_scan(
            roe=roe,
            signing_key=key,
            store_path=args.store,
            out_dir=args.out,
            source_asset=args.source_asset,
            source_root=args.source_root,
            target_url=args.url,
            engagement_name=args.engagement_name,
            tenant_id=args.tenant,
            run_id=args.run_id,
            fail_on=args.fail_on,
            control=control,
            store=store_obj,
            encrypt_evidence=args.encrypt_evidence,
            baseline=baseline,
            telemetry=telemetry,
        )
    finally:
        if store_obj is not None and hasattr(store_obj, "close"):
            try:
                store_obj.close()
            except Exception:
                pass
    summary = result.to_dict()
    if isinstance(result.manifest, dict):
        summary["limitations"] = list(result.manifest.get("limitations") or [])
        summary["encryption"] = result.manifest.get("encryption", "none")
        summary["baseline"] = result.manifest.get("baseline")
        summary["incomplete_reasons"] = list(result.manifest.get("incomplete_reasons") or [])
        summary["truncation_reasons"] = list(result.manifest.get("truncation_reasons") or [])
        summary["coverage_accounting"] = list(result.manifest.get("coverage_accounting") or [])
    _emit(summary)
    if result.error and result.exit_code != EXIT_INVALID:
        sys.stderr.write(f"run note: {result.error}\n")
    if result.exit_code == EXIT_INCOMPLETE and not result.error:
        sys.stderr.write("run note: coverage is incomplete or truncated; exit code 6 is not a clean result\n")
    return int(result.exit_code)


def _cmd_control(args: argparse.Namespace, state: str) -> int:
    out = Path(args.out)
    manifest = _manifest_status(out)
    if state in ("pause", "cancel") and isinstance(manifest, dict) and manifest.get("status") in (
        "COMPLETED", "CANCELLED", "FAILED", "DENIED"
    ):
        _emit({"run_id": args.run_id, "out": str(out), "state": state,
               "status": manifest.get("status"), "already_finished": True})
        return 0
    control_path = Path(args.control_file) if getattr(args, "control_file", None) else out / ".control.json"
    control = FileRunControl(control_path)
    if state == "pause":
        control.pause()
    elif state == "cancel":
        control.cancel()
    else:
        control.resume()
    _emit({"run_id": args.run_id, "out": str(out), "state": state, "control_file": str(control_path),
           "requested_at": utc_now(), "already_finished": False})
    return 0


def _decrypt_bundle(bundle_dir: Path, dest: Path, cipher_keys: list[bytes]) -> dict:
    manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest is not an object")
    dest.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dest, 0o700)
    except OSError:
        pass
    files_written = 0
    for art in manifest.get("artifacts") or []:
        if not isinstance(art, dict) or not art.get("encrypted"):
            continue
        evidence_id = str(art.get("evidence_id") or "")
        if not evidence_id:
            continue
        for part, key_name in (("raw", "sha256"), ("redacted", "redacted_sha256")):
            sha = str(art.get(key_name) or "")
            if not sha:
                continue
            source = bundle_dir / "artifacts" / part / sha
            stored = source.read_bytes()
            plain: bytes | None = None
            for candidate in cipher_keys:
                try:
                    plain = aead_decrypt(candidate, stored, aad=f"aegis-evidence:{part}".encode("ascii"))
                    break
                except CryptoError:
                    plain = None
            if plain is None:
                raise ValueError("DECRYPT_FAILED")
            target = dest / f"{part}-{evidence_id}.bin"
            fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, plain)
            finally:
                os.close(fd)
            files_written += 1
    return {"dir": str(dest), "files": files_written}


def _previous_cipher_keys(paths: list[str] | None) -> list[bytes]:
    keys: list[bytes] = []
    for path in paths or []:
        derived = _key_cipher(_load_key_file(path))
        if derived not in keys:
            keys.append(derived)
    return keys


def _cmd_evidence_verify(args: argparse.Namespace) -> int:
    key = None
    cipher = None
    previous: list[bytes] = []
    try:
        if args.key:
            key = _load_key_file(args.key)
            cipher = _key_cipher(key)
        previous = _previous_cipher_keys(getattr(args, "previous_keys", None))
    except (OSError, ValueError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    result = EvidenceStore.verify_bundle(
        args.bundle, key=key, cipher_key=cipher, previous_cipher_keys=previous or None
    )
    if getattr(args, "decrypt_to", None):
        if key is None or cipher is None:
            return _fail("--decrypt-to requires --key", EXIT_INVALID)
        usable = [cipher] + [candidate for candidate in previous if candidate != cipher]
        try:
            result["decrypted"] = _decrypt_bundle(Path(args.bundle), Path(args.decrypt_to), usable)
        except Exception as exc:
            result["valid"] = False
            result.setdefault("errors", []).append(f"DECRYPT_FAILED: {type(exc).__name__}")
    _emit(result)
    if result.get("valid") and result.get("signature_valid") is not False:
        return 0
    return 1


def _cmd_evidence_rekey(args: argparse.Namespace) -> int:
    from aegis.evidence import EvidenceArtifact, EvidenceError

    try:
        old_cipher = _key_cipher(_load_key_file(args.key))
        new_cipher = _key_cipher(_load_key_file(args.new_key))
        previous = _previous_cipher_keys(getattr(args, "previous_keys", None))
    except (OSError, ValueError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    root = Path(args.dir)
    if not root.is_dir():
        return _fail(f"evidence store directory not found: {args.dir}", EXIT_INVALID)
    artifacts: list[EvidenceArtifact] = []
    for meta_file in sorted(root.glob("*/meta/*.json")):
        try:
            data = json.loads(meta_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("meta is not an object")
            artifacts.append(EvidenceArtifact.from_dict(data))
        except (OSError, ValueError, KeyError) as exc:
            return _fail(f"artifact metadata unreadable: {meta_file.name}: {exc}", EXIT_INVALID)
    if not artifacts:
        return _fail("no evidence artifacts found in store", EXIT_INVALID)
    run_store: Any = None
    opened_store = False
    if getattr(args, "store_dsn", None):
        try:
            from aegis.pgstore import PostgresStore  # lazy optional dependency
        except Exception as exc:
            return _fail(f"PostgreSQL store unavailable: {exc}", EXIT_INVALID)
        try:
            run_store = PostgresStore(args.store_dsn)
        except Exception as exc:
            return _fail(f"cannot open PostgreSQL store: {type(exc).__name__}", EXIT_INVALID)
    elif getattr(args, "store", None):
        try:
            run_store = Store(args.store)
            opened_store = True
        except (OSError, ValueError) as exc:
            return _fail(f"cannot open store: {exc}", EXIT_INVALID)
    try:
        store = EvidenceStore(root, cipher_key=old_cipher, previous_cipher_keys=previous or None)
        updated = store.rekey(artifacts, new_cipher, store=run_store)
    except (EvidenceError, CryptoError, OSError, ValueError) as exc:
        return _fail(f"rekey failed: {exc}", EXIT_INVALID)
    finally:
        if run_store is not None and (opened_store or not getattr(args, "store_dsn", None)):
            try:
                run_store.close()
            except Exception:
                pass
    labels = sorted({artifact.encryption for artifact in updated})
    _emit({
        "dir": str(root),
        "rekeyed": len(updated),
        "encryption_labels": labels,
        "store_updated": run_store is not None,
    })
    return 0


def _cmd_view(args: argparse.Namespace) -> int:
    run_dir = Path(args.run_dir)
    if not run_dir.is_dir():
        return _fail(f"run directory not found: {args.run_dir}", EXIT_INVALID)
    if args.port < 0 or args.port > 65535:
        return _fail("--port must be between 0 and 65535", EXIT_INVALID)
    try:
        handle = start_viewer(run_dir, port=args.port)
    except OSError as exc:
        return _fail(f"cannot start viewer: {exc}", EXIT_INVALID)
    sys.stderr.write(
        f"AEGIS viewer running at {handle.url}\n"
        f"Access token (enter it in the viewer login form): {handle.token}\n"
        "Press Ctrl+C to stop.\n"
    )
    sys.stderr.flush()
    try:
        while handle.thread.is_alive():
            handle.thread.join(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        handle.stop()
    return 0


_INVALID_REMEDIATION_CODES = {
    "FINDING_NOT_FOUND",
    "FINDING_NOT_VALIDATED",
    "SOURCE_ROOT_NOT_FOUND",
    "INVALID_SOURCE_PATH",
    "ASSET_ROOT_UNKNOWN",
}


def _cmd_remediate(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        return _fail("RoE is not valid and approved for this key", 3)
    store_path = Path(args.store)
    if not store_path.is_file():
        return _fail(f"store not found: {args.store}", EXIT_INVALID)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        evidence_store = EvidenceStore(out / "evidence-store")
        from aegis.findings import FindingService
        from aegis.forge import ForgeError, GitHubDraftForge, LocalGitForge
        from aegis.remediation import RemediationError, RemediationWorker

        store = Store(store_path)
        try:
            findings = FindingService(store, evidence_store)
            worker = RemediationWorker(store, evidence_store, findings, work_root=out / "remediation")
            try:
                record = worker.generate(
                    args.finding_id, source_root=args.source_root, source_asset=args.source_asset
                )
            except RemediationError as exc:
                code = 5 if exc.code in _INVALID_REMEDIATION_CODES else EXIT_INCOMPLETE
                return _fail(f"{exc.code}: {exc}", code)
            result = dict(record)
            if result.get("status") == "VERIFIED" and args.publish:
                try:
                    if args.publish == "local":
                        forge: Any = LocalGitForge(result.get("worktree_dir"), out_dir=out / "draft-prs")
                    else:
                        if not args.repo:
                            raise ForgeError("INVALID_REPO", "--repo owner/name is required for --publish github")
                        token = os.environ.get("AEGIS_GITHUB_TOKEN", "")
                        if not token:
                            raise ForgeError("TOKEN_REQUIRED", "AEGIS_GITHUB_TOKEN is not set")
                        forge = GitHubDraftForge(token, args.repo, base_branch=args.base_branch)
                    worker.forge = forge
                    published = worker.publish(
                        args.finding_id,
                        remediation_id=result.get("remediation_id"),
                        repo=args.repo,
                        base_branch=args.base_branch,
                    )
                    if isinstance(published, dict):
                        result = dict(published)
                except (ForgeError, RemediationError) as exc:
                    result["publish_error"] = getattr(exc, "code", type(exc).__name__)
                except Exception as exc:  # never expose tokens or tracebacks
                    result["publish_error"] = type(exc).__name__
            _emit(result)
            if result.get("status") in ("VERIFIED", "PUBLISHED") and not result.get("publish_error"):
                return 0
            if result.get("publish_error"):
                return EXIT_INCOMPLETE
            return 0 if result.get("status") in ("VERIFIED", "PUBLISHED") else EXIT_INCOMPLETE
        finally:
            store.close()
    except (OSError, ValueError) as exc:
        return _fail(f"{type(exc).__name__}: {exc}", EXIT_INVALID)


def _cmd_retest(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        return _fail("RoE is not valid and approved for this key", 3)
    store_path = Path(args.store)
    if not store_path.is_file():
        return _fail(f"store not found: {args.store}", EXIT_INVALID)
    try:
        from aegis.findings import FindingService
        from aegis.retest import RetestWorker

        evidence_store = EvidenceStore(store_path.parent / "evidence-store")
        store = Store(store_path)
        try:
            findings = FindingService(store, evidence_store)
            worker = RetestWorker(store, evidence_store, findings, roe=roe, signing_key=key, store_path=store_path)
            try:
                result = worker.retest(
                    args.finding_id,
                    source_root=args.source_root,
                    source_asset=args.source_asset,
                    out_dir=args.out,
                    target_url=args.url,
                    run_id=args.run_id,
                )
            except Exception as exc:
                code = getattr(exc, "code", None) or "RETEST_FAILED"
                if code in ("FINDING_NOT_FOUND", "FINDING_NOT_RETEST_REQUIRED", "SOURCE_ROOT_NOT_FOUND",
                            "INVALID_SOURCE_PATH"):
                    return _fail(f"{code}: {exc}", EXIT_INVALID)
                return _fail(f"{code}: {exc}", 1)
            _emit(result)
            return 1 if result.get("outcome") == "ERROR" else 0
        finally:
            store.close()
    except (OSError, ValueError) as exc:
        return _fail(f"{type(exc).__name__}: {exc}", EXIT_INVALID)


def _cmd_prove(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        return _fail("RoE is not valid and approved for this key", 3)
    store_path = Path(args.store)
    if not store_path.is_file():
        return _fail(f"store not found: {args.store}", EXIT_INVALID)
    root = Path(args.source_root).resolve()
    if not root.is_dir():
        return _fail(f"source root not found: {args.source_root}", EXIT_INVALID)
    try:
        from aegis.findings import FindingService
        from aegis.proof import ProofError, ProofRunner

        evidence_store = EvidenceStore(store_path.parent / "evidence-store")
        store = Store(store_path)
        try:
            finding_doc = store.get("findings", args.finding_id)
            if not isinstance(finding_doc, dict):
                return _fail(f"finding not found: {args.finding_id}", EXIT_INVALID)
            asset = str(finding_doc.get("asset") or "")
            if not asset:
                return _fail("finding has no asset", EXIT_INVALID)
            findings = FindingService(store, evidence_store)
            runner = ProofRunner(
                store, evidence_store, findings,
                lambda: ActionBroker(
                    store=store, evidence_store=evidence_store, roe=roe, signing_key=key,
                    registry=default_registry(), asset_roots={asset: str(root)},
                ),
                roe, {asset: str(root)}, registry=default_registry(), url=args.url,
            )
            if args.prove_command == "prepare":
                try:
                    prepared = runner.prepare(args.finding_id)
                except ProofError as exc:
                    code = 5 if exc.code in ("FINDING_NOT_FOUND", "FINDING_NOT_VALIDATED", "ASSET_ROOT_UNKNOWN",
                                             "MALFORMED_TARGET", "ACTION_NOT_FOUND") else EXIT_INCOMPLETE
                    return _fail(f"{exc.code}: {exc}", code)
                actions = [
                    {k: entry[k] for k in ("role", "action_id", "action_hash", "canary") if k in entry}
                    for entry in prepared.get("actions", [])
                ]
                _emit({
                    "finding_id": prepared.get("finding_id"),
                    "rule_id": prepared.get("rule_id"),
                    "asset": prepared.get("asset"),
                    "url": prepared.get("url"),
                    "actions": actions,
                    "next": "Approve both action ids with --strength strong, then run `prove execute` with them.",
                })
                return 0
            result = runner.execute(
                args.finding_id,
                action_id_prover=args.action_id_prover,
                action_id_verifier=args.action_id_verifier,
            )
            _emit(result)
            return 0 if result.get("status") == "proved" else EXIT_INCOMPLETE
        finally:
            store.close()
    except (OSError, ValueError) as exc:
        return _fail(f"{type(exc).__name__}: {exc}", EXIT_INVALID)


def _cmd_watch(args: argparse.Namespace) -> int:
    if args.interval <= 0 or args.interval > 3600:
        return _fail("--interval must be between 0 and 3600 seconds", EXIT_INVALID)
    if args.max_cycles is not None and args.max_cycles <= 0:
        return _fail("--max-cycles must be positive", EXIT_INVALID)
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    root = Path(args.source_root)
    if not root.is_dir():
        return _fail(f"source root not found: {args.source_root}", EXIT_INVALID)
    from aegis.watch import WatchLoop, source_state

    out_root = Path(args.out)
    telemetry = Telemetry.from_env()
    cycle_state = {"cycle": 0, "last_exit": 0}

    def _run_once() -> dict:
        cycle_state["cycle"] += 1
        cycle = cycle_state["cycle"]
        out_dir = out_root / f"cycle-{cycle}"
        result = run_scan(
            roe=roe,
            signing_key=key,
            store_path=None,
            out_dir=out_dir,
            source_asset=args.source_asset,
            source_root=root,
            target_url=args.url,
            run_id=new_id("run"),
            fail_on=args.fail_on,
            encrypt_evidence=args.encrypt_evidence,
            telemetry=telemetry,
        )
        cycle_state["last_exit"] = int(result.exit_code)
        return {"run_id": result.run_id, "status": result.status, "exit_code": int(result.exit_code),
                "findings": result.confirmed_findings, "out_dir": str(out_dir)}

    loop = WatchLoop(_run_once, state_fn=lambda: source_state(root), interval=args.interval,
                     max_cycles=args.max_cycles)
    try:
        for entry in loop.run():
            _emit(entry)
    except KeyboardInterrupt:
        return 0
    return int(cycle_state["last_exit"])


def _cmd_baseline(args: argparse.Namespace) -> int:
    from aegis.baseline import BaselineError, create_baseline, sign_baseline, validate_baseline, verify_baseline

    if args.baseline_command == "create":
        try:
            doc = _read_json(args.findings)
            baseline = create_baseline(doc, engagement_id=args.engagement_id, strict=args.strict)
            if args.key:
                baseline = sign_baseline(baseline, _load_key_file(args.key))
            validate_baseline(baseline)
            _write_json_private(args.out, baseline)
        except BaselineError as exc:
            return _fail(f"{exc.code}: {exc}", EXIT_INVALID)
        except (OSError, ValueError, KeyError) as exc:
            return _fail(str(exc), EXIT_INVALID)
        _emit({"baseline": args.out, "entries": len(baseline.get("entries", [])),
               "signed": bool(baseline.get("signature")), "engagement_id": baseline.get("engagement_id", "")})
        return 0
    if args.baseline_command == "verify":
        errors: list[str] = []
        entries = 0
        signature_valid: bool | None = None
        try:
            baseline = _read_json(args.file)
            by_key, _engagement = validate_baseline(baseline)
            entries = len(by_key)
            if args.key:
                key = _load_key_file(args.key)
                signature_valid = verify_baseline(baseline, key)
                if not signature_valid:
                    errors.append("BASELINE_SIGNATURE_INVALID")
        except BaselineError as exc:
            errors.append(exc.code)
        except (OSError, ValueError, KeyError) as exc:
            return _fail(str(exc), EXIT_INVALID)
        valid = not errors
        _emit({"valid": valid, "entries": entries, "signature_valid": signature_valid, "errors": errors})
        return 0 if valid else 1
    return _fail("use `baseline create` or `baseline verify`", EXIT_INVALID)


def _cmd_skill(args: argparse.Namespace) -> int:
    from aegis.skills import SkillError, load_skill, load_trust_keys, sign_skill

    if args.skill_command == "sign":
        try:
            result = sign_skill(args.dir, _load_key_file(args.key))
        except SkillError as exc:
            return _fail(f"{exc.code}: {exc}", EXIT_INVALID)
        except (OSError, ValueError) as exc:
            return _fail(str(exc), EXIT_INVALID)
        _emit(result)
        return 0
    if args.skill_command == "verify":
        has_anchor = bool(args.trust_key or args.trust_file)
        if not has_anchor and not args.allow_untrusted:
            _emit({
                "valid": False,
                "trusted": False,
                "error": "SKILL_TRUST_REQUIRED",
                "message": "No trust anchor supplied. Pass --trust-key or --trust-file. "
                           "Use --allow-untrusted only to inspect a self-signed pack.",
            })
            return 3
        try:
            trusted: set[str] = set()
            if args.trust_key:
                trusted |= load_trust_keys(args.trust_key)
            if args.trust_file:
                trusted |= load_trust_keys(args.trust_file)
            pack = load_skill(
                args.dir,
                trusted_keys=(trusted if has_anchor else None),
                registry=default_registry(),
            )
        except SkillError as exc:
            _emit({"valid": False, "error": exc.code, "message": exc.message})
            return 1
        except (OSError, ValueError) as exc:
            _emit({"valid": False, "error": "SKILL_ERROR", "message": str(exc)[:200]})
            return 1
        payload = pack.to_dict()
        payload["valid"] = True
        if not has_anchor:
            payload["warning"] = (
                "UNTRUSTED_PUBLISHER: the signature matches the key embedded in the pack, "
                "but no trust anchor was supplied. Do not treat this pack as trusted provenance."
            )
        _emit(payload)
        return 0
    return _fail("use `skill sign` or `skill verify`", EXIT_INVALID)


def _cmd_mcp(args: argparse.Namespace) -> int:
    if args.mcp_command != "serve":
        return _fail("use `mcp serve`", EXIT_INVALID)
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        return _fail("RoE is not valid and approved for this key", 3)
    store_path = Path(args.store)
    if not store_path.is_file():
        return _fail(f"store not found: {args.store}", EXIT_INVALID)
    asset_roots: dict[str, str] = {}
    if args.source_asset:
        if not args.source_root:
            return _fail("--source-root is required with --source-asset", EXIT_INVALID)
        root = Path(args.source_root)
        if not root.is_dir():
            return _fail(f"source root not found: {args.source_root}", EXIT_INVALID)
        asset_roots[args.source_asset] = str(root.resolve())
    from aegis.mcp import MCPError, MCPServer

    try:
        registry = default_registry()
        store = Store(store_path)
        try:
            broker = ActionBroker(
                store=store,
                evidence_store=EvidenceStore(store_path.parent / "evidence-store"),
                roe=roe,
                signing_key=key,
                registry=registry,
                asset_roots=asset_roots,
            )
            allow = args.allow_tool or list(DEFAULT_MCP_TOOLS)
            server = MCPServer(registry, lambda: broker, allow, roe, broker=broker)
            return int(server.serve_stdio())
        finally:
            try:
                store.close()
            except Exception:
                pass
    except MCPError as exc:
        return _fail(f"{exc.code}: {exc}", EXIT_INVALID)
    except (OSError, ValueError) as exc:
        return _fail(f"{type(exc).__name__}: {exc}", EXIT_INVALID)


def _cmd_plan(args: argparse.Namespace) -> int:
    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        return _fail("RoE is not valid and approved for this key", 3)
    roles = [
        ("recon", "Recon", "List source files and passively observe the target URL."),
        ("code_audit", "Code audit", "Run deterministic static rules over source files."),
        ("web_test", "Web test", "Check passive HTTP headers, banners and cookies."),
        ("verify", "Verification", "Independently re-derive each DRAFT finding."),
        ("report", "Report", "Write manifest, findings JSON, SARIF, Markdown and evidence bundle."),
    ]
    objectives = [
        {"role": role, "title": title, "description": desc, "source": "deterministic"}
        for role, title, desc in roles
        if (role != "code_audit" or args.source_asset) and (role != "web_test" or args.url)
    ]
    payload: dict[str, Any] = {"engagement_id": roe.engagement_id, "roe_revision": roe.revision,
                               "objectives": objectives, "persisted": False}
    if args.llm:
        try:
            from aegis.specialists import PlanSpecialist, SpecialistError

            gateway = _gateway_for_roe(roe)
            if gateway is None:
                return _fail("no model provider is configured (set provider env vars)", EXIT_INCOMPLETE)
            inputs = {"engagement_id": roe.engagement_id, "source_asset": args.source_asset,
                      "target_url": args.url, "allowed_tools": list(roe.allowed_tools)}
            proposals = PlanSpecialist(gateway, tier="mid", roe=roe, registry=default_registry()).plan(inputs)
            payload["proposals"] = proposals
            payload["proposal_note"] = "Untrusted model proposal; never persisted as authoritative objectives."
        except SpecialistError as exc:
            return _fail(f"{exc.code}: {exc}", EXIT_INCOMPLETE)
        except Exception as exc:
            return _fail(f"LLM proposal failed: {type(exc).__name__}", EXIT_INCOMPLETE)
    _emit(payload)
    return 0


def _gateway_for_roe(roe: RoE) -> Any:
    """Build a model gateway that enforces the approved RoE data-handling policy."""
    from aegis.gateway import gateway_from_env

    policy = getattr(roe, "external_model_content", None)
    try:
        return gateway_from_env(external_model_content=policy)
    except TypeError:
        # Older/alternate gateway signature: construct, then apply the policy explicitly.
        gateway = gateway_from_env()
        apply_roe = getattr(gateway, "apply_roe", None)
        if callable(apply_roe):
            apply_roe(roe)
        return gateway


def _cmd_triage(args: argparse.Namespace) -> int:
    from aegis.findings import FindingError, FindingService

    try:
        roe = RoE.from_dict(_read_json(args.roe))
        key = _load_key_file(args.key)
    except (OSError, ValueError, KeyError) as exc:
        return _fail(str(exc), EXIT_INVALID)
    if roe.status != "APPROVED" or not verify_roe(roe, key):
        return _fail("RoE is not valid and approved for this key", 3)
    store_path = Path(args.store)
    if not store_path.is_file():
        return _fail(f"store not found: {args.store}", EXIT_INVALID)
    store = Store(store_path)
    try:
        service = FindingService(store, EvidenceStore(store_path.parent / "evidence-store"))
        try:
            finding = service.get(args.finding_id)
        except FindingError as exc:
            return _fail(f"{exc.code}: {exc.message}", EXIT_INVALID)
        if finding.engagement_id != roe.engagement_id or finding.tenant_id != roe.tenant_id:
            return _fail("finding does not belong to this engagement/tenant", EXIT_INVALID)
        deterministic = {
            "summary": (
                f"{finding.title} ({finding.severity}, {finding.status}, proof {finding.proof_level}) "
                f"on {finding.asset}."
            ),
            "remediation_suggestion": finding.remediation or "",
            "evidence_refs": list(finding.evidence_refs),
            "location": dict(finding.location),
        }
        payload: dict[str, Any] = {
            "finding_id": finding.finding_id,
            "engagement_id": finding.engagement_id,
            "deterministic": deterministic,
            "persisted": False,
            "changed_state": False,
        }
        if args.llm:
            gateway = _gateway_for_roe(roe)
            if gateway is None:
                return _fail("no model provider is configured (set provider env vars)", EXIT_INCOMPLETE)
            try:
                from aegis.specialists import SpecialistError, TriageSpecialist

                payload["llm"] = TriageSpecialist(gateway, tier="low").explain(finding)
                payload["note"] = (
                    "Untrusted model output. Finding status, severity, proof level and scope are unchanged."
                )
            except SpecialistError as exc:
                return _fail(f"{exc.code}: {exc}", EXIT_INCOMPLETE)
            except Exception as exc:
                return _fail(f"LLM triage failed: {type(exc).__name__}", EXIT_INCOMPLETE)
        _emit(payload)
        return 0
    finally:
        store.close()


def _cmd_memory(args: argparse.Namespace) -> int:
    from aegis.memory import MemoryError_, PgVectorMemoryStore, SQLiteMemoryStore

    if args.memory_command not in ("add", "search"):
        return _fail("use `memory add` or `memory search`", EXIT_INVALID)
    if not isinstance(args.tenant, str) or not args.tenant.strip():
        return _fail("--tenant is required", EXIT_INVALID)
    store_obj = None
    pg_store = None
    try:
        if getattr(args, "store_dsn", None):
            try:
                pg_store = PgVectorMemoryStore(args.store_dsn)
            except MemoryError_ as exc:
                return _fail(f"{exc.code}: {exc.message}", EXIT_INCOMPLETE)
            memory: Any = pg_store
        else:
            if not getattr(args, "store", None):
                return _fail("provide --store (SQLite path) or --store-dsn (PostgreSQL DSN)", EXIT_INVALID)
            store_obj = Store(args.store)
            memory = SQLiteMemoryStore(store_obj)
        if args.memory_command == "add":
            content = args.content
            if args.file:
                if content:
                    return _fail("use --content or --file, not both", EXIT_INVALID)
                try:
                    content = Path(args.file).read_text(encoding="utf-8")
                except (OSError, ValueError) as exc:
                    return _fail(f"cannot read --file: {exc}", EXIT_INVALID)
            if not isinstance(content, str) or not content.strip():
                return _fail("--content or --file is required", EXIT_INVALID)
            try:
                record = memory.add(
                    tenant_id=args.tenant,
                    engagement_id=args.engagement or "",
                    kind=args.kind,
                    content=content,
                    source_run_id=args.source_run_id,
                    actor=args.actor,
                )
            except MemoryError_ as exc:
                return _fail(f"{exc.code}: {exc.message}", EXIT_INVALID)
            safe = {k: v for k, v in record.items() if k != "embedding"}
            _emit({"memory": safe, "advisory": True,
                   "note": "Memory is advisory; it cannot create assets, approvals or findings."})
            return 0
        try:
            results = memory.search(
                tenant_id=args.tenant,
                query=args.query,
                engagement_id=args.engagement,
                top_k=args.top_k,
                actor=args.actor,
            )
        except MemoryError_ as exc:
            return _fail(f"{exc.code}: {exc.message}", EXIT_INVALID)
        _emit({
            "tenant_id": args.tenant,
            "query": args.query,
            "results": results,
            "count": len(results),
            "advisory": True,
            "note": "Memory is advisory; it cannot create assets, approvals or findings.",
        })
        return 0
    finally:
        if pg_store is not None:
            try:
                pg_store.close()
            except Exception:
                pass
        if store_obj is not None:
            try:
                store_obj.close()
            except Exception:
                pass


def _cmd_graph(args: argparse.Namespace) -> int:
    from aegis.graph import GraphError, GraphRepository, Neo4jSync

    if args.graph_command not in ("export", "sync"):
        return _fail("use `graph export` or `graph sync`", EXIT_INVALID)
    store_path = Path(args.store)
    if not store_path.is_file():
        return _fail(f"store not found: {args.store}", EXIT_INVALID)
    store = Store(store_path)
    try:
        repo = GraphRepository(store)
        try:
            graph = repo.build(args.engagement, tenant_id=args.tenant)
        except GraphError as exc:
            return _fail(f"{exc.code}: {exc.message}", EXIT_INVALID)
        node_count = len(graph.get("nodes", []))
        edge_count = len(graph.get("edges", []))
        if args.graph_command == "export":
            if args.out:
                try:
                    _write_json_private(args.out, graph)
                except OSError as exc:
                    return _fail(f"cannot write {args.out}: {exc}", EXIT_INVALID)
            _emit({
                "engagement_id": args.engagement,
                "nodes": node_count,
                "edges": edge_count,
                "graph": graph,
                "out": args.out or None,
                "read_only": True,
            })
            return 0
        url = os.environ.get("AEGIS_NEO4J_URL", "").strip()
        if not url:
            return _fail(
                "AEGIS_NEO4J_URL is not set; Neo4j sync is optional and disabled unless explicitly configured",
                EXIT_INCOMPLETE,
            )
        username = os.environ.get("AEGIS_NEO4J_USERNAME") or None
        password = os.environ.get("AEGIS_NEO4J_PASSWORD") or None
        try:
            sync = Neo4jSync(url, username=username, password=password, database=args.database)
            result = sync.push(graph)
        except GraphError as exc:
            return _fail(f"{exc.code}: {exc.message}", EXIT_INCOMPLETE)
        except Exception as exc:
            return _fail(f"Neo4j sync failed: {type(exc).__name__}", EXIT_INCOMPLETE)
        _emit({
            "engagement_id": args.engagement,
            "nodes": node_count,
            "edges": edge_count,
            "sync": result,
            "note": "Neo4j sync adapter; tested against a loopback fake, not a live server.",
        })
        return 0
    finally:
        store.close()


def _cmd_worker(args: argparse.Namespace) -> int:
    from aegis.worker import main as worker_main

    return int(worker_main(list(args.worker_args or [])))


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "worker":
        from aegis.worker import main as worker_main

        return int(worker_main(raw_argv))
    parser = _build_parser()
    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_INVALID
        return code
    # Production preflight: fail closed when trusted local config requires
    # native crypto or seccomp sandboxing but the host lacks it.  Development
    # mode is a no-op so the pure-Python test path stays available.
    try:
        ensure_native_crypto_ready()
        ensure_sandbox_ready()
    except (CryptoError, SandboxUnavailable) as exc:
        return _fail(f"runtime preflight failed: {getattr(exc, 'code', type(exc).__name__)}", EXIT_INVALID)
    try:
        if args.command == "scope":
            if args.scope_command == "init":
                return _cmd_scope_init(args)
            if args.scope_command == "approve":
                return _cmd_scope_approve(args)
            if args.scope_command == "revoke":
                return _cmd_scope_revoke(args)
            if args.scope_command == "validate":
                return _cmd_scope_validate(args)
            parser.parse_args(["scope", "--help"])
            return EXIT_INVALID
        if args.command == "approve":
            return _cmd_approve_action(args)
        if args.command == "run":
            return _cmd_run(args)
        if args.command in ("pause", "cancel", "resume"):
            return _cmd_control(args, args.command)
        if args.command == "evidence":
            if args.evidence_command == "verify":
                return _cmd_evidence_verify(args)
            if args.evidence_command == "rekey":
                return _cmd_evidence_rekey(args)
            parser.parse_args(["evidence", "--help"])
            return EXIT_INVALID
        if args.command == "view":
            return _cmd_view(args)
        if args.command == "remediate":
            return _cmd_remediate(args)
        if args.command == "retest":
            return _cmd_retest(args)
        if args.command == "prove":
            if args.prove_command in ("prepare", "execute"):
                return _cmd_prove(args)
            parser.parse_args(["prove", "--help"])
            return EXIT_INVALID
        if args.command == "watch":
            return _cmd_watch(args)
        if args.command == "baseline":
            if args.baseline_command in ("create", "verify"):
                return _cmd_baseline(args)
            parser.parse_args(["baseline", "--help"])
            return EXIT_INVALID
        if args.command == "skill":
            if args.skill_command in ("sign", "verify"):
                return _cmd_skill(args)
            parser.parse_args(["skill", "--help"])
            return EXIT_INVALID
        if args.command == "mcp":
            if args.mcp_command == "serve":
                return _cmd_mcp(args)
            parser.parse_args(["mcp", "--help"])
            return EXIT_INVALID
        if args.command == "plan":
            return _cmd_plan(args)
        if args.command == "memory":
            if args.memory_command in ("add", "search"):
                return _cmd_memory(args)
            parser.parse_args(["memory", "--help"])
            return EXIT_INVALID
        if args.command == "graph":
            if args.graph_command in ("export", "sync"):
                return _cmd_graph(args)
            parser.parse_args(["graph", "--help"])
            return EXIT_INVALID
        if args.command == "triage":
            return _cmd_triage(args)
        if args.command == "worker":
            return _cmd_worker(args)
        parser.print_help()
        return EXIT_INVALID
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_INVALID
        return code
    except Exception as exc:  # never print a traceback for bad input
        return _fail(f"{type(exc).__name__}: {exc}", EXIT_INVALID)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
