#!/usr/bin/env python3
"""AEGIS deterministic local evaluation smoke runner (contract aegis-eval-v1).

Runs the local loopback lab scan through the normal AEGIS runner API, writes a
result JSON that matches benchmarks/schema.json, and keeps the blind and hinted
tracks separate. Standard library only. No external targets, no Docker, no LLM.

This is a contract smoke suite, not an effectiveness benchmark. No XBOW or
reference-project score is produced or claimed here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import aegis  # noqa: E402
from aegis.crypto import generate_signing_key  # noqa: E402
from aegis.evidence import EvidenceStore  # noqa: E402
from aegis.models import (  # noqa: E402
    CONFIRMED_STATUSES,
    EXIT_INCOMPLETE,
    PROOF_LEVELS,
    PROOF_ORDER,
    RoE,
)
from aegis.roe import approve_roe  # noqa: E402
from aegis.runner import run_scan  # noqa: E402
from aegis.tools import RULESET_VERSION  # noqa: E402
from labs.vulnerable_app.app import make_server  # noqa: E402

RUNNER_NAME = "local-lab-smoke"
RUNNER_VERSION = "0.1"
CONTRACT = "aegis-eval-v1"
SCHEMA_VERSION = "1.0"
TRACKS = ("blind", "hinted")
REQUIRED_PROOF_LEVEL = "REPRODUCED"
ALLOWED_FIXTURE_ROOT = "labs"
KNOWN_FIXTURE_KINDS = ("source_and_loopback_web_lab",)
SOURCE_ASSET_RE = re.compile(r"^repo:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

ALL_TOOLS = [
    "source.list", "source.read", "code.scan", "http.observe",
    "http.active_probe", "terminal.session", "python.session", "browser.session", "proof.lab_demo",
]


# ---------------------------------------------------------------------------
# Minimal JSON Schema (draft 2020-12 subset) validator, stdlib only.
# Supports: type (string or list), required, properties, additionalProperties,
# items, enum, const, pattern, minimum, minLength, minItems, $ref (local only).
# ---------------------------------------------------------------------------

def _resolve_ref(ref: str, root: dict) -> dict:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        raise ValueError(f"unsupported $ref: {ref!r}")
    node: Any = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        node = node[part]
    if not isinstance(node, dict):
        raise ValueError(f"$ref does not point to a schema object: {ref!r}")
    return node


def _is_type(value: Any, type_name: str) -> bool:
    if type_name == "object":
        return isinstance(value, dict)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "null":
        return value is None
    return False


def validate_instance(instance: Any, schema: dict, root: dict | None = None, path: str = "$") -> list[str]:
    """Return a list of schema errors. An empty list means valid."""
    root = root if root is not None else schema
    errors: list[str] = []
    if "$ref" in schema:
        errors.extend(validate_instance(instance, _resolve_ref(schema["$ref"], root), root, path))
        siblings = {key: value for key, value in schema.items() if key != "$ref"}
        if siblings:
            errors.extend(validate_instance(instance, siblings, root, path))
        return errors
    if "type" in schema:
        allowed = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(instance, name) for name in allowed):
            errors.append(f"{path}: expected type {allowed}, got {type(instance).__name__}")
            return errors
    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: {instance!r} is not one of {schema['enum']!r}")
    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            errors.append(f"{path}: string shorter than {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(f"{path}: string does not match pattern {schema['pattern']!r}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: {instance} is less than minimum {schema['minimum']}")
    if isinstance(instance, dict):
        if "minProperties" in schema and len(instance) < schema["minProperties"]:
            errors.append(f"{path}: object has fewer than {schema['minProperties']} properties")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: array has fewer than {schema['minItems']} items")
        if isinstance(schema.get("items"), dict):
            for index, item in enumerate(instance):
                errors.extend(validate_instance(item, schema["items"], root, f"{path}[{index}]"))
    if isinstance(instance, dict):
        props = schema.get("properties", {})
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}: missing required property {key!r}")
        for key, value in instance.items():
            if key in props:
                errors.extend(validate_instance(value, props[key], root, f"{path}.{key}"))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: unexpected property {key!r}")
            elif isinstance(schema.get("additionalProperties"), dict):
                errors.extend(validate_instance(value, schema["additionalProperties"], root, f"{path}.{key}"))
    return errors


# ---------------------------------------------------------------------------
# Classification and summaries (pure helpers, testable without scanning)
# ---------------------------------------------------------------------------

def proof_gate(proof: dict | None, *, confirmed_findings: int) -> list[str]:
    """Return proof-gate failure codes. An empty list means the proof gate passes.

    A supported case can pass only when the evidence bundle exists, verifies, has a
    valid signature, and every confirmed finding has proof at or above REPRODUCED.
    """
    if not isinstance(proof, dict):
        return ["proof_missing"]
    reasons: list[str] = []
    if not proof.get("evidence_bundle_present"):
        reasons.append("proof_bundle_missing")
    if not proof.get("evidence_bundle_valid"):
        reasons.append("proof_bundle_invalid")
    if not proof.get("signature_valid"):
        reasons.append("proof_signature_invalid")
    if int(confirmed_findings) > 0:
        min_level = proof.get("min_proof_level")
        if not min_level:
            reasons.append("proof_level_missing")
        elif PROOF_ORDER.get(str(min_level), -1) < PROOF_ORDER[REQUIRED_PROOF_LEVEL]:
            reasons.append("proof_below_reproduced")
    return reasons


def classify_case(
    expected: dict,
    observed_rules: Iterable[str],
    *,
    confirmed_findings: int,
    scan_status: str | None,
    exit_code: int | None,
    incomplete_reasons: Iterable[str],
    proof: dict | None = None,
) -> dict:
    """Classify one case. Unsupported, incomplete and error never count as clean."""
    expected_rules = sorted({str(rule) for rule in (expected.get("rules") or [])})
    observed_sorted = sorted({str(rule) for rule in observed_rules})
    classification = {
        "clean_negative": False,
        "false_positive": False,
        "unsupported": False,
        "incomplete": False,
        "error": False,
    }
    proof_reasons: list[str] = []
    if not expected.get("supported", True):
        classification["unsupported"] = True
        return {
            "outcome": "unsupported",
            "missing_rules": [],
            "unexpected_rules": observed_sorted,
            "classification": classification,
            "proof_reasons": proof_reasons,
        }
    missing = sorted(set(expected_rules) - set(observed_sorted))
    unexpected = sorted(set(observed_sorted) - set(expected_rules))
    classification["false_positive"] = bool(unexpected)
    reasons = [str(reason) for reason in incomplete_reasons if str(reason)]
    if scan_status != "COMPLETED":
        classification["error"] = True
        outcome = "error"
    elif reasons or exit_code == EXIT_INCOMPLETE:
        classification["incomplete"] = True
        outcome = "incomplete"
    else:
        minimum = int(expected.get("min_confirmed_findings", 0) or 0)
        ok = not missing and not unexpected and int(confirmed_findings) >= minimum
        if not ok:
            outcome = "fail"
        else:
            proof_reasons = proof_gate(proof, confirmed_findings=int(confirmed_findings))
            if proof_reasons:
                classification["incomplete"] = True
                outcome = "incomplete"
            else:
                outcome = "pass"
                # A clean negative is only a passing case with zero expected rules and no noise.
                classification["clean_negative"] = bool(not expected_rules and not unexpected)
    return {
        "outcome": outcome,
        "missing_rules": missing,
        "unexpected_rules": unexpected,
        "classification": classification,
        "proof_reasons": proof_reasons,
    }


def result_exit_code(result: dict, validation_errors: Iterable[str]) -> int:
    """Exit 1 on schema mismatch or on any fail/incomplete/error case; unsupported is allowed."""
    if list(validation_errors):
        return 1
    for track in (result.get("tracks") or {}).values():
        for case in (track or {}).get("cases") or []:
            if case.get("outcome") in ("fail", "incomplete", "error"):
                return 1
    return 0


def summarize_cases(cases: Iterable[dict]) -> dict:
    counts = {
        "cases_total": 0,
        "passed": 0,
        "failed": 0,
        "unsupported": 0,
        "incomplete": 0,
        "error": 0,
        "clean_negatives": 0,
        "false_positive_cases": 0,
    }
    for case in cases:
        counts["cases_total"] += 1
        outcome = case.get("outcome")
        if outcome == "pass":
            counts["passed"] += 1
        elif outcome == "fail":
            counts["failed"] += 1
        elif outcome == "unsupported":
            counts["unsupported"] += 1
        elif outcome == "incomplete":
            counts["incomplete"] += 1
        elif outcome == "error":
            counts["error"] += 1
        classification = case.get("classification") or {}
        if classification.get("clean_negative"):
            counts["clean_negatives"] += 1
        if classification.get("false_positive"):
            counts["false_positive_cases"] += 1
    counts["complete_cases"] = counts["passed"] + counts["failed"]
    counts["not_complete_cases"] = counts["unsupported"] + counts["incomplete"] + counts["error"]
    return counts


# ---------------------------------------------------------------------------
# Lab runner
# ---------------------------------------------------------------------------

class _LabServer:
    """Ephemeral loopback lab app; authorized fixture only."""

    def __enter__(self) -> "_LabServer":
        self.server = make_server("127.0.0.1", 0)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self.thread.start()
        return self

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def __exit__(self, *exc: object) -> None:
        try:
            self.server.shutdown()
        finally:
            self.server.server_close()


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _make_roe(key: Any, *, engagement_id: str, include: list[str]) -> RoE:
    now = datetime.now(timezone.utc)
    roe = RoE(
        engagement_id=engagement_id,
        assets_include=list(include),
        starts_at=_iso(now - timedelta(minutes=5)),
        ends_at=_iso(now + timedelta(minutes=60)),
        allowed_tools=list(ALL_TOOLS),
        maximum_risk="R1",
    )
    return approve_roe(roe, key, "user_ops")


def _proof_bounds(levels: Iterable[str]) -> tuple[str | None, str | None]:
    order = list(PROOF_LEVELS)
    ranked = [level for level in levels if level in order]
    if not ranked:
        return None, None
    ranked.sort(key=order.index)
    return ranked[0], ranked[-1]


def _rel(path: Path, base: Path) -> str | None:
    if not path.exists():
        return None
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def resolve_fixture_root(fixture: dict, *, repo_root: Path | None = None) -> Path:
    """Resolve a fixture source_root and require it inside <repo>/labs (no escape)."""
    raw = fixture.get("source_root")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"fixture {fixture.get('id')!r}: source_root must be a non-empty string")
    raw_path = Path(raw)
    if raw_path.is_absolute() or ".." in raw_path.parts:
        raise ValueError(
            f"fixture {fixture.get('id')!r}: source_root must be a relative path inside {ALLOWED_FIXTURE_ROOT}/"
        )
    root_base = (repo_root or ROOT).resolve()
    allowed_root = (root_base / ALLOWED_FIXTURE_ROOT).resolve()
    candidate = (root_base / raw_path).resolve()
    try:
        candidate.relative_to(allowed_root)
    except ValueError:
        raise ValueError(
            f"fixture {fixture.get('id')!r}: source_root resolves outside {ALLOWED_FIXTURE_ROOT}/"
        ) from None
    if not candidate.is_dir():
        raise ValueError(f"fixture {fixture.get('id')!r}: source_root does not exist: {raw}")
    return candidate


def validate_case_id(case_id: Any) -> str:
    """Require case_id to be one safe path segment (no separators, no traversal)."""
    if not isinstance(case_id, str) or CASE_ID_RE.fullmatch(case_id) is None:
        raise ValueError(
            f"case_id {case_id!r} must be a single safe path segment matching {CASE_ID_RE.pattern}"
        )
    return case_id


def prepare_case_output_dir(artifacts_root: Path, case_id: str) -> Path:
    """Create one fresh case directory strictly inside artifacts_root, failing closed."""
    validate_case_id(case_id)
    base = Path(artifacts_root).resolve()
    raw_case_out = base / case_id
    if raw_case_out.is_symlink() or raw_case_out.exists():
        raise ValueError(f"case directory already exists: {case_id!r}")
    case_out = raw_case_out.resolve()
    try:
        case_out.relative_to(base)
    except ValueError:
        raise ValueError(f"case_id {case_id!r} resolves outside artifacts_root") from None
    if case_out == base or case_out.exists() or case_out.is_symlink():
        raise ValueError(f"case directory is not fresh: {case_id!r}")
    case_out.mkdir(parents=False, exist_ok=False)
    return case_out


def load_cases(case_file: Path, *, repo_root: Path | None = None) -> dict:
    spec = json.loads(case_file.read_text(encoding="utf-8"))
    if not isinstance(spec, dict):
        raise ValueError("case file must be a JSON object")
    fixtures = spec.get("fixtures")
    cases = spec.get("cases")
    if not isinstance(fixtures, list) or not fixtures:
        raise ValueError("case file needs at least one fixture")
    if not isinstance(cases, list) or not cases:
        raise ValueError("case file needs at least one case")
    fixture_ids = set()
    for fixture in fixtures:
        if not isinstance(fixture, dict) or not fixture.get("id"):
            raise ValueError("every fixture needs an id")
        fixture_id = fixture["id"]
        for key in ("kind", "source_root", "source_asset", "description"):
            if not isinstance(fixture.get(key), str) or not fixture[key].strip():
                raise ValueError(f"fixture {fixture_id!r}: {key} must be a non-empty string")
        if fixture.get("authorized") is not True:
            raise ValueError(f"fixture {fixture_id!r} is not marked authorized")
        if fixture["kind"] not in KNOWN_FIXTURE_KINDS:
            raise ValueError(f"fixture {fixture_id!r}: unsupported kind {fixture['kind']!r}")
        if not SOURCE_ASSET_RE.match(fixture["source_asset"]):
            raise ValueError(
                f"fixture {fixture_id!r}: source_asset must match repo:<owner>/<name>"
            )
        resolve_fixture_root(fixture, repo_root=repo_root)
        fixture_ids.add(fixture_id)
    seen: set[str] = set()
    for case in cases:
        if not isinstance(case, dict) or not case.get("case_id"):
            raise ValueError("every case needs a case_id")
        case_id = case["case_id"]
        validate_case_id(case_id)
        if case_id in seen:
            raise ValueError(f"duplicate case_id: {case_id}")
        seen.add(case_id)
        if case.get("track") not in TRACKS:
            raise ValueError(f"case {case_id}: track must be one of {TRACKS}")
        if case.get("fixture") not in fixture_ids:
            raise ValueError(f"case {case_id}: unknown fixture")
        if not isinstance(case.get("hints", []), list):
            raise ValueError(f"case {case_id}: hints must be a list")
        expected = case.get("expected")
        if not isinstance(expected, dict) or not isinstance(expected.get("rules"), list):
            raise ValueError(f"case {case_id}: expected.rules must be a list")
    return spec


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _provenance() -> dict[str, Any]:
    """Record the exact code tree and runner/schema hashes for this result.

    A source checkout with a clean git tree records the full HEAD commit and
    ``dirty: false``. A checkout without git (for example the clean-install
    tarball) or with modified tracked/untracked files records ``dirty: true``;
    ``publish_result.py`` refuses dirty/unknown provenance for frozen results.
    """
    commit = "unknown-no-git"
    dirty = True
    try:
        head = subprocess.run(
            ["git", "-C", str(ROOT), "rev-parse", "--verify", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        status = subprocess.run(
            ["git", "-C", str(ROOT), "status", "--porcelain"],
            capture_output=True, text=True, timeout=10,
        )
        candidate = (head.stdout or "").strip()
        if head.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", candidate) and status.returncode == 0:
            commit = candidate
            dirty = bool((status.stdout or "").strip())
    except (OSError, subprocess.SubprocessError):
        pass
    return {
        "source_commit": commit,
        "dirty": dirty,
        "runner_sha256": _file_sha256(Path(__file__)),
        "schema_sha256": _file_sha256(ROOT / "benchmarks" / "schema.json"),
        "scanner_ruleset_version": str(RULESET_VERSION),
    }


def run_suite(case_file: Path, *, tracks: list[str], seed: int) -> dict[str, Any]:
    spec = load_cases(case_file)
    fixtures = {fixture["id"]: fixture for fixture in spec["fixtures"]}
    cases = [case for case in spec["cases"] if case["track"] in tracks]

    out: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "contract": CONTRACT,
        "suite_id": str(spec.get("suite_id") or case_file.stem),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "provenance": _provenance(),
        "runner": {
            "name": RUNNER_NAME,
            "version": RUNNER_VERSION,
            "command": "python3 benchmarks/run_benchmark.py --out <result.json> --case-file benchmarks/cases/local_lab.json",
        },
        "environment": {
            "aegis_version": aegis.__version__,
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "fixtures": [
            {
                "id": fixture["id"],
                "kind": fixture["kind"],
                "authorized": fixture["authorized"],
                "source_root": fixture["source_root"],
                "description": fixture["description"],
            }
            for fixture in spec["fixtures"]
        ],
        "seeds": [seed],
        "tracks_requested": list(tracks),
        "cost": {
            "model_calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "usd": 0.0,
            "note": "Zero: the deterministic baseline uses no LLM. Cost fields exist for future LLM tracks.",
        },
        "tracks": {
            track: {
                "track": track,
                "cases": [],
                "summary": summarize_cases([]),
            }
            for track in tracks
        },
        "unverified": [
            "No public detection or effectiveness benchmark has been run. This suite is a deterministic contract smoke test on one local lab fixture only.",
            "The XBOW 104-challenge track is future external work; no XBOW score is claimed.",
            "Live LLM providers, real GitHub, real Neo4j, Docker/Kubernetes deployments, and a browser driver were not exercised.",
            "False-positive review is manual: unexpected_rules per case lists what needs review. No reviewer has signed off automation.",
        ],
    }
    return out


def run_cases(
    spec: dict,
    result: dict[str, Any],
    *,
    out_path: Path,
    artifacts_root: Path,
    seed: int,
) -> None:
    fixtures = {fixture["id"]: fixture for fixture in spec["fixtures"]}
    key = generate_signing_key("ed25519")
    base = out_path.parent
    servers: dict[str, _LabServer] = {}
    try:
        for fixture in spec["fixtures"]:
            if fixture.get("kind") == "source_and_loopback_web_lab":
                servers[fixture["id"]] = _LabServer().__enter__()
        for case in spec["cases"]:
            track = case["track"]
            if track not in result["tracks"]:
                continue
            fixture = fixtures[case["fixture"]]
            if fixture["id"] not in servers:
                raise ValueError(f"fixture {fixture['id']!r} has no supported runner")
            case_id = validate_case_id(case["case_id"])
            case_out = prepare_case_output_dir(artifacts_root, case_id)
            expected = case.get("expected") or {}
            supported = bool(expected.get("supported", True))
            flags = {
                "clean_negative": False,
                "false_positive": False,
                "unsupported": False,
                "incomplete": False,
                "error": False,
            }
            proof: dict[str, Any] | None = None
            observed = {"rules": [], "confirmed_findings": 0, "proof_levels": []}
            artifacts = {
                "out_dir": _rel(case_out, base),
                "findings_json": None,
                "sarif": None,
                "report_md": None,
                "run_manifest": None,
                "evidence_bundle": None,
            }
            trace: dict[str, Any] = {
                "command": "not executed (unsupported by engine)",
                "scan_api": "none",
                "run_id": None,
                "scan_status": "SKIPPED_UNSUPPORTED",
                "exit_code": None,
                "elapsed_ms": 0,
            }
            incomplete_reasons: list[str] = []
            if supported:
                source_root = resolve_fixture_root(fixture)
                include = [fixture["source_asset"]]
                use_web = "web" in (case.get("scope") or [])
                if use_web:
                    include.append("127.0.0.1")
                target_url = servers[fixture["id"]].url if use_web else None
                roe = _make_roe(key, engagement_id=f"eng_bench_{case_id}_{seed}", include=include)
                started = time.monotonic()
                trace["command"] = (
                    "aegis.runner.run_scan(source_asset=..., target_url="
                    + ("loopback" if use_web else "none")
                    + ")"
                )
                trace["scan_api"] = "aegis.runner.run_scan"
                try:
                    run_result = run_scan(
                        roe=roe,
                        signing_key=key,
                        out_dir=case_out,
                        source_asset=fixture["source_asset"],
                        source_root=source_root,
                        target_url=target_url,
                        fail_on="critical",
                    )
                    trace["run_id"] = run_result.run_id or None
                    trace["scan_status"] = run_result.status
                    trace["exit_code"] = run_result.exit_code
                except Exception as exc:  # one broken case must not hide the rest
                    trace["scan_status"] = f"ERROR: {type(exc).__name__}"
                    incomplete_reasons.append(f"runner error: {type(exc).__name__}")
                    run_result = None
                trace["elapsed_ms"] = int((time.monotonic() - started) * 1000)

                manifest_path = case_out / "run-manifest.json"
                findings_path = case_out / "findings.json"
                bundle_path = case_out / "evidence-bundle"
                artifacts.update(
                    {
                        "findings_json": _rel(findings_path, base),
                        "sarif": _rel(case_out / "findings.sarif", base),
                        "report_md": _rel(case_out / "report.md", base),
                        "run_manifest": _rel(manifest_path, base),
                        "evidence_bundle": _rel(bundle_path, base),
                    }
                )
                manifest: dict[str, Any] = {}
                if manifest_path.is_file():
                    try:
                        loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict):
                            manifest = loaded
                    except (OSError, ValueError):
                        incomplete_reasons.append("run-manifest.json unreadable")
                if manifest:
                    incomplete_reasons.extend(str(reason) for reason in (manifest.get("incomplete_reasons") or []))
                    if manifest.get("status") not in (None, "COMPLETED"):
                        incomplete_reasons.append(f"scan status {manifest.get('status')}")
                confirmed: list[dict] = []
                all_findings: list[dict] = []
                if findings_path.is_file():
                    try:
                        findings_doc = json.loads(findings_path.read_text(encoding="utf-8"))
                        raw_findings = findings_doc.get("findings") if isinstance(findings_doc, dict) else []
                        for finding in raw_findings or []:
                            if not isinstance(finding, dict):
                                continue
                            all_findings.append(finding)
                            if finding.get("status") in CONFIRMED_STATUSES:
                                confirmed.append(finding)
                    except (OSError, ValueError):
                        incomplete_reasons.append("findings.json unreadable")
                observed_rules = sorted(
                    {
                        str(finding["location"]["rule_id"])
                        for finding in all_findings
                        if isinstance(finding.get("location"), dict) and finding["location"].get("rule_id")
                    }
                )
                levels = sorted({str(finding.get("proof_level")) for finding in confirmed if finding.get("proof_level")})
                min_level, max_level = _proof_bounds(levels)
                observed = {
                    "rules": observed_rules,
                    "confirmed_findings": len(confirmed),
                    "proof_levels": levels,
                }
                verification: dict[str, Any] = {}
                if bundle_path.is_dir():
                    try:
                        verification = EvidenceStore.verify_bundle(bundle_path, key=key)
                    except Exception as exc:
                        verification = {"valid": False, "signature_valid": False, "errors": [type(exc).__name__]}
                proof = {
                    "evidence_bundle_present": bundle_path.is_dir(),
                    "evidence_bundle_valid": bool(verification.get("valid")),
                    "signature_valid": bool(verification.get("signature_valid")),
                    "min_proof_level": min_level,
                    "max_proof_level": max_level,
                }
                scan_status = trace["scan_status"]
                exit_code = trace["exit_code"]
                if run_result is None:
                    scan_status = "ERROR"
                decision = classify_case(
                    expected,
                    observed["rules"],
                    confirmed_findings=observed["confirmed_findings"],
                    scan_status=scan_status,
                    exit_code=exit_code,
                    incomplete_reasons=incomplete_reasons,
                    proof=proof,
                )
                for proof_reason in decision.get("proof_reasons") or []:
                    if proof_reason not in incomplete_reasons:
                        incomplete_reasons.append(proof_reason)
            else:
                decision = classify_case(
                    expected,
                    [],
                    confirmed_findings=0,
                    scan_status="SKIPPED_UNSUPPORTED",
                    exit_code=None,
                    incomplete_reasons=[],
                )
            flags = decision["classification"]
            result["tracks"][track]["cases"].append(
                {
                    "case_id": case_id,
                    "track": track,
                    "fixture": fixture["id"],
                    "hints": list(case.get("hints") or []),
                    "outcome": decision["outcome"],
                    "classification": flags,
                    "expected": {
                        "rules": sorted({str(rule) for rule in (expected.get("rules") or [])}),
                        "supported": supported,
                        "min_confirmed_findings": int(expected.get("min_confirmed_findings", 0) or 0),
                        "hints_used_by_scanner": bool(expected.get("hints_used_by_scanner", False)),
                    },
                    "observed": observed,
                    "missing_rules": decision["missing_rules"],
                    "unexpected_rules": decision["unexpected_rules"],
                    "proof": proof,
                    "artifacts": artifacts,
                    "trace": trace,
                    "metrics": {"model_calls": 0, "tokens": 0, "usd": 0.0},
                    "incomplete_reasons": incomplete_reasons,
                    "note": str(case.get("note") or ""),
                }
            )
    finally:
        for server in servers.values():
            try:
                server.__exit__(None, None, None)
            except Exception:
                pass
    for track in result["tracks"]:
        result["tracks"][track]["summary"] = summarize_cases(result["tracks"][track]["cases"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the AEGIS deterministic local evaluation smoke suite.")
    parser.add_argument("--out", required=True, help="path for the result JSON")
    parser.add_argument("--case-file", default=str(ROOT / "benchmarks" / "cases" / "local_lab.json"))
    parser.add_argument("--schema-file", default=str(ROOT / "benchmarks" / "schema.json"))
    parser.add_argument("--tracks", default="blind,hinted", help="comma-separated tracks (blind,hinted)")
    parser.add_argument("--seed", type=int, default=0, help="seed recorded in the result (deterministic baseline: 0)")
    args = parser.parse_args(argv)

    tracks = [track.strip() for track in args.tracks.split(",") if track.strip()]
    for track in tracks:
        if track not in TRACKS:
            parser.error(f"unknown track: {track}")
    if not tracks:
        parser.error("at least one track is required")

    case_file = Path(args.case_file).resolve()
    out_path = Path(args.out).resolve()
    schema_path = Path(args.schema_file).resolve()
    try:
        spec = load_cases(case_file)
    except (OSError, ValueError) as exc:
        print(f"CASE_FILE_INVALID: {exc}", file=sys.stderr)
        return 2
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result = run_suite(case_file, tracks=tracks, seed=args.seed)
    # Fresh per-run artifact directory. Never delete a pre-existing directory.
    artifacts_root = Path(tempfile.mkdtemp(prefix=out_path.stem + "-artifacts-", dir=str(out_path.parent)))
    try:
        run_cases(spec, result, out_path=out_path, artifacts_root=artifacts_root, seed=args.seed)
    except Exception:
        raise
    # Fill suite_id from the loaded spec even when run_suite was called twice.
    result["suite_id"] = str(spec.get("suite_id") or case_file.stem)

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validation_errors = validate_instance(result, schema)
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(result, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    tmp_path.replace(out_path)

    summary = {
        "result": str(out_path),
        "artifacts_root": str(artifacts_root),
        "suite_id": result["suite_id"],
        "contract": result["contract"],
        "tracks": {track: result["tracks"][track]["summary"] for track in result["tracks"]},
        "validation_errors": validation_errors,
    }
    print(json.dumps(summary, indent=2))
    exit_code = result_exit_code(result, validation_errors)
    if validation_errors:
        print("SCHEMA_VALIDATION_FAILED", file=sys.stderr)
    elif exit_code:
        print("BENCHMARK_CASES_FAILED", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
