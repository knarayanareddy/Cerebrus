"""V3-06 proof-class tests: two-account IDOR, SSRF callback and POST/JSON probes.

All fixtures are loopback-only.  The sandbox script is executed directly as a
subprocess against the loopback lab fixture so the oracle logic is exercised
without requiring OS-namespace support in the local VM.
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from aegis.egress import EgressGuard
from aegis.findings import TransitionError
from aegis.evidence import EvidenceStore
from aegis.models import Action, BudgetState, PolicyRequest, RoE, new_id
from aegis.policy import evaluate_action
from aegis.proof_harnesses import (
    ALL_HARNESSES,
    IDOR_ORACLE_FIELDS,
    IMPACT_HARNESSES,
    PINNED_LAB_SHA256,
    PROOF_CONTRACT_VERSION,
    PROOF_HARNESS_TOOL,
    SSRF_ORACLE_FIELDS,
    _HARNESS_SCRIPT,
    _observable_digest,
    build_harness_contract,
    proof_class_coverage,
    proof_class_status,
    proof_plugin,
    register_proof_harness_tools,
    unsupported_proof_classes,
    validate_oracle_evidence,
    verify_harness_payload,
)
from aegis.roe import approve_roe
from aegis.scope import ScopeMatcher
from aegis.store import Store
from aegis.tools import ToolContext, ToolError, ToolRegistry
from labs.vulnerable_app.app import LAB_SSRF_EVENTS, make_server
from tests.test_proof import ProofTestCase

KEY = bytes(range(32))
NOW = "2026-12-28T12:00:00Z"


def _idor_env(base: str, *, canary: str = "AEGISIDORCANARY01") -> dict:
    env = dict(os.environ)
    env.update(
        {
            "AEGIS_HARNESS": "idor_two_account",
            "AEGIS_CANARY": canary,
            "AEGIS_URL": base + "/lab/objects/obj-alice-1",
            "AEGIS_CONTROL_URL": base + "/lab/objects/obj-bob-1",
            "AEGIS_OWNER": "alice",
            "AEGIS_REQUESTER": "bob",
            "AEGIS_EQUAL": "carol",
            "AEGIS_PRIVATE_URL": base + "/lab/objects/obj-private-1",
            "AEGIS_OBJECT_ID": "obj-alice-1",
        }
    )
    return env


def _ssrf_env(base: str, *, canary: str = "AEGISSSRFCANARY01") -> dict:
    env = dict(os.environ)
    env.update(
        {
            "AEGIS_HARNESS": "ssrf_callback",
            "AEGIS_CANARY": canary,
            "AEGIS_URL": base + "/lab/ssrf/fetch",
            "AEGIS_CALLBACK_URL": base + "/lab/ssrf/callback",
            "AEGIS_EVENTS_URL": base + "/lab/ssrf/events",
        }
    )
    return env


def _run_script(env: dict) -> dict:
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", _HARNESS_SCRIPT],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


class _LabFixture:
    def __init__(self) -> None:
        LAB_SSRF_EVENTS.clear()
        self.server = make_server("127.0.0.1", 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _CleanHandler(BaseHTTPRequestHandler):
    """Control fixture: enforces ownership and blocks server-side fetch."""

    owned = {"alice": "obj-alice-1", "bob": "obj-bob-1", "carol": "obj-carol-1"}
    objects = {
        "obj-alice-1": "alice",
        "obj-bob-1": "bob",
        "obj-carol-1": "carol",
        "obj-private-1": "admin",
    }

    def log_message(self, fmt, *args):
        return

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlsplit(self.path)
        cookie = self.headers.get("Cookie") or ""
        user = ""
        for part in cookie.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name == "lab_session" and value in self.owned:
                user = value
        if parsed.path.startswith("/lab/objects/"):
            if not user:
                self._send(401, {"error": "unauthenticated"})
                return
            object_id = parsed.path[len("/lab/objects/"):]
            owner = self.objects.get(object_id)
            if owner is None:
                self._send(404, {"error": "not_found"})
                return
            if owner != user:
                self._send(403, {"error": "forbidden"})
                return
            self._send(200, {"object_id": object_id, "owner": owner})
            return
        if parsed.path == "/lab/ssrf/fetch":
            self._send(400, {"error": "blocked"})
            return
        if parsed.path == "/lab/ssrf/events":
            self._send(200, {"hits": 0})
            return
        self._send(404, {"error": "not_found"})


class ProofClassContractTests(unittest.TestCase):
    def test_coverage_map_is_explicit_and_unsupported_is_visible(self) -> None:
        coverage = proof_class_coverage()
        self.assertEqual(coverage["idor"], "supported_loopback_fixture")
        self.assertEqual(coverage["ssrf"], "supported_loopback_fixture")
        self.assertEqual(proof_class_status("csrf"), "unsupported")
        self.assertEqual(proof_class_status("never_heard_of_it"), "unsupported")
        unsupported = unsupported_proof_classes()
        self.assertIn("csrf", unsupported)
        self.assertIn("request_smuggling", unsupported)
        self.assertIn("race_condition", unsupported)
        self.assertNotIn("idor", unsupported)

    def test_new_plugins_declare_class_specific_contracts(self) -> None:
        self.assertTrue(IMPACT_HARNESSES <= ALL_HARNESSES)
        idor = proof_plugin("idor_two_account")
        self.assertTrue(idor.impact_capable)
        self.assertEqual(idor.max_proof_level, "IMPACT_DEMONSTRATED")
        self.assertEqual(idor.required_oracle_fields, IDOR_ORACLE_FIELDS)
        self.assertIn("equivalent_privilege_negative_control", idor.preconditions)
        ssrf = proof_plugin("ssrf_callback")
        self.assertTrue(ssrf.impact_capable)
        self.assertEqual(ssrf.required_oracle_fields, SSRF_ORACLE_FIELDS)
        self.assertIn("controlled_loopback_callback", ssrf.preconditions)
        post = proof_plugin("json_body_canary")
        self.assertFalse(post.impact_capable)
        self.assertEqual(post.max_proof_level, "REPRODUCED")
        self.assertEqual(post.rule_ids, ("AEGIS-XSS-001",))


class ProofClassOracleLogicTests(unittest.TestCase):
    def test_idor_script_demonstrates_impact_on_vulnerable_lab(self) -> None:
        lab = _LabFixture()
        try:
            result = _run_script(_idor_env(lab.base))
        finally:
            lab.close()
        self.assertTrue(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertEqual(result["impact_result"], "impact_demonstrated")
        self.assertEqual(result["requests_made"], 4)
        evidence = result["oracle_evidence"]
        self.assertEqual(set(evidence.keys()), set(IDOR_ORACLE_FIELDS))
        self.assertEqual(evidence["owner_principal"], "alice")
        self.assertEqual(evidence["requester_principal"], "bob")
        self.assertEqual(evidence["object_id"], "obj-alice-1")
        self.assertEqual(evidence["own_object_id"], "obj-bob-1")
        self.assertEqual(evidence["private_url"], lab.base + "/lab/objects/obj-private-1")
        self.assertEqual(evidence["origin"], lab.base)
        self.assertEqual(evidence["own_object_status"], 200)
        self.assertEqual(evidence["cross_object_status"], 200)
        self.assertEqual(evidence["cross_object_owner"], "alice")
        self.assertEqual(evidence["equal_privilege_denied_status"], 403)
        self.assertEqual(evidence["unauthenticated_status"], 401)

    def test_idor_script_does_not_claim_impact_on_clean_control(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _CleanHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            result = _run_script(_idor_env(base))
        finally:
            server.shutdown()
            server.server_close()
        self.assertFalse(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "OBSERVED")
        self.assertEqual(result["impact_result"], "no_impact")
        self.assertEqual(result["oracle_evidence"]["cross_object_status"], 403)
        ok, reason, _ = validate_oracle_evidence(
            proof_plugin("idor_two_account"), result["oracle_evidence"], impact=False
        )
        self.assertTrue(ok, reason)

    def test_idor_script_rejects_missing_private_control_or_same_owner(self) -> None:
        lab = _LabFixture()
        try:
            # Equal-privilege control points at a member-owned object that is
            # readable (200), so the negative control fails and impact is refused.
            env = _idor_env(lab.base)
            env["AEGIS_EQUAL"] = "carol"
            env["AEGIS_PRIVATE_URL"] = lab.base + "/lab/objects/obj-bob-1"
            result = _run_script(env)
        finally:
            lab.close()
        self.assertFalse(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "OBSERVED")
        ok, reason, _ = validate_oracle_evidence(
            proof_plugin("idor_two_account"), result["oracle_evidence"], impact=True
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "PROOF_ORACLE_EVIDENCE_UNPROVEN")

    def test_idor_script_with_identical_principals_cannot_pass_validation(self) -> None:
        evidence = {
            "owner_principal": "alice",
            "requester_principal": "alice",
            "object_id": "obj-alice-1",
            "origin": "http://127.0.0.1:8080",
            "own_object_id": "obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "own_object_status": 200,
            "cross_object_status": 200,
            "cross_object_owner": "alice",
            "equal_privilege_denied_status": 403,
            "unauthenticated_status": 401,
        }
        ok, reason, _ = validate_oracle_evidence(
            proof_plugin("idor_two_account"), evidence, impact=True
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "PROOF_ORACLE_EVIDENCE_INVALID")

    def test_ssrf_script_demonstrates_controlled_callback_on_lab(self) -> None:
        lab = _LabFixture()
        try:
            result = _run_script(_ssrf_env(lab.base))
        finally:
            lab.close()
        self.assertTrue(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertEqual(result["requests_made"], 5)
        evidence = result["oracle_evidence"]
        self.assertEqual(set(evidence.keys()), set(SSRF_ORACLE_FIELDS))
        self.assertEqual(evidence["callback_token"], "AEGISSSRFCANARY01")
        self.assertEqual(evidence["origin"], lab.base)
        self.assertEqual(evidence["callback_url"], lab.base + "/lab/ssrf/callback")
        self.assertEqual(evidence["events_url"], lab.base + "/lab/ssrf/events")
        self.assertEqual(evidence["fetch_status"], 200)
        self.assertEqual(evidence["callback_hits_before"], 0)
        self.assertEqual(evidence["callback_hits_after_fetch"], 1)
        self.assertEqual(evidence["negative_fetch_status"], 400)
        self.assertEqual(evidence["callback_hits_after_negative"], 1)

    def test_ssrf_script_does_not_claim_impact_when_fetch_is_blocked(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), _CleanHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            result = _run_script(_ssrf_env(base))
        finally:
            server.shutdown()
            server.server_close()
        self.assertFalse(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "OBSERVED")
        self.assertEqual(result["oracle_evidence"]["callback_hits_before"], 0)
        self.assertEqual(result["oracle_evidence"]["callback_hits_after_fetch"], 0)

    def test_json_body_canary_is_reproduced_only(self) -> None:
        lab = _LabFixture()
        try:
            env = dict(os.environ)
            env.update(
                {
                    "AEGIS_HARNESS": "json_body_canary",
                    "AEGIS_CANARY": "AEGISJSONCANARY01",
                    "AEGIS_URL": lab.base + "/lab/echo-json",
                    "AEGIS_CONTROL_URL": "",
                }
            )
            result = _run_script(env)
        finally:
            lab.close()
        self.assertFalse(result["impact_demonstrated"])
        self.assertEqual(result["proof_level"], "REPRODUCED")
        self.assertEqual(result["impact_result"], "no_impact")
        self.assertEqual(result["requests_made"], 1)
        self.assertIn("json_body_canary_reflected", result["observations"])


class ProofClassContractVerificationTests(unittest.TestCase):
    def _idor_evidence(self) -> dict:
        return {
            "owner_principal": "alice",
            "requester_principal": "bob",
            "object_id": "obj-alice-1",
            "origin": "http://127.0.0.1:8080",
            "own_object_id": "obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "own_object_status": 200,
            "cross_object_status": 200,
            "cross_object_owner": "alice",
            "equal_privilege_denied_status": 403,
            "unauthenticated_status": 401,
        }

    def _build_idor(self, *, impact: bool = True, evidence: dict | None = None) -> dict:
        return build_harness_contract(
            {"cleanup": "sandbox_destroyed"},
            harness="idor_two_account",
            url="http://127.0.0.1:8080/lab/objects/obj-alice-1",
            control_url="http://127.0.0.1:8080/lab/objects/obj-bob-1",
            finding_id="fnd_idor",
            rule_id="AEGIS-IDOR-001",
            canary="AEGISIDORCANARY01",
            impact_demonstrated=impact,
            observations=["own_status=200;cross_status=200"],
            requests_made=4,
            control_result={"own_object_status": 200, "equal_privilege_denied_status": 403},
            impact_result="impact_demonstrated" if impact else "no_impact",
            proof_level="IMPACT_DEMONSTRATED" if impact else "OBSERVED",
            oracle_evidence=self._idor_evidence() if evidence is None else evidence,
            source_sha256=PINNED_LAB_SHA256,
        )

    def test_valid_idor_payload_verifies_and_is_hash_bound(self) -> None:
        payload = self._build_idor()
        self.assertEqual(payload["contract_version"], PROOF_CONTRACT_VERSION)
        self.assertTrue(payload["impact_capable"])
        self.assertEqual(payload["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertEqual(verify_harness_payload(payload), (True, ""))
        tampered = copy.deepcopy(payload)
        tampered["oracle_evidence"]["cross_object_owner"] = "bob"
        ok, reason = verify_harness_payload(tampered)
        self.assertFalse(ok)
        self.assertIn(reason, ("PROOF_ORACLE_EVIDENCE_UNPROVEN", "PROOF_ARTIFACT_HASH_MISMATCH"))

    def test_idor_impact_without_negative_control_is_rejected(self) -> None:
        evidence = self._idor_evidence()
        evidence["equal_privilege_denied_status"] = 200
        with self.assertRaises(ToolError) as ctx:
            self._build_idor(evidence=evidence)
        self.assertEqual(ctx.exception.code, "PROOF_ORACLE_EVIDENCE_UNPROVEN")

    def test_idor_missing_or_extra_oracle_fields_are_rejected(self) -> None:
        missing = self._idor_evidence()
        missing.pop("unauthenticated_status")
        with self.assertRaises(ToolError) as ctx:
            self._build_idor(evidence=missing)
        self.assertEqual(ctx.exception.code, "PROOF_ORACLE_EVIDENCE_INVALID")
        extra = self._idor_evidence()
        extra["note"] = "extra"
        with self.assertRaises(ToolError) as ctx2:
            self._build_idor(evidence=extra)
        self.assertEqual(ctx2.exception.code, "PROOF_ORACLE_EVIDENCE_INVALID")
        with self.assertRaises(ToolError) as ctx3:
            build_harness_contract(
                {"cleanup": "sandbox_destroyed"},
                harness="idor_two_account",
                url="http://127.0.0.1:8080/lab/objects/obj-alice-1",
                control_url="http://127.0.0.1:8080/lab/objects/obj-bob-1",
                finding_id="fnd_idor", rule_id="AEGIS-IDOR-001", canary="AEGISIDORCANARY01",
                impact_demonstrated=False, observations=["x"], requests_made=4,
                control_result={"recorded": True}, impact_result="no_impact",
                proof_level="OBSERVED",
            )
        self.assertEqual(ctx3.exception.code, "PROOF_ORACLE_EVIDENCE_MISSING")

    def test_forged_idor_payload_with_recomputed_hash_is_rejected(self) -> None:
        evidence = self._idor_evidence()
        evidence["own_object_status"] = 500
        payload = self._build_idor(impact=False, evidence=evidence)
        payload.update(
            {
                "impact_demonstrated": True,
                "proof_level": "IMPACT_DEMONSTRATED",
                "impact_result": "impact_demonstrated",
            }
        )
        plugin = proof_plugin("idor_two_account")
        payload["artifact_hashes"]["observable_sha256"] = _observable_digest(
            harness="idor_two_account",
            url=payload["url"],
            control_url=payload["control_url"],
            finding_id=payload["finding_id"],
            rule_id=payload["rule_id"],
            canary=payload["canary"],
            impact_demonstrated=True,
            proof_level="IMPACT_DEMONSTRATED",
            max_proof_level=plugin.max_proof_level,
            impact_capable=plugin.impact_capable,
            observations=list(payload["observations"]),
            requests_made=int(payload["requests_made"]),
            control_result=payload["control_result"],
            impact_result="impact_demonstrated",
            oracle_evidence=payload["oracle_evidence"],
            source_sha256=payload["source_sha256"],
        )
        ok, reason = verify_harness_payload(payload)
        self.assertFalse(ok)
        self.assertEqual(reason, "PROOF_ORACLE_EVIDENCE_UNPROVEN")

    def test_weak_harness_cannot_attach_oracle_evidence(self) -> None:
        with self.assertRaises(ToolError) as ctx:
            build_harness_contract(
                {"cleanup": "sandbox_destroyed"},
                harness="xss_canary",
                url="http://127.0.0.1:8080/?q=x",
                control_url="",
                finding_id="fnd_1",
                rule_id="AEGIS-XSS-001",
                canary="AEGISCANARY01",
                impact_demonstrated=False,
                observations=["x"],
                requests_made=1,
                control_result="recorded",
                impact_result="no_impact",
                proof_level="REPRODUCED",
                oracle_evidence={"anything": 1},
            )
        self.assertEqual(ctx.exception.code, "PROOF_ORACLE_EVIDENCE_INVALID")

    def test_idor_payload_rejects_privileged_principal_and_private_url_binding(self) -> None:
        base_evidence = self._idor_evidence()
        for label, mutate in (
            ("admin requester", lambda e: e.__setitem__("requester_principal", "admin")),
            ("admin owner", lambda e: e.__setitem__("owner_principal", "admin")),
            ("admin cross owner", lambda e: e.__setitem__("cross_object_owner", "admin")),
            ("unknown principal", lambda e: e.__setitem__("requester_principal", "mallory")),
            ("same private path as target", lambda e: e.__setitem__("private_url", e["origin"] + "/lab/objects/obj-alice-1")),
            ("private origin mismatch", lambda e: e.__setitem__("private_url", "http://127.0.0.1:9090/lab/objects/obj-private-1")),
            ("own object equals target", lambda e: e.__setitem__("own_object_id", "obj-alice-1")),
        ):
            evidence = copy.deepcopy(base_evidence)
            mutate(evidence)
            with self.assertRaises(ToolError) as ctx:
                self._build_idor(evidence=evidence)
            self.assertEqual(ctx.exception.code, "PROOF_ORACLE_EVIDENCE_INVALID", label)
        # private_url equals control_url: own_object_id then equals the private id.
        same_control = copy.deepcopy(base_evidence)
        same_control["private_url"] = "http://127.0.0.1:8080/lab/objects/obj-bob-1"
        same_control["own_object_id"] = "obj-bob-1"
        with self.assertRaises(ToolError) as ctx_same:
            self._build_idor(evidence=same_control)
        self.assertEqual(ctx_same.exception.code, "PROOF_ORACLE_EVIDENCE_INVALID")
        # Verified payload must reject the same mutations even with a valid hash.
        payload = self._build_idor()
        for label, mutate_payload in (
            ("missing private_url", lambda p: p["oracle_evidence"].pop("private_url")),
            ("wrong private_url path", lambda p: p["oracle_evidence"].__setitem__("private_url", "http://127.0.0.1:8080/lab/ssrf/events")),
            ("missing own_object_id", lambda p: p["oracle_evidence"].pop("own_object_id")),
        ):
            broken = copy.deepcopy(payload)
            mutate_payload(broken)
            ok, reason = verify_harness_payload(broken)
            self.assertFalse(ok, label)
            self.assertTrue(reason, label)

    def test_ssrf_callback_payload_requires_matching_token_and_negative_control(self) -> None:
        evidence = {
            "callback_token": "AEGISSSRFCANARY01",
            "origin": "http://127.0.0.1:8080",
            "callback_url": "http://127.0.0.1:8080/lab/ssrf/callback",
            "events_url": "http://127.0.0.1:8080/lab/ssrf/events",
            "callback_hits_before": 0,
            "fetch_status": 200,
            "callback_hits_after_fetch": 1,
            "negative_fetch_status": 400,
            "callback_hits_after_negative": 1,
        }
        payload = build_harness_contract(
            {"cleanup": "sandbox_destroyed"},
            harness="ssrf_callback",
            url="http://127.0.0.1:8080/lab/ssrf/fetch",
            control_url="http://127.0.0.1:8080/lab/ssrf/callback",
            finding_id="fnd_ssrf",
            rule_id="AEGIS-SSRF-001",
            canary="AEGISSSRFCANARY01",
            impact_demonstrated=True,
            observations=["fetch_status=200;callback_hits=1"],
            requests_made=4,
            control_result={"fetch_status": 200, "negative_fetch_status": 400},
            impact_result="impact_demonstrated",
            proof_level="IMPACT_DEMONSTRATED",
            oracle_evidence=evidence,
            source_sha256=PINNED_LAB_SHA256,
        )
        self.assertEqual(verify_harness_payload(payload), (True, ""))
        wrong_token = dict(evidence, callback_token="OTHERCANARY01")
        with self.assertRaises(ToolError) as ctx:
            build_harness_contract(
                {"cleanup": "sandbox_destroyed"},
                harness="ssrf_callback",
                url="http://127.0.0.1:8080/lab/ssrf/fetch",
                control_url="http://127.0.0.1:8080/lab/ssrf/callback",
                finding_id="fnd_ssrf",
                rule_id="AEGIS-SSRF-001",
                canary="AEGISSSRFCANARY01",
                impact_demonstrated=True,
                observations=["x"],
                requests_made=4,
                control_result={"fetch_status": 200},
                impact_result="impact_demonstrated",
                proof_level="IMPACT_DEMONSTRATED",
                oracle_evidence=wrong_token,
            )
        self.assertEqual(ctx.exception.code, "PROOF_ORACLE_EVIDENCE_INVALID")
        no_negative = dict(evidence, negative_fetch_status=200)
        with self.assertRaises(ToolError) as ctx2:
            build_harness_contract(
                {"cleanup": "sandbox_destroyed"},
                harness="ssrf_callback",
                url="http://127.0.0.1:8080/lab/ssrf/fetch",
                control_url="http://127.0.0.1:8080/lab/ssrf/callback",
                finding_id="fnd_ssrf",
                rule_id="AEGIS-SSRF-001",
                canary="AEGISSSRFCANARY01",
                impact_demonstrated=True,
                observations=["x"],
                requests_made=4,
                control_result={"fetch_status": 200},
                impact_result="impact_demonstrated",
                proof_level="IMPACT_DEMONSTRATED",
                oracle_evidence=no_negative,
            )
        self.assertEqual(ctx2.exception.code, "PROOF_ORACLE_EVIDENCE_UNPROVEN")
        preseeded = dict(evidence, callback_hits_before=1, callback_hits_after_fetch=1)
        ok, reason, _ = validate_oracle_evidence(
            proof_plugin("ssrf_callback"), preseeded, canary="AEGISSSRFCANARY01", impact=True
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "PROOF_ORACLE_EVIDENCE_UNPROVEN")
        for label, mutate in (
            ("missing callback_url", lambda e: e.pop("callback_url")),
            ("missing events_url", lambda e: e.pop("events_url")),
            ("wrong callback path", lambda e: e.__setitem__("callback_url", "http://127.0.0.1:8080/anything")),
            ("wrong events path", lambda e: e.__setitem__("events_url", "http://127.0.0.1:8080/anything-else")),
            ("events origin mismatch", lambda e: e.__setitem__("events_url", "http://127.0.0.1:9090/lab/ssrf/events")),
        ):
            bad = copy.deepcopy(evidence)
            mutate(bad)
            with self.assertRaises(ToolError) as ctx_bad:
                build_harness_contract(
                    {"cleanup": "sandbox_destroyed"},
                    harness="ssrf_callback",
                    url="http://127.0.0.1:8080/lab/ssrf/fetch",
                    control_url="http://127.0.0.1:8080/lab/ssrf/callback",
                    finding_id="fnd_ssrf", rule_id="AEGIS-SSRF-001",
                    canary="AEGISSSRFCANARY01", impact_demonstrated=True,
                    observations=["x"], requests_made=4,
                    control_result={"fetch_status": 200}, impact_result="impact_demonstrated",
                    proof_level="IMPACT_DEMONSTRATED", oracle_evidence=bad,
                    source_sha256=PINNED_LAB_SHA256,
                )
            self.assertEqual(ctx_bad.exception.code, "PROOF_ORACLE_EVIDENCE_INVALID", label)
        # Verified payload rejects a mutated events_url binding.
        payload_events = copy.deepcopy(payload)
        payload_events["oracle_evidence"]["events_url"] = "http://127.0.0.1:8080/wrong"
        ok_ev, reason_ev = verify_harness_payload(payload_events)
        self.assertFalse(ok_ev)
        self.assertTrue(reason_ev)

    def test_pinned_lab_hash_matches_tools_active_constant(self) -> None:
        from aegis import tools_active
        self.assertEqual(PINNED_LAB_SHA256, tools_active.LAB_APP_SHA256)


class ProofClassToolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "root")
        os.makedirs(self.root)
        # Impact harnesses now measure the pinned lab app hash from the asset root.
        lab_app = Path(__file__).resolve().parents[1] / "labs" / "vulnerable_app" / "app.py"
        Path(self.root, "app.py").write_bytes(lab_app.read_bytes())
        self.store = Store(os.path.join(self.tmp.name, "p.db"))
        self.evidence = EvidenceStore(os.path.join(self.tmp.name, "ev"))
        roe = RoE(
            engagement_id="eng_p", tenant_id="default",
            assets_include=["127.0.0.1", "repo:local/test"],
            starts_at="2026-12-28T11:00:00Z", ends_at="2026-12-28T13:00:00Z",
            maximum_risk="R3", allowed_tools=[PROOF_HARNESS_TOOL],
        )
        self.roe = approve_roe(roe, KEY, "user_lead", now="2026-12-28T10:00:00Z")
        self.ctx = ToolContext(
            roe=self.roe, engagement_id="eng_p", asset_roots={"repo:local/test": self.root},
            evidence_store=self.evidence,
            egress=EgressGuard(ScopeMatcher(["127.0.0.1", "repo:local/test"], []), resolver=lambda h, p: ["127.0.0.1"]),
            store=self.store,
        )
        self.store.put(
            "findings", "fnd_idor",
            {
                "finding_id": "fnd_idor", "tenant_id": "default", "engagement_id": "eng_p",
                "asset": "repo:local/test", "status": "VALIDATED",
                "vulnerability_class": "idor",
                "location": {"rule_id": "AEGIS-IDOR-001"},
            },
            tenant_id="default", engagement_id="eng_p",
        )
        self.store.put(
            "findings", "fnd_ssrf",
            {
                "finding_id": "fnd_ssrf", "tenant_id": "default", "engagement_id": "eng_p",
                "asset": "repo:local/test", "status": "VALIDATED",
                "vulnerability_class": "ssrf",
                "location": {"rule_id": "AEGIS-SSRF-001"},
            },
            tenant_id="default", engagement_id="eng_p",
        )
        self.registry = ToolRegistry()
        register_proof_harness_tools(self.registry)

    def tearDown(self) -> None:
        self.store.close()
        self.tmp.cleanup()

    def _manifest(self):
        return self.registry.get(PROOF_HARNESS_TOOL)

    def _fake(self, payload: dict, *, requests_made: int = 4) -> SimpleNamespace:
        data = {
            "impact_demonstrated": payload.get("impact_demonstrated", False),
            "proof_level": payload.get("proof_level", "OBSERVED"),
            "impact_result": payload.get("impact_result", "no_impact"),
            "observations": ["synthetic"],
            "requests_made": requests_made,
            "control_result": {"recorded": True},
        }
        if "oracle_evidence" in payload:
            data["oracle_evidence"] = payload["oracle_evidence"]
        return SimpleNamespace(
            exit_code=0, stdout=json.dumps(data), stderr="", timed_out=False,
            truncated=False, backend="unshare", network="loopback", cleanup="destroyed",
        )

    def test_manifest_advertises_new_harnesses_without_oob_name(self) -> None:
        enum = self._manifest().input_schema["properties"]["harness"]["enum"]
        for name in ("idor_two_account", "ssrf_callback", "json_body_canary"):
            self.assertIn(name, enum)
        self.assertNotIn("oob_canary", enum)

    def test_policy_requires_strong_approval_and_loopback_for_new_harnesses(self) -> None:
        manifest = self._manifest()
        params = {
            "asset": "repo:local/test", "url": "http://127.0.0.1:8080/lab/objects/obj-alice-1",
            "control_url": "http://127.0.0.1:8080/lab/objects/obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "owner": "alice", "requester": "bob", "equal_privilege": "carol",
            "object_id": "obj-alice-1", "source_sha256": PINNED_LAB_SHA256,
            "harness": "idor_two_account", "finding_id": "fnd_idor",
        }
        action = Action(
            id=new_id("act"), tenant_id="default", engagement_id="eng_p", objective_id="obj_1",
            intent_id="int_1", tool=PROOF_HARNESS_TOOL, parameters=params, actor="agent:p",
        )
        req = PolicyRequest(
            action=action, tool=manifest, roe=self.roe, roe_verified=True,
            approvals=[], budget=BudgetState(started_at="2026-12-28T11:59:00Z"), now=NOW,
        )
        decision = evaluate_action(req)
        self.assertEqual(decision.decision, "REQUIRE_APPROVAL")
        self.assertIn("R3_APPROVAL_REQUIRED", decision.reason_codes)
        bad = dict(params, url="http://example.com/lab/objects/obj-alice-1")
        action2 = Action(
            id=new_id("act"), tenant_id="default", engagement_id="eng_p", objective_id="obj_1",
            intent_id="int_1", tool=PROOF_HARNESS_TOOL, parameters=bad, actor="agent:p",
        )
        req2 = PolicyRequest(
            action=action2, tool=manifest, roe=self.roe, roe_verified=True,
            approvals=[], budget=BudgetState(started_at="2026-12-28T11:59:00Z"), now=NOW,
        )
        decision2 = evaluate_action(req2)
        self.assertEqual(decision2.decision, "DENY")
        self.assertIn("LAB_ONLY_TARGET", decision2.reason_codes)

    def test_tool_rejects_non_loopback_control_and_bad_principals(self) -> None:
        base = {
            "asset": "repo:local/test", "url": "http://127.0.0.1:8080/lab/objects/obj-alice-1",
            "control_url": "http://127.0.0.1:8080/lab/objects/obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "owner": "alice", "requester": "bob", "equal_privilege": "carol",
            "object_id": "obj-alice-1", "source_sha256": PINNED_LAB_SHA256,
            "harness": "idor_two_account", "finding_id": "fnd_idor",
        }
        for overrides, expected in (
            ({"private_url": "http://example.com/lab/objects/obj-private-1"}, "LAB_ONLY_TARGET"),
            ({"requester": "alice"}, "MALFORMED_ACTION"),
            ({"requester": ""}, "MALFORMED_ACTION"),
            ({"requester": "admin"}, "MALFORMED_ACTION"),
            ({"owner": "admin"}, "MALFORMED_ACTION"),
            ({"equal_privilege": "admin"}, "MALFORMED_ACTION"),
            ({"requester": "mallory"}, "MALFORMED_ACTION"),
            ({"control_url": "ftp://127.0.0.1/x"}, "MALFORMED_TARGET"),
            ({"source_sha256": ""}, "PROOF_FIXTURE_UNPINNED"),
            ({"object_id": "obj-bob-1"}, "MALFORMED_TARGET"),
            ({"private_url": "http://127.0.0.1:9090/lab/objects/obj-private-1"}, "PROOF_ORACLE_ORIGIN_MISMATCH"),
            ({"private_url": "http://127.0.0.1:8080/lab/objects/obj-alice-1"}, "MALFORMED_TARGET"),
            ({"private_url": "http://127.0.0.1:8080/lab/objects/obj-bob-1"}, "MALFORMED_TARGET"),
        ):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, dict(base, **overrides))
            self.assertEqual(ctx.exception.code, expected, overrides)
        ssrf = {
            "asset": "repo:local/test", "url": "http://127.0.0.1:8080/lab/ssrf/fetch",
            "callback_url": "http://example.com/callback", "events_url": "http://127.0.0.1:8080/lab/ssrf/events",
            "source_sha256": PINNED_LAB_SHA256,
            "harness": "ssrf_callback", "finding_id": "fnd_ssrf",
        }
        with self.assertRaises(ToolError) as ctx:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, ssrf)
        self.assertEqual(ctx.exception.code, "LAB_ONLY_TARGET")
        with self.assertRaises(ToolError) as ctx_unpinned:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, dict(ssrf, callback_url="http://127.0.0.1:8080/lab/ssrf/callback", source_sha256=""))
        self.assertEqual(ctx_unpinned.exception.code, "PROOF_FIXTURE_UNPINNED")
        with self.assertRaises(ToolError) as ctx_origin:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, dict(ssrf, callback_url="http://127.0.0.1:9090/lab/ssrf/callback"))
        self.assertEqual(ctx_origin.exception.code, "PROOF_ORACLE_ORIGIN_MISMATCH")
        with self.assertRaises(ToolError) as ctx_events:
            self.registry.execute(PROOF_HARNESS_TOOL, self.ctx, dict(
                ssrf, callback_url="http://127.0.0.1:8080/lab/ssrf/callback",
                events_url="http://127.0.0.1:8080/anything-else",
            ))
        self.assertEqual(ctx_events.exception.code, "MALFORMED_TARGET")

    def test_tool_rejects_unpinned_asset_root_for_impact_harness(self) -> None:
        bad_root = os.path.join(self.tmp.name, "badroot")
        os.makedirs(bad_root, exist_ok=True)
        Path(bad_root, "app.py").write_text("print('x')\n", encoding="utf-8")
        ctx = ToolContext(
            roe=self.ctx.roe, engagement_id="eng_p",
            asset_roots={"repo:local/test": bad_root},
            evidence_store=self.evidence, egress=self.ctx.egress,
            store=self.store,
        )
        params = {
            "asset": "repo:local/test", "url": "http://127.0.0.1:8080/lab/objects/obj-alice-1",
            "control_url": "http://127.0.0.1:8080/lab/objects/obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "owner": "alice", "requester": "bob", "equal_privilege": "carol",
            "object_id": "obj-alice-1", "source_sha256": PINNED_LAB_SHA256,
            "harness": "idor_two_account", "finding_id": "fnd_idor",
            "canary": "AEGISIDORCANARY01",
        }
        with mock.patch("aegis.proof_harnesses.run_sandboxed", side_effect=AssertionError("must not run")):
            with self.assertRaises(ToolError) as ctx_err:
                self.registry.execute(PROOF_HARNESS_TOOL, ctx, params)
        self.assertEqual(ctx_err.exception.code, "PROOF_FIXTURE_UNPINNED")

    def test_tool_impact_payload_from_valid_oracle_verifies(self) -> None:
        evidence = {
            "owner_principal": "alice", "requester_principal": "bob",
            "object_id": "obj-alice-1", "origin": "http://127.0.0.1:8080",
            "own_object_id": "obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "own_object_status": 200, "cross_object_status": 200, "cross_object_owner": "alice",
            "equal_privilege_denied_status": 403, "unauthenticated_status": 401,
        }
        fake = self._fake(
            {
                "impact_demonstrated": True, "proof_level": "IMPACT_DEMONSTRATED",
                "impact_result": "impact_demonstrated", "oracle_evidence": evidence,
            }
        )
        with mock.patch("aegis.proof_harnesses.run_sandboxed", return_value=fake) as runner:
            out = self.registry.execute(
                PROOF_HARNESS_TOOL, self.ctx,
                {
                    "asset": "repo:local/test", "url": "http://127.0.0.1:8080/lab/objects/obj-alice-1",
                    "control_url": "http://127.0.0.1:8080/lab/objects/obj-bob-1",
                    "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
                    "owner": "alice", "requester": "bob", "equal_privilege": "carol",
                    "object_id": "obj-alice-1", "source_sha256": PINNED_LAB_SHA256,
                    "harness": "idor_two_account", "finding_id": "fnd_idor",
                    "canary": "AEGISIDORCANARY01",
                },
            )
        self.assertTrue(out["impact_demonstrated"])
        self.assertEqual(out["proof_level"], "IMPACT_DEMONSTRATED")
        self.assertTrue(out["impact_capable"])
        self.assertEqual(out["oracle_evidence"], evidence)
        self.assertEqual(verify_harness_payload(out), (True, ""))
        self.assertEqual(runner.call_args.kwargs["network"], "loopback")
        self.assertFalse(runner.call_args.kwargs["allow_insecure"])

    def test_tool_rejects_forged_impact_without_valid_oracle_evidence(self) -> None:
        evidence = {
            "owner_principal": "alice", "requester_principal": "bob",
            "object_id": "obj-alice-1", "origin": "http://127.0.0.1:8080",
            "own_object_id": "obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "own_object_status": 200, "cross_object_status": 403, "cross_object_owner": "alice",
            "equal_privilege_denied_status": 403, "unauthenticated_status": 401,
        }
        fake = self._fake(
            {
                "impact_demonstrated": True, "proof_level": "IMPACT_DEMONSTRATED",
                "impact_result": "impact_demonstrated", "oracle_evidence": evidence,
            }
        )
        with mock.patch("aegis.proof_harnesses.run_sandboxed", return_value=fake):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute(
                    PROOF_HARNESS_TOOL, self.ctx,
                    {
                        "asset": "repo:local/test", "url": "http://127.0.0.1:8080/lab/objects/obj-alice-1",
                        "control_url": "http://127.0.0.1:8080/lab/objects/obj-bob-1",
                        "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
                        "owner": "alice", "requester": "bob", "equal_privilege": "carol",
                        "object_id": "obj-alice-1", "source_sha256": PINNED_LAB_SHA256,
                        "harness": "idor_two_account", "finding_id": "fnd_idor",
                        "canary": "AEGISIDORCANARY01",
                    },
                )
        self.assertEqual(ctx.exception.code, "PROOF_ORACLE_EVIDENCE_UNPROVEN")
        self.assertNotIn("proof_level", self.store.get("findings", "fnd_idor") or {})

    def test_tool_rejects_wrong_rule_or_class_for_new_harnesses(self) -> None:
        with mock.patch("aegis.proof_harnesses.run_sandboxed", side_effect=AssertionError("must not run")):
            with self.assertRaises(ToolError) as ctx:
                self.registry.execute(
                    PROOF_HARNESS_TOOL, self.ctx,
                    {
                        "asset": "repo:local/test", "url": "http://127.0.0.1:8080/lab/ssrf/fetch",
                        "callback_url": "http://127.0.0.1:8080/lab/ssrf/callback",
                        "events_url": "http://127.0.0.1:8080/lab/ssrf/events",
                        "source_sha256": PINNED_LAB_SHA256,
                        "harness": "ssrf_callback", "finding_id": "fnd_idor",
                    },
                )
        self.assertEqual(ctx.exception.code, "PROOF_UNAVAILABLE")


class ProofClassRecordProofTests(ProofTestCase):
    """Trusted layer still demands two proof actions and two actors for impact."""

    def test_idor_impact_needs_two_actions_and_accepts_verified_pair(self) -> None:
        finding_id = self._validated_finding("AEGIS-IDOR-001")
        evidence = {
            "owner_principal": "alice",
            "requester_principal": "bob",
            "object_id": "obj-alice-1",
            "origin": "http://127.0.0.1:8080",
            "own_object_id": "obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "own_object_status": 200,
            "cross_object_status": 200,
            "cross_object_owner": "alice",
            "equal_privilege_denied_status": 403,
            "unauthenticated_status": 401,
        }
        payload = build_harness_contract(
            {
                "impact_demonstrated": True,
                "proof_level": "IMPACT_DEMONSTRATED",
                "impact_result": "impact_demonstrated",
                "cleanup": "sandbox_destroyed",
                "rule_id": "AEGIS-IDOR-001",
                "asset": "repo:local/vulnlab",
                "finding_id": finding_id,
                "canary": "AEGISIDORCANARY01",
            },
            harness="idor_two_account",
            url="http://127.0.0.1:8080/lab/objects/obj-alice-1",
            control_url="http://127.0.0.1:8080/lab/objects/obj-bob-1",
            finding_id=finding_id,
            rule_id="AEGIS-IDOR-001",
            canary="AEGISIDORCANARY01",
            impact_demonstrated=True,
            observations=["own_status=200;cross_status=200"],
            requests_made=4,
            control_result={"own_object_status": 200, "equal_privilege_denied_status": 403},
            impact_result="impact_demonstrated",
            proof_level="IMPACT_DEMONSTRATED",
            oracle_evidence=evidence,
            source_sha256=PINNED_LAB_SHA256,
        )
        data = json.dumps(payload).encode("utf-8")
        p1 = self._artifact(data, action_id="act_idor_1", tool="proof.harness", actor="agent:prover")
        p2 = self._artifact(data, action_id="act_idor_2", tool="proof.harness", actor="agent:proof_verifier")
        with self.assertRaises(TransitionError) as ctx:
            self.findings.record_proof(
                finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
                run_id="run_proof", verification_evidence_refs=[p1],
                verification_action_id="act_idor_1", reason="SINGLE_ACTION",
            )
        self.assertIn(ctx.exception.code, ("VALIDATION_ACTION_NOT_INDEPENDENT", "PROOF_EVIDENCE_INVALID"))
        finding = self.findings.record_proof(
            finding_id, proof_level="IMPACT_DEMONSTRATED", actor="agent:proof_verifier",
            run_id="run_proof", verification_evidence_refs=[p1, p2],
            verification_action_id="act_idor_2", reason="IDOR_PROVEN",
        )
        self.assertEqual(finding.proof_level, "IMPACT_DEMONSTRATED")
        self.assertEqual(finding.status, "VALIDATED")

    def test_impact_payload_rejects_missing_or_wrong_pin_and_bad_binding(self) -> None:
        finding_id = self._validated_finding("AEGIS-IDOR-001")
        evidence = {
            "owner_principal": "alice", "requester_principal": "bob",
            "object_id": "obj-alice-1", "origin": "http://127.0.0.1:8080",
            "own_object_id": "obj-bob-1",
            "private_url": "http://127.0.0.1:8080/lab/objects/obj-private-1",
            "own_object_status": 200, "cross_object_status": 200,
            "cross_object_owner": "alice", "equal_privilege_denied_status": 403,
            "unauthenticated_status": 401,
        }
        base = {
            "impact_demonstrated": True, "proof_level": "IMPACT_DEMONSTRATED",
            "impact_result": "impact_demonstrated", "cleanup": "sandbox_destroyed",
            "rule_id": "AEGIS-IDOR-001", "asset": "repo:local/vulnlab",
            "finding_id": finding_id, "canary": "AEGISIDORCANARY01",
        }
        url = "http://127.0.0.1:8080/lab/objects/obj-alice-1"
        control = "http://127.0.0.1:8080/lab/objects/obj-bob-1"
        for source_sha256, expected in ((None, "PROOF_FIXTURE_UNPINNED"), ("", "PROOF_FIXTURE_UNPINNED"), ("0" * 64, "PROOF_FIXTURE_UNPINNED")):
            with self.assertRaises(ToolError) as ctx:
                build_harness_contract(
                    base, harness="idor_two_account", url=url, control_url=control,
                    finding_id=finding_id, rule_id="AEGIS-IDOR-001", canary="AEGISIDORCANARY01",
                    impact_demonstrated=True, observations=["x"], requests_made=4,
                    control_result={"own_object_status": 200}, impact_result="impact_demonstrated",
                    proof_level="IMPACT_DEMONSTRATED", oracle_evidence=evidence,
                    source_sha256=source_sha256,
                )
            self.assertEqual(ctx.exception.code, expected)
        for bad_url, bad_control, bad_evidence, code in (
            ("http://example.com/lab/objects/obj-alice-1", control, evidence, "LAB_ONLY_TARGET"),
            (url, "http://127.0.0.1:9090/lab/objects/obj-bob-1", evidence, "PROOF_ORACLE_ORIGIN_MISMATCH"),
            ("http://127.0.0.1:8080/lab/objects/obj-other", control, evidence, "PROOF_ORACLE_EVIDENCE_INVALID"),
            (url, control, dict(
                evidence, origin="http://127.0.0.1:9090",
                private_url="http://127.0.0.1:9090/lab/objects/obj-private-1",
            ), "PROOF_ORACLE_ORIGIN_MISMATCH"),
        ):
            with self.assertRaises(ToolError) as ctx2:
                build_harness_contract(
                    base, harness="idor_two_account", url=bad_url, control_url=bad_control,
                    finding_id=finding_id, rule_id="AEGIS-IDOR-001", canary="AEGISIDORCANARY01",
                    impact_demonstrated=True, observations=["x"], requests_made=4,
                    control_result={"own_object_status": 200}, impact_result="impact_demonstrated",
                    proof_level="IMPACT_DEMONSTRATED", oracle_evidence=bad_evidence,
                    source_sha256=PINNED_LAB_SHA256,
                )
            self.assertEqual(ctx2.exception.code, code)
        payload = build_harness_contract(
            base, harness="idor_two_account", url=url, control_url=control,
            finding_id=finding_id, rule_id="AEGIS-IDOR-001", canary="AEGISIDORCANARY01",
            impact_demonstrated=True, observations=["x"], requests_made=4,
            control_result={"own_object_status": 200}, impact_result="impact_demonstrated",
            proof_level="IMPACT_DEMONSTRATED", oracle_evidence=evidence,
            source_sha256=PINNED_LAB_SHA256,
        )
        self.assertEqual(verify_harness_payload(payload), (True, ""))
        for label, mutate in (
            ("missing hash", lambda p: p.pop("source_sha256")),
            ("wrong hash", lambda p: p.__setitem__("source_sha256", "0" * 64)),
            ("non-loopback origin", lambda p: (p["oracle_evidence"].__setitem__("origin", "http://example.com:8080"), p.__setitem__("artifact_hashes", {"observable_sha256": p["artifact_hashes"]["observable_sha256"]}))),
        ):
            broken = json.loads(json.dumps(payload))
            mutate(broken)
            ok, reason = verify_harness_payload(broken)
            self.assertFalse(ok, label)
            self.assertTrue(reason, label)


if __name__ == "__main__":
    unittest.main()
