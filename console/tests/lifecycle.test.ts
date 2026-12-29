import test from "node:test";
import assert from "node:assert/strict";
import {
  automationOnlyTargets,
  canAdmin,
  canApprove,
  canRequestTransition,
  canRun,
  canTransition,
  countBy,
  humanNextStatuses,
  isAutomationOnlyTransition,
  isConfirmedStatus,
  isTerminalStatus,
  matchesFindingFilter,
  nextStatuses,
  transitionAllowed,
} from "../src/lib/lifecycle.ts";

test("lifecycle mirrors the AEGIS finding state machine", () => {
  assert.deepEqual(nextStatuses("DRAFT"), ["TRIAGE", "FALSE_POSITIVE"]);
  assert.deepEqual(nextStatuses("TRIAGE"), [
    "VALIDATED",
    "FALSE_POSITIVE",
    "ACCEPTED_RISK",
    "CANNOT_CONFIRM",
  ]);
  assert.deepEqual(nextStatuses("VALIDATED"), [
    "FIX_READY",
    "RETEST_REQUIRED",
    "FALSE_POSITIVE",
    "ACCEPTED_RISK",
    "CANNOT_CONFIRM",
  ]);
  assert.deepEqual(nextStatuses("FIX_READY"), ["RETEST_REQUIRED"]);
  assert.deepEqual(nextStatuses("RETEST_REQUIRED"), ["FIXED", "VALIDATED", "CANNOT_CONFIRM"]);
  assert.deepEqual(nextStatuses("CANNOT_CONFIRM"), ["TRIAGE"]);
  assert.deepEqual(nextStatuses("FIXED"), []);
  assert.deepEqual(nextStatuses("UNKNOWN"), []);
});

test("terminal and confirmed status helpers", () => {
  for (const status of ["FIXED", "FALSE_POSITIVE", "ACCEPTED_RISK"]) {
    assert.equal(isTerminalStatus(status), true);
  }
  for (const status of ["DRAFT", "TRIAGE", "VALIDATED", "RETEST_REQUIRED", "CANNOT_CONFIRM"]) {
    assert.equal(isTerminalStatus(status), false);
  }
  for (const status of ["VALIDATED", "FIX_READY", "RETEST_REQUIRED", "FIXED"]) {
    assert.equal(isConfirmedStatus(status), true);
  }
  assert.equal(isConfirmedStatus("DRAFT"), false);
  assert.equal(isConfirmedStatus("CANNOT_CONFIRM"), false);
});

test("role gates match the control plane RBAC", () => {
  assert.equal(canRun("viewer"), false);
  assert.equal(canRun("approver"), false);
  assert.equal(canRun("operator"), true);
  assert.equal(canRun("admin"), true);

  assert.equal(canApprove("viewer"), false);
  assert.equal(canApprove("operator"), false);
  assert.equal(canApprove("approver"), true);
  assert.equal(canApprove("admin"), true);

  assert.equal(canTransition("viewer"), false);
  assert.equal(canTransition("operator"), true);
  assert.equal(canTransition("approver"), true);
  assert.equal(canTransition("admin"), true);

  assert.equal(transitionAllowed("viewer", "VALIDATED"), false);
  assert.equal(transitionAllowed("operator", "VALIDATED"), true);
  assert.equal(transitionAllowed("operator", "FIXED"), false);
});

test("automation-only lifecycle moves are hidden from manual actions", () => {
  assert.deepEqual(humanNextStatuses("DRAFT"), ["TRIAGE", "FALSE_POSITIVE"]);
  assert.deepEqual(humanNextStatuses("TRIAGE"), [
    "FALSE_POSITIVE",
    "ACCEPTED_RISK",
    "CANNOT_CONFIRM",
  ]);
  assert.deepEqual(humanNextStatuses("VALIDATED"), [
    "FIX_READY",
    "RETEST_REQUIRED",
    "FALSE_POSITIVE",
    "ACCEPTED_RISK",
    "CANNOT_CONFIRM",
  ]);
  assert.deepEqual(humanNextStatuses("FIX_READY"), ["RETEST_REQUIRED"]);
  assert.deepEqual(humanNextStatuses("RETEST_REQUIRED"), ["VALIDATED", "CANNOT_CONFIRM"]);
  assert.deepEqual(automationOnlyTargets("TRIAGE"), ["VALIDATED"]);
  assert.deepEqual(automationOnlyTargets("RETEST_REQUIRED"), ["FIXED"]);
  assert.deepEqual(automationOnlyTargets("VALIDATED"), []);
  assert.equal(isAutomationOnlyTransition("TRIAGE", "VALIDATED"), true);
  assert.equal(isAutomationOnlyTransition("RETEST_REQUIRED", "FIXED"), true);
  assert.equal(isAutomationOnlyTransition("TRIAGE", "FALSE_POSITIVE"), false);
  assert.equal(canRequestTransition("operator", "TRIAGE", "VALIDATED"), false);
  assert.equal(canRequestTransition("operator", "TRIAGE", "FALSE_POSITIVE"), true);
  assert.equal(canRequestTransition("viewer", "TRIAGE", "FALSE_POSITIVE"), false);
  assert.equal(canAdmin("admin"), true);
  assert.equal(canAdmin("operator"), false);
});

test("finding filter matches status, severity, and safe text fields only", () => {
  const finding = {
    finding_id: "find_1",
    title: "Reflected cross-site scripting",
    asset: "repo:local/vulnlab",
    vulnerability_class: "xss",
    status: "VALIDATED",
    severity: "high",
    description: "must not be searched by title similarity alone",
  };
  assert.equal(matchesFindingFilter(finding, { status: "VALIDATED" }), true);
  assert.equal(matchesFindingFilter(finding, { status: "FIXED" }), false);
  assert.equal(matchesFindingFilter(finding, { severity: "high", search: "xss" }), true);
  assert.equal(matchesFindingFilter(finding, { search: "find_1" }), true);
  assert.equal(matchesFindingFilter(finding, { search: "not-present" }), false);
});

test("countBy handles missing values and empty lists", () => {
  assert.deepEqual(countBy([], "status"), {});
  assert.deepEqual(
    countBy([{ status: "VALIDATED" }, { status: "VALIDATED" }, { status: "" }, {}], "status"),
    { VALIDATED: 2, UNKNOWN: 2 },
  );
});
