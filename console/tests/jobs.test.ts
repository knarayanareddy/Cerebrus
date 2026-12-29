import test from "node:test";
import assert from "node:assert/strict";
import { isTerminalJob, jobTone, normalizeJob } from "../src/lib/jobs.ts";

test("normalizeJob accepts both wrapped and flat job payloads", () => {
  assert.deepEqual(normalizeJob({ job: { job_id: "job_1", status: "RUNNING" } }), {
    job_id: "job_1",
    status: "RUNNING",
  });
  assert.deepEqual(normalizeJob({ job_id: "job_2", status: "FAILED", error: "EVIDENCE_INVALID" }), {
    job_id: "job_2",
    status: "FAILED",
    error: "EVIDENCE_INVALID",
  });
  assert.deepEqual(normalizeJob(null), {});
  assert.deepEqual(normalizeJob("nope"), {});
});

test("terminal job statuses and tones", () => {
  assert.equal(isTerminalJob({ status: "DONE" }), true);
  assert.equal(isTerminalJob({ status: "failed" }), true);
  assert.equal(isTerminalJob({ status: "CANCELLED" }), true);
  assert.equal(isTerminalJob({ status: "RUNNING" }), false);
  assert.equal(isTerminalJob({ status: "QUEUED" }), false);
  assert.equal(isTerminalJob({}), false);
  assert.equal(jobTone("DONE"), "ok");
  assert.equal(jobTone("FAILED"), "bad");
  assert.equal(jobTone("QUEUED"), "warn");
  assert.equal(jobTone("SOMETHING"), "neutral");
});
