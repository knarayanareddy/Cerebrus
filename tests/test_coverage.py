"""Tests for the coverage ledger."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.coverage import CoverageLedger
from aegis.evidence import EvidenceStore, save_artifact
from aegis.store import Store

ENG = "eng_1"
TEN = "t1"


class CoverageLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(":memory:")
        self.addCleanup(self.store.close)
        self.evidence = EvidenceStore(Path(self.tmp.name) / "evidence")
        self.ledger = CoverageLedger(self.store)

    def mk_evidence(self, engagement: str = ENG, tenant: str = "default"):
        art = self.evidence.put(
            '{"scan": "done"}',
            kind="tool_output",
            media_type="application/json",
            engagement_id=engagement,
            tenant_id=tenant,
            actor="agent:code_auditor",
            source={"action_id": "act_1"},
        )
        save_artifact(self.store, art)
        return art

    def test_invalid_state_direction_asset(self):
        with self.assertRaises(ValueError):
            self.ledger.record(ENG, "repo:local/vulnlab", "source_review", "done", actor="agent:recon")
        with self.assertRaises(ValueError):
            self.ledger.record(ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:recon")
        with self.assertRaises(ValueError):
            self.ledger.record(ENG, "repo:local/vulnlab", "network_scan", "attempted", actor="agent:recon")
        with self.assertRaises(ValueError):
            self.ledger.record(ENG, "", "source_review", "attempted", actor="agent:recon")

    def test_covered_requires_evidence(self):
        with self.assertRaises(ValueError) as ctx:
            self.ledger.record(ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor")
        self.assertIn("COVERAGE_EVIDENCE_REQUIRED", str(ctx.exception))
        with self.assertRaises(ValueError) as ctx:
            self.ledger.record(
                ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
                evidence_refs=["ev_missing"],
            )
        self.assertIn("COVERAGE_EVIDENCE_REQUIRED", str(ctx.exception))

    def test_covered_rejects_foreign_evidence(self):
        foreign = self.mk_evidence(engagement="eng_2")
        with self.assertRaises(ValueError) as ctx:
            self.ledger.record(
                ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
                evidence_refs=[foreign.evidence_id],
            )
        self.assertIn("COVERAGE_EVIDENCE_REQUIRED", str(ctx.exception))
        foreign_tenant = self.mk_evidence(tenant="t2")
        with self.assertRaises(ValueError) as ctx:
            self.ledger.record(
                ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
                evidence_refs=[foreign_tenant.evidence_id],
            )
        self.assertIn("COVERAGE_EVIDENCE_REQUIRED", str(ctx.exception))

    def test_blocked_and_skipped_require_note(self):
        for state in ("blocked", "skipped"):
            with self.assertRaises(ValueError) as ctx:
                self.ledger.record(ENG, "repo:local/vulnlab", "source_review", state, actor="agent:code_auditor")
            self.assertIn("COVERAGE_NOTE_REQUIRED", str(ctx.exception))
        entry = self.ledger.record(
            ENG, "repo:local/vulnlab", "source_review", "blocked", actor="agent:code_auditor", note="tool error"
        )
        self.assertEqual(entry["state"], "blocked")

    def test_record_summary_and_history(self):
        art = self.mk_evidence()
        self.ledger.record(ENG, "repo:local/vulnlab", "source_review", "attempted", actor="agent:recon")
        entry = self.ledger.record(
            ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
            evidence_refs=[art.evidence_id],
        )
        self.assertEqual(entry["state"], "covered")
        self.assertEqual(entry["evidence_refs"], [art.evidence_id])
        self.assertEqual([h["to"] for h in entry["history"]], ["attempted", "covered"])
        self.assertEqual(entry["history"][0]["from"], None)
        self.assertEqual(entry["history"][1]["from"], "attempted")
        self.assertEqual(self.ledger.summary(ENG), {"repo:local/vulnlab": {"source_review": "covered"}})
        self.assertEqual(len(self.ledger.entries(ENG)), 1)

    def test_state_change_keeps_history_and_persists(self):
        art = self.mk_evidence()
        self.ledger.record(
            ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
            evidence_refs=[art.evidence_id],
        )
        self.ledger.record(ENG, "repo:local/vulnlab", "source_review", "skipped", actor="user:reviewer", note="waived")
        reloaded = CoverageLedger(self.store).entries(ENG)[0]
        self.assertEqual(reloaded["state"], "skipped")
        self.assertEqual(len(reloaded["history"]), 2)
        self.assertEqual(reloaded["history"][0]["to"], "covered")

    def test_entries_scoped_to_engagement(self):
        self.ledger.record(ENG, "repo:local/vulnlab", "source_review", "attempted", actor="agent:recon")
        self.ledger.record("eng_2", "repo:other/lab", "source_review", "attempted", actor="agent:recon")
        self.assertEqual(len(self.ledger.entries(ENG)), 1)
        self.assertEqual(self.ledger.entries(ENG)[0]["asset"], "repo:local/vulnlab")

    def test_unaccounted_requires_terminal_states_for_every_direction(self):
        expected = {
            "repo:local/vulnlab": ["source_review"],
            "127.0.0.1": ["passive_http"],
        }
        missing = self.ledger.unaccounted(ENG, expected)
        self.assertEqual(len(missing), 2)
        self.assertTrue(all(m["state"] == "untested" for m in missing))

        self.ledger.record(ENG, "repo:local/vulnlab", "source_review", "attempted", actor="agent:recon")
        self.ledger.record(ENG, "127.0.0.1", "passive_http", "skipped", actor="agent:web", note="no URL")
        missing = self.ledger.unaccounted(ENG, expected)
        self.assertEqual(missing, [{"asset": "repo:local/vulnlab", "direction": "source_review", "state": "attempted"}])

        art = self.mk_evidence(engagement="eng_1", tenant="default")
        self.ledger.record(
            ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
            evidence_refs=[art.evidence_id],
        )
        self.assertEqual(self.ledger.unaccounted(ENG, expected), [])

    def test_tenants_are_isolated(self):
        art_t1 = self.mk_evidence(tenant="t1")
        self.ledger.record(
            ENG, "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
            evidence_refs=[art_t1.evidence_id], tenant_id="t1",
        )
        self.ledger.record(
            ENG, "repo:local/vulnlab", "source_review", "attempted", actor="agent:code_auditor",
            tenant_id="t2",
        )
        self.assertNotEqual(
            CoverageLedger.entry_id(ENG, "repo:local/vulnlab", "source_review", "t1"),
            CoverageLedger.entry_id(ENG, "repo:local/vulnlab", "source_review", "t2"),
        )
        self.assertEqual(self.ledger.summary(ENG, tenant_id="t1")["repo:local/vulnlab"]["source_review"], "covered")
        self.assertEqual(self.ledger.summary(ENG, tenant_id="t2")["repo:local/vulnlab"]["source_review"], "attempted")
        self.assertEqual(len(self.ledger.entries(ENG, tenant_id="t1")), 1)
        self.assertEqual(len(self.ledger.entries(ENG, tenant_id="t2")), 1)
        expected = {"repo:local/vulnlab": ["source_review"]}
        self.assertEqual(self.ledger.unaccounted(ENG, expected, tenant_id="t1"), [])
        missing_t2 = self.ledger.unaccounted(ENG, expected, tenant_id="t2")
        self.assertEqual(len(missing_t2), 1)
        self.assertEqual(missing_t2[0]["state"], "attempted")

    def test_unaccounted_other_engagement_does_not_count(self):
        art = self.mk_evidence(engagement="eng_2")
        self.ledger.record(
            "eng_2", "repo:local/vulnlab", "source_review", "covered", actor="agent:code_auditor",
            evidence_refs=[art.evidence_id],
        )
        missing = self.ledger.unaccounted(ENG, {"repo:local/vulnlab": ["source_review"]})
        self.assertEqual(len(missing), 1)


if __name__ == "__main__":
    unittest.main()
