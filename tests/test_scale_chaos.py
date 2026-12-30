"""V2-15 scale benchmark and local chaos drill matrix tests."""
from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"aegis_test_{name}", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    old = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = old
    return module


class ChaosDrillTests(unittest.TestCase):
    def test_chaos_matrix_passes_without_stale_writes_or_duplicates(self) -> None:
        chaos = _load_script("chaos_drill")
        result = chaos.run_chaos_drill()
        self.assertEqual(result["contract"], "aegis-chaos-v1")
        self.assertEqual(result["summary"]["total"], 7)
        self.assertEqual(result["summary"]["failed"], 0, json.dumps(result["scenarios"], indent=2))
        self.assertEqual(result["summary"]["passed"], 7)
        names = [item["name"] for item in result["scenarios"]]
        self.assertEqual(names, list(chaos.SCENARIOS))
        by_name = {item["name"]: item for item in result["scenarios"]}

        reclaim = by_name["reclaim_storm_concurrent_workers"]
        self.assertTrue(reclaim["passed"])
        ev = reclaim["evidence"]
        self.assertEqual(ev["completed"], ev["intents_total"])
        self.assertEqual(ev["failed"], 0)
        self.assertEqual(ev["duplicate_remote_objects"], 0)
        self.assertEqual(ev["remote_objects"], ev["intents_total"])
        self.assertEqual(ev["intent_executions"], ev["intents_total"])
        self.assertGreaterEqual(ev["attempts_sum"], ev["intents_total"] + ev["crashed_attempts"])
        self.assertGreaterEqual(ev["replayed_objects"], 1)
        self.assertGreaterEqual(ev["reused_executions"], 1)
        self.assertGreaterEqual(len([v for v in ev["per_worker"].values() if v["completed"] > 0]), 2)
        self.assertEqual(ev["errors"], [])
        self.assertEqual(ev["threads_alive"], [])

        stale = by_name["stale_fence_writes_rejected"]["evidence"]
        self.assertEqual(stale["stale_errors"], [])
        self.assertEqual(stale["post_complete_stale_errors"], [])
        self.assertTrue(stale["state_unchanged_while_claimed"])
        self.assertTrue(stale["completed_by_new_owner"])
        self.assertEqual(stale["fence_tokens"], [1, 2])

        reopen = by_name["store_reopen_restart"]["evidence"]
        self.assertTrue(reopen["goal_survived"])
        self.assertTrue(reopen["artifact_verified"])
        self.assertTrue(reopen["active_lease_survived"])
        self.assertTrue(reopen["completed_after_reopen"])
        self.assertTrue(reopen["reopen_events_present"])

        skew = by_name["clock_skew_leases"]["evidence"]
        self.assertTrue(skew["ahead_clock_reclaims_and_fences_old_owner"])
        self.assertTrue(skew["old_owner_stale_heartbeat_rejected"])
        self.assertTrue(skew["behind_clock_cannot_steal_valid_lease"])
        self.assertTrue(skew["behind_claim_was_none"])

        approval = by_name["expired_approval_mid_execution"]["evidence"]
        self.assertTrue(approval["expired_before_execution_blocked"])
        self.assertTrue(approval["valid_approval_executed_once"])
        self.assertTrue(approval["replay_after_expiry_blocked"])
        self.assertEqual(approval["tool_handler_calls"], 1)

        backup = by_name["backup_restore_roundtrip"]["evidence"]
        self.assertTrue(backup["goal_restored"])
        self.assertTrue(backup["run_restored"])
        self.assertTrue(backup["artifact_verified"])
        self.assertTrue(backup["bundle_valid"])
        self.assertTrue(backup["bundle_signature_valid"])
        self.assertTrue(backup["active_lease_survived_restore"])
        self.assertTrue(backup["resumed_after_restore"])
        self.assertGreater(backup["backup_db_bytes"], 0)
        self.assertGreater(backup["events_restored"], 0)

        duplicate = by_name["duplicate_remote_object_guard"]["evidence"]
        self.assertTrue(duplicate["local_forge_same_commit"])
        self.assertTrue(duplicate["local_forge_replayed"])
        self.assertEqual(duplicate["local_forge_branch_count"], 1)
        self.assertTrue(duplicate["local_forge_commit_count_unchanged"])
        self.assertTrue(duplicate["local_forge_draft"])
        self.assertFalse(duplicate["local_forge_merged"])
        self.assertEqual(duplicate["ledger_handler_calls"], 1)
        self.assertTrue(duplicate["ledger_replay_returned_first_result"])
        self.assertTrue(duplicate["ledger_key_reuse_rejected"])
        self.assertEqual(duplicate["ledger_backend"], "documents")

    def test_chaos_cli_writes_valid_json(self) -> None:
        chaos = _load_script("chaos_drill")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "matrix.json"
            code = chaos.main(["--out", str(out)])
            self.assertEqual(code, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["failed"], 0)


class ScaleBenchmarkTests(unittest.TestCase):
    def test_scale_benchmark_structure_and_worker_scaling(self) -> None:
        scale = _load_script("scale_benchmark")
        result = scale.run_scale_benchmark(sizes=["small"], workers=[1, 2], intents=24)
        self.assertEqual(result["contract"], "aegis-scale-v1")
        self.assertIn("method", result)
        repo = result["repositories"]["small"]
        self.assertEqual(repo["name"], "small")
        self.assertEqual(repo["files_scanned"], 10)
        self.assertGreater(repo["bytes_scanned"], 0)
        self.assertGreater(repo["median_ms"], 0)
        self.assertGreater(repo["peak_memory_bytes"], 0)
        self.assertGreater(repo["rule_hits"], 0)
        self.assertTrue(repo["digest"].startswith("sha256:"))
        self.assertFalse(repo["digest_truncated"])
        self.assertEqual(len(repo["runs_ms"]), 3)

        self.assertTrue(result["worker_scaling_passed"])
        rows = result["worker_scaling"]
        self.assertEqual([row["workers"] for row in rows], [1, 2])
        for row in rows:
            self.assertTrue(row["passed"], row)
            self.assertEqual(row["intents"], 24)
            self.assertEqual(row["completed"], 24)
            self.assertEqual(row["extra_attempts"], 0)
            self.assertNotIn("duplicate_completions", row)
            self.assertEqual(row["total_attempts"], 24)
            self.assertEqual(row["errors"], [])
            self.assertEqual(row["threads_alive_after_timeout"], [])
            self.assertGreater(row["duration_ms"], 0)
            self.assertGreater(row["intents_per_second"], 0)

    def test_scale_benchmark_is_deterministic_and_cli_writes_json(self) -> None:
        scale = _load_script("scale_benchmark")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "scale.json"
            code = scale.main([
                "--out", str(out), "--sizes", "small", "--workers", "1", "--intents", "8",
            ])
            self.assertEqual(code, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["contract"], "aegis-scale-v1")
            self.assertEqual(data["worker_scaling"][0]["completed"], 8)
            self.assertTrue(scale.run_scale_benchmark(
                sizes=["small"], workers=[1], intents=4
            )["repositories"]["small"]["digest"].startswith("sha256:"))
            # Unknown size is rejected with exit code 2.
            self.assertEqual(scale.main(["--out", str(out), "--sizes", "huge"]), 2)


if __name__ == "__main__":
    unittest.main()
