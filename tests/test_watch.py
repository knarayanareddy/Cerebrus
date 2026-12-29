"""Watch mode tests: state changes trigger scans; errors never crash the loop."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from aegis.watch import WatchLoop, source_state


class SourceStateTests(unittest.TestCase):
    def test_state_changes_when_file_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('one')\n", encoding="utf-8")
            first = source_state(root)
            self.assertTrue(first)
            self.assertEqual(first, source_state(root))
            (root / "app.py").write_text("print('two')\n", encoding="utf-8")
            self.assertNotEqual(first, source_state(root))

    def test_new_file_changes_state_and_missing_dir_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("a = 1\n", encoding="utf-8")
            first = source_state(root)
            (root / "b.py").write_text("b = 2\n", encoding="utf-8")
            self.assertNotEqual(first, source_state(root))
            self.assertEqual(source_state(root / "does-not-exist"), "")


class WatchLoopTests(unittest.TestCase):
    def test_initial_run_and_only_changes_rerun(self) -> None:
        states = iter(["a", "a", "b", "b", "c"])
        runs: list[int] = []
        sleeps: list[float] = []

        def run_once() -> dict:
            runs.append(len(runs) + 1)
            return {"status": "COMPLETED"}

        loop = WatchLoop(
            run_once,
            state_fn=lambda: next(states),
            interval=1.5,
            max_cycles=5,
            sleep=lambda seconds: sleeps.append(seconds),
            now_fn=lambda: "2026-12-29T00:00:00.000Z",
        )
        entries = list(loop.run())
        self.assertEqual(len(entries), 5)
        self.assertEqual([e["changed"] for e in entries], [True, False, True, False, True])
        self.assertEqual(len(runs), 3)
        self.assertEqual(len(sleeps), 4)
        self.assertTrue(all(s == 1.5 for s in sleeps))
        self.assertEqual(entries[0]["at"], "2026-12-29T00:00:00.000Z")
        self.assertEqual(entries[0]["result"], {"status": "COMPLETED"})

    def test_run_once_exception_is_reported_not_raised(self) -> None:
        calls = {"n": 0}

        def run_once() -> dict:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("boom")
            return {"ok": True}

        loop = WatchLoop(run_once, state_fn=lambda: "s", interval=0.1, max_cycles=2, sleep=lambda _s: None)
        entries = list(loop.run())
        self.assertEqual(entries[0]["changed"], True)
        self.assertIn("RuntimeError", entries[0]["error"])
        # Second cycle: state unchanged, so no rerun and no error.
        self.assertEqual(entries[1]["changed"], False)
        self.assertNotIn("error", entries[1])
        self.assertEqual(calls["n"], 1)

    def test_state_fn_error_does_not_crash(self) -> None:
        loop = WatchLoop(lambda: {"ok": True}, state_fn=lambda: (_ for _ in ()).throw(OSError("no dir")),
                         interval=0.1, max_cycles=1, sleep=lambda _s: None)
        entries = list(loop.run())
        self.assertEqual(len(entries), 1)
        self.assertIn("state_error", entries[0])
        self.assertEqual(entries[0]["result"], {"ok": True})

    def test_invalid_arguments_rejected(self) -> None:
        with self.assertRaises(ValueError):
            WatchLoop(lambda: None, state_fn=lambda: "s", interval=0)
        with self.assertRaises(ValueError):
            WatchLoop(lambda: None, state_fn=lambda: "s", max_cycles=0)


if __name__ == "__main__":
    unittest.main()
