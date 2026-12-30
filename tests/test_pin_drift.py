import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_pin_drift.py"

_spec = importlib.util.spec_from_file_location("check_pin_drift", SCRIPT)
pin_drift = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(pin_drift)


LOCK_TEXT = """\
[[source]]
name = "Alpha"
url = "https://example.invalid/alpha"
commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
branch = "main"
observed = "2026-12-29T00:00:00Z"

[[source]]
name = "Beta"
url = "https://example.invalid/beta"
commit = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
branch = "main"
observed = "2026-12-29T00:00:00Z"
"""


def _sha(char: str) -> str:
    return char * 64


def _ls(sha_main: str, sha_head: str | None = None) -> str:
    head = sha_head or sha_main
    return f"{head}\tHEAD\n{sha_main}\trefs/heads/main\n"


class PinDriftTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lock = Path(self.tmp.name) / "pinned-sources.lock"
        self.lock.write_text(LOCK_TEXT, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_matching_pins_exit_zero_and_lock_unchanged(self):
        before = self.lock.read_text(encoding="utf-8")

        def runner(url, branch, timeout):
            if url.endswith("/alpha"):
                return _ls(_sha("a"))
            return _ls(_sha("b"))

        code = pin_drift.main(["--lock", str(self.lock)], runner=runner)
        self.assertEqual(code, 0)
        self.assertEqual(self.lock.read_text(encoding="utf-8"), before)

    def test_drift_exit_nonzero_and_reports_drift(self):
        rows = pin_drift.check_sources(
            pin_drift.load_lock(self.lock),
            runner=lambda url, branch, timeout: _ls(_sha("c")) if url.endswith("/beta") else _ls(_sha("a")),
        )
        statuses = {row["name"]: row["status"] for row in rows}
        self.assertEqual(statuses, {"Alpha": "OK", "Beta": "DRIFT"})
        code = pin_drift.main(
            ["--lock", str(self.lock)],
            runner=lambda url, branch, timeout: _ls(_sha("a")) if url.endswith("/alpha") else _ls(_sha("b")),
        )
        self.assertEqual(code, 0)

    def test_unpinned_entry_fails(self):
        self.lock.write_text(
            LOCK_TEXT.replace(_sha("b"), "UNPINNED"), encoding="utf-8"
        )
        rows = pin_drift.check_sources(
            pin_drift.load_lock(self.lock),
            runner=lambda url, branch, timeout: _ls(_sha("a")),
        )
        self.assertEqual({row["name"]: row["status"] for row in rows}, {"Alpha": "OK", "Beta": "UNPINNED"})
        self.assertEqual(pin_drift.main(["--lock", str(self.lock)], runner=lambda url, branch, timeout: _ls(_sha("a"))), 1)

    def test_lookup_error_is_fail_closed(self):
        def runner(url, branch, timeout):
            raise RuntimeError("network down")

        rows = pin_drift.check_sources(pin_drift.load_lock(self.lock), runner=runner)
        self.assertTrue(all(row["status"] == "ERROR" for row in rows))
        self.assertEqual(pin_drift.main(["--lock", str(self.lock)], runner=runner), 1)

    def test_offline_mode_does_not_call_runner(self):
        def runner(url, branch, timeout):
            raise AssertionError("runner must not be called in offline mode")

        self.assertEqual(pin_drift.main(["--lock", str(self.lock), "--offline"], runner=runner), 0)

    def test_real_lock_parses_and_has_four_sources(self):
        sources = pin_drift.load_lock(ROOT / "docs" / "pinned-sources.lock")
        self.assertEqual({source["name"] for source in sources}, {"Decepticon", "PentAGI", "ARTEX", "Strix"})
        for source in sources:
            self.assertEqual(len(source["commit"]), 40)
            self.assertTrue(all(ch in "0123456789abcdef" for ch in source["commit"]))


if __name__ == "__main__":
    unittest.main()
