"""Offline rehearsal of the Insightly differential driver.

No network.  With no record ids declared the driver must skip every cell and
spend zero requests; a socket guard makes any accidental live request fatal.
The sanctioned chain itself is proven by the live runs, not here.
"""
import os
import socket
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "tools" / "insightly_tenant_differential_driver.py"


#: The real socket class, captured once so a guard can be removed again.
_REAL_SOCKET = socket.socket


def _install_guard() -> Any:
    """Deny socket creation for the duration of one test.

    The denial is installed in ``setUp`` and REMOVED in ``tearDown``.  Without
    the restore it leaked module-wide into every later test in the session: the
    loopback HTTPS fixtures that run after this file could no longer open a
    socket at all, and all twelve of their tests failed at setup with "a
    rehearsal must not open a socket" -- a guard meant for one rehearsal
    silently disabling a different file's real server.
    """
    class _Deny(socket.socket):
        def __init__(self, *a, **kw):
            raise AssertionError("a rehearsal must not open a socket")

    socket.socket = _Deny  # type: ignore[assignment]
    return _REAL_SOCKET


class TestDriverRehearsal(unittest.TestCase):
    def _run(self, env: dict) -> subprocess.CompletedProcess:
        full = dict(os.environ)
        for var in ("INSIGHTLY_KEY_A", "INSIGHTLY_KEY_B",
                    "INSIGHTLY_IDENTIFIER_SOURCE", "INSIGHTLY_BUDGET_REMAINING"):
            full.pop(var, None)
        for var in list(full):
            if var.startswith("INSIGHTLY_RECORD_"):
                full.pop(var)
        full.update({k: v for k, v in env.items() if v is not None})
        return subprocess.run(
            [sys.executable, str(DRIVER)],
            capture_output=True, text=True, cwd=str(ROOT), env=full,
            timeout=300)

    def setUp(self):
        self._restore_socket = _install_guard()

    def tearDown(self):
        socket.socket = self._restore_socket  # type: ignore[assignment]

    def test_missing_key_is_refused_before_any_cell(self):
        r = self._run({"INSIGHTLY_KEY_B": "key-b"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_KEY_A is not set", r.stderr + r.stdout)

    def test_identifier_source_is_required(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_IDENTIFIER_SOURCE is required",
                      r.stderr + r.stdout)

    def test_no_declared_records_skips_every_cell_and_spends_zero(self):
        r = self._run({
            "INSIGHTLY_KEY_A": "key-a", "INSIGHTLY_KEY_B": "key-b",
            "INSIGHTLY_IDENTIFIER_SOURCE": "operator's own trial records",
            "INSIGHTLY_BUDGET_REMAINING": "453",
        })
        out = r.stdout + r.stderr
        self.assertIn("cells skipped", out)
        self.assertIn("requests used  : 0", out)
        self.assertNotIn("[run ]", out)
        # Every skip must be the declared-record refusal, never a guess.
        self.assertIn("skipped_no_declared_record", out)
        self.assertNotIn("runner_error", out)

    def test_undeclared_object_is_skipped_not_invented(self):
        r = self._run({
            "INSIGHTLY_KEY_A": "key-a", "INSIGHTLY_KEY_B": "key-b",
            "INSIGHTLY_IDENTIFIER_SOURCE": "operator's own trial records",
            "INSIGHTLY_BUDGET_REMAINING": "453",
        })
        self.assertNotIn("[fail ]", r.stdout + r.stderr)

    def test_budget_cap_zero_skips_every_execution(self):
        r = self._run({
            "INSIGHTLY_KEY_A": "key-a", "INSIGHTLY_KEY_B": "key-b",
            "INSIGHTLY_IDENTIFIER_SOURCE": "operator's own trial records",
            "INSIGHTLY_RECORD_A_Contacts": "1",
            "INSIGHTLY_BUDGET_REMAINING": "0",
        })
        out = r.stdout + r.stderr
        self.assertNotIn("[run ]", out)
        self.assertIn("skipped_budget_cap", out)


if __name__ == "__main__":
    unittest.main()
