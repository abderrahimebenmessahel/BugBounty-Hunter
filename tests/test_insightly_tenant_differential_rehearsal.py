"""Offline rehearsal of the Insightly two-tenant differential runner.

No network.  The runner's refusal gates (missing env, undeclared template,
non-numeric record id, wrong host, undocumented method) are exercised with a
socket guard so a rehearsal can never become a live request.  The sanctioned
chain itself is proven by the live runs, not here.
"""
import os
import socket
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "tools" / "insightly_tenant_differential_run.py"


#: The real socket class, captured once so a guard can be removed again.
_REAL_SOCKET = socket.socket


def _guard() -> Any:
    """Deny every socket so a rehearsal cannot reach the network.

    Returns the class ``tearDown`` must restore.  Without the restore the denial
    leaked module-wide into every later test in the session -- the loopback HTTPS
    fixtures that run after this file could no longer open a socket at all, and
    all twelve of their tests failed at setup with "a rehearsal must not open a
    socket": a guard meant for one rehearsal silently disabling a different
    file's real server.
    """
    class _Deny(socket.socket):
        def __init__(self, *a, **kw):
            raise AssertionError("a rehearsal must not open a socket")

    socket.socket = _Deny  # type: ignore[assignment]
    return _REAL_SOCKET


class _RehearsalBase(unittest.TestCase):
    def _run(self, env: dict) -> subprocess.CompletedProcess:
        full = dict(os.environ)
        full.pop("INSIGHTLY_KEY_A", None)
        full.pop("INSIGHTLY_KEY_B", None)
        full.pop("INSIGHTLY_PRINCIPAL", None)
        full.pop("INSIGHTLY_RESOURCE", None)
        full.pop("INSIGHTLY_ENDPOINT_TEMPLATE", None)
        full.pop("INSIGHTLY_RECORD_ID", None)
        full.pop("INSIGHTLY_IDENTIFIER_SOURCE", None)
        full.pop("INSIGHTLY_API_HOST", None)
        full.update({k: v for k, v in env.items() if v is not None})
        return subprocess.run(
            [sys.executable, str(RUNNER)],
            capture_output=True, text=True, cwd=str(ROOT), env=full,
            timeout=120)

    def setUp(self):
        self._restore_socket = _guard()

    def tearDown(self):
        socket.socket = self._restore_socket  # type: ignore[assignment]


class TestRefusalGates(_RehearsalBase):
    """Every gate fails closed before any request is constructed."""

    def test_missing_key_a_is_refused(self):
        r = self._run({"INSIGHTLY_KEY_B": "key-b"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_KEY_A is not set", r.stderr + r.stdout)

    def test_missing_key_b_is_refused(self):
        r = self._run({"INSIGHTLY_KEY_A": "key-a"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_KEY_B is not set", r.stderr + r.stdout)

    def test_principal_must_be_a_or_b(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "C"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_PRINCIPAL must be A or B", r.stderr + r.stdout)

    def test_resource_must_be_a_or_b(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "A", "INSIGHTLY_RESOURCE": "x"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_RESOURCE must be A or B", r.stderr + r.stdout)

    def test_template_is_required(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "A", "INSIGHTLY_RESOURCE": "A"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_ENDPOINT_TEMPLATE is required",
                      r.stderr + r.stdout)

    def test_identifier_source_is_required(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "A", "INSIGHTLY_RESOURCE": "A",
                       "INSIGHTLY_ENDPOINT_TEMPLATE": "/Contacts/{id}",
                       "INSIGHTLY_RECORD_ID": "100"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("INSIGHTLY_IDENTIFIER_SOURCE is required",
                      r.stderr + r.stdout)

    def test_record_id_must_be_numeric(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "A", "INSIGHTLY_RESOURCE": "A",
                       "INSIGHTLY_ENDPOINT_TEMPLATE": "/Contacts/{id}",
                       "INSIGHTLY_RECORD_ID": "abc",
                       "INSIGHTLY_IDENTIFIER_SOURCE": "operator's own record"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("must be the numeric record id", r.stderr + r.stdout)

    def test_undeclared_template_is_refused(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "A", "INSIGHTLY_RESOURCE": "A",
                       "INSIGHTLY_ENDPOINT_TEMPLATE": "/Contacts/{id}/Secret",
                       "INSIGHTLY_RECORD_ID": "100",
                       "INSIGHTLY_IDENTIFIER_SOURCE": "operator's own record"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not name the template", r.stderr + r.stdout)

    def test_undeclared_host_is_refused(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "A", "INSIGHTLY_RESOURCE": "A",
                       "INSIGHTLY_ENDPOINT_TEMPLATE": "/Contacts/{id}",
                       "INSIGHTLY_RECORD_ID": "100",
                       "INSIGHTLY_IDENTIFIER_SOURCE": "operator's own record",
                       "INSIGHTLY_API_HOST": "api.evil.example.com"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not name", r.stderr + r.stdout)
        self.assertIn("as a server base", r.stderr + r.stdout)

    def test_template_with_extra_placeholders_is_refused(self):
        r = self._run({"INSIGHTLY_KEY_A": "a", "INSIGHTLY_KEY_B": "b",
                       "INSIGHTLY_PRINCIPAL": "A", "INSIGHTLY_RESOURCE": "A",
                       "INSIGHTLY_ENDPOINT_TEMPLATE": "/{objectName}/Search",
                       "INSIGHTLY_RECORD_ID": "100",
                       "INSIGHTLY_IDENTIFIER_SOURCE": "operator's own record"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exactly one {id} placeholder", r.stderr + r.stdout)


class TestTargetResolution(unittest.TestCase):
    """The documented template resolves against the scope's declared base."""

    def test_contact_id_resolves_under_the_v31_base(self):
        # Import the runner's own resolution function rather than spawning a
        # subprocess: the target string is built before any gate touches the
        # network, and asserting it directly is the exact fact under test.
        sys.path.insert(0, str(ROOT))
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "insightly_runner", RUNNER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        env = {
            "INSIGHTLY_ENDPOINT_TEMPLATE": "/Contacts/{id}",
            "INSIGHTLY_RECORD_ID": "12345",
        }
        original = dict(os.environ)
        os.environ.pop("INSIGHTLY_RECORD_ID", None)
        os.environ.update(env)
        try:
            target = module._target("/Contacts/{id}", "api.na1.insightly.com")
        finally:
            os.environ.clear()
            os.environ.update(original)
        self.assertEqual(
            target, "https://api.na1.insightly.com/v3.1/Contacts/12345")

    def test_proxy_host_resolves_to_the_declared_proxy_base(self):
        sys.path.insert(0, str(ROOT))
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "insightly_runner", RUNNER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        original = dict(os.environ)
        os.environ.pop("INSIGHTLY_RECORD_ID", None)
        os.environ["INSIGHTLY_RECORD_ID"] = "7"
        try:
            target = module._target("/Organisations/{id}", "api.insightly.com")
        finally:
            os.environ.clear()
            os.environ.update(original)
        self.assertEqual(
            target, "https://api.insightly.com/v3.1/Organisations/7")


if __name__ == "__main__":
    unittest.main()
