"""Phase 25.0A — Authorized Test-Input Boundary: adversarial suite.

Covers mission §16 (missing auth, wrong category/param, mutated value,
malformed, empty, forged, unauthorized scheme, cross-category reuse,
arbitrary-header injection, metadata mismatch, valid input, immutability,
fail-closed). All offline.
"""

from __future__ import annotations

import unittest

from agent.authorized_test_input import (
    AuthorizedTestInput,
    AuthorizedTestInputError,
    AuthorizedTestInputRegistry,
    TestInputCategory,
)

PROGRAM = "p25a-program"
OPERATOR = "test-operator"
AUTH_REF = "P25A-TEST-REF-001"
HOST = "target.test"


def _make(category=TestInputCategory.SSRF, param="target_url",
          value="http://169.254.169.254/latest/meta-data/",
          program=PROGRAM, by=OPERATOR, ref=AUTH_REF):
    return AuthorizedTestInput.create(
        category=category, parameter_name=param,
        authorized_value=value, program_id=program,
        authorized_by=by, authorization_reference=ref)


class TestConstruction(unittest.TestCase):
    def test_valid_ssrf(self):
        inp = _make()
        self.assertEqual(inp.category, TestInputCategory.SSRF)
        self.assertTrue(inp.authorized_value.startswith("http://"))

    def test_valid_traversal(self):
        inp = _make(category=TestInputCategory.PATH_TRAVERSAL,
                    param="payload", value="../../etc/passwd")
        self.assertEqual(inp.category, TestInputCategory.PATH_TRAVERSAL)

    def test_valid_cors(self):
        inp = _make(category=TestInputCategory.CORS_MISCONFIGURATION,
                    param="origin", value="https://evil.test")
        self.assertEqual(inp.category, TestInputCategory.CORS_MISCONFIGURATION)

    def test_deterministic_id(self):
        a = _make()
        b = _make()
        self.assertEqual(a.input_id, b.input_id)

    def test_different_value_different_id(self):
        a = _make(value="http://a.test/")
        b = _make(value="http://b.test/")
        self.assertNotEqual(a.input_id, b.input_id)


class TestSSRFValueValidation(unittest.TestCase):
    def test_https_allowed(self):
        _make(value="https://internal.test/api")

    def test_file_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="file:///etc/passwd")

    def test_gopher_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="gopher://internal:70/")

    def test_dict_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="dict://internal:11211/")

    def test_ftp_scheme_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="ftp://internal/")

    def test_userinfo_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="http://admin:password@internal.test/")

    def test_no_host_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="http:///path/only")

    def test_empty_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="")


class TestTraversalValueValidation(unittest.TestCase):
    def test_dotdot_slash_allowed(self):
        _make(category=TestInputCategory.PATH_TRAVERSAL, param="payload",
              value="../../etc/passwd")

    def test_encoded_allowed(self):
        _make(category=TestInputCategory.PATH_TRAVERSAL, param="payload",
              value="%2e%2e%2f%2e%2e%2f")

    def test_null_byte_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(category=TestInputCategory.PATH_TRAVERSAL, param="payload",
                  value="../../etc/passwd\x00.txt")

    def test_no_traversal_sequence_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(category=TestInputCategory.PATH_TRAVERSAL, param="payload",
                  value="/etc/passwd")  # absolute path, no traversal


class TestCORSValueValidation(unittest.TestCase):
    def test_valid_origin(self):
        _make(category=TestInputCategory.CORS_MISCONFIGURATION,
              param="origin", value="https://evil.test")

    def test_origin_with_path_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(category=TestInputCategory.CORS_MISCONFIGURATION,
                  param="origin", value="https://evil.test/path/to/page")

    def test_origin_with_userinfo_rejected(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(category=TestInputCategory.CORS_MISCONFIGURATION,
                  param="origin", value="https://user:pass@evil.test")


class TestRegistry(unittest.TestCase):
    def test_register_and_verify(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        inp = _make()
        reg.register(inp)
        ok, reason = reg.verify_test_parameters(
            category=TestInputCategory.SSRF,
            parameter_name="target_url",
            value="http://169.254.169.254/latest/meta-data/")
        self.assertTrue(ok)

    def test_verify_wrong_value_rejected(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(value="http://169.254.169.254/"))
        ok, reason = reg.verify_test_parameters(
            category=TestInputCategory.SSRF,
            parameter_name="target_url",
            value="http://different.test/")
        self.assertFalse(ok)

    def test_verify_wrong_category_rejected(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(category=TestInputCategory.SSRF))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.PATH_TRAVERSAL,
            parameter_name="target_url",
            value="http://169.254.169.254/latest/meta-data/")
        self.assertFalse(ok)

    def test_verify_wrong_parameter_rejected(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(param="target_url"))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF,
            parameter_name="different_param",
            value="http://169.254.169.254/latest/meta-data/")
        self.assertFalse(ok)

    def test_cross_program_rejected(self):
        reg = AuthorizedTestInputRegistry("other-program")
        with self.assertRaises(AuthorizedTestInputError):
            reg.register(_make(program=PROGRAM))

    def test_duplicate_input_id_rejected(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        inp = _make()
        reg.register(inp)
        with self.assertRaises(AuthorizedTestInputError):
            reg.register(_make())

    def test_empty_registry_fails_closed(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF,
            parameter_name="target_url",
            value="http://any.test/")
        self.assertFalse(ok)

    def test_snapshot_no_value_leak(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(value="http://169.254.169.254/secret"))
        snap = reg.snapshot()
        blob = str(snap)
        self.assertNotIn("/secret", blob)


class TestImmutability(unittest.TestCase):
    def test_frozen_dataclass(self):
        inp = _make()
        with self.assertRaises(Exception):
            inp.authorized_value = "mutated"

    def test_no_mutable_fields(self):
        inp = _make()
        for f in ("authorized_value", "parameter_name", "category",
                  "program_id", "authorized_by"):
            with self.assertRaises(Exception):
                setattr(inp, f, "mutated")


class TestAntiBypass(unittest.TestCase):
    """Mission §11: every bypass must fail closed."""

    def test_bypass_a_manual_test_parameters(self):
        """Manually created test_parameters without registry → not authorized."""
        reg = AuthorizedTestInputRegistry(PROGRAM)
        # simulate: test_parameters has a value but registry is empty
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value="http://169.254.169.254/")
        self.assertFalse(ok)

    def test_bypass_b_wrong_category(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(category=TestInputCategory.SSRF))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.CORS_MISCONFIGURATION,
            parameter_name="target_url",
            value="http://169.254.169.254/")
        self.assertFalse(ok)

    def test_bypass_c_wrong_parameter(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(param="target_url"))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF,
            parameter_name="redirect_param",
            value="http://169.254.169.254/")
        self.assertFalse(ok)

    def test_bypass_d_mutated_value(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        inp = _make(value="http://safe.test/")
        reg.register(inp)
        # try to verify a mutated value
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value="http://mutated.test/")
        self.assertFalse(ok)

    def test_bypass_e_structurally_forged_dict(self):
        """A dict that looks like an AuthorizedTestInput but is not one
        cannot be registered or verified."""
        reg = AuthorizedTestInputRegistry(PROGRAM)
        fake = {"input_id": "fake", "category": "ssrf",
                "parameter_name": "target_url",
                "authorized_value": "http://evil.test/",
                "program_id": PROGRAM, "authorized_by": "op",
                "authorization_reference": "ref"}
        with self.assertRaises((AuthorizedTestInputError, AttributeError)):
            reg.register(fake)  # type error: not an AuthorizedTestInput
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="target_url",
            value="http://evil.test/")
        self.assertFalse(ok)

    def test_bypass_f_empty_value(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="")

    def test_bypass_g_unauthorized_ssrf_scheme(self):
        with self.assertRaises(AuthorizedTestInputError):
            _make(value="gopher://internal:70/")

    def test_bypass_h_cors_reused_as_traversal(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(category=TestInputCategory.CORS_MISCONFIGURATION,
                           param="origin", value="https://evil.test"))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.PATH_TRAVERSAL,
            parameter_name="origin", value="https://evil.test")
        self.assertFalse(ok)

    def test_bypass_i_traversal_reused_as_ssrf(self):
        reg = AuthorizedTestInputRegistry(PROGRAM)
        reg.register(_make(category=TestInputCategory.PATH_TRAVERSAL,
                           param="payload", value="../../etc/passwd"))
        ok, _ = reg.verify_test_parameters(
            category=TestInputCategory.SSRF, parameter_name="payload",
            value="../../etc/passwd")
        self.assertFalse(ok)

    def test_bypass_j_arbitrary_header_injection(self):
        """The authorization object cannot be used to inject arbitrary
        headers — it only authorizes a VALUE for a CATEGORY, not headers."""
        inp = _make()
        blob = str(inp.to_safe_dict())
        self.assertNotIn("Header", blob)
        self.assertNotIn("header", blob.lower().replace(
            "parameter_name", "").replace("authorization_reference", ""))
        # structural: no header-related fields exist
        self.assertFalse(any("header" in f for f in
                             inp.__dataclass_fields__))


if __name__ == "__main__":
    unittest.main()
