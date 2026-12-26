"""Phase 28.2 — Deterministic target screening suites.

Covers: TriState honesty (UNKNOWN never → YES), advisory-only constants,
determinism, capability indicators for the EXISTING families, differential
feasibility logic, gaps/warnings, no-network/no-provenance structure.
"""
from __future__ import annotations

import unittest

from agent.target_screening import (
    ProgramScreeningInput, TargetScreeningResult, TriState,
    SCREENING_SCHEMA_VERSION, screen_program,
)

YES = TriState.KNOWN_YES
NO = TriState.KNOWN_NO
UNK = TriState.UNKNOWN


def full_record(**overrides) -> ProgramScreeningInput:
    fields = dict(
        program_id="prog-screen", display_name="Screen Me",
        program_status="active",
        in_scope_assets=("api.example.test",),
        out_of_scope_assets=("blog.example.test",),
        automated_testing_allowed=YES,
        authentication_required=YES,
        read_only_surface_available=YES,
        rate_limits_documented=YES,
        known_401_403_behavior=YES,
        known_404_behavior=YES,
        destructive_actions_restricted=YES,
        test_accounts_available=2,
        accepted_vulnerability_classes=frozenset(
            {"xss", "sqli", "idor", "ssrf", "path_traversal", "cors",
             "information_disclosure", "jwt", "data_exposure"}),
    )
    fields.update(overrides)
    return ProgramScreeningInput(**fields)


class TestScreeningSemantics(unittest.TestCase):
    def test_all_supplied_yes_all_capabilities_yes(self):
        result = screen_program(full_record())
        for name, ind in result.capability_indicators.items():
            self.assertEqual(ind, YES, f"{name} should be KNOWN_YES")
        self.assertEqual(result.differential_feasibility, YES)

    def test_unknown_accepted_classes_all_unknown(self):
        result = screen_program(full_record(accepted_vulnerability_classes=None))
        for name, ind in result.capability_indicators.items():
            self.assertEqual(ind, UNK, f"{name} must stay UNKNOWN")

    def test_automation_unknown_all_unknown(self):
        result = screen_program(full_record(automated_testing_allowed=UNK))
        for name, ind in result.capability_indicators.items():
            self.assertEqual(ind, UNK)

    def test_automation_forbidden_all_no(self):
        result = screen_program(full_record(automated_testing_allowed=NO))
        for name, ind in result.capability_indicators.items():
            self.assertEqual(ind, NO)

    def test_disallowed_class_is_no_even_if_automation_ok(self):
        result = screen_program(full_record(
            accepted_vulnerability_classes=frozenset({"xss"}),
            disallowed_vulnerability_classes=frozenset({"ssrf"})))
        self.assertEqual(result.capability_indicators["ssrf_profile"], NO)
        self.assertEqual(result.capability_indicators["xss_reflection"], YES)

    def test_unstated_class_never_becomes_no(self):
        """Classes stated, one omitted: not a prohibition → UNKNOWN."""
        result = screen_program(full_record(
            accepted_vulnerability_classes=frozenset({"xss"})))
        self.assertEqual(result.capability_indicators["ssrf_profile"], UNK)

    def test_unknown_never_converted_to_allow(self):
        """The absolute rule: no UNKNOWN field can produce a YES anywhere."""
        result = screen_program(full_record(
            automated_testing_allowed=UNK,
            accepted_vulnerability_classes=None,
            test_accounts_available=None,
            read_only_surface_available=UNK))
        blob = str(result.to_dict())
        # The only YES values would be policy echoes supplied by the human
        # (none here are YES except none); capability side must have zero.
        for name, ind in result.capability_indicators.items():
            self.assertNotEqual(ind, YES)
        self.assertNotEqual(result.differential_feasibility, YES)

    def test_differential_requires_two_accounts(self):
        self.assertEqual(
            screen_program(full_record(test_accounts_available=1)).differential_feasibility,
            NO)
        self.assertEqual(
            screen_program(full_record(test_accounts_available=None)).differential_feasibility,
            UNK)
        self.assertEqual(
            screen_program(full_record(test_accounts_available=3)).differential_feasibility,
            YES)

    def test_differential_downgraded_when_idor_not_accepted(self):
        result = screen_program(full_record(
            accepted_vulnerability_classes=frozenset({"xss"})))
        self.assertEqual(result.differential_feasibility, UNK)
        self.assertTrue(any("IDOR" in g for g in result.gaps))

    def test_read_only_unavailable_downgrades_get_profiles(self):
        result = screen_program(full_record(read_only_surface_available=NO))
        for name in ("xss_reflection", "sqli_error_based",
                     "ssrf_profile", "cors_profile"):
            self.assertEqual(result.capability_indicators[name], UNK)
        self.assertTrue(any("read-oriented" in w for w in result.warnings))

    def test_closed_program_warning(self):
        result = screen_program(full_record(program_status="closed"))
        self.assertTrue(any("CLOSED" in w for w in result.warnings))

    def test_missing_in_scope_assets_warning(self):
        result = screen_program(full_record(in_scope_assets=()))
        self.assertTrue(any("no in-scope assets" in w for w in result.warnings))

    def test_destructive_restriction_warning(self):
        result = screen_program(full_record(destructive_actions_restricted=YES))
        # Compatible-methodology note is informational
        self.assertTrue(any("destructive" in w.lower() for w in result.warnings))


class TestScreeningBoundaries(unittest.TestCase):
    def test_structural_constants(self):
        result = screen_program(full_record())
        self.assertTrue(result.advisory_only)
        self.assertFalse(result.authorization_granted)
        self.assertFalse(result.network_performed)

    def test_every_record_field_yields_no_authorization(self):
        """No combination of supplied facts can flip authorization."""
        for auto in (YES, NO, UNK):
            for auth in (YES, NO, UNK):
                for accounts in (None, 0, 1, 5):
                    result = screen_program(full_record(
                        automated_testing_allowed=auto,
                        authentication_required=auth,
                        test_accounts_available=accounts))
                    self.assertFalse(result.authorization_granted)
                    self.assertTrue(result.advisory_only)

    def test_no_network_imports(self):
        import agent.target_screening as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import requests", "import socket", "import http",
                       "import urllib", "urlopen", "getaddrinfo"):
            self.assertNotIn(banned, src)

    def test_no_scope_validator_or_provenance_imports(self):
        """No import/call-shaped references (docstring PROSE naming the
        boundary being avoided is fine and expected)."""
        import agent.target_screening as mod
        src = open(mod.__file__, encoding="utf-8").read()
        for banned in ("import scope_validator", "from scope_validator",
                       "ScopeValidator(", "PROVENANCE_TOKEN_FACTORY.create",
                       "from agent.controlled_execution import",
                       "from ingestion.transport import", "requests.get",
                       "requests.post"):
            self.assertNotIn(banned, src)

    def test_result_type_has_no_execution_verb_methods(self):
        result = screen_program(full_record())
        for method in ("authorize", "execute", "request", "fetch", "submit"):
            self.assertFalse(hasattr(result, method))

    def test_empty_program_id_rejected(self):
        with self.assertRaises(ValueError):
            screen_program(full_record(program_id="  "))

    def test_from_dict_tri_state_normalization(self):
        rec = ProgramScreeningInput.from_dict({
            "program_id": "p9",
            "automated_testing_allowed": "yes",
            "authentication_required": False,
            "read_only_surface_available": "unknown_value",
            "test_accounts_available": 2,
            "accepted_vulnerability_classes": ["XSS", "IDOR"],
        })
        self.assertEqual(rec.automated_testing_allowed, YES)
        self.assertEqual(rec.authentication_required, NO)
        self.assertEqual(rec.read_only_surface_available, UNK)
        self.assertIn("xss", rec.accepted_vulnerability_classes)


class TestScreeningDeterminism(unittest.TestCase):
    def test_identical_record_identical_result(self):
        r1 = screen_program(full_record())
        r2 = screen_program(full_record())
        self.assertEqual(r1.to_dict(), r2.to_dict())
        self.assertEqual(r1.to_markdown(), r2.to_markdown())

    def test_markdown_contains_advisory_disclaimer(self):
        md = screen_program(full_record()).to_markdown()
        self.assertIn("ADVISORY", md)
        self.assertIn("NOT an authorization", md)
        self.assertIn("human-approved deterministic boundaries", md)

    def test_schema_version(self):
        result = screen_program(full_record())
        self.assertEqual(result.schema_version, SCREENING_SCHEMA_VERSION)

    def test_gaps_populated_for_missing_information(self):
        result = screen_program(full_record(
            accepted_vulnerability_classes=None,
            automated_testing_allowed=UNK,
            authentication_required=UNK,
            rate_limits_documented=UNK,
            known_401_403_behavior=UNK,
            known_404_behavior=UNK,
            destructive_actions_restricted=UNK,
            test_accounts_available=None))
        self.assertEqual(len(result.gaps), 8)


if __name__ == "__main__":
    unittest.main()
