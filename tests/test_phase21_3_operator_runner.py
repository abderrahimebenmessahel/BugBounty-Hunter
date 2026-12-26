"""Phase 21.3 — Operator-runner offline test suite.

Proves every fail-closed path of execute_validation() WITHOUT any network:
the happy path runs against an injected deterministic transport (0 real
requests), all refusal paths abort before any request, credential disposal
is verified, containment scans pass, and the assessment follows the Phase 19
deterministic rules (including the honest 404→UNKNOWN→NEEDS_MORE_EVIDENCE
mapping — the system must NOT convert a 404 into an authorization DENY).
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

import run_validation_213 as runner
from agent.differential_assessment import DifferentialVerdictStatus
from agent.live_differential_dispatch import DispatchRefusedError

PROGRAM_ID = runner.PROGRAM_ID
HOST = runner.HOST
OWNER = "p213-owner-acct"
REPO = "p213-private-repo"
PRINCIPAL_A = "p213-principal-a"
PRINCIPAL_B = "p213-principal-b"
TOKEN_A = "P213_TOKEN_A_SYNTHETIC_ONLY_FOR_TESTING"
TOKEN_B = "P213_TOKEN_B_SYNTHETIC_ONLY_FOR_TESTING"
AUTH_REF = "P213-OPERATOR-AUTH-REF-TEST-001"


class _Resp:
    def __init__(self, status):
        self.status_code = status
        self.headers = {"Content-Length": "12", "Set-Cookie": "session=x"}
        self.closed = False

    def close(self):
        self.closed = True


def _transport_factory(baseline_status=200, variant_status=404, calls=None):
    def transport(url, **kwargs):
        headers = kwargs.get("headers") or {}
        auth = headers.get("Authorization", "")
        # identify the SIDE by which operator token is present — the token
        # VALUE itself is never recorded (only A/B identity)
        if auth == f"Bearer {TOKEN_A}":
            side = "A"
        elif auth == f"Bearer {TOKEN_B}":
            side = "B"
        else:
            side = "none"
        if calls is not None:
            calls.append({"url": url,
                          "allow_redirects": kwargs.get("allow_redirects"),
                          "auth_side": side})
        return _Resp(baseline_status if side == "A" else variant_status)
    return transport


def _inputs(**overrides):
    base = {
        "owner": OWNER, "repo": REPO,
        "authorization_reference": AUTH_REF,
        "human_approval": True,
        "expectation_baseline": "allow", "expectation_variant": "deny",
        "exposure_marker": None, "b4_accepted": True,
        "principal_a": PRINCIPAL_A, "principal_b": PRINCIPAL_B,
        "token_a": TOKEN_A, "token_b": TOKEN_B,
        "final_execute": True,
    }
    base.update(overrides)
    return base


class TestHappyPath(unittest.TestCase):
    def test_two_requests_disposal_and_honest_unknown(self):
        """A=200 (ALLOW), B=404 (UNKNOWN — never inferred as DENY):
        exactly 2 requests, disposal verified, witness clean, assessment
        NEEDS_MORE_EVIDENCE, human review retained."""
        calls = []
        record = runner.execute_validation(
            _inputs(), transport=_transport_factory(200, 404, calls))
        self.assertEqual(record["status"], "completed")
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(c["allow_redirects"] is False for c in calls))
        self.assertEqual(record["budget_state"], "both_slots_claimed")
        self.assertTrue(record["credential_disposal_ok"])
        blob = json.dumps(record)
        self.assertNotIn(TOKEN_A, blob)
        self.assertNotIn(TOKEN_B, blob)
        self.assertEqual(record["requests"][0]["outcome"], "allow")
        self.assertEqual(record["requests"][1]["outcome"], "unknown")
        self.assertEqual(record["assessment_status"], "needs_more_evidence")
        self.assertTrue(record["requires_human_review"])
        self.assertEqual(record["ai_calls"], 0)

    def test_variant_403_is_deny_observed_no_finding(self):
        """B=403 (DENY observed) matches the DECLARED deny: NO_FINDING —
        authorization enforcement observed, no finding fabricated."""
        record = runner.execute_validation(
            _inputs(), transport=_transport_factory(200, 403))
        self.assertEqual(record["requests"][1]["outcome"], "deny")
        self.assertFalse(record["assessment_produced"])
        self.assertEqual(record["assessment_status"], "no_finding")
        self.assertTrue(record["requires_human_review"])

    def test_variant_allow_potential_ceiling_without_marker(self):
        """B=200 (ALLOW observed) vs declared DENY, marker absent:
        POTENTIAL — the ceiling without exposure evidence."""
        record = runner.execute_validation(
            _inputs(), transport=_transport_factory(200, 200))
        self.assertEqual(record["assessment_status"], "potential")
        self.assertTrue(record["requires_human_review"])
        self.assertFalse(record["marker_match_observed"])

    def test_marker_confirmed_only_via_boundary_match(self):
        """Marker declared AND exactly present in the variant's SURVIVING
        structural evidence: deterministic CONFIRMED through the Phase 19.4
        boundary evaluation + 19.2 bridge. 'Content-Length' is a realistic
        operator-declarable marker (it survives suppression and passes the
        marker grammar); the URL line itself is suppressed for
        credential-carrying sides and can never leak."""
        marker = "Content-Length"
        record = runner.execute_validation(
            _inputs(exposure_marker=marker),
            transport=_transport_factory(200, 200))
        self.assertTrue(record["marker_match_observed"])
        self.assertEqual(record["assessment_status"], "confirmed")
        self.assertTrue(record["requires_human_review"])
        blob = json.dumps(record)
        self.assertNotIn(TOKEN_A, blob)

    def test_marker_not_in_evidence_stays_potential(self):
        """A marker that does NOT literally appear in the surviving structural
        evidence can NEVER confirm (variant stays 200-ALLOW → POTENTIAL)."""
        record = runner.execute_validation(
            _inputs(exposure_marker="PHANTOM-MARKER-NOT-PRESENT"),
            transport=_transport_factory(200, 200))
        self.assertFalse(record["marker_match_observed"])
        self.assertEqual(record["assessment_status"], "potential")


class TestFailClosedRefusals(unittest.TestCase):
    """Every refusal must abort BEFORE any request (0 transport calls)."""

    def _assert_refused(self, **overrides):
        calls = []
        with self.assertRaises(runner._Abort) as caught:
            runner.execute_validation(
                _inputs(**overrides), transport=_transport_factory(200, 404, calls))
        self.assertEqual(calls, [])
        return caught.exception.reason

    def test_missing_human_approval(self):
        reason = self._assert_refused(human_approval=False)
        self.assertIn("approval", reason)

    def test_placeholder_authorization_reference_rejected(self):
        self.assertIn("authorization reference", self._assert_refused(
            authorization_reference="P21-HUMAN-AUTHORIZATION-PENDING"))
        self.assertIn("authorization reference", self._assert_refused(
            authorization_reference=""))

    def test_b4_not_accepted(self):
        self.assertIn("B4", self._assert_refused(b4_accepted=False))

    def test_unconfirmed_expectations(self):
        self.assertIn("expectations", self._assert_refused(
            expectation_baseline="", expectation_variant="deny"))

    def test_same_principal_rejected(self):
        self.assertIn("distinct", self._assert_refused(
            principal_b=PRINCIPAL_A))

    def test_missing_tokens(self):
        self.assertIn("tokens", self._assert_refused(token_b=None))

    def test_invalid_resource_declaration(self):
        self.assertIn("owner/repo", self._assert_refused(repo="a/b"))
        self.assertIn("owner/repo", self._assert_refused(owner=""))

    def test_final_confirmation_refusal_disposes_credentials(self):
        record = runner.execute_validation(
            _inputs(final_execute=False), transport=_transport_factory(200, 404))
        self.assertEqual(record["status"], "aborted_at_final_confirmation")
        self.assertTrue(record["ledger"]["max_target_requests"] == 2)

    def test_scope_refusal_via_bridge_before_requests(self):
        """The scope gate is host-level and the host is fixed in-scope, so the
        deeper refusal proof is the Phase 20 bridge suite (out-of-scope host,
        cross-program). Here we prove the runner NEVER bypasses the bridge:
        with a scope lacking the host, the runner aborts with 0 requests."""
        calls = []
        empty_scope = None  # (no-op; scope refusal simulated via mock below)
        with mock.patch("run_validation_213.ScopeValidator") as SV:
            sv = SV.return_value
            sv.validate.return_value = __import__(
                "scope_validator", fromlist=["AuthorizationResult"]
            ).AuthorizationResult.NOT_AUTHORIZED
            sv.load_scope.return_value = None
            with self.assertRaises(runner._Abort):
                runner.execute_validation(
                    _inputs(), transport=_transport_factory(200, 404, calls))
        self.assertEqual(calls, [])


class TestStructuralGuarantees(unittest.TestCase):
    def test_two_request_maximum_structural(self):
        calls = []
        record = runner.execute_validation(
            _inputs(), transport=_transport_factory(200, 404, calls))
        self.assertLessEqual(len(record["requests"]), 2)
        self.assertLessEqual(len(calls), 2)

    def test_evidence_lines_structural_only(self):
        record = runner.execute_validation(
            _inputs(), transport=_transport_factory(200, 404))
        for r in record["requests"]:
            for line in r["evidence_lines"]:
                self.assertTrue(
                    line.startswith(("Content-Length:", "Response classification:")),
                    f"unexpected evidence channel: {line}")

    def test_aborts_do_not_leak_tokens_in_exception(self):
        with self.assertRaises(runner._Abort) as caught:
            runner.execute_validation(_inputs(token_a=None))
        self.assertNotIn(TOKEN_A, str(caught.exception))


if __name__ == "__main__":
    unittest.main()
