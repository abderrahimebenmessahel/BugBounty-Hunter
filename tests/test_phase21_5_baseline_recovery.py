"""Phase 21.5 — Baseline-Recovery offline test suite (STEP 7).

Extends the 21.3 suite with the mandated failure-matrix coverage: timeout
classification, no-retry/no-third-request under timeout, credential
containment during timeout, disposal after timeout, NEEDS_MORE_EVIDENCE when
baseline is UNKNOWN, and the transport configuration pins. All offline via
injected transports. ZERO network contact.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

import run_validation_213 as runner
from agent.live_differential_dispatch import _outcome_from_status

TOKEN_A = "P215_TOKEN_A_SYNTHETIC_ONLY_FOR_TESTING"
TOKEN_B = "P215_TOKEN_B_SYNTHETIC_ONLY_FOR_TESTING"
OWNER = "p215-owner"
REPO = "p215-repo"


def _inputs(**ov):
    base = {
        "owner": OWNER, "repo": REPO,
        "authorization_reference": "P215-TEST-REF-0001",
        "human_approval": True,
        "expectation_baseline": "allow", "expectation_variant": "deny",
        "exposure_marker": None, "b4_accepted": True,
        "principal_a": "p215-pa", "principal_b": "p215-pb",
        "token_a": TOKEN_A, "token_b": TOKEN_B,
        "final_execute": True,
    }
    base.update(ov)
    return base


class _Resp:
    def __init__(self, status):
        self.status_code = status
        self.headers = {"Content-Length": "9", "Set-Cookie": "s=x"}

    def close(self):
        pass


class _TransportFactory:
    """Deterministic side-keyed transport with optional baseline timeout."""

    def __init__(self, baseline_status=200, variant_status=404,
                 baseline_timeout=False, calls=None):
        self.baseline_status = baseline_status
        self.variant_status = variant_status
        self.baseline_timeout = baseline_timeout
        self.calls = calls if calls is not None else []

    def __call__(self, url, **kwargs):
        auth = (kwargs.get("headers") or {}).get("Authorization", "")
        side = "A" if auth.endswith(TOKEN_A) else \
               "B" if auth.endswith(TOKEN_B) else "none"
        self.calls.append({"side": side,
                           "allow_redirects": kwargs.get("allow_redirects"),
                           "timeout": kwargs.get("timeout"),
                           "stream": kwargs.get("stream")})
        if side == "A" and self.baseline_timeout:
            import requests
            raise requests.exceptions.ConnectTimeout(
                "simulated connect timeout (offline test)")
        return _Resp(self.baseline_status if side == "A"
                     else self.variant_status)


class TestTimeoutMatrix(unittest.TestCase):
    def test_01_baseline_timeout_unknown_no_retry(self):
        calls = []
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(
                baseline_timeout=True, calls=calls))
        self.assertEqual(record["requests"][0]["outcome"], "unknown")
        self.assertIsNone(record["requests"][0]["status"])
        self.assertIn("EXECUTION_ERROR[connection]", record["requests"][0]["error_category"])
        # no retry, no third request
        self.assertEqual(len(calls), 2)
        sides = [c["side"] for c in calls]
        self.assertEqual(sides.count("A"), 1)

    def test_02_baseline_timeout_containment_and_disposal(self):
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(baseline_timeout=True))
        blob = json.dumps(record)
        self.assertNotIn(TOKEN_A, blob)
        self.assertNotIn(TOKEN_B, blob)
        self.assertTrue(record["credential_disposal_ok"])

    def test_03_baseline_timeout_assessment_needs_more_evidence(self):
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(baseline_timeout=True))
        self.assertEqual(record["assessment_status"], "needs_more_evidence")
        self.assertTrue(record["requires_human_review"])

    def test_04_variant_403_is_deny_observed(self):
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(200, 403))
        self.assertEqual(record["requests"][1]["outcome"], "deny")
        self.assertEqual(record["assessment_status"], "no_finding")

    def test_05_variant_404_remains_unknown(self):
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(200, 404))
        self.assertEqual(record["requests"][1]["outcome"], "unknown")
        self.assertEqual(record["assessment_status"], "needs_more_evidence")

    def test_06_variant_200_potential_without_marker(self):
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(200, 200))
        self.assertEqual(record["assessment_status"], "potential")
        self.assertNotEqual(record["assessment_status"], "confirmed")

    def test_07_baseline_200_allow_no_finding_when_variant_denies(self):
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(200, 403))
        self.assertEqual(record["requests"][0]["outcome"], "allow")

    def test_08_budget_exactly_two_under_timeout(self):
        calls = []
        runner.execute_validation(
            _inputs(), transport=_TransportFactory(baseline_timeout=True, calls=calls))
        self.assertEqual(len(calls), 2)

    def test_09_redirects_disabled_under_timeout(self):
        calls = []
        runner.execute_validation(
            _inputs(), transport=_TransportFactory(baseline_timeout=True, calls=calls))
        self.assertTrue(all(c["allow_redirects"] is False for c in calls))

    def test_10_ai_zero_and_no_external_flag_regression(self):
        record = runner.execute_validation(
            _inputs(), transport=_TransportFactory(200, 404))
        self.assertEqual(record["ai_calls"], 0)


class TestOutcomeMapping(unittest.TestCase):
    def test_404_maps_to_unknown(self):
        from agent.auth_differential import AuthorizationOutcome
        self.assertIs(_outcome_from_status(404), AuthorizationOutcome.UNKNOWN)

    def test_403_maps_to_deny(self):
        from agent.auth_differential import AuthorizationOutcome
        self.assertIs(_outcome_from_status(403), AuthorizationOutcome.DENY)

    def test_200_maps_to_allow(self):
        from agent.auth_differential import AuthorizationOutcome
        self.assertIs(_outcome_from_status(200), AuthorizationOutcome.ALLOW)

    def test_5xx_maps_to_unknown(self):
        from agent.auth_differential import AuthorizationOutcome
        self.assertIs(_outcome_from_status(500), AuthorizationOutcome.UNKNOWN)


class TestTransportConfiguration(unittest.TestCase):
    def test_timeout_is_5s_stream_true_no_retry(self):
        calls = []
        runner.execute_validation(
            _inputs(), transport=_TransportFactory(calls=calls))
        self.assertTrue(all(c["timeout"] == 5.0 for c in calls))
        self.assertTrue(all(c["stream"] is True for c in calls))


if __name__ == "__main__":
    unittest.main()
