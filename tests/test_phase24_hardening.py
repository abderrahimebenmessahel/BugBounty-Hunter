"""Phase 24.1 — Execution-Surface Hardening: adversarial suite (v2).

F-4: HttpHeadEvidenceAdapter adapter-level runtime scope validation.
F-5: Bugcrowd ingestion retry paths integrated with RequestBudget.
All offline. No real network.
"""

from __future__ import annotations

import json
import unittest
from unittest import mock

from scope_validator import AuthorizationResult, ScopeValidator

# ===== F-4 imports =====
from agent.http_head_adapter import HttpHeadEvidenceAdapter
from agent.controlled_execution import (
    ControlledOperationCategory,
    ControlledResearchRequest,
)
from agent.controlled_evidence import EvidenceResultStatus
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import ProvenanceClassification

HOST = "head-target.test"
EVIL = "evil.test"
ENDPOINT = f"https://{HOST}/api/status"
PROGRAM = "p24-head-program"


def _mock_provenance():
    tok = mock.Mock()
    tok.classification = ProvenanceClassification.EXECUTION_AUTHORIZED
    return tok


def _head_scope(in_scope=(HOST,), program=PROGRAM):
    sv = ScopeValidator()
    sv.load_scope_from_dict(program, {
        "program_id": program,
        "in_scope": [{"value": v, "asset_type": "domain"} for v in in_scope],
    })
    return sv


def _head_request(url, program=PROGRAM):
    ref = EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url", source_value=url,
        program_id=program)
    return ControlledResearchRequest(
        request_id="p24-head-req",
        bounded_plan_id="p24-plan",
        program_id=program,
        decision=type("D", (), {"value": "approved"})(),
        reviewer="test", decision_rationale="r",
        authorization_decision=type("A", (), {"value": "authorized"})(),
        authorization_rationale="a",
        title="t", description="d", category="c", priority="p", rationale="r",
        evidence_references=[ref],
        operation_category=ControlledOperationCategory.HTTP_HEAD_CHECK,
        provenance_token=_mock_provenance(),
    )


HOST = "head-target.test"
EVIL = "evil.test"
ENDPOINT = f"https://{HOST}/api/status"


class TestF4HeadScopeHardening(unittest.TestCase):
    """F-4: HEAD adapter rejects out-of-scope targets BEFORE network I/O;
    in-scope targets proceed normally."""

    def test_out_of_scope_direct_head_blocked_no_network(self):
        """A direct invocation with an out-of-scope URL is BLOCKED;
        requests.head is NEVER called."""
        adapter = HttpHeadEvidenceAdapter(
            scope_validator=_head_scope(in_scope=(HOST,)))
        req = _head_request(f"https://{EVIL}/api/status")
        with mock.patch("agent.http_head_adapter.requests") as m:
            m.head = mock.Mock(side_effect=AssertionError(
                "NETWORK: HEAD reached out-of-scope target"))
            result, _ = adapter.collect_evidence(req)
        self.assertEqual(result.status, EvidenceResultStatus.BLOCKED)
        self.assertIn("scope", result.status_rationale.lower())
        m.head.assert_not_called()

    def test_in_scope_head_proceeds(self):
        """A valid in-scope HEAD request proceeds to the network."""
        adapter = HttpHeadEvidenceAdapter(
            scope_validator=_head_scope(in_scope=(HOST,)))
        req = _head_request(ENDPOINT)
        with mock.patch("agent.http_head_adapter.requests") as m:
            mock_resp = mock.Mock()
            mock_resp.status_code = 200
            mock_resp.headers = {"Content-Length": "42", "Server": "test"}
            m.head.return_value = mock_resp
            result, _ = adapter.collect_evidence(req)
        self.assertEqual(result.status, EvidenceResultStatus.COMPLETED)
        m.head.assert_called_once()

    def test_no_scope_loaded_fails_closed(self):
        """Empty ScopeValidator (MISSING_SCOPE ≠ AUTHORIZED) → BLOCKED;
        requests.head NEVER called."""
        adapter = HttpHeadEvidenceAdapter(scope_validator=ScopeValidator())
        req = _head_request(ENDPOINT)
        with mock.patch("agent.http_head_adapter.requests") as m:
            m.head = mock.Mock(side_effect=AssertionError(
                "NETWORK with no scope loaded"))
            result, _ = adapter.collect_evidence(req)
        self.assertEqual(result.status, EvidenceResultStatus.BLOCKED)
        self.assertIn("scope", result.status_rationale.lower())
        m.head.assert_not_called()

    def test_source_structure_scope_before_network(self):
        """Structural: scope validation exists and precedes the network
        call in the HEAD adapter source."""
        src = open("agent/http_head_adapter.py", encoding="utf-8").read()
        self.assertIn("scope_validator.validate", src)
        self.assertIn("AuthorizationResult.AUTHORIZED", src)
        self.assertLess(src.find("scope_result"), src.find("requests.head"))


# ===== F-5 imports =====
from ingestion.transport import (
    HttpBugcrowdTransport,
    RequestBudget,
    TransportUnavailableError,
    TransientTransportFailureError,
)
from ingestion.bugcrowd_http import (
    HttpBugcrowdTransport as BugcrowdHttpClient,
)

BC_URL = "https://bugcrowd.test/programs"

# Both exception types signal the end of a retry sequence; the budget
# exhaustion error is TransportUnavailableError, while timeout-initiated
# retry-exhaustion is TransientTransportFailureError.
_RETRY_EXHAUSTED = (TransportUnavailableError, TransientTransportFailureError)


def _bc_session(fail_count=0, calls=None):
    """Mock requests.Session: fails `fail_count` times, then succeeds
    (or always fails if fail_count=-1)."""
    s = mock.Mock()
    attempt = {"n": 0}
    def get(url, **kw):
        if calls is not None:
            calls.append(url)
        attempt["n"] += 1
        if fail_count == -1 or attempt["n"] <= fail_count:
            import requests as rq
            raise rq.exceptions.ConnectionError("simulated connection error")
        r = mock.Mock()
        r.status_code = 200
        r.headers = {}
        r.json.return_value = {"data": [], "links": {}}
        return r
    s.get = get
    return s


class TestF5TransportBudget(unittest.TestCase):
    """F-5: HttpBugcrowdTransport — budget-exhausted retries are blocked."""

    def test_budget_2_always_fail_exactly_2_attempts(self):
        calls = []
        budget = RequestBudget(limit=2)
        t = HttpBugcrowdTransport(
            base_url=BC_URL, auth_token="u:t", max_retries=3,
            request_budget=budget)
        session = _bc_session(fail_count=-1, calls=calls)
        with mock.patch("requests.Session", return_value=session):
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(t.fetch_public_programs())
        self.assertEqual(len(calls), 2)  # budget=2, not max_retries+1=4
        self.assertEqual(budget.consumed, 2)

    def test_budget_1_exactly_1_attempt(self):
        calls = []
        budget = RequestBudget(limit=1)
        t = HttpBugcrowdTransport(
            base_url=BC_URL, auth_token="u:t", max_retries=3,
            request_budget=budget)
        session = _bc_session(fail_count=-1, calls=calls)
        with mock.patch("requests.Session", return_value=session):
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(t.fetch_public_programs())
        self.assertEqual(len(calls), 1)
        self.assertEqual(budget.consumed, 1)

    def test_budget_0_zero_attempts(self):
        calls = []
        budget = RequestBudget(limit=0)
        t = HttpBugcrowdTransport(
            base_url=BC_URL, auth_token="u:t", max_retries=3,
            request_budget=budget)
        session = _bc_session(fail_count=-1, calls=calls)
        with mock.patch("requests.Session", return_value=session):
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(t.fetch_public_programs())
        self.assertEqual(len(calls), 0)
        self.assertEqual(budget.consumed, 0)

    def test_budget_4_permits_3_failures_plus_success(self):
        calls = []
        budget = RequestBudget(limit=4)
        t = HttpBugcrowdTransport(
            base_url=BC_URL, auth_token="u:t", max_retries=3,
            request_budget=budget)
        session = _bc_session(fail_count=3, calls=calls)  # succeeds on 4th
        with mock.patch("requests.Session", return_value=session):
            results = list(t.fetch_public_programs())
        self.assertEqual(len(calls), 4)
        self.assertEqual(budget.consumed, 4)

    def test_budget_3_during_retry_exhaustion(self):
        """Budget=3, 3 failures then would-be-success on 4th: blocked."""
        calls = []
        budget = RequestBudget(limit=3)
        t = HttpBugcrowdTransport(
            base_url=BC_URL, auth_token="u:t", max_retries=3,
            request_budget=budget)
        session = _bc_session(fail_count=3, calls=calls)
        with mock.patch("requests.Session", return_value=session):
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(t.fetch_public_programs())
        self.assertEqual(len(calls), 3)
        self.assertEqual(budget.consumed, 3)

    def test_budget_counts_retries_not_just_initial(self):
        """Budget=3, max_retries=5: budget stops at 3 (not max_retries+1=6)."""
        calls = []
        budget = RequestBudget(limit=3)
        t = HttpBugcrowdTransport(
            base_url=BC_URL, auth_token="u:t", max_retries=5,
            request_budget=budget)
        session = _bc_session(fail_count=-1, calls=calls)
        with mock.patch("requests.Session", return_value=session):
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(t.fetch_public_programs())
        self.assertEqual(len(calls), 3)
        self.assertEqual(budget.consumed, 3)

    def test_no_budget_unchanged(self):
        """Without a budget, behavior is unchanged (backward compat)."""
        calls = []
        t = HttpBugcrowdTransport(
            base_url=BC_URL, auth_token="u:t", max_retries=1,
            request_budget=None)
        session = _bc_session(fail_count=-1, calls=calls)
        with mock.patch("requests.Session", return_value=session):
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(t.fetch_public_programs())
        self.assertEqual(len(calls), 2)  # max_retries=1 → 2 attempts


class TestF5BugcrowdHttpClientBudget(unittest.TestCase):
    """F-5: BugcrowdHttpClient (bugcrowd_http.py) — budget-exhausted retries."""

    def test_budget_2_always_fail_exactly_2_attempts(self):
        calls = []
        budget = RequestBudget(limit=2)
        c = BugcrowdHttpClient(
            base_url=BC_URL, auth_token="u:t", max_retries=3,
            request_budget=budget)
        session = _bc_session(fail_count=-1, calls=calls)
        with mock.patch("requests.Session", return_value=session), \
                mock.patch("time.sleep"):  # skip backoff
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(c.fetch_public_programs())
        self.assertEqual(len(calls), 2)
        self.assertEqual(budget.consumed, 2)

    def test_budget_4_permits_3_failures_plus_success(self):
        calls = []
        budget = RequestBudget(limit=4)
        c = BugcrowdHttpClient(
            base_url=BC_URL, auth_token="u:t", max_retries=3,
            request_budget=budget)
        session = _bc_session(fail_count=3, calls=calls)
        with mock.patch("requests.Session", return_value=session), \
                mock.patch("time.sleep"):
            results = list(c.fetch_public_programs())
        self.assertEqual(len(calls), 4)
        self.assertEqual(budget.consumed, 4)

    def test_no_budget_unchanged(self):
        calls = []
        c = BugcrowdHttpClient(
            base_url=BC_URL, auth_token="u:t", max_retries=1,
            request_budget=None)
        session = _bc_session(fail_count=-1, calls=calls)
        with mock.patch("requests.Session", return_value=session), \
                mock.patch("time.sleep"):
            with self.assertRaises(_RETRY_EXHAUSTED):
                list(c.fetch_public_programs())
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
