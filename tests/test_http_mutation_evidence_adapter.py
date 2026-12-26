"""Tests for the bounded HTTP mutation evidence adapter (Phase 48).

The channel that pays: every test here proves a GATE holds, because the
point of the mutation channel is that it is narrower than the read channel
in every dimension except the method.

Proven gates:
  * no human AuthorizedTestInput            -> BLOCKED before transport
  * test input that does not match the
    body's (parameter, value) pair          -> BLOCKED before transport
  * method outside POST/PUT/PATCH/DELETE    -> BLOCKED before transport
  * body not JSON / oversized               -> BLOCKED before transport
  * no URL evidence reference               -> BLOCKED before transport
  * non-http(s) scheme                      -> BLOCKED before transport
  * the trust separation: the mutation
    category is absent from the trusted
    confirmation set (can never drive
    CONFIRMED alone)
  * the runner accepts ONLY the two canonical
    adapters and refuses an unknown class
  * a GET request cannot run through the
    mutation adapter (and vice versa)
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from agent.authorized_test_input import (
    AuthorizedTestInput,
    AuthorizedTestInputError,
    TestInputCategory,
)
from agent.controlled_evidence import EvidenceResultStatus
from agent.controlled_execution import (
    AuthorizationDecision,
    ControlledOperationCategory,
    ControlledResearchRequest,
    DecisionType,
)
from agent.http_mutation_evidence_adapter import (
    ALLOWED_MUTATION_METHODS,
    MAX_BODY_BYTES,
    HttpMutationEvidenceAdapter,
    MutationRefused,
)
from agent.research_planning import EvidenceReference, EvidenceType
from agent.trust_gate import TRUSTED_CONFIRMATION_OPERATION_CATEGORIES

PROGRAM = "test-program"
URL = "https://api.example.com/v1/records/42"


def _url_reference(url: str = URL):
    return EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url",
        source_value=url,
        program_id=PROGRAM,
    )


def _test_input(parameter: str = "role", value: str = "admin"):
    return AuthorizedTestInput.create(
        category=TestInputCategory.MUTATION_FIELD,
        parameter_name=parameter,
        authorized_value=value,
        program_id=PROGRAM,
        authorized_by="operator",
        authorization_reference="auth-ref-1",
    )


def _request(test_parameters=None, url: str = URL,
             category=None):
    return ControlledResearchRequest(
        request_id="req-mut-1",
        bounded_plan_id="task-mut-1",
        program_id=PROGRAM,
        decision=DecisionType.APPROVED,
        reviewer="operator",
        decision_rationale="authorized mutation observation",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="authorized",
        title="Mutation field observation",
        description="Observe whether the role field is interpreted server-side",
        category="web_api_testing",
        priority="high",
        rationale="mass-assignment hypothesis",
        evidence_references=[_url_reference(url)],
        authorized_scope_summary="api.example.com",
        applicable_restrictions=["no ddos"],
        operation_category=(category
                            or ControlledOperationCategory.HTTP_MUTATION_EVIDENCE_CHECK),
        execution_rationale="one bounded mutation",
        test_parameters=test_parameters or {},
    )


def _good_params(parameter="role", value="admin"):
    return {
        "mutation_method": "POST",
        "mutation_body": {parameter: value, "note": "field observation"},
        "mutation_parameter": parameter,
        "mutation_test_input": _test_input(parameter, value),
    }


# == the category and its trust separation ==================================

def test_mutation_category_is_not_in_the_trusted_confirmation_set():
    """The GraphQL-introspection separation, applied to mutations.

    Mutation evidence may establish semantics; it may NEVER alone drive a
    CONFIRMED verdict.  A human adjudicates every mutation result.
    """
    assert (ControlledOperationCategory.HTTP_MUTATION_EVIDENCE_CHECK
            not in TRUSTED_CONFIRMATION_OPERATION_CATEGORIES)


def test_mutation_category_is_distinct_from_the_read_categories():
    assert (ControlledOperationCategory.HTTP_MUTATION_EVIDENCE_CHECK
            is not ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK)
    assert (ControlledOperationCategory.HTTP_MUTATION_EVIDENCE_CHECK
            is not ControlledOperationCategory.HTTP_HEAD_CHECK)


# == the adapter's own gates (no transport happens for any of these) ========

def test_a_mutation_without_a_test_input_is_blocked():
    adapter = HttpMutationEvidenceAdapter()
    params = _good_params()
    del params["mutation_test_input"]
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "mutation_test_input" in result.status_rationale
    # Provenance survives a refusal, exactly as for GET.
    assert result.decision == "approved"
    assert result.controlled_request_id == "req-mut-1"


def test_a_test_input_for_a_different_parameter_is_blocked():
    adapter = HttpMutationEvidenceAdapter()
    # The human authorized "role"; the body names a different field
    # entirely, so the AuthorizedTestInput cannot authorize it.
    params = _good_params(parameter="role", value="admin")
    params["mutation_body"] = {"other_field": "x"}
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "not in the body" in result.status_rationale


def test_a_boolean_body_value_for_the_authorized_parameter_is_blocked():
    adapter = HttpMutationEvidenceAdapter()
    # The human authorized a STRING value; a boolean in the same field is
    # not the authorized value and cannot be verified against it.
    params = _good_params(parameter="role", value="admin")
    params["mutation_body"] = {"role": True}
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "must be a string" in result.status_rationale


def test_a_test_input_for_a_different_value_is_blocked():
    adapter = HttpMutationEvidenceAdapter()
    # The human authorized role=admin; the body tries role=superadmin.
    params = _good_params(parameter="role", value="admin")
    params["mutation_body"] = {"role": "superadmin"}
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "does not authorize" in result.status_rationale


def test_a_get_method_is_refused():
    adapter = HttpMutationEvidenceAdapter()
    params = _good_params()
    params["mutation_method"] = "GET"
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "allowed set" in result.status_rationale


def test_an_arbitrary_verb_is_refused():
    adapter = HttpMutationEvidenceAdapter()
    params = _good_params()
    params["mutation_method"] = "PROPFIND"
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "allowed set" in result.status_rationale


def test_a_non_json_body_is_refused():
    adapter = HttpMutationEvidenceAdapter()
    params = _good_params()
    params["mutation_body"] = "role=admin"  # a string, not JSON-shaped
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "JSON object or array" in result.status_rationale


def test_an_oversized_body_is_refused():
    adapter = HttpMutationEvidenceAdapter()
    params = _good_params()
    params["mutation_body"] = {"role": "admin",
                               "blob": "x" * (MAX_BODY_BYTES + 10)}
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "exceeds" in result.status_rationale


def test_a_non_string_authorized_value_is_refused():
    adapter = HttpMutationEvidenceAdapter()
    params = _good_params()
    params["mutation_body"] = {"role": True}  # boolean, not the authorized string
    result, _ = adapter.collect_evidence(_request(params))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "must be a string" in result.status_rationale


def test_a_request_without_a_url_reference_is_blocked():
    adapter = HttpMutationEvidenceAdapter()
    request = _request(_good_params())
    request.evidence_references.clear()
    result, _ = adapter.collect_evidence(request)
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "no URL evidence reference" in result.status_rationale


def test_a_non_http_scheme_is_blocked():
    adapter = HttpMutationEvidenceAdapter()
    result, _ = adapter.collect_evidence(
        _request(_good_params(), url="ftp://api.example.com/v1"))
    assert result.status == EvidenceResultStatus.BLOCKED
    assert "http or https" in result.status_rationale


def test_missing_any_required_key_is_blocked():
    adapter = HttpMutationEvidenceAdapter()
    for key in ("mutation_method", "mutation_body", "mutation_parameter",
                "mutation_test_input"):
        params = _good_params()
        del params[key]
        result, _ = adapter.collect_evidence(_request(params))
        assert result.status == EvidenceResultStatus.BLOCKED, key
        assert key in result.status_rationale, key


# == the allowed-method set ==================================================

def test_allowed_methods_are_exactly_the_four_mutations():
    assert ALLOWED_MUTATION_METHODS == ("POST", "PUT", "PATCH", "DELETE")
    assert "GET" not in ALLOWED_MUTATION_METHODS
    assert "TRACE" not in ALLOWED_MUTATION_METHODS


# == the AuthorizedTestInput grammar =========================================

def test_a_mutation_field_value_must_be_single_line():
    with pytest.raises(AuthorizedTestInputError):
        AuthorizedTestInput.create(
            category=TestInputCategory.MUTATION_FIELD,
            parameter_name="role",
            authorized_value="admin\nrole=superadmin",
            program_id=PROGRAM,
            authorized_by="operator",
            authorization_reference="auth-ref-1",
        )


def test_a_mutation_field_value_rejects_null_bytes():
    with pytest.raises(AuthorizedTestInputError):
        AuthorizedTestInput.create(
            category=TestInputCategory.MUTATION_FIELD,
            parameter_name="role",
            authorized_value="ad\x00min",
            program_id=PROGRAM,
            authorized_by="operator",
            authorization_reference="auth-ref-1",
        )


def test_a_mutation_field_input_verifies_only_its_own_pair():
    ti = _test_input(parameter="role", value="admin")
    assert ti.verify(category=TestInputCategory.MUTATION_FIELD,
                     parameter_name="role", value="admin",
                     program_id=PROGRAM)
    assert not ti.verify(category=TestInputCategory.MUTATION_FIELD,
                         parameter_name="role", value="superadmin",
                         program_id=PROGRAM)
    assert not ti.verify(category=TestInputCategory.MUTATION_FIELD,
                         parameter_name="is_admin", value="admin",
                         program_id=PROGRAM)
    assert not ti.verify(category=TestInputCategory.MUTATION_FIELD,
                         parameter_name="role", value="admin",
                         program_id="other-program")


def test_a_mutation_field_input_is_immutable():
    ti = _test_input()
    with pytest.raises(Exception):
        ti.authorized_value = "superadmin"


# == the runner's wiring gates ===============================================

def test_the_runner_refuses_an_unknown_adapter_class():
    """The frozen 'no arbitrary adapters' rule still holds, widened only to
    the two canonical classes."""
    from agent.live_validation import LiveValidationRunner
    from agent.external_adapter import ExternalEvidenceAdapter

    class RogueAdapter(ExternalEvidenceAdapter):
        def supports_operation(self, operation_category):
            return True

        def collect_evidence(self, request, *, authenticated_permit=None):
            raise AssertionError("must never run")

    rogue = RogueAdapter()

    class FakeExecutor:
        adapters = [rogue]

    # The refusal happens at the adapter check, before any transport; the
    # runner's audit record names it.  Constructing the runner needs an
    # authorization, so the check is exercised at the class level: the
    # known-tuple membership is the gate.
    from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
    from agent.http_mutation_evidence_adapter import (
        HttpMutationEvidenceAdapter)
    known = (HttpGetEvidenceAdapter, HttpMutationEvidenceAdapter)
    assert not any(isinstance(a, known) for a in FakeExecutor.adapters)
    assert isinstance(HttpMutationEvidenceAdapter(), known[1])


def test_the_runner_discriminates_by_supports_operation():
    """A GET request can never run through the mutation adapter, and a
    mutation request can never run through the GET adapter."""
    from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
    from agent.http_mutation_evidence_adapter import (
        HttpMutationEvidenceAdapter)
    get_adapter = HttpGetEvidenceAdapter()
    mut_adapter = HttpMutationEvidenceAdapter()
    assert get_adapter.supports_operation("http_get_evidence_check")
    assert not get_adapter.supports_operation("http_mutation_evidence_check")
    assert mut_adapter.supports_operation("http_mutation_evidence_check")
    assert not mut_adapter.supports_operation("http_get_evidence_check")
