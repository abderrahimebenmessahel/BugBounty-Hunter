"""Offline regression tests for Phase 63D post-transport interpretation."""

from dataclasses import replace
from pathlib import Path

import pytest

from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import ControlledOperationCategory
from agent.post_transport_response_interpretation import (
    STRUCTURED_API_ERROR,
    PostTransportResponseInterpretation,
    interpret_evidence_result,
)
from agent.workflow_orchestration import ResearchWorkflow, WorkflowState
from ingestion.transport import PROVENANCE_TOKEN_FACTORY


AIRBNB_BODY = '{"error_code":404,"error_type":"route_not_found","error_message":"Route not found"}'


def _token():
    return PROVENANCE_TOKEN_FACTORY.create("HttpBugcrowdTransport", "post-transport-test")


def _result(status=404, body=AIRBNB_BODY, content_type="application/json;charset=utf-8",
            original="waf_challenge", *, declared_bytes=None, extra_lines=()):
    if declared_bytes is None:
        declared_bytes = len(body.encode("utf-8"))
    lines = [
        f"GET https://api.example.test/ -> {status}",
        f"Content-Length: {declared_bytes} bytes",
        f"Response classification: {original} (Phase 31 original)",
        f"Content-Type: {content_type}",
    ]
    lines.extend(extra_lines)
    if body is not None:
        lines.append(f"Body preview ({len(body)} chars): {body}")
    return EvidenceResult(
        result_id="res-post-transport", controlled_request_id="req-post-transport",
        bounded_plan_id="plan-post-transport", program_id="post-transport-program",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="offline fixture", status=EvidenceResultStatus.BLOCKED,
        evidence_collected=lines, provenance_token=_token(),
    )


def test_complete_json_404_and_exact_airbnb_fixture_are_structured_api_errors():
    # This is a synthetic, provenance-bound fixture, not a claim about the
    # incomplete historical Airbnb workflow record.
    interpretation = interpret_evidence_result(_result())
    assert interpretation.interpreted_classification == STRUCTURED_API_ERROR
    assert interpretation.original_classification == "waf_challenge"
    assert interpretation.approval_required is True
    assert interpretation.test_authorized is False
    assert interpretation.execution_permitted is False


def test_dto_detaches_mutable_constructor_collections_and_rejects_mutation():
    result = _result()
    baseline = interpret_evidence_result(result)
    reasons = list(baseline.deterministic_reasons)
    provenance = list(baseline.provenance_reference)
    detached = replace(baseline, deterministic_reasons=reasons,
                       provenance_reference=provenance)
    reasons.append("caller_mutation")
    provenance[0] = ("transport_type", "caller_mutation")
    assert detached.deterministic_reasons == baseline.deterministic_reasons
    assert detached.provenance_reference == baseline.provenance_reference
    with pytest.raises(AttributeError):
        detached.deterministic_reasons.append("forbidden")
    with pytest.raises(TypeError):
        detached.provenance_reference[0] = ("transport_type", "forbidden")


def test_complete_json_500_structured_error_is_recognized():
    body = '{"error_code":500,"error_message":"Internal error"}'
    assert interpret_evidence_result(_result(status=500, body=body)).interpreted_classification == STRUCTURED_API_ERROR


@pytest.mark.parametrize("body,declared_bytes", [
    (AIRBNB_BODY, len(AIRBNB_BODY.encode()) + 1),
    ('{"error_code":404,', len(b'{"error_code":404,')),
])
def test_incomplete_or_malformed_json_preserves_original_classification(body, declared_bytes):
    interpretation = interpret_evidence_result(_result(body=body, declared_bytes=declared_bytes))
    assert interpretation.interpreted_classification == "waf_challenge"


def test_json_without_deterministic_error_structure_is_transport_error():
    body = '{"message":"ordinary JSON"}'
    assert interpret_evidence_result(_result(body=body)).interpreted_classification == "transport_error"


def test_explicit_challenge_marker_wins_over_structured_json():
    interpretation = interpret_evidence_result(_result(extra_lines=("Server: checking your browser",)))
    assert interpretation.interpreted_classification == "waf_challenge"


def test_generic_infrastructure_marker_alone_does_not_prove_waf():
    interpretation = interpret_evidence_result(_result(extra_lines=("Server: AkamaiGHost",)))
    assert interpretation.interpreted_classification == STRUCTURED_API_ERROR


def test_rate_limit_redirect_and_success_precedence():
    rate = interpret_evidence_result(_result(status=429, original="rate_limited"))
    redirect = interpret_evidence_result(_result(status=302, original="redirect"))
    success = interpret_evidence_result(_result(status=200, original="success", body='{"ok":true}'))
    assert rate.interpreted_classification == "rate_limited"
    assert redirect.interpreted_classification == "redirect"
    assert success.interpreted_classification == "success"


@pytest.mark.parametrize("change", [
    lambda item: replace(item, program_id="other-program"),
    lambda item: replace(item, controlled_request_id="other-request"),
    lambda item: replace(item, bounded_plan_id="other-plan"),
    lambda item: replace(item, provenance_reference=(
        ("transport_type", "HttpBugcrowdTransport"), ("classification", "execution_authorized"),
        ("timestamp", "other-time"), ("request_id", "other-request"))),
    lambda item: replace(item, evidence_lines_digest="0" * 64),
])
def test_workflow_rejects_all_post_transport_binding_mismatches(change):
    result = _result()
    interpretation = interpret_evidence_result(result)
    with pytest.raises(ValueError, match="post-transport interpretation provenance mismatch"):
        ResearchWorkflow(workflow_id="workflow-binding", program_id=result.program_id,
                         state=WorkflowState.EVIDENCE_COLLECTED, evidence_result=result,
                         post_transport_interpretations=[change(interpretation)])


def test_workflow_serialization_reload_preserves_provenance_bound_record(tmp_path):
    result = _result()
    interpretation = interpret_evidence_result(result)
    workflow = ResearchWorkflow(workflow_id="workflow-roundtrip", program_id=result.program_id,
                                state=WorkflowState.EVIDENCE_COLLECTED, evidence_result=result,
                                post_transport_interpretations=[interpretation])
    path = Path(tmp_path, "workflow.json")
    path.write_text(workflow.to_json(), encoding="utf-8")
    restored = ResearchWorkflow.from_json(path.read_text(encoding="utf-8"))
    assert restored.post_transport_interpretations == (interpretation,)
    assert not restored.security_test_cases
    assert restored.evidence_result == result
    with pytest.raises(AttributeError):
        restored.post_transport_interpretations.append(interpretation)
    with pytest.raises(TypeError):
        restored.post_transport_interpretations[0] = interpretation


def test_workflow_detaches_collection_supports_multiple_records_and_revalidates_replace():
    result = _result()
    first = interpret_evidence_result(result)
    second = replace(first, deterministic_reasons=("independent_audit_reason",))
    supplied = [first, second]
    workflow = ResearchWorkflow(workflow_id="workflow-multiple", program_id=result.program_id,
                                state=WorkflowState.EVIDENCE_COLLECTED, evidence_result=result,
                                post_transport_interpretations=supplied)
    supplied.clear()
    assert workflow.post_transport_interpretations == (first, second)
    with pytest.raises(ValueError, match="post-transport interpretation provenance mismatch"):
        replace(workflow, post_transport_interpretations=(
            replace(first, controlled_request_id="foreign-request"),))
