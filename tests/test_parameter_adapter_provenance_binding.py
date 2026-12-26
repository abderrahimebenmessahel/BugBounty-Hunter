"""Objective B, adapter level: the discovery path binds parameters to their
authoritative evidence result, and the creation path does not crash.

Defect 6 (pre-existing, latent): ``_create_parameter_from_prioritized``
referenced an undefined name ``prioritized_param`` while the caller passes a
``PrioritizedParameter``.  The method is reached only when the pipeline
actually yields parameters, so the NameError fired on every real discovery run
and was masked by fixtures that produced no parameters.

This test drives the real adapter end-to-end with a parameter-bearing body, so
the crash path stays covered, and asserts the provenance binding introduced by
the Objective B upgrade.
"""
import json

import pytest

from agent.approval_gate import DecisionType
from agent.controlled_execution import (
    ControlledOperationCategory,
    ControlledResearchRequest,
)
from agent.parameter_discovery_adapter import ParameterDiscoveryAdapter
from agent.parameter_artifact import ParameterDiscoveryResult
from agent.research_planning import EvidenceReference, EvidenceType

BODY = (
    "<html><head>"
    '<link rel="canonical" href="https://help.nextcloud.com/latest?page=" />'
    "</head><body>"
    '<a href="https://help.nextcloud.com/latest?page=3">next</a>'
    '<a href="https://help.nextcloud.com/latest?page=5">last</a>'
    "</body></html>"
)


def _request(request_id="req-adapter-binding"):
    return ControlledResearchRequest(
        request_id=request_id,
        bounded_plan_id="bp-adapter-binding",
        program_id="13291",
        decision=DecisionType.APPROVED,
        reviewer="test",
        decision_rationale="test",
        authorization_decision=DecisionType.APPROVED,
        authorization_rationale="test",
        title="t",
        description="d",
        category="parameter_discovery",
        priority="medium",
        rationale="r",
        evidence_references=[
            EvidenceReference(EvidenceType.SOURCE_FACT, "http_body", BODY,
                              "13291")],
        authorized_scope_summary="help.nextcloud.com",
        operation_category=ControlledOperationCategory.PARAMETER_DISCOVERY,
        execution_rationale="test",
    )


def _collect(request_id="req-adapter-binding"):
    adapter = ParameterDiscoveryAdapter()
    evidence_result, param_result = adapter.collect_evidence(_request(request_id))
    return evidence_result, param_result


def test_adapter_creates_parameters_without_nameerror():
    """Regression for Defect 6: the creation path must not raise."""
    _, param_result = _collect()
    assert isinstance(param_result, ParameterDiscoveryResult)
    assert len(param_result.discovered_parameters) > 0


def test_every_parameter_is_bound_to_its_enclosing_result():
    evidence_result, param_result = _collect()
    for param in param_result.discovered_parameters:
        assert param.source_result_id == evidence_result.result_id
        assert param.provenance_complete() is True


def test_binding_survives_standalone_serialization():
    """Parameters are serialized into evidence_collected detached from their
    result; the binding must survive that detachment."""
    evidence_result, _ = _collect()
    payload = next(s for s in evidence_result.evidence_collected
                   if s.startswith("ParameterArtifacts: "))
    artifacts = json.loads(payload[len("ParameterArtifacts: "):])
    assert artifacts
    for art in artifacts:
        assert art["source_result_id"] == evidence_result.result_id
        # the standalone artifact round-trips back into the model
        from agent.parameter_artifact import DiscoveredParameter
        restored = DiscoveredParameter.from_dict(art)
        assert restored.source_result_id == evidence_result.result_id


def test_established_page_parameter_identity_is_stable():
    """The real experiment's parameter identity must not change.

    ``page`` was established as parameter_id 4c47471bb0e9780a867e32b704028330;
    adding source_result_id to the model must not perturb deterministic IDs.
    """
    _, param_result = _collect()
    page = next(p for p in param_result.discovered_parameters
                if p.parameter_name == "page")
    assert page.parameter_id == "4c47471bb0e9780a867e32b704028330"
    assert page.location.value == "query"


def test_replay_is_deterministic():
    a_ev, a_res = _collect("req-replay-one")
    b_ev, b_res = _collect("req-replay-two")
    # identities are content-derived from the request, not from the request_id
    assert a_ev.result_id != b_ev.result_id
    assert {p.parameter_id for p in a_res.discovered_parameters} == \
           {p.parameter_id for p in b_res.discovered_parameters}


def test_no_parameter_when_no_source_evidence():
    adapter = ParameterDiscoveryAdapter()
    # a request with no usable source facts blocks rather than inventing
    request = ControlledResearchRequest(
        request_id="req-no-source", bounded_plan_id="bp", program_id="13291",
        decision=DecisionType.APPROVED, reviewer="t", decision_rationale="t",
        authorization_decision=DecisionType.APPROVED,
        authorization_rationale="t", title="t", description="d",
        category="parameter_discovery", priority="medium", rationale="r",
        evidence_references=[], authorized_scope_summary="help.nextcloud.com",
        operation_category=ControlledOperationCategory.PARAMETER_DISCOVERY,
        execution_rationale="t")
    evidence_result, param_result = adapter.collect_evidence(request)
    assert evidence_result.status.value == "blocked"
    assert param_result is None
