"""V5.4 evidence-correlation wiring tests.

The correlation engine (``agent/evidence_correlation.py``) is fully tested in
isolation, but it has exactly ONE production call site:
``WorkflowOrchestrator.generate_vulnerability_intelligence``.  These tests
prove that the call site actually feeds the engine, so a candidate whose
supporting evidence was genuinely collected becomes a ``CorrelatedFinding``
and reaches the hypotheses -- instead of the engine being handed an empty
candidate list and returning nothing, which is indistinguishable from "no
correlation exists" and silently understates the evidence.
"""

import pytest
from dataclasses import replace

from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.controlled_execution import (
    ControlledOperationCategory,
    ControlledResearchRequest,
)
from agent.evidence_correlation import EvidenceCorrelationIntelligence
from agent.vulnerability_hypothesis import VulnerabilityHypothesisIntelligence
from agent.vulnerability_intelligence import (
    VulnerabilityCandidate,
    VulnerabilityCategory,
)
from models.program import Program, Platform, ProgramStatus
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction

from agent.workflow_orchestration import WorkflowOrchestrator, WorkflowState
from agent.analyst import StubAnalyst
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.external_adapter import ExternalEvidenceAdapter
from agent.strategy_task_translation import StrategyTaskTranslator
from ingestion.transport import PROVENANCE_TOKEN_FACTORY

# A string that both the candidate claims as support and the evidence result
# actually collected.  Correlation must be earned by literal overlap; nothing
# else in the pipeline asserts this join.
SHARED_EVIDENCE = "Server: Apache/2.4.41 (Ubuntu)"


class _StubHeadAdapter(ExternalEvidenceAdapter):
    """Deterministic adapter returning evidence containing SHARED_EVIDENCE."""

    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == ControlledOperationCategory.HTTP_HEAD_CHECK.value

    def collect_evidence(self, request: ControlledResearchRequest) -> EvidenceResult:
        return EvidenceResult(
            result_id="res-correlation-%s" % request.request_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="stub",
            evidence_collected=[SHARED_EVIDENCE, "HEAD 200"],
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        )


@pytest.fixture
def program():
    return Program(
        program_id="prog-correlation",
        name="Correlation Wiring Program",
        platform=Platform.HACKERONE,
        status=ProgramStatus.ACTIVE,
        scope=Scope(
            program_id="prog-correlation",
            in_scope=[ScopeAsset(
                asset_type=AssetType.URL,
                value="https://example.com",
            )],
            restrictions=[ScopeRestriction.RATE_LIMITED],
        ),
    )


@pytest.fixture
def candidate(program):
    return VulnerabilityCandidate(
        candidate_id="cand-server-version",
        program_id=program.program_id,
        category=VulnerabilityCategory.INFORMATION_DISCLOSURE,
        title="Server version disclosure",
        description="Server banner discloses exact build.",
        supporting_evidence=[SHARED_EVIDENCE],
        confidence=0.5,
    )


def _evidence_result(program, collected):
    return EvidenceResult(
        result_id="er-1",
        controlled_request_id="req-1",
        bounded_plan_id="plan-1",
        program_id=program.program_id,
        operation_category=ControlledOperationCategory.HTTP_HEAD_CHECK,
        execution_rationale="stub",
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="stub",
        evidence_collected=list(collected),
    )


# -- 1. the engine itself is correct (establishes the reference behavior) ----

def test_engine_correlates_when_positions_are_correct(program, candidate):
    findings = EvidenceCorrelationIntelligence().correlate_evidence(
        program,
        evidence_results=[_evidence_result(program, [SHARED_EVIDENCE])],
        vulnerability_candidates=[candidate],
    )
    assert len(findings) == 1
    assert findings[0].program_id == program.program_id
    assert SHARED_EVIDENCE in findings[0].supporting_evidence


def test_engine_returns_nothing_when_candidate_list_is_omitted(program):
    """The failure mode the broken call site falls into."""
    findings = EvidenceCorrelationIntelligence().correlate_evidence(
        program,
        evidence_results=[_evidence_result(program, [SHARED_EVIDENCE])],
    )
    assert findings == []


# -- 2. the production call site ---------------------------------------------

def _analyzed_workflow(program, candidate, evidence_result):
    """Build a workflow sitting exactly where generate_vulnerability_intelligence
    expects it: ANALYZED, with analysis result, evidence result, and no
    hypotheses yet."""
    workflow = WorkflowOrchestrator(
        analyst=StubAnalyst(),
        evidence_executor=ControlledEvidenceExecutor(adapters=[]),
        strategy_translator=StrategyTaskTranslator(),
    ).create_workflow(
        program,
        generate_recommendation=True,
        run_analysis=True,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "test-correlation"),
    )
    workflow = replace(
        workflow,
        state=WorkflowState.ANALYZED,
        evidence_result=evidence_result,
    )
    return workflow


def test_generate_intelligence_feeds_the_correlation_engine(program, monkeypatch):
    """Regression: the orchestrator must hand the engine the program, the
    EvidenceResult objects, AND the generated candidates.  The original call
    passed the candidate list as ``program`` and the raw evidence strings as
    ``evidence_results``; ``vulnerability_candidates`` then fell back to its
    empty default and the engine returned nothing, so every hypothesis was
    formed with zero correlated findings regardless of the evidence."""
    import agent.evidence_correlation as ec

    captured = {}

    class _CapturingEngine:
        def correlate_evidence(self, *args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            # Return the engine's real verdict for whatever it was given, so
            # the rest of the pipeline behaves normally.
            return EvidenceCorrelationIntelligence().correlate_evidence(
                *args, **kwargs)

    # generate_vulnerability_intelligence imports the engine locally, so the
    # patch must land on the module it imports from.
    monkeypatch.setattr(ec, "EvidenceCorrelationIntelligence", _CapturingEngine)

    evidence_result = _evidence_result(program, [SHARED_EVIDENCE])
    workflow = _analyzed_workflow(program, None, evidence_result)

    orchestrator = WorkflowOrchestrator(
        analyst=StubAnalyst(),
        evidence_executor=ControlledEvidenceExecutor(adapters=[]),
        strategy_translator=StrategyTaskTranslator(),
    )
    orchestrator.generate_vulnerability_intelligence(workflow)

    assert "args" in captured, "the correlation engine was never invoked"
    # The program must be the workflow's Program, not a candidate list.
    program_arg = captured["kwargs"].get("program", captured["args"][0])
    assert isinstance(program_arg, Program), (
        "program argument was %r, expected a Program" % type(program_arg))

    # The candidates the pipeline generated must actually reach the engine.
    candidates_arg = captured["kwargs"].get("vulnerability_candidates")
    assert candidates_arg, (
        "no vulnerability_candidates reached the correlation engine; the "
        "join can never fire")
    assert all(isinstance(c, VulnerabilityCandidate) for c in candidates_arg)

    # And the evidence must arrive as EvidenceResult objects.
    evidence_arg = captured["kwargs"].get("evidence_results") or []
    assert all(isinstance(e, EvidenceResult) for e in evidence_arg), (
        "evidence reached the engine as %r, not EvidenceResult objects"
        % [type(e).__name__ for e in evidence_arg])


def test_correlation_input_types_at_call_site(program, candidate):
    """The engine must receive EvidenceResult objects, not the bare strings
    inside ``evidence_collected``.  A bare string has no ``evidence_collected``
    of its own, so the join cannot match and the call fails outright -- which
    is why the production mis-wiring was masked only by the candidate list
    being omitted at the same time."""
    engine = EvidenceCorrelationIntelligence()

    # Correct: list of EvidenceResult.
    ok = engine.correlate_evidence(
        program,
        evidence_results=[_evidence_result(program, [SHARED_EVIDENCE])],
        vulnerability_candidates=[candidate],
    )
    assert ok and ok[0].source_references

    # The old call shape: strings where EvidenceResults belong.  This raises,
    # proving the production call site could never have produced a finding
    # even if the candidate list had been supplied.
    with pytest.raises(AttributeError):
        engine.correlate_evidence(
            program,
            evidence_results=[SHARED_EVIDENCE],
            vulnerability_candidates=[candidate],
        )
