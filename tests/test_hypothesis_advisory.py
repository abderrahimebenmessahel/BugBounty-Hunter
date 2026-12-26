"""Bounded model assistance: provenance, refusal, and no self-promotion."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.adaptive_planner import PlannerBudget, select_next_experiment  # noqa: E402
from agent.chain_hypothesis import ChainHypothesis, ChainStep  # noqa: E402
from agent.chain_validation import (  # noqa: E402
    ChainValidationError, RelationshipLevel, candidate_reference,
    validate_chain)
from agent.hypothesis_advisory import (  # noqa: E402
    AdvisoryError, AdvisorySuggestion, DeterministicAdvisoryProvider,
    adopt_suggestion, advise, build_advisory_context)
from agent.hypothesis_ledger import (  # noqa: E402
    HypothesisLedger, HypothesisStatus)

CAP = "controlled_principal_object_observation"


class _Reply:
    def __init__(self, success=True, content="", error=""):
        self.success = success
        self.content = content
        self.error = error


class _StaticProvider:
    name = "fixture-provider"
    model = "fixture-model"

    def __init__(self, content):
        self._content = content

    def complete(self, system, prompt):
        return _Reply(True, self._content)


class _FailingProvider:
    name = "failing-provider"
    model = "fixture-model"

    def complete(self, system, prompt):
        raise RuntimeError("no model endpoint configured")


def _index() -> dict:
    return {
        "evidence-a": {
            "authority": "retained_observation",
            "status": "supported",
            "capability_id": CAP,
            "normalized_delta": True,
        },
        "evidence-b": {
            "authority": "retained_observation",
            "status": "supported",
            "capability_id": CAP,
            "normalized_delta": False,
        },
        "evidence-model": {
            "authority": "model_inference",
            "status": "supported",
            "capability_id": CAP,
            "normalized_delta": True,
        },
    }


def _context(**overrides):
    values = dict(program_id="prog-w3", evidence_index=_index())
    values.update(overrides)
    return build_advisory_context(**values)


def _suggestion(**overrides) -> AdvisorySuggestion:
    values = dict(
        suggestion_id="adv-fixture",
        claim="the account route may return another principal's record",
        family="authorization",
        cited_evidence_ids=("evidence-a",),
        alternative_explanations=("per-principal personalization",),
        falsification_conditions=(
            "a same-principal negative control differs by itself",),
        provider="fixture-provider",
        model="fixture-model",
        prompt_digest="prompt-fixture",
    )
    values.update(overrides)
    return AdvisorySuggestion(**values)


def test_the_context_is_bounded_and_excludes_model_inference() -> None:
    context = _context()
    assert "evidence-model" not in context.evidence_ids()
    assert "evidence-a" in context.evidence_ids()
    assert context.prompt_digest().startswith("prompt-")
    payload = context.payload()
    assert "body" not in json.dumps(payload)
    big = {
        "evidence-%03d" % index: {
            "authority": "retained_observation", "status": "supported",
            "capability_id": CAP, "normalized_delta": True}
        for index in range(40)}
    with pytest.raises(AdvisoryError, match="over the 512-byte bound"):
        build_advisory_context(
            program_id="prog-w3", evidence_index=big, max_items=40,
            max_bytes=512)
    capped = build_advisory_context(
        program_id="prog-w3", evidence_index=big, max_items=4)
    assert len(capped.evidence) == 4
    assert capped.omitted_evidence == 36


def test_the_default_provider_is_deterministic_and_offline() -> None:
    batch = advise(context=_context(), provider=DeterministicAdvisoryProvider())
    assert batch.provider == "deterministic-offline"
    assert len(batch.suggestions) == 1
    suggestion = batch.suggestions[0]
    assert suggestion.authority == "model_advisory"
    assert suggestion.cited_evidence_ids == ("evidence-a",)
    assert suggestion.prompt_digest == _context().prompt_digest()
    assert batch.rejected == ()


def test_a_suggestion_that_asserts_a_status_is_refused() -> None:
    payload = json.dumps({"suggestions": [{
        "claim": "the route may leak another principal's record",
        "family": "authorization",
        "cited_evidence_ids": ["evidence-a"],
        "alternative_explanations": ["personalization"],
        "falsification_conditions": ["a control differs"],
        "status": "confirmed",
    }]})
    batch = advise(context=_context(), provider=_StaticProvider(payload))
    assert batch.suggestions == ()
    assert "may not assert status" in batch.rejected[0]["reason"]


def test_a_suggestion_that_promotes_itself_is_refused() -> None:
    payload = json.dumps({"suggestions": [{
        "claim": "confirmed: the route leaks another principal's record",
        "family": "authorization",
        "cited_evidence_ids": ["evidence-a"],
        "alternative_explanations": ["personalization"],
        "falsification_conditions": ["a control differs"],
    }]})
    batch = advise(context=_context(), provider=_StaticProvider(payload))
    assert batch.suggestions == ()
    assert "promote" in batch.rejected[0]["reason"]


def test_a_suggestion_citing_unbounded_evidence_is_refused() -> None:
    payload = json.dumps({"suggestions": [{
        "claim": "the route may leak another principal's record",
        "family": "authorization",
        "cited_evidence_ids": ["evidence-not-in-context"],
        "alternative_explanations": ["personalization"],
        "falsification_conditions": ["a control differs"],
    }]})
    batch = advise(context=_context(), provider=_StaticProvider(payload))
    assert batch.suggestions == ()
    assert "outside the bounded context" in batch.rejected[0]["reason"]


def test_a_provider_failure_is_reported_not_hidden() -> None:
    batch = advise(context=_context(), provider=_FailingProvider())
    assert batch.suggestions == ()
    assert "provider failed" in batch.rejected[0]["reason"]


def test_a_non_json_reply_is_rejected() -> None:
    batch = advise(context=_context(), provider=_StaticProvider("not json"))
    assert batch.suggestions == ()
    assert "not valid JSON" in batch.rejected[0]["reason"]


def test_adoption_creates_a_hypothesis_with_no_evidence(
        tmp_path: Path) -> None:
    ledger = HypothesisLedger.load(tmp_path)
    context = _context()
    record = adopt_suggestion(_suggestion(), ledger=ledger, context=context)
    assert record.status is HypothesisStatus.HYPOTHESIS
    assert record.supporting_evidence == ()
    assert record.outcome_history == ()
    assert record.claim.startswith("the account route")
    assert (tmp_path / HypothesisLedger.FILE_NAME).exists()
    # The suggestion carries no authority: even with a permissive capability
    # catalogue the planner refuses to schedule it, because its
    # operator-authorization precondition is unknown.
    decision = select_next_experiment(
        ledger, budget=PlannerBudget(remaining_requests=10),
        capability_available=lambda _: True,
        comparator_available=lambda _: True)
    assert decision.selected is None
    assert decision.considered[0]["status"] == "blocked"
    assert "operator_authorization" in decision.considered[0]["reason"]


def test_a_suggestion_cannot_become_chain_evidence() -> None:
    chain = ChainHypothesis(
        chain_id="chain-model-test", program_id="prog-w3",
        steps=(
            ChainStep(step_id="step-1", finding_id="finding-a",
                      transition_evidence=("evidence-a",), state="observed"),
            ChainStep(step_id="step-2", finding_id="finding-b",
                      transition_evidence=("evidence-model",),
                      state="observed"),
        ),
        status="hypothesis",
        alternative_explanations=("personalization",),
        validation_plan=("reproduce under fresh authorizations",))
    validation = validate_chain(chain, evidence=_index())
    assert validation.level is RelationshipLevel.HYPOTHETICAL
    assert validation.hops[1].authority == "model_inference"
    assert any("model_inference" in reason
               for reason in validation.promotion_blockers)
    with pytest.raises(ChainValidationError, match="demonstrated"):
        candidate_reference(validation, chain)


def test_a_suggestion_with_a_secret_shape_is_refused() -> None:
    with pytest.raises(AdvisoryError, match="credential"):
        _suggestion(claim="the route leaked password=hunter2 to the other user")
