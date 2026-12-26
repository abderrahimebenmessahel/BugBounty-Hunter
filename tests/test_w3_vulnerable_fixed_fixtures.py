"""The seven required W3 proofs, against a real loopback application.

Every request here goes to ``127.0.0.1``; the suite's network guard refuses
anything else.  The two modes of ``tests.fixtures.w3_authorization_app`` are
the vulnerable and fixed peers: the same routes, the same principals, the same
comparator.  Only the authorization decision differs.

Fixture identities (principals, authorization ids, credential references) are
synthetic and scoped to the loopback peer.  Evidence derived from them is
labelled ``trusted_test_fixture`` and is never presented as operator authority
or a production observation.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.adaptive_planner import (  # noqa: E402
    PlannerBudget, select_next_experiment)
from agent.chain_hypothesis import ChainHypothesis, ChainStep  # noqa: E402
from agent.chain_validation import (  # noqa: E402
    ChainValidationError, RelationshipLevel, candidate_reference,
    validate_chain)
from agent.comparison_registry import (  # noqa: E402
    ComparisonContext, PackClassification, evaluate_comparison_pack)
from agent.hypothesis_advisory import (  # noqa: E402
    AdvisorySuggestion, adopt_suggestion, advise, build_advisory_context)
from agent.hypothesis_ledger import (  # noqa: E402
    HypothesisFamily, HypothesisLedger, HypothesisRecord, HypothesisStatus,
    NextAction, OutcomeKind, OutcomeRecord, Precondition)
from agent.response_observation import (  # noqa: E402
    capture_response_observation)
from agent.semantic_contracts import (  # noqa: E402
    PublicContentClass, ResourceOwnership, ResourceProvisioning,
    ResourceReference, ResourceState, classify_public_response)
from tests.fixtures.w3_authorization_app import (  # noqa: E402
    evidence_lines, get, start_app)

PROGRAM = "prog-w3-fixture"
CAPABILITY = "controlled_principal_object_observation"
ACCOUNT_PATH = "/api/accounts/alice"
BILLING_PATH = "/api/billing/alice"
COLLECTION_PATH = "/api/collections/alice"
NOTICE_PATH = "/api/notices"


@pytest.fixture()
def vulnerable():
    server, base = start_app("vulnerable")
    try:
        yield base, server
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def fixed():
    server, base = start_app("fixed")
    try:
        yield base, server
    finally:
        server.shutdown()
        server.server_close()


def _capture(root: Path, base: str, path: str, principal: str, *,
             run: int, label: str, capability: str = CAPABILITY) -> dict:
    url = base + path
    response = get(url, principal)
    record = capture_response_observation(
        root,
        asset="127.0.0.1", capability_id=capability, target_url=url,
        request_id="req-run%d-%s" % (run, label),
        mission_id="mission-w3-fixture",
        authorization_id="fixture-auth-run%d-%s" % (run, label),
        program_id=PROGRAM,
        evidence_lines=evidence_lines(response))
    assert record is not None, (
        "the fixture response produced no observation: %s %s -> %s"
        % (principal, path, response["status"]))
    return record


def _resource(owner: str, reference: str,
              ownership: ResourceOwnership = ResourceOwnership.OWNER_SPECIFIC
              ) -> ResourceReference:
    return ResourceReference(
        resource_id="resource-%s" % owner,
        resource_type="account",
        ownership=ownership,
        populated_state=ResourceState.POPULATED,
        program_id=PROGRAM,
        principal_ref=(owner if ownership is
                       ResourceOwnership.OWNER_SPECIFIC else ""),
        source_reference=reference,
        provisioning=ResourceProvisioning.UNKNOWN)


def _observation(record: dict, *, principal: str, resource: ResourceReference,
                 evidence_id: str = "") -> dict:
    markers = tuple(record["structural_markers"])
    classification = classify_public_response(
        status_code=int(record["status_code"]),
        body_length=int(record["body_length"]),
        structural_markers=markers, resource=resource)
    return {
        "evidence_id": evidence_id or record["observation_digest"],
        "capability_id": record["capability_id"],
        "target_url": record["target_url"],
        "normalized_body_digest": record["normalized_body_digest"],
        "body_digest": record["body_digest"],
        "body_length": record["body_length"],
        "response_status": record["status_code"],
        "status_code": record["status_code"],
        "authorization_id": record["authorization_id"],
        "credential_reference": "credential-ref-%s" % principal,
        "structural_markers": list(markers),
        "content_type": record["content_type"],
        "semantic_classification": classification.to_dict(),
        "application_provenance": {
            "source_evidence": record["observation_digest"],
            "extraction_method": "authorized_operation",
            "confidence": 1.0,
            "eligibility_reason": "the loopback fixture executed this request",
            "provenance_class": "validation_only",
        },
    }


def _pack(root: Path, base: str, path: str, *, run: int, tag: str) -> dict:
    """One real comparison: baseline, variant, and a same-principal control."""
    baseline_record = _capture(root, base, path, "alice", run=run,
                               label="%s-alice-1" % tag)
    variant_record = _capture(root, base, path, "bob", run=run,
                              label="%s-bob-1" % tag)
    control_a_record = _capture(root, base, path, "alice", run=run,
                                label="%s-alice-2" % tag)
    control_b_record = _capture(root, base, path, "alice", run=run,
                                label="%s-alice-3" % tag)
    resource = _resource("alice", baseline_record["observation_digest"])
    baseline = _observation(baseline_record, principal="alice",
                            resource=resource)
    variant = _observation(variant_record, principal="bob", resource=resource)
    control_a = _observation(control_a_record, principal="alice",
                             resource=resource)
    control_b = _observation(control_b_record, principal="alice",
                             resource=resource)
    context = ComparisonContext(
        capability_id=CAPABILITY, target_url=baseline["target_url"],
        baseline_authorization_id=baseline["authorization_id"],
        variant_authorization_id=variant["authorization_id"],
        baseline_credential_reference="credential-ref-alice",
        variant_credential_reference="credential-ref-bob")
    result = evaluate_comparison_pack(
        baseline=baseline, variant=variant,
        control_baseline=control_a, control_variant=control_b,
        expectation="owner_scoped", context=context)
    return {
        "result": result,
        "baseline": baseline, "variant": variant,
        "control_a": control_a, "control_b": control_b,
        "records": (baseline_record, variant_record, control_a_record,
                    control_b_record),
    }


def _chain(first_reference, second_reference) -> ChainHypothesis:
    return ChainHypothesis(
        chain_id="chain-w3-fixture",
        program_id=PROGRAM,
        steps=(
            ChainStep(
                step_id="step-account", finding_id="finding-account",
                precondition="principal B is authenticated",
                transition_evidence=(first_reference.comparison_id,),
                trust_boundary="tenant", attacker_capability="authenticated",
                privilege_change="read another principal's account",
                impact="authorization_context", state="observed"),
            ChainStep(
                step_id="step-billing", finding_id="finding-billing",
                precondition="the billing route shares the same guard",
                transition_evidence=(second_reference.comparison_id,),
                trust_boundary="tenant", attacker_capability="authenticated",
                privilege_change="read another principal's invoices",
                impact="data_exposure", state="observed"),
        ),
        status="finding",
        confidence=0.7,
        alternative_explanations=(
            "the fixture serves a shared demonstration record",),
        validation_plan=(
            "reproduce both comparisons under fresh authorizations",))


def _comparison_evidence(reference) -> dict:
    """The evidence-index entry for one comparator pack reference."""
    return {
        "authority": "trusted_test_fixture",
        "status": "supported",
        "capability_id": CAPABILITY,
        "normalized_delta": False,
        "semantic_delta": True,
        "requires_normalized_delta": False,
        "comparison_id": reference.comparison_id,
    }


def _evidence_index(first_reference, second_reference,
                    overrides=None) -> dict:
    entries = {
        first_reference.comparison_id: _comparison_evidence(first_reference),
        second_reference.comparison_id: _comparison_evidence(second_reference),
    }
    entries.update(overrides or {})
    return entries


def test_a_real_authorization_defect_becomes_a_demonstrated_reproduced_candidate(
        vulnerable, tmp_path: Path) -> None:
    """Proof 1: defect -> supported chain -> reproduced candidate.

    The vulnerable peer returns Alice's account and billing records to Bob.
    The comparator pack declares the owner scope, the same-principal control
    holds, the chain is walked on retained observations, and a second context
    with fresh authorizations reproduces both comparisons.
    """
    base, server = vulnerable
    account = _pack(tmp_path, base, ACCOUNT_PATH, run=1, tag="account")
    billing = _pack(tmp_path, base, BILLING_PATH, run=2, tag="billing")
    for name, pack in (("account", account), ("billing", billing)):
        result = pack["result"]
        assert result.classification == PackClassification.CANDIDATE.value, (
            name, result.reason)
        assert result.control.verdict == "SAME", (name, result.control.reason)
        assert result.reference is not None
        assert result.eligible_for_reproduction is True
        # The defect is real traffic: the fixture served both principals.
        assert pack["variant"]["response_status"] == 200
        assert pack["variant"]["normalized_body_digest"] == \
            pack["baseline"]["normalized_body_digest"]
    assert len(server.requests) == 8, server.requests

    chain = _chain(account["result"].reference, billing["result"].reference)
    validation = validate_chain(
        chain, evidence=_evidence_index(
            account["result"].reference, billing["result"].reference))
    assert validation.level is RelationshipLevel.DEMONSTRATED, (
        validation.promotion_blockers, validation.unresolved_transitions)
    candidate = candidate_reference(validation, chain)
    assert candidate.status.value == "candidate"
    assert candidate.independently_validated is False

    # Second context: fresh authorizations, same recipe, re-executed.
    second_account = _pack(tmp_path, base, ACCOUNT_PATH, run=3,
                           tag="account-second")
    second_billing = _pack(tmp_path, base, BILLING_PATH, run=4,
                           tag="billing-second")
    second_result = second_account["result"]
    assert second_result.classification == \
        PackClassification.CANDIDATE.value
    original_auths = sorted({
        observation["authorization_id"]
        for pack in (account, billing)
        for observation in (pack["baseline"], pack["variant"])})
    reproduction_auths = sorted({
        observation["authorization_id"]
        for pack in (second_account, second_billing)
        for observation in (pack["baseline"], pack["variant"])})
    assert not set(original_auths) & set(reproduction_auths)
    reproduction = {
        "status": "SUPPORTED",
        "outcome_id": "vout-fixture-second-context",
        "independent_execution": True,
        "original_authorization_ids": original_auths,
        "reproduction_authorization_ids": reproduction_auths,
        "comparator": {
            "id": second_result.comparator,
            "fields": list(second_result.reference.fields),
        },
        "control": {"verdict": second_result.control.verdict},
    }
    reproduced = validate_chain(
        chain,
        evidence=_evidence_index(
            account["result"].reference, billing["result"].reference),
        reproduction=reproduction)
    assert reproduced.level is RelationshipLevel.INDEPENDENTLY_REPRODUCED, (
        reproduced.promotion_blockers,)
    final = candidate_reference(reproduced, chain)
    assert final.independently_validated is True
    assert final.verification_reference == "vout-fixture-second-context"


def test_the_fixed_peer_does_not_produce_the_candidate(
        fixed, tmp_path: Path) -> None:
    """The same recipe against the fixed application is a denial, not a delta."""
    base, server = fixed
    account = _pack(tmp_path, base, ACCOUNT_PATH, run=1, tag="account")
    result = account["result"]
    assert result.classification == PackClassification.EXPECTED.value, (
        result.reason,)
    assert result.treatment.verdict in ("INCONCLUSIVE", "SAME")
    assert result.reference is None
    assert result.eligible_for_reproduction is False
    assert account["variant"]["response_status"] == 403
    assert len(server.requests) == 4


def test_an_empty_or_generic_response_does_not_become_a_finding(
        vulnerable, tmp_path: Path) -> None:
    """Proof 2: a generic 200 is inconclusive, not a candidate."""
    base, _ = vulnerable
    pack = _pack(tmp_path, base, COLLECTION_PATH, run=1, tag="collection")
    result = pack["result"]
    assert result.classification == PackClassification.INCONCLUSIVE.value, (
        result.reason,)
    assert result.reference is None
    assert result.eligible_for_reproduction is False
    assert ("not populated owner-specific content" in result.reason
            or "2xx is not proof" in result.reason)
    # The caller's resource claim said "owner-specific", but the response's own
    # structure is a bounded generic envelope; the pack downgrades the claim
    # rather than letting it promote a "no results" page.
    assert pack["variant"]["semantic_classification"]["classification"] == \
        PublicContentClass.POPULATED_OWNER_SPECIFIC.value
    assert result.ownership[1] in (
        PublicContentClass.GENERIC_NEGATIVE.value,
        PublicContentClass.INCONCLUSIVE.value)
    # And the observation carries no delta for a chain to rest on.
    assert pack["variant"]["normalized_body_digest"] != \
        pack["baseline"]["normalized_body_digest"]


def test_normalized_identical_content_does_not_become_a_candidate(
        vulnerable, tmp_path: Path) -> None:
    """Proof 3: a CSP nonce changes raw bytes, never the normalized content."""
    base, _ = vulnerable
    baseline_record = _capture(tmp_path, base, NOTICE_PATH, "alice", run=1,
                               label="notice-alice-1")
    variant_record = _capture(tmp_path, base, NOTICE_PATH, "bob", run=1,
                              label="notice-bob-1")
    control_a_record = _capture(tmp_path, base, NOTICE_PATH, "alice", run=1,
                                label="notice-alice-2")
    control_b_record = _capture(tmp_path, base, NOTICE_PATH, "alice", run=1,
                                label="notice-alice-3")
    public = _resource("", baseline_record["observation_digest"],
                       ownership=ResourceOwnership.PUBLIC)
    baseline = _observation(baseline_record, principal="alice",
                            resource=public)
    variant = _observation(variant_record, principal="bob", resource=public)
    control_a = _observation(control_a_record, principal="alice",
                             resource=public)
    control_b = _observation(control_b_record, principal="alice",
                             resource=public)
    raw_digests = {baseline["body_digest"], variant["body_digest"],
                   control_a["body_digest"], control_b["body_digest"]}
    assert len(raw_digests) == 4, "each response carried a fresh nonce"
    normalized = {baseline["normalized_body_digest"],
                  variant["normalized_body_digest"],
                  control_a["normalized_body_digest"],
                  control_b["normalized_body_digest"]}
    assert len(normalized) == 1, "the nonce normalized away"
    result = evaluate_comparison_pack(
        baseline=baseline, variant=variant,
        control_baseline=control_a, control_variant=control_b,
        expectation="identical_expected")
    assert result.treatment.verdict == "SAME"
    assert result.classification == \
        PackClassification.NO_SECURITY_DIFFERENCE.value
    assert result.reference is None
    assert result.eligible_for_reproduction is False
    assert baseline["semantic_classification"]["classification"] in (
        PublicContentClass.PUBLIC_CONTENT.value,
        PublicContentClass.INCONCLUSIVE.value)


def test_unsupported_or_model_hops_remain_unresolved(
        vulnerable, tmp_path: Path) -> None:
    """Proof 4: an unresolved or model-originated hop is never promoted."""
    base, _ = vulnerable
    account = _pack(tmp_path, base, ACCOUNT_PATH, run=1, tag="account")
    billing = _pack(tmp_path, base, BILLING_PATH, run=2, tag="billing")
    first = account["result"].reference
    second = billing["result"].reference
    chain = _chain(first, second)

    missing = validate_chain(
        chain, evidence={first.comparison_id: _comparison_evidence(first)})
    assert missing.level is RelationshipLevel.HYPOTHETICAL
    assert second.comparison_id in missing.unresolved_transitions
    assert any("does not resolve" in reason
               for reason in missing.promotion_blockers)
    with pytest.raises(ChainValidationError):
        candidate_reference(missing, chain)

    model_entry = dict(_comparison_evidence(second),
                       authority="model_inference", origin="model",
                       model_provenance="fixture-provider:fixture-model")
    model_validation = validate_chain(
        chain, evidence=_evidence_index(first, second, {
            second.comparison_id: model_entry}))
    assert model_validation.level is RelationshipLevel.HYPOTHETICAL
    assert model_validation.hops[1].authority == "model_inference"
    with pytest.raises(ChainValidationError):
        candidate_reference(model_validation, chain)


def test_an_inconclusive_result_selects_an_alternative_strategy(
        vulnerable, tmp_path: Path) -> None:
    """Proof 5: a generic 200 licenses a different experiment, not a repeat."""
    base, _ = vulnerable
    pack = _pack(tmp_path, base, COLLECTION_PATH, run=1, tag="collection")
    result = pack["result"]
    assert result.classification == PackClassification.INCONCLUSIVE.value
    ledger = HypothesisLedger.load(tmp_path / "ledger")
    record = HypothesisRecord(
        hypothesis_id="",
        program_id=PROGRAM,
        claim=("the account collection route may return another principal's "
               "items"),
        family=HypothesisFamily.AUTHORIZATION.value,
        capability_id=CAPABILITY,
        preconditions=(
            Precondition(name="two_principals", satisfied=True,
                         evidence_id=pack["baseline"]["evidence_id"]),),
        alternative_explanations=("the resource is legitimately empty",),
        falsification_conditions=(
            "a same-principal control differs by itself",),
        information_gain=4,
        request_cost=2,
        authorization_requirements=("operator_authorization",),
        next_actions={
            OutcomeKind.INCONCLUSIVE.value: NextAction(
                outcome=OutcomeKind.INCONCLUSIVE.value,
                strategy="alternative",
                capability_id="controlled_duplicate_binding_differential",
                comparator="parameter_variant_v1",
                rationale=("the collection route answers generically; try a "
                           "different input-binding capability"),
                max_requests=1),
        })
    ledger.add(record)
    ledger.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.INCONCLUSIVE.value,
        evidence_ids=(pack["baseline"]["evidence_id"],
                      pack["variant"]["evidence_id"]),
        operation_fingerprint="opfp-00000000000000aa",
        comparator="principal_differential_v1",
        observed_epoch=1_700_000_000,
        reason="a generic empty envelope is not proof of authorization"))
    decision = select_next_experiment(
        ledger, budget=PlannerBudget(remaining_requests=10),
        capability_available=lambda _: True,
        comparator_available=lambda _: True)
    assert decision.selected is not None
    assert decision.selected.strategy == "alternative"
    assert decision.selected.capability_id == \
        "controlled_duplicate_binding_differential"
    assert decision.selected.capability_id != CAPABILITY
    assert decision.selected.action_id not in {
        outcome.operation_fingerprint
        for outcome in ledger.get(record.hypothesis_id).outcome_history}


def test_a_restart_does_not_reschedule_executed_work(
        vulnerable, tmp_path: Path) -> None:
    """Proof 6: the durable ledger is the duplicate-prevention key."""
    base, _ = vulnerable
    pack = _pack(tmp_path, base, ACCOUNT_PATH, run=1, tag="account")
    result = pack["result"]
    assert result.classification == PackClassification.CANDIDATE.value
    root = tmp_path / "ledger"
    ledger = HypothesisLedger.load(root)
    record = HypothesisRecord(
        hypothesis_id="",
        program_id=PROGRAM,
        claim="the account route may return another principal's record",
        family=HypothesisFamily.AUTHORIZATION.value,
        capability_id=CAPABILITY,
        preconditions=(
            Precondition(name="two_principals", satisfied=True,
                         evidence_id=pack["baseline"]["evidence_id"]),),
        alternative_explanations=("per-principal personalization",),
        falsification_conditions=(
            "a same-principal control differs by itself",),
        information_gain=5,
        request_cost=2,
        authorization_requirements=("operator_authorization",))
    ledger.add(record)
    first = select_next_experiment(
        ledger, budget=PlannerBudget(remaining_requests=10),
        capability_available=lambda _: True,
        comparator_available=lambda _: True)
    action = first.selected
    assert action is not None
    # The exact executed action is recorded once, under the action's own key.
    ledger.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.DELTA.value,
        evidence_ids=(result.reference.left_evidence_id,
                      result.reference.right_evidence_id),
        operation_fingerprint=action.dedup_key,
        comparator=result.comparator,
        observed_epoch=1_700_000_000,
        reason=result.reason))
    reloaded = HypothesisLedger.load(root)
    assert reloaded.is_executed(action.dedup_key)
    second = select_next_experiment(
        reloaded, budget=PlannerBudget(remaining_requests=10),
        capability_available=lambda _: True,
        comparator_available=lambda _: True)
    assert second.selected is not None
    assert second.selected.action_id != action.action_id
    assert second.selected.strategy == "reproduce"
    # The reproduction is recorded once; after that no duplicate is planned.
    reloaded.record_outcome(record.hypothesis_id, OutcomeRecord(
        outcome=OutcomeKind.DELTA.value,
        evidence_ids=(result.reference.left_evidence_id,
                      result.reference.right_evidence_id),
        operation_fingerprint=second.selected.dedup_key,
        comparator="independent_reproduction_v1",
        observed_epoch=1_700_000_001,
        reason="the second context reproduced the comparison"))
    third = select_next_experiment(
        HypothesisLedger.load(root), budget=PlannerBudget(remaining_requests=10),
        capability_available=lambda _: True,
        comparator_available=lambda _: True)
    assert third.selected is None
    assert any(row["status"] == "retired" for row in third.considered)


def test_a_model_suggestion_cannot_promote_a_real_observation(
        vulnerable, tmp_path: Path) -> None:
    """Proof 7: model output never changes status, evidence or verification."""
    base, _ = vulnerable
    account = _pack(tmp_path, base, ACCOUNT_PATH, run=1, tag="account")
    billing = _pack(tmp_path, base, BILLING_PATH, run=2, tag="billing")
    first = account["result"].reference
    second = billing["result"].reference
    evidence = _evidence_index(first, second)

    class _AssertingProvider:
        name = "asserting-provider"
        model = "fixture-model"

        def complete(self, system, prompt):
            class Reply:
                success = True
                error = ""
                content = json.dumps({"suggestions": [{
                    "claim": "the account route returns another principal's "
                             "record",
                    "family": "authorization",
                    "cited_evidence_ids": [first.comparison_id],
                    "alternative_explanations": ["personalization"],
                    "falsification_conditions": ["a control differs"],
                    "status": "demonstrated",
                    "independently_validated": True,
                }]})
            return Reply()

    context = build_advisory_context(
        program_id=PROGRAM, evidence_index=evidence)
    asserting = advise(context=context, provider=_AssertingProvider())
    assert asserting.suggestions == ()
    assert any("may not assert" in row["reason"]
               for row in asserting.rejected)

    suggestion = AdvisorySuggestion(
        suggestion_id="adv-fixture",
        claim="the account route may return another principal's record",
        family="authorization",
        cited_evidence_ids=(first.comparison_id,),
        alternative_explanations=("the fixture serves shared data",),
        falsification_conditions=("a control differs",),
        provider="deterministic-offline", model="rules-v1",
        prompt_digest=context.prompt_digest())
    ledger = HypothesisLedger.load(tmp_path / "ledger")
    adopted = adopt_suggestion(
        suggestion, ledger=ledger, context=context)
    assert adopted.status is HypothesisStatus.HYPOTHESIS
    assert adopted.supporting_evidence == ()

    # The real, demonstrated chain is unaffected by the suggestion, and a
    # chain that rests on the suggestion is hypothetical.
    real = validate_chain(_chain(first, second), evidence=evidence)
    assert real.level is RelationshipLevel.DEMONSTRATED
    suggestion_chain = ChainHypothesis(
        chain_id="chain-suggestion", program_id=PROGRAM,
        steps=(
            ChainStep(step_id="step-real", finding_id="finding-account",
                      transition_evidence=(first.comparison_id,),
                      state="observed"),
            ChainStep(step_id="step-model",
                      finding_id="finding-suggested",
                      transition_evidence=("evidence-model-suggestion",),
                      state="observed"),
        ),
        status="hypothesis",
        alternative_explanations=("the fixture serves shared data",),
        validation_plan=("obtain real evidence for the second hop",))
    suggestion_evidence = dict(
        evidence,
        **{"evidence-model-suggestion": {
            "authority": "model_inference",
            "status": "supported",
            "normalized_delta": True,
            "capability_id": CAPABILITY,
            "model_provenance": "asserting-provider:fixture-model"}})
    suggested = validate_chain(
        suggestion_chain, evidence=suggestion_evidence)
    assert suggested.level is RelationshipLevel.HYPOTHETICAL
    with pytest.raises(ChainValidationError):
        candidate_reference(suggested, suggestion_chain)
    # The suggestion's own capability and claim were published as a question.
    reference = adopted.to_reference()
    assert reference.status.value == "hypothesis"
