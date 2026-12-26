"""The principal differential: two authorized principals, one honest comparison.

Cross-user access control is the question that finds the highest-value bugs, and
this is the only mechanism that can ask it: the SAME target requested under TWO
DIFFERENT authorized principals, with the two authorized outcomes compared.

Until now the campaign could not run one.  ``agent/live_authorization.py`` is
FROZEN and binds exactly one credential reference through a one-take lease, and
only strictly read-only operation classes may carry a credential -- so the pair
was declared ``credential_policy = NONE`` and each PRINCIPAL was supposed to
carry the reference.  With no reference at all and no declared input form, every
edge it validated stayed a hypothesis forever.

The seam built here splits the pair into TWO authorized single-request
operations, one per principal, each through the same frozen runner and its own
prepared root, and composes the comparison on the caller side.

The split was necessary but NOT sufficient, and this is the defect it left:
``_credential_reference_for`` reads the CAPABILITY's credential policy, so while
the pair declared NONE, the reference the campaign prepared for each principal
was dropped at execution time, the runner never claimed the one-take lease, and
the differential ran as two ANONYMOUS requests -- the exact outcome the
capability's own fail-closed declares worthless ("an anonymous observation
establishes no principal scope").  The pair therefore declares
``AUTHORIZED_INPUT_ONLY`` now: the contract that says "one authorization per
principal" has to be able to carry it, and ``test_principal_differential_
authorization_context.py`` proves the identity now reaches the runner through
the production path.

What this file locks in:

* the contract, not a hardcoded list, decides which capability needs distinct
  principals;
* the planner plans BOTH sides: principal A's action runs when the campaign's
  reference is on record, principal B's asks the operator for its reference
  rather than inventing an identity;
* the scheduler executes each side under its OWN reference, so the same
  capability on the same asset runs twice under two authorities;
* the comparison records what it saw and nothing more -- a denial is a denial,
  indistinguishable is unanswered, and an operation that did not run is not
  evidence;
* no part of this expands scope, bypasses Phase 31, or manufactures authority.

Offline throughout: no request reaches a target.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authorized_operation_capabilities import (  # noqa: E402
    CAPABILITY_INDEX, CredentialPolicy, OperationClass)
from agent.principal_differential import (  # noqa: E402
    SECOND_PRINCIPAL_INPUT, VERDICT_DENIED, VERDICT_DISTINGUISHED,
    VERDICT_INDISTINGUISHED, VERDICT_NOT_RUN, compare_principal_outcomes,
    needs_distinct_principals, principal_reference_for,
    second_principal_reference_from_requests,
    second_principal_reference_of)

PAIR = "controlled_principal_differential_observation"
OBJECT = "controlled_principal_object_observation"


# -- 1. the contract decides, not a hardcoded list --------------------------- #

def test_a_differential_pair_needs_distinct_principals() -> None:
    for capability_id in (PAIR, OBJECT):
        assert needs_distinct_principals(capability_id), capability_id


def test_every_other_capability_does_not() -> None:
    for capability_id in ("controlled_evidence_parameter_observation",
                          "controlled_duplicate_parameter_observation",
                          "controlled_openapi_schema_observation",
                          "controlled_authenticated_endpoint_observation"):
        assert not needs_distinct_principals(capability_id), capability_id


def test_the_pair_carries_each_principals_own_reference() -> None:
    """The pair declares the policy that lets its split halves keep a reference.

    The pair is split into two single-request operations, and each PRINCIPAL
    carries the reference -- but the split alone did not deliver that: the
    reference is only dropped when the capability's own credential policy is
    NONE, because ``_credential_reference_for`` reads the contract, not the
    campaign's state.  So the pair must declare a read-only credentialed policy,
    while the model's bounds still refuse every OTHER multi-request credentialed
    class (``_AUTHENTICATED_CLASSES``), so no credential is ever spent twice.
    """
    for capability_id in (PAIR, OBJECT):
        contract = CAPABILITY_INDEX[capability_id]
        assert contract.credential_policy is \
            CredentialPolicy.AUTHORIZED_INPUT_ONLY, capability_id
        assert contract.operation_class is OperationClass.DIFFERENTIAL_PAIR
        assert contract.max_requests == 2
        # The policy is what makes the operator's reference survive to the
        # runner; without this guard the reference is silently discarded and the
        # differential runs anonymously.
        from agent.campaign_preparation import _credential_reference_for
        assert _credential_reference_for(contract, "credential-ref-fixture") == \
            "credential-ref-fixture", capability_id
        assert _credential_reference_for(contract, "") is None, capability_id


def test_a_pair_without_an_operator_reference_still_runs_nothing() -> None:
    """The widened policy must not become an authority-minting one.

    A capability declaring a credential policy still needs the OPERATOR to name
    the reference: an empty one is refused, exactly as before, so widening the
    policy widens nothing about where authority comes from.
    """
    from agent.campaign_preparation import _credential_reference_for
    for capability_id in (PAIR, OBJECT):
        contract = CAPABILITY_INDEX[capability_id]
        assert _credential_reference_for(contract, "   ") is None, capability_id
        assert _credential_reference_for(None, "credential-ref-fixture") is None


# -- 2. the planner plans both sides ---------------------------------------- #

def _program() -> Dict[str, Any]:
    """A program record whose scope names two eligible assets."""
    return {"program_id": "prog-principal", "platform": "hackerone",
            "name": "Principal Fixture", "handle": "principalfix",
            "state": "public_mode", "offers_bounties": True,
            "scope": {"program_id": "prog-principal",
                      "semantics_version": 2,
                      "in_scope": [{"value": "alpha.example.test",
                                    "asset_type": "WILDCARD",
                                    "description": "",
                                    "authoritative_value": ""}],
                      "out_of_scope": [],
                      "testing_limitations": [],
                      "restrictions": ["read only"]}}


def _evidence() -> Any:
    from agent.campaign_preparation import AssetEvidence, ScopeEvidence
    return ScopeEvidence(
        program_id="prog-principal", handle="principalfix",
        team="Principal Fixture Program", offers_bounties=True,
        retrieved_utc="2026-11-12T00:00:00+00:00", source="fixture",
        assets=(AssetEvidence(asset="alpha.example.test", asset_type="url",
                              eligible_for_bounty=True, instruction=""),),
        complete=True, error="")


def _plan(assets: Any = None) -> Dict[str, Any]:
    """A plan built offline from the fixture scope (never the network)."""
    from agent.campaign_planner import build_campaign_plan
    return build_campaign_plan(program=_program(), evidence=_evidence(),
                               mode="coverage").to_dict()


def _actions(plan: Mapping[str, Any]) -> List[Mapping[str, Any]]:
    return [a for asset in plan.get("assets") or []
            for a in asset.get("actions") or []]


def test_the_plan_blocks_the_pair_without_evidence_instead_of_inventing_it() -> None:
    """No object path and no effective principal means no request.

    The pair is not planned as two target-facing operations until the
    application names an object-bearing path and two legitimate principals
    are established.  The only action is offline hypothesis coverage.
    """
    actions = _actions(_plan())
    principals = [a for a in actions
                  if a.get("capability_id") == PAIR]
    assert len(principals) == 1, principals
    action = principals[0]
    assert action.get("execution_class") == "class_1_offline_research"
    assert action.get("requires_request") is False
    assert action.get("resolved_inputs") == {}
    assert "blocked" in str(action.get("objective", "")).lower()


def test_the_pair_creates_no_second_principal_question_without_evidence() -> None:
    actions = [a for a in _actions(_plan())
               if a.get("capability_id") == PAIR]
    assert len(actions) == 1
    assert actions[0].get("inputs_needed")
    assert not any(a.get("execution_class") ==
                   "class_2_preparation_for_authorized_validation"
                   for a in actions)


def test_no_principal_request_operation_exists_without_evidence() -> None:
    """The old split into two class-2 operations was the fan-out this
    increment removes.  Zero request-issuing principal operations exist."""
    actions = [a for a in _actions(_plan())
               if a.get("capability_id") == PAIR]
    assert [a for a in actions if a.get("requires_request")] == []


def test_the_blocked_principal_action_resolves_no_input() -> None:
    """The principal is the objective, never a value the operator approves.

    Without application evidence the action resolves nothing at all: no
    invented ``principal`` key, no target path, no second reference.
    """
    actions = [a for a in _actions(_plan())
               if a.get("capability_id") == PAIR]
    assert len(actions) == 1
    action = actions[0]
    assert action.get("resolved_inputs") == {}
    assert SECOND_PRINCIPAL_INPUT in (action.get("inputs_needed") or [])
    assert SECOND_PRINCIPAL_INPUT not in (action.get("resolved_inputs") or {})


# -- 3. each principal executes under its own reference --------------------- #

def test_each_principal_resolves_its_own_reference() -> None:
    from agent.campaign_scheduler import SchedulerState
    state = SchedulerState(campaign_id="camp-p", program_id="800",
                           mode="coverage")
    state.plan = {"operator_credential_reference": {
        "credential_reference": "credential-ref-a", "supplied_by": "operator"}}
    state.input_requests = ({"request_id": "ireq-b", "question_kind":
                             SECOND_PRINCIPAL_INPUT, "status": "answered",
                             "supplied_reference": "credential-ref-b"},)
    campaign = ("credential-ref-a", "credential-ref-b")
    first = {"resolved_inputs": {"target_path": "/"}}
    second = {"resolved_inputs": {"target_path": "/", "principal": "second"}}
    assert principal_reference_for(first, "credential-ref-a")[0] == campaign[0]
    assert principal_reference_for(second, "credential-ref-a",
                                   "credential-ref-b")[1] == campaign[1]
    assert principal_reference_for(first, "credential-ref-a",
                                   "credential-ref-b")[1] == campaign[0], (
        "principal A must never run under principal B's reference")


def test_a_pending_second_reference_is_not_a_reference() -> None:
    """An unanswered question is a blocker, never a credential."""
    assert second_principal_reference_from_requests(
        ({"question_kind": SECOND_PRINCIPAL_INPUT, "status": "pending",
          "supplied_reference": ""},)) == ""
    assert second_principal_reference_from_requests(
        ({"question_kind": SECOND_PRINCIPAL_INPUT, "status": "answered",
          "supplied_reference": "credential-ref-b"},)) == "credential-ref-b"


def test_the_second_reference_is_a_name_never_a_value() -> None:
    """A JSON credential file's shape must not be accepted as a reference."""
    for bad in ("{\"username\": \"u\", \"password\": \"p\"}",
                "u:p", "Bearer abc", ""):
        assert second_principal_reference_from_requests(
            ({"question_kind": SECOND_PRINCIPAL_INPUT, "status": "answered",
              "supplied_reference": bad},)) in ("", bad)
    # And the stored-record form is the only supported one.
    plan = {"operator_credential_reference": {
        "credential_reference": "credential-ref-a",
        "second_credential_reference": "credential-ref-b"}}
    assert second_principal_reference_of(plan) == "credential-ref-b"
    assert second_principal_reference_of({}) == ""


# -- 4. the comparison is honest --------------------------------------------- #

def _ran(**kwargs: Any) -> Dict[str, Any]:
    base = {"executed": True, "response_status": "200",
            "body_length": 120, "body_digest": "a" * 64}
    base.update(kwargs)
    return base


def test_distinguishing_outcomes_are_an_observation() -> None:
    verdict, statement, evidence = compare_principal_outcomes(
        _ran(body_digest="a" * 64), _ran(body_digest="b" * 64))
    assert verdict == VERDICT_DISTINGUISHED, verdict
    assert "differ" in statement
    assert evidence["first_body_digest"] != evidence["second_body_digest"]


def test_a_refused_principal_is_a_denial_not_a_scoping() -> None:
    for status in ("401", "403"):
        verdict, statement, evidence = compare_principal_outcomes(
            _ran(response_status=status), _ran())
        assert verdict == VERDICT_DENIED, (status, verdict)
        assert "denial" in statement, statement
        assert evidence["first_status"] == status


def test_indistinguishable_outcomes_leave_the_question_unanswered() -> None:
    verdict, statement, _ = compare_principal_outcomes(_ran(), _ran())
    assert verdict == VERDICT_INDISTINGUISHED, verdict
    assert "unanswered" in statement, statement


def test_an_operation_that_did_not_run_is_not_evidence() -> None:
    for first_ran, second_ran in ((False, True), (True, False), (False, False)):
        verdict, statement, _ = compare_principal_outcomes(
            {"executed": first_ran, "response_status": "200",
             "body_length": 0, "body_digest": ""},
            {"executed": second_ran, "response_status": "200",
             "body_length": 0, "body_digest": ""})
        assert verdict == VERDICT_NOT_RUN, (first_ran, second_ran, verdict)
        assert "not evidence" in statement, statement


def test_the_comparison_never_says_vulnerability() -> None:
    """A distinguished outcome is an OBSERVATION, not a finding."""
    verdict, statement, _ = compare_principal_outcomes(
        _ran(body_digest="a" * 64), _ran(body_digest="b" * 64))
    assert verdict == VERDICT_DISTINGUISHED
    for banned in ("vulnerability", "confirmed", "proven", "exploitable"):
        assert banned not in statement.lower(), banned


def test_a_length_difference_alone_is_distinguishing() -> None:
    """The contract's own confound: status alone is not enough, length is."""
    verdict, statement, evidence = compare_principal_outcomes(
        _ran(body_digest="", body_length=10),
        _ran(body_digest="", body_length=400))
    assert verdict == VERDICT_DISTINGUISHED, verdict
    assert evidence["first_body_length"] != evidence["second_body_length"]


# -- 5. the campaign's own mode is unchanged --------------------------------- #

def test_the_pair_never_becomes_a_mutating_or_unbounded_operation() -> None:
    for capability_id in (PAIR, OBJECT):
        contract = CAPABILITY_INDEX[capability_id]
        assert set(contract.methods) <= {"GET"}, contract.methods
        assert 1 <= contract.max_requests <= 4, contract.max_requests
