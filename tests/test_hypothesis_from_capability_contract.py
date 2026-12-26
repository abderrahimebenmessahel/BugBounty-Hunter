"""A hypothesis is its capability's contract, not one hardcoded mechanism.

``run_hypothesis`` used to emit ONE mechanism for every capability: "the server
binds one occurrence of the duplicated key in a way that establishes %s".  That
described a duplicate-parameter test for capabilities that establish a
workflow state, an authorization context, or an endpoint's authorization shape.
The live campaign's 188 offline hypotheses therefore all named the same
mechanism, carried no preconditions and no rejection conditions, and settled
nothing -- a test the campaign cannot run, dressed as one it can.

What this file locks in:

* the mechanism is the capability's OWN operation class, so a state sequence
  hypothesizes a state test and a differential pair hypothesizes a two-principal
  test;
* the preconditions are the capability's approval requirements, so the
  hypothesis states exactly what the operator must approve;
* the rejection conditions are the capability's fail-closed conditions, so the
  hypothesis states exactly what would refute it;
* a capability whose class names no mechanism says so, rather than silently
  inheriting another capability's test;
* nothing is invented: every field traces to a contract term.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Mapping

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authorized_operation_capabilities import CAPABILITY_INDEX  # noqa
from agent.research_roles import ResearchRole, run_hypothesis, run_role  # noqa

TARGET = "https://alpha.example.test/"


def _context(capability_id: str) -> Dict[str, Any]:
    capability = CAPABILITY_INDEX[capability_id]
    context: Dict[str, Any] = {
        "capability_id": capability_id,
        "establishes": list(capability.establishes),
    }
    context.update(capability.to_dict())
    return context


def _hypothesis(capability_id: str) -> Mapping[str, Any]:
    output = run_role(ResearchRole.HYPOTHESIS.value, {
        "task_id": "task-hypothesis-%s" % capability_id,
        "capability": _context(capability_id),
        "target_url": TARGET,
    }, None)
    return output.hypotheses[0]


# -- 1. the mechanism is the capability's own, not one shared template ---------

def test_a_state_sequence_hypothesizes_a_state_test() -> None:
    hypothesis = _hypothesis("controlled_workflow_state_observation")
    assert "workflow position" in hypothesis["mechanism"], (
        "a state-sequence capability was given another capability's "
        "mechanism: %r" % hypothesis["mechanism"])
    assert "state" in hypothesis["mechanism"].lower()


def test_a_differential_pair_hypothesizes_a_two_principal_test() -> None:
    for capability_id in ("controlled_principal_differential_observation",
                          "controlled_principal_object_observation"):
        hypothesis = _hypothesis(capability_id)
        assert "distinct authorized principals" in hypothesis["mechanism"], (
            "%s was not given a two-principal mechanism: %r"
            % (capability_id, hypothesis["mechanism"]))


def test_an_authenticated_observation_hypothesizes_the_callers_own_resource():
    hypothesis = _hypothesis("controlled_authenticated_endpoint_observation")
    assert "own authorized principal" in hypothesis["mechanism"], (
        hypothesis["mechanism"])


def test_the_duplicate_key_template_is_gone() -> None:
    """The defect: every capability carried the same duplicate-key mechanism."""
    for capability_id in ("controlled_workflow_state_observation",
                          "controlled_authenticated_endpoint_observation",
                          "controlled_principal_differential_observation",
                          "controlled_principal_object_observation"):
        mechanism = _hypothesis(capability_id)["mechanism"]
        assert "duplicated key" not in mechanism, (
            "%s still names a duplicate-key mechanism: %r"
            % (capability_id, mechanism))


def test_an_unnamed_operation_class_states_the_gap() -> None:
    """No capability silently inherits another's test."""
    hypothesis = run_hypothesis({
        "task_id": "task-hypothesis-odd",
        "capability": {"capability_id": "controlled_odd_one",
                       "establishes": ["some_semantic"],
                       "operation_class": "NOT_A_REAL_CLASS"},
        "target_url": TARGET,
    }).hypotheses[0]
    assert "no mechanism is declared" in hypothesis["mechanism"], (
        hypothesis["mechanism"])
    assert "NOT_A_REAL_CLASS" in hypothesis["mechanism"]


# -- 2. the hypothesis is its contract, traced ---------------------------------

def test_the_preconditions_are_the_approval_requirements() -> None:
    capability = CAPABILITY_INDEX["controlled_workflow_state_observation"]
    hypothesis = _hypothesis("controlled_workflow_state_observation")
    assert list(hypothesis["preconditions"]) == list(
        capability.approval_requirements), (
        "the hypothesis's preconditions are not the capability's approval "
        "requirements")


def test_the_rejections_are_the_fail_closed_conditions() -> None:
    capability = CAPABILITY_INDEX["controlled_workflow_state_observation"]
    hypothesis = _hypothesis("controlled_workflow_state_observation")
    assert hypothesis["rejects_if"], hypothesis
    # Every rejection the hypothesis states is a term the capability declares.
    for reason in hypothesis["rejects_if"]:
        assert reason in capability.fail_closed_conditions, reason


def test_the_support_conditions_are_the_evidence_contract() -> None:
    capability = CAPABILITY_INDEX["controlled_authenticated_endpoint_observation"
                                 ]
    hypothesis = _hypothesis("controlled_authenticated_endpoint_observation")
    assert list(hypothesis["supports_if"]) == list(
        capability.evidence_contract), hypothesis
    assert list(hypothesis["evidence_required"]) == list(
        capability.evidence_contract)


def test_a_bookkeeping_rule_is_not_a_reason_to_reject_the_hypothesis() -> None:
    """"Missing evidence contract fields invalidate the observation" says the
    record would be invalid, not that the semantic is absent."""
    for capability_id in ("controlled_workflow_state_observation",
                          "controlled_principal_differential_observation",
                          "controlled_authenticated_endpoint_observation"):
        for reason in _hypothesis(capability_id)["rejects_if"]:
            assert not ("invalidat" in reason
                        and "the observation" in reason), (capability_id,
                                                          reason)


def test_a_hypothesis_is_never_a_finding() -> None:
    for capability_id in ("controlled_workflow_state_observation",
                          "controlled_principal_differential_observation"):
        hypothesis = _hypothesis(capability_id)
        assert hypothesis["status"] == "hypothesis — not a finding", hypothesis
        assert hypothesis["provenance"] == "capability contract"


def test_the_hypothesis_names_its_own_capability_and_target() -> None:
    hypothesis = _hypothesis("controlled_workflow_state_observation")
    assert "controlled_workflow_state_observation" in hypothesis["statement"]
    assert TARGET in hypothesis["statement"]


def test_a_capability_that_establishes_nothing_says_so() -> None:
    output = run_hypothesis({
        "task_id": "task-hypothesis-empty",
        "capability": {"capability_id": "c", "establishes": []},
        "target_url": TARGET,
    })
    assert output.hypotheses[0]["status"] == "empty"
    assert "not a finding" in output.uncertainties[0] or \
        "hypothesis is not evidence" in output.uncertainties[0]


# -- 3. the whole catalogue is covered ---------------------------------------

def test_every_registered_capability_hypothesizes_from_its_own_class() -> None:
    """No capability in the catalogue falls back to another's mechanism."""
    mismatched = []
    for capability_id, capability in CAPABILITY_INDEX.items():
        hypothesis = _hypothesis(capability_id)
        mechanism = hypothesis["mechanism"]
        if "no mechanism is declared" in mechanism:
            continue                     # stated gap, already allowed
        if capability.operation_class.name in (
                "DIFFERENTIAL_PAIR", "MUTATION_OBSERVATION") and \
                "distinct authorized principals" not in mechanism and \
                "mutated field" not in mechanism:
            mismatched.append((capability_id, mechanism))
    assert not mismatched, mismatched
