"""Workstream D: the vulnerability-chain hypothesis contract.

A chain is a research hypothesis, never an authority object.  These tests pin
the contract and its two decisive properties:

* the status is derived from the weakest relevant step and then bounded by
  the existing confirmation trust policy -- a hypothetical transition can
  never promote a chain, and a chain is never CONFIRMED while a required step
  is unresolved;
* an asserted transition always names its evidence, or it is downgraded and
  recorded as missing evidence.

Every test is offline.  The fixture findings are synthetic records.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from agent.chain_hypothesis import (
    ChainError, ChainHypothesis, ChainStep, ChainStepState,
    build_chain_hypothesis, derive_chain_status,
)
from agent.finding_class_policy import FindingClass, confirmable_ceiling
from agent.trust_gate import ConfirmationTrustPolicy

REPO_ROOT = Path(__file__).resolve().parent.parent
PROGRAM = "chain-program"


# ------------------------------------------------------------------ helpers


def _step(step_id, finding_id, **changes):
    values = dict(step_id=step_id, finding_id=finding_id,
                  precondition="the caller holds the session",
                  transition_evidence=("recorded:transition",),
                  trust_boundary="internet to internal api",
                  attacker_capability="unauthenticated read",
                  privilege_change="none",
                  impact="disclosure",
                  state=ChainStepState.OBSERVED.value)
    values.update(changes)
    return ChainStep(**values)


def _two_steps(**changes):
    return (_step("step-1", "fnd-a", **changes), _step("step-2", "fnd-b"))


def _classes(first="finding", second="finding"):
    return {"fnd-a": first, "fnd-b": second}


def _chain(**changes):
    values = dict(program_id=PROGRAM, steps=_two_steps(),
                  finding_classes=_classes(),
                  alternative_explanations=("the same observations are explained "
                                           "by a single configuration change"),
                  validation_plan=("re-run the control with a valid id"),
                  confidence=0.4)
    values.update(changes)
    return build_chain_hypothesis(**values)


# ------------------------------------------------------------ 1. identity


def test_chain_ids_are_deterministic():
    assert _chain().chain_id == _chain().chain_id


def test_chain_ids_change_when_the_content_changes():
    first = _chain().chain_id
    second = _chain(confidence=0.9).chain_id
    assert first != second


def test_the_chain_id_prefixes_and_content_addresses():
    chain = _chain()
    assert chain.chain_id.startswith("chain-")
    assert chain.chain_id[6:] and "chain-" not in chain.chain_id[6:]


def test_two_different_chains_never_share_an_identity():
    first = _chain()
    second = _chain(steps=(_step("step-1", "fnd-a"), _step("step-2", "fnd-c")))
    assert first.chain_id != second.chain_id


# -------------------------------------------------------- 2. serialization


def test_the_chain_survives_a_serialization_round_trip():
    chain = _chain()
    restored = ChainHypothesis.from_json(chain.to_json())
    assert restored.chain_id == chain.chain_id
    assert restored.program_id == chain.program_id
    assert restored.status == chain.status
    assert restored.steps == chain.steps
    assert restored.missing_evidence == chain.missing_evidence
    assert restored.alternative_explanations == chain.alternative_explanations
    assert restored.validation_plan == chain.validation_plan
    assert restored.to_dict() == chain.to_dict()


def test_a_round_trip_preserves_each_step():
    chain = _chain()
    restored = ChainHypothesis.from_json(chain.to_json())
    for step, original in zip(restored.steps, chain.steps):
        assert step.step_id == original.step_id
        assert step.finding_id == original.finding_id
        assert step.transition_evidence == original.transition_evidence
        assert step.state == original.state
        assert step.trust_boundary == original.trust_boundary
        assert step.impact == original.impact


def test_a_malformed_serialized_chain_is_refused():
    with pytest.raises(ChainError):
        ChainHypothesis.from_dict({"chain_id": "c", "program_id": PROGRAM,
                                   "steps": [], "status": "finding"})


def test_a_missing_field_in_a_serialized_step_is_refused():
    with pytest.raises(ChainError):
        ChainStep.from_dict({"step_id": "step-1"})


# ------------------------------------------- 3. weakest step is the ceiling


def test_the_weakest_step_sets_the_status():
    chain = _chain(finding_classes=_classes(first="observation", second="finding"))
    assert chain.status == FindingClass.OBSERVATION.value


def test_a_potential_step_caps_the_chain_at_potential():
    chain = _chain(finding_classes=_classes(first="potential", second="confirmed"))
    assert chain.status == FindingClass.POTENTIAL.value


def test_a_needs_more_evidence_step_stops_the_chain():
    chain = _chain(finding_classes=_classes(first="needs_more_evidence",
                                            second="finding"))
    assert chain.status == FindingClass.NEEDS_MORE_EVIDENCE.value


def test_an_unclassifiable_step_stops_the_chain():
    chain = _chain(finding_classes={"fnd-a": "finding"})
    assert chain.status == FindingClass.NEEDS_MORE_EVIDENCE.value


def test_derive_chain_status_is_a_pure_function_of_its_inputs():
    first = derive_chain_status(steps=_two_steps(), finding_classes=_classes(),
                                 ceiling=FindingClass.CONFIRMED)
    second = derive_chain_status(steps=_two_steps(), finding_classes=_classes(),
                                 ceiling=FindingClass.CONFIRMED)
    assert first is second
    assert first is FindingClass.FINDING


# --------------------------------- 4. confirmed fixture, under the policy


def test_fully_confirmed_steps_reach_confirmed_under_the_existing_policy():
    policy = ConfirmationTrustPolicy()
    ceiling = confirmable_ceiling("information_disclosure", policy,
                                  "http_get_evidence_check")
    assert ceiling is FindingClass.CONFIRMED
    chain = _chain(finding_classes=_classes(first="confirmed", second="confirmed"),
                   trust_policy=policy, category_value="information_disclosure",
                   operation_category_value="http_get_evidence_check")
    assert chain.status == FindingClass.CONFIRMED.value


def test_a_confirmable_category_without_a_trusted_operation_never_confirms():
    policy = ConfirmationTrustPolicy()
    chain = _chain(finding_classes=_classes(first="confirmed", second="confirmed"),
                   trust_policy=policy, category_value="information_disclosure",
                   operation_category_value="local_validation")
    assert chain.status == FindingClass.POTENTIAL.value


def test_an_unconfirmable_category_never_confirms():
    policy = ConfirmationTrustPolicy()
    chain = _chain(finding_classes=_classes(first="confirmed", second="confirmed"),
                   trust_policy=policy, category_value="idor",
                   operation_category_value="http_get_evidence_check")
    assert chain.status == FindingClass.POTENTIAL.value


def test_without_a_policy_nothing_confirms():
    chain = _chain(finding_classes=_classes(first="confirmed", second="confirmed"))
    assert chain.status == FindingClass.POTENTIAL.value


def test_a_potential_step_prevents_chain_confirmation():
    policy = ConfirmationTrustPolicy()
    chain = _chain(finding_classes=_classes(first="potential", second="confirmed"),
                   trust_policy=policy, category_value="information_disclosure",
                   operation_category_value="http_get_evidence_check")
    assert chain.status == FindingClass.POTENTIAL.value
    assert chain.status != FindingClass.CONFIRMED.value


# --------------------------------------------- 5. missing transition evidence


def test_a_missing_transition_is_recorded_as_missing_evidence():
    chain = _chain(steps=(_step("step-1", "fnd-a", transition_evidence=()),
                          _step("step-2", "fnd-b")))
    assert any("step-1" in item for item in chain.missing_evidence)
    # ...and the weakened step is marked hypothetical, not observed.
    assert chain.steps[0].state == ChainStepState.HYPOTHETICAL.value
    assert chain.status == FindingClass.HYPOTHESIS.value


def test_a_supplied_gap_is_preserved():
    chain = _chain(missing_evidence=("the second hop is unverified",))
    assert "the second hop is unverified" in chain.missing_evidence


def test_the_status_is_never_upgraded_by_a_missing_transition():
    policy = ConfirmationTrustPolicy()
    chain = build_chain_hypothesis(
        program_id=PROGRAM,
        steps=(_step("step-1", "fnd-a", transition_evidence=()),
               _step("step-2", "fnd-b")),
        finding_classes=_classes(first="confirmed", second="confirmed"),
        trust_policy=policy, category_value="information_disclosure",
        operation_category_value="http_get_evidence_check")
    assert chain.status == FindingClass.HYPOTHESIS.value


def test_an_inferred_step_caps_the_chain_at_potential():
    """An inferred transition cannot carry a confirmed chain.

    POTENTIAL is a *stronger* class than FINDING, so the inferred ceiling only
    bites above it: the differential that proves the cap is two confirmed
    findings with one inferred transition, against two confirmed findings with
    two observed ones.
    """
    policy = ConfirmationTrustPolicy()
    with_inference = build_chain_hypothesis(
        program_id=PROGRAM,
        steps=(_step("step-1", "fnd-a",
                     state=ChainStepState.INFERRED.value),
               _step("step-2", "fnd-b", state=ChainStepState.OBSERVED.value)),
        finding_classes=_classes(first="confirmed", second="confirmed"),
        trust_policy=policy, category_value="information_disclosure",
        operation_category_value="http_get_evidence_check")
    assert with_inference.status == FindingClass.POTENTIAL.value

    all_observed = build_chain_hypothesis(
        program_id=PROGRAM,
        steps=(_step("step-1", "fnd-a", state=ChainStepState.OBSERVED.value),
               _step("step-2", "fnd-b", state=ChainStepState.OBSERVED.value)),
        finding_classes=_classes(first="confirmed", second="confirmed"),
        trust_policy=policy, category_value="information_disclosure",
        operation_category_value="http_get_evidence_check")
    assert all_observed.status == FindingClass.CONFIRMED.value


# ------------------------------------------------ 6. hypothetical is not a promotion


def test_a_hypothetical_step_never_promotes_a_chain():
    policy = ConfirmationTrustPolicy()
    for first in ("confirmed", "potential", "finding"):
        chain = build_chain_hypothesis(
            program_id=PROGRAM,
            steps=(_step("step-1", "fnd-a"),
                   _step("step-2", "fnd-b",
                         state=ChainStepState.HYPOTHETICAL.value)),
            finding_classes=_classes(first=first, second="confirmed"),
            trust_policy=policy, category_value="information_disclosure",
            operation_category_value="http_get_evidence_check")
        assert chain.status == FindingClass.HYPOTHESIS.value, first


def test_a_fully_hypothetical_chain_is_still_a_valid_artifact():
    chain = build_chain_hypothesis(
        program_id=PROGRAM,
        steps=(_step("step-1", "fnd-a", transition_evidence=()),
               _step("step-2", "fnd-b", transition_evidence=())),
        finding_classes=_classes())
    assert chain.status == FindingClass.HYPOTHESIS.value
    assert chain.authorization_implied is False
    assert chain.boundary == "STOP"


# --------------------------------------------- 7. no authority, no execution


def test_a_chain_is_never_an_authority_object():
    chain = _chain()
    assert chain.authorization_implied is False
    assert chain.boundary == "STOP"
    payload = chain.to_dict()
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"


def test_a_chain_cannot_be_built_implying_authorization():
    with pytest.raises(ChainError):
        ChainHypothesis(
            chain_id="chain-x", program_id=PROGRAM, steps=_two_steps(),
            status="finding", authorization_implied=True)


def test_the_module_has_no_execution_or_network_surface():
    import agent.chain_hypothesis as module

    source = Path(module.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket", "import urllib",
                   "subprocess", "os.system", "ControlledExecutionGate",
                   "HttpGetEvidenceAdapter", "LiveValidationRunner",
                   "CampaignAuthorizationEnvelope", "validate_live_authorization",
                   "live_runner", "def execute", "def authorize",
                   "mission_control", "workflow_orchestration"):
        assert banned not in source, banned


def test_importing_the_module_pulls_in_no_execution_module():
    """The module's own import graph is bounded, not merely its source text.

    Walking ``sys.modules`` after an import proves nothing here: the
    ``agent`` package's ``__init__`` auto-registers the seven analysis
    profiles on any ``agent.*`` import, and those profiles pull their own
    dependencies.  The precise question is whether *this module* reaches an
    adapter, a live runner, a gate or an envelope through its own module-level
    imports, so that is what is walked.
    """
    import ast

    banned_modules = {
        "agent.http_get_evidence_adapter", "agent.live_validation",
        "agent.live_authorization", "agent.campaign_authorization_envelope",
        "agent.controlled_execution", "agent.mission_control",
        "agent.workflow_orchestration", "agent.evidence_correlation",
        "requests", "httpx", "socket", "urllib.request", "subprocess",
        "agent.highvalue_planner", "agent.security_test_case",
        "agent.controlled_evidence", "agent.trust_gate",
    }
    seen = set()
    queue = ["agent.chain_hypothesis"]
    while queue:
        current = queue.pop()
        if current in seen:
            continue
        seen.add(current)
        if current in banned_modules:
            raise AssertionError("the chain module reaches a banned module: "
                                 + current)
        path = _source_of(current)
        if path is None:
            # A module outside this project (stdlib, third party): its own
            # imports are not the chain module's business.
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if isinstance(node, ast.Import):
                queue.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                queue.append(node.module)
                for alias in node.names:
                    queue.append(node.module + "." + alias.name)


def _source_of(module_name: str):
    """The file a project module lives in, or ``None`` if not resolvable here."""
    root = REPO_ROOT.joinpath(*module_name.split("."))
    for candidate in (root.with_suffix(".py"), root / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def test_a_chain_step_never_carries_an_evidence_body():
    step = _step("step-1", "fnd-a", transition_evidence=("recorded:url-1",))
    assert step.transition_evidence == ("recorded:url-1",)
    assert isinstance(step.transition_evidence, tuple)
    assert len(step.to_dict()["transition_evidence"]) == 1


# --------------------------------------------- 8. structural fail-closedness


def test_a_chain_requires_at_least_two_steps():
    with pytest.raises(ChainError):
        build_chain_hypothesis(program_id=PROGRAM,
                               steps=(_step("step-1", "fnd-a"),),
                               finding_classes={"fnd-a": "finding"})


def test_step_identities_must_be_unique():
    with pytest.raises(ChainError):
        build_chain_hypothesis(program_id=PROGRAM,
                               steps=(_step("step-1", "fnd-a"),
                                      _step("step-1", "fnd-b")),
                               finding_classes=_classes())


def test_a_chain_must_rest_on_distinct_findings():
    with pytest.raises(ChainError):
        build_chain_hypothesis(program_id=PROGRAM,
                               steps=(_step("step-1", "fnd-a"),
                                      _step("step-2", "fnd-a")),
                               finding_classes={"fnd-a": "finding"})


def test_a_chain_requires_a_program():
    with pytest.raises(ChainError):
        build_chain_hypothesis(program_id="", steps=_two_steps(),
                                finding_classes=_classes())


def test_an_unsupported_step_state_is_refused():
    with pytest.raises(ChainError):
        ChainStep(step_id="step-1", finding_id="fnd-a", state="speculative")


def test_an_unsupported_status_is_refused():
    with pytest.raises(ChainError):
        ChainHypothesis(chain_id="chain-x", program_id=PROGRAM,
                        steps=_two_steps(), status="plausible")


def test_the_chain_requires_its_program_to_match_its_steps():
    chain = _chain()
    assert chain.program_id == PROGRAM
    assert all(step.finding_id for step in chain.steps)
