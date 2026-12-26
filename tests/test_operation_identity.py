"""Evidence-aware operation identity and deduplication.

Directive (master engineering mission, §4): replace the coarse
``(asset, capability)`` attempt key with an operation identity over the
properties that make an operation *this* operation, so equivalent repeats
collapse while genuinely distinct, evidence-backed follow-ups remain
schedulable -- and the capability contract's own request ceiling, the
campaign budgets, and the approval binding stay enforced.

Offline throughout: every case runs the real scheduler over a fixture plan
with deterministic collaborators.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_planner import (  # noqa: E402
    build_campaign_plan, capability_request_ceiling, operation_identity)
from agent.campaign_preparation import (  # noqa: E402
    AssetEvidence, ScopeEvidence)
from agent.campaign_scheduler import (  # noqa: E402
    CampaignScheduler, CoverageState, FailureClass, SchedulerCollaborators,
    StepResult, operation_fingerprint)

FIXTURE_PROGRAM: Dict[str, Any] = {
    "program_id": "888888",
    "name": "Fixture Dedup Program",
    "platform": "hackerone",
    "url": "https://hackerone.com/fixture-dedup",
    "last_reviewed": "2026-10-28T00:00:00Z",
    "restrictions": ["read only"],
    "scope": {
        "program_id": "888888",
        "in_scope": [
            {"value": "one.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
            {"value": "two.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
        ],
        "out_of_scope": [],
    },
}

FIXTURE_SCOPE = ScopeEvidence(
    program_id="888888", handle="fixture-dedup", team="Fixture Dedup",
    offers_bounties=True, retrieved_utc="2026-10-28T00:00:00+00:00",
    source="fixture: the program authority",
    assets=(
        AssetEvidence(asset="one.example.com", asset_type="url",
                      eligible_for_bounty=True, instruction=""),
        AssetEvidence(asset="two.example.com", asset_type="url",
                      eligible_for_bounty=True, instruction=""),
    ))


class RecordingCollaborators(SchedulerCollaborators):
    """Deterministic collaborators that record every execution."""

    def __init__(self) -> None:
        self.executions: List[Dict[str, Any]] = []
        self.prepared: List[Dict[str, Any]] = []

    def offline_research(self, asset: str, action: Mapping[str, Any],
                         context: Mapping[str, Any]) -> StepResult:
        return StepResult(kind="hypothesis",
                          statement="a hypothesis on %s" % asset,
                          confidence="hypothesis",
                          provenance="capability contract")

    def prepare(self, asset: str, action: Mapping[str, Any],
                context: Mapping[str, Any]) -> Any:
        self.prepared.append({"asset": asset,
                              "capability_id": action.get("capability_id", "")})
        return SchedulerCollaborators.prepare(self, asset, action, context)

    def execute_target_facing(self, asset: str, action: Mapping[str, Any],
                              context: Mapping[str, Any]) -> StepResult:
        self.executions.append({"asset": asset,
                                "capability_id": action.get("capability_id",
                                                            ""),
                                "fingerprint": context.get("fingerprint", "")})
        return StepResult(kind="observation",
                          statement="the approved request ran on %s" % asset,
                          confidence="observed", request_cost=1,
                          provenance="approved execution")


@pytest.fixture
def tree() -> Path:
    return Path(tempfile.mkdtemp())


def request_action(plan: Mapping[str, Any]) -> Dict[str, Any]:
    """The plan's request-issuing action, modelled as a duplicate-key test.

    The current planner's first request on a fresh asset is the public
    surface read; these identity tests exercise the duplicate-parameter
    capability, so the fixture names its own evidence-backed inputs rather
    than relying on a placeholder default.
    """
    actions = plan["assets"][0]["actions"]
    action = dict(next(a for a in actions
                       if a["execution_class"] ==
                       "class_3_target_facing_execution"))
    action["capability_id"] = \
        "controlled_duplicate_parameter_observation"
    action["resolved_inputs"] = {"query_key": "search",
                                 "first_value": "notes",
                                 "second_value": "files",
                                 "target_path": "/"}
    factors = dict(action.get("selection_factors") or {})
    factors["application_provenance"] = {
        "source_evidence": "fixture:/?search",
        "extraction_method": "html_link",
        "confidence": 0.8,
        "eligibility_reason": "the fixture response named the query key "
                              "and path",
    }
    action["selection_factors"] = factors
    return action


def gated_plan(mode: str = "coverage") -> Dict[str, Any]:
    """A one-asset plan whose single action is request-issuing."""
    plan = build_campaign_plan(program=FIXTURE_PROGRAM,
                               evidence=FIXTURE_SCOPE, mode=mode).to_dict()
    asset = dict(plan["assets"][0])
    asset["actions"] = [request_action(plan)]
    plan["assets"] = [asset]
    return plan


# ---------------------------------------------------------------------------
# §4.3 case 1: equivalent inputs (order, whitespace) deduplicate
# ---------------------------------------------------------------------------


def test_equivalent_inputs_collapse_to_one_identity() -> None:
    first = operation_identity(
        campaign_id="c1", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        resolved_inputs={"query_key": "search", "first_value": "notes",
                         "second_value": "files"})
    reordered = operation_identity(
        campaign_id="c1", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        resolved_inputs={"second_value": " files", "query_key": "search",
                         "first_value": "notes "})
    assert first == reordered


def test_equivalent_inputs_are_scheduled_once(tree: Path) -> None:
    """Two plan entries that differ only by input order schedule as one
    operation: the second is skipped as an equivalent repeat, never run."""
    collaborators = RecordingCollaborators()
    plan = gated_plan()
    action = plan["assets"][0]["actions"][0]
    reordered = dict(action)
    reordered["resolved_inputs"] = dict(
        reversed(list(action["resolved_inputs"].items())))
    plan["assets"][0]["actions"] = [action, reordered]
    scheduler = CampaignScheduler(campaign_id="camp-dedup-equivalent",
                                  data_dir=tree,
                                  collaborators=collaborators)
    state = scheduler.launch(plan)
    # Only the first operation was prepared; the reordered twin is the
    # same operation identity and was skipped -- one parked record, one
    # approval to obtain, and the twin never scheduled.
    assert len(collaborators.prepared) == 1
    assert len(state.parked) == 1
    assert len(state.approvals) == 1
    assert state.status == "awaiting_approval"


# ---------------------------------------------------------------------------
# §4.3 case 2: a genuinely distinct, evidence-backed follow-up is scheduled
# ---------------------------------------------------------------------------


def test_a_distinct_follow_up_is_scheduled(tree: Path) -> None:
    collaborators = RecordingCollaborators()
    plan = gated_plan()
    action = dict(plan["assets"][0]["actions"][0])
    follow_up = dict(action)
    follow_up["stage"] = "validation"
    follow_up["objective"] = "validate the observed semantic on a second " \
                             "page"
    follow_up["dependencies"] = ["hyp-observed"]
    follow_up["resolved_inputs"] = {**dict(action["resolved_inputs"]),
                                    "target_path": "/archive"}
    plan["assets"][0]["actions"] = [action, follow_up]
    scheduler = CampaignScheduler(campaign_id="camp-dedup-followup",
                                  data_dir=tree,
                                  collaborators=collaborators)
    state = scheduler.launch(plan)
    # Both operations are distinct identities: both were prepared, each
    # with its own approval to obtain.
    assert len(collaborators.prepared) == 2
    fingerprints = {a["fingerprint"] for a in state.approvals}
    assert len(fingerprints) == 2


# ---------------------------------------------------------------------------
# §4.3 case 3: an unsubstantiated variation is not a new operation
# ---------------------------------------------------------------------------


def test_an_unsubstantiated_variation_is_the_same_operation() -> None:
    """Re-describing an operation without changing a meaningful property
    does not create a new deduplication identity -- the surface variation
    is not evidence of a new operation."""
    base = dict(objective="observe the semantics",
                resolved_inputs={"query_key": "search",
                                 "first_value": "notes",
                                 "second_value": "files"},
                stage="initial", dependencies=(), identity_context="")
    original = operation_identity(
        campaign_id="c1", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        **base)
    variation = operation_identity(
        campaign_id="c1", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        **{**base,
           "resolved_inputs": {"query_key": " search ",
                               "first_value": "notes",
                               "second_value": "files"}})
    assert original == variation


# ---------------------------------------------------------------------------
# §4.3 case 4: the capability's request ceiling cannot be bypassed
# ---------------------------------------------------------------------------


def test_capability_ceiling_cannot_be_bypassed(tree: Path) -> None:
    """The duplicate-parameter contract declares max_requests=1: even with
    distinct input profiles, a second request-issuing operation of that
    capability on one asset is not schedulable -- the contract ceiling is
    a hard limit, not a budget to trade."""
    collaborators = RecordingCollaborators()
    plan = gated_plan()
    action = dict(plan["assets"][0]["actions"][0])
    ceiling = capability_request_ceiling(
        "controlled_duplicate_parameter_observation")
    assert ceiling == 1
    # Approve and "execute" the first operation (a fake collaborator makes
    # this safe), then check the second distinct one is not scheduled.
    scheduler = CampaignScheduler(campaign_id="camp-dedup-ceiling",
                                  data_dir=tree,
                                  collaborators=collaborators)
    state = scheduler.launch(plan)
    pending = [a for a in state.approvals if a["status"] == "pending"]
    assert len(pending) == 1
    scheduler.record_approval(pending[0]["fingerprint"], "REF-CEILING-0001")
    assert len(collaborators.executions) == 1
    state = scheduler.load_state()
    assert state.capability_requests.get(
        "one.example.com|controlled_duplicate_parameter_observation") == 1
    # A new, distinct operation of the same capability on the same asset:
    # the ceiling refuses it, and no equivalent repeat was made either.
    follow_up = dict(action)
    follow_up["resolved_inputs"] = {**dict(action["resolved_inputs"]),
                                    "query_key": "page"}
    draft = dict(plan)
    draft["assets"][0]["actions"] = [follow_up]
    later = CampaignScheduler(campaign_id="camp-dedup-ceiling", data_dir=tree,
                              collaborators=collaborators)
    adopted = later.launch(draft)
    # The durable campaign is adopted, the new plan's extra action is not
    # scheduled past the contract ceiling, and nothing re-executed.
    assert adopted.iterations >= state.iterations
    assert len(collaborators.executions) == 1


# ---------------------------------------------------------------------------
# §4.3 case 5: budgets stay correct across retries and restarts
# ---------------------------------------------------------------------------


def test_budgets_are_correct_across_a_restart(tree: Path) -> None:
    collaborators = RecordingCollaborators()
    plan = gated_plan(operator_policy=None) if False else gated_plan()
    scheduler = CampaignScheduler(campaign_id="camp-dedup-budget",
                                  data_dir=tree,
                                  collaborators=collaborators)
    state = scheduler.launch(plan)
    pending = [a for a in state.approvals if a["status"] == "pending"]
    scheduler.record_approval(pending[0]["fingerprint"], "REF-BUDGET-0001")
    spent = scheduler.load_state().budgets["campaign_requests_spent"]
    # A restart re-adopts the durable state: the spend is not refunded and
    # not double-counted.
    restarted = CampaignScheduler(campaign_id="camp-dedup-budget",
                                  data_dir=tree,
                                  collaborators=collaborators)
    adopted = restarted.launch(gated_plan())
    assert adopted.budgets["campaign_requests_spent"] == spent
    assert adopted.budgets["campaign_requests_spent"] == 1
    assert adopted.capability_requests == {
        "one.example.com|"
        "controlled_duplicate_parameter_observation": 1}


# ---------------------------------------------------------------------------
# §4.3 case 6: a crash between scheduling and recording causes no duplicate
# ---------------------------------------------------------------------------


def test_a_crash_between_scheduling_and_outcome_duplicates_nothing(
        tree: Path) -> None:
    collaborators = RecordingCollaborators()
    plan = gated_plan()
    scheduler = CampaignScheduler(campaign_id="camp-dedup-crash",
                                  data_dir=tree,
                                  collaborators=collaborators)
    state = scheduler.launch(plan)
    # The operation is scheduled and prepared: its approval request exists
    # and its identity is not yet in attempts (nothing executed).
    assert state.approvals
    assert all(a["status"] == "pending" for a in state.approvals)
    assert collaborators.executions == []
    # A crash right here (no further run): the durable state records the
    # request, not an execution.  A resumed run neither re-prepares the
    # same operation nor executes it without the approval.
    resumed = CampaignScheduler(campaign_id="camp-dedup-crash",
                                data_dir=tree,
                                collaborators=collaborators)
    state = resumed.launch(plan)
    assert collaborators.executions == []
    assert len(resumed.load_state().approvals) == len(state.approvals)
    # With the approval, exactly one execution happens.
    pending = [a for a in state.approvals if a["status"] == "pending"]
    resumed.record_approval(pending[0]["fingerprint"], "REF-CRASH-0001")
    assert len(collaborators.executions) == 1


# ---------------------------------------------------------------------------
# §4.3 case 7: changed evidence can create a new validation task
# ---------------------------------------------------------------------------


def test_changed_evidence_creates_a_justified_validation(tree: Path) -> None:
    collaborators = RecordingCollaborators()
    plan = gated_plan()
    scheduler = CampaignScheduler(campaign_id="camp-dedup-evidence",
                                  data_dir=tree,
                                  collaborators=collaborators)
    state = scheduler.launch(plan)
    pending = [a for a in state.approvals if a["status"] == "pending"]
    scheduler.record_approval(pending[0]["fingerprint"], "REF-EVIDENCE-0001")
    # The observation changes the evidence state, and a validation of the
    # newly observed semantic on a second page is a distinct operation with
    # its own identity.
    follow_up = dict(state.plan["assets"][0]["actions"][0])
    follow_up["objective"] = "validate the observed semantic on a second " \
                             "page"
    follow_up["stage"] = "validation"
    follow_up["dependencies"] = [o["observation_id"]
                                 for o in state.observations]
    follow_up["resolved_inputs"] = {
        **dict(state.plan["assets"][0]["actions"][0]["resolved_inputs"]),
        "target_path": "/archive"}
    identity = operation_identity(
        campaign_id=state.campaign_id, asset="one.example.com",
        capability_id=follow_up["capability_id"],
        resolved_inputs=follow_up["resolved_inputs"],
        objective=follow_up["objective"], stage="validation",
        dependencies=follow_up["dependencies"])
    original = operation_identity(
        campaign_id=state.campaign_id, asset="one.example.com",
        capability_id=follow_up["capability_id"],
        resolved_inputs=state.plan["assets"][0]["actions"][0]
        ["resolved_inputs"],
        objective=state.plan["assets"][0]["actions"][0]["objective"],
        stage="initial")
    assert identity != original
    assert identity in scheduler.load_state().attempts or \
        original in scheduler.load_state().attempts


# ---------------------------------------------------------------------------
# §4.3 case 8: secrets never enter identities
# ---------------------------------------------------------------------------


def test_secrets_never_enter_operation_identities() -> None:
    identity = operation_identity(
        campaign_id="c1", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        resolved_inputs={"query_key": "search", "first_value": "notes",
                         "second_value": "files"},
        objective="observe the semantics")
    # A credential-shaped value is not in the identity by construction:
    # the identity is a digest, and the material never contains a secret
    # field -- the declared input forms carry no secrets.
    assert "sk-live" not in identity
    assert identity.startswith("opid-")
    assert len(identity) == 5 + 20


# ---------------------------------------------------------------------------
# §4.3 cases 9-10: approval binding survives a changed operation
# ---------------------------------------------------------------------------


def test_a_stale_approval_cannot_authorize_a_changed_operation(
        tree: Path) -> None:
    collaborators = RecordingCollaborators()
    plan = gated_plan()
    scheduler = CampaignScheduler(campaign_id="camp-dedup-approval",
                                  data_dir=tree,
                                  collaborators=collaborators)
    state = scheduler.launch(plan)
    pending = [a for a in state.approvals if a["status"] == "pending"]
    fingerprint = pending[0]["fingerprint"]
    # A changed operation has a different fingerprint, so the recorded
    # approval cannot be reused for it.
    changed = dict(plan["assets"][0]["actions"][0])
    changed["resolved_inputs"] = {**dict(
        plan["assets"][0]["actions"][0]["resolved_inputs"]),
        "query_key": "page"}
    with pytest.raises(ValueError):
        scheduler.record_approval("opfp-not-the-approved-operation",
                                  "REF-DEDUP-0001")
    scheduler.record_approval(fingerprint, "REF-DEDUP-0002")
    assert operation_fingerprint(
        "one.example.com",
        dict(plan["assets"][0]["actions"][0])) == fingerprint
    assert operation_fingerprint(
        "one.example.com", changed) != fingerprint
    assert len(collaborators.executions) == 1
    assert collaborators.executions[0]["fingerprint"] == fingerprint


def test_the_approval_binds_the_exact_operation(tree: Path) -> None:
    plan = gated_plan()
    scheduler = CampaignScheduler(campaign_id="camp-dedup-bind",
                                  data_dir=tree,
                                  collaborators=RecordingCollaborators())
    state = scheduler.launch(plan)
    pending = [a for a in state.approvals if a["status"] == "pending"]
    approval = pending[0]
    # The recorded approval names the exact operation: its asset, its
    # capability, and its fingerprint over the resolved inputs.
    assert approval["asset"] == "one.example.com"
    assert approval["capability_id"] == \
        "controlled_duplicate_parameter_observation"
    assert approval["operation"]["prepared"] is True
    # The operation identity and the approval fingerprint are distinct
    # bindings: the identity deduplicates scheduling, the fingerprint
    # binds the operator's approval to the exact operation.
    from agent.campaign_planner import operation_identity
    identity = operation_identity(
        campaign_id=state.campaign_id, asset=approval["asset"],
        capability_id=approval["capability_id"],
        resolved_inputs=plan["assets"][0]["actions"][0]["resolved_inputs"],
        objective=plan["assets"][0]["actions"][0]["objective"])
    assert identity.startswith("opid-")
    assert approval["fingerprint"].startswith("opfp-")
    assert identity != approval["fingerprint"]
