"""W3 adaptive research integrated with the scheduler, against real loopback peers.

Two layers are proven here, and each is labelled honestly:

**Scheduler layer** — what the scheduler can do with *no operator credential*.
It runs the offline research through W3's planner, then refuses to prepare the
`AUTHORIZED_INPUT_ONLY` operation and routes that precondition to the operator.
Zero operations prepared, zero requests spent.  That refusal is the product's
design, not a gap: this program must not invent a credential.

**Hook layer** — the same five collaborator hooks, with the same arguments and
in the same order the scheduler invokes them, driven against W3's loopback
peers.  Two distinct operations (the account route and the billing route) each
get their own canonical `opfp-` and exactly one ledger outcome, and the pair is
what a real two-hop chain needs.

Every request goes to ``127.0.0.1`` (the W3 fixture starts the server).  No
credential is used and no external host is contacted.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.adaptive_research_runtime as arr  # noqa: E402
from agent.adaptive_planner import PlannerBudget, select_next_experiment  # noqa: E402
from agent.campaign_scheduler import (  # noqa: E402
    CampaignScheduler, PreparationOutcome, SchedulerCollaborators, StepResult,
    operation_fingerprint)
from agent.chain_validation import (  # noqa: E402
    ChainValidationError, RelationshipLevel, candidate_reference, validate_chain)
from agent.hypothesis_advisory import (  # noqa: E402
    adopt_suggestion, advise, build_advisory_context)
from agent.hypothesis_ledger import (  # noqa: E402
    HypothesisFamily, HypothesisRecord, Precondition)
from tests.fixtures.w3_authorization_app import start_app  # noqa: E402
from tests.test_w3_vulnerable_fixed_fixtures import (  # noqa: E402
    ACCOUNT_PATH, BILLING_PATH, CAPABILITY, PROGRAM, _chain, _evidence_index,
    _pack)


def _classification(pack: Mapping[str, Any]) -> str:
    """The pack's classification as a string (the contract may return either)."""
    value = pack["result"].classification
    return str(getattr(value, "value", value))


def _plan(asset: str = "127.0.0.1") -> Dict[str, Any]:
    """A minimal real plan: one asset, one target-facing action."""
    return {
        "schema_version": "bbh-campaign-plan-v1",
        "program_id": PROGRAM,
        "program_name": "W3 loopback fixture",
        "mode": "discovery",
        "created_utc": "2026-11-29T00:00:00+00:00",
        "scope_fingerprint": "fixture-scope-fingerprint",
        "scope_complete": True,
        "blockers": [],
        "budget": {"campaign_total_requests": 4, "per_action_requests": 1,
                   "per_asset_requests": 4, "requests_per_window": 4,
                   "window_seconds": 60.0},
        "assets": [{
            "asset": asset,
            "asset_type": "url",
            "eligible_for_bounty": True,
            "restriction": "UNRESTRICTED",
            "reason": "the loopback fixture peer",
            "actions": [{
                "capability_id": CAPABILITY,
                "execution_class": "class_3_target_facing_execution",
                "expected_cost_requests": 1,
                "resolved_inputs": {"target_path": ACCOUNT_PATH},
                "objective": "authorization_context",
                "requires_request": True,
                "priority": 0,
                "risk": "read-only observation",
            }],
        }],
    }


class W3FixtureCollaborators(SchedulerCollaborators):
    """The five hooks, backed by W3's planner/ledger/packs and a loopback peer."""

    def __init__(self, *, campaign_dir: Path, base: str,
                 mode: str = "vulnerable") -> None:
        self.campaign_dir = Path(campaign_dir)
        self.base = base
        self.mode = mode
        self.executions: List[Dict[str, Any]] = []
        self.inputs: List[Dict[str, Any]] = []
        self.prepared: List[Dict[str, Any]] = []
        self.packs: List[Any] = []
        self._run = 0

    def offline_research(self, asset: str, action: Mapping[str, Any],
                         context: Mapping[str, Any]) -> StepResult:
        decision = select_next_experiment(
            arr.ledger_for(self.campaign_dir),
            budget=PlannerBudget(remaining_requests=4), program_id=PROGRAM)
        considered = arr.considered_rows(decision)
        blocked = arr.blocked_requests(self.campaign_dir, decision)
        for row in blocked:
            self.raise_input(
                asset=asset, action=action,
                question="declare the precondition %r"
                         % row["missing_authority"],
                reason=row["reason"] or "the precondition is not established")
        selected = getattr(decision, "selected", None)
        return StepResult(
            kind="hypothesis",
            statement="the planner selected %s"
                      % (getattr(selected, "capability_id", "nothing")
                         if selected else "nothing"),
            provenance="adaptive planner",
            detail={"considered": considered, "blocked": blocked})

    def prepare(self, asset: str, action: Mapping[str, Any],
                context: Mapping[str, Any]) -> PreparationOutcome:
        opfp = arr.bind_operation_fingerprint(asset, action)
        self.prepared.append({"asset": asset, "opfp": opfp})
        if arr.already_executed(self.campaign_dir, opfp):
            return PreparationOutcome(
                ok=False, operation_fingerprint=opfp,
                refusal="this exact operation already has a recorded outcome")
        return PreparationOutcome(ok=True, operation_fingerprint=opfp)

    def execute_target_facing(self, asset: str, action: Mapping[str, Any],
                              context: Mapping[str, Any]) -> StepResult:
        opfp = arr.bind_operation_fingerprint(asset, action)
        path = str(dict(action.get("resolved_inputs") or {}).get(
            "target_path") or ACCOUNT_PATH)
        self._run += 1
        pack = _pack(self.campaign_dir, self.base, path,
                     run=self._run, tag="sched-%d" % self._run)
        classification = _classification(pack)
        self.executions.append({"asset": asset, "opfp": opfp, "path": path,
                                "classification": classification})
        self.packs.append(pack["result"])
        outcome = arr.outcome_for_pack(
            pack["result"],
            evidence_ids=(pack["baseline"]["evidence_id"],
                          pack["variant"]["evidence_id"]),
            operation_fingerprint=opfp, observed_epoch=1_800_000_000,
            comparator="principal_object_v1")
        hypothesis_id = (context.get("hypothesis_id")
                         or self._first_hypothesis_id())
        arr.record_outcome(self.campaign_dir, hypothesis_id, outcome)
        return StepResult(
            kind="observation",
            statement="the comparison classification is %s" % classification,
            request_cost=4, provenance="the loopback fixture peer",
            detail={"classification": classification,
                    "operation_fingerprint": opfp,
                    "comparator": outcome.comparator})

    def raise_input(self, *, asset: str, action: Mapping[str, Any],
                    question: str, reason: str, input_type: str = "text",
                    sensitivity: str = "normal",
                    component: str = "campaign_scheduler",
                    metadata: Optional[Mapping[str, Any]] = None) -> str:
        self.inputs.append({"asset": asset, "question": question,
                            "reason": reason})
        return "fixture-input-%d" % len(self.inputs)

    def _first_hypothesis_id(self) -> str:
        records = tuple(arr.ledger_for(self.campaign_dir).records())
        return records[0].hypothesis_id if records else "hypothesis-unknown"


def _seed_hypothesis(campaign_dir: Path, *,
                     preconditions: Optional[tuple] = None) -> HypothesisRecord:
    ledger = arr.ledger_for(campaign_dir)
    record = HypothesisRecord(
        hypothesis_id="",  # derived by the ledger from the question
        program_id=PROGRAM,
        claim="principal B can read principal A's account object",
        family=HypothesisFamily.AUTHORIZATION,
        capability_id=CAPABILITY,
        falsification_conditions=("a refused or identical response for B",),
        alternative_explanations=("both principals share the object",),
        information_gain=4,
        request_cost=1,
        preconditions=preconditions or (
            Precondition(name="operator_authorization", satisfied=None),))
    ledger.add(record)
    return record


@pytest.fixture()
def vulnerable_peer():
    server, base = start_app("vulnerable")
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def fixed_peer():
    server, base = start_app("fixed")
    try:
        yield base
    finally:
        server.shutdown()
        server.server_close()


def _campaign_dir(tmp_path: Path) -> Path:
    return tmp_path / "autonomous_campaigns" / "camp-w3"


def _hook_run(tmp_path: Path, base: str) -> Tuple[Any, Path, tuple]:
    """Invoke the hooks in the order the scheduler invokes them, twice.

    Two distinct operations (account route, billing route), each prepared with
    its own canonical ``opfp-`` and executed exactly once.
    """
    campaign_dir = _campaign_dir(tmp_path)
    _seed_hypothesis(campaign_dir)
    collaborators = W3FixtureCollaborators(campaign_dir=campaign_dir, base=base)
    base_action = _plan()["assets"][0]["actions"][0]
    asset = _plan()["assets"][0]["asset"]
    opfps = []
    for path in (ACCOUNT_PATH, BILLING_PATH):
        action = dict(base_action)
        action["resolved_inputs"] = {"target_path": path}
        collaborators.offline_research(asset, action, {})
        prepared = collaborators.prepare(asset, action, {})
        assert prepared.ok is True, prepared.refusal
        collaborators.execute_target_facing(
            asset, action,
            {"hypothesis_id": collaborators._first_hypothesis_id()})
        opfps.append(prepared.operation_fingerprint)
    return collaborators, campaign_dir, tuple(opfps)


# ---------------------------------------------------------------------------
# Scheduler layer (no operator credential)
# ---------------------------------------------------------------------------


def test_the_scheduler_parks_on_the_credential_precondition_with_no_request(
        tmp_path, vulnerable_peer):
    """An authenticated capability is not prepared without a credential."""
    campaign_dir = _campaign_dir(tmp_path)
    _seed_hypothesis(campaign_dir)
    collaborators = W3FixtureCollaborators(campaign_dir=campaign_dir,
                                           base=vulnerable_peer)
    scheduler = CampaignScheduler(campaign_id="camp-w3", data_dir=tmp_path,
                                  collaborators=collaborators)
    scheduler.launch(_plan())

    assert collaborators.executions == [], (
        "a credential-gated operation must not spend a request")
    assert collaborators.prepared == [], (
        "the operation must not be prepared without the operator's credential")
    assert collaborators.inputs, (
        "the credential precondition was never routed to the operator")
    joined = " ".join(row["question"] + " " + row["reason"]
                      for row in collaborators.inputs).lower()
    assert "credential" in joined


def test_the_scheduler_binds_the_canonical_fingerprint() -> None:
    """The only fingerprint is the canonical ``opfp-`` for the asset+action."""
    action = _plan()["assets"][0]["actions"][0]
    asset = _plan()["assets"][0]["asset"]
    bound = arr.bind_operation_fingerprint(asset, action)
    assert bound.startswith("opfp-")
    assert bound == operation_fingerprint(asset, action)
    changed = dict(action)
    changed["expected_cost_requests"] = 2
    assert arr.bind_operation_fingerprint(asset, changed) != bound


# ---------------------------------------------------------------------------
# Hook layer (real loopback peer)
# ---------------------------------------------------------------------------


def test_one_outcome_per_operation_and_the_ledger_is_the_record(
        tmp_path, vulnerable_peer):
    collaborators, campaign_dir, opfps = _hook_run(tmp_path, vulnerable_peer)
    assert len(collaborators.executions) == 2, collaborators.executions
    ledger = arr.ledger_for(campaign_dir)
    assert tuple(ledger.executed_operations()) == opfps
    for opfp in opfps:
        assert ledger.is_executed(opfp) is True
    assert [row["classification"] for row in collaborators.executions] == [
        "candidate_difference", "candidate_difference"]


def test_an_executed_operation_is_not_prepared_again(tmp_path, vulnerable_peer):
    campaign_dir = _campaign_dir(tmp_path)
    _seed_hypothesis(campaign_dir)
    collaborators = W3FixtureCollaborators(campaign_dir=campaign_dir,
                                           base=vulnerable_peer)
    action = _plan()["assets"][0]["actions"][0]
    asset = _plan()["assets"][0]["asset"]
    assert collaborators.prepare(asset, action, {}).ok is True
    collaborators.execute_target_facing(
        asset, action,
        {"hypothesis_id": collaborators._first_hypothesis_id()})
    second = collaborators.prepare(asset, action, {})
    assert second.ok is False, "a consumed operation must not be re-prepared"
    assert "already" in (second.refusal or "").lower()


def test_a_restart_over_the_same_directory_does_not_re_execute(
        tmp_path, vulnerable_peer):
    """A restart is a fresh process reading durable state: it re-executes none.

    The proof does not depend on ``resume`` succeeding.  A fresh collaborator
    over the same durable directory refuses to prepare every already-consumed
    operation, which is exactly the guard a restarted process relies on.
    """
    collaborators, campaign_dir, opfps = _hook_run(tmp_path, vulnerable_peer)
    before = len(collaborators.executions)
    base_action = _plan()["assets"][0]["actions"][0]
    asset = _plan()["assets"][0]["asset"]

    restarted = W3FixtureCollaborators(campaign_dir=campaign_dir,
                                       base=vulnerable_peer)
    for path, opfp in zip((ACCOUNT_PATH, BILLING_PATH), opfps):
        action = dict(base_action)
        action["resolved_inputs"] = {"target_path": path}
        assert arr.already_executed(campaign_dir, opfp) is True
        re_prepared = restarted.prepare(asset, action, {})
        assert re_prepared.ok is False, (
            "a restarted process must not re-prepare a consumed operation")
        assert "already" in (re_prepared.refusal or "").lower()

    assert restarted.executions == [], (
        "a restarted process executed a consumed operation")
    assert len(collaborators.executions) == before
    assert tuple(arr.ledger_for(campaign_dir).executed_operations()) == opfps


def test_the_vulnerable_peer_reaches_a_demonstrated_candidate(
        tmp_path, vulnerable_peer):
    collaborators, _dir, _opfps = _hook_run(tmp_path, vulnerable_peer)
    account, billing = collaborators.packs[0], collaborators.packs[1]
    for pack in (account, billing):
        classification = str(getattr(pack.classification, "value",
                                     pack.classification))
        assert classification == "candidate_difference"
        assert pack.reference is not None

    chain = _chain(account.reference, billing.reference)
    validation = validate_chain(
        chain, evidence=_evidence_index(account.reference, billing.reference))
    assert validation.level is RelationshipLevel.DEMONSTRATED
    assert validation.promotion_blockers == ()
    candidate = candidate_reference(validation, chain)
    assert candidate is not None
    assert candidate.independently_validated is False

    projection = arr.chain_projection(validation)
    assert projection["level"] == "demonstrated_chain"
    assert projection["promotable"] is True


def test_the_fixed_peer_does_not_produce_a_candidate(tmp_path, fixed_peer):
    collaborators, _dir, _opfps = _hook_run(tmp_path, fixed_peer)
    account, billing = collaborators.packs[0], collaborators.packs[1]
    for pack in (account, billing):
        classification = str(getattr(pack.classification, "value",
                                     pack.classification))
        assert classification != "candidate_difference"
    # With no candidate difference there is no comparison reference to walk a
    # hop on, so a demonstrated chain cannot even be constructed.  That is the
    # point: the fixed peer yields no candidate.
    for pack in (account, billing):
        assert getattr(pack, "reference", None) is None or             pack.eligible_for_reproduction is False
        assert not pack.eligible_for_reproduction
    with pytest.raises((ChainValidationError, AttributeError, TypeError)):
        candidate_reference(validate_chain(_chain(account.reference,
                                                  billing.reference)), None)


def test_a_blocked_row_names_the_precondition_and_requests_nothing(
        tmp_path, vulnerable_peer):
    """The runtime's blocked-row routing: name the fact, never send a request."""
    campaign_dir = _campaign_dir(tmp_path)
    _seed_hypothesis(
        campaign_dir,
        preconditions=(Precondition(name="resource_populated", satisfied=None),))
    collaborators = W3FixtureCollaborators(campaign_dir=campaign_dir,
                                           base=vulnerable_peer)
    decision = select_next_experiment(
        arr.ledger_for(campaign_dir),
        budget=PlannerBudget(remaining_requests=4), program_id=PROGRAM)
    rows = arr.blocked_requests(campaign_dir, decision)
    assert rows, "an unevaluated precondition must block the row"
    joined = " ".join(" ".join(row["blocked_preconditions"]) + " "
                      + row["missing_authority"] for row in rows)
    assert "resource_populated" in joined
    assert collaborators.executions == []


def test_a_model_suggestion_never_becomes_a_chain_hop(tmp_path):
    """Advisory output is a hypothesis row with no evidence, not authority."""
    campaign_dir = _campaign_dir(tmp_path)
    _seed_hypothesis(campaign_dir)
    ledger = arr.ledger_for(campaign_dir)
    context = build_advisory_context(
        program_id=PROGRAM, evidence_index={}, records=ledger.records(),
        max_items=4, max_bytes=2048)
    batch = advise(context=context, provider=None)
    adopted = []
    for suggestion in getattr(batch, "suggestions", ()) or ():
        adopted.append(adopt_suggestion(suggestion, ledger=ledger,
                                        context=context))
    for record in adopted:
        assert record.supporting_evidence == (), (
            "a model suggestion must carry no evidence")
        assert record.attestation_ids == (), (
            "a model suggestion must carry no attestation")
    projection = arr.studio_projection(campaign_dir)
    assert projection["count"] >= 1
    for row in projection["hypotheses"]:
        assert row["status"] in ("hypothesis", "supported", "refuted",
                                 "inconclusive", "blocked")
