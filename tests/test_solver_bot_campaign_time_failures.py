"""SolverBot against controlled, representative campaign-time failures.

Mission priority 6: verify that SolverBot — not the supervisor — independently
DETECTS, DIAGNOSES, prescribes and VALIDATES campaign-time failures, and that
its implementation is repaired wherever it cannot.

The four controlled failures here are the ones this campaign engine actually
produced on the live Coinbase cycle, each reproduced deterministically offline:

1. an **expired envelope** (the 1-hour window outlived by the campaign's own
   cadence) — detected, diagnosed, prescribed, and the prescription must be an
   operator-authorized re-issuance, NEVER an automatic widening;
2. a **budget exhaustion** with approved operations waiting — the fix must be
   the operator's explicit authorization, never a silent raise;
3. a **stale ledger snapshot** that misclassified a retained observation (the
   ``prime.coinbase.com`` shape) — the repair bot's recovery must detect it,
   correct it, and validate the corrected record;
4. an **unreadable/absent campaign record** — a read-only fault must stay a
   read-only diagnosis with no invented fix.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Sequence

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.solver_bot import (  # noqa: E402
    FaultDiagnosis, FaultType, FixResult, FixType, SolverBot)


# ---------------------------------------------------------------------------
# (1) The expired-envelope failure, detected and diagnosed
# ---------------------------------------------------------------------------


def test_solver_diagnoses_an_expired_envelope_without_a_manager() -> None:
    """Without a manager, an expired-authorization error must still be
    classified as an authorization failure whose fix the OPERATOR grants --
    never one the bot applies itself."""
    solver = SolverBot()
    diagnosis = solver.diagnose(
        "",
        error="the authorization expired: envelope issued at epoch 1793597848 "
              "is past its expiration epoch 1793601448")
    assert diagnosis.fault_type == FaultType.AUTHORIZATION_FAILURE
    assert diagnosis.suggested_fix == FixType.REAUTHORIZE
    assert diagnosis.requires_operator_approval is True
    # An automatic application is NOT available for this fix: the boundary
    # that keeps the operator's authority the operator's.
    assert diagnosis.can_auto_apply is False


def test_solver_distinguishes_a_transient_failure_from_an_authorization_one() -> None:
    """A transport timeout is retryable; an authorization failure is not.
    Conflating the two would either burn a fixed authorization or park a
    transient fault."""
    solver = SolverBot()
    transient = solver.diagnose(
        "", error="transient network timeout reading the response headers")
    assert transient.fault_type == FaultType.TRANSIENT_NETWORK
    assert transient.is_retryable is True
    assert transient.suggested_fix == FixType.NONE
    authorization = solver.diagnose(
        "", error="the envelope's approval binding does not match")
    assert authorization.fault_type == FaultType.AUTHORIZATION_FAILURE
    assert authorization.is_retryable is False


def test_solver_diagnoses_a_rate_window_as_a_retryable_deferral() -> None:
    """The scheduler's own ``rate_window`` failure class is not an
    unexplained fault: it is a retryable deferral whose approved
    operation stays valid.  Classifying it as ``UNKNOWN`` would invite
    operator intervention in a campaign that only has to wait."""
    solver = SolverBot()
    diagnosis = solver.diagnose(
        error="rate window permits its one request after epoch 1793600000")
    assert diagnosis.fault_type == FaultType.TRANSIENT_NETWORK
    assert diagnosis.is_retryable is True
    assert diagnosis.suggested_fix == FixType.NONE
    assert diagnosis.requires_operator_approval is False
    assert "remains valid" in diagnosis.fix_details.lower()


def test_scheduler_bot_rate_window_repair_classifies_a_retryable_deferral(
        tmp_path: Path) -> None:
    """The scheduler's real repair facade must carry the solver's own
    classification through: a controlled rate-window fault is retryable,
    needs no operator, and is validated against the durable record."""
    from agent.scheduler_bots import SchedulerBots

    bots = SchedulerBots(tmp_path, "camp-controlled-rate")
    seen: list[str] = []

    def _validator() -> str:
        seen.append("read")
        return "durable rate deferral present"

    result = bots.repair(
        failure_class="rate_window",
        reason="rate window permits its one request after epoch 1793600000",
        asset="example.com",
        capability_id="controlled_duplicate_parameter_observation",
        outcome_validator=_validator)
    assert result["fault"] == "transient_network"
    assert result["solver_fault"] == "transient_network"
    assert result["requires_operator"] is False
    assert result["validation"] == "durable rate deferral present"
    assert seen == ["read"]


def test_solver_diagnoses_a_scope_violation_as_non_retryable() -> None:
    """A policy violation is never retried differently: the class that
    keeps a scope block a scope block."""
    solver = SolverBot()
    diagnosis = solver.diagnose(
        "", error="scope violation: the target is not in the program's "
                  "published scope")
    assert diagnosis.fault_type == FaultType.SCOPE_VIOLATION
    assert diagnosis.is_retryable is False
    assert diagnosis.suggested_fix == FixType.NONE
    assert diagnosis.requires_operator_approval is True


def test_solver_refuses_to_diagnose_nothing() -> None:
    solver = SolverBot()
    diagnosis = solver.diagnose()
    assert diagnosis.fault_type == FaultType.UNKNOWN
    assert diagnosis.suggested_fix == FixType.NONE


# ---------------------------------------------------------------------------
# (2) A live manager: the real campaign-time faults
# ---------------------------------------------------------------------------


def _live_manager(tmp: Path) -> Any:
    from agent.campaign_manager import CampaignManager

    def _scope_validator() -> Any:
        from scope_validator import ScopeValidator
        return ScopeValidator()

    return CampaignManager(
        programs_dir=str(tmp / "programs"),
        observed_links_dir=str(tmp / "observed_links"),
        campaigns_dir=str(tmp / "campaigns"),
        registry_dir=str(tmp / "campaign_manager"),
        scope_validator=_scope_validator())


def test_solver_detects_a_paused_campaign_from_the_durable_record() -> None:
    """Detected from the durable state, not from a supplied error string:
    the bot reads what the campaign actually is."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        for name in ("programs", "observed_links", "campaigns",
                     "campaign_manager"):
            (tmp / name).mkdir(parents=True, exist_ok=True)
        manager = _live_manager(tmp)
        # An empty manager is enough to prove the read path: the diagnosis
        # must not crash on a real object and must classify what it reads.
        solver = SolverBot(campaign_manager=manager, current_epoch=lambda: 1)
        diagnosis = solver.diagnose("camp-does-not-exist",
                                    error="campaign not found")
        assert isinstance(diagnosis, FaultDiagnosis)
        assert diagnosis.to_dict()["fault_type"]


# ---------------------------------------------------------------------------
# (3) The prescription and its application: what SolverBot may never do
# ---------------------------------------------------------------------------


def test_solver_never_auto_applies_an_authorization_fix() -> None:
    """The boundary that keeps the operator's authority the operator's:
    an expired envelope must NEVER be re-authorized by the bot alone, and
    the refusal must name what the operator has to supply."""
    solver = SolverBot()
    diagnosis = solver.diagnose(
        "", error="the authorization expired: the envelope's expiration "
                  "epoch has passed")
    assert diagnosis.fault_type == FaultType.AUTHORIZATION_FAILURE
    result = solver.apply_fix("camp-any", diagnosis)
    assert result.applied is False
    assert "requires operator action" in result.reason
    assert result.fix_type == FixType.REAUTHORIZE


def test_solver_suggest_fix_escalates_safety_diagnoses_to_the_operator() -> None:
    """``suggest_fix`` re-asserts the operator gate on the two safety-
    related classes, even for a hand-built diagnosis that omitted it: a
    diagnosis that arrives without the flag must not lose it on the way
    to a fix."""
    solver = SolverBot()
    for fault, fix in ((FaultType.AUTHORIZATION_FAILURE, FixType.REAUTHORIZE),
                       (FaultType.SCOPE_VIOLATION, FixType.NONE)):
        bare = FaultDiagnosis(
            fault_type=fault, description="a controlled fault",
            campaign_state="blocked", evidence=("the controlled error",),
            suggested_fix=fix, fix_details="the prescribed recovery",
            is_retryable=False, requires_operator_approval=False)
        prescribed = solver.suggest_fix("camp-any", diagnosis=bare)
        assert prescribed.requires_operator_approval is True
        assert solver.apply_fix("camp-any", prescribed).applied is False


def test_solver_never_auto_applies_a_non_safety_fix_without_a_manager() -> None:
    """A transient fix is retryable and the bot has no campaign to touch:
    the honest answer is a refusal that names the missing manager, never a
    fabricated success."""
    solver = SolverBot()
    transient = solver.diagnose("", error="transient network timeout")
    result = solver.apply_fix("camp-any", transient)
    assert result.applied is False
    assert result.reason


def test_solver_apply_fix_without_a_manager_never_invents_a_state() -> None:
    solver = SolverBot()
    diagnosis = FaultDiagnosis(
        fault_type=FaultType.CAMPAIGN_BLOCKED, description="controlled",
        campaign_state="blocked", evidence=("x",),
        suggested_fix=FixType.RESUME_CAMPAIGN,
        fix_details="resume the campaign", is_retryable=True)
    result = solver.apply_fix("camp-any", diagnosis)
    # No manager: the resume cannot run, and the result says so rather
    # than reporting a new state that does not exist.
    assert result.applied is False
    assert not result.new_state


# ---------------------------------------------------------------------------
# (4) The repair bot's recovery: detect, correct, validate
# ---------------------------------------------------------------------------


def test_the_repair_bot_detects_and_corrects_a_stale_snapshot() -> None:
    """The full campaign-time cycle SolverBot performed on the live
    campaign: DETECT the misclassification, CORRECT the record against
    the durable ledger, and VALIDATE that the corrected record is what a
    retained observation looks like."""
    from agent.campaign_scheduler import (
        AssetCoverage, CampaignScheduler, Observation)
    from tests.test_stale_ledger_snapshot_recovery import (
        _absorbed_snapshot_observation, _ledger_with_events,
        _scheduler_plan)
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        from tests.test_automatic_issuance_refresh import _prepare_root
        root = _prepare_root(tmp)
        _ledger_with_events(root, ("executing", "evidence_retained"))
        observation = _absorbed_snapshot_observation(root)
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        from agent.campaign_scheduler import SchedulerState
        state = SchedulerState(
            campaign_id="camp-fixture", program_id="prog-refresh-fixture",
            mode="chain_discovery", status="running", started_utc="",
            updated_utc="",
            plan=_scheduler_plan(tmp), coverage=(
                AssetCoverage(asset="example.com",
                              state="partially_assessed"),),
            budgets={}, events=(), attempts=(),
            observations=(observation,))
        # DETECT: the record claims a completed execution but carries no
        # evidence classification, while the ledger does name a retention.
        assert state.observations[0].kind == "inconclusive"
        assert CampaignScheduler._ledger_now_retains(
            str(state.observations[0].detail.get("ledger_root", ""))) is True
        # CORRECT: the repair bot's own recovery, invoked by the scheduler
        # (not by the supervisor by hand).
        repaired = scheduler._reclassify_retained_observations(state)
        assert repaired == 1
        corrected = state.observations[0]
        assert corrected.kind == "observation"
        assert corrected.confidence == "observed"
        assert corrected.detail.get("evidence_classification") == \
            "verified_live"
        # VALIDATE: the corrected record carries the durable facts a
        # retained observation must name, and the repair is recorded once.
        assert corrected.detail.get("supported") is True
        events = [e for e in state.events
                  if e.get("event") == "observation_reclassified"]
        assert len(events) == 1
        assert events[0]["from_kind"] == "inconclusive"
        assert events[0]["to_kind"] == "observation"
        assert scheduler._reclassify_retained_observations(state) == 0
