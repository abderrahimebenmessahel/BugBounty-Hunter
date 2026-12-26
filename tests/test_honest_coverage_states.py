"""Honest coverage states: inconclusive must never become "tested".

The live Logitech campaign reached 36/36 ``assessed_no_supported_finding``
with 36 ``inconclusive`` observations and zero retained evidence.  That is
the translation the operator's Phase 9 acceptance criteria forbid: a campaign
may not turn "planned" into "executed", "approved" into "executed",
"inconclusive" into "tested", or a "missing prerequisite" into a negative
finding.

What this file locks in:

* an asset whose every request-issuing observation was inconclusive closes as
  ``tested_inconclusive``, not ``assessed_no_supported_finding``;
* an asset with retained evidence keeps the negative conclusion;
* a confirmed finding is never downgraded by exhaustion;
* the campaign's completion reason states what was established and what was
  not, rather than only that the loop stopped.

Offline throughout.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_scheduler import (  # noqa: E402
    CampaignScheduler, CampaignStatus, CoverageState,
    SchedulerCollaborators, SchedulerState, _completion_reason,
    _honest_asset_state)

EPOCH = 1_794_357_683.0


class _Noop(SchedulerCollaborators):
    pass


def _scheduler(tmp: Path) -> CampaignScheduler:
    return CampaignScheduler(campaign_id="camp-cov", data_dir=tmp,
                             collaborators=_Noop(), clock=lambda: EPOCH)


def _plan(asset: str = "api.example.com") -> Dict[str, Any]:
    return {"assets": [{"asset": asset, "actions": []}],
            "budget": {"campaign_request_limit": 8,
                       "campaign_requests_spent": 0,
                       "per_asset_requests": 4},
            "mode": "coverage", "program_id": "prog-cov",
            "program_name": "Coverage Fixture",
            "scope_fingerprint": "cov-scope",
            "schema_version": "bbh-campaign-plan-v1"}


def _observation(asset: str, kind: str, cost: int = 1) -> Any:
    from agent.campaign_scheduler import Observation
    return Observation(
        observation_id="obs-%s-%s" % (asset, kind), asset=asset,
        capability_id="controlled_duplicate_parameter_observation",
        kind=kind, statement="a %s observation" % kind,
        provenance="authorized execution", confidence="observed",
        request_cost=cost,
        detail={"execution_class": "class_3_target_facing_execution"})


def _state_with(observations: List[Any]) -> SchedulerState:
    with tempfile.TemporaryDirectory() as raw:
        scheduler = _scheduler(Path(raw))
        state = scheduler.launch(_plan())
    state.observations = tuple(observations)
    return state


def _coverage_of(asset: str = "api.example.com") -> Any:
    from agent.campaign_scheduler import AssetCoverage
    return AssetCoverage(asset=asset, state=CoverageState.PLANNED.value)


# -- the gate ----------------------------------------------------------------

def test_an_all_inconclusive_asset_is_not_a_negative_finding() -> None:
    """The Logitech shape: every observation inconclusive, zero retained."""
    state = _state_with([_observation("api.example.com", "inconclusive")
                         for _ in range(3)])
    assert _honest_asset_state(state, _coverage_of()) == \
        CoverageState.TESTED_INCONCLUSIVE.value


def test_an_asset_with_retained_evidence_keeps_the_conclusion() -> None:
    state = _state_with([_observation("api.example.com", "inconclusive"),
                         _observation("api.example.com", "observation")])
    assert _honest_asset_state(state, _coverage_of()) == \
        CoverageState.ASSESSED_NO_SUPPORTED_FINDING.value


def test_a_zero_cost_hypothesis_is_not_evidence() -> None:
    """An offline hypothesis (class 1, cost 0) is not a wire-level test."""
    from agent.campaign_scheduler import Observation
    offline = Observation(
        observation_id="obs-offline", asset="api.example.com",
        capability_id="controlled_workflow_state_observation",
        kind="hypothesis", statement="a contract's hypothesis",
        provenance="capability contract", confidence="hypothesis",
        request_cost=0,
        detail={"execution_class": "class_1_offline_research"})
    state = _state_with([offline, _observation("api.example.com",
                                               "inconclusive")])
    assert _honest_asset_state(state, _coverage_of()) == \
        CoverageState.TESTED_INCONCLUSIVE.value


def test_a_confirmed_finding_is_never_downgraded() -> None:
    state = _state_with([_observation("api.example.com", "inconclusive")])
    coverage = _coverage_of()
    coverage.last_outcome = "confirmed_finding"
    assert _honest_asset_state(state, coverage) == \
        CoverageState.CONFIRMED_FINDING.value


def test_a_request_free_observation_is_not_retained_evidence() -> None:
    """A zero-cost ``observation`` (a no-wire step) is not a test.

    No request means the asset was never assessed; reporting it as
    ``tested_inconclusive`` would still claim a test ran.
    """
    state = _state_with([_observation("api.example.com", "observation",
                                      cost=0)])
    assert _honest_asset_state(state, _coverage_of()) == \
        CoverageState.NOT_ASSESSED.value


# -- the completion reason ---------------------------------------------------

def _state_with_coverage(states: Dict[str, str]) -> SchedulerState:
    with tempfile.TemporaryDirectory() as raw:
        scheduler = _scheduler(Path(raw))
        state = scheduler.launch(_plan())
    from agent.campaign_scheduler import AssetCoverage
    state.coverage = tuple(
        AssetCoverage(asset=asset, state=st) for asset, st in states.items())
    return state


def test_the_completion_reason_names_the_residual_gap() -> None:
    state = _state_with_coverage({"api.example.com":
                                  CoverageState.TESTED_INCONCLUSIVE.value})
    reason = _completion_reason(state)
    assert "tested_inconclusive" in reason
    assert "api.example.com" in reason
    assert "without interpreting the response" in reason


def test_the_completion_reason_admits_a_partially_assessed_asset() -> None:
    state = _state_with_coverage({"api.example.com":
                                  CoverageState.PARTIALLY_ASSESSED.value})
    reason = _completion_reason(state)
    assert "partially assessed" in reason
    assert "api.example.com" in reason


def test_the_completion_reason_does_not_claim_more_than_it_proved() -> None:
    """A fully-evidenced campaign still does not claim security."""
    state = _state_with_coverage({"api.example.com":
                                  CoverageState.
                                  ASSESSED_NO_SUPPORTED_FINDING.value})
    reason = _completion_reason(state)
    assert "secure" not in reason
    assert "residual coverage gaps" in reason


def test_an_unassessed_asset_is_a_named_gap() -> None:
    """An asset that never ran is a gap, and must be named as one.

    ``NOT_ASSESSED`` is neither inconclusive nor partial, so the current
    summary would omit it entirely -- which is how an asset that was never
    tested can disappear from a completion report.
    """
    state = _state_with_coverage({"api.example.com":
                                  CoverageState.NOT_ASSESSED.value,
                                  "www.example.com":
                                  CoverageState.
                                  ASSESSED_NO_SUPPORTED_FINDING.value})
    reason = _completion_reason(state)
    assert "never assessed" in reason, reason
    assert "api.example.com" in reason, reason
