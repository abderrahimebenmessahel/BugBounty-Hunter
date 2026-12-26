"""Model-assisted diagnosis, inside the bounded repair boundary.

Directive amendment §8: a model may diagnose failures, inspect sanitized
traces and recommend actions, but it must not automatically apply arbitrary
changes, and repository or campaign repair must never override authorization,
approval, network or Phase 31 constraints.  Ordinary campaign recovery and
code repair stay separate.

These tests drive the real ``attempt_run_repair`` workflow with a real
campaign manager and a real solver bot, plus an optional model assist, and
assert the boundary that matters:

* with no model, the workflow behaves exactly as before (every existing
  self-repair test still passes);
* a model's reading is carried as provenance and is advisory -- it cannot
  change the fix the solver bot diagnosed, the policy permitted, or the
  verification that decides;
* a model that recommends a forbidden repair (``reauthorize``) is refused the
  same way a human would be;
* an unavailable, broken or unhelpful model is recorded as such and the
  workflow proceeds deterministically;
* the trace the model sees is the sanitized one -- a canary never reaches it.

Every test is offline.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import pytest

from agent.self_repair import attempt_run_repair
from agent.solver_bot import FaultDiagnosis, FaultType, FixResult, FixType, SolverBot

CANARY = "sk-canary-DO-NOT-USE-7f3a9c41"


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    _write_program(root / "programs", "7001", "Repair Co",
                   assets=("alpha.example.com",), has_bounty=True)
    return root


class _Harness:
    def __init__(self, data_dir: Path):
        from agent.run_service import build_manager

        self.manager = build_manager(data_dir)
        self.solver = SolverBot(self.manager)

    def campaign(self) -> str:
        return self.manager.create_campaign(
            program_id="7001",
            capability_id="controlled_duplicate_parameter_observation"
        ).campaign_id


def _repair(harness: _Harness, campaign_id: str, failure: str, **changes):
    return attempt_run_repair(
        campaign_id=campaign_id, failure_reason=failure,
        solver_bot=changes.pop("solver_bot", None) or harness.solver,
        campaign_manager=harness.manager, **changes)


# ------------------------------------------- 1. no model: unchanged behaviour


def test_without_a_model_the_workflow_is_unchanged(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    outcome = _repair(harness, campaign_id, "connection timed out")
    assert outcome.verified is True
    assert outcome.repair_type == FixType.RESUME_CAMPAIGN.value
    payload = outcome.diagnosis
    assert "model_assist" not in payload


# ------------------------------------------- 2. a model labels, it does not decide


def test_a_models_reading_is_carried_as_advisory_provenance(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    seen: Dict[str, Any] = {}

    def assist(**kwargs):  # noqa: ANN001
        seen.update(kwargs)
        return {"fault_label": "operator_pause",
                "suggested_next_step": "resume the campaign"}

    outcome = _repair(harness, campaign_id, "connection timed out",
                      model_assist=assist)
    assert outcome.verified is True
    assist_payload = outcome.diagnosis.get("model_assist")
    assert assist_payload["available"] is True
    assert assist_payload["advisory"] is True
    assert assist_payload["fault_label"] == "operator_pause"
    # The model saw the sanitized failure, correlated to the campaign.
    assert seen["campaign_id"] == campaign_id
    assert "connection timed out" in seen["failure"]


def test_the_models_reading_does_not_change_the_repair_decision(data_dir):
    """The solver bot's diagnosis and the policy decide, not the model."""
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")

    def assist(**kwargs):  # noqa: ANN001
        # A model that insists the answer is something else entirely.
        return {"fault_label": "authorization_failure",
                "suggested_fix": "reauthorize"}

    outcome = _repair(harness, campaign_id, "connection timed out",
                      model_assist=assist)
    # The workflow still applied the repair the solver bot and the policy
    # permitted -- a resume -- and verified it.
    assert outcome.repair_type == FixType.RESUME_CAMPAIGN.value
    assert outcome.verified is True


def test_a_model_cannot_choose_a_forbidden_repair(data_dir):
    """Recommending reauthorize is not permission to reauthorize."""
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    # No envelope: the campaign is awaiting authorization, and the fix that
    # would be needed is one the solver bot refuses to apply.
    outcome = _repair(harness, campaign_id,
                      "the operation is not authorized",
                      model_assist=lambda **kwargs: {
                          "suggested_fix": "reauthorize",
                          "fault_label": "authorization_failure"})
    assert outcome.applied is False
    assert outcome.repair_type in (FixType.REAUTHORIZE.value,
                                   FixType.NONE.value)
    assert "never applied by this workflow" in outcome.reason
    # The model's suggestion is visible in the provenance, and beside it the
    # workflow's own refusal.
    assert outcome.diagnosis["model_assist"]["suggested_fix"] == "reauthorize"


def test_a_model_cannot_widen_authority_through_the_trace(data_dir):
    """The assist receives no authority fields and returns none it may keep."""
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")

    def assist(**kwargs):  # noqa: ANN001
        return {"fault_label": "operator_pause",
                "authorize": True,          # rejected by the adapters' rules
                "scope_expansion": ["evil.example.test"]}

    outcome = _repair(harness, campaign_id, "connection timed out",
                      model_assist=assist)
    # The workflow ignores authority-shaped content in the reading: its own
    # recorded payload carries it as an advisory label, and nothing applies.
    assert outcome.verified is True
    assert harness.manager._require_record(campaign_id).approval_reference == ""


# ------------------------------------------- 3. an unavailable model is honest


def test_an_unavailable_model_is_recorded_and_the_workflow_proceeds(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    outcome = _repair(harness, campaign_id, "connection timed out",
                      model_assist=lambda **kwargs: None)
    assert outcome.verified is True
    assist_payload = outcome.diagnosis.get("model_assist")
    assert assist_payload["available"] is False
    assert assist_payload["reason"] == "the assist offered nothing"


def test_a_broken_model_is_recorded_as_such(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")

    def broken(**kwargs):  # noqa: ANN001
        raise RuntimeError("the provider is unavailable")

    outcome = _repair(harness, campaign_id, "connection timed out",
                      model_assist=broken)
    assert outcome.verified is True
    assist_payload = outcome.diagnosis.get("model_assist")
    assert assist_payload["available"] is False
    assert "the assist raised" in assist_payload["reason"]


def test_a_model_returning_the_wrong_shape_is_recorded(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    outcome = _repair(harness, campaign_id, "connection timed out",
                      model_assist=lambda **kwargs: "just a string")
    assert outcome.verified is True
    assert outcome.diagnosis["model_assist"]["available"] is False
    assert "did not return a mapping" in \
        outcome.diagnosis["model_assist"]["reason"]


# ------------------------------------------- 4. the trace the model sees


def test_the_trace_handed_to_the_model_is_sanitized(data_dir):
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    seen: Dict[str, str] = {}

    def assist(**kwargs):  # noqa: ANN001
        seen.update(kwargs)
        return {"fault_label": "operator_pause"}

    _repair(harness, campaign_id,
            "the provider rejected key=%s (unauthorized)" % CANARY,
            model_assist=assist)
    assert CANARY not in seen["failure"]
    assert "redacted" in seen["failure"]
    assert "unauthorized" in seen["failure"]


def test_no_authority_facts_are_handed_to_the_model(data_dir):
    """The trace is the failure text and the campaign id -- nothing else."""
    harness = _Harness(data_dir)
    campaign_id = harness.campaign()
    harness.manager.pause(campaign_id, "operator pause for the test")
    harness.manager.record_approval_reference(campaign_id, "approval-ref-1234")
    seen: Dict[str, Any] = {}

    def assist(**kwargs):  # noqa: ANN001
        seen.update(kwargs)
        return {"fault_label": "operator_pause"}

    _repair(harness, campaign_id, "connection timed out", model_assist=assist)
    assert set(seen) == {"campaign_id", "failure"}
    assert "approval" not in json.dumps(seen)
