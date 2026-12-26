"""The credential-reference request and answer flow.

The operator's GUI requirement from the 2026-11-06 Box BB cycle: when a
campaign needs a credential it ASKS through the GUI's input-request field,
and the operator fills it.  The material never enters campaign state --
the operator supplies an opaque REFERENCE name, the credential stays in
their secure configuration, and the existing execution machinery
(``agent/authenticated_execution_context``) resolves it.

What this locks in:

* a credential-gated action raises ONE campaign-level
  ``credential_reference`` question and parks the operation in
  ``waiting_for_input`` -- resumable, never terminal;
* the answer accepts the opaque reference grammar
  (``credential-ref-X`` and its siblings) and refuses a secret-shaped
  answer rather than storing it;
* the recorded reference lands in the campaign's plan as
  ``operator_credential_reference``;
* one reference serves the whole campaign, so a second gated operation
  reuses it rather than asking again.

Note on the planner: the credentialed capabilities are not yet PLANNED
(``rank_capabilities_for_asset`` excludes them), which is the documented
KNOWN LIMITATION in ``agent/campaign_planner.py`` -- including them changes
11 campaign-lifecycle expectations.  This file exercises the request/answer
machinery directly, so it is proven independent of that decision.

Offline throughout: no request is issued here.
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

from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, CampaignScheduler, CoverageState,
    SchedulerCollaborators)

CREDENTIALED = "controlled_authenticated_endpoint_observation"

_ACTION = {
    "capability_id": CREDENTIALED,
    "resolved_inputs": {"target_path": "/api/v2/users"},
    "objective": "observe the authenticated endpoint",
    "expected_cost_requests": 1,
    "execution_class": "class_3_target_facing_execution",
}

_PLAN = {
    "assets": [{"asset": "api.box.com", "actions": [dict(_ACTION)]}],
    "budget": {"campaign_request_limit": 16,
               "campaign_requests_spent": 0,
               "per_asset_requests": 4},
    "mode": "comprehensive", "program_id": "42006",
    "program_name": "Box BB", "scope_fingerprint": "box-scope",
    "schema_version": "bbh-campaign-plan-v1",
}


class _Recording(SchedulerCollaborators):
    """A collaborator that records what the scheduler asked it."""

    def __init__(self) -> None:
        self.questions: List[Dict[str, Any]] = []

    def raise_input(self, *, asset: str, action: Mapping[str, Any],
                    question: str, reason: str,
                    input_type: str = "text",
                    sensitivity: str = "normal",
                    component: str = "campaign_scheduler",
                    metadata: Optional[Mapping[str, Any]] = None) -> str:
        self.questions.append({"asset": asset, "question": question,
                               "reason": reason,
                               "metadata": dict(metadata or {})})
        return "ireq-credential-fixture-%d" % (len(self.questions) + 1)


def _launched(tmp: Path, collaborators: Any) -> CampaignScheduler:
    scheduler = CampaignScheduler(campaign_id="camp-cred-fixture",
                                  data_dir=tmp,
                                  collaborators=collaborators)
    scheduler.launch(json.loads(json.dumps(_PLAN)))
    return scheduler


def _coverage_of(state: Any, asset: str) -> AssetCoverage:
    return next(c for c in state.coverage if c.asset == asset)


def _asked(scheduler: CampaignScheduler) -> Any:
    """Ask for the credential reference and return the persisted state."""
    state = scheduler.load_state()
    coverage = _coverage_of(state, "api.box.com")
    result = scheduler._prepare_and_approve(
        state, coverage.asset, json.loads(json.dumps(_ACTION)), coverage)
    scheduler._persist(result)
    return result


def test_a_credential_gated_action_asks_for_the_reference() -> None:
    scheduler = _launched(Path(tempfile.mkdtemp()), _Recording())
    state = scheduler.load_state()
    assert scheduler._credential_gated(_ACTION) is True
    assert scheduler._credential_reference_of(state) == ""
    coverage = _coverage_of(state, "api.box.com")
    result = scheduler._prepare_and_approve(
        state, coverage.asset, json.loads(json.dumps(_ACTION)), coverage)
    questions = [q for q in scheduler.collaborators.questions
                 if "credential" in q["question"]]
    assert questions, "the campaign never asked for the credential"
    assert questions[0]["asset"] == ""
    pending = [r for r in result.input_requests
               if r.get("question_kind") == "credential_reference"]
    assert pending and pending[0]["status"] == "pending"
    assert any(p.get("purpose") == "credential_reference"
               for p in result.parked)
    assert coverage.state == CoverageState.WAITING_INPUT.value
    # The operation does NOT proceed: no approval was recorded.
    assert not any(a.get("status") == "approved"
                   for a in result.approvals)
    # And the campaign stays resumable, never terminal.
    assert result.status != "completed"
    assert result.status != "blocked"


def test_the_answer_records_the_opaque_reference_and_refuses_secrets() -> None:
    scheduler = _launched(Path(tempfile.mkdtemp()), _Recording())
    result = _asked(scheduler)
    request_id = result.input_requests[-1]["request_id"]
    answered = scheduler.answer_input(
        request_id, {"credential_reference": "credential-ref-box-bb"})
    recorded = answered.plan.get("operator_credential_reference")
    assert recorded is not None
    assert recorded["credential_reference"] == "credential-ref-box-bb"
    assert scheduler._credential_reference_of(answered) == \
        "credential-ref-box-bb"
    # The credential itself is refused, never stored.
    for secret in ("synthetic-fixture-password-not-a-secret",
                   "fixture-user@example.invalid:password",
                   "Bearer abc.def.ghi"):
        with pytest.raises(ValueError):
            scheduler.answer_input(request_id,
                                   {"credential_reference": secret})
        assert "synthetic-fixture-password-not-a-secret" not in json.dumps(answered.plan)


def test_one_reference_serves_the_whole_campaign() -> None:
    scheduler = _launched(Path(tempfile.mkdtemp()), _Recording())
    result = _asked(scheduler)
    request_id = result.input_requests[-1]["request_id"]
    answered = scheduler.answer_input(
        request_id, {"credential_reference": "credential-ref-box-bb"})
    scheduler.collaborators = _Recording()
    coverage = _coverage_of(answered, "api.box.com")
    scheduler._prepare_and_approve(
        answered, coverage.asset, json.loads(json.dumps(_ACTION)), coverage)
    assert not any("credential" in q["question"]
                   for q in scheduler.collaborators.questions), \
        "the campaign asked a second time for a reference it already has"
    assert coverage.state != CoverageState.WAITING_INPUT.value
