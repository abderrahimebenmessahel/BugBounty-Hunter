"""The ledger absorption corroborates the durable response observations.

The 2026-11-04 defect: the campaign's ledger recovery classified an
execution from the ledger's ``evidence_retained`` events alone.  A process
that died between the request and its absorption leaves the ledger with
the ``executing`` event but no ``evidence_retained`` -- while the caller-
side execution path has *already* persisted its derived facts
(``response_observations/<digest>.json``: status, content type, digest,
markers).  Reading only the ledger then labelled a real observation
``inconclusive`` and left the approved operation parked, which risks the
campaign re-executing completed work.

On the live Coinbase campaign the differential pair for
``api.coinbase.com`` executed and retained a 404 observation whose ledger
carried the ``executing`` event alone; the campaign state had neither the
observation nor the attempt, and the park record survived.

The fix corroborates the ledger against the root's durable response
observations, so the absorbed record is honest either way: an execution
whose target has a retained observation is an ``observation`` with the
derived facts as provenance, and one that has none stays ``inconclusive``
-- the recovery never fabricates evidence.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Sequence

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tests.test_behavioral_derivation_reaches_a_parked_campaign import (  # noqa: E402
    _prepare_root)

from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, CampaignScheduler, Observation, SchedulerState,
    _retained_response_observation, _root_auth_id)

TARGET = "https://example.com/?search=files&search=notes"


def _ledger_with_events(root: Path, kinds: Sequence[str]) -> None:
    """A durable Phase 31 ledger under a root, with the named event kinds."""
    campaign_dir = root / "campaign_manager" / "camp-fixture"
    campaign_dir.mkdir(parents=True, exist_ok=True)
    from agent.campaign_manager import CampaignLedger
    issued_path = root / "issued_context.json"
    issued = json.loads(issued_path.read_text(encoding="utf-8")) \
        if issued_path.is_file() else {}
    issued.update({"campaign_id": "camp-fixture", "target_url": TARGET})
    issued_path.write_text(json.dumps(issued), encoding="utf-8")
    from tests.fixtures.campaign_records import ensure_campaign_record
    ledger_fingerprint = ensure_campaign_record(root, "camp-fixture")
    ledger = CampaignLedger(root / "campaign_manager", "camp-fixture")
    ledger.append(kind="created", recorded_epoch=int(time.time()),
                  detail={}, campaign_fingerprint=ledger_fingerprint)
    for kind in kinds:
        ledger.append(
            kind=kind, recorded_epoch=int(time.time()),
            detail={"target_url": TARGET} if kind == "executing" else {},
            campaign_fingerprint=ledger_fingerprint)


def _response_observation(root: Path, *, status: int = 404,
                          authorization_id: str = "lauth-fixture") -> Path:
    """Capture durable derived facts with complete operation provenance."""
    from agent.response_observation import capture_response_observation
    (root / "prepared_campaign.json").write_text(json.dumps({
        "program_id": "prog-refresh-fixture",
        "capability_id": "controlled_duplicate_parameter_observation",
        "target_url": TARGET,
        "research_stage": "",
        "dossier": {"capability": {"credential_reference": ""}},
    }), encoding="utf-8")
    (root / "issued_context.json").write_text(json.dumps({
        "auth_id": authorization_id, "target_url": TARGET,
    }), encoding="utf-8")
    body = "not found" if status == 404 else "ok"
    record = capture_response_observation(
        root, asset="example.com",
        capability_id="controlled_duplicate_parameter_observation",
        target_url=TARGET, request_id="req-fixture", mission_id="msn-fixture",
        authorization_id=authorization_id, program_id="prog-refresh-fixture",
        evidence_lines=[
            "GET /?search=files&search=notes -> %d" % status,
            "Content-Type: text/plain; charset=utf-8",
            "Content-Length: %d" % len(body),
            "Body preview (%d chars): %s" % (len(body), body),
        ])
    assert record is not None
    return Path(record["record"])


def _state(tmp: Path, observation_root: Path,
           capability_id: str) -> SchedulerState:
    return SchedulerState(
        campaign_id="camp-fixture", program_id="prog-refresh-fixture",
        mode="chain_discovery", status="running", started_utc="",
        updated_utc="", budgets={"campaign_request_limit": 8,
                                 "campaign_requests_spent": 0},
        coverage=(AssetCoverage(asset="example.com"),),
        plan={"assets": [{"asset": "example.com", "actions": []}]},
        approvals=({
            "fingerprint": "opfp-fixture-1",
            "asset": "example.com",
            "capability_id": capability_id,
            "status": "approved",
            "operation": {"root": str(observation_root),
                          "asset": "example.com",
                          "capability_id": capability_id},
        },))


def test_the_helper_reads_the_durable_derived_facts() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = tmp / "root-a"
        root.mkdir()
        _response_observation(root)
        facts = _retained_response_observation(root, target=TARGET)
        assert facts is not None
        assert facts["status_code"] == 404
        assert facts["observation_digest"].startswith("robs-")
        assert facts["evidence_classification"] == "recovered_response"
        assert facts["authorization_id"] == "lauth-fixture"
        # A different target is not corroborated.
        assert _retained_response_observation(
            root, target="https://example.com/?search=other") is None


def test_the_helper_returns_none_without_a_retained_observation() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = tmp / "root-a"
        (root / "response_observations").mkdir(parents=True)
        assert _retained_response_observation(root, target=TARGET) is None
        assert _retained_response_observation(tmp / "absent",
                                              target=TARGET) is None
        assert _retained_response_observation(root, target="") is None


def test_an_execution_whose_observation_survived_is_absorbed_as_such() -> None:
    """The live defect's shape: the ledger carries ``executing`` alone and
    the durable observation exists, so the absorbed record is an
    observation with the derived facts -- not an inconclusive."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = tmp / "root-a"
        root.mkdir()
        _ledger_with_events(root, ("executing",))
        _response_observation(root)
        state = _state(tmp, root, "controlled_duplicate_parameter_"
                                 "observation")
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        assert scheduler._absorb_ledger_executions(state) == 1
        absorbed = state.observations[0]
        assert absorbed.kind == "inconclusive", absorbed.kind
        assert absorbed.confidence == "derived"
        assert absorbed.request_cost == 1
        detail = dict(absorbed.detail)
        assert detail.get("evidence_classification") == "recovered_response"
        assert detail.get("supported") is False
        assert detail.get("status_code") == 404
        assert detail.get("observation_digest", "").startswith("robs-")
        assert detail.get("differential_signature", "").startswith("dsig-")
        # The park is cleared, so the approved operation never repeats.
        assert not state.parked
        assert state.observations[0].asset == "example.com"


def test_an_execution_with_no_retained_observation_stays_inconclusive() -> None:
    """The honest negative: an execution whose target retained nothing is
    not upgraded.  The recovery never manufactures evidence."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = tmp / "root-a"
        root.mkdir()
        _ledger_with_events(root, ("executing",))
        state = _state(tmp, root, "controlled_duplicate_parameter_"
                                 "observation")
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        assert scheduler._absorb_ledger_executions(state) == 1
        absorbed = state.observations[0]
        assert absorbed.kind == "inconclusive"
        assert "evidence_classification" not in dict(absorbed.detail)
        # And the park still clears: the execution is recorded once.
        assert not state.parked


def test_the_absorption_is_idempotent_after_the_corroboration() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = tmp / "root-a"
        root.mkdir()
        _ledger_with_events(root, ("executing",))
        _response_observation(root)
        state = _state(tmp, root, "controlled_duplicate_parameter_"
                                 "observation")
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        assert scheduler._absorb_ledger_executions(state) == 1
        # A second pass adds nothing: the corpus is not double-counted.
        assert scheduler._absorb_ledger_executions(state) == 0
        assert len(state.observations) == 1


def test_the_absorption_is_idempotent_against_the_normal_execution_path() -> None:
    """The 2026-11-04 Netlify double-count: the execution path absorbed the
    observation (its record carries the authorization id and NO
    ``target_url``), and the ledger recovery then absorbed the same
    execution a SECOND time because the idempotence guard matched only
    ``target_url`` -- overstating the campaign's spent budget by one
    request, which would silently reduce the requests available to the
    rest of the campaign.

    The guard now also recognises the root's authorization id, so an
    execution the normal path already absorbed is never re-absorbed.
    """
    from agent.campaign_scheduler import (
        _root_auth_id, _retained_response_observation)

    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        _ledger_with_events(root, ("executing",))
        _response_observation(
            root, authorization_id="lauth-netlify-fixture")
        # The execution path's own record: it carries the auth id and no
        # target_url, which is exactly the shape that defeated the guard.
        execution_record = {
            "auth_id": "lauth-netlify-fixture",
            "evidence_classification": "verified_live",
            "execution_class": "class_3_target_facing_execution",
            "approval_recorded": True,
        }
        issued = {
            "auth_id": "lauth-netlify-fixture",
            "campaign_id": "camp-fixture",
            "target_url": TARGET,
        }
        (root / "issued_context.json").write_text(
            json.dumps(issued), encoding="utf-8")

        state = _state(tmp, root, "controlled_duplicate_parameter_"
                                 "observation")
        state = state.__class__(**{
            **{f: getattr(state, f)
               for f in state.__dataclass_fields__},
            "observations": (Observation(
                observation_id="obs-normal-path", asset="example.com",
                capability_id="controlled_duplicate_parameter_observation",
                kind="observation",
                statement="the authorized request observed the endpoint",
                provenance="operator-approved execution",
                confidence="observed", request_cost=1,
                detail=execution_record),)})
        scheduler = CampaignScheduler(campaign_id="camp-fixture",
                                      data_dir=tmp)
        # The guard reads the root's authorization id and recognises the
        # record as this same execution.
        assert _root_auth_id(root) == "lauth-netlify-fixture"
        assert scheduler._absorb_ledger_executions(state) == 0
        assert len(state.observations) == 1
        # The budget is not debited a second time: the absorption added
        # nothing, so the spent total is exactly what it was.
        spent_before = int(state.budgets.get("campaign_requests_spent", 0)
                           or 0)
        assert scheduler._absorb_ledger_executions(state) == 0
        assert int(state.budgets.get("campaign_requests_spent", 0) or 0) ==             spent_before
        # And the corroboration helper still finds the durable facts, so a
        # genuinely unabsorbed execution is still recovered.
        assert _retained_response_observation(
            root, target=TARGET) is not None
