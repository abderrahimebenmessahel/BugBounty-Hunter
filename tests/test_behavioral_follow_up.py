"""The behavioral follow-up derivation: a distinct vulnerability class.

The 2026-11-02 mission's priorities 3 and 4: input discovery beyond
parameter-order permutations, and security-testing capabilities that cover
DISTINCT vulnerability classes rather than merely response differences.

The derivation reads the campaign's durable response observations -- the
derived facts, never a body -- and derives a second observation for a
behavior the evidence actually named: a redirect destination derived
from a client-supplied URL, a CSRF form's token binding, an access
decision's identity binding, a structured error's disclosure.  It runs
through the campaign's own evidence-parameter contract, whose 1-request
ceiling binds, and every other gate the campaign already has.

The honest boundary, locked in here:

* the candidate is named by the observation that revealed the behavior,
  and the second request is derived only where a baseline completed with
  retained evidence;
* the second value is the baseline's OWN value with a distinguishing
  suffix -- no value is invented, and the input under test is recorded in
  resolved_inputs for the operator's exact approval;
* the derivation is idempotent and bounded by the capability's ceiling;
* a candidate is never a finding: the second response either
  distinguishes the behavior or it does not, and both are recorded.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, Observation, SchedulerState)
from agent.behavioral_follow_up import (  # noqa: E402
    _distinct_value, _most_specific, derive_behavioral_follow_up)
from tests.test_automatic_issuance_refresh import _prepare_root  # noqa: E402

from agent.campaign_scheduler import (  # noqa: E402
    AssetCoverage, CoverageState, Observation, SchedulerState)

CEILING = 1


def _observation(asset: str, *, status: int = 302,
                 markers: Sequence[str] = ("redirect_target",),
                 target: str,
                 request_cost: int = 1,
                 observation_id: str = "robs-1") -> Observation:
    return Observation(
        observation_id=observation_id, asset=asset,
        capability_id="controlled_duplicate_parameter_observation",
        kind="observation",
        statement="the authorized request retained evidence",
        provenance="operator-approved execution",
        confidence="observed", request_cost=request_cost,
        detail={"execution_class": "class_3_target_facing_execution",
                "target_url": target,
                "evidence_classification": "verified_live"})


def _root_with_observation(tmp: Path, **observation: Any) -> None:
    """A durable response observation under one prepared studio root."""
    payload = {
        "schema_version": "bbh-response-observation-v1",
        "asset": "example.com",
        "program_id": "prog-behavioral",
        "capability_id": "controlled_duplicate_parameter_observation",
        "target_url": "https://example.com/next?to=https%3A%2F%2Fother"
                      ".example",
        "status_code": 302,
        "structural_markers": ["redirect_target", "html_document"],
        "observation_digest": "robs-aaaaaaaaaaaaaaa1",
    }
    payload.update(observation)
    root = tmp / "campaign_studio" / "root-a" / "response_observations"
    root.mkdir(parents=True, exist_ok=True)
    (root / "obs.json").write_text(json.dumps(payload), encoding="utf-8")


def _state(tmp: Path, observations: Sequence[Observation] = (),
           assets: Sequence[str] = ("example.com",)
           ) -> SchedulerState:
    return SchedulerState(
        campaign_id="camp-behavioral", program_id="prog-behavioral",
        mode="chain_discovery", status="running", started_utc="",
        updated_utc="", budgets={"campaign_request_limit": 8,
                                 "campaign_requests_spent": 0},
        coverage=tuple(AssetCoverage(asset=asset)
                       for asset in assets),
        plan={"assets": [{"asset": asset, "actions": []}
                         for asset in assets]},
        observations=tuple(observations))


def test_the_distinct_value_builds_on_the_baselines_own_value() -> None:
    assert _distinct_value("notes") == "notes-bbh-distinct"
    # A bare key still gets a distinguishable value: the second request
    # carries an input, not an empty string.
    assert _distinct_value("") == "-bbh-distinct"


def test_the_most_specific_candidate_is_deterministic() -> None:
    candidates = [{"behavior_class": "reflection", "query_key": "a"},
                  {"behavior_class": "error_disclosure",
                   "query_key": "a"},
                  {"behavior_class": "open_redirect", "query_key": "a"}]
    chosen = _most_specific(candidates)
    assert chosen["behavior_class"] == "open_redirect"
    assert _most_specific(list(reversed(candidates)))["behavior_class"] == \
        "open_redirect"
    # An unmapped class is not forced into one: the caller records it
    # honestly instead.
    only = _most_specific([{"behavior_class": "unknown_class",
                            "query_key": "a"}])
    assert only["behavior_class"] == "unknown_class"


def test_the_derivation_names_a_distinct_behavior_class() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _root_with_observation(tmp)
        observation = _observation(
            "example.com",
            target="https://example.com/next?to=https%3A%2F%2Fother"
                   ".example")
        state = _state(tmp, observations=(observation,))
        summary = derive_behavioral_follow_up(
            state, data_dir=tmp,
            capability_id="controlled_evidence_parameter_observation",
            ceiling=CEILING)
        assert summary["derived"] == 1, summary
        assert summary["no_behavior"] == 0
        action = state.plan["assets"][0]["actions"][0]
        assert action["stage"] == "validation"
        assert action["capability_id"] == \
            "controlled_evidence_parameter_observation"
        # The distinct class, not a response difference.
        assert action["behavior_class"] == "open_redirect"
        assert "open-redirect candidate" in \
            action["selection_factors"]["behavioral_follow_up"][
                "what_it_tests"]
        # The value is the baseline's own, distinguished.
        resolved = action["resolved_inputs"]
        assert resolved["query_key"] == "to"
        assert resolved["second_value"] == "https://other.example"
        assert resolved["first_value"] == "https://other.example-bbh-distinct"
        assert resolved["target_path"] == "/next"
        # Its provenance names the observation it came from.
        factors = action["selection_factors"]["behavioral_follow_up"]
        assert factors["anchor_observation"] == "robs-aaaaaaaaaaaaaaa1"
        assert factors["behavior_class"] == "open_redirect"


def test_the_derivation_needs_an_anchor_with_retained_evidence() -> None:
    """An asset whose baseline never completed with retained evidence has
    nothing to compare against, and is recorded as unresolved with the
    honest reason -- the derivation never manufactures a baseline."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _root_with_observation(tmp)
        # The observation names the behavior but cost nothing: it is not
        # an anchor.
        spent = _observation(
            "example.com", request_cost=0,
            target="https://example.com/next?to=https%3A%2F%2Fother"
                   ".example")
        state = _state(tmp, observations=(spent,))
        summary = derive_behavioral_follow_up(
            state, data_dir=tmp,
            capability_id="controlled_evidence_parameter_observation",
            ceiling=CEILING)
        assert summary["derived"] == 0
        assert any("no completed first-pass observation"
                   in str(e.get("reason", ""))
                   for e in state.unresolved_transitions)
        assert not state.plan["assets"][0]["actions"]


def test_the_derivation_respects_the_capability_ceiling() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _root_with_observation(tmp)
        observation = _observation(
            "example.com",
            target="https://example.com/next?to=https%3A%2F%2Fother"
                   ".example")
        state = _state(tmp, observations=(observation,))
        # The contract's one request is already consumed.
        state.capability_requests = {
            "example.com|controlled_evidence_parameter_observation": 1}
        summary = derive_behavioral_follow_up(
            state, data_dir=tmp,
            capability_id="controlled_evidence_parameter_observation",
            ceiling=CEILING)
        assert summary["derived"] == 0
        assert summary["blocked_ceiling"] == 1
        assert not state.plan["assets"][0]["actions"]


def test_the_derivation_is_idempotent() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _root_with_observation(tmp)
        observation = _observation(
            "example.com",
            target="https://example.com/next?to=https%3A%2F%2Fother"
                   ".example")
        state = _state(tmp, observations=(observation,))
        for _ in range(3):
            derive_behavioral_follow_up(
                state, data_dir=tmp,
                capability_id="controlled_evidence_parameter_observation",
                ceiling=CEILING)
        actions = [a for a in state.plan["assets"][0]["actions"]]
        assert len(actions) == 1


def test_the_derivation_marks_the_asset_partially_assessed() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _root_with_observation(tmp)
        observation = _observation(
            "example.com",
            target="https://example.com/next?to=https%3A%2F%2Fother"
                   ".example")
        state = _state(tmp, observations=(observation,))
        derive_behavioral_follow_up(
            state, data_dir=tmp,
            capability_id="controlled_evidence_parameter_observation",
            ceiling=CEILING)
        coverage = state.coverage[0]
        assert coverage.state == CoverageState.PARTIALLY_ASSESSED.value
        assert "open_redirect" in coverage.note


def test_no_retained_observation_derives_nothing() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _state(tmp)
        summary = derive_behavioral_follow_up(
            state, data_dir=tmp,
            capability_id="controlled_evidence_parameter_observation",
            ceiling=CEILING)
        assert summary == {"derived": 0, "blocked_ceiling": 0,
                           "no_behavior": 0}


def test_the_derivation_never_carries_a_body() -> None:
    """The candidate's resolved inputs and factors carry no body content:
    the retained evidence is body-free by design."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _root_with_observation(tmp)
        observation = _observation(
            "example.com",
            target="https://example.com/next?to=https%3A%2F%2Fother"
                   ".example")
        state = _state(tmp, observations=(observation,))
        derive_behavioral_follow_up(
            state, data_dir=tmp,
            capability_id="controlled_evidence_parameter_observation",
            ceiling=CEILING)
        serialized = json.dumps(state.plan)
        for forbidden in ("body_content", "<html", "password", "secret"):
            assert forbidden not in serialized


def test_a_redirect_baseline_anchors_the_open_redirect_class() -> None:
    """A 3xx whose destination is observed is retained evidence like any
    other, but the execution path classified every redirect
    ``inconclusive`` (the transport refuses to follow it), so a
    ``kind == "observation"`` anchor filter excluded exactly the responses
    that carry the open-redirect behaviour -- the live Insightly campaign
    had a 302 with a captured ``Location`` and a derived ``redirect_target``
    marker and still could not derive an ``open_redirect`` follow-up.

    The anchor reads the durable record under the asset's root, so the
    redirect's retained evidence anchors its own behaviour class.
    """
    from agent.behavioral_follow_up import (
        _approved_root, _root_retained_observation)
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare_root(tmp)
        # The durable derived facts the execution path persists, for a
        # redirect whose Location names an off-site destination.
        payload = {
            "schema_version": "bbh-response-observation-v1",
            "asset": "example.com",
            "program_id": "prog-refresh-fixture",
            "capability_id": "controlled_duplicate_parameter_observation",
            "target_url": "https://example.com/next?to=https%3A%2F%2Fother"
                         ".example",
            "status_code": 302,
            "structural_markers": ["redirect_target"],
            "observation_digest": "robs-aaaaaaaaaaaaaaa3",
        }
        directory = root / "response_observations"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "obs.json").write_text(json.dumps(payload),
                                            encoding="utf-8")
        # A state whose approved operation names this root: the anchor reads
        # the durable record the operation's root actually retained.
        state = SchedulerState(
            campaign_id="camp-fixture", program_id="prog-refresh-fixture",
            mode="chain_discovery", status="running", started_utc="",
            updated_utc="", budgets={"campaign_request_limit": 8,
                                     "campaign_requests_spent": 0},
            coverage=(AssetCoverage(asset="example.com"),),
            plan={"assets": [{"asset": "example.com", "actions": []}]},
            approvals=({"fingerprint": "opfp-fixture-1",
                        "asset": "example.com",
                        "capability_id": "controlled_duplicate_parameter_"
                        "observation",
                        "status": "approved",
                        "operation": {"root": str(root),
                                      "asset": "example.com"}},),
            parked=({"opid": "opid-fixture", "asset": "example.com",
                     "capability_id": "controlled_duplicate_"
                     "parameter_observation",
                     "waiting_on": "opfp-fixture-1",
                     "kind": "approval"},),
            observations=(Observation(
                observation_id="obs-redirect-fixture",
                asset="example.com",
                capability_id="controlled_duplicate_parameter_observation",
                kind="inconclusive",
                statement="the transport refused the redirect",
                provenance="operator-approved execution",
                confidence="derived", request_cost=1,
                detail={"execution_class":
                        "class_3_target_facing_execution",
                        "target_url": "https://example.com/next"
                        "?to=https%3A%2F%2Fother.example",
                        "evidence_classification": "inconclusive"}),))
        assert _approved_root(state, "example.com") == str(root)
        assert _root_retained_observation(str(root)) is True
        # And the observation classified inconclusive (the transport's
        # no-redirect policy) still anchors: its retained evidence is the
        # durable response observation, not the step's classification.
        assert state.observations[0].kind == "inconclusive"
        derived = derive_behavioral_follow_up(
            state, data_dir=tmp,
            capability_id="controlled_evidence_parameter_observation",
            ceiling=CEILING)
        assert derived["derived"] == 1, derived
        action = next(a for pa in state.plan["assets"] for a in
                      pa["actions"] if a.get("behavior_class"))
        assert action["behavior_class"] == "open_redirect"
