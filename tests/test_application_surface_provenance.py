"""Evidence-grounded application surface and input provenance.

Every request input must come from the program's scope record or from a
response the campaign already acquired.  These tests lock the boundary:
an example placeholder never becomes an input, a response's own form and
link names become a surface with durable provenance, and a capability whose
inputs no evidence names stays blocked.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.application_surface import (  # noqa: E402
    capture_application_surface, load_application_surfaces,
    resolve_capability_inputs, scope_surface, surface_from_records)


def _structured() -> SimpleNamespace:
    return SimpleNamespace(
        links=(SimpleNamespace(url="https://app.example.test/search?q"),
               SimpleNamespace(url="https://other.example.test/x?steal=1")),
        forms=(SimpleNamespace(
            action_url="https://app.example.test/search?q",
            field_names=("q", "page", "<redacted-secret-field>"),
            submit_method="GET"),),
        xhr_references=(SimpleNamespace(
            url="https://app.example.test/api/items?cursor"),),
    )


def test_scope_is_the_only_surface_without_a_response() -> None:
    surface = scope_surface("app.example.test", program_id="800")
    assert surface.root_path == "/"
    assert [e.kind for e in surface.endpoints] == ["asset_root"]
    assert surface.best_get_parameter() is None
    public = resolve_capability_inputs(
        "controlled_public_surface_observation", "app.example.test",
        surface=surface)
    assert public.resolved is True
    assert public.inputs == {"target_path": "/"}
    assert public.provenance["input_provenance"]["target_path"][
        "extraction_method"] == "program_scope_asset_record"


def test_no_application_input_is_resolved_without_response_evidence() -> None:
    for capability_id in (
            "controlled_duplicate_parameter_observation",
            "controlled_evidence_parameter_observation",
            "controlled_duplicate_binding_differential",
            "controlled_reflection_context_observation",
            "controlled_openapi_schema_observation"):
        resolution = resolve_capability_inputs(
            capability_id, "app.example.test",
            surface=scope_surface("app.example.test"))
        assert resolution.resolved is False, capability_id
        assert resolution.inputs == {}, capability_id
        assert resolution.needed, capability_id


def test_a_response_names_the_endpoints_and_parameters(tmp_path: Path) -> None:
    captured = capture_application_surface(
        tmp_path, asset="app.example.test", program_id="800",
        request_id="req-1", authorization_id="lauth-1",
        capability_id="controlled_public_surface_observation",
        target_url="https://app.example.test/", structured=_structured())
    assert captured is not None
    record = json.loads(Path(captured["record"]).read_text(encoding="utf-8"))
    endpoints = {e["endpoint"] for e in record["endpoints"]}
    assert "https://app.example.test/search?q" in endpoints
    assert "https://app.example.test/search?q&page" in endpoints
    assert "https://app.example.test/api/items?cursor" in endpoints
    assert not any("other.example.test" in e for e in endpoints)
    # Query VALUES never enter the durable surface.
    serialized = json.dumps(record)
    assert "steal=1" not in serialized
    assert "q=" not in serialized
    parameters = {p["name"] for p in record["parameters"]}
    assert {"q", "page", "cursor"} <= parameters
    assert "<redacted-secret-field>" not in parameters
    for endpoint in record["endpoints"]:
        provenance = endpoint["provenance"]
        assert provenance["source_evidence"]
        assert provenance["extraction_method"]
        assert provenance["eligibility_reason"]
        assert 0.0 <= provenance["confidence"] <= 1.0


def test_the_resolved_follow_up_uses_the_evidence_named_key(
        tmp_path: Path) -> None:
    captured = capture_application_surface(
        tmp_path, asset="app.example.test", program_id="800",
        request_id="req-1", authorization_id="lauth-1",
        capability_id="controlled_public_surface_observation",
        target_url="https://app.example.test/", structured=_structured())
    surface = surface_from_records("app.example.test", "800",
                                   [captured["surface"]])
    # The duplicate form action wins over the XHR reference: it names the
    # same query key plus a declared form field.
    resolution = resolve_capability_inputs(
        "controlled_evidence_parameter_observation", "app.example.test",
        surface=surface)
    assert resolution.resolved is True
    assert resolution.inputs["query_key"] in {"q", "page", "cursor"}
    assert resolution.inputs["target_path"].startswith("/")
    assert resolution.inputs["first_value"] == "bbhdup-one"
    assert resolution.provenance["input_provenance"][
        "query_key"]["source_evidence"]


def test_the_surface_is_discovered_from_the_durable_store(
        tmp_path: Path) -> None:
    studio = tmp_path / "campaign_studio" / "800-public-app.example.test"
    captured = capture_application_surface(
        studio, asset="app.example.test", program_id="800",
        request_id="req-1", authorization_id="lauth-1",
        capability_id="controlled_public_surface_observation",
        target_url="https://app.example.test/", structured=_structured())
    assert captured is not None
    loaded = load_application_surfaces(
        data_dir=tmp_path, program_id="800",
        assets=["app.example.test", "other.example.test"])
    assert list(loaded) == ["app.example.test"]
    assert loaded["app.example.test"][0]["schema_version"]


def test_an_empty_response_surface_does_not_invent_an_endpoint(
        tmp_path: Path) -> None:
    captured = capture_application_surface(
        tmp_path, asset="app.example.test", program_id="800",
        request_id="req-1", authorization_id="lauth-1",
        capability_id="controlled_public_surface_observation",
        target_url="https://app.example.test/", structured=None,
        discovered=None)
    # The approved target itself is a real observed endpoint, but it names
    # no parameter and no follow-up path.
    assert captured is not None
    surface = surface_from_records("app.example.test", "800",
                                   [captured["surface"]])
    assert surface.best_get_parameter() is None


def test_behavioral_follow_up_ignores_another_campaigns_evidence(
        tmp_path: Path, monkeypatch) -> None:
    """A historical response in the shared studio tree is not this
    campaign's input.  The clean Booking campaign picked up a generic
    ``search=files`` follow-up from an earlier campaign's record; only the
    current state's observation digests may justify work."""
    from agent.campaign_scheduler import (
        AssetCoverage, CampaignScheduler, Observation, SchedulerState)
    import agent.behavioral_follow_up as behavioral

    monkeypatch.setattr(
        "agent.behavioral_input_discovery.discover_behavioral_inputs",
        lambda **kwargs: {"app.example.test": [
            {"observation_id": "robs-current", "source_digest": "robs-current",
             "query_key": "currentkey", "target_path": "/search",
             "baseline_value": "a", "behavior_class": "reflection",
             "behavior": "current behavior",
             "what_the_second_observation_tests": "reflection",
             "status_code": 200},
            {"observation_id": "robs-old", "source_digest": "robs-old",
             "query_key": "search", "target_path": "/",
             "baseline_value": "files", "behavior_class": "parameter_binding",
             "behavior": "old behavior",
             "what_the_second_observation_tests": "old",
             "status_code": 200},
        ]})
    observation = Observation(
        observation_id="obs-current", asset="app.example.test",
        capability_id="controlled_public_surface_observation",
        kind="observation", statement="the app named these items",
        provenance="authorized execution", confidence="observed",
        request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "response_observation": {"observation_digest": "robs-current",
                                         "request_id": "req-current"}})
    state = SchedulerState(
        campaign_id="camp-behavior", program_id="800", mode="coverage",
        status="running", started_utc="", updated_utc="",
        plan={"assets": [{"asset": "app.example.test", "actions": []}]},
        coverage=(AssetCoverage(asset="app.example.test",
                                state="partially_assessed"),),
        budgets={}, events=(), attempts=(), observations=(observation,))
    summary = behavioral.derive_behavioral_follow_up(
        state, data_dir=tmp_path,
        capability_id="controlled_evidence_parameter_observation",
        ceiling=1)
    assert summary["derived"] == 1
    action = state.plan["assets"][0]["actions"][0]
    assert action["resolved_inputs"]["query_key"] == "currentkey"
    assert action["resolved_inputs"]["target_path"] == "/search"
    assert "search" not in action["resolved_inputs"]["query_key"]


def test_an_evidence_named_endpoint_can_be_observed_with_its_own_provenance(
        tmp_path: Path) -> None:
    captured = capture_application_surface(
        tmp_path, asset="app.example.test", program_id="800",
        request_id="req-1", authorization_id="lauth-1",
        capability_id="controlled_public_surface_observation",
        target_url="https://app.example.test/", structured=_structured())
    surface = surface_from_records("app.example.test", "800",
                                   [captured["surface"]])
    resolution = resolve_capability_inputs(
        "controlled_public_endpoint_observation", "app.example.test",
        surface=surface)
    assert resolution.resolved is True
    assert resolution.inputs["target_path"] in ("/search", "/api/items")
    assert resolution.provenance["input_provenance"][
        "target_path"]["source_evidence"]
    from agent.campaign_preparation import build_target_url
    assert build_target_url(
        hostname="app.example.test",
        capability_id="controlled_public_endpoint_observation",
        inputs=resolution.inputs) == \
        "https://app.example.test%s" % resolution.inputs["target_path"]


def test_the_scheduler_reads_one_evidence_named_endpoint_when_no_parameter(
        tmp_path: Path) -> None:
    from agent.campaign_scheduler import (
        AssetCoverage, CampaignScheduler, SchedulerState)
    structured = SimpleNamespace(
        links=(SimpleNamespace(url="https://app.example.test/en/"),),
        forms=(), xhr_references=())
    studio = tmp_path / "campaign_studio" / "800-public-app.example.test"
    capture_application_surface(
        studio, asset="app.example.test", program_id="800",
        request_id="req-1", authorization_id="lauth-1",
        capability_id="controlled_public_surface_observation",
        target_url="https://app.example.test/", structured=structured)
    scheduler = CampaignScheduler(campaign_id="camp-endpoint",
                                  data_dir=tmp_path)
    state = SchedulerState(
        campaign_id="camp-endpoint", program_id="800", mode="coverage",
        status="running", started_utc="", updated_utc="",
        plan={"assets": [{"asset": "app.example.test", "actions": []}],
              "research_protocol": ""},
        coverage=(AssetCoverage(asset="app.example.test",
                                state="partially_assessed"),),
        budgets={"campaign_request_limit": 10,
                 "campaign_requests_spent": 1},
        events=(), attempts=(), observations=())
    summary = scheduler._derive_surface_follow_ups(state)
    assert summary["added"] == 1, summary
    action = state.plan["assets"][0]["actions"][0]
    assert action["capability_id"] == \
        "controlled_public_endpoint_observation"
    assert action["resolved_inputs"] == {"target_path": "/en/"}
    assert action["selection_factors"]["application_provenance"][
        "input_provenance"]["target_path"]["source_evidence"]


def test_the_scheduler_derives_one_evidence_backed_follow_up(
        tmp_path: Path) -> None:
    from agent.campaign_scheduler import (
        AssetCoverage, CampaignScheduler, SchedulerState)
    studio = tmp_path / "campaign_studio" / "800-public-app.example.test"
    capture_application_surface(
        studio, asset="app.example.test", program_id="800",
        request_id="req-1", authorization_id="lauth-1",
        capability_id="controlled_public_surface_observation",
        target_url="https://app.example.test/", structured=_structured())
    scheduler = CampaignScheduler(campaign_id="camp-surface",
                                  data_dir=tmp_path)
    state = SchedulerState(
        campaign_id="camp-surface", program_id="800",
        mode="comprehensive", status="running", started_utc="",
        updated_utc="",
        plan={"assets": [{"asset": "app.example.test", "actions": []}],
              "research_protocol": "multi-class-v1"},
        coverage=(AssetCoverage(asset="app.example.test",
                                state="partially_assessed"),),
        budgets={"campaign_request_limit": 10,
                 "campaign_requests_spent": 1},
        events=(), attempts=(), observations=())
    summary = scheduler._derive_surface_follow_ups(state)
    assert summary["added"] == 1, summary
    actions = state.plan["assets"][0]["actions"]
    assert len(actions) == 1
    action = actions[0]
    assert action["capability_id"] == (
        "controlled_evidence_parameter_observation")
    assert action["execution_class"] == "class_3_target_facing_execution"
    assert action["stage"] == "validation"
    provenance = action["selection_factors"]["application_provenance"]
    assert provenance["input_provenance"]["query_key"]["source_evidence"]
    assert "application_provenance" not in json.dumps(
        action["resolved_inputs"])
    # Idempotent: a repeated derivation never adds a duplicate approval.
    again = scheduler._derive_surface_follow_ups(state)
    assert again["added"] == 0, again
    assert len(state.plan["assets"][0]["actions"]) == 1
    # No capability waiting on an invented operator input is created.
    assert not any(a.get("execution_class") ==
                   "class_2_preparation_for_authorized_validation"
                   for a in state.plan["assets"][0]["actions"])



def test_every_declared_campaign_mode_is_known_to_the_scheduler() -> None:
    from agent.campaign_planner import CAMPAIGN_MODES
    from agent.campaign_scheduler import _KNOWN_MODES
    assert set(CAMPAIGN_MODES) == set(_KNOWN_MODES)


def test_an_asset_with_no_request_is_not_reported_as_tested() -> None:
    from agent.campaign_scheduler import (
        AssetCoverage, CoverageState, Observation, SchedulerState,
        _honest_asset_state)
    state = SchedulerState(
        campaign_id="camp-state", program_id="800", mode="coverage",
        status="running", started_utc="", updated_utc="",
        plan={}, coverage=(AssetCoverage(
            asset="app.example.test", state="planned",
            requests_spent=0),), budgets={}, events=(), attempts=(),
        observations=())
    coverage = state.coverage[0]
    assert _honest_asset_state(state, coverage) ==         CoverageState.NOT_ASSESSED.value
    state.observations = (Observation(
        observation_id="obs-1", asset="app.example.test",
        capability_id="controlled_public_surface_observation",
        kind="inconclusive", statement="a 302", provenance="execution",
        confidence="derived", request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution"}),)
    coverage.requests_spent = 1
    assert _honest_asset_state(state, coverage) ==         CoverageState.TESTED_INCONCLUSIVE.value
