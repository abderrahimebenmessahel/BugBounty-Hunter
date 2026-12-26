"""Focused multi-class integration tests; all fixtures are offline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import pytest

from agent.campaign_scheduler import (
    AssetCoverage, CampaignScheduler, CoverageState, Observation, SchedulerState,
    operation_fingerprint)
from agent.multi_class_research import (
    analyze_family_evidence, capture_family_evidence, public_evidence_projection)


def _family_record(root: Path, observation: Observation, target: str,
                   family: str, status: str = "not_indicated") -> Dict[str, Any]:
    detail = observation.detail
    return capture_family_evidence(
        root, asset=observation.asset, capability_id=observation.capability_id,
        target_url=target, request_id="req-" + observation.observation_id,
        mission_id="mission-fixture",
        authorization_id=str(detail.get("authorization_id", "")),
        program_id="fixture-program",
        operation_fingerprint="opfp-fixture-" + observation.observation_id,
        results=[{
            "family": family, "status": status,
            "indicator_observed": status == "indicator_observed",
            "vulnerability_demonstrated": False,
            "independently_verified": False, "analyzer": "fixture-projection",
            "facts": {}, "reason": "normalized fixture fact",
        }], depends_on=tuple(detail.get("depends_on") or ()))


def _observation(observation_id: str, asset: str, capability: str,
                 authorization: str, target: str, *, family: str,
                 depends_on=(), kind: str = "observation",
                 research_stage: str = "stage_a",
                 request_cost: int = 1) -> Observation:
    return Observation(
        observation_id=observation_id, asset=asset, capability_id=capability,
        kind=kind, statement="authorized fixture outcome",
        provenance="authorized execution", confidence="observed",
        request_cost=request_cost,
        detail={
            "execution_class": "class_3_target_facing_execution",
            "authorization_id": authorization, "method": "GET",
            "supported": kind == "observation", "data_object": capability,
            "research_stage": research_stage,
            "depends_on": list(depends_on),
            "vulnerability_families": [family],
            "response_observation": {
                "target_url": target, "authorization_id": authorization,
                "status_code": 200, "body_digest": "digest-" + observation_id,
                "normalized_body_digest": "normalized-" + observation_id,
                "body_length": 128, "observation_digest": "robs-" + observation_id,
            },
        })


def test_http_error_response_is_inconclusive_for_every_family() -> None:
    """A 404/500 body is not evidence that a semantic was absent."""
    action = {"capability_id": "controlled_duplicate_parameter_observation",
              "resolved_inputs": {"target_path": "/"},
              "vulnerability_families": ["parameter_pollution"]}
    for status in (0, 404, 429, 500):
        results = analyze_family_evidence(
            action=action, body="not found",
            response_observation={"status_code": status})
        assert results, status
        assert {item["status"] for item in results} == {"inconclusive"}, (
            status, results)
        assert all(item["facts"].get("response_status") == status
                   for item in results)


def test_http_error_outcome_does_not_complete_a_family(
        tmp_path: Path) -> None:
    action = {
        "capability_id": "controlled_duplicate_parameter_observation",
        "objective": "parameter observation",
        "execution_class": "class_3_target_facing_execution",
        "expected_cost_requests": 1, "resolved_inputs": {"target_path": "/"},
        "vulnerability_families": ["parameter_pollution"],
        "research_stage": "stage_a", "dependencies": [], "pinnable": True,
    }
    plan = {"research_protocol": "multi-class-v1",
            "program_id": "fixture-program", "mode": "comprehensive",
            "budget": {}, "assets": [{"asset": "one.example.test",
                                      "actions": [action]}]}
    scheduler = CampaignScheduler(
        campaign_id="camp-family-http-error", data_dir=tmp_path)
    state = SchedulerState(
        campaign_id="camp-family-http-error", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset="one.example.test"),))
    opid = scheduler._operation_key(state, "one.example.test", action)
    state.attempts = (opid,)
    state.observations = (Observation(
        observation_id="obs-http-error", asset="one.example.test",
        capability_id=action["capability_id"], kind="observation",
        statement="404 retained", provenance="authorized execution",
        confidence="observed", request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "operation_id": opid,
                "vulnerability_families": ["parameter_pollution"],
                "response_observation": {
                    "status_code": 404,
                    "target_url": "https://one.example.test/?q=a&q=b"},
                "family_evidence": {"results": [{
                    "family": "parameter_pollution",
                    "status": "not_indicated"}]}}),)
    scheduler._refresh_multi_class(state)
    row = next(row for row in state.family_coverage
               if row["family"] == "parameter_pollution")
    assert row["status"] == "inconclusive"
    assert row["evidence_status"] == "inconclusive"


def _unified_plan() -> Dict[str, Any]:
    def action(capability: str, family: str, dependencies=()):
        return {
            "capability_id": capability, "objective": family + " observation",
            "execution_class": "class_3_target_facing_execution",
            "expected_cost_requests": 1, "resolved_inputs": {"target_path": "/"},
            "vulnerability_families": [family], "research_stage": "stage_a",
            "dependencies": list(dependencies), "pinnable": True,
        }
    return {
        "schema_version": "bbh-campaign-planner-v1",
        "research_protocol": "multi-class-v1", "program_id": "fixture-program",
        "mode": "comprehensive", "budget": {},
        "assets": [
            {"asset": "one.example.test", "actions": [
                action("controlled_duplicate_parameter_observation",
                       "parameter_pollution"),
                action("controlled_reflection_context_observation",
                       "xss_reflection", ["obs-parent"]),
            ]},
            {"asset": "two.example.test", "actions": [
                action("controlled_duplicate_parameter_observation",
                       "parameter_pollution"),
            ]},
        ],
    }


def _scheduler_with_chain(tmp_path: Path):
    plan = _unified_plan()
    parent = _observation(
        "obs-parent", "one.example.test",
        "controlled_duplicate_parameter_observation", "auth-parent",
        "https://one.example.test/?q=first&q=second", family="parameter_pollution")
    child = _observation(
        "obs-child", "one.example.test",
        "controlled_reflection_context_observation", "auth-child",
        "https://one.example.test/?q=bbhrefmarker", family="xss_reflection",
        depends_on=("obs-parent",))
    other = _observation(
        "obs-other-asset", "two.example.test",
        "controlled_duplicate_parameter_observation", "auth-other",
        "https://two.example.test/?q=first&q=second", family="parameter_pollution")
    inconclusive = _observation(
        "obs-inconclusive", "two.example.test",
        "controlled_reflection_context_observation", "auth-inconclusive",
        "https://two.example.test/?q=bbhrefmarker", family="xss_reflection",
        kind="inconclusive")
    observations = (parent, child, other, inconclusive)
    for observation in observations:
        family = str(observation.detail["vulnerability_families"][0])
        target = str(observation.detail["response_observation"]["target_url"])
        evidence = _family_record(
            tmp_path, observation, target, family,
            "inconclusive" if observation.kind == "inconclusive" else "not_indicated")
        observation.detail["family_evidence"] = evidence
    state = SchedulerState(
        campaign_id="camp-multi-fixture", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=tuple(AssetCoverage(asset=str(a["asset"]))
                       for a in plan["assets"]),
        observations=observations,
        approvals=tuple({
            "status": "approved", "auth_id": str(o.detail["authorization_id"]),
            "asset": o.asset, "capability_id": o.capability_id,
            "fingerprint": "fp-" + o.observation_id, "operation": {},
        } for o in observations))
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path)
    state.attempts = tuple(
        scheduler._operation_key(state, str(asset["asset"]), action)
        for asset in plan["assets"] for action in asset["actions"])
    return scheduler, state


def test_reflection_length_delta_compares_value_occurrences() -> None:
    from agent.reflection_context_follow_up import _length_delta_matches
    baseline = {"target_url": "https://one.example.test/?q=alpha&q=beta",
                "content_length": 99}
    probe = {"target_url":
             "https://one.example.test/?q=alpha-bbh-distinct&q=alpha",
             "content_length": 112}
    assert _length_delta_matches(baseline, probe) is True
    swapped = {"target_url": "https://one.example.test/?q=beta&q=alpha",
               "content_length": 99}
    assert _length_delta_matches(baseline, swapped) is False


def test_analyzer_projection_and_artifact_never_retain_secrets(tmp_path: Path) -> None:
    secret = "sk-probe-0123456789abcdef"
    body = (
        "<script>var marker='bbhrefmarker';</script>"
        "You have an error in your SQL syntax; " + secret)
    action = {
        "capability_id": "controlled_reflection_context_observation",
        "resolved_inputs": {"marker_value": "bbhrefmarker"},
    }
    results = analyze_family_evidence(
        action=action, body=body,
        response_observation={"structural_markers": ["html_document"]})
    assert any(r["family"] == "xss_reflection" for r in results)
    assert any(r["family"] == "sql_injection" for r in results)
    assert all(r["vulnerability_demonstrated"] is False for r in results)
    assert not any(r["family"] == "path_traversal" for r in results), (
        "file-shaped passive content must not trigger a traversal test")
    serialized = json.dumps(results)
    assert secret not in serialized
    assert "bbhrefmarker" not in serialized, "the marker/body is not durable evidence"
    assert "You have an error" not in serialized

    record = capture_family_evidence(
        tmp_path, asset="one.example.test",
        capability_id="controlled_reflection_context_observation",
        target_url="https://one.example.test/?q=bbhrefmarker",
        request_id="req-safe", mission_id="mission-safe",
        authorization_id="auth-safe", program_id="fixture-program",
        operation_fingerprint="opfp-safe", results=results)
    artifact = Path(record["record"]).read_text(encoding="utf-8")
    assert secret not in artifact
    assert "response_body_preview" not in artifact
    assert "snippet" not in artifact
    assert Path(record["record"]).is_file()


def test_family_metadata_paths_exist_and_are_honest() -> None:
    from agent.multi_class_research import FAMILY_IMPLEMENTATIONS
    root = Path(__file__).resolve().parent.parent
    for family, spec in FAMILY_IMPLEMENTATIONS.items():
        assert (root / spec["implementation"]).is_file(), family
        for test_path in spec["tests"].split(";"):
            assert (root / test_path.strip()).is_file(), (family, test_path)
        assert spec["status"] in {
            "functional_observation", "indicator_only", "design_only",
            "standalone_transport", "enum_only", "offline_candidate",
            "simulation_only",
        }, family


def test_family_artifact_rejects_tampering_and_strips_query_values(
        tmp_path: Path) -> None:
    from agent.multi_class_research import load_family_evidence
    record = capture_family_evidence(
        tmp_path, asset="one.example.test",
        capability_id="controlled_duplicate_parameter_observation",
        target_url="https://one.example.test/?q=alpha&token=raw-secret",
        request_id="req-tamper", mission_id="mission-tamper",
        authorization_id="auth-tamper", program_id="fixture-program",
        operation_fingerprint="opfp-tamper", results=[])
    text = Path(record["record"]).read_text(encoding="utf-8")
    assert "raw-secret" not in text
    assert "token" not in json.loads(text)["target_url"]
    loaded = load_family_evidence(tmp_path)
    assert len(loaded) == 1
    payload = json.loads(text)
    payload["results"] = [{
        "family": "jwt_session", "status": "indicator_observed",
        "facts": {"algorithm": "sk-probe-0123456789abcdef"},
    }]
    payload["unexpected_raw_body"] = "raw"
    Path(record["record"]).write_text(json.dumps(payload), encoding="utf-8")
    assert load_family_evidence(tmp_path) == []


def test_differential_revision_is_durable_and_changes_fingerprint(
        tmp_path: Path) -> None:
    from agent.multi_class_research import (
        evidence_fingerprint, load_family_evidence,
        refresh_family_differential_evidence)
    record = capture_family_evidence(
        tmp_path, asset="one.example.test",
        capability_id="controlled_evidence_parameter_observation",
        target_url="https://one.example.test/?next=https%3A%2F%2Ftwo.example.test",
        request_id="req-redirect", mission_id="mission-redirect",
        authorization_id="auth-redirect", program_id="fixture-program",
        operation_fingerprint="opfp-redirect", behavior_class="open_redirect",
        results=[{
            "family": "open_redirect", "status": "inconclusive",
            "facts": {"comparison_verdict": "INDETERMINATE"},
        }])
    unrelated = refresh_family_differential_evidence(
        tmp_path, evidence_id=record["evidence_id"],
        differential_results=[{"kind": "value_differential", "verdict": "DELTA"}])
    assert unrelated is None, "an unbound campaign-wide delta must not revise evidence"
    bound_delta = {
        "kind": "value_differential", "verdict": "DELTA",
        "asset": "one.example.test",
        "comparison": {
            "verdict": "DELTA",
            "field_deltas": [{"field": "redirect_target"}],
        },
        "baseline": {"redirect_target": "https://example.org/old"},
        "probe": {
            "program_id": "fixture-program",
            "target_url": ("https://one.example.test/?next=" +
                           "https%3A%2F%2Ftwo.example.test"),
            "redirect_target": "https://example.org/new",
        },
    }
    revised = refresh_family_differential_evidence(
        tmp_path, evidence_id=record["evidence_id"],
        differential_results=[bound_delta])
    assert revised is not None
    body_only = dict(bound_delta)
    body_only["comparison"] = {
        "verdict": "DELTA",
        "field_deltas": [{"field": "body_digest"}],
    }
    body_only["baseline"] = {"redirect_target": "https://example.org/cb"}
    body_only["probe"] = dict(body_only["probe"],
                              redirect_target="https://example.org/cb")
    assert refresh_family_differential_evidence(
        tmp_path, evidence_id=record["evidence_id"],
        differential_results=[body_only]) is None
    assert revised["analysis_revision"] == 1
    assert revised["supersedes_digest"] == record["evidence_digest"]
    assert revised["evidence_digest"] != record["evidence_digest"]
    result = next(r for r in revised["results"]
                  if r["family"] == "open_redirect")
    assert result["status"] == "indicator_observed"
    assert result["facts"]["comparison_verdict"] == "DELTA"
    assert len(load_family_evidence(tmp_path)) == 1
    first = _observation(
        "obs-fingerprint", "one.example.test",
        "controlled_evidence_parameter_observation", "auth-redirect",
        "https://one.example.test/?next=old", family="open_redirect")
    first.detail["family_evidence"] = record
    before = evidence_fingerprint([first])
    first.detail["family_evidence"] = revised
    assert evidence_fingerprint([first]) != before


def test_public_projection_strips_legacy_body_and_redacts() -> None:
    secret = "sk-probe-0123456789abcdef"
    projected = public_evidence_projection({
        "detail": {"response_body_preview": "raw secret body",
                   "message": "Authorization: " + secret,
                   "status": 200},
    })
    assert "response_body_preview" not in projected["detail"]
    assert secret not in json.dumps(projected)
    assert projected["detail"]["status"] == 200


def test_cross_family_chain_is_demonstrated_and_restart_safe(tmp_path: Path) -> None:
    scheduler, state = _scheduler_with_chain(tmp_path)
    state.chains = scheduler._analyze_chains(state)

    supported = [v for v in state.edge_validations
                 if v.get("status") == "supported"]
    assert supported, state.edge_validations
    assert any(e.get("rule") == "evidence_derivation"
               for e in state.candidate_edges)
    demonstrated = [c for c in state.chains
                    if c.get("status") == "demonstrated"
                    and any(t.get("edge_type") == "depends_on"
                            for t in c.get("transitions") or ())]
    assert demonstrated, "the exact executed parent/child relation did not compose"
    # The chain is demonstrated, but these fixture observations carry no
    # application-input provenance and no normalized differential, so they
    # remain non-security observations instead of being promoted to a
    # candidate.  That is the provenance increment's central boundary.
    assert state.candidate_findings == ()
    assert state.verification_requests == (), (
        "a candidate without provenance must not queue verification")
    # A second asset participates in global correlation without becoming proof
    # of a cross-asset transition.
    assert any(e.get("rule") == "shared_semantic_family"
               for e in state.candidate_edges)
    assert state.research_state["stage_a"]["status"] == "quiescent"
    assert state.research_state["stage_b"]["status"] == "complete"
    assert state.research_state["stage_b"]["final"] is True
    assert any(o.kind == "inconclusive" for o in state.observations), (
        "inconclusive evidence must remain in the global corpus")

    scheduler._persist(state)
    reloaded = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path).load_state()
    assert reloaded is not None
    assert reloaded.family_coverage == state.family_coverage
    assert reloaded.research_state == state.research_state
    assert len(reloaded.candidate_findings) == len(state.candidate_findings)
    dependency = next(e for e in reloaded.candidate_edges
                      if e.get("rule") == "evidence_derivation")
    assert dependency["preconditions"]
    assert dependency["confidence_explanation"]
    previous_candidates = len(reloaded.candidate_findings)
    reloaded.chains = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path)._analyze_chains(reloaded)
    assert len(reloaded.candidate_findings) == previous_candidates


def test_live_view_console_and_templates_expose_unified_lifecycle(
        tmp_path: Path) -> None:
    from agent.autonomous_launch import campaign_state
    from agent.operator_console import launched_campaign_rows
    scheduler, state = _scheduler_with_chain(tmp_path)
    state.chains = scheduler._analyze_chains(state)
    scheduler._persist(state)
    live = campaign_state(tmp_path, state.campaign_id, view_limit=2)
    assert live["research_protocol"] == "multi-class-v1"
    assert live["research_state"]["stage_b"]["final"] is True
    assert live["totals"]["family_coverage"] >= 3
    assert len(live["family_coverage"]) == 2
    assert "family_coverage" in live["bounded"]
    assert all("response_body_preview" not in json.dumps(o)
               for o in live["observations"])
    row = next(r for r in launched_campaign_rows(tmp_path)
               if r["campaign_id"] == state.campaign_id)
    assert row["stage_a_status"] == "quiescent"
    assert row["stage_b_status"] == "complete"
    assert row["stage_b_final"] is True

    root = Path(__file__).resolve().parent.parent
    studio = (root / "bugbounty" / "gui" / "static" / "js" / "views" /
              "campaign-studio.js").read_text(encoding="utf-8")
    console = (root / "bugbounty" / "gui" / "static" / "js" / "views" /
               "console.js").read_text(encoding="utf-8")
    assert "Unified multi-class research" in studio
    assert "Vulnerability-family coverage" in studio
    assert "verification_eligibility" in studio
    assert "Stage A — families" in console
    assert "Stage B — correlation" in console


def test_stage_b_finalizes_when_stage_a_quiesces_without_new_evidence(
        tmp_path: Path) -> None:
    scheduler, state = _scheduler_with_chain(tmp_path)
    state.chains = scheduler._analyze_chains(state)
    current = state.research_state["stage_b"]["current_input_fingerprint"]
    state.research_state["stage_a"]["status"] = "researching"
    state.research_state["stage_b"].update({
        "status": "incremental", "final": False,
        "last_completed_fingerprint": current,
    })
    scheduler._converge_multi_class(state)
    assert state.research_state["stage_b"]["final"] is True
    assert state.research_state["stage_b"]["status"] == "complete"


def test_confirmation_does_not_bypass_new_observation_correlation(
        tmp_path: Path) -> None:
    plan = _unified_plan()
    scheduler = CampaignScheduler(campaign_id="camp-confirm", data_dir=tmp_path)
    state = SchedulerState(
        campaign_id="camp-confirm", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(
            asset="one.example.test",
            state=CoverageState.CONFIRMED_FINDING.value),))
    action = plan["assets"][0]["actions"][0]
    observation = _observation(
        "obs-after-confirmation", "one.example.test",
        "controlled_duplicate_parameter_observation", "auth-after",
        "https://one.example.test/?q=first&q=second",
        family="parameter_pollution", kind="negative", request_cost=0)
    state = scheduler._absorb(
        state, "one.example.test", action, state.coverage[0], observation)
    assert state.coverage[0].state == CoverageState.CONFIRMED_FINDING.value
    assert any(e.get("event") == "action_completed" for e in state.events)
    assert state.research_state["stage_b"]["last_completed_fingerprint"], (
        "the new observation bypassed Stage B before the repair")


def test_executing_without_transport_evidence_is_interrupted_not_completed(
        tmp_path: Path) -> None:
    plan = _unified_plan()
    action = plan["assets"][0]["actions"][0]
    fingerprint = operation_fingerprint("one.example.test", action)
    root = tmp_path / "prepared"
    ledger = root / "campaign_manager" / "camp-ledger"
    ledger.mkdir(parents=True)
    (root / "issued_context.json").write_text(json.dumps({
        "auth_id": "auth-interrupted"}), encoding="utf-8")
    from tests.fixtures.campaign_records import ensure_campaign_record
    from agent.campaign_manager import CampaignLedger
    ledger_fingerprint = ensure_campaign_record(root, "camp-ledger")
    ledger = CampaignLedger(root / "campaign_manager", "camp-ledger")
    ledger.append(kind="created", recorded_epoch=1, detail={},
                  campaign_fingerprint=ledger_fingerprint)
    ledger.append(
        kind="executing", recorded_epoch=2,
        detail={"target_url": "https://one.example.test/?q=first&q=second",
                "method": "GET"},
        campaign_fingerprint="fixture-campaign")
    state = SchedulerState(
        campaign_id="camp-interrupted", program_id="fixture-program",
        mode="comprehensive", plan=plan,
        coverage=(AssetCoverage(asset="one.example.test"),),
        approvals=({"status": "approved", "fingerprint": fingerprint,
                    "asset": "one.example.test",
                    "capability_id": action["capability_id"],
                    "operation": {"root": str(root)}},))
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tmp_path)
    absorbed = scheduler._absorb_ledger_executions(state)
    assert absorbed == 1, json.dumps({
        "verified_events": scheduler._verified_ledger_events(root),
        "fingerprint": fingerprint,
    }, default=str)
    assert scheduler._absorb_ledger_executions(state) == 0, (
        "an interrupted record must be idempotent")
    assert len(state.observations) == 1
    recovered = state.observations[0]
    assert recovered.kind == "inconclusive"
    assert recovered.request_cost == 0
    assert recovered.detail["interrupted_attempt"] is True
    assert recovered.detail["requires_operator_review"] is True
    expected_opid = scheduler._operation_key(
        state, "one.example.test", action)
    assert expected_opid in state.attempts, "unknown work must not auto-replay"
    assert scheduler._rearm_never_executed_attempts(state) == 0, (
        "an interrupted attempt must remain closed for operator review")
    assert scheduler._reclassify_retained_observations(state) == 0, (
        "a response artifact without trusted retention must not be promoted")
    assert state.candidate_findings == ()


def test_unified_correlation_is_bounded_per_rule() -> None:
    from agent.chain_discovery import KnowledgeRecord, generate_candidate_edges
    records = []
    for index in range(20):
        asset = "one.example.test" if index % 2 == 0 else "two.example.test"
        records.append(KnowledgeRecord(
            record_id="obs-bound-%d" % index, asset=asset,
            capability_id="controlled_duplicate_parameter_observation",
            kind="observation", statement="fixture", provenance="fixture",
            confidence="observed", supported=True,
            semantic_family="mutation_observation",
            data_object="shared-object",
            detail={"request_cost": 1}))
    stats = {}
    edges = generate_candidate_edges(records, max_edges=12, stats=stats)
    assert len(edges) <= 12
    assert stats["truncated"] is True
    assert stats["truncated_rules"]
    assert stats["record_count"] == len(records)


def test_model_edge_compaction_preserves_custom_semantics() -> None:
    from agent.chain_discovery import compact_edge_dict, expand_edge_dict
    edge = {
        "edge_id": "edge-model", "source_id": "obs-a", "target_id": "obs-b",
        "relationship": "depends_on", "supporting_observations": ["obs-a"],
        "preconditions": ["a model-proposed custom precondition"],
        "missing_evidence": ["custom missing evidence"],
        "contradictions": ["custom contradiction"],
        "rationale": "advisory only", "confidence": 0.2,
        "confidence_explanation": "custom explanation",
        "validation_capability_id": "", "requires_authorization": False,
        "rule": "shared_semantic_family", "origin": "model",
        "model_provenance": "model-fixture",
    }
    assert expand_edge_dict(compact_edge_dict(edge)) == edge
