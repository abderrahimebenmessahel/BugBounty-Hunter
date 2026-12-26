"""Regression tests for the 2026-11-19 engineering audit repairs.

Every test here pins one audit finding from
``docs/reports/ENGINEERING_AUDIT_2026-11-19.md``:

* A-1  the composer crash (``dict(CandidateEdge)``) that killed every
       chain-composition pass on the live campaign;
* A-2  the edge-vocabulary mismatch (0 of 29,802 live edges could ever be
       ``supported``; ``principal_differential`` was not even an EdgeType);
* A-3  ``SchedulerState.to_dict`` dropping ``candidate_findings``;
* A-4  the candidate path's end-to-end production seam (a demonstrated
       differential chain now yields a durable candidate finding);
* B-1  evidence-driven selection inside ``_next_action`` and the truthful
       ``action_selected`` reason;
* C-1/C-2/C-3  the bridge-directory trust gate (fail closed, GENERIC_WRITE,
       DENY ACEs);
* C-4  the cross-process input-queue redaction race and its honest count;
* C-5  the durable start request a refusing preflight used to leave
       claimable;
* C-6  the research-run slug traversal guard;
* C-7  the launch-approve idempotence fail-open on an unreadable envelope;
* C-8  the provider-key fragments the console's config screen can echo into
       the persisted log;
* C-9/C-10  the settings-guard and the authorization-missing surface;
* D-1  the semantics version the live ingestion path states (and the
       latent NameError in its merge).

Offline throughout: no request is issued anywhere in this file.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Mapping

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# ---------------------------------------------------------------------------
# Part 1 — the chain path (A-1, A-2, A-3, A-4)
# ---------------------------------------------------------------------------

_FIXTURE_PROGRAM: Dict[str, Any] = {
    "program_id": "777777",
    "name": "Fixture Differential Program",
    "platform": "hackerone",
    "url": "https://hackerone.com/fixture-differential",
    "last_reviewed": "2026-11-19T00:00:00Z",
    "restrictions": ["read only"],
    "scope": {
        "program_id": "777777",
        "in_scope": [
            {"value": "one.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
        ],
        "out_of_scope": [],
    },
}

_FIXTURE_SCOPE = {
    "schema_version": "bbh-scope-evidence-v1",
    "program_id": "777777",
    "handle": "fixture-differential",
    "team": "Fixture Differential Program",
    "offers_bounties": True,
    "retrieved_utc": "2026-11-19T00:00:00+00:00",
    "source": "fixture: the program authority",
    "complete": True,
    "error": "",
    "coverage": "all",
    "assets": [
        {"asset": "one.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
    ],
}

_CAPABILITY = "controlled_principal_differential_observation"


@pytest.fixture
def chain_tree(tmp_path: Path) -> Path:
    (tmp_path / "programs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "programs" / "777777.json").write_text(
        json.dumps(_FIXTURE_PROGRAM, indent=2, sort_keys=True),
        encoding="utf-8")
    evidence = tmp_path / "studio" / "scope_evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    # The evidence cache is keyed by the program's handle.
    (evidence / "fixture-differential.json").write_text(
        json.dumps(_FIXTURE_SCOPE, indent=2, sort_keys=True),
        encoding="utf-8")
    return tmp_path


def _differential_state(tree: Path, *, distinct: bool = True,
                        auth_field: str = "authorization_id") -> Any:
    """A launched chain-discovery campaign holding the Rule-2b shape: two
    executed observations of one capability on ONE asset under two
    authorizations (distinct, or the same one for the negative case).

    ``auth_field`` covers both production spellings: scheduler-recovered
    observations use ``authorization_id``; the frozen runner's live audit
    detail uses ``auth_id``.
    """
    from agent.autonomous_launch import launch_from_plan, prepare_launch_plan
    from agent.campaign_preparation import ScopeEvidence
    from agent.campaign_scheduler import Observation

    plan, blocked = prepare_launch_plan(
        data_dir=tree, program_id="777777", mode="chain_discovery")
    assert blocked is None, blocked
    program = json.loads(
        (tree / "programs" / "777777.json").read_text(encoding="utf-8"))
    evidence = ScopeEvidence.from_dict(_FIXTURE_SCOPE)
    _campaign_id, state = launch_from_plan(
        data_dir=tree, plan=plan, program=program, evidence=evidence,
        collaborators=_OfflineCollaborators(),
        worker_id="test-worker", tick=0)

    auth_a = "auth-principal-a"
    auth_b = "auth-principal-b" if distinct else auth_a

    def _detail(authorization: str) -> Dict[str, Any]:
        return {
            "runner_status": "verified_live", "supported": True,
            auth_field: authorization, "method": "GET",
            "credential_reference": "credential-ref-" + authorization,
            "application_provenance": {
                "source_evidence": "req-" + authorization,
                "extraction_method": "authorized_operation",
                "confidence": 1.0,
                "eligibility_reason": "the program evidence named this "
                                      "principal endpoint and input",
            },
            "response_observation": {
                "target_url": "https://one.example.com/account",
                "authorization_id": authorization,
                "status_code": 200,
                "body_digest": "digest-" + authorization,
                "normalized_body_digest": "normalized-digest-" + authorization,
                "body_length": 128,
            },
        }

    state.observations = (
        Observation(
            observation_id="obs-principal-a", asset="one.example.com",
            capability_id=_CAPABILITY, kind="observation",
            statement="the first principal's authorized outcome",
            provenance="authorized execution", confidence="observed",
            request_cost=1, detail=_detail(auth_a)),
        Observation(
            observation_id="obs-principal-b", asset="one.example.com",
            capability_id=_CAPABILITY, kind="observation",
            statement="the second principal's authorized outcome",
            provenance="authorized execution", confidence="observed",
            request_cost=1, detail=_detail(auth_b)),
    )
    # Production-shaped approvals: no auth_id field. The candidate path must
    # bind each one through its operation root's durable issued_context.json.
    approvals = []
    for label, authorization in (("a", auth_a), ("b", auth_b)):
        root = tree / "issued" / label
        root.mkdir(parents=True, exist_ok=True)
        (root / "issued_context.json").write_text(json.dumps({
            "auth_id": authorization,
            "campaign_id": state.campaign_id,
            "target_url": "https://one.example.com/account",
        }), encoding="utf-8")
        approvals.append({
            "fingerprint": "fingerprint-" + label,
            "asset": "one.example.com", "capability_id": _CAPABILITY,
            "status": "approved", "operation": {"root": str(root)}})
    state.approvals = tuple(approvals)
    return state


class _OfflineCollaborators:
    """Minimal collaborators: offline research yields a hypothesis."""

    def offline_research(self, asset, action, context):
        from agent.campaign_scheduler import StepResult
        return StepResult(kind="hypothesis",
                          statement="a hypothesis on %s" % asset,
                          confidence="hypothesis",
                          provenance="capability contract")

    def __getattr__(self, name):
        # Any collaborator surface the launch touches beyond offline
        # research resolves to the base class's inert default.
        from agent.campaign_scheduler import SchedulerCollaborators
        return getattr(SchedulerCollaborators(), name)


@pytest.mark.parametrize("auth_field", ["authorization_id", "auth_id"])
def test_a_demonstrated_differential_composes_a_chain_and_a_candidate(
        chain_tree: Path, auth_field: str) -> None:
    """A-1 + A-2 + A-4: the production seam runs, the vocabulary admits the
    differential shape, and the campaign's first candidate finding is
    derived from its own retained evidence.  The state assignment is the
    exact one every production caller performs, so composed chains cannot
    exist only as a transient inside _analyze_chains."""
    from agent.campaign_scheduler import CampaignScheduler

    state = _differential_state(chain_tree, auth_field=auth_field)
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    state.chains = scheduler._analyze_chains(state)

    # The composition pass ran: no "chain composition refused" note, and
    # the edges were recorded with the composer's own serialization.
    assert state.candidate_edges, "the generator produced no edges"
    statuses = {str(v.get("status")) for v in state.edge_validations}
    assert "supported" in statuses, (
        "no edge reached supported: the vocabulary still refuses the "
        "campaign's own differential shape (%s)" % statuses)
    demonstrated = [c for c in state.chains
                    if str(c.get("status")) == "demonstrated"]
    assert demonstrated, "no chain was demonstrated"
    assert state.candidate_findings, (
        "a demonstrated chain yielded no candidate finding")
    finding = dict(state.candidate_findings[0])
    assert finding["status"] == "candidate"
    assert finding["independently_validated"] is False
    assert finding["evidence"], "the candidate names no evidence"
    assert finding["reproduction"], "the candidate names no reproduction"
    # Production snapshots must carry the nested execution/response facts
    # into the candidate schema. Blank targets/digests would make the recipe
    # non-reproducible even though a candidate record exists.
    evidence = {item["authorization_id"]: item
                for item in finding["evidence"]}
    assert set(evidence) == {"auth-principal-a", "auth-principal-b"}
    for authorization, item in evidence.items():
        assert item["target_url"] == "https://one.example.com/account"
        assert item["method"] == "GET"
        assert item["response_status"] == "200"
        assert item["body_digest"] == "digest-" + authorization
        assert item["normalized_body_digest"] == (
            "normalized-digest-" + authorization)
        assert item["body_length"] == 128
    assert finding["authorizations_used"] == [
        "auth-principal-a", "auth-principal-b"]
    steps = finding["reproduction"]["steps"]
    assert len(steps) == 1 and steps[0]["asset"] == "one.example.com"
    requests = {item["authorization_id"]: item
                for item in steps[0]["requests"]}
    for authorization, item in requests.items():
        assert item["target_url"] == "https://one.example.com/account"
        assert item["credential_reference"] == (
            "credential-ref-" + authorization)
        assert item["method"] == "GET"


@pytest.mark.parametrize("normalized_distinct", [True, False])
def test_demonstrated_pair_survives_cap_then_requires_a_comparator(
        chain_tree: Path, normalized_distinct: bool) -> None:
    """The cap fix and the comparator gate compose on the production seam."""
    from agent.chain_composer import compose_chains
    from agent.chain_discovery import (
        generate_candidate_edges, validate_candidate_edge)
    from agent.campaign_scheduler import CampaignScheduler

    state = _differential_state(chain_tree)
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    first, second = state.observations
    if not normalized_distinct:
        second.detail["response_observation"]["normalized_body_digest"] = (
            first.detail["response_observation"]["normalized_body_digest"])
    edges = []
    validations = []
    semantic = {}
    assets = {}
    # These are production-shaped paths: they start at the real observation,
    # not at a synthetic asset exemption.  Their 140 explorations exceed the
    # two-result budget and their confidence exceeds the live pair's.
    for index in range(70):
        hyp_a = "hyp-%d-a" % index
        hyp_b = "hyp-%d-b" % index
        edges += [
            {"edge_id": "h%d-a" % index, "source_id": first.observation_id,
             "target_id": hyp_a, "relationship": "enables",
             "confidence": 0.9},
            {"edge_id": "h%d-b" % index, "source_id": hyp_a,
             "target_id": hyp_b, "relationship": "enables",
             "confidence": 0.9}]
        validations += [
            {"edge_id": "h%d-a" % index, "status": "hypothetical"},
            {"edge_id": "h%d-b" % index, "status": "hypothetical"}]
        semantic.update({hyp_a: "one", hyp_b: "two"})
        assets.update({hyp_a: "one.example.com", hyp_b: "one.example.com"})
    records = scheduler._knowledge_records(state)
    generated = generate_candidate_edges(
        records, eligible_assets=["one.example.com"])
    live_edge = next(e for e in generated
                     if e.relationship == "principal_differential")
    edges.append(live_edge.to_dict())
    validations.append(validate_candidate_edge(
        live_edge, records, eligible_assets=["one.example.com"]).to_dict())
    for observation in (first, second):
        semantic[observation.observation_id] = "authorization_context"
        assets[observation.observation_id] = observation.asset
    demonstrated = {first.observation_id, second.observation_id}
    capabilities = {o.observation_id: o.capability_id
                    for o in (first, second)}
    composed = compose_chains(
        edges=edges, validations=validations,
        semantic_by_record=semantic, asset_by_record=assets,
        demonstrated_records=demonstrated,
        observation_records=demonstrated, asset_records=set(),
        capability_id_by_record=capabilities, program_id=state.program_id,
        campaign_id=state.campaign_id, limit=2)
    live = [c for c in composed if c.get("status") == "demonstrated"]
    if normalized_distinct:
        assert len(live) == 1, composed
    else:
        assert live == [], composed

    state.candidate_findings = ()
    findings = scheduler._candidate_findings_for(state, composed)
    if normalized_distinct:
        assert len(findings) == 1
        assert findings[0]["comparison"]["type"] == (
            "principal_differential_v1")
    else:
        assert findings == ()


@pytest.mark.parametrize("with_discovery", [False, True])
def test_launch_producer_preserves_reproduction_metadata(
        tmp_path: Path, monkeypatch, with_discovery: bool) -> None:
    """Drive the real ProductionCollaborators.execute_target_facing with a
    retained outcome. The top-level response observation and opaque context
    reference must survive with OR without parameter discovery, and resolved
    inputs must not be reset by the discovery merge."""
    from agent.autonomous_launch import ProductionCollaborators
    from agent.campaign_scheduler import (
        CampaignScheduler, Observation, operation_fingerprint)

    root = tmp_path / "prepared"
    root.mkdir()
    (root / "issued_context.json").write_text("{}", encoding="utf-8")
    response = {
        "target_url": "https://one.example.com/account",
        "authorization_id": "auth-live",
        "status_code": 200, "body_digest": "digest-live",
        "body_length": 128,
    }
    outcome = {
        "executed": True, "runner_status": "verified_live",
        "requests_made": 1,
        "retention": {"status": "retained"},
        "recorded": {"evidence_count": 1,
                     "reference": {"id": "evidence-live"}},
        "response_observation": response,
        "audit": {"auth_id": "auth-live",
                  "target": response["target_url"], "method": "GET"},
    }
    if with_discovery:
        outcome["discovered_parameters"] = {
            "parameters": [{"name": "q"}], "count": 1,
            "record": "", "target_url": response["target_url"]}
    monkeypatch.setattr(
        "agent.autonomous_launch.execute_authorized_operation",
        lambda *args, **kwargs: outcome)
    collaborators = ProductionCollaborators.__new__(ProductionCollaborators)
    collaborators.data_dir = tmp_path
    collaborators.program = _FIXTURE_PROGRAM
    from agent.campaign_preparation import ScopeEvidence
    collaborators.evidence = ScopeEvidence.from_dict(_FIXTURE_SCOPE)
    (root / "authoritative_scope_evidence.json").write_text(
        json.dumps(_FIXTURE_SCOPE), encoding="utf-8")
    collaborators.current_epoch = None
    action = {"capability_id": _CAPABILITY,
              "resolved_inputs": {"query_key": "q"}}
    # Prepared roots are operation-specific: two principals can share an
    # asset/capability without sharing a root or manager campaign.
    collaborators.roots = {
        ("one.example.com", operation_fingerprint(
            "one.example.com", action)): str(root)}

    step = collaborators.execute_target_facing(
        "one.example.com", action,
        {"credential_reference": "credential-ref-live"})
    assert step.kind == "observation"
    assert step.detail["credential_reference"] == "credential-ref-live"
    assert step.detail["response_observation"] == response
    assert step.detail["resolved_inputs"] == {"query_key": "q"}

    observation = Observation(
        observation_id="obs-live", asset="one.example.com",
        capability_id=_CAPABILITY, kind=step.kind,
        statement=step.statement, provenance=step.provenance,
        confidence=step.confidence, request_cost=step.request_cost,
        detail=step.detail)
    snapshot = CampaignScheduler._observation_snapshot(observation)
    assert snapshot["authorization_id"] == "auth-live"
    assert snapshot["credential_reference"] == "credential-ref-live"
    assert snapshot["target_url"] == response["target_url"]
    assert snapshot["response_status"] == "200"
    assert snapshot["body_digest"] == "digest-live"
    assert snapshot["body_length"] == 128


def test_recovered_observation_preserves_digest_and_reference(
        tmp_path: Path) -> None:
    """Ledger/response recovery retains the same required facts instead of
    forcing a candidate to fall back to an incomplete recipe."""
    from agent.campaign_scheduler import (
        CampaignScheduler, Observation, _retained_response_observation)

    root = tmp_path / "prepared"
    (root / "response_observations").mkdir(parents=True)
    target = "https://one.example.com/account"
    (root / "prepared_campaign.json").write_text(json.dumps({
        "program_id": "prog-recovery", "capability_id": _CAPABILITY,
        "target_url": target, "research_stage": "",
        "dossier": {"capability": {
            "credential_reference": "credential-ref-recovered"}}}),
        encoding="utf-8")
    (root / "issued_context.json").write_text(json.dumps({
        "auth_id": "auth-recovered", "target_url": target,
    }), encoding="utf-8")
    from agent.response_observation import capture_response_observation
    record = capture_response_observation(
        root, asset="one.example.com", capability_id=_CAPABILITY,
        target_url=target, request_id="req-recovery", mission_id="mission-1",
        authorization_id="auth-recovered", program_id="prog-recovery",
        evidence_lines=["GET /account -> 200", "Content-Type: application/json",
                        "Content-Length: 2", "Body preview (2 chars): {}"])
    assert record is not None
    facts = _retained_response_observation(
        root, target=record["target_url"])
    assert facts is not None
    assert facts["body_digest"] == record["body_digest"]
    assert facts["credential_reference"] == "credential-ref-recovered"

    observation = Observation(
        observation_id="obs-recovered", asset="one.example.com",
        capability_id=_CAPABILITY, kind="observation",
        statement="recovered", provenance="authorized execution",
        confidence="observed", request_cost=1,
        detail={**facts, "target_url": record["target_url"],
                "method": "GET"})
    snapshot = CampaignScheduler._observation_snapshot(observation)
    assert snapshot["authorization_id"] == "auth-recovered"
    assert snapshot["credential_reference"] == "credential-ref-recovered"
    assert snapshot["target_url"] == record["target_url"]
    assert snapshot["response_status"] == "200"
    assert snapshot["body_digest"] == record["body_digest"]
    assert snapshot["body_length"] == record["body_length"]


def test_repeated_analysis_preserves_existing_candidates(
        chain_tree: Path) -> None:
    """A second identical pass must not replace prior candidates with the
    helper's empty set of newly derived findings."""
    from agent.campaign_scheduler import CampaignScheduler

    state = _differential_state(chain_tree)
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    state.chains = scheduler._analyze_chains(state)
    assert len(state.candidate_findings) == 1
    finding_id = state.candidate_findings[0]["finding_id"]

    state.chains = scheduler._analyze_chains(state)
    assert len(state.candidate_findings) == 1
    assert state.candidate_findings[0]["finding_id"] == finding_id


def test_a_foreign_authorization_is_not_accepted(
        chain_tree: Path) -> None:
    """A differential with valid shape still cannot cite an authorization
    absent from the approved operation roots."""
    from dataclasses import replace
    from agent.campaign_scheduler import CampaignScheduler

    state = _differential_state(chain_tree)
    foreign = state.observations[1]
    detail = dict(foreign.detail)
    detail["authorization_id"] = "auth-foreign"
    response = dict(detail["response_observation"])
    response["authorization_id"] = "auth-foreign"
    detail["response_observation"] = response
    state.observations = (
        state.observations[0], replace(foreign, detail=detail))
    state.candidate_findings = ()
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    state.chains = scheduler._analyze_chains(state)
    assert not state.candidate_findings


def test_hypothesis_backed_one_and_multi_hop_chains_are_not_candidates(
        chain_tree: Path) -> None:
    """The exact H→A→B bypass: a supported dependency followed by a
    supported differential must not smuggle an unexecuted H into either a
    demonstrated chain or a candidate.  The valid A↔B differential may still
    produce its own candidate; the test does not require an empty campaign."""
    from agent.campaign_scheduler import CampaignScheduler, Observation

    state = _differential_state(chain_tree)
    other = state.observations[0]
    target = state.observations[1]
    hypothesis_id = "hyp-unexecuted"
    state.observations = (
        Observation(
            observation_id=hypothesis_id, asset="one.example.com",
            capability_id=_CAPABILITY, kind="hypothesis",
            statement="an unexecuted dependency premise",
            provenance="capability contract", confidence="hypothesis",
            detail={"depends_on": (target.observation_id,),
                    "authorization_id": "auth-principal-a"}),
        target,
        other,
    )
    state.candidate_findings = ()
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    state.chains = scheduler._analyze_chains(state)

    for chain in state.chains:
        if str(chain.get("status")) != "demonstrated":
            continue
        for transition in chain.get("transitions") or ():
            assert hypothesis_id not in (
                str(transition.get("source", "")),
                str(transition.get("target", ""))), chain
        assert hypothesis_id not in set().union(*[
            set(transition.get("evidence_refs") or ())
            for transition in chain.get("transitions") or ()])
    for finding in state.candidate_findings:
        assert all(item["observation_id"] != hypothesis_id
                   for item in finding["evidence"]), finding


def test_a_shared_authorization_is_not_a_differential(chain_tree: Path) -> None:
    """A-2 negative: two observations under the SAME authorization are a
    repeat, not a differential -- the validator proves the distinction
    itself and refuses to call the edge supported."""
    from agent.campaign_scheduler import CampaignScheduler

    state = _differential_state(chain_tree, distinct=False)
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    scheduler._analyze_chains(state)
    statuses = {str(v.get("status")) for v in state.edge_validations}
    assert "supported" not in statuses
    assert not [c for c in state.chains
                if str(c.get("status")) == "demonstrated"]
    assert not state.candidate_findings


def test_a_non_observation_target_is_never_demonstrated() -> None:
    """A-2 negative: with real records on both sides, a differential whose
    target is only a hypothesis reaches the evidence decision and stays
    hypothetical.  It is not rejected merely for missing records."""
    from agent.chain_discovery import (
        CandidateEdge, KnowledgeRecord, validate_candidate_edge)

    records = [
        KnowledgeRecord(
            record_id="obs-a", asset="one.example.com",
            capability_id=_CAPABILITY, kind="observation",
            statement="the first principal's executed outcome",
            provenance="authorized execution", confidence="observed",
            detail={"authorization_id": "auth-a"}),
        KnowledgeRecord(
            record_id="hyp-b", asset="one.example.com",
            capability_id=_CAPABILITY, kind="hypothesis",
            statement="an unexecuted second-side hypothesis",
            provenance="capability contract", confidence="hypothesis",
            detail={"authorization_id": "auth-b"}),
    ]
    edge = CandidateEdge(
        edge_id="edge-t", source_id="obs-a", target_id="hyp-b",
        relationship="principal_differential",
        supporting_observations=("obs-a",), preconditions=(),
        missing_evidence=(), contradictions=(), rationale="r",
        confidence=0.5, confidence_explanation="x")
    validation = validate_candidate_edge(edge, records)
    assert validation.status == "hypothetical", validation.reasons


def test_the_candidate_findings_survive_persistence(chain_tree: Path) -> None:
    """A-3: to_dict/from_dict are symmetric for candidate findings."""
    from agent.campaign_scheduler import CampaignScheduler, SchedulerState

    state = _differential_state(chain_tree)
    state.candidate_findings = ({"finding_id": "finding-x",
                                 "status": "candidate",
                                 "claim": "the observed differential"},)
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    reloaded = SchedulerState.from_dict(scheduler_state_dict(state))
    assert reloaded.candidate_findings, (
        "to_dict dropped candidate_findings: a derived candidate would be "
        "lost at the next persist/reload")
    assert reloaded.candidate_findings[0]["finding_id"] == "finding-x"


def scheduler_state_dict(state: Any) -> Dict[str, Any]:
    return state.to_dict()


def test_the_composer_yields_one_chain_for_a_two_edge_path() -> None:
    """The double ``_walk`` recursion is gone: one two-edge path composes
    exactly one chain record, and the walk budget is spent once."""
    from agent.chain_composer import compose_chains

    edges = [
        {"edge_id": "e1", "source_id": "obs-a", "target_id": "obs-b",
         "relationship": "principal_differential", "confidence": 0.5},
        {"edge_id": "e2", "source_id": "obs-b", "target_id": "obs-c",
         "relationship": "enables", "confidence": 0.4},
    ]
    validations = [
        {"edge_id": "e1", "status": "supported", "reasons": ()},
        {"edge_id": "e2", "status": "hypothetical", "reasons": ()},
    ]
    chains = compose_chains(
        edges=edges, validations=validations,
        semantic_by_record={"obs-a": "the first outcome",
                            "obs-b": "the second outcome"},
        # The walk starts where the campaign can stand: an asset-backed
        # record.  An empty map gives the walk no starting node at all.
        asset_by_record={"obs-a": "one.example.com",
                         "obs-b": "one.example.com",
                         "obs-c": "one.example.com"},
        demonstrated_records={"obs-a", "obs-b"},
        capability_id_by_record={}, program_id="p", campaign_id="c")
    titles = [c["chain_id"] for c in chains]
    assert len(titles) == len(set(titles)), "a path was composed twice"
    # The one-hop differential (its only hop supported, its target an
    # executed observation) is demonstrated; any longer chain whose later
    # hop is hypothetical is honestly a hypothesis.
    assert any(c["status"] == "demonstrated" for c in chains)
    assert all(c["hops"] >= 1 for c in chains)


def test_the_walk_records_each_path_once() -> None:
    """Pin the duplicated recursion itself, not the composer's downstream
    chain-id deduplication (which could hide the duplicate).  A two-edge
    path has exactly two recordable prefixes: (e1) and (e1, e2)."""
    from agent.chain_composer import _walk

    e1 = {"edge_id": "e1", "source_id": "obs-a", "target_id": "obs-b",
          "confidence": 0.5}
    e2 = {"edge_id": "e2", "source_id": "obs-b", "target_id": "obs-c",
          "confidence": 0.4}
    adjacency = {"obs-a": [e1], "obs-b": [e1, e2], "obs-c": [e2]}
    validations = {"e1": {"status": "supported"},
                   "e2": {"status": "hypothetical"}}
    out = []
    explored = [0]
    _walk("obs-a", ("obs-a",), (), adjacency,
          {"e1": e1, "e2": e2}, validations, out, explored, budget=64,
          observation_records={"obs-a", "obs-b", "obs-c"})
    assert len(out) == 2, (
        "a recursive branch was walked twice: %r" % (out,))
    assert explored[0] == 2


# ---------------------------------------------------------------------------
# Part 2 — evidence-driven selection (B-1)
# ---------------------------------------------------------------------------

def _derived_action(capability: str) -> Dict[str, Any]:
    return {
        "capability_id": capability,
        "execution_class": "class_3_target_facing_execution",
        "expected_cost_requests": 1,
        "risk": "read-only observation",
        "prerequisites": (),
        "why_selected": ("the retained response observation names the "
                         "duplicate-key behavior; this request observes "
                         "whether the behavior depends on the query value"),
        "resolved_inputs": {},
        "inputs_needed": [],
        "evidence_for": [],
        "selection_factors": {"behavioral_follow_up": {"behavior": "x"}},
        "requires_request": True,
        "pinnable": True,
    }


def _first_pass_action(capability: str) -> Dict[str, Any]:
    return {
        "capability_id": capability,
        "execution_class": "class_3_target_facing_execution",
        "expected_cost_requests": 1,
        "risk": "read-only observation",
        "prerequisites": (),
        "why_selected": "the plan's static gain estimate",
        "resolved_inputs": {},
        "inputs_needed": [],
        "evidence_for": [],
        "selection_factors": {"expected_information_gain": 1.0},
        "requires_request": True,
        "pinnable": True,
    }


def test_the_evidence_derived_action_outranks_its_asset_neighbors(
        chain_tree: Path) -> None:
    """B-1: within an asset, an action derived FROM retained evidence is
    selected before the asset's remaining first-pass actions."""
    from agent.campaign_scheduler import (
        _is_evidence_derived, CampaignScheduler)

    state = _differential_state(chain_tree)
    first = _first_pass_action(_CAPABILITY)
    derived = _derived_action("controlled_evidence_parameter_observation")
    state.plan["assets"][0]["actions"] = [first, derived]
    state.coverage[0].state = "partially_assessed"

    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    assert _is_evidence_derived(derived)
    assert not _is_evidence_derived(first)
    asset, action, _coverage = scheduler._next_action(state)
    assert asset == state.plan["assets"][0]["asset"]
    assert action["capability_id"] == derived["capability_id"], (
        "selection ignored the evidence-derived action and kept plan order")


def test_plan_order_still_decides_between_assets(chain_tree: Path) -> None:
    """B-1 boundary: the preference is WITHIN an asset.  An earlier asset's
    first-pass action still outranks a later asset's derived action, so a
    hot asset cannot starve the plan's coverage."""
    from agent.campaign_scheduler import CampaignScheduler

    tree = chain_tree
    plan = json.loads(json.dumps(_FIXTURE_PROGRAM))
    plan["scope"]["in_scope"].append(
        {"value": "two.example.com", "asset_type": "url",
         "description": "", "authoritative_value": ""})
    (tree / "programs" / "777777.json").write_text(
        json.dumps(plan, indent=2, sort_keys=True), encoding="utf-8")
    scope = json.loads(json.dumps(_FIXTURE_SCOPE))
    scope["assets"].append(
        {"asset": "two.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""})
    (tree / "studio" / "scope_evidence" / "fixture-differential.json").write_text(
        json.dumps(scope, indent=2, sort_keys=True), encoding="utf-8")

    state = _differential_state(tree)
    assets = state.plan["assets"]
    if len(assets) < 2:
        pytest.skip("the planner produced fewer assets than the fixture")
    derived = _derived_action("controlled_evidence_parameter_observation")
    # A clean selection fixture: nothing attempted, nothing parked, no
    # rate windows, no ceilings spent -- the ONLY difference between the
    # two assets is which actions their plans hold.
    state.attempts = []
    state.parked = ()
    state.rate_deferred = {}
    state.capability_requests = {}
    assets[0]["actions"] = [_first_pass_action(
        "controlled_openapi_schema_observation")]
    assets[1]["actions"] = [_first_pass_action(_CAPABILITY), derived]
    state.coverage[0].state = "partially_assessed"
    state.coverage[1].state = "partially_assessed"

    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tree)
    asset, action, _coverage = scheduler._next_action(state)
    assert asset == assets[0]["asset"], (
        "an evidence preference across assets would let one asset starve "
        "the plan's coverage")


def test_the_selection_reason_cites_the_evidence(chain_tree: Path) -> None:
    """B-1: the recorded ``action_selected`` reason names the evidence for
    a derived action, and keeps the plan-order sentence for the rest."""
    from agent.campaign_scheduler import CampaignScheduler

    state = _differential_state(chain_tree)
    derived = _derived_action("controlled_evidence_parameter_observation")
    state.plan["assets"][0]["actions"] = [
        _first_pass_action(_CAPABILITY), derived]
    state.coverage[0].state = "partially_assessed"

    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=chain_tree)
    _asset, action, _coverage = scheduler._next_action(state)
    # The event the run loop writes is a function of the SAME predicate the
    # selection used; assert the reason construction on the chosen action.
    assert scheduler._selection_reason(action) .startswith("evidence-derived")
    plain = _first_pass_action(_CAPABILITY)
    assert scheduler._selection_reason(plain) == (
        "highest-priority unscheduled action for the next eligible asset "
        "in plan order")


def test_every_derivation_provenance_has_a_truthful_reason() -> None:
    """B-1: the follow-up pass's provenance keys are evidence-derived too,
    and a missing summary cannot relabel the choice as plan order."""
    from agent.campaign_scheduler import CampaignScheduler

    scheduler = CampaignScheduler(
        campaign_id="camp-reason", data_dir=PROJECT_ROOT / "data")
    for key in ("behavioral_follow_up", "differential_pair",
                "reflection_context", "evidence_input_provenance",
                "url_surface_provenance"):
        action = _derived_action("controlled_evidence_parameter_observation")
        action["selection_factors"] = {key: {}}
        action["why_selected"] = ""
        reason = scheduler._selection_reason(action)
        assert reason.startswith("evidence-derived:"), (key, reason)
        assert "selection factors" in reason


# ---------------------------------------------------------------------------
# Part 3 — the bridge trust gate (C-1, C-2, C-3)
# ---------------------------------------------------------------------------

def test_a_deny_ace_is_not_a_writer() -> None:
    """C-3: a DENY ACE's mask names what it blocks; counting it as a
    writer reported a foreign writer the directory does not have."""
    from bugbounty.hermes_bridge.perms import _parse_aces

    sddl = ("D:AI(A;OICI;0x1301bf;;;S-1-5-21-1000)"
            "(D;OICI;0x1301bf;;;S-1-5-21-2000)")
    aces = _parse_aces(sddl)
    sids = {sid for sid, _inherited, _write in aces}
    assert "S-1-5-21-1000" in sids
    assert "S-1-5-21-2000" not in sids, "a DENY ace was counted as a writer"


def test_a_generic_write_ace_is_a_writer() -> None:
    """C-2: GENERIC_WRITE (0x40000000) grants write; the old mask set
    missed it and read the boundary as clean."""
    from bugbounty.hermes_bridge.perms import _parse_aces

    sddl = "D:AI(A;OICI;0x40000000;;;S-1-5-21-3000)"
    aces = _parse_aces(sddl)
    assert any(sid == "S-1-5-21-3000" and write
               for sid, _inherited, write in aces)


def test_an_unavailable_inspection_is_not_a_clean_report(tmp_path: Path) -> None:
    """C-1: the unavailable path must NOT read as operator_scoped-clean.
    It reports available=False with checked=False, and the daemon's gate
    treats an unverifiable Windows boundary as a refusal."""
    from bugbounty.hermes_bridge import perms as bridge_perms

    report = bridge_perms.inspect_bridge_dir(tmp_path / "does-not-exist")
    assert report.available is False
    assert report.checked is False

    source = (PROJECT_ROOT / "bugbounty" / "hermes_bridge" / "daemon.py"
              ).read_text(encoding="utf-8")
    assert 'not report.available and sys.platform == "win32"' in source, (
        "the daemon gate must fail closed when the inspection could not "
        "run on Windows")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ACL inspection")
def test_a_successful_inspection_is_marked_checked(
        tmp_path: Path, monkeypatch) -> None:
    """C-1: checked is evidence that an inspection ran, not a field that is
    permanently false by default."""
    from bugbounty.hermes_bridge import perms as bridge_perms

    owner = "S-1-5-21-1000-2000-3000-4000-5000"
    monkeypatch.setattr(bridge_perms, "_current_user_sid", lambda: owner)
    monkeypatch.setattr(
        bridge_perms, "_sddl_for",
        lambda _path: "D:AI(A;OICI;0x1301bf;;;%s)" % owner)
    report = bridge_perms.inspect_bridge_dir(tmp_path)
    assert report.available is True
    assert report.checked is True
    assert report.operator_scoped is True


# ---------------------------------------------------------------------------
# Part 4 — the input-queue redaction (C-4)
# ---------------------------------------------------------------------------

class _UnavailableLock:
    def __enter__(self):
        return False

    def __exit__(self, *_exc):
        return False


def _bridge_with_inputs(tmp_path: Path, count: int) -> Path:
    from bugbounty.hermes_bridge import state as bs

    bridge = bs.bridge_dir(tmp_path / "bridge")
    bridge.mkdir(parents=True, exist_ok=True)
    for i in range(count):
        bs.append_input(bridge, "secret-value-%d" % i)
    return bridge


def test_an_append_during_redaction_is_not_lost(tmp_path: Path) -> None:
    """C-4: the GUI appends from ANOTHER process while the daemon
    rewrites; with the cross-process lock held from before the read until
    after the replace, nothing appended in that window disappears."""
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 3)
    stop = threading.Event()
    appended: list = []

    def _appender() -> None:
        i = 0
        while not stop.is_set():
            seq = bs.append_input(bridge, "late-input-%d" % i)
            appended.append(seq)
            i += 1
            time.sleep(0.001)

    worker = threading.Thread(target=_appender, daemon=True)
    worker.start()
    try:
        for _ in range(6):
            bs.redact_consumed_inputs(bridge, cursor=3)
            time.sleep(0.005)
    finally:
        stop.set()
        worker.join(timeout=5)

    lines = [json.loads(line) for line in
             (bridge / bs.INPUT_QUEUE_FILE).read_text(encoding="utf-8")
             .splitlines() if line.strip()]
    texts = [str(record.get("text")) for record in lines]
    for i, _seq in enumerate(appended):
        assert "late-input-%d" % i in texts, (
            "an input appended during the rewrite was destroyed: %d of %d "
            "lines survived" % (len(texts), 3 + len(appended)))


def test_a_failed_replace_masks_nothing_and_says_so(tmp_path: Path,
                                                    monkeypatch) -> None:
    """C-4 (D6): when the replace fails, nothing was masked at rest, and
    the honest return value is 0 -- not the would-be count."""
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 2)

    def _failing_replace(src, dst):
        raise PermissionError("another handle refuses the replace")

    monkeypatch.setattr(bs.os, "replace", _failing_replace)
    assert bs.redact_consumed_inputs(bridge, cursor=2) == 0
    # The plaintext is still on disk (a failed rewrite is not a session
    # failure) and no false success was reported.
    raw = (bridge / bs.INPUT_QUEUE_FILE).read_text(encoding="utf-8")
    assert "secret-value-0" in raw


def test_no_redaction_temp_file_survives_a_rewrite(tmp_path: Path) -> None:
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 2)
    assert bs.redact_consumed_inputs(bridge, cursor=2) == 2
    leftovers = [p.name for p in bridge.iterdir()
                 if ".redacting" in p.name]
    assert not leftovers, leftovers


def test_an_unavailable_lock_prevents_the_rewrite(
        tmp_path: Path, monkeypatch) -> None:
    """C-4: contention is not permission to rewrite unprotected.  When the
    OS lock cannot be acquired, redaction returns zero and leaves the queue
    intact for a later attempt."""
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 2)
    monkeypatch.setattr(bs, "_queue_file_lock",
                        lambda _bridge: _UnavailableLock())
    assert bs.redact_consumed_inputs(bridge, cursor=2) == 0
    raw = (bridge / bs.INPUT_QUEUE_FILE).read_text(encoding="utf-8")
    assert "secret-value-0" in raw
    assert "secret-value-1" in raw


def test_append_refuses_when_the_lock_is_unavailable(
        tmp_path: Path, monkeypatch) -> None:
    """C-4: an appender may not proceed after lock acquisition fails; its
    input is neither written nor acknowledged."""
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 1)
    queue = bridge / bs.INPUT_QUEUE_FILE
    before = queue.read_bytes()
    monkeypatch.setattr(bs, "_queue_file_lock",
                        lambda _bridge: _UnavailableLock())
    with pytest.raises(bs.QueueLockUnavailable, match="retry"):
        bs.append_input(bridge, "must-not-be-lost-or-acknowledged")
    assert queue.read_bytes() == before


def test_reset_refuses_when_the_lock_is_unavailable(
        tmp_path: Path, monkeypatch) -> None:
    """C-4: a session reset may not truncate the queue without its guard."""
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 1)
    queue = bridge / bs.INPUT_QUEUE_FILE
    before = queue.read_bytes()
    monkeypatch.setattr(bs, "_queue_file_lock",
                        lambda _bridge: _UnavailableLock())
    with pytest.raises(bs.QueueLockUnavailable, match="retry"):
        bs.reset_input_queue(bridge)
    assert queue.read_bytes() == before


@pytest.mark.skipif(os.name != "nt", reason="Windows byte-range lock contention")
def test_a_competing_process_cannot_append_until_the_lock_is_released(
        tmp_path: Path) -> None:
    """Real cross-process contention: the child gets a retryable refusal
    while this process owns the lock, then the same append succeeds."""
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 1)
    script = (
        "import sys; sys.path.insert(0, sys.argv[1]);"
        "from pathlib import Path;"
        "from bugbounty.hermes_bridge.state import ("
        "append_input, QueueLockUnavailable)\n"
        "try:\n"
        "    append_input(Path(sys.argv[2]), 'contended-input')\n"
        "except QueueLockUnavailable:\n"
        "    sys.exit(23)\n")
    with bs._queue_file_lock(bridge) as locked:
        assert locked is True
        refused = subprocess.run(
            [sys.executable, "-c", script, str(PROJECT_ROOT), str(bridge)],
            timeout=25)
        assert refused.returncode == 23, refused.returncode
        queue = (bridge / bs.INPUT_QUEUE_FILE).read_text(encoding="utf-8")
        assert "contended-input" not in queue

    accepted = subprocess.run(
        [sys.executable, "-c", script, str(PROJECT_ROOT), str(bridge)],
        timeout=10)
    assert accepted.returncode == 0, accepted.returncode
    queue = (bridge / bs.INPUT_QUEUE_FILE).read_text(encoding="utf-8")
    assert "contended-input" in queue


def test_a_torn_queue_tail_is_not_marked_consumed(tmp_path: Path) -> None:
    """The pending-input cursor advances only across complete records; a
    torn tail and every line after it remain pending for the next poll."""
    from bugbounty.hermes_bridge import state as bs

    bridge = _bridge_with_inputs(tmp_path, 1)
    queue = bridge / bs.INPUT_QUEUE_FILE
    with queue.open("a", encoding="utf-8") as handle:
        handle.write('{"seq": 2, "text": "unfinished"\n')
        handle.write(json.dumps(
            {"seq": 3, "text": "later", "at": "now"}) + "\n")
    entries, cursor = bs.pending_inputs(bridge, 0)
    assert [entry["seq"] for entry in entries] == [1]
    assert cursor == 1

    # The writer completes the previously torn line.  Nothing after it was
    # swallowed by the earlier read.
    raw = queue.read_text(encoding="utf-8")
    queue.write_text(
        raw.replace('{"seq": 2, "text": "unfinished"\n',
                    '{"seq": 2, "text": "finished"}\n'),
        encoding="utf-8")
    entries, cursor = bs.pending_inputs(bridge, cursor)
    assert [entry["seq"] for entry in entries] == [2, 3]
    assert cursor == 3


# ---------------------------------------------------------------------------
# Part 5 — the durable start request (C-5) and studio surfaces (C-6, C-9)
# ---------------------------------------------------------------------------

def _gui(tmp_path: Path):
    from bugbounty.gui import api as gui_api
    from bugbounty.gui.runtime import build_backends

    data_dir = tmp_path / "gui-data"
    data_dir.mkdir()
    return gui_api.GuiApi(build_backends(data_dir=str(data_dir)))


def _refusing_preflight(api) -> Any:
    from agent.run_preflight import (
        BlockerCode, PreflightBlocker, PreflightReport)
    return PreflightReport(
        data_dir=str(api.b.data_dir),
        blockers=(PreflightBlocker(
            code=BlockerCode.NO_PROGRAMS_INDEXED,
            summary="no programs are indexed",
            detail="the fixture tree is empty"),))


def _passing_preflight(api) -> Any:
    from agent.run_preflight import PreflightReport
    return PreflightReport(data_dir=str(api.b.data_dir), blockers=())


def test_a_refusing_preflight_writes_no_claimable_request(
        tmp_path: Path, monkeypatch) -> None:
    """C-5: the durable request is written only AFTER the preflight
    passes; a refusal leaves nothing for the supervisor to claim."""
    api = _gui(tmp_path)
    monkeypatch.setattr(api, "_run_preflight",
                        lambda **kwargs: _refusing_preflight(api))
    payload = api.run_start({}, {"requested_by": "test"})
    assert payload["requested"] is False
    assert payload["preflight_blocking"] is True
    from bugbounty.run_supervisor import state as supervisor_state
    directory = supervisor_state.run_requests_dir(api.b.data_dir)
    waiting = list(directory.glob("*.json")) if directory.is_dir() else []
    assert not waiting, (
        "a refusing preflight left a durable start request the supervisor "
        "would still claim: %s" % waiting)


def test_a_passing_preflight_writes_exactly_one_request(
        tmp_path: Path, monkeypatch) -> None:
    api = _gui(tmp_path)
    monkeypatch.setattr(api, "_run_preflight",
                        lambda **kwargs: _passing_preflight(api))
    payload = api.run_start({}, {"requested_by": "test"})
    assert payload["requested"] is True
    assert payload["request_durable"] is True
    from bugbounty.run_supervisor import state as supervisor_state
    directory = supervisor_state.run_requests_dir(api.b.data_dir)
    assert len(list(directory.glob("*.json"))) == 1


def test_the_operator_view_does_not_call_a_refusal_recorded() -> None:
    """C-5 front end: the refusal payload is rendered as a refusal, never
    as the success toast 'Start request recorded'."""
    source = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
              "views" / "autonomous-run.js").read_text(encoding="utf-8")
    assert "if (result.requested === false)" in source
    assert "Start refused. No request was written." in source
    refusal_branch = source.split("if (result.requested === false)", 1)[1]
    refusal_branch = refusal_branch.split("} else {", 1)[0]
    assert "Start request recorded" not in refusal_branch


def test_a_traversal_slug_is_refused(tmp_path: Path) -> None:
    """C-6: the research-run route applies the same slug guard as the
    studio routes."""
    api = _gui(tmp_path)
    from bugbounty.gui.api import GuiApiError
    with pytest.raises(GuiApiError):
        api._research_run({"slug": "../outside"})


def test_a_missing_settings_object_does_not_crash_the_route(
        tmp_path: Path, monkeypatch) -> None:
    """C-9: exercise the exact configuration reader used by the route with
    a None settings object, not just an earlier slug refusal."""
    api = _gui(tmp_path)
    monkeypatch.setattr(api, "_settings", lambda: None)
    assert api._research_settings() == {}

    # The route still fails closed normally when no preparation exists.
    from bugbounty.gui.api import GuiApiError
    with pytest.raises(GuiApiError):
        api._research_run({"slug": "no-such-preparation"})


# ---------------------------------------------------------------------------
# Part 6 — the launch-approve idempotence (C-7)
# ---------------------------------------------------------------------------

def test_an_unreadable_envelope_is_not_an_issued_campaign(
        tmp_path: Path) -> None:
    """C-7: the idempotence branch fails closed.  Source-level pin: an
    OSError/ValueError on the envelope read now records ``already_issued
    = False`` (re-issue), never ``True``."""
    source = (PROJECT_ROOT / "bugbounty" / "gui" / "api.py").read_text(
        encoding="utf-8")
    assert "already_issued = False" in source
    assert "already_issued = True" not in source, (
        "an unreadable envelope still reads as already issued: the "
        "scheduling approval lands against a dead envelope")


# ---------------------------------------------------------------------------
# Part 7 — the console key fragments (C-8)
# ---------------------------------------------------------------------------

def test_the_daemon_redacts_the_displayed_key_fragments(tmp_path: Path) -> None:
    """C-8: the config screen prints ``key[:8]...key[-4:]``; both
    fragments are redacted from the persisted log."""
    from bugbounty.hermes_bridge import daemon as bd

    bridge = tmp_path / "bridge"
    bridge.mkdir()
    daemon = bd.Daemon(bridge, tmp_path / "python", tmp_path / "source")
    daemon._secret_fragments = {"abcd1234", "wxyz"}
    cleaned = daemon._redact('config screen: "abcd1234...wxyz"')
    assert "abcd1234" not in cleaned
    assert "wxyz" not in cleaned


def test_the_env_credential_trio_is_gone() -> None:
    """C-8: the invented HERMES_NOUS_* env injection had no consumer in
    the installed agent and only spread the secret into grandchildren."""
    from bugbounty.hermes_bridge import daemon as bd

    assert not hasattr(bd.Daemon, "_nous_env_from_auth")
    source = (PROJECT_ROOT / "bugbounty" / "hermes_bridge" / "daemon.py"
              ).read_text(encoding="utf-8")
    assert "HERMES_NOUS_AGENT_KEY" not in source
    assert "HERMES_NOUS_ACCESS_TOKEN" not in source


# ---------------------------------------------------------------------------
# Part 8 — the execution surfaces (C-10) and ingestion (D-1)
# ---------------------------------------------------------------------------

def test_authorization_missing_surfaces_as_a_refusal(tmp_path: Path) -> None:
    """C-10: a credential-gated capability without a reference raises
    AuthorizationMissing inside the driver; the studio route surfaces it
    as a refused outcome, not a 500."""
    source = (PROJECT_ROOT / "bugbounty" / "gui" / "api.py").read_text(
        encoding="utf-8")
    assert "except _AuthorizationMissing as exc:" in source
    from bugbounty.gui.api import _AuthorizationMissing  # importable
    from agent.campaign_scheduler import AuthorizationMissing
    assert _AuthorizationMissing is AuthorizationMissing


def test_the_adapter_merge_stamps_the_stated_semantics() -> None:
    """D-1: the merge path runs with a stated version (the previously
    unreachable branch raised NameError -- the constant was never
    imported), and the record carries semantics_version 2."""
    from ingestion.hackerone_adapter import HackerOneIngestionAdapter
    from ingestion.hackerone_scope_adapter import (
        merge_scope_into_program, SCOPE_SEMANTICS_WILDCARD_V2)

    adapter = HackerOneIngestionAdapter.__new__(HackerOneIngestionAdapter)
    record = {"program_id": "1", "handle": "example"}
    scope_records = [
        {"asset_identifier": "*.example.com", "asset_type": "wildcard",
         "eligible_for_bounty": True, "eligible_for_submission": True},
        {"asset_identifier": "docs.example.com", "asset_type": "domain",
         "eligible_for_bounty": False, "eligible_for_submission": False},
    ]
    merged = adapter._merge_scope_into_program(
        record, scope_records,
        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2)
    assert merged["scope"]["semantics_version"] == 2

    module = adapter._merge_scope_into_program.__module__
    assert SCOPE_SEMANTICS_WILDCARD_V2 == 2
    assert module == "ingestion.hackerone_adapter"

    # The module-level function the tools use behaves the same way.
    merged2 = merge_scope_into_program(
        {"program_id": "1", "handle": "example"}, scope_records,
        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2)
    assert merged2["scope"]["semantics_version"] == 2


def test_the_live_ingestion_call_states_the_semantics_version() -> None:
    """D-1: the platform's own ingestion path passes an explicit version;
    nothing loads as the silent v1 default any more."""
    source = (PROJECT_ROOT / "ingestion" / "hackerone_adapter.py"
              ).read_text(encoding="utf-8")
    assert "from models.scope import SCOPE_SEMANTICS_WILDCARD_V2" in source
    assert ("self._merge_scope_into_program(\n"
            "                        program_record, scope_data,\n"
            "                        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2)"
            in source)


def test_an_unsupported_stated_semantics_is_refused() -> None:
    """D-1 negative: an explicit legacy version is not silently honored or
    rewritten; the merge refuses it rather than changing what is authorized
    under a false label."""
    from ingestion.hackerone_adapter import HackerOneIngestionAdapter

    adapter = HackerOneIngestionAdapter.__new__(HackerOneIngestionAdapter)
    with pytest.raises(ValueError, match="semantics version"):
        adapter._merge_scope_into_program(
            {"program_id": "1", "handle": "example"},
            [{"asset_identifier": "*.example.com", "asset_type": "wildcard",
              "eligible_for_bounty": True, "eligible_for_submission": True}],
            semantics_version=1)
