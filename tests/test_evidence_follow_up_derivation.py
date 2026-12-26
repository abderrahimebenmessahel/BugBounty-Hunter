"""Evidence-driven follow-up derivation: justified inputs, honest refusals.

The 2026-10-31 defect this file locks in: the earlier derivation required a
``pinnable`` plan action of the *same* capability, so every derived
follow-up repeated the first pass's exact inputs -- operations the
capability ceiling correctly refused, because a same-input re-run observes
nothing new.  The redesign:

* the evidence-driven input correlation reads the campaign's own retained
  observed-link evidence and names the (path, query key) pairs the
  application itself passed;
* a duplicate-key validation is derived ONLY for such an evidence-named
  pair, through the evidence-parameter capability's own 1-request ceiling;
* a same-input re-run is never derived; stale re-run actions from the
  earlier derivation are superseded;
* without evidence-named inputs the edge is recorded as unresolved with
  the honest reason.

Offline throughout: no request is issued anywhere in this file.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Mapping

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authorized_operation_capabilities import (  # noqa: E402
    CAPABILITY_INDEX, capability_for_semantic_type)
from agent.campaign_preparation import (  # noqa: E402
    PreparationRefusal, build_target_url, capability_option)
from agent.campaign_scheduler import CampaignScheduler  # noqa: E402
from agent.evidence_input_correlation import (  # noqa: E402
    correlate_evidence_inputs)

# ---------------------------------------------------------------------------
# The correlation module
# ---------------------------------------------------------------------------


def _write_set(studio: Path, slug: str, digest: str, program_id: str,
               observations: list) -> Path:
    base = studio / slug / "observed_links"
    base.mkdir(parents=True, exist_ok=True)
    path = base / ("%s.json" % digest)
    path.write_text(json.dumps({
        "schema_version": "bbh-phase82-observed-link-set-v1",
        "program_id": program_id,
        "source_result_digest": digest,
        "observations": observations,
    }, indent=2), encoding="utf-8")
    return path


def test_query_key_url_yields_a_candidate_with_provenance(tmp_path: Path) -> None:
    _write_set(
        tmp_path / "campaign_studio", "1-dup-host.example", "a" * 64,
        "1", [{"observation_id": "olink-1",
               "observed_url": "https://host.example/zone/terms?journey.campaign_id",
               "link_kind": "html_href"}])
    out = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    assert set(out) == {"host.example"}
    (candidate,) = out["host.example"]
    assert candidate.query_key == "journey.campaign_id"
    assert candidate.target_path == "/zone/terms"
    assert candidate.observation_id == "olink-1"
    assert candidate.source_set_digest == "a" * 64


def test_static_only_evidence_names_no_parameter(tmp_path: Path) -> None:
    _write_set(
        tmp_path / "campaign_studio", "1-dup-host.example", "b" * 64,
        "1", [{"observation_id": "olink-2",
               "observed_url": "https://host.example/res/css/app.css",
               "link_kind": "html_href"}])
    out = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    assert out == {}


def test_evidence_from_another_program_is_ignored(tmp_path: Path) -> None:
    _write_set(
        tmp_path / "campaign_studio", "999-dup-host.example", "c" * 64,
        "999", [{"observation_id": "olink-3",
                 "observed_url": "https://host.example/x?key",
                 "link_kind": "html_href"}])
    out = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    assert out == {}


def test_foreign_host_and_scheme_are_skipped(tmp_path: Path) -> None:
    _write_set(
        tmp_path / "campaign_studio", "1-dup-mixed", "d" * 64,
        "1", [
            {"observation_id": "olink-4",
             "observed_url": "https://other.example/x?key",
             "link_kind": "html_href"},
            {"observation_id": "olink-5",
             "observed_url": "javascript:host.example/x?key",
             "link_kind": "html_href"},
            {"observation_id": "olink-6",
             "observed_url": "https://host.example/ok?key",
             "link_kind": "html_href"},
        ])
    # other.example is NOT one of the campaign's assets: its evidence is
    # foreign even though the set carries the campaign's program id.
    out = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    assert set(out) == {"host.example"}
    (candidate,) = out["host.example"]
    assert candidate.target_path == "/ok"


def test_multiple_candidates_are_sorted_deterministically(
        tmp_path: Path) -> None:
    _write_set(
        tmp_path / "campaign_studio", "1-dup-host.example", "e" * 64,
        "1", [
            {"observation_id": "olink-8",
             "observed_url": "https://host.example/b?zebra",
             "link_kind": "html_href"},
            {"observation_id": "olink-7",
             "observed_url": "https://host.example/a?apple&berry",
             "link_kind": "html_href"},
        ])
    first = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    second = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    assert first == second
    keys = [(c.target_path, c.query_key) for c in first["host.example"]]
    assert keys == [("/a", "apple"), ("/a", "berry"), ("/b", "zebra")]


def test_percent_encoded_key_is_decoded(tmp_path: Path) -> None:
    _write_set(
        tmp_path / "campaign_studio", "1-dup-host.example", "f" * 64,
        "1", [{"observation_id": "olink-9",
               "observed_url": "https://host.example/p?journey%2Ecampaign_id=1",
               "link_kind": "html_href"}])
    out = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    assert out["host.example"][0].query_key == "journey.campaign_id"


# ---------------------------------------------------------------------------
# The evidence-parameter capability contract
# ---------------------------------------------------------------------------

EVIDENCE_CAPABILITY = "controlled_evidence_parameter_observation"


def test_the_capability_contract_is_registered_and_bounded() -> None:
    contract = CAPABILITY_INDEX[EVIDENCE_CAPABILITY]
    assert contract.max_requests == 1
    assert set(contract.methods) == {"GET"}
    assert contract.establishes == ("evidence_parameter_semantics",)
    assert capability_for_semantic_type(
        "evidence_parameter_semantics").capability_id == EVIDENCE_CAPABILITY


def test_the_capability_is_offerable_with_a_declared_input_form() -> None:
    option = capability_option(EVIDENCE_CAPABILITY)
    assert option is not None and option.offerable
    assert option.required_inputs == ("query_key", "first_value",
                                      "second_value", "target_path")


def test_the_planner_never_plans_the_evidence_capability_first() -> None:
    # The evidence-parameter capability's inputs only exist after the
    # campaign has retained evidence, so a first-pass plan that included
    # it would invent the very evidence the contract requires.
    from agent.campaign_planner import build_campaign_plan
    from agent.campaign_preparation import ScopeEvidence
    plan = build_campaign_plan(
        program=FIXTURE_PROGRAM,
        evidence=ScopeEvidence.from_dict(FIXTURE_SCOPE),
        mode="coverage").to_dict()
    for plan_asset in plan["assets"]:
        caps = [a["capability_id"] for a in plan_asset["actions"]]
        assert EVIDENCE_CAPABILITY not in caps, plan_asset["asset"]


def test_the_url_builder_pins_the_evidence_named_target() -> None:
    url = build_target_url(
        hostname="refer.example", capability_id=EVIDENCE_CAPABILITY,
        inputs={"query_key": "journey.campaign_id",
                "first_value": "notes", "second_value": "files",
                "target_path": "/zone/terms"})
    assert url == ("https://refer.example/zone/terms"
                   "?journey.campaign_id=notes&journey.campaign_id=files")


def test_the_url_builder_refuses_a_key_that_would_add_another_key() -> None:
    with pytest.raises(PreparationRefusal):
        build_target_url(
            hostname="refer.example", capability_id=EVIDENCE_CAPABILITY,
            inputs={"query_key": "a&b", "first_value": "notes",
                    "second_value": "files", "target_path": "/"})


# ---------------------------------------------------------------------------
# The scheduler's derivation over a fixture campaign
# ---------------------------------------------------------------------------

FIXTURE_PROGRAM: Dict[str, Any] = {
    "program_id": "777777",
    "name": "Fixture Evidence Program",
    "platform": "hackerone",
    "url": "https://hackerone.com/fixture-evidence",
    "last_reviewed": "2026-10-31T00:00:00Z",
    "restrictions": ["read only"],
    "scope": {
        "program_id": "777777",
        "in_scope": [
            {"value": "one.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
            {"value": "two.example.com", "asset_type": "url",
             "description": "", "authoritative_value": ""},
        ],
        "out_of_scope": [],
    },
}

FIXTURE_SCOPE = {
    "schema_version": "bbh-scope-evidence-v1",
    "program_id": "777777",
    "handle": "fixture-evidence",
    "team": "Fixture Evidence Program",
    "offers_bounties": True,
    "retrieved_utc": "2026-10-31T00:00:00+00:00",
    "source": "fixture: the program authority",
    "complete": True,
    "error": "",
    "coverage": "all",
    "assets": [
        {"asset": "one.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
        {"asset": "two.example.com", "asset_type": "url",
         "eligible_for_bounty": True, "instruction": ""},
    ],
}


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / "programs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "programs" / "777777.json").write_text(
        json.dumps(FIXTURE_PROGRAM, indent=2, sort_keys=True),
        encoding="utf-8")
    evidence = tmp_path / "studio" / "scope_evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    (evidence / "fixture-evidence.json").write_text(
        json.dumps(FIXTURE_SCOPE, indent=2, sort_keys=True),
        encoding="utf-8")
    return tmp_path


def _launched_state(tree: Path) -> Any:
    from agent.autonomous_launch import launch_from_plan, prepare_launch_plan
    from agent.campaign_preparation import ScopeEvidence
    plan, blocked = prepare_launch_plan(
        data_dir=tree, program_id="777777", mode="chain_discovery")
    assert blocked is None, blocked
    program = json.loads(
        (tree / "programs" / "777777.json").read_text(encoding="utf-8"))
    evidence = ScopeEvidence.from_dict(FIXTURE_SCOPE)

    from agent.campaign_scheduler import SchedulerCollaborators, StepResult

    class OfflineCollaborators(SchedulerCollaborators):
        def offline_research(self, asset: str, action: Mapping[str, Any],
                             context: Mapping[str, Any]) -> StepResult:
            return StepResult(kind="hypothesis",
                              statement="a hypothesis on %s" % asset,
                              confidence="hypothesis",
                              provenance="capability contract")

    plan["allowed_fetch_hosts"] = [
        "one.example.com", "two.example.com", "host.example",
        "example.com", "h"]
    _campaign_id, state = launch_from_plan(
        data_dir=tree, plan=plan, program=program, evidence=evidence,
        collaborators=OfflineCollaborators(),
        worker_id="test-worker", tick=0)
    return state


def _simulate_first_pass(tree: Path, state: Any) -> None:
    """A completed first pass: one live evidence-retaining observation on
    one.example.com, its per-asset ceiling consumed, both assets terminal,
    and one hypothetical cross-asset edge anchored on the evidence."""
    from agent.campaign_scheduler import Observation

    source = Observation(
        observation_id="obs-src-1", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        kind="observation",
        statement="the first pass observed the duplicate-key binding",
        provenance="authorized execution", confidence="observed",
        request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "runner_status": "verified_live", "supported": True,
                "resolved_inputs": {"query_key": "search",
                                    "target_path": "/",
                                    "first_value": "notes",
                                    "second_value": "files"}})
    target = Observation(
        observation_id="obs-tgt-1", asset="two.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        kind="hypothesis",
        statement="the offline hypothesis on the other asset",
        provenance="capability contract", confidence="hypothesis")
    state.observations = (source, target)
    # The first-pass action whose ordering the differential swaps.  In the
    # evidence-provenance workflow this action exists only because retained
    # evidence named the key and path; the fixture models that approved
    # baseline explicitly rather than relying on a placeholder default.
    for plan_asset in state.plan["assets"]:
        if plan_asset.get("asset") in ("one.example.com", "two.example.com"):
            plan_asset.setdefault("actions", []).append({
                "capability_id": "controlled_duplicate_parameter_observation",
                "objective": "evidence-named baseline duplicate binding",
                "execution_class": "class_3_target_facing_execution",
                "priority": 0, "expected_information_gain": 0.8,
                "expected_cost_requests": 1, "risk": "read-only observation",
                "prerequisites": (), "why_selected": "fixture evidence",
                "resolved_inputs": {"query_key": "search",
                                    "first_value": "notes",
                                    "second_value": "files",
                                    "target_path": "/"},
                "inputs_needed": [], "evidence_for": [],
                "selection_factors": {"application_provenance": {
                    "source_evidence": "fixture:/?search",
                    "extraction_method": "html_link",
                    "confidence": 0.8,
                    "eligibility_reason": "the fixture response named the "
                                          "query key and path"}},
                "requires_request": True, "pinnable": True,
            })
    state.budgets.setdefault("capability_requests", {})[
        "one.example.com|controlled_duplicate_parameter_observation"] = 1
    from agent.campaign_scheduler import CoverageState
    for cov in state.coverage:
        cov.state = CoverageState.ASSESSED_NO_SUPPORTED_FINDING.value
    edge = {"edge_id": "edge-test-1", "source_id": "obs-src-1",
            "target_id": "obs-tgt-1", "relationship": "enables",
            "confidence": 0.8,
            "validation_capability_id":
                "controlled_duplicate_parameter_observation"}
    validation = {"edge_id": "edge-test-1", "status": "hypothetical"}
    state.candidate_edges = (edge,)
    state.edge_validations = (validation,)
    state.plan["follow_up_derived"] = False


def _derive(tree: Path, state: Any) -> Any:
    scheduler = CampaignScheduler(
        campaign_id=state.campaign_id, data_dir=tree)
    return scheduler.derive_follow_up_pass(state)


def test_derivation_supersedes_re_runs_and_derives_from_evidence(
        tree: Path) -> None:
    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    # The earlier derivation's stale re-run action is in the plan...
    from agent.campaign_scheduler import CoverageState
    for plan_asset in state.plan["assets"]:
        if plan_asset["asset"] == "one.example.com":
            plan_asset["actions"].append({
                "capability_id": "controlled_duplicate_parameter_observation",
                "stage": "validation", "pinnable": True,
                "execution_class": "class_3_target_facing_execution",
                "resolved_inputs": {"query_key": "search",
                                    "first_value": "notes",
                                    "second_value": "files",
                                    "target_path": "/"}})
    # ...and the retained evidence names a real parameter on that asset.
    _write_set(
        tree / "campaign_studio",
        "777777-duplicate_parameter-one.example.com", "9" * 64,
        "777777", [{"observation_id": "olink-e1",
                    "observed_url":
                        "https://one.example.com/zone/terms?journey.campaign_id",
                    "link_kind": "html_href"}])

    derived = _derive(tree, state)

    actions = [a for a in _validation_actions(derived, "one.example.com")
               if a.get("capability_id") == EVIDENCE_CAPABILITY]
    assert len(actions) == 1
    evidence_action = actions[0]
    assert evidence_action["capability_id"] == EVIDENCE_CAPABILITY
    inputs = evidence_action["resolved_inputs"]
    assert inputs["query_key"] == "journey.campaign_id"
    assert inputs["target_path"] == "/zone/terms"
    # The capability's own benign markers; the evidence names key and path.
    assert inputs["first_value"] == "notes"
    assert inputs["second_value"] == "files"
    provenance = evidence_action["selection_factors"][
        "evidence_input_provenance"]
    assert provenance["observation_id"] == "olink-e1"
    assert provenance["source_set_digest"] == "9" * 64
    # The stale re-run is gone; the honest reasons are on record.
    event = [e for e in derived.events
             if e.get("event") == "follow_up_derived"][-1]
    assert event["superseded_same_input_re_runs"] == 1
    assert event["added"] == 1


def test_derivation_without_evidence_records_the_honest_reason(
        tree: Path) -> None:
    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    # No observed-link evidence anywhere under the tree.

    derived = _derive(tree, state)

    assert [a for a in _validation_actions(derived, "one.example.com")
            if a.get("capability_id")
            == "controlled_evidence_parameter_observation"] == []
    reasons = [t["reason"] for t in derived.unresolved_transitions
               if t.get("edge_id") == "edge-test-1"]
    assert reasons and "names no testable parameter" in reasons[0]


def test_derivation_is_idempotent_across_passes(tree: Path) -> None:
    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    _write_set(
        tree / "campaign_studio",
        "777777-duplicate_parameter-one.example.com", "8" * 64,
        "777777", [{"observation_id": "olink-e2",
                    "observed_url":
                        "https://one.example.com/a?alpha",
                    "link_kind": "html_href"}])

    first = _derive(tree, state)
    second = _derive(tree, first)

    assert _validation_actions(first, "one.example.com") == \
        _validation_actions(second, "one.example.com")
    assert len(first.unresolved_transitions) == \
        len(second.unresolved_transitions)


def test_the_evidence_ceiling_blocks_a_second_observation(
        tree: Path) -> None:
    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    _write_set(
        tree / "campaign_studio",
        "777777-duplicate_parameter-one.example.com", "7" * 64,
        "777777", [{"observation_id": "olink-e3",
                    "observed_url": "https://one.example.com/a?alpha",
                    "link_kind": "html_href"}])
    state.capability_requests = {
        **state.capability_requests,
        "one.example.com|%s" % EVIDENCE_CAPABILITY: 1}

    derived = _derive(tree, state)

    assert [a for a in _validation_actions(derived, "one.example.com")
            if a.get("capability_id")
            == "controlled_evidence_parameter_observation"] == []
    reasons = [t["reason"] for t in derived.unresolved_transitions
               if t.get("edge_id") == "edge-test-1"]
    assert reasons and "ceiling" in reasons[0]


def test_a_no_wire_refusal_is_rearmed_on_resume(tree: Path) -> None:
    # The defect class this locks in: an approved operation consumed by a
    # gate refusal that never touched the wire (the prepared root lost
    # across a process boundary) recorded an honest no-wire inconclusive,
    # consumed the dedup identity, debited the ceiling ledger, and let
    # the campaign go terminal -- silently losing the operator's
    # decision.  The resume recovery re-arms the exact approved
    # operation: identity cleared, ledger restored, coverage schedulable.
    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    _write_set(
        tree / "campaign_studio",
        "777777-duplicate_parameter-one.example.com", "6" * 64,
        "777777", [{"observation_id": "olink-e4",
                    "observed_url": "https://one.example.com/a?alpha",
                    "link_kind": "html_href"}])
    from agent.campaign_scheduler import CampaignScheduler, \
        CampaignStatus, CoverageState, Observation
    scheduler = CampaignScheduler(campaign_id=state.campaign_id,
                                  data_dir=tree)
    state = scheduler.derive_follow_up_pass(state)
    evidence_action = next(
        a for a in _validation_actions(state, "one.example.com")
        if a.get("capability_id") == EVIDENCE_CAPABILITY)
    # The execution attempt: an honest no-wire refusal, nothing spent.
    identity = scheduler._operation_key(state, "one.example.com",
                                        evidence_action)
    state.attempts = state.attempts + (identity,)
    state.capability_requests = {
        **state.capability_requests,
        "one.example.com|%s" % EVIDENCE_CAPABILITY: 1}
    state.observations = state.observations + (Observation(
        observation_id="obs-nowire", asset="one.example.com",
        capability_id=EVIDENCE_CAPABILITY, kind="inconclusive",
        statement="no prepared campaign root exists for this operation; "
                  "nothing was executed",
        provenance="scheduler execution gate", confidence="derived",
        request_cost=0),)
    coverage = next(c for c in state.coverage
                    if c.asset == "one.example.com")
    coverage.state = CoverageState.ASSESSED_NO_SUPPORTED_FINDING.value
    from agent.campaign_scheduler import operation_fingerprint
    fingerprint = operation_fingerprint("one.example.com", evidence_action)
    state.approvals = state.approvals + ({
        "fingerprint": fingerprint, "asset": "one.example.com",
        "capability_id": EVIDENCE_CAPABILITY, "status": "approved"},)
    coverage.waiting_on = fingerprint
    state.status = CampaignStatus.COMPLETED.value

    rearmed = scheduler._rearm_unwired_approved_operations(state)

    assert rearmed == 1
    assert identity not in set(state.attempts)
    assert state.capability_requests[
        "one.example.com|%s" % EVIDENCE_CAPABILITY] == 0
    assert coverage.state == CoverageState.PARTIALLY_ASSESSED.value
    assert coverage.waiting_on == ""


def test_a_serialized_retained_observation_classifies_as_observation() -> None:
    # The 2026-10-31 classifier defect, second occurrence: the execution
    # outcome carries the retention SERIALIZED (retention.to_dict()), but
    # the classifier read it as a live object, so every retained
    # observation classified inconclusive at run time and only a post-hoc
    # state repair fixed the record.  The classifier must read the
    # retention status through both shapes.
    from agent.autonomous_launch import _retention_status_of
    from agent.live_evidence_retention import RetentionStatus

    assert _retention_status_of({"status": "retained"}) == "retained"
    assert _retention_status_of({"status": "failed"}) == "failed"
    assert _retention_status_of(None) == ""
    assert _retention_status_of("not-a-mapping") == ""

    class _FakeRetention:
        status = RetentionStatus.RETAINED

    assert _retention_status_of(_FakeRetention()) == "retained"


def test_retained_observations_are_reclassified_on_resume(tree: Path) -> None:
    # The classifier defect's durable recovery: a campaign that ran under
    # the old classifier carries retained live executions classified
    # inconclusive; the resume repairs every such record once, with the
    # repair recorded, and rebuilds the chains over the corrected
    # evidence.
    from agent.campaign_scheduler import (CampaignScheduler, Observation)

    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    retained_misclassified = Observation(
        observation_id="obs-old-1", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        kind="inconclusive",
        statement="the authorized request completed with status "
                  "verified_live",
        provenance="authorized execution", confidence="derived",
        request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "evidence_classification": "verified_live"})
    genuine_refusal = Observation(
        observation_id="obs-old-2", asset="two.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        kind="inconclusive",
        statement="the authorized request completed with status "
                  "redirect_refused",
        provenance="authorized execution", confidence="derived",
        request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "evidence_classification": "redirect_refused"})
    state.observations = state.observations + (retained_misclassified,
                                               genuine_refusal)
    scheduler = CampaignScheduler(campaign_id=state.campaign_id,
                                  data_dir=tree)

    repaired = scheduler._reclassify_retained_observations(state)

    assert repaired == 1
    fixed = next(o for o in state.observations
                 if o.observation_id == "obs-old-1")
    assert fixed.kind == "observation"
    assert fixed.confidence == "observed"
    assert fixed.detail["supported"] is True
    untouched = next(o for o in state.observations
                     if o.observation_id == "obs-old-2")
    assert untouched.kind == "inconclusive"
    event = [e for e in state.events
             if e.get("event") == "observation_reclassified"]
    assert len(event) == 1
    # Idempotence: a second pass repairs nothing further.
    assert scheduler._reclassify_retained_observations(state) == 0


# -- helpers -----------------------------------------------------------------


def _validation_actions(state: Any, asset: str) -> list:
    for plan_asset in state.plan["assets"]:
        if plan_asset["asset"] == asset:
            return [a for a in plan_asset.get("actions") or ()
                    if a.get("stage") == "validation"]
    return []


def test_entity_mangled_and_static_evidence_names_nothing(
        tmp_path: Path) -> None:
    # The Remitly correlation defect: an observed href's query carried
    # HTML-entity separators (&amp;), so the "key" was the mangled
    # fragment "amp;include" on a CSS build artifact -- a duplicate-key
    # observation on a static asset observes nothing about application
    # parameter binding.  The correlation must decode entities before
    # parsing and must reject static-asset paths.
    _write_set(
        tmp_path / "campaign_studio", "1-dup-host.example", "c0" * 32,
        "1", [
            {"observation_id": "olink-m1",
             "observed_url": ("https://host.example/sites/g/files/x/files/"
                              "css/css_0vi4Q.css?a=b&amp;include=2"),
             "link_kind": "html_href"},
            {"observation_id": "olink-m2",
             "observed_url": "https://host.example/search?q=term&amp;page=2",
             "link_kind": "html_href"},
        ])
    out = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    assert set(out) == {"host.example"}
    keys = [c.query_key for c in out["host.example"]]
    assert keys == ["page", "q"], keys
    assert all(not c.target_path.endswith(".css")
               for c in out["host.example"])


def test_body_parameter_discovery_feeds_the_correlation(
        tmp_path: Path) -> None:
    # Correlation v2: the execution path's deterministic body extractors
    # name the parameters the application's own HTML/JS/JSON passes; a
    # query-located parameter on a non-static path of an in-scope asset
    # is a justified duplicate-key candidate, merged with the observed-
    # link candidates under the same quality rules.
    _write_set(
        tmp_path / "campaign_studio", "1-dup-host.example", "d0" * 32,
        "1", [{"observation_id": "olink-v1",
               "observed_url": "https://host.example/search?q=seed",
               "link_kind": "html_href"}])
    base = tmp_path / "campaign_studio" / "1-dup-host.example"
    (base / "discovered_parameters").mkdir(parents=True)
    (base / "discovered_parameters" / "abc123.json").write_text(
        json.dumps({
            "schema_version": "bbh-discovered-parameters-v1",
            "program_id": "1",
            "target_url": "https://host.example/subscribe",
            "parameters": [
                {"name": "plan", "location": "query",
                 "source_evidence_id": "res-1",
                 "extractor": "html"},
                {"name": "session_token", "location": "header",
                 "source_evidence_id": "res-1",
                 "extractor": "http_body"},
                {"name": "cachebust", "location": "query",
                 "source_evidence_id": "res-1",
                 "extractor": "javascript"},
            ]}), encoding="utf-8")
    out = correlate_evidence_inputs(
        data_dir=tmp_path, program_id="1", assets=["host.example"])
    by_path = {(c.target_path, c.query_key) for c in out["host.example"]}
    assert ("/subscribe", "plan") in by_path
    assert ("/search", "q") in by_path
    # A non-query location (a header) justifies no duplicate-key query.
    assert not any(k == "session_token" for _, k in by_path)
    # The provenance names the discovery source.
    plan_cand = next(c for c in out["host.example"]
                     if c.query_key == "plan")
    assert plan_cand.link_kind.startswith("body_parameter:")
    assert plan_cand.source_set_digest == "abc123"


def test_model_suggestions_are_validated_and_provenance_carried() -> None:
    # The model-assist contract: the local model may SUGGEST
    # relationships from the campaign's own evidence; every suggestion
    # passes the same deterministic checks, carries its provenance, and
    # stays hypothetical.  Nothing a model says executes without the
    # operator's approval of an exact operation.
    from agent.chain_discovery import (KnowledgeRecord,
                                       suggest_candidate_edges)

    class FakeProvider:
        name = "ollama_local"
        model = "qwen2.5:3b-instruct"

        def available(self):
            return True

        def complete(self, system, prompt, *, max_tokens=512,
                     timeout_seconds=30):
            class Reply:
                success = True
                content = json.dumps({"edges": [
                    {"source": "rec-a", "target": "rec-b",
                     "relationship": "enables",
                     "rationale": "the shared semantic may transfer"},
                    {"source": "rec-a", "target": "rec-ghost",
                     "relationship": "enables", "rationale": "unknown id"},
                    {"source": "rec-a", "target": "rec-b",
                     "relationship": "exploits", "rationale": "bad verb"},
                    {"source": "rec-a", "target": "rec-a",
                     "relationship": "enables", "rationale": "same record"},
                    {"source": "rec-a", "target": "rec-c",
                     "relationship": "enables",
                     "rationale": "out of scope asset"},
                ]})
                error = ""
            return Reply()

    records = [
        KnowledgeRecord(record_id="rec-a", asset="one.example.com",
                        capability_id="c1", kind="hypothesis",
                        statement="a", provenance="p", confidence="hypothesis",
                        semantic_family="family_x"),
        KnowledgeRecord(record_id="rec-b", asset="two.example.com",
                        capability_id="c1", kind="hypothesis",
                        statement="b", provenance="p", confidence="hypothesis",
                        semantic_family="family_x"),
        KnowledgeRecord(record_id="rec-c", asset="outside.example.com",
                        capability_id="c1", kind="hypothesis",
                        statement="c", provenance="p",
                        confidence="hypothesis",
                        semantic_family="family_x"),
    ]
    edges, note = suggest_candidate_edges(
        records, FakeProvider(), eligible_assets=["one.example.com",
                                                  "two.example.com"])
    assert len(edges) == 1, [e.edge_id for e in edges]
    edge = edges[0]
    assert (edge.source_id, edge.target_id) == ("rec-a", "rec-b")
    assert edge.model_provenance == "ollama_local:qwen2.5:3b-instruct"
    assert edge.confidence <= 0.25
    assert edge.missing_evidence


def test_model_assist_disabled_yields_nothing() -> None:
    from agent.chain_discovery import KnowledgeRecord, suggest_candidate_edges

    class AvailableProvider:
        name = "ollama_local"
        model = "m"

        def available(self):
            return True

        def complete(self, system, prompt, *, max_tokens=512,
                     timeout_seconds=30):
            raise AssertionError("the provider must not be called")

    records = [
        KnowledgeRecord(record_id="rec-a", asset="one.example.com",
                        capability_id="c1", kind="hypothesis",
                        statement="a", provenance="p",
                        confidence="hypothesis"),
        KnowledgeRecord(record_id="rec-b", asset="two.example.com",
                        capability_id="c1", kind="hypothesis",
                        statement="b", provenance="p",
                        confidence="hypothesis"),
    ]
    edges, note = suggest_candidate_edges(records, None)
    assert edges == [] and "no model provider" in note


def test_the_four_bots_record_their_work_in_the_shared_journal(
        tree: Path) -> None:
    # The operator-facing contract: the four specialized bots drive the
    # GUI-launched campaign loop, and their work is visible in the SAME
    # durable journal the Orchestration view reads.  A fault recorded by
    # the campaign produces the solver's detect → diagnose → validate
    # trail; a durable repair (the re-arm) records its own trail.
    from agent.campaign_scheduler import CampaignScheduler, SchedulerState
    from agent.orchestration_events import (
        OrchestrationJournal, journal_dir_for)

    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    scheduler = CampaignScheduler(campaign_id=state.campaign_id,
                                  data_dir=tree)
    # A fault: the solver's trail.
    from agent.campaign_scheduler import FailureClass
    action = {"capability_id": "controlled_duplicate_parameter_observation",
              "resolved_inputs": {"query_key": "search"}}
    scheduler._record_failure(state, "one.example.com", action,
                              FailureClass.TRANSIENT,
                              "a transient network failure")
    journal = OrchestrationJournal(journal_dir_for(tree))
    events = journal.read_events(state.campaign_id)[0]
    bots_seen = {e.get("bot") for e in events}
    assert {"solver"} <= bots_seen, bots_seen
    solver_events = [e for e in events if e.get("bot") == "solver"]
    kinds = [e.get("event_type") for e in solver_events]
    assert "bot_activity" in kinds and "bot_result" in kinds \
        and "recovery" in kinds, kinds
    # The diagnosis names the fault and the validation reads the record.
    result_texts = json.dumps([e.get("result") for e in solver_events])
    assert "transient_network" in result_texts
    assert "coverage=" in result_texts
    # The durable repairs record their own validated trails.
    state.plan["follow_up_evidence_derived"] = False
    _write_set(
        tree / "campaign_studio",
        "777777-duplicate_parameter-one.example.com", "5" * 64,
        "777777", [{"observation_id": "olink-e9",
                    "observed_url": "https://one.example.com/a?alpha",
                    "link_kind": "html_href"}])
    derived = scheduler.derive_follow_up_pass(state)
    events2 = journal.read_events(state.campaign_id, 0, 10000)[0]
    recon_events = [e for e in events2 if e.get("bot") == "recon"]
    assert recon_events, "the derivation must record recon activity"
    assert any("follow-up derivation" in (e.get("activity") or "")
               for e in recon_events)
    assert any(e.get("event_type") == "bot_result" for e in recon_events)


def test_ledger_executions_are_absorbed_into_the_campaign_state(
        tree: Path) -> None:
    # The durable Phase 31 ledger is the record of what actually left the
    # transport.  An execution whose absorption was lost to a process
    # restart under-reports the campaign; the solver's reconciliation
    # recovers it once (idempotent) and rebuilds the chains.
    import json as _json

    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    # A durable root with a completed execution and retained evidence.
    root = tree / "campaign_studio" / "666666-ledger-root"
    ledger = root / "campaign_manager" / "camp-ledger"
    ledger.mkdir(parents=True)
    lines = [
        {"kind": "created", "detail": {}},
        {"kind": "executing",
         "detail": {"method": "GET", "request_count": 1,
                    "target_url": "https://one.example.com/?a=1&a=2"}},
        {"kind": "evidence_retained",
         "detail": {"authorization_id": "lauth-absorb-test",
                    "observation_count": 2, "persisted_path": "/tmp/x.json"}},
    ]
    import time
    from tests.fixtures.campaign_records import ensure_campaign_record
    from agent.campaign_manager import CampaignLedger
    ledger_fingerprint = ensure_campaign_record(root, "camp-ledger")
    signed = CampaignLedger(root / "campaign_manager", "camp-ledger")
    if not any(event["kind"] == "created" for event in lines):
        signed.append(kind="created", recorded_epoch=int(time.time()),
                      detail={}, campaign_fingerprint=ledger_fingerprint)
    for event in lines:
        signed.append(kind=event["kind"], recorded_epoch=int(time.time()),
                      detail=event["detail"],
                      campaign_fingerprint=ledger_fingerprint)
    (root / "issued_context.json").write_text(_json.dumps({
        "campaign_id": "camp-ledger",
        "auth_id": "lauth-absorb-test",
        "target_url": "https://one.example.com/?a=1&a=2",
    }), encoding="utf-8")
    state.approvals = state.approvals + ({
        "fingerprint": "opfp-absorb-test", "asset": "one.example.com",
        "capability_id":
            "controlled_duplicate_parameter_observation",
        "status": "approved",
        "operation": {"root": str(root)}},)

    from agent.campaign_scheduler import CampaignScheduler
    scheduler = CampaignScheduler(campaign_id=state.campaign_id,
                                  data_dir=tree)
    absorbed = scheduler._absorb_ledger_executions(state)
    assert absorbed == 1
    recovered = next(o for o in state.observations
                     if o.detail.get("absorption")
                     == "recovered from the durable Phase 31 ledger")
    assert recovered.kind == "observation"
    assert recovered.asset == "one.example.com"
    assert recovered.detail["authorization_id"] == "lauth-absorb-test"
    assert recovered.detail["observation_count"] == 2
    # Idempotence: a second pass absorbs nothing.
    assert scheduler._absorb_ledger_executions(state) == 0


# ---------------------------------------------------------------------------
# The URL surface (server-side fetch) detection and derivation
# ---------------------------------------------------------------------------

def test_url_valued_parameters_are_the_fetch_surface(tmp_path: Path) -> None:
    # An observed link whose query carries a parameter whose value is an
    # absolute http(s) URL is the server-side-fetch surface: the
    # application itself passes a URL through that parameter.
    from agent.evidence_input_correlation import (
        _url_valued_keys, url_surface_candidates)

    keys = _url_valued_keys(
        "redirect=https%3A%2F%2Fexample.com%2Fx&next=/local",
        allowed_hosts=["example.com"])
    assert ("redirect", "https://example.com/x") in keys
    assert not any(k == "next" for k, _ in keys)

    _write_set(
        tmp_path / "campaign_studio",
        "1-dup-host.example", "fa" * 32,
        "1", [{"observation_id": "olink-u1",
               "observed_url":
                   "https://host.example/login?redirect="
                   "https%3A%2F%2Fhost.example%2Fhome",
               "link_kind": "html_href"}])
    surface = url_surface_candidates(
        data_dir=tmp_path, program_id="1", assets=["host.example"],
        allowed_hosts=["host.example"])
    assert set(surface) == {"host.example"}
    (entry,) = surface["host.example"]
    assert entry["url_key"] == "redirect"
    assert entry["url_value"] == "https://host.example/home"
    assert entry["target_path"] == "/login"
    assert entry["source_set_digest"] == "fa" * 32


def test_the_fetch_url_is_encoded_and_validated() -> None:
    from agent.campaign_preparation import (
        PreparationRefusal, build_target_url)

    url = build_target_url(
        hostname="host.example",
        capability_id="controlled_server_side_fetch_observation",
        inputs={"url_key": "redirect",
                "url_value": "https://host.example/home?x=1&y=2",
                "target_path": "/login",
                "allowed_fetch_hosts": ["host.example"]})
    assert url == ("https://host.example/login?redirect="
                   "https%3A%2F%2Fhost.example%2Fhome%3Fx%3D1%26y%3D2")
    # The encoded value cannot add a key or break the URL shape.
    assert "&" not in url.split("?", 1)[1].replace("%26", "")
    for bad in ("javascript:alert(1)", "/relative", "notaurl"):
        try:
            build_target_url(
                hostname="host.example",
                capability_id="controlled_server_side_fetch_observation",
                inputs={"url_key": "redirect", "url_value": bad,
                        "target_path": "/"})
            raise AssertionError("accepted %r" % bad)
        except PreparationRefusal:
            pass
    try:
        build_target_url(
            hostname="host.example",
            capability_id="controlled_server_side_fetch_observation",
            inputs={"url_key": "a&b", "url_value": "https://h/x",
                    "target_path": "/"})
        raise AssertionError("accepted a forbidden key")
    except PreparationRefusal:
        pass


def test_the_derivation_derives_the_fetch_validation(tree: Path) -> None:
    # The fetch capability is derivation-only: the planner never plans it,
    # and the derivation derives exactly one validation for an anchor
    # asset whose evidence names a URL-carrying parameter.
    from agent.campaign_scheduler import CampaignScheduler, CampaignStatus

    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    _write_set(
        tree / "campaign_studio",
        "777777-duplicate_parameter-one.example.com", "1a" * 32,
        "777777", [{"observation_id": "olink-u2",
                    "observed_url":
                        "https://one.example.com/login?redirect="
                        "https%3A%2F%2Fone.example.com%2Fhome",
                    "link_kind": "html_href"}])
    scheduler = CampaignScheduler(campaign_id=state.campaign_id,
                                  data_dir=tree)
    # The planner excludes it from the first pass (scheduler-consumed).
    planned_caps = {a.get("capability_id")
                    for pa in state.plan["assets"]
                    for a in pa.get("actions") or ()}
    assert "controlled_server_side_fetch_observation" not in planned_caps
    state.plan["follow_up_derived"] = False
    state.plan.pop("follow_up_evidence_derived", None)

    derived = scheduler.derive_follow_up_pass(state)

    fetch_actions = [
        (pa["asset"], a) for pa in derived.plan["assets"]
        for a in pa.get("actions") or []
        if a.get("capability_id")
        == "controlled_server_side_fetch_observation"]
    assert len(fetch_actions) == 1
    asset, action = fetch_actions[0]
    assert asset == "one.example.com"
    assert action["resolved_inputs"]["url_key"] == "redirect"
    assert action["resolved_inputs"]["url_value"] == \
        "https://one.example.com/home"
    provenance = action["selection_factors"]["url_surface_provenance"]
    assert provenance["observation_id"] == "olink-u2"
    event = [e for e in derived.events
             if e.get("event") == "follow_up_derived"][-1]
    assert event.get("fetch_derived") == 1
    # Idempotence.
    again = scheduler.derive_follow_up_pass(derived)
    assert sum(1 for pa in again.plan["assets"]
               for a in pa.get("actions") or []
               if a.get("capability_id")
               == "controlled_server_side_fetch_observation") == 1


def test_the_operator_supplied_fetch_input_derives_the_validation(
        tree: Path) -> None:
    # When the evidence names no URL surface the campaign ASKS the
    # operator; the operator's approved answer derives the fetch
    # validation exactly as evidence does -- never invented, and the
    # ceiling still binds.
    from agent.campaign_scheduler import CampaignScheduler

    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    # No URL surface in the evidence: the derivation asks the operator.
    scheduler = CampaignScheduler(campaign_id=state.campaign_id,
                                  data_dir=tree)
    state.plan["follow_up_derived"] = False
    state.plan.pop("follow_up_evidence_derived", None)
    asked = scheduler.derive_follow_up_pass(state)
    requests = [r for r in asked.input_requests
                if r.get("question_kind") == "fetch_input"]
    assert len(requests) == 1, "the campaign must ask, not invent"
    request_id = requests[0]["request_id"]
    scheduler._persist(asked)

    # The operator's answer: the exact parameter, URL and asset.
    answered = CampaignScheduler(campaign_id=state.campaign_id,
                                data_dir=tree).answer_input(
        request_id, {"asset": "two.example.com", "url_key": "redirect",
                     "url_value": "https://two.example.com/home",
                     "target_path": "/login"})
    plan_fetch = answered.plan.get("operator_fetch_input") or {}
    assert plan_fetch["url_key"] == "redirect"
    assert plan_fetch["url_value"] == "https://two.example.com/home"
    assert plan_fetch["asset"] == "two.example.com"

    # The next derivation derives the fetch validation from the answer.
    derived = scheduler.derive_follow_up_pass(answered)
    fetched = [(pa["asset"], a) for pa in derived.plan["assets"]
               for a in pa.get("actions") or []
               if a.get("capability_id")
               == "controlled_server_side_fetch_observation"]
    assert len(fetched) == 1
    asset, action = fetched[0]
    assert asset == "two.example.com"
    assert action["resolved_inputs"]["url_key"] == "redirect"
    provenance = action["selection_factors"]["url_surface_provenance"]
    assert provenance["source_set_digest"] == "operator-approved input"


# ---------------------------------------------------------------------------
# Bounded response observations: capture, hygiene and differential comparison
# ---------------------------------------------------------------------------

def test_the_capture_persists_derived_facts_and_never_the_body(
        tmp_path: Path) -> None:
    from agent.response_observation import (
        capture_response_observation, load_response_observations)

    lines = [
        "GET https://host.example/api?url=https%3A%2F%2Fhost.example%2Fx -> 200",
        "Content-Length: 512 bytes",
        "Response classification: successful_response (a 200 with a body)",
        "Content-Type: application/json",
        "Server: nginx",
        "Authorization: Bearer synthetic_fixture_supersecrettokenvalue",
        "Cookie: session=synthetic_fixture_abc123",
        'Body preview (320 chars): <html><body>{"errors": ["denied"]}</body></html>',
    ]
    record = capture_response_observation(
        tmp_path, asset="host.example",
        capability_id="controlled_server_side_fetch_observation",
        target_url="https://host.example/api?url=https%3A%2F%2Fhost.example%2Fx",
        request_id="req-1", mission_id="msn-1",
        authorization_id="lauth-1", program_id="1",
        evidence_lines=lines)
    assert record is not None
    # derived facts captured
    assert record["status_code"] == 200
    assert record["content_type"] == "application/json"
    assert record["content_length"] == 512
    assert record["body_length"] == 320
    assert record["body_digest"]
    # the raw body is never persisted
    assert "<html>" not in json.dumps(record)
    assert "supersecret" not in json.dumps(record)
    assert "session=abc123" not in json.dumps(record)
    # the credential-bearing lines produce no content_type/server theft:
    # the derived record has content_type from the safe header only
    stored = load_response_observations(tmp_path)
    assert len(stored) == 1
    assert stored[0]["observation_digest"] == record["observation_digest"]
    assert stored[0]["differential_signature"] == record["differential_signature"]


def test_a_body_carrying_credential_shaped_text_derives_nothing(
        tmp_path: Path) -> None:
    from agent.response_observation import (
        capture_response_observation, load_response_observations)

    record = capture_response_observation(
        tmp_path, asset="host.example",
        capability_id="controlled_server_side_fetch_observation",
        target_url="https://host.example/x", request_id="req-2",
        mission_id="msn-1", authorization_id="lauth-1", program_id="1",
        evidence_lines=[
            "GET https://host.example/x -> 200",
            'Body preview (40 chars): authorization: Bearer abc.def.ghi token',
        ])
    # the response identity is still captured, but the body is not
    assert record is not None
    assert record["body_length"] == 0
    assert record["body_digest"] == ""
    assert record["structural_markers"] == []
    assert "Bearer" not in json.dumps(record)


def test_the_differential_signature_separates_the_input_from_the_target(
        tmp_path: Path) -> None:
    from agent.response_observation import (
        compare_response_observations, differential_signature)

    sig_a = differential_signature(
        capability_id="controlled_server_side_fetch_observation",
        target_url="https://host.example/api?url=https%3A%2F%2Fone.example")
    sig_b = differential_signature(
        capability_id="controlled_server_side_fetch_observation",
        target_url="https://host.example/api?url=https%3A%2F%2Ftwo.example")
    assert sig_a == sig_b  # the query is the input under test, excluded
    sig_c = differential_signature(
        capability_id="controlled_server_side_fetch_observation",
        target_url="https://other.example/api?url=https%3A%2F%2Fone.example")
    assert sig_a != sig_c


def test_the_comparison_returns_an_honest_verdict() -> None:
    from agent.response_observation import compare_response_observations

    base = {"differential_signature": "dsig-x", "status_code": 200,
            "content_type": "application/json", "content_length": 512,
            "body_length": 320, "response_classification": "successful",
            "structural_markers": ["html_document"]}
    same = dict(base)
    result = compare_response_observations(base, same)
    assert result["verdict"] == "SAME"

    delta = dict(base)
    delta["content_type"] = "text/plain"     # the robots.txt signal
    delta["body_length"] = 94
    delta["structural_markers"] = ["html_document", "plain_text"]
    result = compare_response_observations(base, delta)
    assert result["verdict"] == "DELTA"
    fields = {d["field"] for d in result["field_deltas"]}
    assert "content_type" in fields and "body_length" in fields
    assert "plain_text" in result["markers_gained"]

    # a body without a status code cannot be compared honestly
    unknown = {"differential_signature": "dsig-x"}
    result = compare_response_observations(base, unknown)
    assert result["verdict"] == "INDETERMINATE"

    # different signatures are never comparable
    other = dict(base, differential_signature="dsig-y")
    assert compare_response_observations(base, other)["verdict"] == \
        "INDETERMINATE"


def test_the_derivation_compares_same_signature_observations(
        tmp_path: Path) -> None:
    # Two authorized responses on the same canonical target with
    # different inputs: the differential pass compares them and records
    # the DELTA with its per-field evidence -- evidence-backed, not a
    # claimed finding.
    from agent.campaign_scheduler import CampaignScheduler
    from agent.response_observation import (
        capture_response_observation, differential_signature)

    fetch_cap = "controlled_server_side_fetch_observation"
    sig = differential_signature(
        capability_id=fetch_cap,
        target_url="https://one.example.com/api?url=x")
    root_a = tmp_path / "root-a"
    root_b = tmp_path / "root-b"
    capture_response_observation(
        root_a, asset="one.example.com", capability_id=fetch_cap,
        target_url="https://one.example.com/api?url=a", request_id="req-a",
        mission_id="msn-1", authorization_id="lauth-a", program_id="1",
        evidence_lines=[
            "GET https://one.example.com/api?url=a -> 200",
            "Content-Length: 512 bytes",
            "Response classification: successful_response",
            "Content-Type: application/json",
            'Body preview (300 chars): <html>{"ok": true}</html>',
        ])
    capture_response_observation(
        root_b, asset="one.example.com", capability_id=fetch_cap,
        target_url="https://one.example.com/api?url=b", request_id="req-b",
        mission_id="msn-1", authorization_id="lauth-b", program_id="1",
        evidence_lines=[
            "GET https://one.example.com/api?url=b -> 200",
            "Content-Length: 96 bytes",
            "Response classification: successful_response",
            "Content-Type: text/plain",
            'Body preview (90 chars): User-agent: * Disallow: /admin',
        ])

    from agent.campaign_scheduler import SchedulerState
    state = SchedulerState(
        campaign_id="camp-diff-test", program_id="1", mode="coverage")
    state.approvals = (
        {"asset": "one.example.com", "capability_id": fetch_cap,
         "status": "approved",
         "operation": {"root": str(root_a)}},
        {"asset": "one.example.com", "capability_id": fetch_cap,
         "status": "approved",
         "operation": {"root": str(root_b)}},
    )
    scheduler = CampaignScheduler(campaign_id="camp-diff-test",
                                  data_dir=tmp_path)
    state = scheduler.derive_follow_up_pass(
        SchedulerState.from_dict(_set_plan(state.to_dict(),
                                           "camp-diff-test")))
    assert state.differential_summary.get("deltas") == 1
    assert state.differential_summary.get("observations_compared") == 2
    delta = state.differential_results[0]
    assert delta["asset"] == "one.example.com"
    assert delta["verdict"] == "DELTA"
    fields = {d["field"] for d in
              delta["comparison"]["field_deltas"]}
    assert "content_type" in fields
    events = [e for e in state.events
              if e.get("event") == "differential_delta"]
    assert len(events) == 1


def _set_plan(payload: Dict[str, Any], campaign_id: str) -> Dict[str, Any]:
    from agent.campaign_scheduler import SCHEDULER_SCHEMA_VERSION
    payload["campaign_id"] = campaign_id
    payload.setdefault("schema_version", SCHEDULER_SCHEMA_VERSION)
    payload["plan"] = {"assets": [], "budget": {}}
    return payload


def test_the_derivation_derives_the_swapped_second_request(
        tree: Path) -> None:
    # The first pass made the baseline request (A,B) and retained its
    # derived response observation.  The derived follow-up is the SAME
    # key on the SAME path with the two occurrences swapped (B,A): a
    # genuinely distinct operation, within the contract's own 2-request
    # ceiling, whose executed pair the differential pass compares.
    from agent.campaign_scheduler import CampaignScheduler

    state = _launched_state(tree)
    _simulate_first_pass(tree, state)
    scheduler = CampaignScheduler(campaign_id=state.campaign_id,
                                  data_dir=tree)
    state.plan["follow_up_derived"] = False
    state.plan.pop("follow_up_evidence_derived", None)
    derived = scheduler.derive_follow_up_pass(state)

    dee = [(pa["asset"], a) for pa in derived.plan["assets"]
           for a in pa.get("actions", [])
           if a.get("capability_id")
           == "controlled_duplicate_binding_differential"]
    assert dee, "the swapped second request must be derived"
    asset, action = dee[0]
    inputs = action["resolved_inputs"]
    assert inputs["first_value"] == "files"     # swapped
    assert inputs["second_value"] == "notes"
    assert inputs["query_key"] == "search"
    assert action["stage"] == "validation"
    pair = action["selection_factors"]["differential_pair"]
    assert pair["baseline_inputs"]["first_value"] == "notes"
    assert pair["ceiling"] == 2
    # The honest reason is recorded for the asset with no anchor.
    reasons = [t["reason"] for t in derived.unresolved_transitions
               if t.get("asset") == "two.example.com"]
    assert any("baseline" in r for r in reasons)


def test_the_swapped_pair_completes_the_contract_ceiling(
        tmp_path: Path) -> None:
    # A second derivation pass must derive nothing once the pair's second
    # request exists, and a consumed ceiling closes the pair honestly.
    from agent.campaign_scheduler import CampaignScheduler, SchedulerState

    state = SchedulerState(campaign_id="camp-pair", program_id="1",
                          mode="coverage")
    state.candidate_edges = ({"edge_id": "edge-pair",
                              "source_id": "obs-base",
                              "target_id": "obs-base",
                              "relationship": "enables",
                              "confidence": 0.4,
                              "validation_capability_id":
                              "controlled_duplicate_binding_differential"},)
    state.edge_validations = ({"edge_id": "edge-pair",
                               "status": "hypothetical"},)
    state.plan = {"assets": [{
        "asset": "one.example.com",
        "actions": [{
            "capability_id":
                "controlled_duplicate_parameter_observation",
            "pinnable": True,
            "resolved_inputs": {"query_key": "search",
                                "first_value": "notes",
                                "second_value": "files",
                                "target_path": "/"},
        }]}]}
    from agent.campaign_scheduler import Observation
    state.observations = (Observation(
        observation_id="obs-base", asset="one.example.com",
        capability_id="controlled_duplicate_parameter_observation",
        kind="observation", statement="a retained derived response",
        provenance="authorized execution", confidence="observed",
        request_cost=1,
        detail={"execution_class": "class_3_target_facing_execution",
                "resolved_inputs": {"query_key": "search",
                                    "target_path": "/"}}),)
    scheduler = CampaignScheduler(campaign_id="camp-pair",
                                  data_dir=tmp_path)
    payload = state.to_dict()
    payload.setdefault("plan", {})["budget"] = {}
    state = scheduler.derive_follow_up_pass(
        SchedulerState.from_dict(payload))
    one = [a for pa in state.plan["assets"]
           for a in pa["actions"]
           if a.get("capability_id")
           == "controlled_duplicate_binding_differential"]
    assert len(one) == 1

    # A consumed ceiling: the pair is complete, no second derivation.
    state.capability_requests = dict(state.capability_requests)
    state.capability_requests[
        "one.example.com|controlled_duplicate_binding_differential"] = 2
    state.plan["follow_up_derived"] = False
    state.plan.pop("follow_up_evidence_derived", None)
    again = scheduler.derive_follow_up_pass(state)
    two = [a for pa in again.plan["assets"]
           for a in pa["actions"]
           if a.get("capability_id")
           == "controlled_duplicate_binding_differential"]
    assert len(two) == 1
    reasons = [t["reason"] for t in again.unresolved_transitions
               if t.get("asset") == "one.example.com"]
    assert any("ceiling" in r for r in reasons)
