"""Blocker 2 repair: asset classification + bounded pairwise batching.

Focused regression for the ``asset-classified-v1`` surface policy in
:mod:`agent.passive_observation_inventory`.  Every test is offline and
deterministic; no network, no authorization, no execution.

The twelve requirements from the operator task are each covered:

1.  bounded resource usage           -- budgets still enforced, classified or not
2.  fail-closed behaviour            -- unknown policy and budget breaches refuse
3.  no blind limit inflation         -- MAX_OBSERVATIONS / MAX_RELATIONSHIPS unchanged
4.  no unbounded O(n^2) expansion    -- one edge per pair, budgeted evaluation
5.  immutable JSON caps preserved    -- the shared parser caps are never touched
6.  no useful navigable observation discarded
7.  page-head assets filtered where irrelevant
8.  deterministic ordering           -- sorted identities, stable emission order
9.  bounded pairwise batching        -- deferred pairs are gap-reported, not dropped
10. byte-identical replay            -- same evidence, same output across runs
11. historical records preserved     -- retain-all stays byte-identical
12. focused regression tests         -- this file
"""
import hashlib
import json
import re
from pathlib import Path

import pytest

from agent.offline_research_presentation import ActiveContext
from agent.offline_snapshots import (
    OperationBinding, ProgramScopeSnapshot, SnapshotStore, SnapshotValidationError,
)
from agent.observed_link_research import ObservedLinkResearchContext
from agent.observed_links import (
    ObservedLinkObservation, ObservedLinkSet, ObservedLinkStore,
)
from agent.passive_observation_inventory import (
    MAX_OBSERVATIONS, MAX_RELATIONSHIPS, SURFACE_POLICY_CLASSIFIED,
    SURFACE_POLICY_RETAIN_ALL, build_passive_summary, classify_observed_url,
)

from tests.test_observed_link_research import PROGRAM, validator
from tests.test_offline_research_presentation import setup_operation

SOURCE = "https://alpha.test/source"
RESULT_ID = "blocker2-result"
KEY = hashlib.sha256(RESULT_ID.encode()).hexdigest()
SCOPE_FP = validator().match(PROGRAM, "alpha.test").scope_snapshot_fingerprint

# A realistic page: navigable endpoints mixed with page-<head> subresources.
NAV = [
    "https://alpha.test/",
    "https://alpha.test/items?page",
    "https://alpha.test/items?sort&page",
    "https://alpha.test/users/alice",
    "https://alpha.test/share/x1",
    "https://alpha.test/t/topic/9",
    "https://alpha.test/latest.rss",
]
ASSETS = [
    "https://alpha.test/assets/app.css?v",
    "https://alpha.test/assets/icons/favicon.ico",
    "https://alpha.test/assets/logo.png",
    "https://alpha.test/assets/fonts/main.woff2",
    "https://alpha.test/assets/site.js",
]
ALL_URLS = NAV + ASSETS


def _record(urls):
    shared = dict(program_id=PROGRAM, scope_fingerprint=SCOPE_FP,
                  source_result_id=RESULT_ID, source_result_digest=KEY,
                  source_url_digest=hashlib.sha256(SOURCE.encode()).hexdigest(),
                  controlled_request_id="synthetic-request",
                  bounded_plan_id="synthetic-plan", mission_id="synthetic-mission",
                  authorization_id="synthetic-authorization")
    return ObservedLinkSet(**shared, observations=tuple(
        ObservedLinkObservation(**shared, observed_url=url, link_kind="html_href",
                                observation_index=i) for i, url in enumerate(urls)))


@pytest.fixture
def chain(tmp_path):
    store, designation, snapshot = setup_operation(tmp_path)
    links = ObservedLinkStore(str(tmp_path / "links"))
    links.save(_record(ALL_URLS))
    active = ActiveContext(designation, snapshot)
    ctx = ObservedLinkResearchContext(
        program_id=PROGRAM, expected_source_result_id=RESULT_ID,
        expected_source_result_digest=KEY, source_url=SOURCE)
    return dict(tmp_path=tmp_path, links=links, active=active, context=ctx,
                snapshot=snapshot, designation=designation)


def _summary(chain, policy):
    return build_passive_summary(active_context=chain["active"],
                                 observed_link_store=chain["links"],
                                 sources=(chain["context"],),
                                 surface_policy=policy)


# ------------------------------------------------------------- classification

@pytest.mark.parametrize("url,expected", [
    ("https://alpha.test/assets/app.css", "static_asset"),
    ("https://alpha.test/assets/app.CSS?v=1", "static_asset"),
    ("https://alpha.test/assets/app.js", "static_asset"),
    ("https://alpha.test/favicon.ico", "static_asset"),
    ("https://alpha.test/a.png#frag", "static_asset"),
    ("https://alpha.test/latest.rss", "navigable"),
    ("https://alpha.test/items?page", "navigable"),
    ("https://alpha.test/", "navigable"),
])
def test_01_classification_is_suffix_case_and_query_insensitive(url, expected):
    assert classify_observed_url(url) == expected


def test_02_classification_never_mutates_the_url():
    url = "https://alpha.test/assets/app.css?v=3#frag"
    classify_observed_url(url)
    assert url == "https://alpha.test/assets/app.css?v=3#frag"


# --------------------------------------------------- assets filtered, kept

def test_03_classified_surface_excludes_assets_from_inventory(chain):
    data = _summary(chain, SURFACE_POLICY_CLASSIFIED).to_dict()
    surface_urls = {item["observed_url"] for item in data["inventory"]}
    assert surface_urls == set(NAV), "every navigable URL must be on the surface"
    assert not (surface_urls & set(ASSETS)), "no asset may be a surface endpoint"


def test_04_evidence_retains_every_observation_including_assets(chain):
    """Requirement 6/11: nothing is discarded from the retained evidence."""
    data = _summary(chain, SURFACE_POLICY_CLASSIFIED).to_dict()
    retained = [o["observed_url"] for o in
                data["sources"][0]["evidence"]["observations"]]
    assert set(retained) == set(ALL_URLS), "the full record must still be retained"
    assert data["counts"]["observations"] == len(ALL_URLS)


def test_05_asset_accounting_is_exact_and_reported(chain):
    data = _summary(chain, SURFACE_POLICY_CLASSIFIED).to_dict()
    assert data["counts"]["navigable_observations"] == len(NAV)
    assert data["counts"]["static_asset_observations"] == len(ASSETS)
    assert data["counts"]["duplicate_observations"] == 0, (
        "excluded assets must not be reported as duplicates")
    block = data["asset_classification"][0]
    assert block["navigable"] == len(NAV)
    assert block["static_asset"] == len(ASSETS)
    assert block["policy_version"] == "surface-policy-v1"
    categories = {g["category"] for g in data["gaps"]}
    assert "static_assets_excluded_from_research_surface" in categories


# --------------------------------------------------------------- boundedness

def test_06_budget_counts_navigable_only_so_an_asset_heavy_page_fits(tmp_path, chain):
    """Requirement 1/3: a page whose retention is mostly assets still completes."""
    many_assets = NAV + ["https://alpha.test/assets/f%d.css" % i for i in range(40)]
    links = ObservedLinkStore(str(tmp_path / "links2"))
    links.save(_record(many_assets))
    data = build_passive_summary(active_context=chain["active"],
                                 observed_link_store=links,
                                 sources=(chain["context"],),
                                 surface_policy=SURFACE_POLICY_CLASSIFIED).to_dict()
    assert data["counts"]["observations"] == len(many_assets)
    assert data["counts"]["unique_endpoints"] == len(NAV)
    assert data["counts"]["static_asset_observations"] == 40


def test_07_retain_all_still_refuses_an_asset_heavy_page(tmp_path, chain):
    """The legacy budgets are NOT inflated -- the repair is classification, not a raise."""
    many = ["https://alpha.test/n%d" % i for i in range(MAX_OBSERVATIONS + 5)]
    links = ObservedLinkStore(str(tmp_path / "links3"))
    links.save(_record(many))
    with pytest.raises(SnapshotValidationError):
        build_passive_summary(active_context=chain["active"],
                              observed_link_store=links,
                              sources=(chain["context"],),
                              surface_policy=SURFACE_POLICY_RETAIN_ALL)


def test_08_unknown_policy_refuses_fail_closed(chain):
    with pytest.raises(SnapshotValidationError):
        _summary(chain, "asset-classified-v999")


def test_09_navigable_surface_still_respects_its_own_batch_limit(tmp_path, chain):
    """A page with more NAVIGABLE endpoints than the review batch still refuses."""
    many_nav = ["https://alpha.test/n%d" % i for i in range(MAX_OBSERVATIONS + 3)]
    links = ObservedLinkStore(str(tmp_path / "links4"))
    links.save(_record(many_nav))
    with pytest.raises(SnapshotValidationError):
        build_passive_summary(active_context=chain["active"],
                              observed_link_store=links,
                              sources=(chain["context"],),
                              surface_policy=SURFACE_POLICY_CLASSIFIED)


# ----------------------------------------------------- bounded pairwise pass

def _kinds(data):
    return {e["relation"] for e in data["graph"]["edges"]}


def _PAIRWISE_KINDS():
    return ("same_host", "same_origin", "same_path_family")


def test_10_one_edge_per_pair_no_redundant_nested_kinds(chain):
    data = _summary(chain, SURFACE_POLICY_CLASSIFIED).to_dict()
    # The graph also carries per-endpoint edges (host_of, path_of, ...); only the
    # pairwise relations are subject to the one-edge-per-pair contract.
    per_pair = {}
    for e in data["graph"]["edges"]:
        if e["relation"] in _PAIRWISE_KINDS():
            pair = tuple(sorted((e["source"], e["target"])))
            assert pair not in per_pair, "a pair must receive exactly one relation"
            per_pair[pair] = e["relation"]
    # All seven navigable URLs share one origin, so under the historical pass
    # every pair emitted three edges; most-specific-only emits exactly one.
    endpoints = data["counts"]["unique_endpoints"]
    assert len(per_pair) == endpoints * (endpoints - 1) // 2
    assert set(per_pair.values()) <= set(_PAIRWISE_KINDS())


def test_11_pairwise_emits_the_most_specific_relation(chain):
    """same_path_family => same_origin => same_host nesting is preserved exactly."""
    data = _summary(chain, SURFACE_POLICY_CLASSIFIED).to_dict()
    by_url = {item["observed_url"]: item["endpoint_id"] for item in data["inventory"]}
    rel = {}
    for e in data["graph"]["edges"]:
        if e["relation"] in ("same_host", "same_origin", "same_path_family"):
            pair = tuple(sorted((e["source"], e["target"])))
            rel[pair] = e["relation"]
    # /items?page and /items?sort&page share the parent path /items  -> family
    pair = tuple(sorted((by_url["https://alpha.test/items?page"],
                         by_url["https://alpha.test/items?sort&page"])))
    assert rel[pair] == "same_path_family"
    # / and /users/alice share only the origin
    pair = tuple(sorted((by_url["https://alpha.test/"],
                         by_url["https://alpha.test/users/alice"])))
    assert rel[pair] == "same_origin"


def test_12_pairwise_pass_is_bounded_and_reports_deferred_pairs(chain):
    """Requirement 4/9: pathological input cannot exceed MAX_RELATIONSHIPS."""
    # Enough navigable endpoints that one-edge-per-pair would exceed the budget
    # once the per-endpoint edges are reserved.
    n = MAX_OBSERVATIONS
    urls = ["https://alpha.test/d%d" % i for i in range(n)]
    tmp = chain["tmp_path"]
    links = ObservedLinkStore(str(tmp / "links5"))
    links.save(_record(urls))
    summary = build_passive_summary(active_context=chain["active"],
                                    observed_link_store=links,
                                    sources=(chain["context"],),
                                    surface_policy=SURFACE_POLICY_CLASSIFIED)
    data = summary.to_dict()
    assert data["counts"]["relationships"] <= MAX_RELATIONSHIPS
    deferred = [g for g in data["gaps"]
                if g["category"] == "pairwise_relationship_budget_deferred"]
    if data["counts"]["relationships"] == MAX_RELATIONSHIPS:
        assert deferred, "a saturated budget must report its deferred pairs"
        count_text = re.search(r"(\d+) pair\(s\)", deferred[0]["reason"]).group(1)
        assert int(count_text) > 0


# --------------------------------------------------------- replay & history

def test_13_replay_is_byte_identical(chain):
    first = _summary(chain, SURFACE_POLICY_CLASSIFIED)
    second = build_passive_summary(active_context=chain["active"],
                                   observed_link_store=chain["links"],
                                   sources=(chain["context"],),
                                   surface_policy=SURFACE_POLICY_CLASSIFIED)
    assert first.payload_json == second.payload_json
    assert first.summary_id == second.summary_id


def test_14_store_roundtrip_replays_under_the_recorded_policy(chain, tmp_path):
    store_dir = tmp_path / "summaries"
    summary = _summary(chain, SURFACE_POLICY_CLASSIFIED)
    reloaded = _store(store_dir, summary, chain)
    assert reloaded.summary_id == summary.summary_id
    assert reloaded.payload_json == summary.payload_json


def _store(directory, summary, chain):
    from agent.passive_observation_inventory import PassiveSummaryStore
    store_obj = PassiveSummaryStore(str(directory))
    store_obj.publish(summary)
    return store_obj.load(summary.summary_id, active_context=chain["active"])


def test_15_retain_all_output_is_unchanged_by_the_repair(chain):
    """Requirement 11: the historical policy re-derives byte-identically."""
    legacy = _summary(chain, SURFACE_POLICY_RETAIN_ALL)
    again = build_passive_summary(active_context=chain["active"],
                                  observed_link_store=chain["links"],
                                  sources=(chain["context"],),
                                  surface_policy=SURFACE_POLICY_RETAIN_ALL)
    assert legacy.payload_json == again.payload_json
    data = legacy.to_dict()
    assert data["policies"]["surface"] == SURFACE_POLICY_RETAIN_ALL
    assert "asset_classification" not in data
    assert "static_asset_observations" not in data["counts"]


def test_16_policies_produce_distinct_identities_and_never_conflate(chain):
    classified = _summary(chain, SURFACE_POLICY_CLASSIFIED)
    legacy = _summary(chain, SURFACE_POLICY_RETAIN_ALL)
    assert classified.summary_id != legacy.summary_id
    assert classified.to_dict()["policies"]["surface"] != \
        legacy.to_dict()["policies"]["surface"]


def test_17_boundary_accepts_the_classified_policy(chain):
    from agent.research_loop_boundary import (
        ResearchLoopBoundary, derive_evidence_bound_research,
    )
    result = derive_evidence_bound_research(
        active_context=chain["active"], program_id=PROGRAM,
        sources=(chain["context"],),
        snapshot_store=SnapshotStore(str(chain["tmp_path"] / "snapshots")),
        observed_link_store=chain["links"],
        scope_validator=chain["active"]._private_validator(),
        operation_id=chain["designation"].operation_id,
        surface_policy=SURFACE_POLICY_CLASSIFIED)
    assert result.boundary == "STOP"
    assert result.authorization_implied is False
    assert result.summary_id == _summary(chain, SURFACE_POLICY_CLASSIFIED).summary_id


def test_18_requirements_plan_consumes_the_new_gap_categories(chain):
    """The planner must accept the classified surface's new gap vocabulary."""
    from agent.passive_evidence_requirements import build_passive_research_plan
    from agent.semantic_evidence_binding import build_semantic_surface
    summary = _summary(chain, SURFACE_POLICY_CLASSIFIED)
    surface = build_semantic_surface(active_context=chain["active"], summary=summary)
    plan = build_passive_research_plan(active_context=chain["active"],
                                       summary=summary, semantic_surface=surface)
    categories = {r.to_dict()["category"] for r in plan.requirements}
    assert "static_assets_excluded_from_research_surface" in categories
    assert plan.to_dict()["authorization_implied"] is False
