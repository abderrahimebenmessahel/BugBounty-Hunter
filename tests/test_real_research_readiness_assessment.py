"""
Offline readiness assessment for the real bug-bounty research workflow.

These tests are OFFLINE by construction.  They read only files already present
in the repository and call no network.  No live target interaction occurs and
no authorization is created, inferred, or extended.

Selected program
----------------
Bykea, HackerOne program_id "69982".  The selection is NOT hand-picked: it is
the program's own deterministic selector
(:func:`agent.program_candidate_selection.candidate_selection_report`, reached
through :func:`agent.run_service.select_run_candidate`) run over the stored
records in ``data/programs``.  Bykea is in the top score-15 cohort of that
ranking; see ``test_bykea_is_in_the_deterministic_eligible_cohort``.

Hypothesis under assessment
---------------------------
H-SSRF-NOMINATIM
    https://nominatim.bykea.net -- a host the program's own scope declares
    in-scope with an ``authoritative_value`` -- dereferences an address that
    the caller controls through the ``q`` parameter of its documented
    ``/search`` endpoint, producing server-side request forgery.

The retained evidence for this hypothesis is
``data/campaign_bykea/v2_nominatim/nominatim_ssrf_probe.json`` (3 observations).

What these tests assert
-----------------------
They assert what the platform can HONESTLY conclude from the evidence that is
actually retained.  They do NOT assert a vulnerability.  The hypothesis's
honest class is "requires more evidence", and the tests below prove that the
platform's own modules reach that conclusion for reasons the platform can
reproduce offline -- not because a finding was demanded.

Provenance note
---------------
The Bykea corpus is operator-probe JSON, NOT platform-admitted Phase-31
evidence.  ``test_no_admitted_external_evidence_exists_for_69982`` pins that
distinction, because it is the reason the platform's decision layer cannot
rate the SSRF capability as available.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.campaign_target_selection import discover_campaign_targets
from agent.discovery.config import SourceExtractorConfig
from agent.discovery.source_extractors import HTTPBodyExtractor, SourceEvidence
from agent.phase64_campaign_integrity import scope_fingerprint
from agent.program_candidate_selection import candidate_selection_report
from agent.run_service import select_run_candidate
from agent.semantic_capability_decision import (
    CapabilityRating,
    build_capability_decision,
    derive_evidence_inventory,
)
from agent.ssrf_profile import _analyze_ssrf_response
from models.program import Program
from models.scope import ScopeCanonicalizationError, canonicalize_scope_target
from scope_validator import ScopeValidator

REPO = Path(__file__).resolve().parents[1]
PROGRAM_ID = "69982"
PROGRAM_FILE = REPO / "data" / "programs" / "69982.json"
SSRF_PROBE = REPO / "data" / "campaign_bykea" / "v2_nominatim" / "nominatim_ssrf_probe.json"
H1_RAW = REPO / "data" / "h1meta" / "bykea_program.json"

# The five in-scope assets that use a mid-label wildcard, e.g. "raptor*.bykea.net".
MID_LABEL_WILDCARD_ASSETS = (
    "https://googleplace*.bykea.net",
    "https://kronos*.bykea.net",
    "https://loadboard*.bykea.net/",
    "https://raptor*.bykea.net",
    "https://*test*.bykea.net",
)

SSRF_INDICATOR = "http://169.254.169.254/latest/meta-data/"


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

@pytest.fixture(scope="module")
def raw_program() -> dict:
    return json.loads(PROGRAM_FILE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def program(raw_program: dict) -> Program:
    return Program.from_dict(raw_program)


@pytest.fixture(scope="module")
def validator(program: Program) -> ScopeValidator:
    v = ScopeValidator()
    v.load_scope(program.scope)
    return v


@pytest.fixture(scope="module")
def ssrf_evidence() -> dict:
    return json.loads(SSRF_PROBE.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Task 2 -- the selection is the platform's own, and it is deterministic
# --------------------------------------------------------------------------

def test_selection_is_deterministic_over_stored_records():
    """The same stored records must produce the same ranking, twice."""
    first = select_run_candidate("data")
    second = select_run_candidate("data")
    assert first["selected"] == second["selected"]
    assert first["candidate_count"] == second["candidate_count"]
    assert first["eligible_count"] == second["eligible_count"]


def test_bykea_is_in_the_deterministic_eligible_cohort():
    """Bykea must be ranked by the platform, not asserted by the test."""
    programs, unreadable = _scan_programs()
    report = candidate_selection_report(
        programs,
        scope_validator=ScopeValidator(),
        unreadable=unreadable,
    )
    by_id = {c["program_id"]: c for c in report["candidates"]}
    assert PROGRAM_ID in by_id, "Bykea must appear in the platform's own ranking"
    candidate = by_id[PROGRAM_ID]
    assert candidate["eligible"] is True
    assert candidate["scope_fingerprint"] == scope_fingerprint(
        Program.from_dict(json.loads(PROGRAM_FILE.read_text(encoding="utf-8"))).scope)


def _scan_programs():
    from agent.program_candidate_selection import scan_stored_programs
    programs, unreadable = scan_stored_programs(REPO / "data" / "programs")
    return programs, unreadable


# --------------------------------------------------------------------------
# Task 3 -- provenance and freshness of the selected record
# --------------------------------------------------------------------------

def test_scope_uses_the_modern_wildcard_semantics():
    raw = json.loads(PROGRAM_FILE.read_text(encoding="utf-8"))
    assert raw["scope"]["semantics_version"] == 2, (
        "Bykea's scope must be on SCOPE_SEMANTICS_WILDCARD_V2; a legacy record "
        "would silently change the meaning of every wildcard asset")


def test_record_carries_no_review_stamp():
    """The stored record was never marked as reviewed -- freshness is unknown."""
    raw = json.loads(PROGRAM_FILE.read_text(encoding="utf-8"))
    assert raw.get("last_reviewed") is None


def test_scope_validation_timestamp_is_stored_and_independent_of_review():
    raw = json.loads(PROGRAM_FILE.read_text(encoding="utf-8"))
    assert raw["scope"]["last_validated"], "scope must record when it was validated"
    assert raw["scope"]["last_validated"] != raw.get("last_reviewed")


def test_raw_hackerone_record_is_retained_alongside_the_normalised_record():
    """The raw H1 control-plane record exists, so the normaliser is auditable."""
    assert H1_RAW.is_file()
    raw = json.loads(H1_RAW.read_text(encoding="utf-8"))
    assert raw


# --------------------------------------------------------------------------
# Task 4 -- how scope constrains target selection
# --------------------------------------------------------------------------

def test_mid_label_wildcard_assets_cannot_be_canonicalised(validator):
    """
    The five mid-label wildcard assets ("raptor*.bykea.net") are INERT under
    the canonical matcher: models.scope.canonicalize_scope_target rejects
    them.  They therefore authorize nothing by themselves.
    """
    for value in MID_LABEL_WILDCARD_ASSETS:
        with pytest.raises(ScopeCanonicalizationError):
            canonicalize_scope_target(value, require_url=False)


def test_hosts_named_only_by_mid_label_wildcards_still_match_via_the_catch_all(
        validator):
    """
    Coverage is nevertheless preserved -- but by a DIFFERENT asset: the declared
    catch-all "*.bykea.net".  The match must be attributed to the catch-all,
    never to the mid-label asset, or the audit trail would misreport which
    scope rule authorized the target.
    """
    for host in ("raptor1.bykea.net", "kronos1.bykea.net",
                 "loadboard1.bykea.net", "googleplace1.bykea.net",
                 "test1.bykea.net"):
        match = validator.match(PROGRAM_ID, host)
        assert match is not None, host
        assert match.matched_asset_value == "*.bykea.net", (
            "%s must be attributed to the catch-all asset" % host)
        assert match.match_kind == "wildcard_subdomain"


def test_wildcard_v2_does_not_authorize_the_apex(validator):
    """v2 semantics: "*.bykea.net" covers subdomains, NOT the apex itself."""
    assert validator.match(PROGRAM_ID, "bykea.net") is None
    assert validator.match(PROGRAM_ID, "api.bykea.net") is not None


def test_out_of_scope_assets_are_refused(validator):
    assert validator.match(PROGRAM_ID, "www.tilismtechservices.com") is None
    assert validator.match(PROGRAM_ID, "blog.tellocast.com") is None


def test_discovery_emits_only_concrete_https_host_roots(program, validator):
    """Discovery must not expand a wildcard and must not emit a path."""
    discovery = discover_campaign_targets(program, validator)
    urls = sorted(t.target_url for t in discovery.targets)
    assert urls == [
        "https://api.bykea.net/",
        "https://bykea.com/",
        "https://geocode-beta.bykea.net/",
        "https://leaflet-map.bykea.net/",
        "https://maps.bykea.net/",
        "https://nominatim.bykea.net/",
        "https://tomoe.bykea.net/",
    ]
    for url in urls:
        assert url.startswith("https://")
        assert url.count("/") == 3, "targets are host roots, never path-bearing"
        assert url.endswith("/")
        assert "*" not in url


def test_discovery_records_a_reason_for_every_refused_asset(program, validator):
    """Every refusal must be auditable, never silent."""
    discovery = discover_campaign_targets(program, validator)
    for rejected in discovery.rejected:
        assert rejected.reason_code
        assert rejected.scope_source_value


# --------------------------------------------------------------------------
# Task 5 -- the offline investigation of H-SSRF-NOMINATIM
# --------------------------------------------------------------------------

def test_hypothesis_is_bound_to_a_program_declared_in_scope_asset(program):
    """The hypothesis's host is declared in-scope by the program's own scope."""
    values = {a.value for a in program.scope.in_scope}
    assert "nominatim.bykea.net" in values
    asset = next(a for a in program.scope.in_scope
                 if a.value == "nominatim.bykea.net")
    assert asset.authoritative_value == "https://nominatim.bykea.net"


def test_ssrf_profile_finds_no_ssrf_evidence_in_any_retained_body(ssrf_evidence):
    """
    The platform's own SSRF profile, run over every retained body, detects
    nothing.  This is the honest negative result.
    """
    for observation in ssrf_evidence["observations"]:
        body = json.dumps(observation.get("json") or {}, ensure_ascii=False)
        result = _analyze_ssrf_response(body, SSRF_INDICATOR)
        assert result["ssrf_detected"] is False, observation["label"]
        assert result["matched_pattern"] == ""
        assert result["is_reflection"] is False, observation["label"]


def test_body_extractor_finds_no_url_shaped_parameter_in_the_retained_bodies(
        ssrf_evidence):
    """
    HTTPBodyExtractor over the retained bodies yields no URL-shaped parameter,
    so the platform has no parameter-level SSRF candidate to work with.
    """
    extractor = HTTPBodyExtractor(SourceExtractorConfig())
    for observation in ssrf_evidence["observations"]:
        body = json.dumps(observation.get("json") or {}, ensure_ascii=False)
        evidence = SourceEvidence(
            evidence_id="bykea-nominatim-" + observation["label"],
            content=body,
            source_type="http_body",
            source_url=observation["url"],
        )
        params = extractor.extract(evidence, "nominatim.bykea.net")
        assert params == [], observation["label"]


def test_the_retained_control_failed_so_the_hypothesis_is_uninterpretable(
        ssrf_evidence):
    """
    THE CORE ADJUDICATION.

    The retained probe included a benign control ("q=London").  If the control
    had succeeded, a 400 on the injected value would have been meaningful.
    It did not: the control and the metadata-address probe returned the SAME
    status, the SAME body and the SAME classification.  A response that is
    identical for a benign and a hostile input attributes nothing to the
    hostile input.

    Therefore the retained evidence cannot support a validated finding, and
    the honest class is "hypothesis requiring more evidence".
    """
    by_label = {o["label"]: o for o in ssrf_evidence["observations"]}
    control = by_label["baseline_valid_search"]
    probe = by_label["ssrf_metadata_q"]

    assert control["classification"] == probe["classification"] == "VALIDATION_REFUSAL"
    assert control["json"] == probe["json"]
    assert control["body_len"] == probe["body_len"]
    assert control["fetch_evidence"] == []
    assert probe["fetch_evidence"] == []
    assert control["internal_echo"] == []
    assert probe["internal_echo"] == []


def test_the_edge_blocked_observation_is_not_an_interpretable_result(
        ssrf_evidence):
    """
    The full-URL probe was stopped at the edge.  An edge block says nothing
    about the server-side behaviour of the origin, so it can be neither
    evidence for nor evidence against the hypothesis.
    """
    by_label = {o["label"]: o for o in ssrf_evidence["observations"]}
    blocked = by_label["ssrf_metadata_url_q"]
    assert blocked["classification"] == "EDGE_BLOCKED"
    assert blocked["cloudflare_block"] is True
    assert blocked["fetch_evidence"] == []


def test_the_retained_probe_declares_no_finding_and_an_inconclusive_verdict(
        ssrf_evidence):
    """The retained artifact agrees with the adjudication above."""
    assert ssrf_evidence["findings"] == []
    assert ssrf_evidence["verdict"] == "INCONCLUSIVE_CONTROL_FAILED"
    assert ssrf_evidence["requests_made"] == 3


# --------------------------------------------------------------------------
# Task 8 -- why the platform cannot close this hypothesis offline today
# --------------------------------------------------------------------------

def test_no_admitted_external_evidence_exists_for_69982():
    """
    The Bykea corpus is operator-probe JSON.  It is NOT platform-admitted
    Phase-31 evidence, so the semantic/correlation/decision chain cannot
    consume it.  The admitted external-evidence records in this repository
    belong to other programs.
    """
    admitted = []
    for path in (REPO / "data").rglob("*.json"):
        try:
            blob = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "external-evidence-" in blob:
            admitted.append(path)
    assert admitted, "the repository does contain admitted records elsewhere"
    for path in admitted:
        blob = path.read_text(encoding="utf-8")
        assert PROGRAM_ID not in blob, (
            "%s unexpectedly contains an admitted record for %s" % (path, PROGRAM_ID))


def test_capability_decision_rates_nothing_available_for_69982(program):
    """
    The platform's own decision layer, run offline over the real retained
    corpus, rates every capability class as EVIDENCE_REQUIRED or
    DESIGN_REQUIRED -- including the server-side-fetch class that
    H-SSRF-NOMINATIM belongs to.
    """
    fingerprint = scope_fingerprint(program.scope)
    inventory = derive_evidence_inventory(
        evidence_repository=str(REPO / "data"),
        program_id=PROGRAM_ID,
        scope_fingerprint=fingerprint,
    )
    counts = inventory.to_dict()
    assert counts["admitted_external_records"] == 0
    assert counts["human_declared_artifacts"] == 0
    assert counts["baseline_behaviors_bound"] == 0
    assert counts["request_representations_derived"] == 0
    assert counts["live_authorized_operations_executed"] == 0

    decision = build_capability_decision(inventory)
    ratings = {d.capability_id: d.rating for d in decision.decisions}
    assert ratings["controlled_server_side_fetch_observation"] == (
        CapabilityRating.EVIDENCE_REQUIRED)
    for capability_id, rating in ratings.items():
        assert rating in (CapabilityRating.EVIDENCE_REQUIRED,
                          CapabilityRating.DESIGN_REQUIRED), capability_id
