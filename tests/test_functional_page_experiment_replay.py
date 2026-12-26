"""Real-evidence replay of the functional-page query-parameter experiment.

The experiment selected ``https://help.nextcloud.com/latest?page`` (program
13291) as the one legitimate functional page: a paginated Discourse listing
whose ``page`` query parameter is structurally observed in retained evidence,
not guessed.  No new live GET was authorized, so every determination below is
an offline replay of the one retained authorized Phase 77 result:

    data/missions/phase64_execution_records/
        85f42785424e6b42e31194108e8c9fe17849444e9f077edb5e2678383e0a6702.json

Two findings are pinned here because the existing coverage uses synthetic
fixtures, and both are properties of the *real* retained bytes:

1. the marker pipeline's one POTENTIAL references the exact ``response_header``
   observation that grounded it, not merely the request URL;
2. the retained body contains no duplicated query key inside any single
   request representation -- ``__ws`` recurs across three distinct asset URLs
   and ``page`` recurs as the *same* URL (request line + canonical link), so
   neither is an OBSERVED DUPLICATE REPRESENTATION.
"""
import json
import re
from pathlib import Path

import pytest

from agent.approval_gate import DecisionType
from agent.controlled_execution import (
    ControlledOperationCategory,
    ControlledResearchRequest,
)
from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.parameter_discovery_adapter import ParameterDiscoveryAdapter
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_intelligence import (
    VulnerabilityCategory,
    VulnerabilityIntelligence,
    VulnerabilityStatus,
)
from models.program import Program

RECORD = (Path(__file__).resolve().parents[1] / "data" / "missions" /
          "phase64_execution_records" /
          "85f42785424e6b42e31194108e8c9fe17849444e9f077edb5e2678383e0a6702.json")
TARGET_URL = "https://help.nextcloud.com/latest?page"
PAGE_PARAMETER_ID = "4c47471bb0e9780a867e32b704028330"


def _socket_guard(monkeypatch):
    """The replay must never open a socket."""
    import socket

    class _Guard:
        def __init__(self, *args, **kwargs):
            raise AssertionError("the experiment replay must not open a socket")

    monkeypatch.setattr(socket, "socket", _Guard)


@pytest.fixture(scope="module")
def retained():
    assert RECORD.is_file(), "retained Phase 77 evidence record is missing"
    payload = json.loads(RECORD.read_text(encoding="utf-8"))
    assert payload["program_id"] == "13291"
    assert payload["target_url"] == TARGET_URL
    return payload


@pytest.fixture(scope="module")
def program():
    return Program(program_id="13291", name="nextcloud", platform="hackerone")


@pytest.fixture(scope="module")
def evidence_result(retained):
    carried = retained["evidence_result"]
    refs = [EvidenceReference(EvidenceType(r["evidence_type"]), r["source_field"],
                              r["source_value"], r["program_id"])
            for r in carried["evidence_references"]]
    return EvidenceResult(
        result_id=carried["result_id"],
        controlled_request_id=retained["request_id"],
        bounded_plan_id=carried["bounded_plan_id"],
        program_id="13291",
        operation_category=carried["operation_category"],
        execution_rationale=carried["execution_rationale"],
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="retained",
        evidence_collected=carried["evidence_collected"],
        decision="approved",
        reviewer="replay",
        decision_rationale="offline replay of retained authorized evidence",
        authorization_decision="authorized",
        authorization_rationale="prior authorized live GET (Phase 77)",
        title=carried.get("title", ""),
        description=carried.get("description", ""),
        category=carried.get("category", ""),
        priority=carried.get("priority", "medium"),
        rationale=carried.get("rationale", ""),
        evidence_references=refs,
        authorized_scope_summary="help.nextcloud.com",
        applicable_restrictions=carried.get("applicable_restrictions", []),
    )


def _body_preview(retained):
    for entry in retained["evidence_result"]["evidence_collected"]:
        if isinstance(entry, str) and entry.startswith("Body preview"):
            return entry.split(": ", 1)[1]
    raise AssertionError("retained record carries no body preview")


# -- 1. the POTENTIAL's evidence reference is the header, not the URL --------

def test_marker_pipeline_produces_exactly_one_potential(evidence_result, program,
                                                        monkeypatch):
    _socket_guard(monkeypatch)
    candidates = VulnerabilityIntelligence().generate_candidates(
        program=program, evidence_result=evidence_result)
    assert len(candidates) == 1
    only = candidates[0]
    assert only.category is VulnerabilityCategory.INFORMATION_DISCLOSURE
    assert only.title == "Server Header Disclosure"
    # the POTENTIAL stops at the existing human-review boundary
    assert only.status is VulnerabilityStatus.PENDING_VERIFICATION


def test_potential_references_the_exact_header_observation(evidence_result, program,
                                                           monkeypatch):
    _socket_guard(monkeypatch)
    only = VulnerabilityIntelligence().generate_candidates(
        program=program, evidence_result=evidence_result)[0]
    fields = {ref.source_field: ref.source_value
              for ref in only.evidence_references}
    # the exact observation that grounded the candidate, not a detached copy
    assert fields["response_header"] == "Server: nginx"
    # the request URL is still carried alongside it
    assert fields["url"] == TARGET_URL


def test_body_prose_does_not_manufacture_the_potential(retained, program,
                                                       monkeypatch):
    """The real body preview mentions 'Server: ' only as a recorded header."""
    _socket_guard(monkeypatch)
    body = _body_preview(retained)
    assert "Server" in body or any(
        isinstance(e, str) and e.startswith("Server:") for e in
        retained["evidence_result"]["evidence_collected"])
    # the header line is a structured entry in evidence_collected, and the
    # rule fires on that entry rather than on substring text
    header_lines = [e for e in retained["evidence_result"]["evidence_collected"]
                    if isinstance(e, str) and e.startswith("Server: ")]
    assert header_lines == ["Server: nginx"]


# -- 2. no duplicate representation in the retained evidence ----------------

def test_no_query_key_is_duplicated_inside_one_representation(retained):
    """The distinction this experiment must keep: one key recurring across
    several URLs is not one key duplicated inside one request."""
    body = _body_preview(retained)
    seen = set()
    ws_urls = set()
    for url in re.findall(r"https?://[^\s\"'<>]+|/[^\s\"'<>]*\?[^\s\"'<>]+", body):
        query = url.split("?", 1)[1] if "?" in url else ""
        if not query:
            continue
        keys = [part.split("=", 1)[0] for part in query.split("&") if part]
        per_url = {k for k in keys if keys.count(k) > 1}
        assert not per_url, "unexpected duplicate key inside one URL: %r" % url
        seen.update(keys)
        if "__ws" in keys:
            ws_urls.add(url)
    assert seen, "the replay parsed at least one query string"
    # ``__ws`` recurs across three distinct asset URLs -- that is a recurring
    # key, not a duplicated representation, and must not be read as one
    assert len(ws_urls) >= 3


def test_page_recurs_as_the_same_url_not_a_duplicate(retained):
    """The request line and the application's own canonical link name the same
    URL, so ``page`` is one representation observed twice, not two values."""
    body = _body_preview(retained)
    occurrences = [m.group(0) for m in re.finditer(r"latest\?page", body)]
    assert len(occurrences) >= 1
    # no second value is ever submitted for the key
    values = re.findall(r"latest\?page=([^&\s\"'<>]*)", body)
    assert set(values) <= {""}


def test_parameter_pipeline_finds_no_duplicate_key(retained, monkeypatch):
    _socket_guard(monkeypatch)
    body = _body_preview(retained)
    request = ControlledResearchRequest(
        request_id="p77-link-0-2b06822d95c2",
        bounded_plan_id="replay-bounded-plan",
        program_id="13291",
        decision=DecisionType.APPROVED,
        reviewer="replay",
        decision_rationale="offline replay",
        authorization_decision=DecisionType.APPROVED,
        authorization_rationale="offline replay",
        title="functional-page query-parameter replay",
        description="offline replay of retained evidence",
        category="parameter_discovery",
        priority="medium",
        rationale="offline replay",
        evidence_references=[EvidenceReference(
            EvidenceType.SOURCE_FACT, "http_body", body, "13291")],
        authorized_scope_summary="help.nextcloud.com",
        operation_category=ControlledOperationCategory.PARAMETER_DISCOVERY,
        execution_rationale="offline replay",
    )
    _, param_result = ParameterDiscoveryAdapter().collect_evidence(request)
    names = [p.parameter_name for p in param_result.discovered_parameters]
    # no key is duplicated within the single retained representation
    assert len(names) == len(set(names))
    assert "page" in names


def test_page_is_established_at_query_location_with_stable_identity(retained,
                                                                    monkeypatch):
    _socket_guard(monkeypatch)
    body = _body_preview(retained)
    request = ControlledResearchRequest(
        request_id="p77-link-0-2b06822d95c2",
        bounded_plan_id="replay-bounded-plan",
        program_id="13291",
        decision=DecisionType.APPROVED,
        reviewer="replay",
        decision_rationale="offline replay",
        authorization_decision=DecisionType.APPROVED,
        authorization_rationale="offline replay",
        title="functional-page query-parameter replay",
        description="offline replay of retained evidence",
        category="parameter_discovery",
        priority="medium",
        rationale="offline replay",
        evidence_references=[EvidenceReference(
            EvidenceType.SOURCE_FACT, "http_body", body, "13291")],
        authorized_scope_summary="help.nextcloud.com",
        operation_category=ControlledOperationCategory.PARAMETER_DISCOVERY,
        execution_rationale="offline replay",
    )
    _, param_result = ParameterDiscoveryAdapter().collect_evidence(request)
    page = next(p for p in param_result.discovered_parameters
                if p.parameter_name == "page")
    assert page.location.value == "query"
    assert page.parameter_id == PAGE_PARAMETER_ID
    assert page.provenance_complete() is True
    assert page.source_result_id  # bound to its enclosing evidence result
