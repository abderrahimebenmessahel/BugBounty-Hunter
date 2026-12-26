"""Objective A regression: the Server-header POTENTIAL's evidence contract.

The functional-page experiment produced one unrelated POTENTIAL, "Server Header
Disclosure", from the retained ``Server: nginx`` response header.  Two defects
were found in the deterministic rule that creates it:

1. the rule matched the substring ``"Server: "`` *anywhere* in
   ``evidence_collected``, so ordinary prose in a body preview could
   manufacture a security POTENTIAL (``evidence-class`` gating was missing);
2. the candidate copied the EvidenceResult's own references verbatim, so its
   evidence references pointed at the request URL rather than at the header
   observation that actually grounded it (provenance detachment).

These tests pin the corrected contract: the rule fires only on a recorded
header line, and the candidate carries a reference to that header.
"""
import hashlib

import pytest

from agent.controlled_evidence import EvidenceResult, EvidenceResultStatus
from agent.provenance_identity import ProvenanceClass
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_intelligence import (
    VulnerabilityCategory,
    VulnerabilityIntelligence,
    VulnerabilityStatus,
)
from models.program import Program


def _program(program_id: str = "13291") -> Program:
    return Program(program_id=program_id, name="nextcloud", platform="hackerone")


def _url_reference(program_id: str = "13291") -> EvidenceReference:
    """The reference the retained EvidenceResult carries: the request URL."""
    return EvidenceReference(
        EvidenceType.SOURCE_FACT, "url",
        "https://help.nextcloud.com/latest?page", program_id)


def _evidence_result(program_id, collected, refs=None):
    return EvidenceResult(
        result_id="res-p77-link-0",
        controlled_request_id="rq",
        bounded_plan_id="bp",
        program_id=program_id,
        operation_category="http_get_evidence_check",
        execution_rationale="test",
        status=EvidenceResultStatus.COMPLETED,
        status_rationale="ok",
        evidence_collected=collected,
        decision="approved",
        reviewer="test",
        decision_rationale="test",
        authorization_decision="authorized",
        authorization_rationale="test",
        title="T",
        description="D",
        category="web_scope_review",
        priority="medium",
        rationale="r",
        evidence_references=list(refs if refs is not None else []),
        authorized_scope_summary="help.nextcloud.com",
        applicable_restrictions=[],
    )


def _candidates(program, collected, refs=None):
    intel = VulnerabilityIntelligence()
    return intel.generate_candidates(
        program=program,
        evidence_result=_evidence_result(program.program_id, collected, refs))


# ---------------------------------------------------------------- defect 4

def test_body_prose_containing_server_does_not_create_candidate():
    """A body preview mentioning "Server: " in prose is not a response header.

    Previously the substring match fired here and produced a security POTENTIAL
    from generic page content.
    """
    body = ("Body preview (120 chars): <p>Contact our Server: "
            "office@example.com for details.</p>")
    candidates = _candidates(_program(),
                             ["GET https://help.nextcloud.com/latest?page -> 200",
                              "Content-Type: text/html", body],
                             [_url_reference()])
    assert candidates == []


def test_embedded_server_token_anywhere_still_refused():
    """The guard anchors on the recorded header-line form, not a substring."""
    lines = [
        "GET https://x.example -> 200",
        "X-Note: the upstream Server: nginx is documented in the FAQ",
        "Body preview (10 chars): see Server: above",
    ]
    assert _candidates(_program(), lines, [_url_reference()]) == []


def test_real_recorded_header_line_creates_candidate():
    """A genuine allowlisted header line still produces the POTENTIAL."""
    candidates = _candidates(_program(),
                             ["GET https://help.nextcloud.com/latest?page -> 200",
                              "Server: nginx"],
                             [_url_reference()])
    assert len(candidates) == 1
    cand = candidates[0]
    assert cand.category == VulnerabilityCategory.INFORMATION_DISCLOSURE
    assert cand.title == "Server Header Disclosure"
    assert cand.supporting_evidence == ["Server: nginx"]
    assert cand.confidence == 0.7
    assert cand.status == VulnerabilityStatus.PENDING_VERIFICATION
    assert cand.verification_required is True


def test_versioned_server_header_still_creates_candidate():
    """The guard does not suppress genuine version disclosure either."""
    candidates = _candidates(_program(), ["Server: Apache/2.4.41 (Ubuntu)"],
                             [_url_reference()])
    assert len(candidates) == 1
    assert candidates[0].supporting_evidence == ["Server: Apache/2.4.41 (Ubuntu)"]


def test_only_one_candidate_per_evidence_result():
    """Multiple header lines yield exactly one candidate (documented behaviour)."""
    candidates = _candidates(_program(),
                             ["Server: nginx", "Server: Apache/2.4.41"],
                             [_url_reference()])
    assert len(candidates) == 1


# ---------------------------------------------------------------- defect 5

def test_candidate_references_the_header_observation():
    """The candidate must point at the header that grounded it.

    Previously its evidence references were a blind copy of the result's URL
    reference, leading a reviewer to the request URL instead of the header.
    """
    candidates = _candidates(_program(),
                             ["Server: nginx"],
                             [_url_reference()])
    cand = candidates[0]
    header_refs = [r for r in cand.evidence_references
                   if r.source_field == "response_header"]
    assert len(header_refs) == 1
    assert header_refs[0].source_value == "Server: nginx"
    assert header_refs[0].evidence_type == EvidenceType.SOURCE_FACT
    assert header_refs[0].program_id == "13291"


def test_candidate_keeps_the_result_level_reference():
    """The result's own reference is retained alongside the header reference."""
    candidates = _candidates(_program(), ["Server: nginx"], [_url_reference()])
    fields = {r.source_field for r in candidates[0].evidence_references}
    assert "url" in fields
    assert "response_header" in fields


def test_candidate_provenance_class_is_evidence_bound():
    candidates = _candidates(_program(), ["Server: nginx"], [_url_reference()])
    assert candidates[0].provenance_notes.startswith(
        "Derived from evidence_result res-p77-link-0")
    assert (ProvenanceClass.DETERMINISTIC_EVIDENCE_BOUND.value
            in candidates[0].provenance_notes)


def test_candidate_ids_are_deterministic_and_replayable():
    a = _candidates(_program(), ["Server: nginx"], [_url_reference()])
    b = _candidates(_program(), ["Server: nginx"], [_url_reference()])
    assert len(a) == 1 and len(b) == 1
    assert a[0].candidate_id == b[0].candidate_id
    assert len(a[0].candidate_id) == 32
    int(a[0].candidate_id, 16)  # md5 hexdigest


def test_candidate_ids_change_when_the_header_changes():
    a = _candidates(_program(), ["Server: nginx"], [_url_reference()])
    b = _candidates(_program(), ["Server: apache"], [_url_reference()])
    assert a[0].candidate_id != b[0].candidate_id


# ------------------------------------------------- cross-program isolation

def test_cross_program_candidates_are_isolated():
    """A header observed for one program must not attribute to another."""
    one = _candidates(_program("13291"), ["Server: nginx"], [_url_reference("13291")])
    two = _candidates(_program("800"), ["Server: nginx"], [_url_reference("800")])
    assert one[0].candidate_id != two[0].candidate_id
    assert one[0].program_id == "13291"
    assert two[0].program_id == "800"
    assert all(r.program_id == "13291" for r in one[0].evidence_references)
    assert all(r.program_id == "800" for r in two[0].evidence_references)


def test_no_header_produces_no_candidate():
    assert _candidates(_program(), ["GET https://x -> 200", "Content-Type: text/html"],
                       [_url_reference()]) == []


def test_candidate_does_not_fabricate_scope_or_snapshot():
    """Scope/snapshot binding stays on the immutable EvidenceResult.

    The candidate deliberately does not duplicate scope_fingerprint or
    snapshot_id: it points at its evidence result (in provenance_notes), which
    is the authoritative bearer of those bindings.  Duplicating them here would
    create a second, mutable provenance root.
    """
    candidates = _candidates(_program(), ["Server: nginx"], [_url_reference()])
    cand = candidates[0]
    assert not hasattr(cand, "scope_fingerprint")
    assert not hasattr(cand, "snapshot_id")
    assert "res-p77-link-0" in cand.provenance_notes
