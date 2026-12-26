"""Regression test: EvidenceResult.from_dict must deserialize evidence_references.

Reproduces a defect where a JSON round-trip left ``evidence_references`` as
plain dicts. Downstream consumers (VulnerabilityIntelligence provenance
stamping, mission execution ledger URL extraction, security-test-case URL
binding) operate on ``EvidenceReference`` attributes, so a dict slipped
through as ``'dict' object has no attribute 'evidence_type'`` and aborted
candidate generation from any retained/replayed evidence record.

Deterministic offline test. No network requests. No AI calls.
"""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agent.controlled_evidence import EvidenceResult
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_intelligence import VulnerabilityIntelligence


def _sample_record() -> dict:
    return {
        "result_id": "res-test-deser-0001",
        "controlled_request_id": "req-test-deser-0001",
        "bounded_plan_id": "plan-test-deser-0001",
        "program_id": "13291",
        "operation_category": "http_get_evidence_check",
        "execution_rationale": "test",
        "status": "completed",
        "status_rationale": "test",
        "evidence_collected": ["GET https://example.com/latest?page -> 200"],
        "evidence_references": [
            {
                "evidence_type": "source_fact",
                "source_field": "url",
                "source_value": "https://example.com/latest?page",
                "program_id": "13291",
                "analyst_type": "test",
            }
        ],
    }


def test_from_dict_returns_evidence_reference_objects():
    er = EvidenceResult.from_dict(_sample_record())
    assert len(er.evidence_references) == 1
    ref = er.evidence_references[0]
    assert isinstance(ref, EvidenceReference)
    assert ref.evidence_type == EvidenceType.SOURCE_FACT
    assert ref.source_field == "url"
    assert ref.source_value == "https://example.com/latest?page"


def test_dict_roundtrip_preserves_reference_objects():
    original = EvidenceResult.from_dict(_sample_record())
    # to_dict() yields plain JSON-compatible dicts; from_dict() restores objects.
    roundtripped = EvidenceResult.from_dict(json.loads(json.dumps(original.to_dict())))
    assert roundtripped.evidence_references == original.evidence_references


def test_malformed_reference_is_dropped_not_raised():
    record = _sample_record()
    record["evidence_references"] = [
        {"evidence_type": "source_fact"},  # missing required fields
    ]
    er = EvidenceResult.from_dict(record)
    assert er.evidence_references == []


def test_empty_and_missing_references_are_safe():
    record = _sample_record()
    record["evidence_references"] = []
    assert EvidenceResult.from_dict(record).evidence_references == []
    del record["evidence_references"]
    assert EvidenceResult.from_dict(record).evidence_references == []


def test_candidate_generation_consumes_deserialized_references():
    """The provenance stamping path must not crash on a round-tripped record."""
    from models.program import Program

    program = Program.from_dict({
        "program_id": "13291",
        "name": "test",
        "platform": "hackerone",
        "url": "https://example.com",
        "scope": {
            "program_id": "13291",
            "in_scope": [{"value": "example.com", "asset_type": "url"}],
            "out_of_scope": [],
            "semantics_version": 2,
        },
    })
    er = EvidenceResult.from_dict(_sample_record())
    candidates = VulnerabilityIntelligence().generate_candidates(program, evidence_result=er)
    # Candidate count is not asserted; the contract is that the call succeeds
    # and every candidate carries deserialized references with attributes.
    for cand in candidates:
        for ref in (cand.evidence_references or []):
            assert isinstance(ref, EvidenceReference)
