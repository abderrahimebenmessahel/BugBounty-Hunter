"""Objective B: DiscoveredParameter provenance contract.

The functional-page experiment recorded that a DiscoveredParameter carried no
binding to the authoritative evidence result that observed it, because
parameters are serialized standalone (a ``ParameterArtifacts:`` payload inside
``evidence_collected``), detached from their enclosing
ParameterDiscoveryResult.

The audit concluded PROVENANCE UPGRADE REQUIRED for exactly one field:
``source_result_id`` -- an optional, NON-identity reference to the enclosing
evidence result.  It is deliberately excluded from generate_parameter_id so
every historical parameter identity and every replay stays byte-identical;
records without it are classified legacy, never retroactively completed.

Fields audited and deliberately NOT added (documented in
POTENTIAL_PROVENANCE_SEMANTIC_CLOSURE_REPORT.md section 3):
scope_fingerprint, snapshot_id, source_result_digest, source_url_digest,
observation_index, binding_digest, evidence_origin, derivation_rule,
derivation_rule_version.
"""
import json

import pytest

from agent.parameter_artifact import (
    DiscoveredParameter,
    ParameterDiscoverySource,
    ParameterLocation,
    ParameterDiscoveryResult,
    generate_parameter_id,
)


def _parameter(**over) -> DiscoveredParameter:
    base = dict(
        program_id="13291",
        parameter_name="page",
        location=ParameterLocation.QUERY,
        source_url="https://help.nextcloud.com/latest?page=",
        discovery_source=ParameterDiscoverySource.HTML_LINK,
        source_evidence_id="http_body",
        confidence=0.905,
        discovery_rationale='href="https://help.nextcloud.com/latest?page="',
        provenance_notes="Discovered from html_link in evidence http_body",
        source_result_id="res-p77-link-0-2b06822d95c2-http_get_evidence_check",
    )
    base.update(over)
    base["parameter_id"] = generate_parameter_id(
        base["program_id"], base["source_url"], base["parameter_name"],
        base["location"], base["source_evidence_id"])
    return DiscoveredParameter(**base)


# ------------------------------------------------------------- round trip

def test_round_trip_preserves_every_field():
    p = _parameter()
    restored = DiscoveredParameter.from_dict(json.loads(p.to_json()))
    assert restored == p


def test_byte_identical_serialization():
    p = _parameter()
    assert p.to_json() == DiscoveredParameter.from_dict(
        json.loads(p.to_json())).to_json()


def test_source_result_id_survives_round_trip():
    restored = DiscoveredParameter.from_dict(json.loads(_parameter().to_json()))
    assert restored.source_result_id == \
        "res-p77-link-0-2b06822d95c2-http_get_evidence_check"


# ------------------------------------------------ deterministic identity

def test_parameter_id_is_deterministic_and_content_derived():
    expected = generate_parameter_id(
        "13291", "https://help.nextcloud.com/latest?page=", "page",
        ParameterLocation.QUERY, "http_body")
    assert expected == "4c47471bb0e9780a867e32b704028330"
    assert len(expected) == 32
    int(expected, 16)


def test_source_result_id_does_not_alter_identity():
    """The new binding must not change historical parameter identities."""
    with_binding = _parameter()
    without_binding = _parameter(source_result_id=None)
    assert with_binding.parameter_id == without_binding.parameter_id


def test_identity_changes_with_program_url_name_or_location():
    base = _parameter()
    for over in (dict(program_id="800"),
                 dict(source_url="https://help.nextcloud.com/other"),
                 dict(parameter_name="topic"),
                 dict(location=ParameterLocation.PATH),
                 dict(source_evidence_id="openapi")):
        assert _parameter(**over).parameter_id != base.parameter_id, over


# ------------------------------------------------------ legacy / migration

def test_legacy_record_without_source_result_id_loads_and_is_incomplete():
    legacy = json.loads(_parameter(source_result_id=None).to_json())
    del legacy["source_result_id"]
    restored = DiscoveredParameter.from_dict(legacy)
    assert restored.source_result_id is None
    assert restored.provenance_complete() is False


def test_modern_record_is_provenance_complete():
    assert _parameter().provenance_complete() is True


def test_empty_string_source_result_id_normalises_to_none():
    restored = DiscoveredParameter.from_dict(
        json.loads(_parameter(source_result_id=None).to_json())
        | {"source_result_id": ""})
    assert restored.source_result_id is None
    assert restored.provenance_complete() is False


def test_no_field_is_fabricated_for_legacy_records():
    """from_dict must never invent a source_result_id."""
    payload = json.loads(_parameter(source_result_id=None).to_json())
    del payload["source_result_id"]
    restored = DiscoveredParameter.from_dict(payload)
    assert restored.source_result_id is None


# ------------------------------------------------------ cross-program / scope

def test_cross_program_isolation():
    a = _parameter()
    b = _parameter(program_id="800",
                   source_result_id="res-other-program-record")
    assert a.parameter_id != b.parameter_id
    assert a.program_id != b.program_id


def test_cross_scope_same_program_keeps_program_binding():
    """Scope/snapshot binding is NOT duplicated onto the parameter.

    The authoritative scope binding stays on the enclosing
    ParameterDiscoveryResult (authorized_scope_summary) and on the campaign
    layer; adding a scope fingerprint here would create a second provenance
    root.  The parameter stays bound to its program and its source result.
    """
    p = _parameter()
    assert not hasattr(p, "scope_fingerprint")
    assert not hasattr(p, "snapshot_id")
    assert p.program_id == "13291"


def test_wrong_source_result_is_not_silently_accepted_as_own():
    """A parameter citing another result's identity is a data error, not an
    inferred binding: the field is a reference, and consumers verify it."""
    p = _parameter(source_result_id="res-unrelated-record")
    assert p.provenance_complete() is True  # it carries a binding
    # but the binding is exactly what was given, never rewritten
    assert p.source_result_id == "res-unrelated-record"


# --------------------------------------------------------------- corruption

def test_corrupted_provenance_is_rejected_not_repaired():
    payload = json.loads(_parameter().to_json())
    payload["source_result_id"] = 12345  # wrong type
    # a non-string is normalized to None (absent), never coerced into a
    # fabricated reference
    restored = DiscoveredParameter.from_dict(payload)
    assert restored.source_result_id is None


def test_missing_required_field_raises():
    payload = json.loads(_parameter().to_json())
    del payload["parameter_id"]
    with pytest.raises(ValueError):
        DiscoveredParameter.from_dict(payload)


def test_invalid_enum_raises():
    payload = json.loads(_parameter().to_json())
    payload["location"] = "cookie"
    with pytest.raises(ValueError):
        DiscoveredParameter.from_dict(payload)


# ------------------------------------------------- duplicate observation

def test_two_identical_observations_share_identity():
    a = _parameter()
    b = _parameter()
    assert a == b
    assert a.parameter_id == b.parameter_id


def test_duplicate_observations_in_one_result_deduplicate_by_identity():
    params = [_parameter(), _parameter(), _parameter(parameter_name="topic")]
    seen = {p.parameter_id for p in params}
    assert len(seen) == 2


# ------------------------------------------- no authorization implication

def test_possessing_a_parameter_grants_no_authority():
    """A DiscoveredParameter is an observation, not a capability."""
    p = _parameter()
    for attr in ("authorization", "authorized", "capability", "request_budget",
                 "credentials", "snapshot_id", "scope_fingerprint"):
        assert not hasattr(p, attr), attr
    assert p.max_parameters_per_operation == 100  # a constraint, not a grant


def test_result_level_scope_binding_remains_authoritative():
    """The enclosing result, not the parameter, bears the scope summary."""
    result = ParameterDiscoveryResult(
        result_id="res-p77-link-0-2b06822d95c2-http_get_evidence_check",
        controlled_request_id="rq", bounded_plan_id="bp", program_id="13291",
        discovered_parameters=[_parameter()],
        authorized_scope_summary="help.nextcloud.com",
        applicable_restrictions=["no crawling"],
    )
    restored = ParameterDiscoveryResult.from_dict(json.loads(result.to_json()))
    assert restored.authorized_scope_summary == "help.nextcloud.com"
    assert restored.discovered_parameters[0].source_result_id == result.result_id
