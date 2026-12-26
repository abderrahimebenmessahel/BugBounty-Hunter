"""Acquisition contract tests.

These prove the properties every adapter relies on: a read needs an approval,
a write class is denied unless its exact fingerprint was approved, provenance is
mandatory and value-free, locale/identifier variants collapse to one operation,
and a completed discovery is not repeated after a restart.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.acquisition_contracts import (  # noqa: E402
    AcquisitionBundle, AcquisitionCandidate, AcquisitionError, ApprovalScope,
    BlockerCode, DiscoveryCheckpoint, ExecutionClass, WRITE_EXECUTION_CLASSES,
    approval_with_action, completion_key, evidence_provenance,
    execution_contract, normalize_route_key, normalize_route_template,
    read_only_approval, require_permitted, sanitize_target,
    semantic_publication)
from agent.application_surface import _canonical_endpoint  # noqa: E402


def _provenance(**overrides):
    values = dict(
        source_evidence="src:1",
        extraction_method="openapi_operation",
        confidence=0.9,
        eligibility_reason="the document declares this operation",
        source_kind="documented_source",
        source_url="https://app.test/api/items?q=SECRET-VALUE",
        request_id="req-1",
        authorization_id="lauth-1",
        capability_id="controlled_openapi_schema_observation",
        principal_context="document-only",
        transport="document",
        retention_kind="documented_specification",
    )
    values.update(overrides)
    return evidence_provenance(**values)


def _candidate(*, route="/api/items", method="GET", kind="endpoint",
               name="", location="", approval=None,
               execution_class=ExecutionClass.READ_ONLY_QUERY,
               validated=True, asset="app.test", **provenance_overrides):
    provenance = _provenance(**provenance_overrides)
    return AcquisitionCandidate(
        kind=kind, program_id="prog", asset=asset, method=method,
        route_template=normalize_route_template(route),
        provenance=provenance,
        execution=execution_contract(
            execution_class, method=method,
            target="https://app.test" + route, approval=approval),
        name=name, location=location, validated=validated)


# -- execution contracts ----------------------------------------------------


def test_a_read_is_not_permitted_without_an_approval() -> None:
    contract = execution_contract(
        ExecutionClass.READ_ONLY_QUERY, method="GET",
        target="https://app.test/api")
    assert contract.permitted is False
    assert contract.to_dict()["blocker"]["code"] == \
        BlockerCode.READ_ONLY_APPROVAL_MISSING
    with pytest.raises(Exception):
        require_permitted(contract)


def test_a_read_is_permitted_under_a_read_only_approval() -> None:
    contract = execution_contract(
        ExecutionClass.READ_ONLY_QUERY, method="GET",
        target="https://app.test/api", approval=read_only_approval("lauth-1"))
    assert contract.permitted is True
    require_permitted(contract)


@pytest.mark.parametrize("execution_class,code", [
    (ExecutionClass.TEST_DATA_SUBMISSION,
     BlockerCode.TEST_DATA_SUBMISSION_BLOCKED),
    (ExecutionClass.STATE_CHANGING, BlockerCode.STATE_CHANGING_BLOCKED),
    (ExecutionClass.MUTATION, BlockerCode.MUTATION_BLOCKED),
    (ExecutionClass.SUBSCRIPTION, BlockerCode.SUBSCRIPTION_BLOCKED),
])
def test_every_write_class_is_denied_by_default(execution_class, code) -> None:
    fingerprint = "wfap-" + "a" * 24
    contract = execution_contract(
        execution_class, method="POST", target="https://app.test/api",
        approval=read_only_approval("lauth-1"),
        action_fingerprint=fingerprint)
    assert contract.permitted is False
    assert contract.to_dict()["write_class"] is True
    assert contract.to_dict()["blocker"]["code"] == code
    # The exact action, and only the exact action, flips it.
    permitted = execution_contract(
        execution_class, method="POST", target="https://app.test/api",
        approval=approval_with_action("lauth-2", fingerprint),
        action_fingerprint=fingerprint)
    assert permitted.permitted is True


def test_a_write_approval_cannot_be_a_wildcard() -> None:
    with pytest.raises(AcquisitionError):
        ApprovalScope(approval_id="lauth", write_action_fingerprints=frozenset(
            {"*"}))
    with pytest.raises(AcquisitionError):
        ApprovalScope(approval_id="lauth", write_action_fingerprints=frozenset(
            {"short"}))
    assert execution_contract(
        ExecutionClass.MUTATION, method="POST", target="https://app.test/gql",
        approval=approval_with_action("lauth", "gqop-123456789"),
        action_fingerprint="gqop-999999999").permitted is False


def test_a_target_never_carries_a_query_value_or_userinfo() -> None:
    target = sanitize_target(
        "https://user:pass@app.test/api/items?q=SECRET&token=abc&page=2")
    assert "SECRET" not in target
    assert "user:pass" not in target
    assert "page" in target and "q" in target
    contract = execution_contract(
        ExecutionClass.READ_ONLY_QUERY, method="GET",
        target="https://app.test/api?q=SECRET", approval=read_only_approval("a"))
    assert "SECRET" not in json.dumps(contract.to_dict())


# -- provenance -------------------------------------------------------------


def test_provenance_requires_evidence_method_and_reason() -> None:
    with pytest.raises(AcquisitionError):
        evidence_provenance(
            source_evidence="", extraction_method="x", confidence=0.5,
            eligibility_reason="r", source_kind="k", source_url="")
    with pytest.raises(AcquisitionError):
        evidence_provenance(
            source_evidence="s", extraction_method="", confidence=0.5,
            eligibility_reason="r", source_kind="k", source_url="")
    with pytest.raises(AcquisitionError):
        evidence_provenance(
            source_evidence="s", extraction_method="m", confidence=1.5,
            eligibility_reason="r", source_kind="k", source_url="")


def test_provenance_publishes_the_contract_shape() -> None:
    record = _provenance()
    assert record["schema_version"] == "bbh-evidence-prov-v1"
    assert record["evidence_id"].startswith("prov-")
    assert record["source_reference"].startswith("surface:")
    assert record["redaction"] == "suppressed"
    assert record["in_scope"] is True
    # The serialized form carries no query value.
    assert "SECRET-VALUE" not in json.dumps(record)


def test_semantic_publication_is_truthful_about_authorization() -> None:
    without = semantic_publication(
        "application_surface", provenance=_provenance(authorization_id=""),
        established=True)
    assert without["status"] == "evidence_required"
    with_auth = semantic_publication(
        "application_surface", provenance=_provenance(), established=True)
    assert with_auth["status"] == "claimable"
    assert with_auth["derivation_rule"] == \
        "application_surface_from_authorized_response"


# -- route normalisation ----------------------------------------------------


def test_locale_and_identifier_variants_collapse_to_one_candidate() -> None:
    approval = read_only_approval("lauth-1")
    bundle = AcquisitionBundle.from_candidates(
        program_id="prog", asset="app.test", source_kind="test",
        source_reference="https://app.test/",
        candidates=[
            _candidate(route="https://app.test/en/api/items?query=alpha",
                       approval=approval),
            _candidate(route="https://app.test/de/api/items?query=alpha",
                       approval=approval),
            _candidate(route="https://app.test/api/items?query=alpha",
                       approval=approval),
            _candidate(route="https://app.test/api/items/42", approval=approval),
            _candidate(route="https://app.test/api/items/9876",
                       approval=approval),
            _candidate(route="https://app.test/api/items/",
                       approval=approval),
        ])
    keys = sorted(c.dedupe_key for c in bundle.candidates)
    assert len(keys) == 3, keys
    locale_group = [c for c in bundle.candidates
                    if c.route_template == "/{locale}/api/items?query"]
    assert len(locale_group) == 1
    assert locale_group[0].also_observed == 3
    assert any(c.route_template == "/api/items/{id}" for c in bundle.candidates)
    assert normalize_route_key("/EN/api/items") == "/api/items"
    assert normalize_route_key("/api//items/") == "/api/items"


def test_openapi_templates_and_numeric_ids_share_one_key() -> None:
    assert normalize_route_key("/items/{itemId}") == \
        normalize_route_key("/items/12345")
    assert normalize_route_template("/items/{itemId}") == "/items/{id}"


# -- bundle views -----------------------------------------------------------


def test_planner_candidates_exclude_refused_out_of_scope_and_resources() -> None:
    approval = read_only_approval("lauth-1")
    readable = _candidate(approval=approval)
    blocked_write = _candidate(
        route="/api/save", method="POST", approval=approval,
        execution_class=ExecutionClass.MUTATION)
    out_of_scope = _candidate(
        route="/api/other", approval=approval, in_scope=False)
    unvalidated = _candidate(route="/api/x", approval=approval, validated=False)
    resource = _candidate(kind="resource", route="/api", approval=approval,
                          name="Item")
    bundle = AcquisitionBundle.from_candidates(
        program_id="prog", asset="app.test", source_kind="test",
        source_reference="https://app.test/",
        candidates=[readable, blocked_write, out_of_scope, unvalidated,
                    resource])
    planner = bundle.planner_candidates()
    assert [c.route_template for c in planner] == ["/api/items"]
    refused = {c.route_template for c in bundle.refused_candidates()}
    assert "/api/save" in refused
    assert "/api" in refused  # a resource reference is structure, not a request


def test_a_bundle_cannot_merge_two_programs() -> None:
    left = AcquisitionBundle.from_candidates(
        program_id="p1", asset="app.test", source_kind="t", source_reference="")
    right = AcquisitionBundle.from_candidates(
        program_id="p2", asset="app.test", source_kind="t", source_reference="")
    with pytest.raises(AcquisitionError):
        AcquisitionBundle.merge(left, right)


def test_the_surface_record_is_accepted_by_the_existing_reader() -> None:
    approval = read_only_approval("lauth-1")
    bundle = AcquisitionBundle.from_candidates(
        program_id="prog", asset="app.test", source_kind="openapi_document",
        source_reference="https://app.test/openapi.json",
        candidates=[
            _candidate(route="/api/items", approval=approval, name="listItems"),
            _candidate(route="/api/items", kind="parameter", name="page",
                       location="query", approval=approval,
                       execution_class=ExecutionClass.OBSERVATION_ONLY),
        ])
    record = bundle.to_surface_record()
    assert record["schema_version"] == "bbh-application-surface-v1"
    assert record["endpoints"], record
    for endpoint in record["endpoints"]:
        assert _canonical_endpoint(endpoint["endpoint"], asset="app.test"), \
            endpoint
        assert "SECRET" not in endpoint["endpoint"]
    assert record["parameters"][0]["name"] == "page"


# -- restart checkpoint -----------------------------------------------------


def test_a_completed_discovery_is_not_repeated(tmp_path: Path) -> None:
    checkpoint = DiscoveryCheckpoint(tmp_path, program_id="prog",
                                     asset="app.test")
    key = completion_key("browser_workflow", program_id="prog",
                         asset="app.test", scope="seed|script|20")
    assert checkpoint.completed(key) is None
    checkpoint.mark(key, result_digest="digest-1", requests_made=4)
    record = checkpoint.completed(key)
    assert record is not None
    assert record["requests_made"] == 4
    result = checkpoint.already_completed_result(record)
    assert result["executed"] is False
    assert result["stop_reason"] == "already_completed"
    assert result["requests_made"] == 0


def test_a_foreign_checkpoint_is_never_treated_as_completion(
        tmp_path: Path) -> None:
    checkpoint = DiscoveryCheckpoint(tmp_path, program_id="prog",
                                     asset="app.test")
    key = completion_key("browser_workflow", program_id="prog",
                         asset="app.test", scope="s")
    checkpoint.mark(key, result_digest="d", requests_made=1)
    path = checkpoint.directory / (key[:32] + ".json")
    record = json.loads(path.read_text(encoding="utf-8"))
    record["program_id"] = "someone-else"
    path.write_text(json.dumps(record), encoding="utf-8")
    assert checkpoint.completed(key) is None


def test_a_checkpoint_requires_a_program_and_asset(tmp_path: Path) -> None:
    with pytest.raises(AcquisitionError):
        DiscoveryCheckpoint(tmp_path, program_id="", asset="app.test")
    with pytest.raises(AcquisitionError):
        DiscoveryCheckpoint(tmp_path, program_id="p", asset="")
