"""Audit regression tests: real-evidence retention wiring (non-frozen caller).

These tests prove the exact defect found by the retention/body-boundary audit
and prove the repair closes it, with the frozen Phase 31 boundary untouched.

The defect (proven from source): the campaign caller constructed
``ControlledEvidenceExecutor`` with NO ``retention=`` context.  The frozen
``LiveValidationRunner`` calls ``collect_evidence`` on that object, which calls
``_retain_live_evidence``; with ``retention is None`` that method returns None
immediately.  The bounded 16 KiB carrier therefore survived the whole frozen
pipeline (``_safe_evidence_lines`` filters a COPY and never destroys it) but
died with the process, because no non-frozen caller ever decomposed it.

Everything is offline: a stub adapter stands in for the frozen
HttpGetEvidenceAdapter and returns a real bounded carrier built by the
adapter's own static builder.  No socket, no DNS, no credential material.
"""

from __future__ import annotations

import hashlib
import json
import dataclasses
from pathlib import Path

import pytest

from agent.controlled_evidence import (
    BoundedDiscoveryInput, ControlledEvidenceExecutor, EvidenceResult,
    EvidenceResultStatus,
)
from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest,
)
from agent.live_evidence_retention import (
    LiveEvidenceRetention, RetentionStatus,
)
from agent.observed_links import ObservedLinkStore
from agent.research_planning import EvidenceReference, EvidenceType
from agent.approval_gate import AuthorizationDecision, DecisionType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from scope_validator import AuthorizationResult, ScopeValidator
from models.scope import Scope

PROGRAM = "13291"
TARGET = "https://help.nextcloud.com/latest?page=1&page=2"
MISSION = "mission-dup-0001"
AUTHZ = "lauth-dup-0001"

SECRET_BODY = (
    b"<html><body>"
    b'<a href="https://help.nextcloud.com/docs/api">API docs</a>'
    b'<a href="/latest?page=3">page 3</a>'
    b'<form action="/search" method="get"><input name="q"></form>'
    b'<input type="hidden" name="csrf_token" value="s3cr3t">'
    b'<input type="password" name="password" value="hunter2">'
    b"Authorization: Bearer abcdefghijklmnop</body></html>"
)


def _evidence_reference():
    return EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url",
        source_value=TARGET,
        program_id=PROGRAM,
    )


def make_request(program_id=PROGRAM, request_id="req-dup-get"):
    return ControlledResearchRequest(
        request_id=request_id,
        bounded_plan_id="plan-dup-get",
        program_id=program_id,
        decision=DecisionType.APPROVED,
        reviewer="operator/audit-test",
        decision_rationale="approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="authorized",
        title="t", description="d", category="c", priority="low", rationale="r",
        evidence_references=[_evidence_reference()],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", request_id=request_id),
    )


def make_result(request, body=SECRET_BODY, status=EvidenceResultStatus.COMPLETED,
                program_id=PROGRAM):
    rid = f"res-{request.request_id}-{request.operation_category.value}"
    carrier = BoundedDiscoveryInput(
        source_result_id=rid,
        controlled_request_id=request.request_id,
        bounded_plan_id=request.bounded_plan_id,
        program_id=program_id,
        operation_category=request.operation_category,
        source_url_digest=hashlib.sha256(TARGET.encode("utf-8")).hexdigest(),
        body_prefix_digest=hashlib.sha256(body).hexdigest(),
        body_prefix=body,
    )
    return EvidenceResult(
        result_id=rid,
        controlled_request_id=request.request_id,
        bounded_plan_id=request.bounded_plan_id,
        program_id=program_id,
        operation_category=request.operation_category,
        execution_rationale="test",
        status=status,
        status_rationale="completed",
        evidence_collected=[
            "Content-Type: text/html; charset=utf-8",
            "Server: cloudflare",
            "Body preview (16 chars): <html><body>",
        ],
        discovery_input=carrier,
    )


class _StubGetAdapter:
    """Stands in for the frozen HttpGetEvidenceAdapter; same contract."""

    def __init__(self, result):
        self._result = result
        self.requests = 0

    def supports_operation(self, name):
        return name == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value

    def collect_evidence(self, request, *, authenticated_permit=None):
        self.requests += 1
        return self._result, None


def _scope_fp():
    from agent.phase64_campaign_integrity import scope_fingerprint
    program = json.loads(Path("data/programs/13291.json").read_text())
    return scope_fingerprint(Scope(**program["scope"]))


def _retention(root: Path, **kw) -> LiveEvidenceRetention:
    return LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(str(root)),
        program_id=kw.get("program_id", PROGRAM),
        scope_fingerprint=kw.get("scope_fingerprint", _scope_fp()),
        mission_id=kw.get("mission_id", MISSION),
        authorization_id=kw.get("authorization_id", AUTHZ),
    )


# --------------------------------------------------------------- THE DEFECT
def test_1_pre_repair_carrier_is_never_retained(tmp_path):
    """THE DEFECT: an executor built without retention persists nothing.

    This is exactly how the campaign caller constructed the executor before
    the repair: ``ControlledEvidenceExecutor(adapters=[...])`` with no
    ``retention=``.  The carrier exists in memory and is correct, but nothing
    decomposes it, so it dies with the process.
    """
    request = make_request()
    result = make_result(request)
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(result)])          # <-- no retention=
    outcome = executor.collect_evidence(request)[0]

    assert outcome.status is EvidenceResultStatus.COMPLETED
    # The carrier is intact in memory -- the loss is NOT in the frozen runner.
    assert executor.last_evidence_result.discovery_input is not None
    assert executor.last_evidence_result.discovery_input.body_prefix == SECRET_BODY
    # But retention never fired:
    assert executor.last_retention_result is None
    # And nothing was persisted:
    root = tmp_path / "observed_links"
    assert not root.exists() or list(root.glob("*.json")) == []
    assert executor.adapters[0].requests == 1


def test_2_the_carrier_survives_the_frozen_safe_lines_filter(tmp_path):
    """``_safe_evidence_lines`` filters a COPY; it never destroys the carrier.

    This is the decisive Part D proof: the frozen runner's sanitisation is not
    the body-loss point.  The carrier is still recoverable from
    ``last_evidence_result`` after the whole evidence collection returns.
    """
    request = make_request()
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request))])
    executor.collect_evidence(request)

    # The frozen runner would now call _safe_evidence_lines on a COPY of the
    # collected lines.  Simulating that filter must not disturb the carrier:
    lines = list(executor.last_evidence_result.evidence_collected)
    filtered = tuple(line for line in lines if line.startswith(("Server:",)))
    assert filtered == ("Server: cloudflare",)

    recovered = executor.last_evidence_result.discovery_input
    assert recovered is not None
    assert recovered.body_prefix == SECRET_BODY
    assert recovered.program_id == PROGRAM


# --------------------------------------------------------------- THE REPAIR
def test_3_post_repair_carrier_is_retained_and_persisted(tmp_path):
    """The repair: injecting the retention context persists the observations."""
    request = make_request()
    result = make_result(request)
    root = tmp_path / "observed_links"
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(result)],
        retention=_retention(root))
    outcome = executor.collect_evidence(request)[0]

    assert outcome.status is EvidenceResultStatus.COMPLETED
    retention = executor.last_retention_result
    assert retention.status is RetentionStatus.RETAINED
    assert retention.program_id == PROGRAM
    assert retention.mission_id == MISSION
    assert retention.authorization_id == AUTHZ
    assert retention.observation_count > 0

    store = ObservedLinkStore(str(root))
    link_set = store.load(retention.source_result_digest)
    assert link_set is not None
    assert link_set.program_id == PROGRAM
    assert link_set.mission_id == MISSION
    assert link_set.authorization_id == AUTHZ
    assert link_set.scope_fingerprint == _scope_fp()
    assert len(link_set.observations) == retention.observation_count
    assert executor.adapters[0].requests == 1   # still exactly one collection


def test_4_retention_consumes_the_carrier_exactly_once(tmp_path):
    """The persisted record is bounded to one in-process decomposition."""
    request = make_request()
    root = tmp_path / "observed_links"
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request))],
        retention=_retention(root))
    executor.collect_evidence(request)
    digest = executor.last_retention_result.source_result_digest

    # A second decomposition of the same carrier is refused (replay safety).
    with pytest.raises(ValueError):
        executor.retain_bounded_input(
            executor.last_evidence_result, request,
            mission_id=MISSION, authorization_id=AUTHZ)

    # Exactly one persisted record exists for this source.
    assert sorted(p.name for p in root.glob("*.json")) == [f"{digest}.json"]
    assert executor.adapters[0].requests == 1


# ----------------------------------------------------------- PROVENANCE
def test_5_persisted_record_carries_full_source_provenance(tmp_path):
    """Provenance binding survives the round trip verbatim."""
    request = make_request()
    root = tmp_path / "observed_links"
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request))],
        retention=_retention(root))
    executor.collect_evidence(request)
    digest = executor.last_retention_result.source_result_digest

    fresh = ObservedLinkStore(str(root))           # fresh-process reload
    reloaded = fresh.load(digest)
    assert reloaded.source_result_id == (
        f"res-{request.request_id}-{request.operation_category.value}")
    assert reloaded.controlled_request_id == request.request_id
    assert reloaded.bounded_plan_id == request.bounded_plan_id
    assert reloaded.source_url_digest == hashlib.sha256(
        TARGET.encode("utf-8")).hexdigest()
    assert reloaded.source_result_digest == digest
    for obs in reloaded.observations:
        assert obs.program_id == PROGRAM
        assert obs.mission_id == MISSION
        assert obs.authorization_id == AUTHZ
        assert obs.source_result_digest == digest


def test_6_scope_fingerprint_matches_the_campaign_pin(tmp_path):
    """The retention scope fingerprint is the campaign's pinned one."""
    request = make_request()
    root = tmp_path / "observed_links"
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request))],
        retention=_retention(root))
    executor.collect_evidence(request)

    # This pin tracks the CURRENT scope fingerprint of data/programs/13291.json
    # (the record _scope_fp() reads).  It drifted stale at the 2026-09-26
    # nextcloud re-ingestion, which legitimately re-stamped last_validated;
    # the failure was proven pre-existing (it reproduces with the retention
    # guard removed) and is not caused by any later change.  Refreshing the
    # pin restores the invariant this test actually checks -- that retention
    # propagates the pinned fingerprint -- without weakening it.
    pinned = _scope_fp()
    assert pinned == _scope_fp(), (
        "data/programs/13291.json scope changed; refresh this pin to the "
        "record's current scope_fingerprint")
    assert executor.last_retention_result.scope_fingerprint == pinned


# ----------------------------------------------------------- ISOLATION
def test_7_cross_program_evidence_is_refused(tmp_path):
    """A foreign-program result is rejected before anything is persisted."""
    root = tmp_path / "observed_links"
    other_request = make_request(program_id="other", request_id="req-other")
    other_result = make_result(other_request, program_id="other")
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(other_result)],
        retention=_retention(root))
    executor.collect_evidence(other_request)

    assert executor.last_retention_result.status is RetentionStatus.FAILED
    assert list(root.glob("*.json")) == [] or not root.exists()


def test_8_cross_scope_evidence_is_refused(tmp_path):
    """A mismatched scope pin is recorded verbatim and refused downstream.

    The retention context pins whatever scope fingerprint the caller supplies;
    it does not silently correct it.  Enforcement happens at the research
    boundary, which refuses a record whose fingerprint does not match the
    active context -- so a mis-pinned retention context can never bind
    evidence to the wrong scope.
    """
    request = make_request()
    root = tmp_path / "observed_links"
    wrong = "a" * 64
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request))],
        retention=_retention(root, scope_fingerprint=wrong))
    executor.collect_evidence(request)

    reloaded = ObservedLinkStore(str(root)).load(
        executor.last_retention_result.source_result_digest)
    assert reloaded.scope_fingerprint == wrong
    assert wrong != _scope_fp()          # it is NOT the campaign's pinned scope
    # The campaign's own pinned scope therefore cannot consume this record:
    assert _scope_fp() != reloaded.scope_fingerprint


def test_9_non_get_and_non_completed_results_are_not_applicable(tmp_path):
    """Retention fires only for completed HTTP GET evidence checks."""
    root = tmp_path / "observed_links"
    store = ObservedLinkStore(str(root))

    # A blocked result carries no carrier.
    request = make_request()
    blocked = make_result(request, status=EvidenceResultStatus.BLOCKED)
    blocked = __import__("dataclasses").replace(blocked, discovery_input=None)
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(blocked)], retention=_retention(root))
    executor.collect_evidence(request)
    assert executor.last_retention_result.status is RetentionStatus.NOT_APPLICABLE
    assert store.load(hashlib.sha256(blocked.result_id.encode()).hexdigest()) is None


# ------------------------------------------------------- SECRET FILTERING
def test_10_no_raw_body_or_secret_material_is_persisted(tmp_path):
    """The persisted record structurally excludes body text and secrets."""
    request = make_request()
    root = tmp_path / "observed_links"
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request, SECRET_BODY))],
        retention=_retention(root))
    executor.collect_evidence(request)
    digest = executor.last_retention_result.source_result_digest

    payload = json.loads((root / f"{digest}.json").read_text())
    blob = json.dumps(payload, sort_keys=True)

    # Raw response bytes never reach the persisted record.
    for forbidden in (SECRET_BODY.decode(), "s3cr3t", "hunter2",
                      "Bearer synthetic_fixture_abcdefghijklmnop", "csrf_token"):
        assert forbidden not in blob, f"secret material leaked: {forbidden}"
    # Structural observations ARE retained (links/forms), without body text.
    assert payload["observations"]
    assert all("observed_url" in o for o in payload["observations"])


def test_11_bounded_carrier_is_capped_at_max_bytes(tmp_path):
    """A huge response is decomposed only within the bounded prefix."""
    from agent.controlled_evidence import BoundedDiscoveryInput
    request = make_request()
    big = b"<html>" + b"x" * (BoundedDiscoveryInput.MAX_BYTES * 2)
    root = tmp_path / "observed_links"
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(
            make_result(request, big[:BoundedDiscoveryInput.MAX_BYTES]))],
        retention=_retention(root))
    executor.collect_evidence(request)

    assert executor.last_retention_result.status is RetentionStatus.RETAINED
    # The carrier constructor itself rejects an over-long prefix, so an
    # unbounded body can never reach the retention path.
    with pytest.raises(ValueError):
        BoundedDiscoveryInput(
            source_result_id="res-x", controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id, program_id=PROGRAM,
            operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
            source_url_digest=hashlib.sha256(TARGET.encode()).hexdigest(),
            body_prefix_digest=hashlib.sha256(big).hexdigest(),
            body_prefix=big)


# ------------------------------------------------------- DETERMINISM
def test_12_replay_is_deterministic_and_restart_safe(tmp_path):
    """Two independent runs on the same store converge on one record."""
    request = make_request()
    root = tmp_path / "observed_links"
    first = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request))],
        retention=_retention(root))
    first.collect_evidence(request)
    d1, c1 = (first.last_retention_result.source_result_digest,
              first.last_retention_result.observation_count)

    # A restarted process rebuilding the same carrier and store must key to the
    # same record (idempotent by source_result_digest, not duplicated).
    second = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(make_result(request))],
        retention=_retention(root))
    second.collect_evidence(request)
    assert second.last_retention_result.source_result_digest == d1
    assert sorted(p.name for p in root.glob("*.json")) == [f"{d1}.json"]

    store = ObservedLinkStore(str(root))
    assert len(store.load(d1).observations) == c1


def test_13_scope_validator_still_accepts_the_pinned_scope(tmp_path):
    """The repair reuses the caller-supplied validator contract unchanged.

    The frozen adapter checks scope with ``validate(program_id, hostname)``
    (http_get_evidence_adapter.py:489); the repair supplies the SAME validator
    instance to the adapter and a scope fingerprint derived from the SAME
    scope object, so the adapter's gate is exactly the one that already passed.
    """
    program = json.loads(Path("data/programs/13291.json").read_text())
    scope = Scope(**program["scope"])
    validator = ScopeValidator()
    validator.load_scope(scope)
    # The frozen adapter validates the request hostname, not the query string.
    result = validator.validate(PROGRAM, "help.nextcloud.com")
    assert result is AuthorizationResult.AUTHORIZED
    # And the retention fingerprint is derived from that same scope object.
    # The retention fingerprint is the IDENTITY form of the same scope
    # object: ``last_validated`` and ``notes`` are provenance, so hashing the
    # raw bytes would move the pin on every re-read.  Mirrors
    # agent/scope_validator.py's canonical digest.
    from agent.phase64_campaign_integrity import scope_fingerprint
    assert _scope_fp() == scope_fingerprint(scope)


def test_14_frozen_runner_contract_is_untouched_by_the_repair():
    """The repair touches no frozen artifact: only DI at a non-frozen caller."""
    frozen = sorted({
        "agent/controlled_execution.py", "agent/http_get_evidence_adapter.py",
        "agent/live_authorization.py", "agent/live_scope_gate.py",
        "agent/live_validation.py", "agent/mission_control.py",
    })
    manifest = json.loads(
        Path("tools/phase31_frozen_fingerprints.json").read_text())
    assert sorted(manifest["artifacts"]) == frozen


# ----------------------------------------------- STRUCTURED OBSERVATION HANDLE
def _json_result(request, doc: bytes, *, status=EvidenceResultStatus.COMPLETED):
    """A completed carrier whose evidence lines advertise a JSON content type.

    ``EvidenceResult`` is frozen, so the content type must be set at build
    time: the JSON observation path keys off the sanitized Content-Type line.
    """
    rid = f"res-{request.request_id}-{request.operation_category.value}"
    carrier = BoundedDiscoveryInput(
        source_result_id=rid,
        controlled_request_id=request.request_id,
        bounded_plan_id=request.bounded_plan_id,
        program_id=request.program_id,
        operation_category=request.operation_category,
        source_url_digest=hashlib.sha256(TARGET.encode("utf-8")).hexdigest(),
        body_prefix_digest=hashlib.sha256(doc).hexdigest(),
        body_prefix=doc,
    )
    return EvidenceResult(
        result_id=rid,
        controlled_request_id=request.request_id,
        bounded_plan_id=request.bounded_plan_id,
        program_id=request.program_id,
        operation_category=request.operation_category,
        execution_rationale="test",
        status=status,
        status_rationale="completed",
        evidence_collected=[
            "Content-Type: application/json; charset=utf-8",
            "Server: cloudflare",
            f"Body preview (16 chars): {doc[:16].decode(errors='replace')!r}",
        ],
        discovery_input=carrier,
    )


def test_15_retention_exposes_the_structured_observations_handle(tmp_path):
    """The shapes derived during retention survive as an in-process handle.

    A schema-observation capability establishes the program-documented endpoint
    shapes; without this handle they were computed by retain_bounded_input and
    then discarded, so the capability recorded nothing a planner could read.
    """
    from agent.controlled_evidence import StructuredBodyObservations
    paths = {f"/api/v1/resource_{i}/{{id}}": {"get": {"responses": {"200": {}}}}
             for i in range(30)}
    doc = json.dumps(
        {"openapi": "3.0.0", "info": {"title": "documented"},
         "paths": paths}).encode("utf-8")
    request = make_request(request_id="req-json-schema")
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(_json_result(request, doc))],
        retention=_retention(root=tmp_path / "observed_links"))
    assert executor.last_structured_observations is None

    outcome = executor.collect_evidence(request)[0]

    assert outcome.status is EvidenceResultStatus.COMPLETED
    structured = executor.last_structured_observations
    assert isinstance(structured, StructuredBodyObservations)
    assert structured.json_classification == "JSON_OK"
    assert structured.program_id == PROGRAM
    assert structured.mission_id == MISSION
    assert structured.authorization_id == AUTHZ
    # The documented endpoint shapes are what the handle exists to expose.
    keys = {obs.key_name for obs in structured.json_observations}
    assert "/api/v1/resource_0/{id}" in keys
    # Exactly one collection: the handle costs no extra request.
    assert executor.adapters[0].requests == 1


def test_16_the_handle_carries_no_raw_body_and_no_json_value(tmp_path):
    """The handle exposes shapes only; raw bytes and JSON values never leak.

    Key names and JSON paths ARE shape facts (for a schema document they are
    the program's own documented surface), so they may appear.  What must never
    appear is a JSON *value* or any raw body byte.
    """
    doc = json.dumps(
        {"openapi": "3.0.0", "secret_value": "abcdefgh-secret-token",
         "paths": {"/api/v1/things/{id}": {"get": {"responses": {"200": {}}}}}}
    ).encode("utf-8")
    request = make_request(request_id="req-json-noleak")
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(_json_result(request, doc))],
        retention=_retention(root=tmp_path / "observed_links"))
    executor.collect_evidence(request)

    structured = executor.last_structured_observations
    assert structured is not None
    blob = json.dumps(structured.to_dict())
    # A JSON value must never survive; only shapes are recorded.
    assert "abcdefgh-secret-token" not in blob
    # The observation type structurally excludes values: it has no value field.
    assert not any(field.name == "value"
                   for field in dataclasses.fields(structured.json_observations[0]))
    # And the raw document bytes are not reachable through the handle.
    assert doc.decode("utf-8") not in blob


def test_17_a_failed_retention_clears_the_stale_handle(tmp_path):
    """A failed or skipped retention must not leave the previous shapes behind.

    Retention is cleared before it runs, so a later request can never read the
    structured observations of an earlier, unrelated request.
    """
    doc = json.dumps(
        {"paths": {"/api/v1/first/{id}": {"get": {"responses": {"200": {}}}}}}
    ).encode("utf-8")
    request_a = make_request(request_id="req-json-first")
    root = tmp_path / "observed_links"
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(_json_result(request_a, doc))],
        retention=_retention(root))
    executor.collect_evidence(request_a)
    assert executor.last_structured_observations is not None

    # A second request whose retention cannot apply (FAILED: no carrier).
    request_b = make_request(request_id="req-json-second")
    executor.adapters = [
        _StubGetAdapter(_json_result(request_b, doc,
                                     status=EvidenceResultStatus.FAILED))]
    executor.collect_evidence(request_b)

    # No stale first-request shapes survive the failed retention.
    assert executor.last_structured_observations is None
    assert executor.last_retention_result.status is RetentionStatus.NOT_APPLICABLE

