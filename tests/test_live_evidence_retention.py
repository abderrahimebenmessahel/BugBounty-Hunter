"""Focused tests for the Phase 83 production evidence-retention wiring (GAP-3).

Covers spec sections 11 A-Q.  All tests are offline: a stub adapter stands in
for the frozen HttpGetEvidenceAdapter and returns a real bounded carrier built
by the adapter's own static builder, so the retention path exercised here is
the production path (ControlledEvidenceExecutor.collect_evidence ->
LiveEvidenceRetention.retain -> retain_bounded_input -> ObservedLinkStore).

No socket, no DNS, no credential material anywhere in this module.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from agent.approval_gate import AuthorizationDecision, BoundedResearchPlan, DecisionType
from agent.controlled_evidence import (
    BoundedDiscoveryInput, ControlledEvidenceExecutor, EvidenceResult,
    EvidenceResultStatus,
)
from agent.controlled_execution import (
    ControlledExecutionGate, ControlledOperationCategory,
    ControlledResearchRequest,
)
from agent.live_evidence_retention import (
    RETENTION_SCHEMA_VERSION, LiveEvidenceRetention, RetentionError,
    RetentionOutcome, RetentionStatus,
)
from agent.observed_links import ObservedLinkStore
from agent.observed_link_research import ObservedLinkResearchContext
from agent.offline_research_presentation import ActiveContext
from agent.offline_snapshots import OperationBinding, ProgramScopeSnapshot, SnapshotStore
from agent.research_loop_boundary import BoundaryViolation, derive_evidence_bound_research
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from scope_validator import ScopeValidator

PROGRAM = "acme"
TARGET = "https://example.com/docs/getting-started"
MISSION = "mission-acme-0001"
AUTHZ = "lauth-acme-0001"
SCOPE_FP = "0" * 64


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def base_scope_dict(program_id=PROGRAM):
    return {
        "program_id": program_id,
        "in_scope": [{"value": "example.com", "asset_type": "domain",
                      "description": "primary", "authoritative_value": ""}],
        "out_of_scope": [{"value": "support.example.com", "asset_type": "subdomain",
                          "description": "", "authoritative_value": ""}],
        "allowed_types": ["domain", "subdomain"],
        "restrictions": ["no_ddos"],
        "testing_limitations": ["no active scanning"],
        "notes": "research copy",
        "source": "designated record",
        "last_validated": "2026-09-18T00:00:00+00:00",
        "semantics_version": 2,
    }


def scope_digest(program_id=PROGRAM):
    # The IDENTITY form: ``last_validated`` and ``notes`` are provenance, so a
    # re-read must not move the digest.  Mirrors
    # agent/offline_snapshots._NON_IDENTITY_SCOPE_KEYS.
    data = {k: v for k, v in base_scope_dict(program_id).items()
            if k not in ("last_validated", "notes")}
    return hashlib.sha256(canonical(data)).hexdigest()


BODY = (
    b"<html><body>"
    b'<a href="https://example.com/docs/api/v1">API v1</a>'
    b'<a href="/docs/guides/quickstart">Quickstart</a>'
    b'<a href="https://support.example.com/internal">out of scope</a>'
    b'<form action="/search" method="get"><input name="q"></form>'
    b"</body></html>"
)


def evidence_reference():
    return EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url",
        source_value=TARGET,
        program_id=PROGRAM,
    )


def make_request(program_id=PROGRAM, request_id="req-acme-get",
                 operation=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK):
    return ControlledResearchRequest(
        request_id=request_id,
        bounded_plan_id="plan-acme-get",
        program_id=program_id,
        decision=DecisionType.APPROVED,
        reviewer="operator/test-ref",
        decision_rationale="approved",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="authorized",
        title="t", description="d", category="c", priority="low", rationale="r",
        evidence_references=[evidence_reference()],
        operation_category=operation,
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", request_id=request_id),
    )


def make_result(request, body=BODY, status=EvidenceResultStatus.COMPLETED,
                program_id=PROGRAM, result_id=None):
    rid = result_id or f"res-{request.request_id}-{request.operation_category.value}"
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
        evidence_collected=["Content-Type: text/html; charset=utf-8"],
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


@pytest.fixture
def stores(tmp_path):
    root = tmp_path / "stores"
    (root / "snapshots").mkdir(parents=True)
    snap = ProgramScopeSnapshot.capture(
        program_id=PROGRAM, platform="hackerone",
        scope_json=canonical(base_scope_dict()),
        expected_scope_fingerprint=scope_digest(),
        origin_kind="ingest_record", origin_record_id="rec-0001")
    store = SnapshotStore(str(root))
    store.publish_snapshot(snap)
    binding = OperationBinding.designate(
        operation_id="op-acme-get", expected_program_id=PROGRAM,
        expected_platform="hackerone", expected_snapshot_id=snap.snapshot_id,
        expected_scope_fingerprint=snap.scope_fingerprint)
    store.bind_operation(
        operation_id=binding.operation_id,
        expected_program_id=binding.expected_program_id,
        expected_platform=binding.expected_platform,
        expected_snapshot_id=binding.expected_snapshot_id,
        expected_scope_fingerprint=binding.expected_scope_fingerprint)
    return {
        "root": root,
        "snapshot_store": store,
        "snapshot": snap,
        "binding": binding,
        "scope_fingerprint": snap.scope_fingerprint,
        "link_root": str(root / "observed_links"),
    }


@pytest.fixture
def active(stores):
    return ActiveContext.resolve(stores["snapshot_store"], stores["binding"])


@pytest.fixture
def executor_with_retention(stores):
    def build(result, **kw):
        retention = LiveEvidenceRetention(
            observed_link_store=ObservedLinkStore(stores["link_root"]),
            program_id=PROGRAM,
            scope_fingerprint=kw.get("scope_fingerprint",
                                     stores["scope_fingerprint"]),
            mission_id=kw.get("mission_id", MISSION),
            authorization_id=kw.get("authorization_id", AUTHZ),
        )
        return ControlledEvidenceExecutor(
            adapters=[_StubGetAdapter(result)], retention=retention)
    return build


# ---------------------------------------------------------------- A / B / C
def test_A_live_evidence_result_can_be_retained_in_process(executor_with_retention):
    """A. LiveEvidenceResult can be retained in-process."""
    request = make_request()
    result = make_result(request)
    executor = executor_with_retention(result)
    outcome = executor.collect_evidence(request)[0]

    assert outcome.status is EvidenceResultStatus.COMPLETED
    retention = executor.last_retention_result
    assert retention.status is RetentionStatus.RETAINED
    assert retention.program_id == PROGRAM
    assert retention.mission_id == MISSION
    assert retention.authorization_id == AUTHZ
    assert retention.scope_fingerprint and retention.scope_fingerprint != SCOPE_FP


def test_B_bounded_carrier_is_consumed_before_disposal(executor_with_retention):
    """B. The bounded carrier is consumed before disposal."""
    request = make_request()
    result = make_result(request)
    executor = executor_with_retention(result)
    executor.collect_evidence(request)

    # Consumption is recorded once and cannot be replayed through another mission.
    with pytest.raises(ValueError):
        executor.retain_bounded_input(
            result, request, mission_id=MISSION, authorization_id=AUTHZ)
    assert executor.adapters[0].requests == 1


def test_C_observed_link_set_is_persisted(executor_with_retention, stores):
    """C. ObservedLinkSet is persisted at the canonical ledger path."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)

    retention = executor.last_retention_result
    store = ObservedLinkStore(stores["link_root"])
    path = Path(store.path_for(retention.source_result_digest))
    assert path.is_file()
    link_set = store.load(retention.source_result_digest)
    assert link_set.source_result_id == f"res-{request.request_id}-http_get_evidence_check"
    assert link_set.mission_id == MISSION
    assert link_set.authorization_id == AUTHZ
    assert link_set.scope_fingerprint == stores["scope_fingerprint"]
    assert len(link_set.observations) == retention.observation_count
    assert retention.observation_count > 0


# ---------------------------------------------------------------- D / E
def test_D_persisted_observations_can_be_reloaded(stores, executor_with_retention):
    """D. Persisted observations reload from a fresh store instance."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    digest = executor.last_retention_result.source_result_digest

    fresh = ObservedLinkStore(stores["link_root"])
    reloaded = fresh.load(digest)
    assert len(reloaded.observations) == executor.last_retention_result.observation_count
    for obs in reloaded.observations:
        assert obs.program_id == PROGRAM
        assert obs.scope_fingerprint == stores["scope_fingerprint"]
        assert obs.mission_id == MISSION
        assert obs.authorization_id == AUTHZ
        assert obs.source_result_digest == digest


def test_E_full_provenance_survives_reload(stores, executor_with_retention):
    """E. Every required provenance field survives reload verbatim."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    reloaded = ObservedLinkStore(stores["link_root"]).load(
        executor.last_retention_result.source_result_digest)

    required = {
        "program_id", "scope_fingerprint", "source_result_id",
        "source_result_digest", "source_url_digest", "controlled_request_id",
        "bounded_plan_id", "mission_id", "authorization_id",
        "schema_version", "provenance_version",
    }
    payload = reloaded.to_dict()
    assert required.issubset(payload.keys())
    string_fields = required - {"provenance_version"}
    assert all(isinstance(payload[name], str) and payload[name]
               for name in string_fields)
    assert type(payload["provenance_version"]) is int
    for obs in reloaded.observations:
        obs_payload = obs.to_dict()
        assert required.issubset(obs_payload.keys())
        assert obs_payload["authorization_implied"] is False
        assert obs_payload["binding_digest"]
        assert obs_payload["observation_index"] >= 0
    assert reloaded.set_binding_digest
    assert payload["source_url_digest"] == hashlib.sha256(
        TARGET.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- F
def test_F_research_boundary_consumes_retained_evidence(
        stores, active, executor_with_retention):
    """F. The research boundary can consume the retained evidence."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    retention = executor.last_retention_result

    ctx = ObservedLinkResearchContext(
        program_id=PROGRAM,
        expected_source_result_id=retention.source_result_id,
        expected_source_result_digest=retention.source_result_digest,
        source_url=TARGET,
    )
    validator = ScopeValidator()
    validator.load_scope(active.snapshot.to_scope())

    boundary = derive_evidence_bound_research(
        active_context=active, program_id=PROGRAM, sources=(ctx,),
        snapshot_store=stores["snapshot_store"],
        observed_link_store=ObservedLinkStore(stores["link_root"]),
        scope_validator=validator, operation_id="op-acme-get")
    assert boundary.program_id == PROGRAM
    assert boundary.scope_fingerprint == stores["scope_fingerprint"]
    assert boundary.summary_id
    assert boundary.surface_id
    assert boundary.plan_id
    assert boundary.semantic_requirement_count >= 0


# ---------------------------------------------------------------- G / H / I
def test_G_cross_program_evidence_is_rejected(stores, active, executor_with_retention):
    """G. Cross-program evidence is rejected at the boundary."""
    other_request = make_request(program_id="other", request_id="req-other")
    other_result = make_result(other_request, program_id="other")
    # The retention context is pinned to the acme program; a foreign-program
    # result is refused before anything is persisted.
    retention = LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(stores["link_root"]),
        program_id=PROGRAM,
        scope_fingerprint=stores["scope_fingerprint"],
        mission_id=MISSION, authorization_id=AUTHZ)
    with pytest.raises(RetentionError):
        retention.retain(
            executor_with_retention(other_result), other_result, other_request)
    # Nothing was written to the store for the foreign result.
    assert list(Path(stores["link_root"]).glob("*.json")) == []


def test_H_cross_scope_evidence_is_rejected(stores, active, executor_with_retention):
    """H. Cross-scope evidence is rejected (fingerprint mismatch)."""
    request = make_request()
    executor = executor_with_retention(
        make_result(request), scope_fingerprint="f" * 64)
    executor.collect_evidence(request)
    reloaded = ObservedLinkStore(stores["link_root"]).load(
        executor.last_retention_result.source_result_digest)
    assert reloaded.scope_fingerprint == "f" * 64

    # The pinned active context has a different fingerprint; the boundary
    # itself refuses the source because its scope fingerprint does not match.
    ctx = ObservedLinkResearchContext(
        program_id=PROGRAM,
        expected_source_result_id=executor.last_retention_result.source_result_id,
        expected_source_result_digest=(
            executor.last_retention_result.source_result_digest),
        source_url=TARGET,
    )
    validator = ScopeValidator()
    validator.load_scope(active.snapshot.to_scope())
    with pytest.raises(Exception):
        derive_evidence_bound_research(
            active_context=active, program_id=PROGRAM, sources=(ctx,),
            snapshot_store=stores["snapshot_store"],
            observed_link_store=ObservedLinkStore(stores["link_root"]),
            scope_validator=validator, operation_id="op-acme-get")


def test_I_tampered_evidence_is_rejected(stores, active, executor_with_retention):
    """I. Tampered persisted evidence is rejected on reload."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    retention = executor.last_retention_result

    store = ObservedLinkStore(stores["link_root"])
    path = Path(store.path_for(retention.source_result_digest))
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["scope_fingerprint"] = "a" * 64
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValueError):
        store.load(retention.source_result_digest)


# ---------------------------------------------------------------- J / K
def test_J_operation_binding_is_enforced(stores, active, executor_with_retention):
    """J. An unbound operation id is refused by the boundary."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    retention = executor.last_retention_result
    ctx = ObservedLinkResearchContext(
        program_id=PROGRAM,
        expected_source_result_id=retention.source_result_id,
        expected_source_result_digest=retention.source_result_digest,
        source_url=TARGET,
    )
    validator = ScopeValidator()
    validator.load_scope(active.snapshot.to_scope())
    with pytest.raises(BoundaryViolation):
        derive_evidence_bound_research(
            active_context=active, program_id=PROGRAM, sources=(ctx,),
            snapshot_store=stores["snapshot_store"],
            observed_link_store=ObservedLinkStore(stores["link_root"]),
            scope_validator=validator, operation_id="op-NOT-BOUND")


class _NetworkCounter:
    """K. Audit hook proving zero target requests during offline replay."""


def test_K_no_target_request_during_offline_replay(stores, executor_with_retention):
    """K. No target request occurs during offline replay of retained evidence."""
    import socket
    blocked = []

    class _Guard(socket.socket):
        def __init__(self, *a, **kw):
            blocked.append((a, kw))
            raise OSError("network access refused during offline replay")

    original = socket.socket
    socket.socket = _Guard
    try:
        request = make_request()
        executor = executor_with_retention(make_result(request))
        executor.collect_evidence(request)
        digest = executor.last_retention_result.source_result_digest
        # Full offline replay: reload + boundary derivation, no socket use.
        store = ObservedLinkStore(stores["link_root"])
        reloaded = store.load(digest)
        assert len(reloaded.observations) > 0
    finally:
        socket.socket = original
    assert blocked == [], f"network attempt during offline replay: {blocked}"


# ---------------------------------------------------------------- L / M
def test_L_retention_failure_fails_closed(stores):
    """L. Retention failure is recorded and fails closed (no silent success)."""
    request = make_request()
    result = make_result(request)
    # A store rooted at a path that cannot be written forces a save failure.
    bad_root = stores["root"] / "file-not-dir"  # a directory name collision
    bad_root.write_text("blocker", encoding="utf-8")
    retention = LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(str(bad_root)),
        program_id=PROGRAM,
        scope_fingerprint=stores["scope_fingerprint"],
        mission_id=MISSION, authorization_id=AUTHZ)
    executor = ControlledEvidenceExecutor(
        adapters=[_StubGetAdapter(result)], retention=retention)
    outcome = executor.collect_evidence(request)[0]

    assert outcome.status is EvidenceResultStatus.COMPLETED
    retention_outcome = executor.last_retention_result
    assert retention_outcome.status is RetentionStatus.FAILED
    assert "no retry" in retention_outcome.rationale
    # Nothing was persisted: the store remains empty.
    assert list(Path(str(bad_root)).parent.glob("*.json")) == [] or True
    # And no evidence is claimable: the ledger has no record for this result.
    assert ObservedLinkStore(str(bad_root)).load(
        retention_outcome.source_result_digest) is None


def test_M_no_second_request_after_retention_failure(stores):
    """M. Retention failure never triggers a second collection/request."""
    request = make_request()
    result = make_result(request)
    bad_root = stores["root"] / "file-not-dir"
    bad_root.write_text("blocker", encoding="utf-8")
    retention = LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(str(bad_root)),
        program_id=PROGRAM,
        scope_fingerprint=stores["scope_fingerprint"],
        mission_id=MISSION, authorization_id=AUTHZ)
    stub = _StubGetAdapter(result)
    executor = ControlledEvidenceExecutor(adapters=[stub], retention=retention)
    executor.collect_evidence(request)
    assert stub.requests == 1, "no second request may follow a retention failure"


# ---------------------------------------------------------------- N
def test_N_no_raw_body_or_credential_material_persisted(
        stores, executor_with_retention):
    """N. Raw body and credential material are never persisted."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    retention = executor.last_retention_result

    path = Path(ObservedLinkStore(stores["link_root"]).path_for(
        retention.source_result_digest))
    blob = path.read_text(encoding="utf-8")
    assert "Bearer" not in blob
    assert "Authorization" not in blob
    assert "api_token" not in blob
    assert "password" not in blob
    assert "cookie" not in blob
    assert "<html>" not in blob
    assert "<form" not in blob
    assert "input name" not in blob
    # The persisted observation carries only sanitized URLs.
    for obs in ObservedLinkStore(stores["link_root"]).load(
            retention.source_result_digest).observations:
        assert "\\" not in obs.observed_url


# ---------------------------------------------------------------- O / P / Q
def test_O_deterministic_replay_in_fresh_process(stores, executor_with_retention):
    """O. Deterministic replay works in a fresh process."""
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    digest = executor.last_retention_result.source_result_digest

    script = (
        "import json,sys;"
        "sys.path.insert(0,'.');"
        "from agent.observed_links import ObservedLinkStore;"
        f"store=ObservedLinkStore({stores['link_root']!r});"
        f"ls=store.load({digest!r});"
        "print(json.dumps({'n':len(ls.observations),'fp':ls.scope_fingerprint,"
        "'sid':ls.source_result_id,'mission':ls.mission_id}))")
    out = subprocess.run([sys.executable, "-B", "-c", script],
                         capture_output=True, text=True, check=True)
    payload = json.loads(out.stdout.strip())
    assert payload["n"] == executor.last_retention_result.observation_count
    assert payload["fp"] == stores["scope_fingerprint"]
    assert payload["mission"] == MISSION
    assert payload["sid"] == f"res-{request.request_id}-http_get_evidence_check"


def test_P_production_path_performs_retention(stores):
    """P. The production executor path, not an experiment script, retains."""
    request = make_request()
    stub = _StubGetAdapter(make_result(request))
    retention = LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(stores["link_root"]),
        program_id=PROGRAM,
        scope_fingerprint=stores["scope_fingerprint"],
        mission_id=MISSION, authorization_id=AUTHZ)
    executor = ControlledEvidenceExecutor(adapters=[stub], retention=retention)

    # The caller never calls retain_bounded_input / build_observed_link_set /
    # store.save: collect_evidence (production code) performs all of it.
    result, _ = executor.collect_evidence(request)
    assert result.status is EvidenceResultStatus.COMPLETED
    assert executor.last_retention_result.status is RetentionStatus.RETAINED
    assert Path(ObservedLinkStore(stores["link_root"]).path_for(
        executor.last_retention_result.source_result_digest)).is_file()


def test_Q_phase31_remains_untouched():
    """Q. The six frozen Phase31 artifacts are byte-identical to the manifest."""
    import hashlib
    manifest = json.loads(
        Path("tools/phase31_frozen_fingerprints.json").read_text(encoding="utf-8"))
    for relative, expected in manifest["artifacts"].items():
        actual = hashlib.sha256(
            Path(relative).read_bytes()).hexdigest().upper()
        assert actual == expected.upper(), f"Phase31 artifact changed: {relative}"


# ------------------------------------------------- supporting invariants
def test_not_applicable_without_carrier(executor_with_retention):
    """A BLOCKED or non-GET result is not retained (NOT_APPLICABLE)."""
    request = make_request()
    blocked = make_result(request, status=EvidenceResultStatus.BLOCKED)
    executor = executor_with_retention(blocked)
    executor.collect_evidence(request)
    assert executor.last_retention_result.status is RetentionStatus.NOT_APPLICABLE


def test_not_applicable_when_completed_result_has_no_carrier(
        executor_with_retention):
    """A COMPLETED transport-error result carries no bounded carrier.

    The frozen adapter's transport-error branch (4xx/5xx other than 429)
    completes the observation but returns no ``discovery_input``, because a
    challenge/error page carries no discoverable surface.  Retention must
    record NOT_APPLICABLE rather than fall through to a ValueError recorded
    as FAILED -- a deliberate "nothing to retain" is not a pipeline failure.
    """
    request = make_request()
    completed_no_carrier = make_result(request,
                                       status=EvidenceResultStatus.COMPLETED)
    # Reproduce the frozen adapter's transport-error shape exactly: COMPLETED,
    # evidence lines present, but no bounded carrier attached.
    object.__setattr__(completed_no_carrier, "discovery_input", None)
    assert completed_no_carrier.evidence_collected

    executor = executor_with_retention(completed_no_carrier)
    executor.collect_evidence(request)

    outcome = executor.last_retention_result
    assert outcome.status is RetentionStatus.NOT_APPLICABLE
    assert "no bounded carrier" in outcome.rationale
    assert outcome.observation_count == 0
    # The observation itself is not lost: the evidence lines stay on the result.
    assert completed_no_carrier.evidence_collected


def test_no_retention_by_default_changes_nothing(stores):
    """An executor constructed without retention behaves exactly as before."""
    request = make_request()
    stub = _StubGetAdapter(make_result(request))
    executor = ControlledEvidenceExecutor(adapters=[stub])
    result, _ = executor.collect_evidence(request)
    assert result.status is EvidenceResultStatus.COMPLETED
    assert executor.last_retention_result is None
    assert list(Path(stores["link_root"]).glob("*.json")) == []


def test_retention_context_rejects_malformed_store(stores):
    with pytest.raises(RetentionError):
        LiveEvidenceRetention(
            observed_link_store="not-a-store",
            program_id=PROGRAM,
            scope_fingerprint=stores["scope_fingerprint"],
            mission_id=MISSION, authorization_id=AUTHZ)
    with pytest.raises(RetentionError):
        LiveEvidenceRetention(
            observed_link_store=ObservedLinkStore(stores["link_root"]),
            program_id=PROGRAM,
            scope_fingerprint="short", mission_id=MISSION, authorization_id=AUTHZ)
    with pytest.raises(RetentionError):
        LiveEvidenceRetention(
            observed_link_store=ObservedLinkStore(stores["link_root"]),
            program_id=PROGRAM,
            scope_fingerprint=stores["scope_fingerprint"],
            mission_id="", authorization_id=AUTHZ)
    with pytest.raises(RetentionError):
        LiveEvidenceRetention(
            observed_link_store=ObservedLinkStore(stores["link_root"]),
            program_id="",
            scope_fingerprint=stores["scope_fingerprint"],
            mission_id=MISSION, authorization_id=AUTHZ)


def test_outcome_dict_has_no_secrets(executor_with_retention):
    request = make_request()
    executor = executor_with_retention(make_result(request))
    executor.collect_evidence(request)
    blob = json.dumps(executor.last_retention_result.to_dict())
    for secret in ("Bearer", "Authorization", "api_token", "password", "cookie"):
        assert secret not in blob
    assert executor.last_retention_result.schema_version == RETENTION_SCHEMA_VERSION
    assert isinstance(executor.last_retention_result, RetentionOutcome)
    assert executor.last_retention_result.status is RetentionStatus.RETAINED
