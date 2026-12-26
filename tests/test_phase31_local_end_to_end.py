"""A controlled end-to-end execution cycle against a LOCAL fixture.

The canonical Phase-31 chain -- the real ``LiveValidationRunner``, the real
``HttpGetEvidenceAdapter``, the real ``ControlledEvidenceExecutor``, the real
``LiveEvidenceRetention`` and the real campaign manager -- is exercised
against a local HTTPS server on ``127.0.0.1:443`` with a certificate this
suite generates for the loopback address alone.

Nothing external is contacted.  The adapter's real HTTP call is made
through a guard that records every socket connection and fails the test if
anything other than the loopback fixture is addressed.  The authorization is
test-scoped: it names the loopback fixture, carries a finite window, and
names no real program.

The order of operations is the campaign's, not the test's:

    the 16 gates  ->  the budget debit  ->  the request  ->  the retention
    ->  the evidence reference on the session

which is the order the coordinator, the runner and the caller use in
production.  The suite proves the cycle closes; it does not claim any
vulnerability, because a local fixture cannot establish one.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.campaign_authorization_envelope import (
    envelope_issuance_authority, issue_campaign_authorization_envelope,
)
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.controlled_execution import (
    ControlledOperationCategory, ControlledResearchRequest,
)
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import validate_live_authorization
from agent.live_evidence_retention import LiveEvidenceRetention
from agent.live_validation import LiveValidationRunner, LiveValidationStatus
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, transition_mission_state,
)
from agent.observed_links import ObservedLinkStore
from agent.research_planning import EvidenceReference, EvidenceType
from agent.run_service import build_manager
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator

PROGRAM = "local-e2e-fixture"
CAPABILITY = "controlled_duplicate_parameter_observation"
TEST_CASE_ID = "tc-local-e2e-000000000000000001"
LOCAL_HOST = "127.0.0.1"
LOCAL_PORT = 443
TARGET = "https://127.0.0.1/"
MARKER = "bbh-local-marker-9f2c"

#: Every socket connection the suite makes is recorded here.
DESTINATIONS: List[Any] = []

_REAL_CONNECT = socket.socket.connect


def _guarded_connect(self, address):
    """Record the destination and refuse anything but the loopback fixture."""
    DESTINATIONS.append(address)
    host = address[0] if isinstance(address, tuple) else address
    if str(host) not in (LOCAL_HOST, "::1"):
        raise AssertionError(
            "the suite tried to reach %r; only the local fixture is permitted"
            % (address,))
    return _REAL_CONNECT(self, address)


# ---------------------------------------------------------------------------
# The local fixture
# ---------------------------------------------------------------------------


def _write_local_certificate(directory: Path) -> Tuple[Path, Path]:
    """A self-signed certificate for the loopback address alone.

    The certificate is generated for this suite and is valid for
    ``127.0.0.1`` only.  It is trusted for the duration of the test
    through ``REQUESTS_CA_BUNDLE``, which is what the HTTP client reads;
    nothing outside the test process is configured with it.
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, LOCAL_HOST)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address(LOCAL_HOST))]),
            critical=False)
        .sign(key, hashes.SHA256())
    )
    directory.mkdir(parents=True, exist_ok=True)
    cert_path = directory / "local-fixture.crt"
    key_path = directory / "local-fixture.key"
    cert_path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()))
    return cert_path, key_path


class _FixtureHandler(BaseHTTPRequestHandler):
    """Serves one ordinary, unremarkable response."""

    protocol_version = "HTTP/1.1"
    body = b"<html><body><h1>local fixture</h1></body></html>"

    def do_GET(self):  # noqa: N802 (stdlib naming)
        self.server.requests.append({"path": self.path,
                                     "host": self.headers.get("Host"),
                                     "user_agent": self.headers.get("User-Agent")})
        payload = self.body
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Server", "local-fixture")
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):  # pragma: no cover - quiet fixture
        return


class _LocalFixture:
    """A loopback HTTPS server, started and stopped by the suite."""

    def __init__(self, cert_path: Path, key_path: Path) -> None:
        self.requests: List[Dict[str, Any]] = []
        self._server = ThreadingHTTPServer((LOCAL_HOST, LOCAL_PORT),
                                          _FixtureHandler)
        self._server.requests = self.requests
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._server.socket = context.wrap_socket(self._server.socket,
                                                   server_side=True)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)

    def __enter__(self) -> "_LocalFixture":
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=10)


@pytest.fixture
def local_fixture(tmp_path: Path, monkeypatch):
    """The local fixture, the CA bundle, and the connection guard."""
    cert_path, key_path = _write_local_certificate(tmp_path / "tls")
    DESTINATIONS.clear()
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(cert_path))
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)
    with _LocalFixture(cert_path, key_path) as fixture:
        yield fixture


# ---------------------------------------------------------------------------
# The canonical chain
# ---------------------------------------------------------------------------


def _program_scope(program_id: str = PROGRAM) -> Scope:
    return Scope(
        program_id=program_id,
        in_scope=(ScopeAsset(value=LOCAL_HOST, asset_type=AssetType.DOMAIN),),
        out_of_scope=(),
        allowed_types=(),
        restrictions=(),
        testing_limitations=(),
        notes="local fixture scope",
        source="local-e2e",
        last_validated="",
        semantics_version=2,
    )


def _write_program(data_dir: Path) -> None:
    """Persist the fixture program in the campaign manager's own store."""
    programs = data_dir / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    payload = {
        "program_id": PROGRAM,
        "name": "Local E2E Fixture",
        "platform": "other",
        "status": "active",
        "reward": {"currency": "usd", "min_reward": None, "max_reward": None,
                   "has_bounty": False},
        "url": "",
        "last_reviewed": None,
        "notes": "loopback fixture for the canonical Phase 31 chain",
        "scope": _program_scope().to_dict(),
        "restrictions": [],
    }
    (programs / ("%s.json" % PROGRAM)).write_text(
        json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def _campaign(data_dir: Path):
    """The campaign, with the operator's approval and a real envelope."""
    manager = build_manager(str(data_dir))
    record = manager.create_campaign(program_id=PROGRAM,
                                     capability_id=CAPABILITY)
    manager.discover_targets(record.campaign_id)
    manager.record_approval_reference(record.campaign_id, "APPROVAL-LOCAL-E2E")
    scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
        "scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference="LOCAL-E2E-TEST-AUTH",
        approval_binding="APPROVAL-LOCAL-E2E", issued_by="operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority, program_id=PROGRAM,
        scope_fingerprint=scope_fp, snapshot_id="",
        authorized_targets=(TARGET,),
        allowed_capabilities=(CAPABILITY,),
        max_total_requests=2, per_operation_max_requests=1,
        expiration_epoch=int(time.time()) + 3600,
        issued_epoch=int(time.time()),
        safety_policy=("no_scope_expansion",))
    manager.receive_envelope(record.campaign_id, envelope,
                            approval_reference="APPROVAL-LOCAL-E2E")
    selection = manager.select_target(record.campaign_id)
    assert selection.selected is not None
    assert selection.selected.target_url == TARGET
    # The campaign's own approval packet, prepared for the exact target the
    # authorization names.  The approval gate re-checks this binding at
    # execution time.  It is prepared after the selection, because a packet
    # can only name a target that has actually been chosen.
    manager.request_approval(record.campaign_id, TARGET)
    return manager, record, envelope, scope_fp


def _authorization():
    """The operator's live authorization, scoped to the local fixture."""
    return validate_live_authorization(
        program_id=PROGRAM,
        test_case_id=TEST_CASE_ID,
        capability=CAPABILITY,
        hostname=LOCAL_HOST,
        authorization_reference="LOCAL-E2E-TEST-AUTH",
        allowed_paths=("/",),
        ports=frozenset({LOCAL_PORT}),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        human_approval_recorded=True,
        expiration_epoch=int(time.time()) + 600,
    )


def _mission(auth):
    plan = MissionPlan(
        mission_id=derive_mission_id(PROGRAM, TARGET,
                                      MissionProvenance.LIVE_REAL),
        program_id=PROGRAM,
        target_reference=TARGET,
        scope_summary="the local loopback fixture",
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": auth.max_requests},
        stop_conditions=("operator stop", "budget exhausted", "scope loss"),
        human_selected_by="operator-local-e2e")
    state = create_live_mission_state(plan)
    for next_state in (MissionStateEnum.APPROVAL_REQUIRED,
                       MissionStateEnum.APPROVED,
                       MissionStateEnum.AUTHORIZATION_REQUIRED,
                       MissionStateEnum.AUTHORIZED,
                       MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, next_state,
                                        "local end-to-end progression")
    return state


def _controlled_request(auth, *, test_parameters: Optional[dict] = None):
    return ControlledResearchRequest(
        request_id="req-local-e2e", bounded_plan_id="plan-local-e2e",
        program_id=PROGRAM, decision=DecisionType.APPROVED,
        reviewer="operator-local-e2e",
        decision_rationale="explicit approval for the local fixture",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="explicit scope authorization",
        title="local end-to-end validation",
        description="read-only local evidence check",
        category="security_test_execution", priority="low",
        rationale="local fixture only",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters=test_parameters or {"test_case_id": TEST_CASE_ID},
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=TARGET, program_id=PROGRAM)],
        authorized_scope_summary=TARGET,
        applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "local-e2e"))


def _executor(data_dir: Path, scope_fp: str, auth):
    validator = ScopeValidator()
    validator.load_scope(_program_scope())
    retention = LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(
            str(data_dir / "campaign" / "observed_links")),
        program_id=PROGRAM,
        scope_fingerprint=scope_fp,
        mission_id=derive_mission_id(PROGRAM, TARGET,
                                      MissionProvenance.LIVE_REAL),
        authorization_id=auth.auth_id)
    return ControlledEvidenceExecutor(
        adapters=[HttpGetEvidenceAdapter(scope_validator=validator)],
        retention=retention)


# ---------------------------------------------------------------------------
# The cycle
# ---------------------------------------------------------------------------


class TestLocalEndToEndCycle:
    """The complete request-to-evidence cycle, against the local fixture."""

    def test_the_canonical_chain_completes_a_full_cycle(self, tmp_path: Path,
                                                        local_fixture):
        data_dir = tmp_path / "data"
        _write_program(data_dir)
        manager, record, envelope, scope_fp = _campaign(data_dir)
        auth = _authorization()
        runner = LiveValidationRunner(auth)
        executor = _executor(data_dir, scope_fp, auth)

        # 1. The campaign's own gates, and the authoritative budget debit.
        gates = manager.execute(record.campaign_id, target_url=TARGET,
                               method="GET", request_count=1,
                               live_runner=runner)
        assert gates["executed"] is False        # the manager issues no request
        assert gates["authorized_for_phase31"] is True
        assert gates["requests_made"] == 0
        assert gates["requests_consumed"] == 1
        assert [g for g in gates["gates"] if g["result"] == "FAIL"] == []
        session = manager._coordinator.resume_campaign(record.campaign_id)
        assert session.requests_consumed == 1
        assert session.envelope["requests_consumed"] == 1

        # 2. The runner issues the one authorized request, to the fixture.
        status, evidence, audit = runner.run(
            TARGET, "GET", mission_state=_mission(auth),
            controlled_request=_controlled_request(auth),
            evidence_executor=executor)
        assert status == LiveValidationStatus.VERIFIED_LIVE.value
        assert evidence is not None
        assert evidence.provenance == "LIVE_REAL"
        assert runner.requests_made == 1
        assert audit.human_review_required is True

        # 3. The request went to the local fixture, and only there.
        assert len(local_fixture.requests) == 1
        assert local_fixture.requests[0]["path"] == "/"
        assert local_fixture.requests[0]["host"] == LOCAL_HOST
        assert DESTINATIONS, "the suite made no connection at all"
        for destination in DESTINATIONS:
            host = destination[0] if isinstance(destination, tuple) else destination
            assert str(host) in (LOCAL_HOST, "::1"), destination

        # 4. The evidence is retained through the existing mechanism, and
        #    recorded on the campaign.
        retention_outcome = executor.last_retention_result
        assert retention_outcome is not None
        assert retention_outcome.status.value == "retained"
        manager.record_retained_evidence(record.campaign_id, retention_outcome)
        session = manager._coordinator.resume_campaign(record.campaign_id)
        assert len(session.evidence) == 1
        reference = session.evidence[0]
        assert reference["program_id"] == PROGRAM
        assert reference["scope_fingerprint"] == scope_fp
        # The retained record really is in the campaign's observed-link store.
        store = ObservedLinkStore(
            str(data_dir / "campaign" / "observed_links"))
        link_set = store.load(reference["source_result_digest"])
        assert link_set is not None
        assert link_set.program_id == PROGRAM

        # 5. The budget was debited exactly once for the one authorized
        #    request, and the campaign's own deterministic selection refuses
        #    to re-select a target it has already executed -- that is the
        #    authoritative one-shot rule, and it is what a repeat would have
        #    to pass.
        assert session.envelope["requests_consumed"] == 1
        assert runner.requests_made == 1
        assert len(local_fixture.requests) == 1, "a second request was made"
        repeat = manager.select_target(record.campaign_id)
        assert repeat.selected is None,             "the campaign re-selected a target it had already executed"
        # The ledger holds the attempt that makes it a repeat, and the
        # campaign's deterministic rule refuses to re-select it.
        assert [e for e in manager._ledger(record.campaign_id).replay()
                if e.kind == "executing"]

    def test_an_ordinary_response_is_not_a_finding(self, tmp_path: Path,
                                                   local_fixture):
        """The response is an observation; it is not a security claim."""
        data_dir = tmp_path / "data"
        _write_program(data_dir)
        manager, record, _envelope, scope_fp = _campaign(data_dir)
        auth = _authorization()
        runner = LiveValidationRunner(auth)
        executor = _executor(data_dir, scope_fp, auth)
        manager.execute(record.campaign_id, target_url=TARGET, method="GET",
                        request_count=1, live_runner=runner)
        status, evidence, _audit = runner.run(
            TARGET, "GET", mission_state=_mission(auth),
            controlled_request=_controlled_request(auth),
            evidence_executor=executor)
        assert status == LiveValidationStatus.VERIFIED_LIVE.value
        # The response is a SUCCESS transport-wise, and no profile analysis
        # ran, because no test profile was declared.
        assert any("Response classification: success" in line
                   for line in evidence.evidence_lines)
        assert not any("Reflection" in line or "observation" in line.lower()
                       and "profile" in line.lower()
                       for line in evidence.evidence_lines)
        # The campaign records an observation, and says so.
        manager.record_retained_evidence(record.campaign_id,
                                        executor.last_retention_result)
        session = manager._coordinator.resume_campaign(record.campaign_id)
        assert len(session.evidence) == 1
        derived = manager.inspect_campaign(record.campaign_id)["derived_state"]
        assert derived["state"] in ("evidence_retained", "assessed"), derived
        assert not derived.get("findings")

    def test_a_finding_requires_the_established_evidence(self, tmp_path: Path,
                                                         local_fixture):
        """The profile analyzer is the finding logic, and it must find the
        marker.  An ordinary body does not contain it, so nothing is found.
        """
        from agent.xss_reflection_analyzer import analyze_reflection

        # The existing validation logic, on the fixture's actual body.
        observation = analyze_reflection(
            _FixtureHandler.body.decode("utf-8"), MARKER)
        assert observation.reflected is False
        assert observation.context == "no_reflection"

        # And through the canonical chain: a declared profile whose marker is
        # absent produces no reflected observation.
        data_dir = tmp_path / "data"
        _write_program(data_dir)
        manager, record, _envelope, scope_fp = _campaign(data_dir)
        auth = _authorization()
        runner = LiveValidationRunner(auth)
        executor = _executor(data_dir, scope_fp, auth)
        manager.execute(record.campaign_id, target_url=TARGET, method="GET",
                        request_count=1, live_runner=runner)
        request = _controlled_request(auth, test_parameters={
            "test_case_id": TEST_CASE_ID,
            "test_profile": "xss_reflection",
            "parameter_binding": {
                "discovered_parameter_id": "param-local-e2e",
                "parameter_name": "q",
                "location": "query",
                "source_url": TARGET,
                "test_value": MARKER,
            },
        })
        assert request.test_parameters.get("test_case_id") == TEST_CASE_ID
        status, evidence, _audit = runner.run(
            TARGET, "GET", mission_state=_mission(auth),
            controlled_request=request, evidence_executor=executor)
        assert status == LiveValidationStatus.VERIFIED_LIVE.value
        assert not any("reflected" in line.lower() and "true" in line.lower()
                       for line in evidence.evidence_lines)

    def test_an_out_of_scope_request_never_reaches_the_runner(
            self, tmp_path: Path, local_fixture):
        """The scope gate refuses before the transport."""
        from agent.live_scope_gate import validate_live_request
        auth = _authorization()
        decision = validate_live_request(auth, "https://example.com/", "GET")
        assert decision.authorized is False

        runner = LiveValidationRunner(auth)
        status, evidence, _audit = runner.run(
            "https://example.com/", "GET", mission_state=_mission(auth),
            controlled_request=_controlled_request(auth),
            evidence_executor=_executor(tmp_path / "data", "0" * 64, auth))
        assert status == LiveValidationStatus.BLOCKED_SCOPE.value
        assert evidence is None
        assert local_fixture.requests == []

    def test_a_request_without_an_envelope_never_reaches_the_runner(
            self, tmp_path: Path, local_fixture):
        """Without the campaign's envelope, the campaign's gates refuse."""
        data_dir = tmp_path / "data"
        _write_program(data_dir)
        manager = build_manager(str(data_dir))
        record = manager.create_campaign(program_id=PROGRAM,
                                         capability_id=CAPABILITY)
        manager.discover_targets(record.campaign_id)
        auth = _authorization()
        runner = LiveValidationRunner(auth)
        outcome = manager.execute(record.campaign_id, target_url=TARGET,
                                  method="GET", request_count=1,
                                  live_runner=runner)
        assert outcome["executed"] is False
        assert outcome["stop_reason"].startswith("gate_")
        assert outcome["requests_made"] == 0
        missing = outcome["missing_authority"]
        # Without an envelope the campaign cannot even select a target, so
        # the first failing gate is the identity gate -- and no authority was
        # created by the refusal.
        assert missing["gate_name"] in ("target_verified",
                                        "authorization_envelope_verified")
        assert missing["authorization_created"] is False
        assert missing["requests_made"] == 0
        assert local_fixture.requests == []
        # The envelope was never bound, so no budget was ever spent.
        session = manager._coordinator.resume_campaign(record.campaign_id)
        assert not session.envelope
        assert session.requests_consumed == 0

    def test_a_stopped_mission_never_reaches_the_fixture(self, tmp_path: Path,
                                                         local_fixture):
        """Cancellation remains effective before any request."""
        from agent.mission_control import emergency_stop_mission
        data_dir = tmp_path / "data"
        _write_program(data_dir)
        manager, record, _envelope, scope_fp = _campaign(data_dir)
        auth = _authorization()
        runner = LiveValidationRunner(auth)
        state = emergency_stop_mission(_mission(auth), "operator stop")
        status, evidence, _audit = runner.run(
            TARGET, "GET", mission_state=state,
            controlled_request=_controlled_request(auth),
            evidence_executor=_executor(data_dir, scope_fp, auth))
        assert status == LiveValidationStatus.BLOCKED_EMERGENCY_STOP.value
        assert evidence is None
        assert local_fixture.requests == []
        assert runner.requests_made == 0
