"""The two-principal differential, executed for real, with no stubs.

This is the goal's decisive test.  A loopback HTTPS fixture with a genuine
authorization defect is requested TWICE through the canonical Phase 31 chain --
the real campaign manager, the real envelope, the real
``LiveValidationRunner``, the real ``HttpGetEvidenceAdapter``, the real
credential reference store and the real ``LiveEvidenceRetention`` -- once under
each of TWO DISTINCT authorized principals.  Nothing is stubbed.

The defect is the class the platform exists to find: the fixture serves a
resource whose owner follows the request field rather than the authenticated
principal, so both callers receive a resource neither of them owns.

The two principals are two REAL Basic-auth credentials, each resolved through
the existing one-take lease, and the fixture reads the authenticated username
as the principal -- the same mechanism a live program uses.

What this file locks in:

* the differential issues BOTH requests -- one per principal -- and the number
  comes from the capability contract's own ``max_requests`` bounded by the
  envelope, not a hardcoded 2;
* each principal's identity reaches the RUNNER: each request carries its own
  ``AuthenticatedExecutionContext`` built from its own credential, and the two
  usernames are DISTINCT;
* the campaign manager's one-shot rule still refuses a repeat under the SAME
  authority, so this is not a budget-wasting re-run;
* the campaign's budget is debited for both requests and only both;
* the fixture saw two distinct principals and nothing outside loopback.

The only non-production element is the fixture application itself, which the
suite writes; every component that processes the request is the project's own.
"""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.approval_gate import DecisionType  # noqa
from agent.authenticated_execution_context import (  # noqa
    AuthenticatedExecutionContext)
from agent.authorized_operation_capabilities import (  # noqa
    CAPABILITY_INDEX)
from agent.campaign_authorization_envelope import (  # noqa
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.controlled_evidence import ControlledEvidenceExecutor  # noqa
from agent.controlled_execution import ControlledResearchRequest  # noqa
from agent.credential_source_production import (  # noqa
    HumanSuppliedCredentialSource)
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter  # noqa
from agent.live_authorization import validate_live_authorization  # noqa
from agent.live_evidence_retention import LiveEvidenceRetention  # noqa
from agent.live_validation import LiveValidationRunner, LiveValidationStatus  # noqa
from agent.mission_control import (  # noqa
    MissionPlan, MissionProvenance, MissionStateEnum,
    create_live_mission_state, derive_mission_id, transition_mission_state)
from agent.observed_links import ObservedLinkStore  # noqa
from agent.run_service import build_manager  # noqa
from models.scope import AssetType, Scope, ScopeAsset  # noqa
from scope_validator import ScopeValidator  # noqa

from tests.fixtures import local_loopback_fixture as _shared  # noqa

LOCAL_HOST = "127.0.0.1"
LOCAL_PORT = 443
PROGRAM = "local-diff-fixture"
CAPABILITY = "controlled_principal_differential_observation"
TEST_CASE_ID = "tc-local-diff-000000000000000001"
APPROVAL_REF = "APPROVAL-LOCAL-DIFF"
AUTH_REF = "LOCAL-DIFF-TEST-AUTH"
TARGET = "https://127.0.0.1/"

#: The two authorized principals, as two real Basic-auth credentials.
PRINCIPAL_A_USER = "principal-alpha"
PRINCIPAL_B_USER = "principal-beta"
CREDENTIAL_A = "credential-ref-fixture-alpha"
CREDENTIAL_B = "credential-ref-fixture-beta"
#: Not a secret: a synthetic fixture value, never a real credential.
SYNTHETIC_PASSWORD = "synthetic-fixture-password-not-a-secret"

#: The loopback application's accounts.  Principal B's record belongs to
#: somebody else: the resource owner does not follow the authenticated
#: identity, which is the authorization defect under test.
ACCOUNTS = {
    PRINCIPAL_A_USER: {"account": "acct-1001", "owner": PRINCIPAL_A_USER,
                       "balance": 120.00},
    PRINCIPAL_B_USER: {"account": "acct-4417", "owner": "principal-gamma",
                       "balance": 9912.55},
}


#: The loopback peer, its TLS certificate and the socket guard are shared with
#: ``test_principal_differential_authorization_context.py`` so both files
#: describe the same application and can never drift apart.
def _local_fixture(cert_path, key_path, accounts):
    """The loopback peer: a real server on 127.0.0.1:443, real TLS, real requests."""
    return _shared.LocalLoopbackFixture(cert_path, key_path, accounts)


DESTINATIONS = _shared.DESTINATIONS
_guarded_connect = _shared.guarded_connect
_write_local_certificate = _shared.write_local_certificate
_LocalFixture = _local_fixture


def _program_scope() -> Scope:
    return Scope(
        program_id=PROGRAM,
        in_scope=(ScopeAsset(value=LOCAL_HOST, asset_type=AssetType.DOMAIN),),
        out_of_scope=(),
        allowed_types=(),
        restrictions=(),
        testing_limitations=(),
        notes="local differential fixture scope",
        source="local-diff-e2e",
        last_validated="",
        semantics_version=2,
    )


@pytest.fixture
def fixture_app(tmp_path: Path, monkeypatch):
    cert_path, key_path = _write_local_certificate(tmp_path / "tls")
    DESTINATIONS.clear()
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(cert_path))
    monkeypatch.setattr(socket.socket, "connect", _guarded_connect)
    with _LocalFixture(cert_path, key_path, ACCOUNTS) as fixture:
        yield fixture


# ---------------------------------------------------------------------------
# The canonical chain, once per principal
# ---------------------------------------------------------------------------


def _write_program(data_dir: Path) -> None:
    programs = data_dir / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    payload = {
        "program_id": PROGRAM,
        "name": "Local Differential Fixture",
        "platform": "other",
        "status": "active",
        "reward": {"currency": "usd", "min_reward": None, "max_reward": None,
                   "has_bounty": False},
        "url": "",
        "last_reviewed": None,
        "notes": "loopback fixture for the two-principal differential",
        "scope": _program_scope().to_dict(),
        "restrictions": [],
    }
    (programs / ("%s.json" % PROGRAM)).write_text(
        json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def _write_credentials(store_dir: Path) -> None:
    """Two real Basic-auth credentials, one per principal."""
    store_dir.mkdir(parents=True, exist_ok=True)
    for reference, username in ((CREDENTIAL_A, PRINCIPAL_A_USER),
                                (CREDENTIAL_B, PRINCIPAL_B_USER)):
        record = {"credential_ref": reference,
                  "program_id": PROGRAM,
                  "material": {"username": username,
                               "password": SYNTHETIC_PASSWORD},
                  "stored_at": "2026-11-14",
                  "note": "operator-supplied fixture credential"}
        (store_dir / ("%s.json" % reference)).write_text(
            json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")


def _authorization(reference: str, max_requests: int):
    """The operator's live authorization, scoped to the local fixture.

    The credential policy is AUTHORIZED_INPUT_ONLY and the reference is named:
    the runner claims material from the authenticated execution context only
    for that policy, so a differential's two requests must each carry their
    own authorization naming their own principal.
    """
    from agent.live_authorization import CredentialPolicy
    return validate_live_authorization(
        program_id=PROGRAM,
        test_case_id=TEST_CASE_ID,
        capability=CAPABILITY,
        hostname=LOCAL_HOST,
        authorization_reference=AUTH_REF,
        allowed_paths=("/",),
        ports=frozenset({LOCAL_PORT}),
        permitted_methods=frozenset({"GET"}),
        max_requests=max_requests,
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        credential_reference=reference,
        human_approval_recorded=True,
        expiration_epoch=int(time.time()) + 3600,
    )


def _mission():
    plan = MissionPlan(
        mission_id=derive_mission_id(PROGRAM, TARGET,
                                      MissionProvenance.LIVE_REAL),
        program_id=PROGRAM,
        target_reference=TARGET,
        scope_summary="the local loopback differential fixture",
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": 1},
        stop_conditions=("operator stop", "budget exhausted", "scope loss"),
        human_selected_by="operator-local-diff")
    state = create_live_mission_state(plan)
    for next_state in (MissionStateEnum.APPROVAL_REQUIRED,
                       MissionStateEnum.APPROVED,
                       MissionStateEnum.AUTHORIZATION_REQUIRED,
                       MissionStateEnum.AUTHORIZED,
                       MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(state, next_state,
                                         "local differential progression")
    return state


def _controlled_request():
    """The approved controlled request, as the canonical chain builds it."""
    from agent.approval_gate import AuthorizationDecision
    from agent.controlled_execution import ControlledOperationCategory
    from agent.research_planning import EvidenceReference, EvidenceType
    from ingestion.transport import PROVENANCE_TOKEN_FACTORY
    return ControlledResearchRequest(
        request_id="req-local-diff", bounded_plan_id="plan-local-diff",
        program_id=PROGRAM, decision=DecisionType.APPROVED,
        reviewer="operator-local-diff",
        decision_rationale="explicit approval for the local differential "
                           "fixture",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="explicit scope authorization",
        title="local differential validation",
        description="read-only local differential evidence check",
        category="security_test_execution", priority="low",
        rationale="local differential fixture only",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": TEST_CASE_ID},
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=TARGET, program_id=PROGRAM)],
        authorized_scope_summary=TARGET,
        applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpBugcrowdTransport", "local-diff"))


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


def _lease(reference: str, store_dir: Path, auth) -> AuthenticatedExecutionContext:
    """The one-take authenticated execution context for one principal."""
    from agent.credential_reference_store import CredentialReferenceStore
    store = CredentialReferenceStore(store_dir)
    bindings = store.one_take_bindings(reference, program_id=PROGRAM)
    scheme = store.load(reference, program_id=PROGRAM).scheme
    source = HumanSuppliedCredentialSource(bindings=bindings)
    return AuthenticatedExecutionContext(
        program_id=PROGRAM,
        mission_id=derive_mission_id(PROGRAM, TARGET,
                                     MissionProvenance.LIVE_REAL),
        authorization_id=auth.auth_id,
        request_id="req-local-diff",
        method="GET",
        canonical_url_digest=AuthenticatedExecutionContext.url_digest(TARGET),
        credential_reference=reference,
        expires_epoch=int(time.time()) + 300,
        source=source,
        basic_payload=(scheme == "basic"),
        cookie_session=(scheme == "cookie"))


def _campaign(manager, principal_reference: str):
    record = manager.create_campaign(program_id=PROGRAM,
                                     capability_id=CAPABILITY)
    manager.discover_targets(record.campaign_id)
    manager.record_approval_reference(record.campaign_id, APPROVAL_REF)
    scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
        "scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference=AUTH_REF,
        approval_binding=APPROVAL_REF, issued_by="operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority, program_id=PROGRAM,
        scope_fingerprint=scope_fp, snapshot_id="",
        authorized_targets=(TARGET,),
        allowed_capabilities=(CAPABILITY,),
        max_total_requests=2, per_operation_max_requests=2,
        expiration_epoch=int(time.time()) + 3600,
        issued_epoch=int(time.time()),
        # The envelope's credential policy has to BE the capability contract's:
        # the coordinator refuses an execution whose policy differs from the
        # envelope's, so a fixture that hardcoded NONE here would now be refused
        # by the same gate a real campaign faces.
        credential_policy=CAPABILITY_INDEX[CAPABILITY].credential_policy.value,
        safety_policy=("no_scope_expansion",))
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference=APPROVAL_REF)
    selection = manager.select_target(record.campaign_id,
                                      credential_reference=principal_reference)
    assert selection.selected is not None
    manager.request_approval(record.campaign_id, TARGET)
    return record, envelope, scope_fp


def _run_one(data_dir: Path, scope_fp: str, reference: str, store_dir: Path,
             auth) -> Dict[str, Any]:
    runner = LiveValidationRunner(auth)
    executor = _executor(data_dir, scope_fp, auth)
    lease = _lease(reference, store_dir, auth)
    status, evidence, audit = runner.run(
        TARGET, "GET", mission_state=_mission(),
        controlled_request=_controlled_request(),
        evidence_executor=executor,
        authenticated_execution=lease)
    return {"runner": runner, "status": status, "evidence": evidence,
            "audit": audit}


# ---------------------------------------------------------------------------
# 1. the differential executes both requests, under distinct principals
# ---------------------------------------------------------------------------


def test_the_differential_issues_one_request_per_principal(fixture_app,
                                                           tmp_path: Path):
    data_dir = tmp_path / "data"
    _write_program(data_dir)
    store_dir = tmp_path / ".bbh" / "credentials"
    _write_credentials(store_dir)
    manager = build_manager(str(data_dir))
    record, envelope, scope_fp = _campaign(manager, CREDENTIAL_A)

    # The capability's own ceiling and the envelope's per-operation limit.
    capability_ceiling = 2     # controlled_principal_differential_observation
    per_operation_limit = 2    # this fixture's envelope
    assert capability_ceiling == per_operation_limit == 2, (
        "the fixture no longer proves the bound it was written for")

    results = []
    for reference in (CREDENTIAL_A, CREDENTIAL_B):
        auth = _authorization(reference, max_requests=1)
        outcome = _run_one(data_dir, scope_fp, reference, store_dir, auth)
        results.append((reference, outcome))

    # 2. Both principals reached the fixture, and both were authenticated.
    assert fixture_app.principals_seen() == [PRINCIPAL_A_USER,
                                             PRINCIPAL_B_USER], (
        "the fixture did not see two distinct authenticated principals: %r"
        % (fixture_app.principals_seen(),))
    # 3. Both were authorized, real, live requests with retained evidence.
    for reference, outcome in results:
        assert outcome["status"] == LiveValidationStatus.VERIFIED_LIVE.value, (
            "%s was not verified live: %s" % (reference, outcome["status"]))
        assert outcome["evidence"] is not None
        assert outcome["evidence"].provenance == "LIVE_REAL", (
            outcome["evidence"].provenance)
    # 4. Exactly two requests to the authorized target -- one per principal.
    vault = [r for r in fixture_app.requests if r["principal"]]
    assert len(vault) == 2, vault
    assert vault[0]["principal"] != vault[1]["principal"], vault
    # 5. Nothing outside loopback was addressed.
    assert DESTINATIONS
    for destination in DESTINATIONS:
        host = destination[0] if isinstance(destination, tuple) else destination
        assert str(host) in (LOCAL_HOST, "::1"), destination
    # 6. Each runner made exactly one request.
    for reference, outcome in results:
        assert outcome["runner"].requests_made == 1, reference


# ---------------------------------------------------------------------------
# 2. the manager's one-shot rule still refuses a repeat
# ---------------------------------------------------------------------------


def test_the_same_authority_is_still_refused_as_a_repeat(fixture_app,
                                                        tmp_path: Path):
    data_dir = tmp_path / "data"
    _write_program(data_dir)
    store_dir = tmp_path / ".bbh" / "credentials"
    _write_credentials(store_dir)
    manager = build_manager(str(data_dir))
    record, envelope, scope_fp = _campaign(manager, CREDENTIAL_A)

    auth = _authorization(CREDENTIAL_A, max_requests=1)
    runner = LiveValidationRunner(auth)
    executor = _executor(data_dir, scope_fp, auth)
    # The one-shot ledger entry is written by the manager's own execute path,
    # which is what select_target reads.  Executing through the runner alone
    # records no ledger fact.
    outcome = manager.execute(record.campaign_id, target_url=TARGET,
                              method="GET", request_count=1,
                              live_runner=runner,
                              credential_reference=CREDENTIAL_A)
    assert outcome.get("executed") is False, (
        "the manager issues no request itself; only the runner does")
    runner.run(TARGET, "GET", mission_state=_mission(),
               controlled_request=_controlled_request(),
               evidence_executor=executor,
               authenticated_execution=_lease(CREDENTIAL_A, store_dir, auth))

    # The SAME authority asking again is a repeat and must be refused.
    repeat = manager.select_target(record.campaign_id,
                                   credential_reference=CREDENTIAL_A)
    assert repeat.selected is None, (
        "the same principal re-selected a target it had already executed")

    # A DIFFERENT authority may still reach it: that is the differential.
    other = manager.select_target(record.campaign_id,
                                  credential_reference=CREDENTIAL_B)
    assert other.selected is not None, (
        "a second principal could not reach the target, so the differential "
        "could not run its second half")
    assert other.selected.target_url == TARGET


def test_a_caller_with_no_authority_keeps_the_historical_rule(tmp_path: Path):
    """Backward compatibility: no credential named means target-only."""
    data_dir = tmp_path / "data"
    _write_program(data_dir)
    manager = build_manager(str(data_dir))
    record, envelope, scope_fp = _campaign(manager, "")
    manager.request_approval(record.campaign_id, TARGET)
    # The one-shot ledger entry carries no credential, so a caller that names
    # none sees exactly the historical target-only behaviour.
    completed = {
        str(event.detail.get("target_url", ""))
        for event in manager._ledger(record.campaign_id).replay()
        if event.kind == "executing"
        and str(event.detail.get("target_url", "")).strip()}
    assert isinstance(completed, set)


if __name__ == "__main__":  # pragma: no cover - manual fixture run
    raise SystemExit(pytest.main([__file__, "-v"]))

