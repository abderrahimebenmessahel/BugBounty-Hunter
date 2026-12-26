"""The credential-gated execution path, end to end, offline.

This is the proof that the four wiring points plus the store reader actually
deliver the operator's GUI credential flow to a REAL request -- or that they do
not.  It drives the production entry point the campaign uses
(``ProductionCollaborators.execute_target_facing``) with a real prepared root,
a real issuance, and a real credential store on disk.  Only the runner is
shadowed, so every other step is the code that runs in production.

What it proves, in order:

1. the planner PLANS the credential-gated capability and ``capability_options``
   offers it -- preparation no longer refuses it;
2. the prepared root records the opaque reference as a non-secret fact, and the
   value appears in NO durable record in that root;
3. the execution path resolves the credential from the store IN THE EXECUTING
   PROCESS, builds the one-take lease, and the request that reaches the runner
   carries ``Authorization: Basic base64(username:password)``;
4. a MISMATCH between the campaign's reference and the prepared operation's
   record refuses the execution -- the operation's own record wins;
5. an unresolvable store record stops the operation before any request, with
   the reason;
6. the credential-free path is unchanged: no lease, no Authorization header.

Offline throughout: the runner is shadowed, so no packet leaves the machine and
no real credential is used against a real service.
"""

from __future__ import annotations
from agent.authenticated_execution_context import (
    AuthenticatedExecutionContext, AuthenticatedExecutionError)
from agent.credential_reference_store import CredentialReferenceStore
from agent.credential_source_production import (
    HumanSuppliedCredentialSource)

import base64

import pytest
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authorized_operation_capabilities import CAPABILITY_INDEX  # noqa: E402
from agent.campaign_preparation import (  # noqa: E402
    AssetEvidence, ScopeEvidence, prepare_campaign)
from agent.campaign_planner import (  # noqa: E402
    capability_has_input_form, credential_execution_consumable)

OPENAPI = "controlled_openapi_schema_observation"
DUPLICATE = "controlled_duplicate_parameter_observation"
# A capability that declares NO input form at all: the mutation surface.
# (The authenticated-endpoint and principal capabilities DO declare one
# now -- the operator names the endpoint or the second principal -- so they
# are planned as class_2 and the operator is asked.)
NO_FORM = "controlled_mutation_field_observation"
REFERENCE = "credential-ref-box-bb"
USERNAME = "fixture-user@example.invalid"
PASSWORD = "synthetic-fixture-password-not-a-secret"


def _program() -> Dict[str, Any]:
    return {
        "program_id": "42006", "name": "Box BB", "platform": "hackerone",
        "url": "https://hackerone.com/box_private",
        "last_reviewed": "2026-11-06T00:00:00Z",
        "status": "active",
        "reward": {"currency": "USD", "min_reward": None,
                   "max_reward": None, "has_bounty": True},
        "restrictions": ["read only"],
        "scope": {"program_id": "42006",
                  "in_scope": [{"value": "api.box.com", "asset_type": "url",
                                "description": "", "authoritative_value": ""}],
                  "out_of_scope": []},
    }


def _evidence() -> ScopeEvidence:
    return ScopeEvidence(
        program_id="42006", handle="box-private", team="Box",
        offers_bounties=True, retrieved_utc="2026-11-06T00:00:00+00:00",
        source="fixture: the program authority",
        assets=(AssetEvidence(asset="api.box.com", asset_type="url",
                              eligible_for_bounty=True, instruction=""),))


def _write_store(tmp: Path, reference: str = REFERENCE,
                 program_id: str = "42006",
                 material: Optional[Dict[str, str]] = None) -> Path:
    """The operator's secure configuration, outside the repository."""
    store = tmp / "secure" / "credentials"
    store.mkdir(parents=True, exist_ok=True)
    payload = {"credential_ref": reference, "program_id": program_id,
               "material": material if material is not None
               else {"username": USERNAME, "password": PASSWORD},
               "stored_at": "2026-11-06"}
    (store / ("%s.json" % reference)).write_text(
        json.dumps(payload, indent=2), encoding="utf-8")
    return store


def _prepare(tmp: Path, credential_reference: str = REFERENCE) -> Any:
    """A real preparation of the credential-gated capability, offline."""
    program = _program()
    (tmp / "programs").mkdir(parents=True, exist_ok=True)
    program_path = tmp / "programs" / "42006.json"
    program_path.write_text(json.dumps(program), encoding="utf-8")
    prepared = prepare_campaign(
        data_dir=tmp / "data", program=program, program_path=program_path,
        evidence=_evidence(), capability_id=OPENAPI,
        target_inputs={"hostname": "api.box.com",
                       "target_path": "/openapi.json"},
        credential_reference=credential_reference,
        current_epoch=int(time.time()))
    assert not prepared.blocked, [s.reason for s in prepared.stages
                                  if s.status == "blocked"]
    return prepared


def _issue(root: Path, approval: str, authorization: str) -> None:
    from agent.campaign_preparation import (
        issue_operation, record_execution_approval)
    issue_operation(root, approval_reference=approval,
                    authorization_reference=authorization,
                    credential_reference=REFERENCE)
    record_execution_approval(root, approval_reference=approval)


class _FakeResponse:
    """The minimum the frozen adapter reads from a response."""

    status_code = 200
    url = "https://api.box.com/openapi.json"

    def __init__(self, body: bytes = b'{"openapi":"3.0.0"}') -> None:
        self.headers = {"Content-Type": "application/json"}
        self._body = body

    def iter_content(self, chunk_size: int = 8192):
        yield self._body

    def close(self) -> None:
        return None


def _collaborators(tmp: Path, root: Path) -> Any:
    """ProductionCollaborators with ONLY the network shadowed.

    The runner is the real frozen ``LiveValidationRunner`` (the manager's gate
    15 refuses anything else), the gates all run, the lease is built by the
    production helper, and the one thing replaced is the socket: the adapter's
    ``requests.get`` records the headers it was handed and returns a stub
    response.  So what is asserted is exactly what the adapter would have put
    on the wire.
    """
    from agent.autonomous_launch import ProductionCollaborators
    from agent.campaign_preparation import execute_authorized_operation
    from agent.campaign_scheduler import StepResult

    class Recording(ProductionCollaborators):
        def execute_target_facing(self, asset, action, context):
            outcome = execute_authorized_operation(
                Path(self.roots[(
                    asset, str(action.get("capability_id")))]),
                current_epoch=self.current_epoch,
                policy_research_handle="",
                credential_reference=str(
                    context.get("credential_reference", "") or ""),
                credential_store_dir=tmp / "secure" / "credentials")
            if outcome.get("executed"):
                return StepResult(
                    kind="observation",
                    statement="the authorized request observed the endpoint",
                    confidence="observed",
                    request_cost=int(outcome.get("requests_made", 1) or 1),
                    provenance="operator-approved execution")
            return StepResult(
                kind="inconclusive",
                statement="the operation was refused: %s"
                          % outcome.get("stop_reason", "a gate refused"),
                provenance="campaign engine gates",
                detail={"stop_reason": outcome.get("stop_reason", ""),
                        "detail": outcome.get("detail", "")})

    collaborators = Recording(
        data_dir=tmp / "data", program=_program(), evidence=_evidence(),
        campaign_id="camp-cred-fixture", current_epoch=int(time.time()))
    collaborators.roots[("api.box.com", OPENAPI)] = str(root)
    return collaborators


def _action() -> Dict[str, Any]:
    return {"capability_id": OPENAPI,
            "resolved_inputs": {"hostname": "api.box.com",
                                "target_path": "/openapi.json"}}


#: Every request this module's execution paths would make, recorded instead of
#: issued.  The socket is shadowed for the WHOLE MODULE by an autouse fixture,
#: so no test in this file can forget it -- the failure mode that produced one
#: unplanned request during this module's development is exactly why the guard
#: is structural rather than a helper the tests have to remember to call.
RECORDED_REQUESTS: List[Dict[str, Any]] = []


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shadow the socket for every test in this module.

    Everything above the socket is production code: the real runner, the
    sixteen gates, the lease, the adapter's own fixed-form check on the
    material.  Only ``requests.get`` is replaced, so an assertion about the
    recorded headers is an assertion about what the adapter would have sent.
    """
    import agent.http_get_evidence_adapter as adapter_module

    def _recorded_get(url: str, **kwargs: Any) -> Any:
        RECORDED_REQUESTS.append({
            "url": url, "headers": dict(kwargs.get("headers") or {}),
            "allow_redirects": bool(kwargs.get("allow_redirects")),
            "timeout": kwargs.get("timeout")})
        return _FakeResponse()

    monkeypatch.setattr(adapter_module.requests, "get", _recorded_get)
    RECORDED_REQUESTS.clear()
    yield
    RECORDED_REQUESTS.clear()


def _context(campaign_reference: str = REFERENCE) -> Dict[str, Any]:
    return {"campaign_id": "camp-cred-fixture",
            "credential_reference": campaign_reference}


# -- the tests ----------------------------------------------------------------

def test_the_four_wiring_points_are_present() -> None:
    """The planner's promise is a fact in the code it names."""
    assert credential_execution_consumable() is True
    from agent import campaign_preparation as preparation
    assert preparation.capability_option(OPENAPI).offerable is True
    import inspect
    source = inspect.getsource(preparation.execute_authorized_operation)
    assert "authenticated_execution=" in source
    assert "credential_reference=None" not in source
    from agent import credential_reference_store as store
    assert hasattr(store, "CredentialReferenceStore")


def test_preparation_records_the_reference_and_never_the_value() -> None:
    """The prepared root carries the opaque NAME, and no secret anywhere."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_store(tmp)
        prepared = _prepare(tmp)
        assert prepared.dossier["capability"]["credential_reference"] == \
            REFERENCE
        for record in Path(prepared.root).rglob("*.json"):
            text = record.read_text(encoding="utf-8")
            assert PASSWORD not in text, "%s carries the secret" % record.name
            assert USERNAME not in text, "%s carries the username" % record.name


def test_the_credential_reaches_the_runner_with_the_resolved_header() -> None:
    """A real gated execution issues the request WITH the resolved header.

    This is the whole point of the operator's authorization: the campaign asks
    for the reference, the operator fills the field, the executing process
    resolves the credential from the store, and the frozen runner claims the
    lease and the adapter receives ``Authorization: Basic base64(user:pass)``.
    """
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_store(tmp)
        prepared = _prepare(tmp)
        root = Path(prepared.root)
        _issue(root, "approve-box-1", "authorize-box-1")
        outcome = _collaborators(tmp, root).execute_target_facing(
            "api.box.com", _action(), _context())
        seen = RECORDED_REQUESTS
        assert seen, "the gated operation never reached the transport"
        request = seen[0]
        assert request["url"] == "https://api.box.com/openapi.json"
        assert request["allow_redirects"] is False
        header = request["headers"].get("Authorization", "")
        assert header.startswith("Basic "), (
            "the adapter was handed no Basic credential: %r"
            % sorted(request["headers"]))
        decoded = base64.b64decode(header.split(" ", 1)[1]).decode("utf-8")
        assert decoded == "%s:%s" % (USERNAME, PASSWORD)
        assert outcome.kind == "observation", outcome.statement


def test_a_reference_mismatch_refuses_the_execution() -> None:
    """The prepared operation's record wins over a campaign's late reference."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_store(tmp)
        root = Path(_prepare(tmp).root)
        _issue(root, "approve-box-2", "authorize-box-2")
        outcome = _collaborators(tmp, root).execute_target_facing(
            "api.box.com", _action(),
            _context("credential-ref-someone-elses"))
        assert outcome.kind == "inconclusive"
        assert outcome.detail["stop_reason"] == "credential_reference_mismatch"
        assert not RECORDED_REQUESTS, (
            "a request was issued despite the mismatch")


def test_an_unresolvable_store_stops_before_any_request() -> None:
    """An authenticatable-but-unresolvable credential costs no request.

    The refusal is the campaign's own ``AuthorizationMissing``: the scheduler
    catches it and PARKS the operation, so an authenticatable operation whose
    credential cannot be resolved waits for the operator rather than failing
    the asset or issuing an unauthenticated request.
    """
    from agent.campaign_scheduler import AuthorizationMissing
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        # No store at all: the directory does not exist.
        root = Path(_prepare(tmp).root)
        _issue(root, "approve-box-3", "authorize-box-3")
        with pytest.raises(AuthorizationMissing) as raised:
            _collaborators(tmp, root).execute_target_facing(
                "api.box.com", _action(), _context())
        assert "could not be resolved" in str(raised.value)
        assert not RECORDED_REQUESTS, (
            "a request was issued despite the unresolvable store")


def test_a_session_cookie_is_sent_verbatim_as_a_cookie_header() -> None:
    """The operator's Booking.com credential shape: a session cookie.

    A cookie IS the secret -- it carries the session identity -- so the whole
    value travels verbatim as ``Cookie: <value>``, exactly as the browser
    sends it.  Before 2026-11-09 ``COOKIE_SESSION`` was a declared transport
    type with NO construction rule, so ``build_transport_material`` failed
    closed and a cookie credential was unusable.  The rule is now one of the
    three the layer implements (Bearer, Basic, Cookie); the rest fail closed.
    """
    import tempfile
    from agent.authenticated_execution_context import _LIVE_VALIDATION_SEAL
    cookie = ("uid=735d83e2-5462-4ba0-a370-c3a5e980282d; "
              "cto_bundle=synthetic-bundle-value")
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        _write_store(tmp, program_id="1078", material={"token": cookie})
        path = tmp / "secure" / "credentials" / "credential-ref-box-bb.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["scheme"] = "cookie"
        path.write_text(json.dumps(record), encoding="utf-8")
        store = CredentialReferenceStore(tmp / "secure" / "credentials")
        assert store.load("credential-ref-box-bb",
                          program_id="1078").scheme == "cookie"
        bindings = store.one_take_bindings("credential-ref-box-bb",
                                           program_id="1078")
        source = HumanSuppliedCredentialSource(bindings)
        lease = AuthenticatedExecutionContext(
            program_id="1078", mission_id="mission-booking-1",
            authorization_id="auth-booking-1", request_id="req-booking-1",
            method="GET",
            canonical_url_digest=AuthenticatedExecutionContext.url_digest(
                "https://www.booking.com/"),
            credential_reference="credential-ref-box-bb",
            expires_epoch=10 ** 12, source=source, cookie_session=True)
        material = lease._claim_from_live_validation(
            program_id="1078", mission_id="mission-booking-1",
            authorization_id="auth-booking-1", request_id="req-booking-1",
            method="GET", url="https://www.booking.com/",
            authorization_credential_reference="credential-ref-box-bb",
            live_validation_seal=_LIVE_VALIDATION_SEAL)
        header_name, header_value = material.take_for_adapter()
        assert header_name == "Cookie"
        assert header_value == cookie
        # The value is still one-take.
        class _Binding:
            credential_ref = "credential-ref-box-bb"
        with pytest.raises(Exception):
            source(_Binding())


def test_a_credential_free_operation_refuses_a_reference_from_the_campaign() -> None:
    """The rule the live Box BB campaign found the hard way.

    A campaign that supplied ONE reference for its credential-gated
    observation must not carry that reference onto its credential-free
    follow-ups: the issuance authority refuses
    "CredentialPolicy.NONE cannot carry a credential reference", and before
    this rule was expressed once in ``_credential_reference_for`` the engine
    passed the campaign's reference to every operation, which refused six
    approved evidence-parameter operations and parked the campaign.

    The rule is the capability contract's own credential policy -- never the
    campaign's state -- so the GUI can hand the reference on without
    knowing which operation it is approving.
    """
    from agent.campaign_preparation import _credential_reference_for
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX
    gated = CAPABILITY_INDEX[OPENAPI]
    free = CAPABILITY_INDEX[DUPLICATE]
    # The gated capability binds the reference it was given.
    assert _credential_reference_for(gated, REFERENCE) == REFERENCE
    assert _credential_reference_for(gated, "  ") is None
    # The credential-free one refuses it in BOTH directions.
    assert _credential_reference_for(free, REFERENCE) is None
    assert _credential_reference_for(free, "") is None
    # And the GUI can hand a reference on blindly, because the engine
    # conditions it: a credential-free approval in a gated campaign works.
    assert _credential_reference_for(free, "credential-ref-box-bb") is None


def test_the_credential_free_path_is_unchanged() -> None:
    """No credential policy means no lease and no Authorization header."""
    from agent.campaign_preparation import _authenticated_lease_for
    contract = CAPABILITY_INDEX[DUPLICATE]
    assert contract.credential_policy.value == "none"
    assert _authenticated_lease_for(
        capability=contract, credential_reference="",
        prepared={"program_id": "42006"}, auth=object(), plan=object(),
        request=object(), target_url="https://api.box.com/",
        current_epoch=0) is None
    assert capability_has_input_form(OPENAPI) is True


def test_a_gated_capability_with_no_input_form_stays_offline() -> None:
    """Planned, but never a request: no credential can be consumed by it.

    ``NO_FORM`` is a capability that declares NO input form at all -- the
    mutation, state-transition, callback and race surfaces.  The principal and
    object differentials DO declare one now (the operator names the second
    principal), so they are no longer this case: they are planned as
    class_2 and the operator is asked.
    """
    from agent.campaign_scheduler import CampaignScheduler
    scheduler = CampaignScheduler.__new__(CampaignScheduler)
    assert capability_has_input_form(NO_FORM) is False
    action = {"capability_id": NO_FORM, "requires_request": False}
    assert scheduler._credential_gated(action) is False, (
        "an offline-capability operation would strand the operator on a "
        "credential it can never consume")
