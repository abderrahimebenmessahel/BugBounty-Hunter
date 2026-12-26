"""Every credential transport shape, from the store to the wire, measured.

The operator's question was whether principal identity actually reaches the
runner for every supported authentication type.  This file answers it with the
real chain, not with a unit assertion: for each shape the credential layer
supports, a REAL store record, a REAL one-take lease and the REAL frozen adapter
are exercised, and the headers that would have gone on the wire are recorded.

The chain is the production one, link by link:
    CredentialReferenceStore.one_take_bindings
    -> HumanSuppliedCredentialSource
    -> AuthenticatedExecutionContext._claim_from_live_validation
    -> build_transport_material
    -> _AuthenticatedTransportPermit
    -> ControlledEvidenceExecutor.collect_authenticated_evidence
    -> HttpGetEvidenceAdapter._collect_evidence -> requests.get (shadowed)

What this file locks in:

* the four shapes the frozen adapter accepts are the four that reach the
  transport, and the headers they carry are the ones the scheme demands;
* the cookie shape produces the CORRECT header (``Cookie: <value>``, built by
  ``build_transport_material``'s COOKIE_SESSION rule) and the frozen adapter
  carries it, because the adapter accepts the adapter's own FIXED set of header
  names (``Authorization`` for Bearer/Basic, ``Cookie`` for a session cookie) --
  the 2026-11-15 re-pin recorded in the manifest with the operator's decision;
* every OTHER header name is still refused: the fixed set is not a free-form
  channel, and a caller cannot smuggle a header the permit does not name;
* every link stays one-take: a permit handed to the adapter cannot be claimed
  again, and a second claim needs a second lease.

Nothing here sends a packet: ``requests.get`` is shadowed for the whole module
and records the headers it was handed.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authenticated_execution_context import (  # noqa: E402
    AuthenticatedExecutionContext, _LIVE_VALIDATION_SEAL)
from agent.approval_gate import AuthorizationDecision, DecisionType  # noqa: E402
from agent.controlled_evidence import ControlledEvidenceExecutor  # noqa: E402
from agent.controlled_execution import (  # noqa: E402
    ControlledOperationCategory, ControlledResearchRequest)
from agent.credential_reference_store import CredentialReferenceStore  # noqa: E402
from agent.credential_source_production import HumanSuppliedCredentialSource  # noqa: E402
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter  # noqa: E402
from agent.research_planning import EvidenceReference, EvidenceType  # noqa: E402
from ingestion.transport import PROVENANCE_TOKEN_FACTORY  # noqa: E402
from models.scope import AssetType, Scope, ScopeAsset  # noqa: E402
from scope_validator import ScopeValidator  # noqa: E402

PROGRAM = "matrix-fixture"
HOST = "matrix.example.test"
TARGET = "https://matrix.example.test/"

#: (shape, store-declared scheme, material, lease kwargs)
#: The store's 'basic' scheme always demands BOTH username and password, so the
#: two shapes that are not a plain username:password pair -- the key-as-username
#: Basic form and the app-id/app-secret pair -- arrive as token-shaped records
#: and the lease assembles the Basic payload itself.
SHAPES: Tuple[Tuple[str, str, Dict[str, str], Dict[str, Any]], ...] = (
    ("bearer", "bearer", {"token": "synthetic-bearer-token"}, {}),
    ("basic_payload", "basic",
     {"username": "probe-user@example.invalid",
      "password": "synthetic-fixture-password"}, {"basic_payload": True}),
    ("cookie", "cookie", {"token": "uid=synthetic; cto_bundle=synthetic"},
     {"cookie_session": True}),
    ("basic_username_only", "bearer", {"token": "synthetic-key-as-username"},
     {"basic_username_only": True}),
    ("basic_password_second_ref", "bearer", {"token": "synthetic-app-id"}, {}),
)

SENT: List[Dict[str, Any]] = []


@pytest.fixture(autouse=True)
def _shadowed_transport(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shadow ``requests.get`` for every test in this module, structurally.

    The transport error this produces is the SAME class a real connection
    failure raises, so the adapter's own authenticated-transport path runs and a
    shape's fate is reported exactly as the engine would report it.
    """
    import requests
    import agent.http_get_evidence_adapter as adapter_module

    def _recorded_get(url: str, **kwargs: Any) -> Any:
        SENT.append({"url": url, "headers": dict(kwargs.get("headers") or {}),
                     "allow_redirects": bool(kwargs.get("allow_redirects"))})
        raise requests.exceptions.ConnectionError(
            "network is blocked by the test socket guard")

    monkeypatch.setattr(adapter_module.requests, "get", _recorded_get)
    SENT.clear()
    yield
    SENT.clear()


def _program_scope() -> Scope:
    return Scope(program_id=PROGRAM, in_scope=(ScopeAsset(HOST, AssetType.DOMAIN),),
                 out_of_scope=(), allowed_types=(), restrictions=(),
                 testing_limitations=(), notes="matrix", source="test",
                 last_validated="", semantics_version=2)


def _controlled_request() -> ControlledResearchRequest:
    return ControlledResearchRequest(
        request_id="req-matrix", bounded_plan_id="plan-matrix",
        program_id=PROGRAM, decision=DecisionType.APPROVED, reviewer="matrix",
        decision_rationale="matrix",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="matrix", title="matrix", description="matrix",
        category="security_test_execution", priority="low", rationale="matrix",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={}, evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=TARGET, program_id=PROGRAM)],
        authorized_scope_summary=TARGET, applicable_restrictions=["read only"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", request_id="req-matrix"))


def _write_store(store_dir: Path, reference: str, scheme: str,
                 material: Dict[str, str]) -> None:
    store_dir.mkdir(parents=True, exist_ok=True)
    (store_dir / ("%s.json" % reference)).write_text(json.dumps({
        "credential_ref": reference, "program_id": PROGRAM, "scheme": scheme,
        "material": material, "stored_at": "2026-11-15",
        "note": "synthetic matrix material, never a real credential"}),
        encoding="utf-8")


def _lease_for(reference: str, lease_kwargs: Dict[str, Any], store_dir: Path,
               second_ref: Optional[str] = None) -> AuthenticatedExecutionContext:
    store = CredentialReferenceStore(store_dir)
    bindings = store.one_take_bindings(reference, program_id=PROGRAM)
    if second_ref:
        bindings.update(store.one_take_bindings(second_ref, program_id=PROGRAM))
    source = HumanSuppliedCredentialSource(bindings)
    kwargs = {"basic_password_credential_reference": second_ref} if second_ref else {}
    return AuthenticatedExecutionContext(
        program_id=PROGRAM, mission_id="msn-matrix", authorization_id="lauth-matrix",
        request_id="req-matrix", method="GET",
        canonical_url_digest=AuthenticatedExecutionContext.url_digest(TARGET),
        credential_reference=reference, expires_epoch=int(time.time()) + 600,
        source=source, **kwargs, **lease_kwargs)


def _claim(lease: AuthenticatedExecutionContext):
    return lease._claim_from_live_validation(
        program_id=PROGRAM, mission_id="msn-matrix",
        authorization_id="lauth-matrix", request_id="req-matrix",
        method="GET", url=TARGET,
        authorization_credential_reference=lease.credential_reference,
        live_validation_seal=_LIVE_VALIDATION_SEAL)


def _executor() -> ControlledEvidenceExecutor:
    validator = ScopeValidator()
    validator.load_scope(_program_scope())
    return ControlledEvidenceExecutor(
        adapters=[HttpGetEvidenceAdapter(scope_validator=validator)], retention=None)


def _run_shape(shape: str, scheme: str, material: Dict[str, str],
               lease_kwargs: Dict[str, Any], store_dir: Path) -> Dict[str, Any]:
    """One shape end to end, with the transport shadowed.

    ``SENT`` is cleared before the run, so the shape's own transport call -- if
    the adapter carries it that far -- is the only entry it leaves behind.
    """
    second_ref = ("credential-ref-%s-secret" % shape.replace("_", "-")
                  if shape == "basic_password_second_ref" else None)
    reference = "credential-ref-%s" % shape.replace("_", "-")
    _write_store(store_dir, reference, scheme, material)
    if second_ref:
        _write_store(store_dir, second_ref, "bearer",
                     {"token": "synthetic-app-secret"})
    store = CredentialReferenceStore(store_dir)

    permit = _claim(_lease_for(reference, lease_kwargs, store_dir, second_ref))
    SENT.clear()
    result, _ = _executor().collect_authenticated_evidence(
        _controlled_request(), authenticated_permit=permit)
    status = getattr(result, "status", None)
    reason = str(getattr(result, "status_rationale", "") or "")

    # A second lease for the header inspection: the permit above is burned.
    permit_b = _claim(_lease_for(reference, lease_kwargs, store_dir, second_ref))
    header_name, header_value = permit_b.take_for_adapter()
    return {"shape": shape, "effective_scheme": store.load(
                reference, program_id=PROGRAM).scheme,
            "header_name": header_name, "header_value": header_value,
            "status": getattr(status, "value", status), "reason": reason,
            "reached_transport": bool(SENT),
            "sent": (SENT[0] if SENT else {})}


@pytest.fixture
def store_dir(tmp_path: Path) -> Path:
    return tmp_path / "credentials"


# -- 1. what each shape produces, and where it gets to ----------------------- #


@pytest.mark.parametrize("shape,scheme,material,kwargs",
                         [(s[0], s[1], s[2], s[3]) for s in SHAPES],
                         ids=[s[0] for s in SHAPES])
def test_the_header_each_shape_produces(store_dir: Path, shape, scheme, material,
                                        kwargs) -> None:
    """The credential layer builds the right header for every shape."""
    outcome = _run_shape(shape, scheme, material, kwargs, store_dir)
    if shape == "cookie":
        assert outcome["header_name"] == "Cookie", outcome
        assert outcome["header_value"] == "uid=synthetic; cto_bundle=synthetic"
    else:
        assert outcome["header_name"] == "Authorization", outcome
        assert outcome["header_value"].startswith(("Bearer ", "Basic ")), outcome


def test_the_four_non_cookie_shapes_reach_the_transport(store_dir: Path) -> None:
    """Bearer and the three Basic constructions are carried by the adapter."""
    non_cookie = [s for s in SHAPES if s[0] != "cookie"]
    for shape, scheme, material, kwargs in non_cookie:
        outcome = _run_shape(shape, scheme, material, kwargs, store_dir)
        assert outcome["reached_transport"], (
            "%s never reached the transport: %s" % (shape, outcome["reason"]))
        assert outcome["status"] == "failed", outcome  # the shadowed connection
        assert "AUTH_TRANSPORT_ERROR" in outcome["reason"], outcome


def test_the_cookie_shape_is_carried_by_the_frozen_adapter(
        store_dir: Path) -> None:
    """The cookie header is CORRECT and now CARRIED.

    The 2026-11-15 re-pin (recorded in the manifest with the operator's decision)
    extends the adapter's fixed set from ``{Authorization}`` to
    ``{Authorization, Cookie}``.  The property it defended -- that a caller
    cannot attach an arbitrary header name or value -- is preserved: the name is
    fixed by ``build_transport_material`` and the value arrives only through the
    one-take permit, as with ``Origin``, ``X-HackerOne-Research`` and
    ``privy-app-id``.  This test locks the accepted shape and, below, the
    refused one.
    """
    outcome = _run_shape("cookie", "cookie",
                         {"token": "uid=synthetic; cto_bundle=synthetic"},
                         {"cookie_session": True}, store_dir)
    assert outcome["header_name"] == "Cookie", outcome
    assert outcome["reached_transport"], (
        "the frozen adapter no longer carries the fixed Cookie header: %s"
        % outcome["reason"])
    assert outcome["status"] == "failed", outcome  # the shadowed connection
    sent = outcome["sent"]["headers"]
    assert sent.get("Cookie") == "uid=synthetic; cto_bundle=synthetic", sent


def test_a_header_outside_the_fixed_set_cannot_even_be_constructed() -> None:
    """The fixed set is not a free-form channel -- and it is enforced first.

    Widening the adapter's accepted set to include ``Cookie`` could in principle
    have opened a general header channel.  It did not, because the transport
    material that reaches the adapter cannot be BUILT with any other name:
    ``CredentialTransportMaterial`` validates the header name against the
    transport type's own fixed construction rule, at construction.  The
    adapter's check is defence in depth behind that.
    """
    import pytest
    from agent.credential_resolution import (
        CredentialResolutionError, CredentialTransportMaterial,
        CredentialTransportType)

    for transport_type in (CredentialTransportType.COOKIE_SESSION,
                           CredentialTransportType.BEARER_TOKEN,
                           CredentialTransportType.BASIC_AUTH):
        with pytest.raises(CredentialResolutionError):
            CredentialTransportMaterial(
                transport_type=transport_type,
                header_name="X-Attacker-Chosen",
                header_value="smuggled")
        with pytest.raises(CredentialResolutionError):
            CredentialTransportMaterial(
                transport_type=transport_type, header_name="",
                header_value="")

    # And an unknown transport type has no rule at all: fail closed.
    with pytest.raises(CredentialResolutionError):
        CredentialTransportMaterial(
            transport_type="something_new",
            header_name="Authorization", header_value="Bearer x")


def test_the_adapter_still_refuses_a_permit_with_a_foreign_header_name() -> None:
    """Defence in depth: the adapter's own check refuses what the layer allows.

    The material layer guarantees the name, so this can only be built by
    bypassing that guarantee deliberately -- which is exactly what a regression
    in the layer would look like, and the adapter must still refuse it.
    """
    from agent.authenticated_execution_context import (
        _PERMIT_SEAL, _AuthenticatedTransportPermit)
    from agent.credential_resolution import (
        CredentialTransportMaterial, CredentialTransportType)

    # Build a legal material, then change only the header name, simulating a
    # material that bypassed its own construction rule.
    legal = CredentialTransportMaterial(
        transport_type=CredentialTransportType.COOKIE_SESSION,
        header_name="Cookie", header_value="uid=synthetic")
    object.__setattr__(legal, "header_name", "X-Attacker-Chosen")
    permit = _AuthenticatedTransportPermit(legal, _PERMIT_SEAL)

    result, _ = _executor().collect_authenticated_evidence(
        _controlled_request(), authenticated_permit=permit)
    status = getattr(result, "status", None)
    reason = str(getattr(result, "status_rationale", "") or "")
    assert getattr(status, "value", status) == "blocked", reason
    assert "fixed Authorization or Cookie header" in reason, reason
    assert not SENT, SENT


def test_every_transport_call_is_recorded_and_expected(store_dir: Path) -> None:
    """The shadow is structural: the only 'connection' is the recorded one.

    A shape either carries one call the probe recorded with exactly the header
    its scheme demands, or carries none.  There is no third possibility -- an
    unrecorded packet -- because the recorded ``requests.get`` and the socket
    guard are the only ways out.
    """
    for shape, scheme, material, kwargs in SHAPES:
        outcome = _run_shape(shape, scheme, material, kwargs, store_dir)
        # Every shape in the matrix is carried by the frozen adapter now: the
        # fixed set is {Authorization, Cookie} and the matrix is exactly those
        # two names.
        assert outcome["reached_transport"] is True, outcome
        sent = outcome["sent"]
        assert sent["allow_redirects"] is False, sent
        name = outcome["header_name"]
        assert name in ("Authorization", "Cookie"), (name, outcome)
        assert sent["headers"].get(name) == outcome["header_value"], (name, sent)


# -- 2. cookie COMPONENTS are redacted, not only the joined value ------------ #


def test_a_cookie_component_echoed_by_the_target_is_redacted(
        store_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A session cookie is a LIST, and every component is secret.

    The first cookie redaction scrubbed only the joined header value, so a
    component the target echoed straight back -- a consent id, a WAF token, a
    session id -- was durably retained in the evidence.  That is exactly what a
    leak scan over the live differential's retained evidence found, and the
    Basic branch's own comment says why the parts matter: "the encoded form
    alone would not match it".  This test locks the component-level scrub.
    """
    import requests
    import agent.http_get_evidence_adapter as adapter_module

    # A cookie with three components, as a browser sends.
    cookie = ("uid=synthetic-user-id; session=synthetic-session-token; "
              "consent=synthetic-consent-id")
    reference = "credential-ref-redaction-probe"
    _write_store(store_dir, reference, "cookie", {"token": cookie})
    lease = _lease_for(reference, {"cookie_session": True}, store_dir)
    permit = _claim(lease)

    # A page that reflects one component's value, exactly as a consent layer,
    # a WAF challenge or an error page does.
    reflected = ("<html><body><script>var consent='synthetic-consent-id';"
                 "var token='synthetic-session-token';</script></body></html>")

    class _Reflecting:
        status_code = 200
        url = TARGET
        headers = {"Content-Type": "text/html"}

        def iter_content(self, chunk_size: int = 8192):
            yield reflected.encode("utf-8")

        def close(self) -> None:
            return None

    monkeypatch.setattr(adapter_module.requests, "get",
                        lambda url, **kw: _Reflecting())
    result, _ = _executor().collect_authenticated_evidence(
        _controlled_request(), authenticated_permit=permit)

    lines = list(getattr(result, "evidence_collected", ()) or ())
    assert lines, "the authenticated request collected no evidence lines"
    preview = "\n".join(str(line) for line in lines)
    for piece in ("synthetic-consent-id", "synthetic-session-token",
                  "synthetic-user-id"):
        assert piece not in preview, (
            "%r survived the retention redaction; the fixture had echoed it" % piece)
    # ... and the redirect/echo site is still recorded, so the observation is
    # not silently lost -- only the secret is.
    assert "consent" in preview.lower() or "[REDACTED]" in preview, preview


def test_a_short_cookie_value_does_not_shred_the_evidence(
        store_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A one-character cookie value must not be replaced everywhere.

    Redacting a component's bare VALUE is right for a token ("a session id
    echoed on its own"), and wrong for a character.  A cookie carrying
    ``bkng_prue=1`` would otherwise have every "1" in the response replaced --
    which is what the live Booking.com evidence showed: a preview reading
    ``border-radius:[REDACTED]4px`` where the page said ``14px``.  Evidence
    that has been mangled is worse than none, because it hides what the page
    actually said.  The ``name=value`` PAIR is still always redacted, so a short
    value never survives in its own context.
    """
    import requests
    import agent.http_get_evidence_adapter as adapter_module

    cookie = "bkng_prue=1; session=synthetic-session-token-1234567890"
    reference = "credential-ref-redaction-short-value"
    _write_store(store_dir, reference, "cookie", {"token": cookie})
    lease = _lease_for(reference, {"cookie_session": True}, store_dir)
    permit = _claim(lease)

    body = ("<html><body><div style=\"border-radius:14px;font-size:18px\">"
            "<h1>Request Blocked</h1><p>prue=1 and "
            "session=synthetic-session-token-1234567890</p>"
            "</body></html>")

    class _Reflecting:
        status_code = 403
        url = TARGET
        headers = {"Content-Type": "text/html"}

        def iter_content(self, chunk_size: int = 8192):
            yield body.encode("utf-8")

        def close(self) -> None:
            return None

    monkeypatch.setattr(adapter_module.requests, "get",
                        lambda url, **kw: _Reflecting())
    result, _ = _executor().collect_authenticated_evidence(
        _controlled_request(), authenticated_permit=permit)

    preview = "\n".join(str(line) for line in
                         (getattr(result, "evidence_collected", ()) or ()))
    assert preview, "no evidence lines were produced"
    # The page's own content survives intact ...
    assert "border-radius:14px" in preview, preview[:300]
    assert "<h1>Request Blocked</h1>" in preview, preview[:300]
    assert "font-size:18px" in preview, preview[:300]
    # ... and the credential's parts do not.
    assert "synthetic-session-token-1234567890" not in preview, preview[:300]
    assert "session=synthetic-session-token-1234567890" not in preview, preview[:300]


def test_a_percent_encoded_cookie_component_is_redacted_when_decoded(
        store_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A page that echoes a cookie part DECODED must not get it back.

    The consent id that leaked in the live differential lives inside a
    percent-encoded cookie value -- "consentId%3D77d7c905-..." -- and the
    page echoed it DECODED, as "consentId=77d7c905-...".  Redacting only the
    encoded form therefore missed it, and the id survived into a retained
    artifact.  The decoded form, and the parts of it, are redacted too.
    """
    import requests
    import agent.http_get_evidence_adapter as adapter_module

    encoded = ("consentedAt%3D2026-11-09T13%3A39%3A39.312Z"
               "%26consentId%3D77d7c905-0d32-46e2-92db-29e2965ade61")
    cookie = "pcm_consent=" + encoded
    reference = "credential-ref-redaction-encoded"
    _write_store(store_dir, reference, "cookie", {"token": cookie})
    lease = _lease_for(reference, {"cookie_session": True}, store_dir)
    permit = _claim(lease)

    body = ("<html><body><script>var consent='consentId="
            "77d7c905-0d32-46e2-92db-29e2965ade61';</script>"
            "<p>the encoded form too: " + encoded + "</p></body></html>")

    class _Reflecting:
        status_code = 200
        url = TARGET
        headers = {"Content-Type": "text/html"}

        def iter_content(self, chunk_size: int = 8192):
            yield body.encode("utf-8")

        def close(self) -> None:
            return None

    monkeypatch.setattr(adapter_module.requests, "get",
                        lambda url, **kw: _Reflecting())
    result, _ = _executor().collect_authenticated_evidence(
        _controlled_request(), authenticated_permit=permit)

    preview = "\n".join(str(line) for line in
                         (getattr(result, "evidence_collected", ()) or ()))
    assert preview, "no evidence lines were produced"
    assert "77d7c905-0d32-46e2-92db-29e2965ade61" not in preview, preview[:300]
    assert "consentId=" not in preview, preview[:300]
    # ... and the page's own content is intact.
    assert "<html><body>" in preview, preview[:200]


# -- 3. a cookie's component values are never in the durable artifacts ------- #


def test_no_cookie_component_reaches_a_durable_artifact(
        store_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The redaction covers what the pipeline WRITES, not only the preview.

    The leak that motivated the component split was in
    ``discovered_parameters``' ``response_body_preview`` -- a downstream writer
    that holds the preview the adapter produced.  This test drives the full
    capture path and scans the resulting record.
    """
    from agent.campaign_preparation import (
        AssetEvidence, ScopeEvidence, execute_authorized_operation,
        issue_operation, prepare_campaign)

    cookie = ("uid=synthetic-user-id; session=synthetic-session-token; "
              "consent=synthetic-consent-id")
    reference = "credential-ref-redaction-artifact"
    _write_store(store_dir, reference, "cookie", {"token": cookie})

    program = {"program_id": "matrix-fixture", "name": "Redaction Fixture",
               "platform": "other", "url": "",
               "last_reviewed": "2026-11-17T00:00:00Z", "status": "active",
               "reward": {"currency": "USD", "min_reward": None,
                          "max_reward": None, "has_bounty": False},
               "restrictions": ["read only"],
               "scope": {"program_id": "matrix-fixture", "semantics_version": 2,
                         "in_scope": [{"value": "matrix.example.test",
                                       "asset_type": "url"}],
                         "out_of_scope": [], "testing_limitations": [],
                         "restrictions": []}}
    path = store_dir / "programs" / "matrix-fixture.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(program), encoding="utf-8")
    evidence = ScopeEvidence(
        program_id="matrix-fixture", handle="redaction", team="Redaction",
        offers_bounties=False, retrieved_utc="2026-11-17T00:00:00+00:00",
        source="fixture", assets=(AssetEvidence(
            asset="matrix.example.test", asset_type="url",
            eligible_for_bounty=False, instruction=""),))
    prepared = prepare_campaign(
        data_dir=store_dir / "data", program=program, program_path=path,
        evidence=evidence, capability_id="controlled_authenticated_endpoint_observation",
        target_inputs={"hostname": "matrix.example.test", "target_path": "/"},
        credential_reference=reference, current_epoch=int(time.time()))
    assert not prepared.blocked, [s.reason for s in prepared.stages
                                  if s.status != "ok"]
    root = Path(prepared.root)
    issue_operation(root, approval_reference="approve-redaction",
                    authorization_reference="authorize-redaction",
                    credential_reference=reference, issued_epoch=int(time.time()))

    reflected = ("<html><body><script>var consent='synthetic-consent-id';"
                 "var token='synthetic-session-token';</script></body></html>")

    class _Reflecting:
        status_code = 200
        url = TARGET
        headers = {"Content-Type": "text/html"}

        def iter_content(self, chunk_size: int = 8192):
            yield reflected.encode("utf-8")

        def close(self) -> None:
            return None

    import agent.http_get_evidence_adapter as adapter_module
    monkeypatch.setattr(adapter_module.requests, "get",
                        lambda url, **kw: _Reflecting())
    execute_authorized_operation(
        root, current_epoch=int(time.time()), policy_research_handle="",
        credential_reference=reference, credential_store_dir=store_dir)

    for artifact in sorted(root.rglob("*.json")):
        text = artifact.read_text(encoding="utf-8", errors="replace")
        for piece in ("synthetic-consent-id", "synthetic-session-token",
                      "synthetic-user-id", cookie):
            assert piece not in text, (
                "credential component %r reached the durable artifact %s"
                % (piece, artifact))


def test_the_permit_cannot_be_claimed_twice(store_dir: Path) -> None:
    """A permit handed to the adapter cannot be claimed again."""
    reference = "credential-ref-one-take-probe"
    _write_store(store_dir, reference, "bearer",
                 {"token": "synthetic-one-take-token"})
    permit = _claim(_lease_for(reference, {}, store_dir))
    header_name, header_value = permit.take_for_adapter()
    assert header_name == "Authorization" and header_value.startswith("Bearer ")
    with pytest.raises(Exception):
        permit.take_for_adapter()


def test_a_second_claim_needs_a_second_lease(store_dir: Path) -> None:
    """The one-take chain is per-lease, so a differential is two leases."""
    reference = "credential-ref-two-lease-probe"
    _write_store(store_dir, reference, "bearer",
                 {"token": "synthetic-two-lease-token"})
    first = _lease_for(reference, {}, store_dir)
    second = _lease_for(reference, {}, store_dir)
    assert first is not second
    assert first.credential_reference == second.credential_reference
    _claim(first).take_for_adapter()
    name, value = _claim(second).take_for_adapter()
    assert (name, value) == ("Authorization", "Bearer synthetic-two-lease-token")


def test_the_source_is_spent_after_one_resolution(store_dir: Path) -> None:
    """The resolution source burns the value, so nothing can re-read it."""
    reference = "credential-ref-spent-source-probe"
    _write_store(store_dir, reference, "bearer", {"token": "synthetic-spent-token"})
    store = CredentialReferenceStore(store_dir)
    source = HumanSuppliedCredentialSource(
        store.one_take_bindings(reference, program_id=PROGRAM))

    class _Binding:
        credential_ref = reference

    assert source(_Binding()) == "synthetic-spent-token"
    with pytest.raises(Exception):
        source(_Binding())