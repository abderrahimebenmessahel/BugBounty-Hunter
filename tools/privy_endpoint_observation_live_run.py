"""LIVE execution of one authorized own-account endpoint observation for privy-bbp 73506.

Executes EXACTLY ONE authorized GET of one program-documented endpoint under the
operator's own credential, requesting ONLY the caller's own resources.  This is
the A->A cell of the principal matrix: the same principal owns the credential and
every resource identifier in the request.

The target must be named by the program's own documentation.  The runner refuses
any endpoint template that is absent from the acquired inventory, and refuses any
method the program does not document for that template.  A templated path
(/v1/accounts/{account_id}) is only requested with identifiers the operator
declares to be their own, obtained legitimately from a documented listing
endpoint -- never guessed, enumerated, or brute-forced.

Credential handling: the Bearer value is read ONLY from the PRIVY_BEARER_TOKEN
environment variable.  It is never printed, logged, persisted, or echoed.  The
script asserts its absence from every artifact the chain produces before exiting.

Budget: 1 request.  No retries: a failed request is a failed observation.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.approval_gate import AuthorizationDecision, DecisionType  # noqa: E402
from agent.authenticated_execution_context import AuthenticatedExecutionContext  # noqa: E402
from agent.authorized_operation_capabilities import CAPABILITY_INDEX  # noqa: E402
from agent.campaign_authorization_envelope import (  # noqa: E402
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.campaign_manager import CampaignManager  # noqa: E402
from agent.controlled_execution import (ControlledOperationCategory,  # noqa: E402
                                         ControlledResearchRequest)
from agent.controlled_evidence import ControlledEvidenceExecutor  # noqa: E402
from agent.credential_source_production import HumanSuppliedCredentialSource  # noqa: E402
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter  # noqa: E402
from agent.live_authorization import (CredentialPolicy, RedirectPolicy,  # noqa: E402
                                      validate_live_authorization)
from agent.live_evidence_retention import LiveEvidenceRetention  # noqa: E402
from agent.live_validation import LiveValidationRunner, LiveValidationStatus  # noqa: E402
from agent.mission_control import (MissionPlan, MissionProvenance,  # noqa: E402
                                   MissionStateEnum, create_live_mission_state,
                                   derive_mission_id, transition_mission_state)
from agent.observed_links import ObservedLinkStore  # noqa: E402
from agent.phase64_campaign_integrity import scope_fingerprint  # noqa: E402
from agent.research_planning import EvidenceReference, EvidenceType  # noqa: E402
from ingestion.transport import PROVENANCE_TOKEN_FACTORY  # noqa: E402
from models.scope import Scope  # noqa: E402
from scope_validator import ScopeValidator  # noqa: E402

PROGRAM_ID = "73506"
HANDLE = "privy-bbp"
# The authorization hostname is derived from the exact target the mission
# binds, not hardcoded: the documented server base for /v1/* is
# api.privy.io while the schema document is served from
# dashboard.privy.io, and LiveValidation refuses a mission whose target
# does not bind the authorization hostname.  Pinning a constant here would
# either defeat that check or refuse the documented host.
HOSTNAME_DASHBOARD = "dashboard.privy.io"
CAPABILITY_ID = "controlled_authenticated_endpoint_observation"
CREDENTIAL_REFERENCE = "credential-ref-privy-bearer-003"
# Privy's documented scheme for /v1/* is HTTP Basic with the app id as the
# username and the app secret as the password (docs.privy.io/api-reference,
# appSecretAuth).  The app secret resolves through the SAME one-take source as
# the dashboard Bearer, under its own opaque reference.
APP_SECRET_CREDENTIAL_REFERENCE = "credential-ref-privy-app-secret-001"
CAMPAIGN_ROOT = ROOT / "data" / "campaign_privy" / os.environ.get(
    "PRIVY_CAMPAIGN_RUN_ID", "v1_endpoint_observation")

ISSUED_EPOCH = int(time.time())
EXPIRATION_EPOCH = ISSUED_EPOCH + 3600
LEASE_EXPIRATION_EPOCH = ISSUED_EPOCH + 600

CAPABILITY = CAPABILITY_INDEX[CAPABILITY_ID]


def _credential() -> str:
    value = os.environ.get("PRIVY_BEARER_TOKEN", "")
    if not value.strip():
        raise SystemExit("PRIVY_BEARER_TOKEN is not set; refusing to run")
    return value.strip()


def _documented_app_id() -> str:
    """The operator's own app id, which the program documents as a fixed
    request header.

    The live API rejects the Bearer alone with 400
    missing_or_invalid_privy_app_id and names the header it requires.  The app
    id is a non-secret identifier the operator holds legitimately (their own
    Privy app), not a credential: it enters as an operator-declared value on a
    fixed-name header channel, never alongside the one-take Bearer material.
    """
    value = os.environ.get("PRIVY_APP_ID", "").strip()
    if not value:
        raise SystemExit(
            "PRIVY_APP_ID is not set; the program documents the privy-app-id "
            "request header and the live API rejects the credential without it")
    return value


def _documented_app_secret() -> str | None:
    """The operator's own app secret, which the program documents as the HTTP
    Basic password alongside the app id username.

    The live /v1/* API answers a Bearer dashboard session plus the app id
    header with 401 {"error":"Invalid app ID or app secret."}, and Privy's own
    API reference documents the appSecretAuth scheme: Basic auth with the app
    id as username and the app secret as password.  The app secret IS secret
    material: it is read ONLY from PRIVY_APP_SECRET, resolved through the same
    one-take HumanSuppliedCredentialSource as the Bearer, and never printed,
    logged, persisted, or placed in the serialized test_parameters.  Absent is
    absent: the runner does not guess, derive, or substitute a value.
    """
    value = os.environ.get("PRIVY_APP_SECRET", "").strip()
    return value or None


def _template_and_target() -> tuple[str, str, dict[str, str]]:
    """The documented template, the exact target URL, and the operator's own
    identifier substitutions for every placeholder in the template.

    PRIVY_ENDPOINT_TEMPLATE   e.g. /v1/accounts/{account_id}
    PRIVY_ENDPOINT_TARGET     e.g. https://dashboard.privy.io/v1/accounts/acc-own
    PRIVY_OWN_IDENTIFIERS     JSON object {placeholder: own value} -- may be {}
    PRIVY_IDENTIFIER_SOURCE   free-text declaration of how the operator obtained
                              the identifiers legitimately (required when the
                              template carries placeholders)
    """
    template = os.environ.get("PRIVY_ENDPOINT_TEMPLATE", "").strip()
    target = os.environ.get("PRIVY_ENDPOINT_TARGET", "").strip()
    if not template or not target:
        raise SystemExit(
            "PRIVY_ENDPOINT_TEMPLATE and PRIVY_ENDPOINT_TARGET are both required; "
            "the endpoint must be named by the program's own documentation")
    raw_ids = os.environ.get("PRIVY_OWN_IDENTIFIERS", "{}").strip() or "{}"
    try:
        own_ids = {str(k): str(v) for k, v in json.loads(raw_ids).items()}
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise SystemExit("PRIVY_OWN_IDENTIFIERS must be a JSON object") from exc
    if template.count("{") != len(own_ids):
        raise SystemExit(
            "the template carries %d placeholder(s) but %d own identifier(s) were "
            "supplied; every placeholder must be substituted with an identifier "
            "the operator holds legitimately, and no extra identifier is accepted"
            % (template.count("{"), len(own_ids)))
    if "{" in template and not os.environ.get("PRIVY_IDENTIFIER_SOURCE", "").strip():
        raise SystemExit(
            "PRIVY_IDENTIFIER_SOURCE is required for a templated endpoint: declare "
            "how the operator obtained the identifiers legitimately (for example, "
            "the documented listing endpoint that returned them)")
    # The target path must be the template with exactly the declared substitutions.
    expected = template
    for placeholder, own_value in sorted(own_ids.items()):
        if not placeholder.strip() or not own_value.strip():
            raise SystemExit("an empty placeholder or identifier is refused")
        expected = expected.replace("{%s}" % placeholder, own_value)
    target_path = urlsplit(target).path or "/"
    if expected != target_path:
        raise SystemExit(
            "the target path does not equal the documented template with the "
            "declared substitutions; an undocumented or partly-substituted "
            "endpoint is refused")
    return template, target, own_ids


def _documented_operations() -> dict[str, list[str]]:
    """The program-documented templates and methods from the acquired inventory.

    Methods are mandatory, not inferred: a shapes-only inventory cannot tell a
    GET endpoint from a POST-only one, and observing a method the program does
    not document is forbidden by the capability contract.
    """
    inventory_dir = ROOT / "data" / "campaign_privy"
    candidates = sorted(inventory_dir.glob("v*_schema_observation"),
                        reverse=True)
    for candidate in candidates:
        path = candidate / "documented_endpoint_inventory.json"
        if path.is_file():
            payload = json.loads(path.read_text(encoding="utf-8"))
            ops = payload.get("documented_operations")
            if ops:
                return {str(k): [str(m) for m in v] for k, v in ops.items()}
            raise SystemExit(
                f"{path} records path shapes but no methods; re-run the schema "
                "observation so the documented method per template is known "
                "rather than inferred")
    raise SystemExit(
        "no acquired documented_endpoint_inventory.json exists; run the schema "
        "observation first so every endpoint is named by the program's own "
        "documentation")


def _fail_closed_on_leaked_preview(server_message: str | None,
                                   secret: str) -> None:
    """Abort if the server's own response text still carries the credential.

    The adapter redacts the exact Bearer material before the preview is built,
    so reaching this guard means the redaction itself failed.  Failing closed
    keeps the leak out of the summary rather than persisting it as evidence.
    """
    if server_message and secret and secret in server_message:
        raise SystemExit(
            "FATAL: the adapter returned a body preview containing the Bearer")


def _documented_servers(inventory_dir: Path) -> tuple[str, ...]:
    """The base URLs the program documents, from the acquired inventory.

    A path template is relative to these.  Requesting a template against a host
    the program does not document is a client error that looks like an
    authorization signal, so the runner refuses it rather than recording a
    misleading observation.
    """
    for candidate in sorted(inventory_dir.glob("v*_schema_observation"),
                            reverse=True):
        path = candidate / "documented_endpoint_inventory.json"
        if path.is_file():
            payload = json.loads(path.read_text(encoding="utf-8"))
            servers = payload.get("documented_servers") or []
            return tuple(dict.fromkeys(str(s) for s in servers))
    return ()


def _safety_policy(template: str, own_ids: dict[str, str]) -> tuple:
    """The capability's own prohibitions plus this observation's operator rules.

    Every addition is a restriction, never a relaxation.
    """
    extra = {
        "must not supply any credential representation other than the single "
        "operator-supplied Bearer value for this observation",
        "must not request any resource other than the exact documented endpoint "
        f"{template}",
        "must not follow any link inside the observed response",
        "must not substitute any identifier the operator does not hold "
        "legitimately as their own",
    }
    source = os.environ.get("PRIVY_IDENTIFIER_SOURCE", "").strip()
    if source:
        extra.add("must not obtain identifiers by any means other than the "
                  "declared legitimate source: " + source)
    return tuple(sorted(set(CAPABILITY.forbidden) | extra))


def main() -> int:
    secret = _credential()
    app_id = _documented_app_id()
    app_secret = _documented_app_secret()
    template, target, own_ids = _template_and_target()
    operations = _documented_operations()
    methods = operations.get(template)
    if methods is None:
        raise SystemExit(
            f"the program's documentation does not name the template {template}; "
            "an endpoint the program does not document establishes nothing")
    if "get" not in [m.lower() for m in methods]:
        raise SystemExit(
            f"the program's documentation does not document GET for {template} "
            f"(documented methods: {', '.join(methods)}); a method the program "
            "does not document is refused")

    servers = _documented_servers(ROOT / "data" / "campaign_privy")
    target_host = urlsplit(target).hostname or ""
    if servers and not any(
            urlsplit(server).hostname == target_host for server in servers):
        raise SystemExit(
            f"the program's documentation does not name {target_host} as a "
            f"server base (documented: {', '.join(servers)}); a template "
            "requested against an undocumented host is refused")

    scope = Scope.from_dict(
        json.loads((ROOT / f"data/programs/{PROGRAM_ID}.json").read_text())["scope"])
    scope_fp = scope_fingerprint(scope)
    print("program          :", PROGRAM_ID, HANDLE)
    print("capability       :", CAPABILITY_ID, CAPABILITY.methods,
          CAPABILITY.credential_policy.value, "max_requests", CAPABILITY.max_requests)
    print("scope fingerprint:", scope_fp)
    print("documented target:", template, "methods:", ", ".join(methods))
    print("exact target     :", target)
    if own_ids:
        print("own identifiers  :", ", ".join(sorted(own_ids)),
              "(placeholders only; values never persisted)")
    print("budget           : 1 request (no retries)")
    print("documented header: privy-app-id (operator-declared app id)")
    if app_secret is not None:
        print("documented auth  : HTTP Basic (app id username + app secret "
              "password; appSecretAuth, docs.privy.io/api-reference)")
    else:
        print("documented auth  : Bearer dashboard session (no app secret "
              "supplied; /v1/* will answer 401 Invalid app ID or app secret)")

    validator = ScopeValidator()
    validator.load_scope(scope)
    if validator.validate(PROGRAM_ID, target).value != "authorized":
        raise SystemExit("scope validator refused the exact target")
    print("scope gate       : authorized (exact target)")

    # -- 1. campaign + envelope (issued from an authority, never self-issued)
    manager = CampaignManager(
        programs_dir=str(ROOT / "data" / "programs"),
        observed_links_dir=str(CAMPAIGN_ROOT / "observed_links"),
        campaigns_dir=str(CAMPAIGN_ROOT / "campaigns"),
        registry_dir=str(CAMPAIGN_ROOT / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: ISSUED_EPOCH)
    record = manager.create_campaign(
        program_id=PROGRAM_ID, capability_id=CAPABILITY_ID,
        objective="authenticated_endpoint_observation", snapshot_id="")
    approval_binding = (
        "USER-2026-09-30-OPERATOR-APPROVAL-PRIVY-ENDPOINT-LIVE-001")
    manager.record_approval_reference(record.campaign_id, approval_binding)
    authority = envelope_issuance_authority(
        authorization_reference=(
            "USER-2026-09-30-OPERATOR-AUTHORIZATION-PRIVY-ENDPOINT-LIVE-001"),
        approval_binding=approval_binding,
        issued_by="human-operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority,
        program_id=PROGRAM_ID,
        scope_fingerprint=scope_fp,
        snapshot_id="",
        authorized_targets=(target,),
        allowed_capabilities=(CAPABILITY_ID,),
        max_total_requests=1,
        per_operation_max_requests=1,
        expiration_epoch=EXPIRATION_EPOCH,
        issued_epoch=ISSUED_EPOCH,
        target_selection_rule="explicit_target_set",
        allowed_methods=("GET",),
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
        redirect_policy=RedirectPolicy.REFUSE.value,
        safety_policy=_safety_policy(template, own_ids))
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference=approval_binding)
    selection = manager.select_target(record.campaign_id, target_url=target)
    if selection.selected is None or selection.selected.target_url != target:
        raise SystemExit("campaign selector did not select the exact target")
    print("campaign         :", record.campaign_id)
    print("envelope         :", envelope.envelope_id)
    print("selected target  :", selection.selected.target_url)

    # -- 2. live authorization + mission + request + lease
    # The authorization binds the exact target's hostname so the mission's
    # target_reference and the authorization hostname agree -- the property
    # LiveValidation enforces.  A target on any other host is refused.
    auth = validate_live_authorization(
        PROGRAM_ID,
        "privy-authenticated-endpoint-observation", CAPABILITY_ID,
        urlsplit(target).hostname or HOSTNAME_DASHBOARD,
        "USER-2026-09-30-OPERATOR-AUTHORIZATION-PRIVY-ENDPOINT-LIVE-001",
        allowed_paths=(urlsplit(target).path or "/",),
        ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        credential_reference=CREDENTIAL_REFERENCE,
        human_approval_recorded=True,
        expiration_epoch=EXPIRATION_EPOCH,
        current_epoch=ISSUED_EPOCH)

    plan = MissionPlan(
        derive_mission_id(PROGRAM_ID, target, MissionProvenance.LIVE_REAL),
        PROGRAM_ID, target,
        "exact program-documented endpoint under the caller's own credential",
        MissionProvenance.LIVE_REAL,
        {"max_requests": 1, "capability": CAPABILITY_ID},
        ("operator stop",), "operator")
    mission = create_live_mission_state(plan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                MissionStateEnum.EXECUTABLE):
        mission = transition_mission_state(mission, nxt, "operator")

    request = ControlledResearchRequest(
        request_id="req-privy-endpoint-observation-live",
        bounded_plan_id=plan.mission_id,
        program_id=PROGRAM_ID, decision=DecisionType.APPROVED, reviewer="operator",
        decision_rationale="operator approved the exact documented endpoint and "
                           "the caller's own identifiers",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="envelope-issued, scope-pinned observation",
        title="Authorized own-account endpoint observation (live)",
        description="one authorized GET of one program-documented endpoint, "
                    "requesting only the caller's own resources",
        category="security_test_execution", priority="low",
        rationale="establish the endpoint authorization shape the program "
                  "documents for the caller",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "privy-authenticated-endpoint-observation",
                         "capability": CAPABILITY_ID,
                         "documented_template": template,
                         "documented_methods": tuple(methods),
                         "documented_app_id": app_id},
        evidence_references=[EvidenceReference(
            EvidenceType.SOURCE_FACT, "url", target, PROGRAM_ID)],
        authorized_scope_summary="exact documented endpoint URL",
        applicable_restrictions=["read only", "own account only", "no scope expansion"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", "privy-endpoint-observation-live"))

    if app_secret is not None:
        # Privy documents /v1/* as HTTP Basic: app id username, app secret
        # password.  Both values resolve through the same one-take source,
        # each under its own opaque reference, and the typed material is
        # built by the credential layer -- the runner never constructs a
        # header value itself.
        source = HumanSuppliedCredentialSource({
            CREDENTIAL_REFERENCE: app_id,
            APP_SECRET_CREDENTIAL_REFERENCE: app_secret,
        })
    else:
        source = HumanSuppliedCredentialSource({CREDENTIAL_REFERENCE: secret})
    lease = AuthenticatedExecutionContext(
        program_id=PROGRAM_ID, mission_id=plan.mission_id,
        authorization_id=auth.auth_id, request_id=request.request_id,
        method="GET", canonical_url_digest=AuthenticatedExecutionContext.url_digest(target),
        credential_reference=CREDENTIAL_REFERENCE,
        basic_password_credential_reference=(
            APP_SECRET_CREDENTIAL_REFERENCE if app_secret is not None else None),
        expires_epoch=LEASE_EXPIRATION_EPOCH, source=source)

    executor = ControlledEvidenceExecutor(
        [HttpGetEvidenceAdapter(scope_validator=validator)],
        retention=LiveEvidenceRetention(
            observed_link_store=ObservedLinkStore(
                str(CAMPAIGN_ROOT / "observed_links")),
            program_id=PROGRAM_ID, mission_id=plan.mission_id,
            authorization_id=auth.auth_id, scope_fingerprint=scope_fp))

    # -- 3. the single live request
    print("\n--- executing the single authorized GET ---")
    status, evidence, audit = LiveValidationRunner(auth).run(
        target, mission_state=mission, controlled_request=request,
        evidence_executor=executor, authenticated_execution=lease)

    print("status           :", status)
    print("audit status     :", audit.execution_status)
    print("scope decision   :", audit.scope_decision)
    print("lease state      :", lease.state)
    print("source exhausted :", source.exhausted)

    # -- 4. credential-leak assertion across every produced artifact
    # The dashboard Bearer is always checked.  Under the Basic path the app
    # secret is resolved through the same one-take source and is held to the
    # same standard; the app id is a non-secret identifier and is deliberately
    # NOT in this set.
    secret_values = [secret]
    if app_secret is not None:
        secret_values.append(app_secret)
    blobs = [repr(lease), repr(source)]
    for obj in (audit, evidence, executor.last_evidence_result,
                executor.last_retention_result, envelope):
        try:
            blobs.append(json.dumps(obj.to_dict()))
        except Exception:  # noqa: BLE001 - non-serializable is itself evidence
            blobs.append(repr(obj))
    for path in CAMPAIGN_ROOT.rglob("*"):
        if path.is_file():
            blobs.append(path.read_text(encoding="utf-8", errors="replace"))
    for blob in blobs:
        for value in secret_values:
            if value and value in blob:
                raise SystemExit(
                    "FATAL: a credential value appears in a produced artifact")
    print("credential absent from every artifact: OK")

    # -- 5. report only derived, non-secret facts
    result = executor.last_evidence_result
    structured = executor.last_structured_observations
    json_obs = list(structured.json_observations) if structured is not None else []
    # The adapter already redacts the credential from the body preview, so the
    # server's own reason for a non-2xx can be surfaced without leaking
    # anything.  A 4xx on a well-formed request is diagnostic: it tells the
    # operator which documented parameter the request omitted, which is the
    # only legitimate way to learn it short of guessing.
    raw_lines = list(getattr(result, "evidence_collected", []) or []) if \
        result else []
    server_message = next(
        (line for line in raw_lines if line.startswith("Body preview (")), None)
    _fail_closed_on_leaked_preview(server_message, secret)
    if app_secret is not None:
        _fail_closed_on_leaked_preview(server_message, app_secret)
    # The response's own structural shape: the keys the caller's own resource
    # carries at each level, never their values.
    key_names = sorted({obs.key_name for obs in json_obs if obs.key_name})
    response_shape = sorted({
        obs.path for obs in json_obs
        if obs.path.count(".") <= 2 and not obs.path[2:].lstrip(".").isdigit()})
    summary = {
        "status": status,
        "live_status": LiveValidationStatus(status).name if status in
        LiveValidationStatus._value2member_map_ else status,
        "audit_execution_status": audit.execution_status,
        "scope_decision": audit.scope_decision,
        "request_count": audit.request_count,
        "budget": audit.budget,
        "campaign_id": record.campaign_id,
        "envelope_id": envelope.envelope_id,
        "auth_id": auth.auth_id,
        "mission_id": plan.mission_id,
        "target": target,
        "documented_template": template,
        "documented_methods": sorted(methods),
        "substituted_placeholders": sorted(own_ids),
        "capability": CAPABILITY_ID,
        "documented_header": "privy-app-id",
        "documented_auth": ("http_basic_app_id_app_secret"
                            if app_secret is not None
                            else "bearer_dashboard_session"),
        "established_type": CAPABILITY.establishes[0],
        "credential_reference": CREDENTIAL_REFERENCE,
        "lease_state": lease.state,
        "source_exhausted": source.exhausted,
        "evidence_result_id": result.result_id if result else None,
        "evidence_status": result.status.value if result else None,
        "retention_status": (executor.last_retention_result.status.value
                             if executor.last_retention_result else None),
        "retention_observation_count": (executor.last_retention_result.observation_count
                                        if executor.last_retention_result else 0),
        "json_classification": structured.json_classification if structured else None,
        "json_observation_count": len(json_obs),
        "documented_response_key_names": key_names,
        "documented_response_shape": response_shape,
        # The server's own reason for a non-2xx, credential-redacted by the
        # adapter.  Only present when the server answered; absent on a block.
        "server_message": server_message,
    }
    if evidence is not None:
        lines = list(getattr(evidence, "evidence_lines", []) or [])
        joined = "\n".join(str(line) for line in lines)
        summary["evidence_line_count"] = len(lines)
        summary["server_status_line"] = next(
            (line for line in lines if line.startswith("GET ")), None)
        summary["content_type"] = next(
            (line.split(":", 1)[1].strip() for line in lines
             if line.startswith("Content-Type:")), None)
        summary["reported_content_length"] = next(
            (int(line.split(":", 1)[1].split()[0]) for line in lines
             if line.startswith("Content-Length:")), None)
    outcome = CAMPAIGN_ROOT / "endpoint_observation_summary.json"
    outcome.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    for value in secret_values:
        if value and value in outcome.read_text(encoding="utf-8"):
            outcome.unlink()
            raise SystemExit("FATAL: a credential value reached the summary file")

    # The durable, value-free record of the authorization shape one documented
    # endpoint exhibited for the caller.  Key names and structure only: no JSON
    # value, no credential material.  The concrete URL is intentionally absent
    # -- for a templated endpoint it would carry the caller's own resource
    # identifier, which the template names well enough offline.
    if structured is not None:
        shape = {
            "schema_version": 1,
            "program_id": PROGRAM_ID,
            "campaign_id": record.campaign_id,
            "mission_id": plan.mission_id,
            "documented_template": template,
            "documented_methods": sorted(methods),
            "source_result_id": structured.source_result_id,
            "substituted_placeholders": sorted(own_ids),
            "json_classification": structured.json_classification,
            "response_key_names": key_names,
            "response_shape": response_shape,
            "link_count": len(structured.links),
            "form_count": len(structured.forms),
        }
        shape_path = CAMPAIGN_ROOT / "endpoint_authorization_shape.json"
        shape_path.write_text(
            json.dumps(shape, indent=2, sort_keys=True), encoding="utf-8")
        for written in (shape_path, outcome):
            for value in secret_values:
                if value and value in written.read_text(encoding="utf-8"):
                    shape_path.unlink(missing_ok=True)
                    outcome.unlink(missing_ok=True)
                    raise SystemExit(
                        "FATAL: a credential value reached an observation artifact")
        # The caller's own resource identifiers are never written to the shape
        # record: only the placeholder names the template defines.
        shape_text = shape_path.read_text(encoding="utf-8")
        for value in own_ids.values():
            if value and value in shape_text:
                shape_path.unlink()
                outcome.unlink()
                raise SystemExit(
                    "FATAL: a substituted identifier value reached the shape "
                    "record")
        print("shape record     :", shape_path.name,
              len(key_names), "key names,", len(response_shape), "shape paths")

    print("\nsummary          :", json.dumps({k: v for k, v in summary.items()
                                              if k != "credential_reference"},
                                              sort_keys=True))

    if status != LiveValidationStatus.VERIFIED_LIVE.value:
        print("\nVERDICT: the observation did not verify live; no capability "
              "proof.  No retry is attempted.")
        return 1
    if structured is None or not json_obs:
        print("\nVERDICT: TRANSPORT_LIVE_BUT_SHAPE_NOT_OBSERVED — the target "
              "answered the authenticated request, but no response shape was "
              "established"
              + (f" ({structured.json_classification})." if structured
                 else " (no structured observations)."))
        print("This is the expected outcome for a rejected or expired session; "
              "the server's response is recorded in the summary.  No retry.")
        return 1
    print("\nVERDICT: AUTHENTICATED_ENDPOINT_OBSERVED — one authorized GET of the "
          f"program-documented endpoint {template} executed end-to-end under the "
          f"caller's own credential, and its response shape was established "
          f"({len(key_names)} key names).")
    print("The observation is A->A only: it establishes the shape the endpoint "
          "exhibits for its own caller.  A cross-user impact claim requires a "
          "separately demonstrated method and is not made here.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
