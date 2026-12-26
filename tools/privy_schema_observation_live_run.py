"""LIVE execution of the single authorized schema observation for privy-bbp 73506.

Executes EXACTLY ONE authorized GET of the program-documented OpenAPI
specification at https://dashboard.privy.io/api/v1/openapi.json, through the
complete sanctioned chain:

    operator Bearer (env only) -> HumanSuppliedCredentialSource
        -> CampaignManager campaign + envelope (issued from an authority)
            -> LiveAuthorization (AUTHORIZED_INPUT_ONLY)
                -> AuthenticatedExecutionContext lease (URL-digest bound)
                    -> Phase 31 LiveValidationRunner
                        -> HttpGetEvidenceAdapter (Bearer attached, redacted after)

Credential handling: the Bearer value is read ONLY from the PRIVY_BEARER_TOKEN
environment variable.  It is never printed, logged, persisted, or echoed.  The
script asserts its absence from every artifact the chain produces (lease, audit,
evidence, result, retention, campaign workspace) before exiting.

Budget: 1 request.  No retries: a failed request is a failed observation.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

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
TARGET = "https://dashboard.privy.io/api/v1/openapi.json"
HOSTNAME = "dashboard.privy.io"
CAPABILITY_ID = "controlled_openapi_schema_observation"
TEST_CASE_ID = "privy-openapi-schema-observation"
CREDENTIAL_REFERENCE = "credential-ref-privy-bearer-002"
AUTHORIZATION_REFERENCE = (
    "USER-2026-09-30-OPERATOR-AUTHORIZATION-PRIVY-SCHEMA-LIVE-001")
APPROVAL_BINDING = (
    "USER-2026-09-30-OPERATOR-APPROVAL-PRIVY-SCHEMA-LIVE-001")
CAMPAIGN_ROOT = ROOT / "data" / "campaign_privy" / os.environ.get(
    "PRIVY_CAMPAIGN_RUN_ID", "v1_schema_observation")

ISSUED_EPOCH = int(time.time())
EXPIRATION_EPOCH = ISSUED_EPOCH + 3600
LEASE_EXPIRATION_EPOCH = ISSUED_EPOCH + 600

CAPABILITY = CAPABILITY_INDEX[CAPABILITY_ID]


def _safety_policy() -> tuple:
    """The capability's own prohibitions plus this observation's operator rules.

    Every addition is a restriction, never a relaxation.
    """
    return tuple(sorted(set(CAPABILITY.forbidden) | {
        "must not supply any credential representation other than the single "
        "operator-supplied Bearer value for this acquisition",
        "must not request any resource other than the program-documented "
        "OpenAPI specification URL",
        "must not follow any link inside the acquired document",
    }))


def _credential() -> str:
    value = os.environ.get("PRIVY_BEARER_TOKEN", "")
    if not value.strip():
        raise SystemExit("PRIVY_BEARER_TOKEN is not set; refusing to run")
    return value.strip()


def main() -> int:
    secret = _credential()
    scope = Scope.from_dict(
        json.loads((ROOT / f"data/programs/{PROGRAM_ID}.json").read_text())["scope"])
    scope_fp = scope_fingerprint(scope)
    print("program          :", PROGRAM_ID, HANDLE)
    print("capability       :", CAPABILITY_ID, CAPABILITY.methods,
          CAPABILITY.credential_policy.value, "max_requests", CAPABILITY.max_requests)
    print("scope fingerprint:", scope_fp)
    print("target           :", TARGET)
    print("budget           : 1 request (no retries)")

    validator = ScopeValidator()
    validator.load_scope(scope)
    if validator.validate(PROGRAM_ID, TARGET).value != "authorized":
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
        objective="authenticated_schema_acquisition", snapshot_id="")
    manager.record_approval_reference(record.campaign_id, APPROVAL_BINDING)
    authority = envelope_issuance_authority(
        authorization_reference=AUTHORIZATION_REFERENCE,
        approval_binding=APPROVAL_BINDING,
        issued_by="human-operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority,
        program_id=PROGRAM_ID,
        scope_fingerprint=scope_fp,
        snapshot_id="",
        authorized_targets=(TARGET,),
        allowed_capabilities=(CAPABILITY_ID,),
        max_total_requests=1,
        per_operation_max_requests=1,
        expiration_epoch=EXPIRATION_EPOCH,
        issued_epoch=ISSUED_EPOCH,
        target_selection_rule="explicit_target_set",
        allowed_methods=("GET",),
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY.value,
        redirect_policy=RedirectPolicy.REFUSE.value,
        safety_policy=_safety_policy())
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference=APPROVAL_BINDING)
    selection = manager.select_target(record.campaign_id, target_url=TARGET)
    if selection.selected is None or selection.selected.target_url != TARGET:
        raise SystemExit("campaign selector did not select the exact target")
    print("campaign         :", record.campaign_id)
    print("envelope         :", envelope.envelope_id)
    print("selected target  :", selection.selected.target_url)

    # -- 2. live authorization + mission + request + lease
    auth = validate_live_authorization(
        PROGRAM_ID, TEST_CASE_ID, CAPABILITY_ID, HOSTNAME,
        AUTHORIZATION_REFERENCE,
        allowed_paths=("/api/v1/openapi.json",),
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
        derive_mission_id(PROGRAM_ID, TARGET, MissionProvenance.LIVE_REAL),
        PROGRAM_ID, TARGET,
        "exact program-documented OpenAPI specification URL",
        MissionProvenance.LIVE_REAL,
        {"max_requests": 1, "capability": CAPABILITY_ID},
        ("operator stop",), "operator")
    mission = create_live_mission_state(plan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                MissionStateEnum.EXECUTABLE):
        mission = transition_mission_state(mission, nxt, "operator")

    request = ControlledResearchRequest(
        request_id="req-privy-openapi-schema-live", bounded_plan_id=plan.mission_id,
        program_id=PROGRAM_ID, decision=DecisionType.APPROVED, reviewer="operator",
        decision_rationale="operator approved the acquisition method and resource",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="envelope-issued, scope-pinned acquisition",
        title="Authorized OpenAPI schema observation (live)",
        description="one authorized GET of the program-documented OpenAPI document",
        category="security_test_execution", priority="low",
        rationale="live proof of the registered schema-observation capability",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": TEST_CASE_ID, "capability": CAPABILITY_ID},
        evidence_references=[EvidenceReference(
            EvidenceType.SOURCE_FACT, "url", TARGET, PROGRAM_ID)],
        authorized_scope_summary="exact schema URL",
        applicable_restrictions=["read only", "no scope expansion"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", "privy-schema-observation-live"))

    source = HumanSuppliedCredentialSource({CREDENTIAL_REFERENCE: secret})
    lease = AuthenticatedExecutionContext(
        program_id=PROGRAM_ID, mission_id=plan.mission_id,
        authorization_id=auth.auth_id, request_id=request.request_id,
        method="GET", canonical_url_digest=AuthenticatedExecutionContext.url_digest(TARGET),
        credential_reference=CREDENTIAL_REFERENCE,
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
        TARGET, mission_state=mission, controlled_request=request,
        evidence_executor=executor, authenticated_execution=lease)

    print("status           :", status)
    print("audit status     :", audit.execution_status)
    print("scope decision   :", audit.scope_decision)
    print("lease state      :", lease.state)
    print("source exhausted :", source.exhausted)

    # -- 4. credential-leak assertion across every produced artifact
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
        if secret in blob:
            raise SystemExit("FATAL: the Bearer value appears in a produced artifact")
    print("credential absent from every artifact: OK")

    # -- 5. report only derived, non-secret facts
    result = executor.last_evidence_result
    structured = executor.last_structured_observations
    json_obs = list(structured.json_observations) if structured is not None else []
    # The program-documented endpoint shapes the capability exists to establish.
    # Only the direct children of the OpenAPI "paths" object are endpoint
    # templates; the other JSON keys (openapi/info/responses/...) are document
    # structure, not API surface.  Shapes only, never a JSON value.
    _PATHS_PREFIX = "$.paths."
    _HTTP_METHODS = frozenset(
        {"get", "post", "put", "patch", "delete", "head", "options", "trace"})
    path_shapes: set[str] = set()
    documented_operations: dict[str, list[str]] = {}
    for obs in json_obs:
        if not obs.path.startswith(_PATHS_PREFIX):
            continue
        rest = obs.path[len(_PATHS_PREFIX):]
        # A template path contains no "." -- URL paths use "/" -- so the first
        # dot terminates the template and what follows starts with the method.
        template, _, tail = rest.partition(".")
        if not template:
            continue
        path_shapes.add(template)
        method = tail.split(".", 1)[0] if tail else ""
        if method in _HTTP_METHODS:
            documented_operations.setdefault(template, []).append(method)
    path_shapes = sorted(path_shapes)
    for template in documented_operations:
        documented_operations[template] = sorted(
            set(documented_operations[template]))
    # The documented server base URLs.  An OpenAPI path template is relative to
    # these, so a template requested against the wrong host is a client error,
    # not an authorization signal.  Shapes only: a server entry carries no
    # credential and no user data.
    _SERVERS_PREFIX = "$.servers["
    documented_servers = sorted({
        obs.safe_url for obs in json_obs
        if obs.path.startswith(_SERVERS_PREFIX) and obs.path.endswith(".url")
        and obs.safe_url})
    # The documented security schemes.  A scheme NAME is a JSON key, so the
    # value-free walker records it; the scheme's declared type/in/summary are
    # JSON values and are deliberately not.  This tells the operator which
    # credential representations the program's own documentation names, so a
    # 401/400 on a documented endpoint can be attributed to a missing declared
    # scheme rather than guessed at.  OpenAPI 3.1 keeps these at the document
    # root; 3.0 keeps them under components.securitySchemes.  Both are checked.
    _SEC_PREFIXES = ("$.securitySchemes.", "$.components.securitySchemes.")

    def _scheme_name(obs_path: str) -> str | None:
        for prefix in _SEC_PREFIXES:
            if obs_path.startswith(prefix):
                rest = obs_path[len(prefix):]
                return rest.split(".", 1)[0] if rest else None
        return None

    documented_security_schemes = sorted({
        name for name in (_scheme_name(obs.path) for obs in json_obs)
        if name})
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
        "target": TARGET,
        "capability": CAPABILITY_ID,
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
        # Deepest documented shape nesting, derived from the JSON path
        # ($.paths.<path>.get.responses.200 -> depth 4).  Shapes carry no value.
        "json_observation_max_depth": max(
            (len(obs.path.lstrip("$.").split(".")) for obs in json_obs),
            default=None),
        "documented_path_shape_count": len(path_shapes),
        "documented_operation_count": len(documented_operations),
        "documented_server_count": len(documented_servers),
        "documented_security_schemes": documented_security_schemes,
    }
    if evidence is not None:
        lines = list(getattr(evidence, "evidence_lines", []) or [])
        joined = "\n".join(str(line) for line in lines)
        summary["evidence_line_count"] = len(lines)
        summary["evidence_body_chars"] = len(joined)
        # LiveValidationRunner._safe_evidence_lines keeps only header/
        # classification lines and drops the body preview, so the OpenAPI
        # marker cannot appear here.  Report the retained signals instead.
        summary["body_preview_retained"] = any(
            line.startswith("Body preview (") for line in lines)
        summary["content_type"] = next(
            (line.split(":", 1)[1].strip() for line in lines
             if line.startswith("Content-Type:")), None)
        summary["reported_content_length"] = next(
            (int(line.split(":", 1)[1].split()[0]) for line in lines
             if line.startswith("Content-Length:")), None)
        summary["evidence_head"] = joined[:400]
    outcome = CAMPAIGN_ROOT / "live_observation_summary.json"
    outcome.write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    if secret in outcome.read_text(encoding="utf-8"):
        outcome.unlink()
        raise SystemExit("FATAL: the Bearer value reached the summary file")

    # The durable, value-free record of what the program documents: endpoint
    # path shapes and response structure.  This is what the planning stage reads
    # offline; it carries no JSON value and no credential material.
    if structured is not None:
        inventory = {
            "schema_version": 1,
            "program_id": PROGRAM_ID,
            "campaign_id": record.campaign_id,
            "mission_id": plan.mission_id,
            "source_result_id": structured.source_result_id,
            "source_url": TARGET,
            "source_url_canonical": structured.source_url_canonical,
            "json_classification": structured.json_classification,
            "documented_path_shapes": path_shapes,
            # The methods each documented template supports, so a later
            # observation can refuse a method the program does not document.
            # Shapes only, never a JSON value.
            "documented_operations": documented_operations,
            # The base URLs the program documents; a template is relative to
            # these, so requesting one against the wrong host is a client
            # error, not an authorization signal.  Sanitized URL shapes only.
            "documented_servers": documented_servers,
            # The credential representations the program's own documentation
            # names.  Scheme names only (JSON keys); the declared type/in/summary
            # are values and are not recorded.
            "documented_security_schemes": documented_security_schemes,
            "link_count": len(structured.links),
            "form_count": len(structured.forms),
        }
        inventory_path = CAMPAIGN_ROOT / "documented_endpoint_inventory.json"
        inventory_path.write_text(
            json.dumps(inventory, indent=2, sort_keys=True), encoding="utf-8")
        if secret in inventory_path.read_text(encoding="utf-8"):
            inventory_path.unlink()
            outcome.unlink()
            raise SystemExit(
                "FATAL: the Bearer value reached the inventory file")
        print("inventory        :", inventory_path.name,
              len(path_shapes), "path shapes,",
              len(documented_operations), "templates with methods,",
              len(documented_servers), "documented server(s),",
              len(documented_security_schemes), "security scheme(s)")
    print("\nsummary          :", json.dumps({k: v for k, v in summary.items()
                                              if k != "credential_reference"},
                                              sort_keys=True))

    if status != LiveValidationStatus.VERIFIED_LIVE.value:
        print("\nVERDICT: the acquisition did not verify live; no capability "
              "proof.  No retry is attempted.")
        return 1
    # The frozen runner's verified_live means the authenticated transport
    # reached the target and evidence was collected -- it does NOT mean the
    # schema document was actually parsed.  A rejected or expired session can
    # verify live (the server answered), so the schema observation is only a
    # success when the program-documented shapes were established.
    if structured is None or not json_obs:
        print("\nVERDICT: TRANSPORT_LIVE_BUT_SCHEMA_NOT_OBSERVED — the target "
              "answered the authenticated request, but no program-documented "
              "shape was established"
              + (f" ({structured.json_classification})." if structured
                 else " (no structured observations)."))
        print("This is the expected outcome for a rejected or expired session; "
              "the server's response is recorded in the summary.  No retry.")
        return 1
    print("\nVERDICT: AUTHENTICATED_CAPABILITY_LIVE_PROVEN — one authorized "
          "authenticated GET executed end-to-end for the exact "
          "program-documented schema resource, and "
          f"{len(path_shapes)} documented path shape(s) established.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
