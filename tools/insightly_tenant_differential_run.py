"""LIVE execution of ONE cell of the Insightly (48043) tenant-boundary differential.

Insightly's policy authorizes this verbatim:

    When you sign up for two different free trials, you are essentially creating
    two different tenants of Insightly - or what would be used by two different
    organizations that aren't affiliated.

and multi-tenant access is "the threat model we are most concerned with", with
the bounty table rewarding it at a higher scale.

One invocation = ONE authorized GET of ONE program-documented endpoint under
ONE of the operator's own API keys, requesting ONE record the operator owns
(on either side).  The PRINCIPAL (which of the operator's two API keys carries
the request) and the RESOURCE SIDE (which of the operator's own record ids
substitutes the template's {id}) are declared separately, so the A->A control
cell and the A->B boundary cell are the same code path with different
declarations.  The operator owns both trial tenants and every record in them,
so no cell ever touches a principal or a resource the operator does not own.

Credential handling: the API key values are read ONLY from INSIGHTLY_KEY_A and
INSIGHTLY_KEY_B.  They are never printed, logged, persisted, or echoed, and the
script asserts both absent from every artifact the chain produces before
exiting.  The record ids are non-secret identifiers the operator declares to
hold legitimately (each is a record the operator created on their own trial);
their values are never written to any shape record either -- only the
placeholder names the template defines.

Authentication: Insightly documents HTTP Basic with "the API key included as the
Base64-encoded username, leaving the password blank" (verbatim from
api.insightly.com/v3.1/Help).  The lease's basic_username_only mode builds
exactly that.

Budget: 1 request.  No retries: a failed request is a failed cell.

Environment:
  INSIGHTLY_KEY_A, INSIGHTLY_KEY_B      the operator's two trial API keys (secret)
  INSIGHTLY_PRINCIPAL                   "A" or "B" -- which key carries the request
  INSIGHTLY_RESOURCE                    "A" or "B" -- which side's record id is read
  INSIGHTLY_ENDPOINT_TEMPLATE           a template the program's own swagger documents
  INSIGHTLY_RECORD_ID                   the record id to substitute for {id}
  INSIGHTLY_IDENTIFIER_SOURCE           declaration of how the record id was obtained
                                        legitimately (required)
  INSIGHTLY_API_HOST                    optional: api.na1.insightly.com (default) or
                                        api.insightly.com (the declared proxy)
  INSIGHTLY_CAMPAIGN_RUN_ID             optional run directory name
"""

from __future__ import annotations

import base64
import json
import os
import re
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

PROGRAM_ID = "48043"
HANDLE = "insightly"
CAPABILITY_ID = "controlled_authenticated_endpoint_observation"
CAPABILITY = CAPABILITY_INDEX[CAPABILITY_ID]

KEY_REF_A = "credential-ref-insightly-key-a-001"
KEY_REF_B = "credential-ref-insightly-key-b-001"

CAMPAIGN_ROOT = ROOT / "data" / "campaign_insightly" / os.environ.get(
    "INSIGHTLY_CAMPAIGN_RUN_ID", "v1_tenant_differential")

ISSUED_EPOCH = int(time.time())
EXPIRATION_EPOCH = ISSUED_EPOCH + 3600
LEASE_EXPIRATION_EPOCH = ISSUED_EPOCH + 600

_SIDES = ("A", "B")


def _key(side: str) -> str:
    value = os.environ.get(f"INSIGHTLY_KEY_{side}", "").strip()
    if not value:
        raise SystemExit(
            f"INSIGHTLY_KEY_{side} is not set; the {side} principal is one of "
            "the two trial tenants the program's policy requires for "
            "cross-tenant testing, and no key is ever inferred or reused "
            "across sides")
    return value


def _sides() -> tuple[str, str, str]:
    """The principal (which key) and the resource side (which record id)."""
    principal = os.environ.get("INSIGHTLY_PRINCIPAL", "").strip().upper()
    resource = os.environ.get("INSIGHTLY_RESOURCE", "").strip().upper()
    if principal not in _SIDES:
        raise SystemExit(
            "INSIGHTLY_PRINCIPAL must be A or B -- which of the operator's own "
            "API keys carries the request")
    if resource not in _SIDES:
        raise SystemExit(
            "INSIGHTLY_RESOURCE must be A or B -- which of the operator's own "
            "record ids is read")
    template = os.environ.get("INSIGHTLY_ENDPOINT_TEMPLATE", "").strip()
    if not template:
        raise SystemExit(
            "INSIGHTLY_ENDPOINT_TEMPLATE is required; the endpoint must be "
            "named by the program's own documentation")
    if not os.environ.get("INSIGHTLY_IDENTIFIER_SOURCE", "").strip():
        raise SystemExit(
            "INSIGHTLY_IDENTIFIER_SOURCE is required: declare how the operator "
            "obtained the record id legitimately (the operator owns both trial "
            "tenants and every record in them)")
    return principal, resource, template


def _target(template: str, host: str) -> str:
    """Resolve the template against the documented API base.

    The template is the swagger path relative to /v3.1 (e.g.
    "/Contacts/{id}"), and the scope base carries the version, so the target
    is base + template with {id} substituted by the operator's own record id.
    """
    record_id = os.environ.get("INSIGHTLY_RECORD_ID", "").strip()
    if not record_id:
        raise SystemExit(
            "INSIGHTLY_RECORD_ID is required; the cell reads one record the "
            "operator owns")
    if not re.fullmatch(r"[0-9]+", record_id):
        raise SystemExit(
            "INSIGHTLY_RECORD_ID must be the numeric record id the operator's "
            "own record carries; no other form is substituted")
    placeholders = set(re.findall(r"\{([^}]+)\}", template))
    if placeholders != {"id"}:
        raise SystemExit(
            "the template must carry exactly one {id} placeholder for this "
            "runner; a template with other placeholders is refused rather than "
            "run against an identifier the operator does not name")
    return f"https://{host}/v3.1" + template.replace("{id}", record_id)


def _documented_operations() -> dict[str, list[str]]:
    """The program-documented templates and methods from the built inventory.

    Every template is a literal path the program's own published swagger
    documents.  Methods are mandatory, not inferred.
    """
    path = (ROOT / "data" / "campaign_insightly"
            / "documented_endpoint_inventory.json")
    if not path.is_file():
        raise SystemExit(
            "no documented endpoint inventory exists; run "
            "tools/build_insightly_endpoint_inventory.py first -- the endpoint "
            "must be named by the program's own documentation")
    payload = json.loads(path.read_text(encoding="utf-8"))
    ops = payload.get("documented_operations")
    if not ops:
        raise SystemExit(
            f"{path} records path shapes but no methods; the documented method "
            "per template must be known rather than inferred")
    return {str(k): [str(m) for m in v] for k, v in ops.items()}


def _documented_servers() -> list[str]:
    path = (ROOT / "data" / "campaign_insightly"
            / "documented_endpoint_inventory.json")
    payload = json.loads(path.read_text(encoding="utf-8"))
    return [str(s) for s in payload.get("documented_servers", [])]


def main() -> int:
    key_a = _key("A")
    key_b = _key("B")
    principal, resource, template = _sides()
    host = (os.environ.get("INSIGHTLY_API_HOST", "").strip()
            or "api.na1.insightly.com")
    target = _target(template, host)
    operations = _documented_operations()
    methods = operations.get(template)
    if methods is None:
        raise SystemExit(
            f"the program's documentation does not name the template "
            f"{template}; an endpoint the program does not document "
            "establishes nothing")
    if "get" not in [m.lower() for m in methods]:
        raise SystemExit(
            f"the program's documentation does not document GET for "
            f"{template} (documented methods: {', '.join(methods)}); a method "
            "the program does not document is refused")

    servers = _documented_servers()
    target_host = urlsplit(target).hostname or ""
    if servers and not any(
            urlsplit(server).hostname == target_host for server in servers):
        raise SystemExit(
            f"the program's documentation does not name {target_host} as a "
            f"server base (documented: {', '.join(servers)}); a template "
            "requested against an undocumented host is refused")

    key = key_a if principal == "A" else key_b
    key_ref = KEY_REF_A if principal == "A" else KEY_REF_B
    cell_id = f"{principal}->{resource}:{template}"

    scope = Scope.from_dict(
        json.loads((ROOT / f"data/programs/{PROGRAM_ID}.json").read_text(
            encoding="utf-8"))["scope"])
    scope_fp = scope_fingerprint(scope)
    print("program          :", PROGRAM_ID, HANDLE)
    print("capability       :", CAPABILITY_ID, CAPABILITY.methods,
          CAPABILITY.credential_policy.value, "max_requests",
          CAPABILITY.max_requests)
    print("scope fingerprint:", scope_fp)
    print("documented target:", template, "methods:", ", ".join(methods))
    print("cell             :", cell_id)
    print("exact target     :", target)
    print("principal        :", principal, "(operator's own trial key", principal
          + ")")
    print("resource side    :", resource, "(operator's own record id)")
    print("auth scheme      : HTTP Basic, key as Base64 username, blank "
          "password (program-documented)")
    print("budget           : 1 request (no retries)")

    validator = ScopeValidator()
    validator.load_scope(scope)
    if validator.validate(PROGRAM_ID, target).value != "authorized":
        raise SystemExit("scope validator refused the exact target")
    print("scope gate       : authorized (exact target)")

    # Each cell is its own 1-request campaign: the campaign id is deterministic
    # in (program, capability, scope fingerprint) and a closed campaign cannot
    # be re-registered, so every cell gets its own registry and ledger under a
    # per-cell run directory.  Nothing is shared or overwritten between cells.
    run_root = CAMPAIGN_ROOT / re.sub(
        r"[^A-Za-z0-9_.-]", "_", cell_id.replace("->", "_to_"))
    run_root.mkdir(parents=True, exist_ok=True)
    print("run directory    :", run_root.name)

    # -- 1. campaign + envelope (issued from an authority, never self-issued)
    manager = CampaignManager(
        programs_dir=str(ROOT / "data" / "programs"),
        observed_links_dir=str(run_root / "observed_links"),
        campaigns_dir=str(run_root / "campaigns"),
        registry_dir=str(run_root / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: ISSUED_EPOCH)
    record = manager.create_campaign(
        program_id=PROGRAM_ID, capability_id=CAPABILITY_ID,
        objective="cross_tenant_boundary_differential", snapshot_id="")
    approval_binding = (
        "USER-2026-10-02-OPERATOR-APPROVAL-INSIGHTLY-TENANT-DIFFERENTIAL-001")
    manager.record_approval_reference(record.campaign_id, approval_binding)
    authority = envelope_issuance_authority(
        authorization_reference=(
            "USER-2026-10-02-OPERATOR-AUTHORIZATION-INSIGHTLY-TENANT-DIFFERENTIAL-001"),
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
        safety_policy="read-only single GET of one program-documented "
                      "endpoint under the operator's own trial credential, "
                      "requesting a record the operator owns on their own "
                      "trial tenant")
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference=approval_binding)
    selection = manager.select_target(record.campaign_id, target_url=target)
    if selection.selected is None or selection.selected.target_url != target:
        raise SystemExit("campaign selector did not select the exact target")
    print("campaign         :", record.campaign_id)
    print("envelope         :", envelope.envelope_id)
    print("selected target  :", selection.selected.target_url)

    # -- 2. live authorization + mission + request + lease
    auth = validate_live_authorization(
        PROGRAM_ID,
        "insightly-cross-tenant-differential", CAPABILITY_ID,
        target_host,
        "USER-2026-10-02-OPERATOR-AUTHORIZATION-INSIGHTLY-TENANT-DIFFERENTIAL-001",
        allowed_paths=(urlsplit(target).path or "/",),
        ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        credential_reference=key_ref,
        human_approval_recorded=True,
        expiration_epoch=EXPIRATION_EPOCH,
        current_epoch=ISSUED_EPOCH)

    plan = MissionPlan(
        derive_mission_id(PROGRAM_ID, target, MissionProvenance.LIVE_REAL),
        PROGRAM_ID, target,
        "one documented endpoint read under the operator's own trial "
        "credential, requesting a record the operator owns",
        MissionProvenance.LIVE_REAL,
        {"max_requests": 1, "capability": CAPABILITY_ID},
        ("operator stop",), "operator")
    mission = create_live_mission_state(plan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED,
                MissionStateEnum.AUTHORIZED, MissionStateEnum.EXECUTABLE):
        mission = transition_mission_state(mission, nxt, "operator")

    request = ControlledResearchRequest(
        request_id="req-insightly-tenant-differential-live",
        bounded_plan_id=plan.mission_id,
        program_id=PROGRAM_ID, decision=DecisionType.APPROVED,
        reviewer="operator",
        decision_rationale="operator approved the exact documented endpoint, "
                           "the operator's own trial credential principal, "
                           "and the operator's own record identifier",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="envelope-issued, scope-pinned observation",
        title="Authorized cross-tenant boundary cell (live)",
        description="one authorized GET of one program-documented endpoint "
                    "under one of the operator's own trial API keys, "
                    "requesting a record the operator owns on either side",
        category="security_test_execution", priority="low",
        rationale="establish whether the endpoint enforces the tenant "
                  "boundary between two trial tenants the operator owns",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "insightly-cross-tenant-differential",
                         "capability": CAPABILITY_ID,
                         "documented_template": template,
                         "documented_methods": tuple(methods),
                         "principal": principal,
                         "resource_side": resource},
        evidence_references=[EvidenceReference(
            EvidenceType.SOURCE_FACT, "url", target, PROGRAM_ID)],
        authorized_scope_summary="exact documented endpoint URL",
        applicable_restrictions=["read only", "operator-owned trial tenants "
                                 "only", "no scope expansion"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", "insightly-tenant-differential-live"))

    # Both of the operator's trial keys resolve through the same one-take
    # source, each under its own opaque reference; the lease selects the
    # principal.  Insightly documents HTTP Basic with the key as the
    # Base64-encoded username and a blank password, which is the
    # basic_username_only mode.
    source = HumanSuppliedCredentialSource({
        KEY_REF_A: key_a,
        KEY_REF_B: key_b,
    })
    lease = AuthenticatedExecutionContext(
        program_id=PROGRAM_ID, mission_id=plan.mission_id,
        authorization_id=auth.auth_id, request_id=request.request_id,
        method="GET",
        canonical_url_digest=AuthenticatedExecutionContext.url_digest(target),
        credential_reference=key_ref,
        expires_epoch=LEASE_EXPIRATION_EPOCH, source=source,
        basic_username_only=True)

    executor = ControlledEvidenceExecutor(
        [HttpGetEvidenceAdapter(scope_validator=validator)],
        retention=LiveEvidenceRetention(
            observed_link_store=ObservedLinkStore(
                str(run_root / "observed_links")),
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
    # BOTH operator keys are held to the standard, on every cell, regardless of
    # which one carried the request.  The blank-password Basic form means the
    # raw key, the "key:" pair, and the base64 of both must all be absent.
    b64_a = base64.b64encode(f"{key_a}:".encode()).decode("ascii")
    b64_b = base64.b64encode(f"{key_b}:".encode()).decode("ascii")
    secret_values = [key_a, key_b, f"{key_a}:", f"{key_b}:", b64_a, b64_b]
    blobs = [repr(lease), repr(source)]
    for obj in (audit, evidence, executor.last_evidence_result,
                executor.last_retention_result, envelope):
        try:
            blobs.append(json.dumps(obj.to_dict()))
        except Exception:  # noqa: BLE001 - non-serializable is itself evidence
            blobs.append(repr(obj))
    for path in run_root.rglob("*"):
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
    raw_lines = list(getattr(result, "evidence_collected", []) or []) if \
        result else []
    server_message = next(
        (line for line in raw_lines if line.startswith("Body preview (")), None)
    for value in secret_values:
        if value and server_message and value in server_message:
            raise SystemExit(
                "FATAL: a credential value appears in the server message")
    key_names = sorted({obs.key_name for obs in json_obs if obs.key_name})
    response_shape = sorted({
        obs.path for obs in json_obs
        if obs.path.count(".") <= 2 and not obs.path[2:].lstrip(".").isdigit()})

    # The boundary expectation for the cell: the operator's own key reading the
    # operator's own record on the SAME side is an expected read; reading it
    # ACROSS sides is the boundary test, where a successful read is the
    # anomaly the differential exists to detect.
    cross_side = principal != resource
    # A "verified_live" status only means the transport answered and evidence
    # was captured -- it is returned for a 404 or a 403 as well as a 200.  A
    # boundary crossing requires the read to have SUCCEEDED and returned the
    # other side's content; a denial, whatever its code, is the boundary
    # holding, not a finding.
    transport_error = "Transport error" in str(audit.execution_status)
    content_returned = bool(json_obs) and not transport_error
    summary = {
        "cell_id": cell_id,
        "principal": principal,
        "resource_side": resource,
        "cross_side": cross_side,
        "expected": "denied" if cross_side else "allowed",
        "content_returned": content_returned,
        "transport_error": transport_error,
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
        "capability": CAPABILITY_ID,
        "established_type": CAPABILITY.establishes[0],
        "credential_principal": principal,
        "credential_scheme": "basic_username_only",
        "lease_state": lease.state,
        "source_exhausted": source.exhausted,
        "evidence_result_id": result.result_id if result else None,
        "evidence_status": result.status.value if result else None,
        "retention_status": (executor.last_retention_result.status.value
                             if executor.last_retention_result else None),
        "retention_observation_count":
            (executor.last_retention_result.observation_count
             if executor.last_retention_result else 0),
        "json_classification": structured.json_classification if structured else None,
        "json_observation_count": len(json_obs),
        "documented_response_key_names": key_names,
        "documented_response_shape": response_shape,
        "server_message": server_message,
    }
    if evidence is not None:
        lines = list(getattr(evidence, "evidence_lines", []) or [])
        summary["evidence_line_count"] = len(lines)
        summary["server_status_line"] = next(
            (line for line in lines if line.startswith("GET ")), None)
        summary["content_type"] = next(
            (line.split(":", 1)[1].strip() for line in lines
             if line.startswith("Content-Type:")), None)
        summary["reported_content_length"] = next(
            (int(line.split(":", 1)[1].split()[0]) for line in lines
             if line.startswith("Content-Length:")), None)

    cells_dir = run_root / "cells"
    cells_dir.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", cell_id.replace("->", "_to_"))
    outcome = cells_dir / f"cell-{safe}.json"
    outcome.write_text(json.dumps(summary, indent=2, sort_keys=True),
                       encoding="utf-8")
    for value in secret_values:
        if value and value in outcome.read_text(encoding="utf-8"):
            outcome.unlink()
            raise SystemExit("FATAL: a credential value reached the cell file")

    if structured is not None:
        shape = {
            "schema_version": 1,
            "program_id": PROGRAM_ID,
            "campaign_id": record.campaign_id,
            "mission_id": plan.mission_id,
            "cell_id": cell_id,
            "principal": principal,
            "resource_side": resource,
            "cross_side": cross_side,
            "documented_template": template,
            "documented_methods": sorted(methods),
            "source_result_id": structured.source_result_id,
            "json_classification": structured.json_classification,
            "response_key_names": key_names,
            "response_shape": response_shape,
            "link_count": len(structured.links),
            "form_count": len(structured.forms),
        }
        shape_path = cells_dir / f"shape-{safe}.json"
        shape_path.write_text(
            json.dumps(shape, indent=2, sort_keys=True), encoding="utf-8")
        for written in (shape_path, outcome):
            for value in secret_values:
                if value and value in written.read_text(encoding="utf-8"):
                    shape_path.unlink(missing_ok=True)
                    outcome.unlink(missing_ok=True)
                    raise SystemExit(
                        "FATAL: a credential value reached an observation "
                        "artifact")
        print("shape record     :", shape_path.name, len(key_names),
              "key names,", len(response_shape), "shape paths")

    print("\nsummary          :", json.dumps(
        {k: v for k, v in summary.items()}, sort_keys=True))

    if cross_side and content_returned:
        print("\nVERDICT: BOUNDARY_CROSSING_OBSERVED — the operator's "
              f"principal {principal} read the operator's own record on side "
              f"{resource} across the tenant boundary and the endpoint "
              "returned that record's content.  Insightly's policy describes "
              "two free trials as two unaffiliated tenants, which is exactly "
              "what this cell reproduces.  Retain this cell with its A->A "
              "control before any report.")
        return 0
    if cross_side:
        print("\nVERDICT: BOUNDARY_ENFORCED — the cross-side cell was refused "
              "and no content from side "
              + resource
              + " was returned ("
              + (str(audit.execution_status) if transport_error else status)
              + ").  The tenant boundary held for this endpoint; no finding.")
        return 1
    if content_returned:
        print("\nVERDICT: CONTROL_CELL_OBSERVED — the operator's own key "
              f"read the operator's own record on the same side ({principal}"
              f"->{resource}), as expected.  This is the control for the "
              "boundary cell, not a finding.")
        return 0
    print("\nVERDICT: CONTROL_CELL_NOT_OBSERVED — the same-side cell did not "
          f"return content ({status}); the differential cannot interpret the "
          "boundary cell without a working control.  No retry is attempted.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
