"""LIVE execution of ONE cell of the Vercel (59176) tenant-boundary differential.

Vercel's current policy authorizes this verbatim:

    Cross-tenant testing: always use two accounts you own (one attacker, one
    victim) and reproduce the cross-tenant access entirely between them.

and names "Tenant Resource Authn / Authz Breaches" as an especially critical
security boundary.

One invocation = ONE authorized GET of ONE program-documented endpoint under
ONE of the operator's own credentials, requesting ONE resource the operator
owns (on either side).  The PRINCIPAL (which of the operator's two tokens
carries the request) and the RESOURCE SIDE (which of the operator's own
identifier sets substitutes the template's placeholders) are declared
separately, so the A->A control cell and the A->B boundary cell are the same
code path with different declarations.  The only difference between them is
which of the operator's own credentials reads which of the operator's own
resources -- the operator owns both accounts, both teams and both projects, so
no cell ever touches a principal the operator does not own.

Credential handling: the token values are read ONLY from VERCEL_TOKEN_A and
VERCEL_TOKEN_B.  They are never printed, logged, persisted, or echoed, and the
script asserts both absent from every artifact the chain produces before
exiting.  The team/project/deployment identifiers are non-secret identifiers
the operator declares to hold legitimately; their values are never written to
any shape record either -- only the placeholder names the template defines.

Budget: 1 request.  No retries: a failed request is a failed cell.

Environment:
  VERCEL_TOKEN_A, VERCEL_TOKEN_B   the operator's two account tokens (secret)
  VERCEL_PRINCIPAL                 "A" or "B" -- which token carries the request
  VERCEL_RESOURCE                  "A" or "B" -- which side's identifiers are
                                   substituted into the template
  VERCEL_ENDPOINT_TEMPLATE         a template the program's own CLI documents
  VERCEL_IDENTIFIER_SOURCE         declaration of how the identifiers were
                                   obtained legitimately (required)
  VERCEL_TEAM_A_ID / VERCEL_TEAM_B_ID
  VERCEL_PROJECT_A_ID / VERCEL_PROJECT_B_ID
  VERCEL_DEPLOYMENT_A_ID / VERCEL_DEPLOYMENT_B_ID
  VERCEL_CAMPAIGN_RUN_ID           optional run directory name
"""

from __future__ import annotations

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

PROGRAM_ID = "59176"
HANDLE = "vercel"
# The program documents exactly one REST server base in its own CLI source:
# every path template below is a literal string the CLI sends to api.vercel.com.
SERVER_BASE = "https://api.vercel.com"
CAPABILITY_ID = "controlled_authenticated_endpoint_observation"
CAPABILITY = CAPABILITY_INDEX[CAPABILITY_ID]

TOKEN_REF_A = "credential-ref-vercel-token-a-001"
TOKEN_REF_B = "credential-ref-vercel-token-b-001"

CAMPAIGN_ROOT = ROOT / "data" / "campaign_vercel" / os.environ.get(
    "VERCEL_CAMPAIGN_RUN_ID", "v1_tenant_differential")

ISSUED_EPOCH = int(time.time())
EXPIRATION_EPOCH = ISSUED_EPOCH + 3600
LEASE_EXPIRATION_EPOCH = ISSUED_EPOCH + 600

_SIDES = ("A", "B")


def _token(side: str) -> str:
    value = os.environ.get(f"VERCEL_TOKEN_{side}", "").strip()
    if not value:
        raise SystemExit(
            f"VERCEL_TOKEN_{side} is not set; the {side} principal is one of "
            "the two accounts the program's policy requires for cross-tenant "
            "testing, and no token is ever inferred or reused across sides")
    return value


def _sides() -> tuple[str, str, str]:
    """The principal (which token) and the resource side (which identifiers)."""
    principal = os.environ.get("VERCEL_PRINCIPAL", "").strip().upper()
    resource = os.environ.get("VERCEL_RESOURCE", "").strip().upper()
    if principal not in _SIDES:
        raise SystemExit(
            "VERCEL_PRINCIPAL must be A or B -- which of the operator's own "
            "credentials carries the request")
    if resource not in _SIDES:
        raise SystemExit(
            "VERCEL_RESOURCE must be A or B -- which of the operator's own "
            "identifier sets substitutes the template's placeholders")
    template = os.environ.get("VERCEL_ENDPOINT_TEMPLATE", "").strip()
    if not template:
        raise SystemExit(
            "VERCEL_ENDPOINT_TEMPLATE is required; the endpoint must be named "
            "by the program's own documentation")
    if not os.environ.get("VERCEL_IDENTIFIER_SOURCE", "").strip():
        raise SystemExit(
            "VERCEL_IDENTIFIER_SOURCE is required: declare how the operator "
            "obtained the identifiers legitimately (the operator owns both "
            "accounts, both teams and both projects)")
    return principal, resource, template


def _identifiers(resource: str) -> dict[str, str]:
    """The operator's own identifiers for one side, keyed by placeholder name.

    Every value is a non-secret identifier the operator holds legitimately on
    their own account.  Absent is absent: the runner never guesses, derives, or
    substitutes a value the operator did not declare, and the cell is skipped
    rather than run against an incomplete substitution.
    """
    raw = {
        "team_id": os.environ.get(f"VERCEL_TEAM_{resource}_ID", "").strip(),
        "project_id": os.environ.get(f"VERCEL_PROJECT_{resource}_ID", "").strip(),
        "deployment_id":
            os.environ.get(f"VERCEL_DEPLOYMENT_{resource}_ID", "").strip(),
        # /v3/env/pull accepts either a project or a deployment id.
        "project_or_deployment_id":
            (os.environ.get(f"VERCEL_PROJECT_{resource}_ID", "").strip()
             or os.environ.get(f"VERCEL_DEPLOYMENT_{resource}_ID", "").strip()),
    }
    return {k: v for k, v in raw.items() if v}


def _template_and_target(template: str, ids: dict[str, str]) -> tuple[str, str]:
    """Resolve the template against the operator's own identifiers.

    Every placeholder in the template must be substituted with a declared own
    identifier; an unsubstituted or extra identifier is refused, because an
    incompletely-substituted target is not a resource the operator named.
    """
    placeholders = set(re.findall(r"\{([^}]+)\}", template))
    missing = sorted(placeholders - set(ids))
    if missing:
        raise SystemExit(
            "the template carries placeholder(s) %s but the operator declared "
            "no own identifier for them; the cell is skipped rather than run "
            "against an identifier the operator does not hold"
            % ", ".join(missing))
    path = template
    for placeholder in sorted(placeholders):
        path = path.replace("{%s}" % placeholder, ids[placeholder])
    return template, SERVER_BASE + path


def _documented_operations() -> dict[str, list[str]]:
    """The program-documented templates and methods from the acquired inventory.

    The inventory is built from the program's own CLI source (the in-scope
    vercel/vercel repository): every template is a literal path string the
    program's own CLI sends.  Methods are mandatory, not inferred.
    """
    path = (ROOT / "data" / "campaign_vercel"
            / "documented_endpoint_inventory.json")
    if not path.is_file():
        raise SystemExit(
            "no documented endpoint inventory exists; the endpoint must be "
            "named by the program's own documentation")
    payload = json.loads(path.read_text(encoding="utf-8"))
    ops = payload.get("documented_operations")
    if not ops:
        raise SystemExit(
            f"{path} records path shapes but no methods; the documented method "
            "per template must be known rather than inferred")
    return {str(k): [str(m) for m in v] for k, v in ops.items()}


def _documented_servers() -> list[str]:
    path = (ROOT / "data" / "campaign_vercel"
            / "documented_endpoint_inventory.json")
    payload = json.loads(path.read_text(encoding="utf-8"))
    return [str(s) for s in payload.get("documented_servers", [])]


def main() -> int:
    token_a = _token("A")
    token_b = _token("B")
    principal, resource, template = _sides()
    ids = _identifiers(resource)
    template, target = _template_and_target(template, ids)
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

    token = token_a if principal == "A" else token_b
    token_ref = TOKEN_REF_A if principal == "A" else TOKEN_REF_B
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
    print("principal        :", principal, "(operator's own token", principal
          + ")")
    print("resource side    :", resource, "(operator's own identifiers)")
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
        "USER-2026-10-01-OPERATOR-APPROVAL-VERCEL-TENANT-DIFFERENTIAL-001")
    manager.record_approval_reference(record.campaign_id, approval_binding)
    authority = envelope_issuance_authority(
        authorization_reference=(
            "USER-2026-10-01-OPERATOR-AUTHORIZATION-VERCEL-TENANT-DIFFERENTIAL-001"),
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
                      "endpoint under the operator's own credential, "
                      "requesting a resource the operator owns")
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference=approval_binding)
    selection = manager.select_target(record.campaign_id, target_url=target)
    if selection.selected is None or selection.selected.target_url != target:
        raise SystemExit("campaign selector did not select the exact target")
    print("campaign         :", record.campaign_id)
    print("envelope         :", envelope.envelope_id)
    print("selected target  :", selection.selected.target_url)

    # -- 2. live authorization + mission + request + lease
    # The authorization binds the exact target's hostname, as the mission's
    # hostname-binding gate requires.
    auth = validate_live_authorization(
        PROGRAM_ID,
        "vercel-cross-tenant-differential", CAPABILITY_ID,
        target_host,
        "USER-2026-10-01-OPERATOR-AUTHORIZATION-VERCEL-TENANT-DIFFERENTIAL-001",
        allowed_paths=(urlsplit(target).path or "/",),
        ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.AUTHORIZED_INPUT_ONLY,
        credential_reference=token_ref,
        human_approval_recorded=True,
        expiration_epoch=EXPIRATION_EPOCH,
        current_epoch=ISSUED_EPOCH)

    plan = MissionPlan(
        derive_mission_id(PROGRAM_ID, target, MissionProvenance.LIVE_REAL),
        PROGRAM_ID, target,
        "one documented endpoint read under the operator's own credential, "
        "requesting a resource the operator owns",
        MissionProvenance.LIVE_REAL,
        {"max_requests": 1, "capability": CAPABILITY_ID},
        ("operator stop",), "operator")
    mission = create_live_mission_state(plan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED,
                MissionStateEnum.AUTHORIZED, MissionStateEnum.EXECUTABLE):
        mission = transition_mission_state(mission, nxt, "operator")

    request = ControlledResearchRequest(
        request_id="req-vercel-tenant-differential-live",
        bounded_plan_id=plan.mission_id,
        program_id=PROGRAM_ID, decision=DecisionType.APPROVED,
        reviewer="operator",
        decision_rationale="operator approved the exact documented endpoint, "
                           "the operator's own credential principal, and the "
                           "operator's own resource identifier",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="envelope-issued, scope-pinned observation",
        title="Authorized cross-tenant boundary cell (live)",
        description="one authorized GET of one program-documented endpoint "
                    "under one of the operator's own credentials, requesting "
                    "a resource the operator owns on either side",
        category="security_test_execution", priority="low",
        rationale="establish whether the endpoint enforces the tenant "
                  "boundary between two accounts the operator owns",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id": "vercel-cross-tenant-differential",
                         "capability": CAPABILITY_ID,
                         "documented_template": template,
                         "documented_methods": tuple(methods),
                         "principal": principal,
                         "resource_side": resource},
        evidence_references=[EvidenceReference(
            EvidenceType.SOURCE_FACT, "url", target, PROGRAM_ID)],
        authorized_scope_summary="exact documented endpoint URL",
        applicable_restrictions=["read only", "operator-owned accounts only",
                                 "no scope expansion"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", "vercel-tenant-differential-live"))

    # Both of the operator's tokens resolve through the same one-take source,
    # each under its own opaque reference; the lease selects the principal.
    source = HumanSuppliedCredentialSource({
        TOKEN_REF_A: token_a,
        TOKEN_REF_B: token_b,
    })
    lease = AuthenticatedExecutionContext(
        program_id=PROGRAM_ID, mission_id=plan.mission_id,
        authorization_id=auth.auth_id, request_id=request.request_id,
        method="GET",
        canonical_url_digest=AuthenticatedExecutionContext.url_digest(target),
        credential_reference=token_ref,
        expires_epoch=LEASE_EXPIRATION_EPOCH, source=source)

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
    # BOTH operator tokens are held to the standard, on every cell, regardless
    # of which one carried the request.
    secret_values = [token_a, token_b]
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

    # The boundary expectation for the cell: the operator's own credential
    # reading the operator's own resource on the SAME side is an expected read;
    # reading it ACROSS sides is the boundary test, where a successful read is
    # the anomaly the differential exists to detect.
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
        "substituted_placeholders": sorted(set(re.findall(r"\{([^}]+)\}", template))),
        "capability": CAPABILITY_ID,
        "established_type": CAPABILITY.establishes[0],
        "credential_principal": principal,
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

    # The caller's own resource identifiers are never written to the shape
    # record: only the placeholder names the template defines.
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
            "substituted_placeholders":
                sorted(set(re.findall(r"\{([^}]+)\}", template))),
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
        for value in ids.values():
            if value and value in shape_path.read_text(encoding="utf-8"):
                shape_path.unlink(missing_ok=True)
                outcome.unlink(missing_ok=True)
                raise SystemExit(
                    "FATAL: a substituted identifier value reached the shape "
                    "record")
        print("shape record     :", shape_path.name, len(key_names),
              "key names,", len(response_shape), "shape paths")

    print("\nsummary          :", json.dumps(
        {k: v for k, v in summary.items()}, sort_keys=True))

    if cross_side and content_returned:
        print("\nVERDICT: BOUNDARY_CROSSING_OBSERVED — the operator's "
              f"principal {principal} read the operator's own resource on side "
              f"{resource} across the tenant boundary and the endpoint "
              "returned that resource's content.  Vercel's policy requires the "
              "cross-tenant access to be reproduced between two accounts you "
              "own, which this cell does.  Retain this cell with its A->A "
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
        print("\nVERDICT: CONTROL_CELL_OBSERVED — the operator's own credential "
              f"read the operator's own resource on the same side ({principal}"
              f"->{resource}), as expected.  This is the control for the "
              "boundary cell, not a finding.")
        return 0
    print("\nVERDICT: CONTROL_CELL_NOT_OBSERVED — the same-side cell did not "
          f"return content ({status}); the differential cannot interpret the "
          "boundary cell without a working control.  No retry is attempted.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
