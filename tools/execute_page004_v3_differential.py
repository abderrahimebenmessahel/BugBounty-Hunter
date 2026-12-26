"""Execute the authorized Page004 baseline pair for the v3 campaign.

Caller side of the Phase 31 boundary, for the campaign materialized by
``tools/issue_fresh_page004_v3_authorization.py``.  For EACH of the two exact
authorized targets it: selects it deterministically, runs the sixteen gates
through ``CampaignManager.execute`` (which debits the budget BEFORE any
request), issues exactly ONE GET through the frozen ``LiveValidationRunner``
whose in-process retention persists the bounded carrier as an
``ObservedLinkSet``, then records the retained reference on the campaign
session via the repaired ``record_retained_evidence`` path.

Total request budget: 2.  No third request is issued for any reason.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, ".")

from agent.approval_gate import AuthorizationDecision, DecisionType
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.controlled_execution import (ControlledOperationCategory,
                                        ControlledResearchRequest)
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_authorization import CredentialPolicy, RedirectPolicy
from agent.live_validation import LiveValidationRunner
from agent.mission_control import (MissionPlan, MissionProvenance,
                                   MissionStateEnum, create_live_mission_state,
                                   derive_mission_id, save_mission_state,
                                   load_mission_state, transition_mission_state)
from agent.research_planning import EvidenceReference, EvidenceType
from ingestion.transport import PROVENANCE_TOKEN_FACTORY
from models.scope import Scope
from scope_validator import ScopeValidator

from tools.issue_fresh_page004_v3_authorization import (
    ROOT, issue)

PID = "13291"
TARGETS = (
    "https://help.nextcloud.com/latest?page=1",
    "https://help.nextcloud.com/latest?page=2",
)
MISSIONS_DIR = ROOT / "missions"
OBSERVED_LINKS_DIR = ROOT / "observed_links"


def build_executor(mission_id, authorization_id, scope_fp):
    """The canonical executor with production retention wired in (Phase 83)."""
    from agent.live_evidence_retention import LiveEvidenceRetention
    from agent.observed_links import ObservedLinkStore

    program = json.loads(Path("data/programs/13291.json").read_text())
    scope = Scope(**program["scope"])
    validator = ScopeValidator()
    validator.load_scope(scope)
    retention = LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(str(OBSERVED_LINKS_DIR)),
        program_id=PID,
        scope_fingerprint=scope_fp,
        mission_id=mission_id,
        authorization_id=authorization_id)
    return ControlledEvidenceExecutor(
        adapters=[HttpGetEvidenceAdapter(scope_validator=validator)],
        retention=retention)


def build_mission(target):
    plan = MissionPlan(
        mission_id=derive_mission_id(PID, target, MissionProvenance.LIVE_REAL),
        program_id=PID,
        target_reference=target,
        scope_summary=("operator-pinned program 13291 scope asset "
                       "help.nextcloud.com (url); exact path /latest; exact "
                       "query representation " + target.split("?", 1)[1]),
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": 1, "target_requests": 1},
        stop_conditions=("operator stop", "budget exhausted", "scope loss"),
        human_selected_by="human-operator")
    state = create_live_mission_state(plan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED,
                MissionStateEnum.AUTHORIZED, MissionStateEnum.EXECUTABLE):
        state = transition_mission_state(
            state, nxt, "operator-authorized campaign boundary")
    save_mission_state(state, MISSIONS_DIR)
    reloaded = load_mission_state(MISSIONS_DIR, plan.mission_id)
    if reloaded is None or reloaded.state is not MissionStateEnum.EXECUTABLE:
        raise RuntimeError("persisted mission is not executable")
    return reloaded


def build_request(target, mission_id, approval_ref, envelope_id, seq):
    return ControlledResearchRequest(
        request_id="req-page004-v3-%02d" % seq,
        bounded_plan_id="plan-page004-v3-%02d" % seq,
        program_id=PID,
        decision=DecisionType.APPROVED,
        reviewer=approval_ref,
        decision_rationale=("operator approved the exact baseline pair and "
                            "the 2-request budget"),
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale=("envelope %s binds the exact target, "
                                 "capability and budget" % envelope_id),
        title="controlled duplicate-parameter baseline observation",
        description=("one authorized GET of the exact baseline URL %s" % target),
        category="security_test_execution",
        priority="low",
        rationale="establish the pagination self-reference baseline",
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={"test_case_id":
                         "duplicate-parameter-get-latest-help-nextcloud-com-"
                         "page004-differential"},
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=target, program_id=PID)],
        authorized_scope_summary="https://help.nextcloud.com",
        applicable_restrictions=["read only", "no scope expansion",
                                 "one request per target"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport",
            request_id="req-page004-v3-%02d" % seq))


def main():
    from agent.campaign_manager import CampaignManager

    auth_path = ROOT / "live_authorization.json"
    env_path = ROOT / "envelope.json"
    ctx_path = ROOT / "issued_context.json"
    if ctx_path.exists():
        # Idempotent: the fresh authorization was already materialized in a
        # previous run of the same operator act.  Reuse it verbatim; a second
        # registration of the deterministic campaign id would be refused.
        issued = json.loads(ctx_path.read_text())
        assert auth_path.exists()
        print("reusing already-issued authorization:", ctx_path)
    elif auth_path.exists() and env_path.exists():
        # The campaign was registered by an earlier run of the same operator
        # act but the execution context was not yet persisted.  Rebuild it
        # from the authorization and envelope material only; no re-issuance.
        auth_rec = json.loads(auth_path.read_text())
        env_rec = json.loads(env_path.read_text())
        records = list((ROOT / "campaign_manager").glob("*/record.json"))
        campaign_id = records[0].parent.name
        issued = {
            "campaign_id": campaign_id,
            "envelope_id": env_rec["envelope_id"],
            "auth_id": auth_rec["auth_id"],
            "operation_identity": env_rec["operation_identity"],
            "scope_fingerprint": env_rec["scope_fingerprint"],
            "max_total_requests": env_rec["max_total_requests"],
            "authorized_targets": list(env_rec["authorized_targets"]),
            "issued_epoch": env_rec["issued_epoch"],
            "expiration_epoch": env_rec["expiration_epoch"],
        }
        ctx_path.write_text(json.dumps(issued, indent=2, sort_keys=True),
                            encoding="utf-8")
        print("reconstructed execution context from persisted artifacts:",
              ctx_path)
    else:
        issued = issue()
    campaign_id = issued["campaign_id"]
    envelope_id = issued["envelope_id"]
    scope_fp = issued["scope_fingerprint"]
    print("issued:", json.dumps(issued, indent=2, sort_keys=True))

    # Re-resolve the manager over the same root the issuance used.
    from tools.issue_fresh_page004_v3_authorization import (
        APPROVAL_BINDING, AUTHORIZATION_REFERENCE)
    manager = CampaignManager(
        programs_dir="data/programs",
        observed_links_dir=str(OBSERVED_LINKS_DIR),
        campaigns_dir=str(ROOT / "campaigns"),
        registry_dir=str(ROOT / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: issued["issued_epoch"])

    from agent.live_authorization import validate_live_authorization
    auth = validate_live_authorization(
        PID,
        "duplicate-parameter-get-latest-help-nextcloud-com-page004-differential",
        "controlled_duplicate_parameter_observation",
        "help.nextcloud.com",
        AUTHORIZATION_REFERENCE,
        allowed_paths=("/latest",),
        ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}),
        max_requests=2,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        credential_reference=None,
        human_approval_recorded=True,
        expiration_epoch=issued["expiration_epoch"],
        current_epoch=issued["issued_epoch"])
    runner = LiveValidationRunner(auth)

    results = []
    for seq, target in enumerate(TARGETS, start=1):
        selection = manager.select_target(campaign_id)
        if selection.selected is None:
            raise SystemExit("selection refused for %s: %s"
                             % (target, selection.stopping_conditions))
        if selection.selected.target_url != target:
            raise SystemExit("deterministic selection %r != authorized %r"
                             % (selection.selected.target_url, target))

        outcome = manager.execute(campaign_id, target_url=target,
                                  method="GET", request_count=1,
                                  live_runner=runner)
        failed = [g for g in outcome.get("gates", [])
                  if g.get("result") == "FAIL"]
        if failed:
            raise SystemExit("gate failed for %s: %s"
                             % (target, failed[0]))
        if outcome.get("requests_consumed") != seq:
            raise SystemExit("budget not advanced as expected: %s"
                             % outcome.get("requests_consumed"))

        mission = build_mission(target)
        request = build_request(target, mission.plan.mission_id,
                                APPROVAL_BINDING, envelope_id, seq)
        executor = build_executor(mission.plan.mission_id, auth.auth_id,
                                  scope_fp)

        status, evidence, audit = runner.run(
            target, "GET", mission_state=mission,
            controlled_request=request, evidence_executor=executor)

        retention = executor.last_retention_result
        recorded = None
        if retention is not None and retention.status.value == "retained":
            session = manager.record_retained_evidence(campaign_id, retention)
            recorded = {
                "evidence_count": len(session.evidence),
                "reference": dict(session.evidence[-1]),
            }

        results.append({
            "target": target,
            "runner_status": status,
            "runner_requests_made": runner.requests_made,
            "retention": retention.to_dict() if retention else None,
            "recorded": recorded,
            "audit": audit.to_dict() if hasattr(audit, "to_dict") else str(audit),
        })

    out = ROOT / "execution_result.json"
    out.write_text(json.dumps(results, indent=2, sort_keys=True),
                   encoding="utf-8")
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
