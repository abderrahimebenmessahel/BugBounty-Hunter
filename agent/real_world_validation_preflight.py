"""Offline Phase 46 real-world mission preflight.

This module is a deterministic reviewer of an already assembled package.  It
does not select a target, mint authority/provenance, access credentials, or
invoke any Phase 31 component.  A READY result is only a handoff for a human;
it is never authorization or execution.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from agent.capability_aware_test_construction import IntentStatus, TestIntent
from agent.operator_mission_selection import CandidateMission, _scope_assets, _url_parts
from agent.research_state_kernel import ResearchStateRepository, ResearchStateSnapshot
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from models.program import Program
from scope_validator import AuthorizationResult, ScopeValidator

PREFLIGHT_SCHEMA_VERSION = "bbh-real-world-preflight-v1"
PHASE31_ROUTE = "phase31:live_scope->mission->controlled_gate->sole_http_get_adapter->scope_validator"

class PreflightStatus(str, Enum):
    READY_FOR_OPERATOR_APPROVAL = "ready_for_operator_approval"
    BLOCKED = "blocked"

class PreflightReason(str, Enum):
    PROGRAM_MISMATCH="program_mismatch"; SCOPE_MISSING="scope_missing"; SCOPE_MISMATCH="scope_mismatch"
    TARGET_NOT_EXPLICIT="target_not_explicit"; AUTHORIZATION_MISSING="authorization_missing"; AUTHORIZATION_EXPIRED="authorization_expired"
    OPERATOR_APPROVAL_MISSING="operator_approval_missing"; TEST_CASE_MISSING="test_case_missing"; SEMANTICS_INCOMPLETE="semantics_incomplete"
    EVIDENCE_MISSING="evidence_missing"; PROVENANCE_INVALID="provenance_invalid"; FINGERPRINT_STALE="fingerprint_stale"
    CROSS_PROGRAM_REFERENCE="cross_program_reference"; ACQUISITION_REQUIREMENT_UNRESOLVED="acquisition_requirement_unresolved"
    CAPABILITY_BLOCKED="capability_blocked"; PHASE31_ROUTE_INVALID="phase31_route_invalid"; STATE_REVISION_MISMATCH="state_revision_mismatch"
    DURABLE_STATE_INVALID="durable_state_invalid"; DUPLICATE_MISSION_IDENTITY="duplicate_mission_identity"; SECRET_MATERIAL="secret_material"

def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]

@dataclass(frozen=True)
class MissionPackage:
    """Serializable references only; no secret or executable request material."""
    mission_id: str; program: Program; candidate: CandidateMission; intent: TestIntent
    test_case: SecurityTestCase; target_url: str; authorization_reference: str
    authorization_expiration_epoch: int; operator_approval_reference: str
    provenance_references: Tuple[str, ...]; durable_snapshot: ResearchStateSnapshot
    durable_state_revision: int; readiness_fingerprint: str; phase31_route: str = PHASE31_ROUTE

    @classmethod
    def create(cls, mission_id, program, candidate, intent, test_case, target_url,
               authorization_reference, authorization_expiration_epoch,
               operator_approval_reference, provenance_references, durable_snapshot,
               durable_state_revision, phase31_route=PHASE31_ROUTE):
        material=(PREFLIGHT_SCHEMA_VERSION, mission_id, program.program_id, candidate.candidate_id,
                  intent.source_binding, test_case.test_case_id, target_url, authorization_reference,
                  str(authorization_expiration_epoch), operator_approval_reference,
                  tuple(sorted(provenance_references)), durable_snapshot.fingerprint,
                  str(durable_state_revision), phase31_route)
        return cls(mission_id,program,candidate,intent,test_case,target_url,authorization_reference,
                   authorization_expiration_epoch,operator_approval_reference,tuple(sorted(provenance_references)),
                   durable_snapshot,durable_state_revision,_digest(material),phase31_route)

    def to_dict(self):
        return {"schema_version":PREFLIGHT_SCHEMA_VERSION,"mission_id":self.mission_id,
                "program_id":self.program.program_id,"candidate_id":self.candidate.candidate_id,
                "capability":self.candidate.capability,"test_case_id":self.test_case.test_case_id,
                "target_url":self.target_url,"authorization_reference":self.authorization_reference,
                "authorization_expiration_epoch":self.authorization_expiration_epoch,
                "operator_approval_reference":self.operator_approval_reference,
                "provenance_references":list(self.provenance_references),
                "durable_snapshot_fingerprint":self.durable_snapshot.fingerprint,
                "durable_state_revision":self.durable_state_revision,
                "phase31_route":self.phase31_route,"readiness_fingerprint":self.readiness_fingerprint}

@dataclass(frozen=True)
class MissionPreflightResult:
    status: PreflightStatus; mission_id: str; program_id: str; readiness_fingerprint: str
    reasons: Tuple[PreflightReason, ...]; summary: str; execution_authorized: bool = False
    def to_dict(self):
        return {"schema_version":PREFLIGHT_SCHEMA_VERSION,"status":self.status.value,"mission_id":self.mission_id,
                "program_id":self.program_id,"readiness_fingerprint":self.readiness_fingerprint,
                "reasons":[x.value for x in self.reasons],"summary":self.summary,"execution_authorized":False}
    def to_markdown(self):
        return "\n".join(("# Mission preflight", "", f"- Program: {self.program_id}",
                            f"- Mission: {self.mission_id}", f"- Decision: {self.status.value}",
                            f"- Reasons: {', '.join(x.value for x in self.reasons) or 'none'}", "",
                            self.summary, "", "This result grants neither authorization nor execution."))

_SECRET = re.compile(r"(?i)(password|bearer\s+|api[_-]?key|cookie|token=)")

def _result(package, reasons):
    ordered=tuple(sorted(set(reasons),key=lambda x:x.value))
    status=PreflightStatus.BLOCKED if ordered else PreflightStatus.READY_FOR_OPERATOR_APPROVAL
    summary=("Package is structurally complete and may be presented for operator approval; "
             "it is not authorized or executable." if not ordered else
             "Package is blocked: "+", ".join(x.value for x in ordered)+".")
    return MissionPreflightResult(status,package.mission_id,package.program.program_id,
                                  package.readiness_fingerprint,ordered,summary)

def evaluate_mission_preflight(package: MissionPackage, repository: ResearchStateRepository,
                               current_epoch: int, known_mission_ids: Tuple[str,...]=()) -> MissionPreflightResult:
    """Validate a package without side effects.  Any inconsistency blocks it."""
    if not isinstance(package,MissionPackage) or not isinstance(repository,ResearchStateRepository): raise TypeError("MissionPackage and ResearchStateRepository are required")
    reasons=[]
    expected=MissionPackage.create(package.mission_id,package.program,package.candidate,package.intent,package.test_case,
        package.target_url,package.authorization_reference,package.authorization_expiration_epoch,package.operator_approval_reference,
        package.provenance_references,package.durable_snapshot,package.durable_state_revision,package.phase31_route)
    if package.readiness_fingerprint!=expected.readiness_fingerprint: reasons.append(PreflightReason.FINGERPRINT_STALE)
    if not package.mission_id or package.mission_id in known_mission_ids: reasons.append(PreflightReason.DUPLICATE_MISSION_IDENTITY)
    if not isinstance(package.program,Program) or package.program.scope is None: reasons.append(PreflightReason.SCOPE_MISSING)
    if repository.program_id!=package.program.program_id or package.candidate.program_id!=package.program.program_id or package.intent.program_id!=package.program.program_id or package.test_case.program_id!=package.program.program_id: reasons.append(PreflightReason.CROSS_PROGRAM_REFERENCE)
    if package.candidate.target_reference!=package.target_url: reasons.append(PreflightReason.TARGET_NOT_EXPLICIT)
    try:
        parts=_url_parts(package.target_url); _scope_assets(package.program,parts.hostname.lower())
        if parts.path != package.candidate.allowed_path: reasons.append(PreflightReason.SCOPE_MISMATCH)
    except Exception: reasons.append(PreflightReason.SCOPE_MISMATCH)
    if not package.authorization_reference: reasons.append(PreflightReason.AUTHORIZATION_MISSING)
    elif not isinstance(package.authorization_expiration_epoch,int) or current_epoch>=package.authorization_expiration_epoch: reasons.append(PreflightReason.AUTHORIZATION_EXPIRED)
    if not package.operator_approval_reference: reasons.append(PreflightReason.OPERATOR_APPROVAL_MISSING)
    if package.test_case.validation_status is not TestCaseValidationStatus.VALID: reasons.append(PreflightReason.TEST_CASE_MISSING)
    if not package.test_case.evidence_references: reasons.append(PreflightReason.EVIDENCE_MISSING)
    if not package.provenance_references or any(not x for x in package.provenance_references): reasons.append(PreflightReason.PROVENANCE_INVALID)
    if package.intent.status is not IntentStatus.ELIGIBLE_EXISTING_TEST_CASE: reasons.append(PreflightReason.CAPABILITY_BLOCKED)
    if package.intent.missing_requirements: reasons.append(PreflightReason.ACQUISITION_REQUIREMENT_UNRESOLVED)
    if package.intent.source_binding not in package.test_case.provenance_notes: reasons.append(PreflightReason.SEMANTICS_INCOMPLETE)
    if package.phase31_route!=PHASE31_ROUTE: reasons.append(PreflightReason.PHASE31_ROUTE_INVALID)
    if any(_SECRET.search(str(x)) for x in package.to_dict().values()): reasons.append(PreflightReason.SECRET_MATERIAL)
    try:
        snapshot=repository.load_snapshot()
        if snapshot!=package.durable_snapshot or snapshot.revision!=package.durable_state_revision: reasons.append(PreflightReason.STATE_REVISION_MISMATCH)
    except Exception: reasons.append(PreflightReason.DURABLE_STATE_INVALID)
    return _result(package,reasons)
