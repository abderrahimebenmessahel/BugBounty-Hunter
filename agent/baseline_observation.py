"""Offline, non-authorizing baseline-observation representation.

This module deliberately stops at a typed mission *representation*.  It does
not persist selections, produce approvals, construct authorization material,
or invoke any execution component.  A baseline observation is not a finding,
candidate, capability, or vulnerability hypothesis.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from typing import Tuple
from urllib.parse import urlsplit

from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from agent.security_test_case import (
    SecurityTestCase,
    SecurityTestCaseOrigin,
    TestCaseValidationStatus,
)
from models.program import Platform, Program
from models.scope import AssetType, Scope, ScopeMatch
from scope_validator import AuthorizationResult, ScopeValidator


BASELINE_OBSERVATION_SCHEMA = "bbh-baseline-observation-v1"
BASELINE_OBSERVATION_KIND = "baseline_observation"


class BaselineObservationError(ValueError):
    """Raised when an exact baseline binding cannot be established."""


def _digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:32]


def scope_snapshot_fingerprint(scope: Scope) -> str:
    """Return the deterministic identity of the complete locally supplied scope."""
    if not isinstance(scope, Scope) or not scope.program_id:
        raise BaselineObservationError("matching Scope is required")
    return _digest(scope.to_dict())


def _exact_https_path(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise BaselineObservationError("exact HTTPS asset is required")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise BaselineObservationError("exact HTTPS asset is malformed") from exc
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or
            parsed.password or port not in (None, 443) or parsed.query or parsed.fragment):
        raise BaselineObservationError("asset must be an exact credential-free HTTPS URL")
    if parsed.path in ("", "/"):
        raise BaselineObservationError("an explicit non-root asset path is required")
    return parsed.path


def _platform_matches_scope_source(program: Program) -> bool:
    if program.scope is None:
        return False
    expected = {"HackerOne": Platform.HACKERONE, "Bugcrowd": Platform.BUGCROWD}
    return expected.get(program.scope.source) is program.platform


@dataclass(frozen=True)
class ExactScopeAssetSelection:
    """A caller-supplied reference to an already explicit operator selection.

    This is descriptive input only.  Constructing it neither writes an
    operator-selection record nor carries permission to perform an action.
    """
    program_id: str
    selected_scope_asset_value: str
    selected_scope_asset_type: str
    target_url: str
    exact_path: str
    operator_selection_reference: str
    selection_event_reference: str
    scope_match: ScopeMatch | None = None


@dataclass(frozen=True)
class BaselineObservationProvenance:
    program_id: str
    scope_snapshot_fingerprint: str
    selected_scope_asset_value: str
    selected_scope_asset_type: str
    target_url: str
    exact_path: str
    purpose: str
    operator_selection_reference: str
    selection_event_reference: str
    intent_id: str
    execution_authorized: bool = False
    scope_match_fingerprint: str = ""

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "scope_snapshot_fingerprint": self.scope_snapshot_fingerprint,
            "selected_scope_asset_value": self.selected_scope_asset_value,
            "selected_scope_asset_type": self.selected_scope_asset_type,
            "target_url": self.target_url,
            "exact_path": self.exact_path,
            "purpose": self.purpose,
            "operator_selection_reference": self.operator_selection_reference,
            "selection_event_reference": self.selection_event_reference,
            "intent_id": self.intent_id,
            "execution_authorized": False,
            "scope_match_fingerprint": self.scope_match_fingerprint,
        }


@dataclass(frozen=True)
class BaselineObservationIntent:
    intent_id: str
    program_id: str
    scope_snapshot_fingerprint: str
    selected_scope_asset_value: str
    selected_scope_asset_type: str
    target_url: str
    exact_path: str
    operation: ControlledOperationCategory
    observation_kind: str
    scope_validation_result: AuthorizationResult
    operator_selection_reference: str
    selection_event_reference: str
    restrictions: Tuple[str, ...]
    provenance: BaselineObservationProvenance
    execution_authorized: bool = False
    scope_match: ScopeMatch | None = None

    def to_dict(self) -> dict:
        return {
            "schema_version": BASELINE_OBSERVATION_SCHEMA,
            "intent_id": self.intent_id,
            "program_id": self.program_id,
            "scope_snapshot_fingerprint": self.scope_snapshot_fingerprint,
            "selected_scope_asset_value": self.selected_scope_asset_value,
            "selected_scope_asset_type": self.selected_scope_asset_type,
            "target_url": self.target_url,
            "exact_path": self.exact_path,
            "operation": self.operation.value,
            "observation_kind": self.observation_kind,
            "scope_validation_result": self.scope_validation_result.value,
            "operator_selection_reference": self.operator_selection_reference,
            "selection_event_reference": self.selection_event_reference,
            "restrictions": list(self.restrictions),
            "provenance": self.provenance.to_dict(),
            "execution_authorized": False,
            "scope_match": self.scope_match.to_dict() if self.scope_match else None,
        }


def create_baseline_observation_intent(
    program: Program,
    selection: ExactScopeAssetSelection,
    scope_validator: ScopeValidator,
    supplied_scope_snapshot_fingerprint: str,
) -> BaselineObservationIntent:
    """Derive an intent solely from an exact, locally validated scope asset."""
    if not isinstance(program, Program) or program.scope is None:
        raise BaselineObservationError("Program with matching Scope is required")
    if not isinstance(selection, ExactScopeAssetSelection) or not isinstance(scope_validator, ScopeValidator):
        raise BaselineObservationError("exact selection and ScopeValidator are required")
    if (program.scope.program_id != program.program_id or selection.program_id != program.program_id):
        raise BaselineObservationError("program/scope/selection identity mismatch")
    if not _platform_matches_scope_source(program):
        raise BaselineObservationError("program platform and scope source are inconsistent")
    if not selection.operator_selection_reference or not selection.selection_event_reference:
        raise BaselineObservationError("explicit operator selection references are required")
    if selection.scope_match is None and selection.target_url != selection.selected_scope_asset_value:
        raise BaselineObservationError("target URL must equal the exact selected scope asset")
    if selection.exact_path != _exact_https_path(selection.target_url):
        raise BaselineObservationError("selected exact path does not match target URL")

    actual_fingerprint = scope_snapshot_fingerprint(program.scope)
    loaded_scope = scope_validator.get_scope(program.program_id)
    if (supplied_scope_snapshot_fingerprint != actual_fingerprint or loaded_scope is None or
            scope_snapshot_fingerprint(loaded_scope) != actual_fingerprint):
        raise BaselineObservationError("scope snapshot fingerprint is stale or not loaded")
    if scope_validator.validate(program.program_id, selection.target_url) is not AuthorizationResult.AUTHORIZED:
        raise BaselineObservationError("exact selected asset is not authorized by ScopeValidator")

    if selection.scope_match is not None:
        matched = scope_validator.match(program.program_id, selection.target_url, require_url=True)
        if (matched is None or matched != selection.scope_match or
                matched.target_url != selection.target_url):
            raise BaselineObservationError("ScopeMatch is stale, forged, or not bound to target")

    matches = [asset for asset in program.scope.in_scope if asset.value == selection.selected_scope_asset_value]
    if len(matches) != 1:
        raise BaselineObservationError("selected asset is absent or ambiguous in persisted scope")
    asset = matches[0]
    asset_type = asset.asset_type.value if isinstance(asset.asset_type, AssetType) else str(asset.asset_type)
    if selection.selected_scope_asset_type != asset_type:
        raise BaselineObservationError("selected asset type does not match persisted scope")

    restrictions = tuple(sorted(str(item.value if hasattr(item, "value") else item)
                                for item in program.scope.restrictions))
    material = {
        "schema": BASELINE_OBSERVATION_SCHEMA,
        "program_id": program.program_id,
        "scope_snapshot_fingerprint": actual_fingerprint,
        "asset": selection.selected_scope_asset_value,
        "asset_type": selection.selected_scope_asset_type,
        "target_url": selection.target_url,
        "exact_path": selection.exact_path,
        "operator_selection_reference": selection.operator_selection_reference,
        "selection_event_reference": selection.selection_event_reference,
        "restrictions": restrictions,
        "scope_match": selection.scope_match.to_dict() if selection.scope_match else None,
    }
    intent_id = "baseline-intent-" + _digest(material)
    provenance = BaselineObservationProvenance(
        program_id=program.program_id,
        scope_snapshot_fingerprint=actual_fingerprint,
        selected_scope_asset_value=selection.selected_scope_asset_value,
        selected_scope_asset_type=selection.selected_scope_asset_type,
        target_url=selection.target_url,
        exact_path=selection.exact_path,
        purpose=BASELINE_OBSERVATION_KIND,
        operator_selection_reference=selection.operator_selection_reference,
        selection_event_reference=selection.selection_event_reference,
        intent_id=intent_id,
        scope_match_fingerprint=selection.scope_match.fingerprint if selection.scope_match else "",
    )
    return BaselineObservationIntent(
        intent_id=intent_id,
        program_id=program.program_id,
        scope_snapshot_fingerprint=actual_fingerprint,
        selected_scope_asset_value=selection.selected_scope_asset_value,
        selected_scope_asset_type=selection.selected_scope_asset_type,
        target_url=selection.target_url,
        exact_path=selection.exact_path,
        operation=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        observation_kind=BASELINE_OBSERVATION_KIND,
        scope_validation_result=AuthorizationResult.AUTHORIZED,
        operator_selection_reference=selection.operator_selection_reference,
        selection_event_reference=selection.selection_event_reference,
        restrictions=restrictions,
        provenance=provenance,
        scope_match=selection.scope_match,
    )


class BaselineSecurityTestCaseValidator:
    """Strict structural validator; it intentionally does not accept hypotheses."""

    @staticmethod
    def validate(test_case: SecurityTestCase, intent: BaselineObservationIntent) -> TestCaseValidationStatus:
        if not isinstance(test_case, SecurityTestCase) or not isinstance(intent, BaselineObservationIntent):
            return TestCaseValidationStatus.INVALID_MISSING_PROVENANCE
        if (test_case.case_origin is not SecurityTestCaseOrigin.BASELINE_OBSERVATION or
                test_case.hypothesis_id is not None or test_case.program_id != intent.program_id or
                test_case.operation_category is not ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK):
            return TestCaseValidationStatus.INVALID_MISSING_PROVENANCE
        binding = "BaselineObservationIntent:" + intent.intent_id
        if test_case.source_binding != binding or test_case.provenance_notes != binding:
            return TestCaseValidationStatus.INVALID_MISSING_PROVENANCE
        if test_case.authorized_scope_summary != intent.target_url:
            return TestCaseValidationStatus.INVALID_SCOPE_VIOLATION
        if test_case.scope_match != intent.scope_match:
            return TestCaseValidationStatus.INVALID_SCOPE_VIOLATION
        if test_case.test_parameters != {"check_type": "http_get_evidence", "target_url": intent.target_url}:
            return TestCaseValidationStatus.INVALID_MISSING_PARAMETERS
        if test_case.applicable_restrictions != list(intent.restrictions):
            return TestCaseValidationStatus.INVALID_RESTRICTION_VIOLATION
        expected_ref = EvidenceReference(EvidenceType.SOURCE_FACT, "asset", intent.target_url, intent.program_id,
                                         analyst_type="baseline_observation")
        if len(test_case.evidence_references) != 1 or test_case.evidence_references[0] != expected_ref:
            return TestCaseValidationStatus.INVALID_MISSING_PROVENANCE
        return TestCaseValidationStatus.VALID


def build_baseline_security_test_case(intent: BaselineObservationIntent) -> SecurityTestCase:
    """Build the one safe GET-only representation from an already valid intent."""
    if not isinstance(intent, BaselineObservationIntent):
        raise BaselineObservationError("BaselineObservationIntent is required")
    binding = "BaselineObservationIntent:" + intent.intent_id
    material = {"intent_id": intent.intent_id, "operation": intent.operation.value, "target_url": intent.target_url}
    test_case = SecurityTestCase(
        test_case_id="baseline-case-" + _digest(material),
        program_id=intent.program_id,
        hypothesis_id=None,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_objective="Baseline observation of explicitly selected scoped asset",
        test_parameters={"check_type": "http_get_evidence", "target_url": intent.target_url},
        authorized_scope_summary=intent.target_url,
        applicable_restrictions=list(intent.restrictions),
        evidence_references=[EvidenceReference(EvidenceType.SOURCE_FACT, "asset", intent.target_url,
                                               intent.program_id, analyst_type="baseline_observation")],
        validation_status=TestCaseValidationStatus.VALID,
        validation_rationale="Structurally valid baseline observation; no execution authority.",
        generated_by="baseline_observation_factory",
        provenance_notes=binding,
        case_origin=SecurityTestCaseOrigin.BASELINE_OBSERVATION,
        source_binding=binding,
        scope_match=intent.scope_match,
    )
    status = BaselineSecurityTestCaseValidator.validate(test_case, intent)
    if status is not TestCaseValidationStatus.VALID:
        raise BaselineObservationError("baseline SecurityTestCase validation failed")
    return test_case


@dataclass(frozen=True)
class BaselineObservationMission:
    """A non-candidate, non-executable projection for future preflight work."""
    mission_id: str
    program_id: str
    selected_scope_asset_value: str
    selected_scope_asset_type: str
    target_url: str
    exact_path: str
    scope_snapshot_fingerprint: str
    intent_id: str
    test_case_id: str
    case_origin: SecurityTestCaseOrigin
    execution_authorized: bool = False

    def to_dict(self) -> dict:
        return {
            "schema_version": BASELINE_OBSERVATION_SCHEMA,
            "mission_id": self.mission_id,
            "program_id": self.program_id,
            "selected_scope_asset_value": self.selected_scope_asset_value,
            "selected_scope_asset_type": self.selected_scope_asset_type,
            "target_url": self.target_url,
            "exact_path": self.exact_path,
            "scope_snapshot_fingerprint": self.scope_snapshot_fingerprint,
            "intent_id": self.intent_id,
            "test_case_id": self.test_case_id,
            "case_origin": self.case_origin.value,
            "execution_authorized": False,
        }


def build_baseline_observation_mission(
    intent: BaselineObservationIntent, test_case: SecurityTestCase,
) -> BaselineObservationMission:
    if BaselineSecurityTestCaseValidator.validate(test_case, intent) is not TestCaseValidationStatus.VALID:
        raise BaselineObservationError("cannot project an invalid baseline SecurityTestCase")
    mission_id = "baseline-mission-" + _digest((intent.intent_id, test_case.test_case_id, intent.target_url))
    return BaselineObservationMission(
        mission_id=mission_id,
        program_id=intent.program_id,
        selected_scope_asset_value=intent.selected_scope_asset_value,
        selected_scope_asset_type=intent.selected_scope_asset_type,
        target_url=intent.target_url,
        exact_path=intent.exact_path,
        scope_snapshot_fingerprint=intent.scope_snapshot_fingerprint,
        intent_id=intent.intent_id,
        test_case_id=test_case.test_case_id,
        case_origin=SecurityTestCaseOrigin.BASELINE_OBSERVATION,
    )


class BaselineApprovalState(str, Enum):
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_GRANTED = "approval_granted"
    APPROVAL_REJECTED = "approval_rejected"


@dataclass(frozen=True)
class BaselineApprovalPacket:
    """Human-readable request for approval; construction grants nothing."""
    packet_id: str; program_id: str; scope_snapshot_fingerprint: str
    asset: str; asset_type: str; target_url: str; exact_path: str
    operation: ControlledOperationCategory; purpose: str; intent_id: str
    test_case_id: str; mission_id: str
    state: BaselineApprovalState = BaselineApprovalState.APPROVAL_REQUESTED
    execution_authorized: bool = False

    def to_dict(self) -> dict:
        return {"packet_id":self.packet_id,"program_id":self.program_id,
                "scope_snapshot_fingerprint":self.scope_snapshot_fingerprint,"asset":self.asset,
                "asset_type":self.asset_type,"target_url":self.target_url,"exact_path":self.exact_path,
                "operation":self.operation.value,"purpose":self.purpose,"intent_id":self.intent_id,
                "test_case_id":self.test_case_id,"mission_id":self.mission_id,"state":self.state.value,
                "execution_authorized":False}


def build_baseline_approval_packet(intent: BaselineObservationIntent, test_case: SecurityTestCase,
                                  mission: BaselineObservationMission) -> BaselineApprovalPacket:
    if BaselineSecurityTestCaseValidator.validate(test_case, intent) is not TestCaseValidationStatus.VALID:
        raise BaselineObservationError("invalid baseline case cannot request approval")
    if (mission.intent_id != intent.intent_id or mission.test_case_id != test_case.test_case_id or
        mission.target_url != intent.target_url or mission.exact_path != intent.exact_path or
        mission.scope_snapshot_fingerprint != intent.scope_snapshot_fingerprint):
        raise BaselineObservationError("approval packet binding mismatch")
    material=(intent.intent_id,test_case.test_case_id,mission.mission_id,intent.scope_snapshot_fingerprint,intent.target_url)
    return BaselineApprovalPacket("baseline-approval-"+_digest(material),intent.program_id,intent.scope_snapshot_fingerprint,
        intent.selected_scope_asset_value,intent.selected_scope_asset_type,intent.target_url,intent.exact_path,
        intent.operation,BASELINE_OBSERVATION_KIND,intent.intent_id,test_case.test_case_id,mission.mission_id)


@dataclass(frozen=True)
class BaselineMissionPackage:
    """Shared-preflight-compatible baseline subject, not an authorization."""
    package_id: str; program_id: str; scope_snapshot_fingerprint: str
    intent_id: str; test_case_id: str; mission_id: str; approval_packet_id: str
    target_url: str; exact_path: str; asset: str; asset_type: str
    approval_state: BaselineApprovalState; execution_authorized: bool = False


@dataclass(frozen=True)
class BaselineControlledRequestProjection:
    """Exact request-shaped data; deliberately not ControlledResearchRequest."""
    program_id: str; test_case_id: str; target_url: str; exact_path: str
    method: str; credential_policy: str; approval_packet_id: str
    execution_authorized: bool = False


def build_baseline_mission_package(intent: BaselineObservationIntent, test_case: SecurityTestCase,
                                   mission: BaselineObservationMission, packet: BaselineApprovalPacket) -> BaselineMissionPackage:
    if packet.state is not BaselineApprovalState.APPROVAL_REQUESTED:
        raise BaselineObservationError("baseline package accepts approval request only; approval is external")
    if (packet.program_id != intent.program_id or packet.intent_id != intent.intent_id or
        packet.test_case_id != test_case.test_case_id or packet.mission_id != mission.mission_id or
        packet.target_url != intent.target_url or packet.exact_path != intent.exact_path or
        packet.scope_snapshot_fingerprint != intent.scope_snapshot_fingerprint):
        raise BaselineObservationError("baseline package binding mismatch")
    package_id="baseline-package-"+_digest((packet.packet_id,intent.intent_id,test_case.test_case_id,mission.mission_id))
    return BaselineMissionPackage(package_id,intent.program_id,intent.scope_snapshot_fingerprint,intent.intent_id,
        test_case.test_case_id,mission.mission_id,packet.packet_id,intent.target_url,intent.exact_path,
        intent.selected_scope_asset_value,intent.selected_scope_asset_type,packet.state)


def project_baseline_controlled_request(package: BaselineMissionPackage, intent: BaselineObservationIntent,
                                        test_case: SecurityTestCase) -> BaselineControlledRequestProjection:
    if BaselineSecurityTestCaseValidator.validate(test_case,intent) is not TestCaseValidationStatus.VALID:
        raise BaselineObservationError("invalid baseline projection")
    if (package.approval_state is not BaselineApprovalState.APPROVAL_REQUESTED or
        package.program_id != intent.program_id or package.scope_snapshot_fingerprint != intent.scope_snapshot_fingerprint or
        package.intent_id != intent.intent_id or package.test_case_id != test_case.test_case_id or
        package.target_url != intent.target_url or package.exact_path != intent.exact_path or
        package.asset != intent.selected_scope_asset_value or package.asset_type != intent.selected_scope_asset_type):
        raise BaselineObservationError("non-authorizing projection binding mismatch")
    return BaselineControlledRequestProjection(intent.program_id,test_case.test_case_id,intent.target_url,
        intent.exact_path,"GET","none",package.approval_packet_id)
