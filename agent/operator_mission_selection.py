"""Operator-facing bridge from existing hunting candidates to live missions.

This module is deliberately a *presentation and selection* layer.  It reads
the existing ``HuntingPlan``, ``Program`` and ``Scope`` records; it creates no
target inventory, performs no discovery and has no execution capability.
Selecting a candidate is not approval, authorization, or a request.

The only values derived here are mechanical values already recorded in trusted
program/scope/candidate/test-case objects (hostname, path, capability and
bounded request estimate).  A LiveAuthorization is always supplied by the
operator through the existing Phase 31 model; this module never manufactures
an authorization reference, expiry, credentials, test input, or test case.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple
from urllib.parse import urlsplit

from agent.hunting_planner import HuntingCandidate, HuntingPlan
from agent.live_authorization import LiveAuthorization
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from models.program import Program
from scope_validator import AuthorizationResult, ScopeValidator

__all__ = [
    "OPERATOR_SELECTION_SCHEMA_VERSION", "OperatorMissionSelectionError",
    "CandidateMission", "CandidateMissionList", "HighValueMissionProjection",
    "SelectionStatus", "SelectedMission", "present_candidate_missions",
    "present_high_value_candidate_missions", "merge_candidate_mission_lists",
    "select_candidate_mission",
]

OPERATOR_SELECTION_SCHEMA_VERSION = "bbh-operator-mission-selection-v1"


class OperatorMissionSelectionError(ValueError):
    """Fail-closed selection or source-context rejection."""


class SelectionStatus(str, Enum):
    BLOCKED_PENDING_AUTHORIZATION = "BLOCKED_PENDING_AUTHORIZATION"
    PENDING_EXISTING_GATES = "PENDING_EXISTING_GATES"


@dataclass(frozen=True)
class CandidateMission:
    """A finite, presentation-only candidate derived from existing records."""
    candidate_id: str
    program_id: str
    program_name: str
    target_reference: str
    hostname: str
    allowed_path: str
    scope_assets: Tuple[str, ...]
    capability: str
    reason: str
    expected_request_count: Optional[int]
    required_authorization: str
    missing_prerequisites: Tuple[str, ...]
    required_operator_approval: bool = True
    source_kind: str = "standard_hunting"
    source_candidate_id: str = ""
    evidence_references: Tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "candidate_id": self.candidate_id, "program_id": self.program_id,
            "program_name": self.program_name, "target_reference": self.target_reference,
            "hostname": self.hostname, "allowed_path": self.allowed_path,
            "scope_assets": list(self.scope_assets), "capability": self.capability,
            "reason": self.reason, "expected_request_count": self.expected_request_count,
            "required_authorization": self.required_authorization,
            "missing_prerequisites": list(self.missing_prerequisites),
            "required_operator_approval": True,
            "source_kind": self.source_kind,
            "source_candidate_id": self.source_candidate_id,
            "evidence_references": list(self.evidence_references),
        }


@dataclass(frozen=True)
class CandidateMissionList:
    schema_version: str
    program_id: str
    missions: Tuple[CandidateMission, ...]

    def to_dict(self) -> dict:
        return {"schema_version": self.schema_version, "program_id": self.program_id,
                "missions": [m.to_dict() for m in self.missions]}

    def to_markdown(self) -> str:
        lines = ["# Candidate missions", "",
                 "These are proposals from existing program, scope and evidence records.",
                 "Selecting one is required before any live mission can be considered; it is not authorization or execution.", ""]
        if not self.missions:
            lines.append("No eligible in-scope candidate missions are available.")
        for mission in self.missions:
            lines.extend([f"## {mission.candidate_id}",
                          f"- Program: {mission.program_name} ({mission.program_id})",
                          f"- Target / hostname: {mission.target_reference} / {mission.hostname}",
                          f"- Scope/path constraint: {', '.join(mission.scope_assets)}; {mission.allowed_path}",
                          f"- Proposed capability: {mission.capability}",
                          f"- Expected request count: {mission.expected_request_count if mission.expected_request_count is not None else 'not determinable'}",
                          f"- Why proposed: {mission.reason}",
                          f"- Required operator approval: {mission.required_operator_approval}",
                          f"- Missing prerequisites: {', '.join(mission.missing_prerequisites)}", ""])
        return "\n".join(lines)


@dataclass(frozen=True)
class HighValueMissionProjection:
    """Projection report using the existing mission-list type.

    A HighValue candidate with a non-URL recorded reference is an observation,
    not an implicit target.  It is therefore reported as non-selectable rather
    than being guessed, filtered silently, or widened into a mission.
    """
    candidate_missions: CandidateMissionList
    non_selectable: Tuple[Tuple[str, str], ...]

    def to_dict(self) -> dict:
        return {
            "candidate_missions": self.candidate_missions.to_dict(),
            "non_selectable": [
                {"candidate_id": candidate_id, "reason": reason}
                for candidate_id, reason in self.non_selectable
            ],
        }


@dataclass(frozen=True)
class SelectedMission:
    """Human selection plus a non-executable derived mission draft.

    ``PENDING_EXISTING_GATES`` is intentionally not an executable state.  The
    canonical proposal/test-case/authorization/scope/execution gates remain
    independent and must all run downstream.
    """
    schema_version: str
    status: SelectionStatus
    selected_by: str
    candidate: CandidateMission
    test_case_id: Optional[str]
    derived_hostname: str
    derived_allowed_paths: Tuple[str, ...]
    derived_capability: str
    derived_request_budget: Optional[int]
    missing_prerequisites: Tuple[str, ...]
    execution_authorized: bool = False

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version, "status": self.status.value,
            "selected_by": self.selected_by, "candidate": self.candidate.to_dict(),
            "test_case_id": self.test_case_id, "derived_hostname": self.derived_hostname,
            "derived_allowed_paths": list(self.derived_allowed_paths),
            "derived_capability": self.derived_capability,
            "derived_request_budget": self.derived_request_budget,
            "missing_prerequisites": list(self.missing_prerequisites),
            "execution_authorized": False,
        }


def _url_parts(target: str):
    try:
        parts = urlsplit(target)
        port = parts.port
    except ValueError as exc:
        raise OperatorMissionSelectionError("candidate target URL is malformed") from exc
    if (parts.scheme != "https" or not parts.hostname or parts.username or
            parts.password or port not in (None, 443)):
        raise OperatorMissionSelectionError("candidate target is not an unambiguous HTTPS target")
    return parts


def _scope_assets(program: Program, hostname: str) -> Tuple[str, ...]:
    if program.scope is None or program.scope.program_id != program.program_id:
        raise OperatorMissionSelectionError("program has no matching trusted scope")
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    if validator.validate(program.program_id, hostname) is not AuthorizationResult.AUTHORIZED:
        raise OperatorMissionSelectionError("candidate hostname is not positively in program scope")
    # Only positively matching in-scope assets are displayed; this is a
    # presentation echo, not a substitute for ScopeValidator at execution.
    return tuple(sorted(asset.value for asset in program.scope.in_scope
                        if asset.matches(hostname)))


def _candidate_mission(program: Program, candidate: HuntingCandidate) -> CandidateMission:
    if candidate.program_id != program.program_id:
        raise OperatorMissionSelectionError("candidate/program ownership mismatch")
    parts = _url_parts(candidate.target_reference)
    assets = _scope_assets(program, parts.hostname.lower())
    missing = list(candidate.authorization_details)
    missing.extend(("Explicit human selection is required before a live mission.",
                    "LiveAuthorization with a finite approval window is required.",
                    "A validated SecurityTestCase bound to this candidate is required."))
    return CandidateMission(candidate_id=candidate.candidate_id, program_id=program.program_id,
                            program_name=program.name, target_reference=candidate.target_reference,
                            hostname=parts.hostname.lower(), allowed_path=parts.path or "/",
                            scope_assets=assets, capability=candidate.capability,
                            reason=candidate.reason, expected_request_count=candidate.expected_request_count,
                            required_authorization=candidate.required_authorization.value,
                            missing_prerequisites=tuple(missing),
                            source_kind="standard_hunting",
                            source_candidate_id=candidate.candidate_id,
                            evidence_references=candidate.evidence_references)


def present_candidate_missions(program: Program, plan: HuntingPlan) -> CandidateMissionList:
    """Present finite, positively in-scope candidates from existing data.

    A source inconsistency (including even one out-of-scope candidate) is a
    fail-closed error rather than silently filtering a potentially stale plan.
    """
    if not isinstance(program, Program) or not isinstance(plan, HuntingPlan):
        raise OperatorMissionSelectionError("Program and HuntingPlan are required")
    if plan.program_id != program.program_id:
        raise OperatorMissionSelectionError("plan/program ownership mismatch")
    missions = tuple(_candidate_mission(program, candidate) for candidate in plan.candidates)
    return CandidateMissionList(OPERATOR_SELECTION_SCHEMA_VERSION, program.program_id, missions)


def present_high_value_candidate_missions(program: Program, plan) -> HighValueMissionProjection:
    """Project selectable HighValue candidates into the existing list type.

    This is strictly presentation/selection infrastructure.  It accepts only
    recorded HTTPS targets that positively match the program's existing scope;
    every other HighValue candidate is retained as an explicit non-selectable
    observation.  No authority, target, URL, or provenance is synthesized.
    """
    from agent.highvalue_planner import (
        EvidenceProvenance, HighValueCandidate, HighValuePlan)

    if not isinstance(program, Program) or not isinstance(plan, HighValuePlan):
        raise OperatorMissionSelectionError("Program and HighValuePlan are required")
    if plan.program_id != program.program_id:
        raise OperatorMissionSelectionError("high-value plan/program ownership mismatch")

    missions = []
    rejected = []
    for candidate in plan.candidates:
        if not isinstance(candidate, HighValueCandidate):
            raise OperatorMissionSelectionError("invalid high-value candidate type")
        if candidate.program_id != program.program_id:
            raise OperatorMissionSelectionError("high-value candidate/program ownership mismatch")
        if candidate.provenance_class is not EvidenceProvenance.SIMULATED_OFFLINE:
            raise OperatorMissionSelectionError("high-value candidate provenance is not simulated-offline")
        try:
            parts = _url_parts(candidate.target_reference)
            assets = _scope_assets(program, parts.hostname.lower())
        except OperatorMissionSelectionError as exc:
            rejected.append((candidate.candidate_id, str(exc)))
            continue
        missing = list(candidate.authorization_details)
        missing.extend((
            "Explicit human selection is required before a live mission.",
            "HighValue candidates have no trusted executable conversion in this bridge.",
            "LiveAuthorization with a finite approval window is required.",
            "A validated HighValue-candidate-bound SecurityTestCase is required.",
        ))
        missions.append(CandidateMission(
            candidate_id=candidate.candidate_id, program_id=program.program_id,
            program_name=program.name, target_reference=candidate.target_reference,
            hostname=parts.hostname.lower(), allowed_path=parts.path or "/",
            scope_assets=assets, capability=candidate.capability.value,
            reason=candidate.reason, expected_request_count=candidate.expected_request_count,
            required_authorization=candidate.required_authorization,
            missing_prerequisites=tuple(missing), source_kind="high_value",
            source_candidate_id=candidate.candidate_id,
            evidence_references=candidate.evidence_references))
    missions.sort(key=lambda m: (m.capability, m.target_reference, m.candidate_id))
    rejected.sort()
    return HighValueMissionProjection(
        CandidateMissionList(OPERATOR_SELECTION_SCHEMA_VERSION, program.program_id,
                             tuple(missions)), tuple(rejected))


def merge_candidate_mission_lists(*presentations: CandidateMissionList) -> CandidateMissionList:
    """Canonically merge existing presentation lists without identity aliasing."""
    if not presentations:
        raise OperatorMissionSelectionError("at least one candidate presentation is required")
    program_id = presentations[0].program_id
    missions = []
    seen = set()
    for presentation in presentations:
        if not isinstance(presentation, CandidateMissionList):
            raise OperatorMissionSelectionError("candidate presentation is required")
        if presentation.program_id != program_id:
            raise OperatorMissionSelectionError("candidate presentation program mismatch")
        for mission in presentation.missions:
            if mission.candidate_id in seen:
                raise OperatorMissionSelectionError("candidate identity collision across presentation sources")
            seen.add(mission.candidate_id)
            missions.append(mission)
    missions.sort(key=lambda m: (m.source_kind, m.capability, m.target_reference, m.candidate_id))
    return CandidateMissionList(OPERATOR_SELECTION_SCHEMA_VERSION, program_id, tuple(missions))


def select_candidate_mission(presentation: CandidateMissionList, candidate_id: str,
                             selected_by: str, *,
                             test_case: Optional[SecurityTestCase] = None,
                             live_authorization: Optional[LiveAuthorization] = None,
                             mission_state=None,
                             ) -> SelectedMission:
    """Record one explicit human selection and derive only trusted exact fields.

    No live authorization object is created.  Missing or mismatched test-case
    and authorization prerequisites produce BLOCKED_PENDING_AUTHORIZATION.
    """
    if not isinstance(presentation, CandidateMissionList):
        raise OperatorMissionSelectionError("a candidate presentation is required")
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise OperatorMissionSelectionError("candidate_id is required")
    if not isinstance(selected_by, str) or not selected_by.strip():
        raise OperatorMissionSelectionError("explicit human selector identity is required")
    selected = next((m for m in presentation.missions if m.candidate_id == candidate_id), None)
    if selected is None:
        raise OperatorMissionSelectionError("unselected or unknown candidate is refused")

    missing = list(selected.missing_prerequisites)
    test_case_id = None
    if test_case is None:
        missing.append("SecurityTestCase is missing.")
    elif (test_case.program_id != selected.program_id or
          test_case.validation_status is not TestCaseValidationStatus.VALID):
        missing.append("SecurityTestCase is cross-program or not valid.")
    else:
        test_case_id = test_case.test_case_id

    # A HighValue candidate cannot inherit a standard candidate's generic
    # test case.  A future trusted lifecycle may record this existing-model
    # provenance note, but this bridge never creates it.
    binding = f"HighValueCandidate:{selected.source_candidate_id}"
    notes = getattr(test_case, "provenance_notes", "") if test_case is not None else ""
    if selected.source_kind == "high_value" and binding not in notes:
        missing.append("SecurityTestCase is not bound to this HighValue candidate identity.")
    if selected.source_kind == "standard_hunting" and "HighValueCandidate:" in notes:
        missing.append("HighValue SecurityTestCase cannot be borrowed by a standard candidate.")

    if live_authorization is None:
        missing.append("LiveAuthorization is missing.")
    elif (live_authorization.program_id != selected.program_id or
          live_authorization.hostname != selected.hostname or
          live_authorization.capability != selected.capability or
          test_case_id is None or live_authorization.test_case_id != test_case_id or
          not any((selected.allowed_path == path or selected.allowed_path.startswith(path.rstrip("/") + "/"))
                  for path in live_authorization.allowed_paths)):
        missing.append("LiveAuthorization does not bind the selected program, host, path, capability, and test case.")

    # A persisted stop remains authoritative even at this presentation layer.
    # Import locally so this pure selection bridge does not own mission state.
    if mission_state is not None:
        from agent.mission_control import MissionState, is_stopped
        if not isinstance(mission_state, MissionState) or is_stopped(mission_state):
            missing.append("Persisted mission stop state blocks this selection from progressing.")

    # The list deliberately retains operator requirements for display.  Once
    # the concrete objects are supplied, replace those generic notices with
    # the concrete downstream-gate reminder.
    concrete_missing = tuple(item for item in missing
                             if not item.startswith("Explicit human selection") and
                             not item.startswith("LiveAuthorization with") and
                             not item.startswith("A validated SecurityTestCase") and
                             not item.startswith("HighValue candidates have") and
                             not item.startswith("A validated HighValue-candidate-bound"))
    status = (SelectionStatus.BLOCKED_PENDING_AUTHORIZATION if concrete_missing
              else SelectionStatus.PENDING_EXISTING_GATES)
    return SelectedMission(OPERATOR_SELECTION_SCHEMA_VERSION, status, selected_by, selected,
                           test_case_id, selected.hostname, (selected.allowed_path,),
                           selected.capability, selected.expected_request_count, concrete_missing)
