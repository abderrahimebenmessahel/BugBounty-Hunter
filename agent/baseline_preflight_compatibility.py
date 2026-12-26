"""Archived compatibility for the former Baseline Observation subject.

This module deliberately lives outside the canonical candidate preflight
surface.  It preserves the historical, non-authorizing recognition helper
for archived Baseline Observation records, but imports no execution surface
and is not used by the Core Hunting Path.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from agent.baseline_observation import (
    BaselineObservationIntent,
    BaselineObservationMission,
    BaselineSecurityTestCaseValidator,
    scope_snapshot_fingerprint,
)
from agent.security_test_case import SecurityTestCase, TestCaseValidationStatus
from models.program import Program
from scope_validator import AuthorizationResult, ScopeValidator


class BaselineSubjectStatus(str, Enum):
    """Historical recognition result; never an authorization state."""

    RECOGNIZED = "recognized_non_authorizing"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class BaselineSubjectPreflightResult:
    """Archived exact-binding check with no execution authority."""

    status: BaselineSubjectStatus
    program_id: str
    mission_id: str
    reasons: Tuple[str, ...]
    execution_authorized: bool = False

    def to_dict(self):
        return {
            "status": self.status.value,
            "program_id": self.program_id,
            "mission_id": self.mission_id,
            "reasons": list(self.reasons),
            "execution_authorized": False,
        }


def recognize_baseline_observation_subject(
    program: Program,
    scope_validator: ScopeValidator,
    intent: BaselineObservationIntent,
    test_case: SecurityTestCase,
    mission: BaselineObservationMission,
) -> BaselineSubjectPreflightResult:
    """Recognize a historical Baseline subject without advancing it.

    This is intentionally an archival compatibility function.  It accepts no
    candidate, approval, authorization, durable execution state, provenance,
    transport, or request object.
    """
    reasons = []
    if (not isinstance(program, Program) or program.scope is None
            or program.scope.program_id != program.program_id):
        reasons.append("scope_missing")
    elif program.platform.value != {"HackerOne": "hackerone", "Bugcrowd": "bugcrowd"}.get(program.scope.source):
        reasons.append("platform_source_mismatch")
    if not isinstance(intent, BaselineObservationIntent) or not isinstance(mission, BaselineObservationMission):
        reasons.append("invalid_baseline_subject")
    else:
        if (mission.program_id != program.program_id or intent.program_id != program.program_id
                or mission.intent_id != intent.intent_id or mission.test_case_id != test_case.test_case_id
                or mission.scope_snapshot_fingerprint != intent.scope_snapshot_fingerprint):
            reasons.append("identity_mismatch")
        if (mission.target_url != intent.target_url
                or mission.selected_scope_asset_value != intent.selected_scope_asset_value
                or mission.selected_scope_asset_type != intent.selected_scope_asset_type
                or mission.exact_path != intent.exact_path):
            reasons.append("exact_asset_mismatch")
        if program.scope is not None and scope_snapshot_fingerprint(program.scope) != intent.scope_snapshot_fingerprint:
            reasons.append("scope_fingerprint_stale")
        if (scope_validator.get_scope(program.program_id) is None
                or scope_validator.validate(program.program_id, intent.target_url) is not AuthorizationResult.AUTHORIZED):
            reasons.append("scope_not_authorized")
        if BaselineSecurityTestCaseValidator.validate(test_case, intent) is not TestCaseValidationStatus.VALID:
            reasons.append("baseline_case_invalid")
    return BaselineSubjectPreflightResult(
        BaselineSubjectStatus.BLOCKED if reasons else BaselineSubjectStatus.RECOGNIZED,
        program.program_id if isinstance(program, Program) else "",
        mission.mission_id if isinstance(mission, BaselineObservationMission) else "",
        tuple(sorted(set(reasons))),
    )
