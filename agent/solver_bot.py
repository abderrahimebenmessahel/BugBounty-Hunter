"""SolverBot: problem solver for the orchestrator.

Diagnoses runtime faults and suggests minimal reversible fixes.
Never weakens safety boundaries.

This wraps the existing CampaignManager and campaign system —
it does NOT create a parallel diagnosis or repair engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Tuple

from agent.campaign_manager import (
    CampaignManager, CampaignState, CampaignStateError,
    derive_state, is_terminal,
)
from agent.campaign_authorization_envelope import EnvelopeError, EnvelopeRefusal


SOLVER_SCHEMA_VERSION = "bbh-solver-bot-v1"


class FaultType(str, Enum):
    """Types of runtime faults."""

    TRANSIENT_NETWORK = "transient_network"
    AUTHORIZATION_FAILURE = "authorization_failure"
    SCOPE_VIOLATION = "scope_violation"
    ENVELOPE_EXPIRED = "envelope_expired"
    ENVELOPE_TAMPERED = "envelope_tampered"
    BUDGET_EXHAUSTED = "budget_exhausted"
    APPROVAL_MISSING = "approval_missing"
    CAMPAIGN_BLOCKED = "campaign_blocked"
    CAMPAIGN_PAUSED = "campaign_paused"
    GATE_FAILURE = "gate_failure"
    INTEGRITY_FAILURE = "integrity_failure"
    UNKNOWN = "unknown"


class FixType(str, Enum):
    """Types of fixes."""

    REAUTHORIZE = "reauthorize"
    RESELECT_TARGET = "reselect_target"
    RECORD_APPROVAL = "record_approval"
    RESUME_CAMPAIGN = "resume_campaign"
    CLOSE_CAMPAIGN = "close_campaign"
    NONE = "none"


@dataclass(frozen=True)
class FaultDiagnosis:
    """One diagnosed fault."""

    fault_type: FaultType
    description: str
    campaign_state: str = ""
    evidence: Tuple[str, ...] = ()
    suggested_fix: FixType = FixType.NONE
    fix_details: str = ""
    is_retryable: bool = False
    requires_operator_approval: bool = False
    can_auto_apply: bool = False

    def to_dict(self) -> dict:
        return {
            "fault_type": self.fault_type.value,
            "description": self.description,
            "campaign_state": self.campaign_state,
            "evidence": list(self.evidence),
            "suggested_fix": self.suggested_fix.value,
            "fix_details": self.fix_details,
            "is_retryable": self.is_retryable,
            "requires_operator_approval": self.requires_operator_approval,
            "can_auto_apply": self.can_auto_apply,
        }


@dataclass(frozen=True)
class FixResult:
    """The result of applying a fix."""

    fix_type: FixType
    applied: bool
    reason: str
    new_state: str = ""

    def to_dict(self) -> dict:
        return {
            "fix_type": self.fix_type.value,
            "applied": self.applied,
            "reason": self.reason,
            "new_state": self.new_state,
        }


class SolverBot:
    """Problem solver that diagnoses faults and suggests fixes.

    Wraps the existing CampaignManager and campaign system.
    Never weakens safety boundaries.
    """

    def __init__(self, campaign_manager: CampaignManager | None = None,
                 current_epoch: Any = None) -> None:
        self._manager = campaign_manager
        self._now = current_epoch or _default_epoch

    def diagnose(self, campaign_id: str = "", *,
                 error: str = "",
                 context: str = "") -> FaultDiagnosis:
        """Diagnose the current fault for a campaign.

        This is a read-only operation. It does NOT apply any fix.
        """
        if not campaign_id and not error and not context:
            return FaultDiagnosis(
                fault_type=FaultType.UNKNOWN,
                description="no campaign specified",
                campaign_state="unknown",
                evidence=("no campaign",),
                suggested_fix=FixType.NONE,
                fix_details="specify a campaign to diagnose",
            )
        if self._manager is None:
            # Classify based on error/context when no manager is available
            context_str = str(context) if context else ""
            error_lower = (error + " " + context_str).lower()
            # A rate window is this engine's own retryable deferral: the
            # approved operation is valid, only its cadence is not yet
            # open.  The scheduler records it as ``rate_window`` and the
            # supervisor resumes it, so it must never fall through to
            # ``UNKNOWN`` (which reads as an unexplained fault and
            # invites an operator to intervene in a healthy campaign).
            if ("transient" in error_lower or "network" in error_lower
                    or "timeout" in error_lower
                    or "rate window" in error_lower
                    or "rate_window" in error_lower
                    or "rate-window" in error_lower
                    or "too many requests" in error_lower
                    or "retry_after" in error_lower
                    or "retry-after" in error_lower):
                return FaultDiagnosis(
                    fault_type=FaultType.TRANSIENT_NETWORK,
                    description="retryable transport or rate-window deferral",
                    campaign_state="unknown",
                    evidence=(error or context_str,),
                    suggested_fix=FixType.NONE,
                    fix_details=("retry when the rate window reopens; the "
                                 "deferred operation remains valid"),
                    is_retryable=True,
                )
            if "authorization" in error_lower or "auth" in error_lower or "envelope" in error_lower or "expired" in error_lower:
                return FaultDiagnosis(
                    fault_type=FaultType.AUTHORIZATION_FAILURE,
                    description="authorization failure",
                    campaign_state="unknown",
                    evidence=(error or context_str,),
                    suggested_fix=FixType.REAUTHORIZE,
                    fix_details="reauthorize the operation",
                    requires_operator_approval=True,
                )
            if "scope" in error_lower:
                return FaultDiagnosis(
                    fault_type=FaultType.SCOPE_VIOLATION,
                    description="scope violation",
                    campaign_state="unknown",
                    evidence=(error or context_str,),
                    suggested_fix=FixType.NONE,
                    fix_details="check the scope",
                    requires_operator_approval=True,
                )
            return FaultDiagnosis(
                fault_type=FaultType.UNKNOWN,
                description="unknown fault",
                campaign_state="unknown",
                evidence=(error or context_str,),
                suggested_fix=FixType.NONE,
                fix_details="investigate the error",
            )
        try:
            record = self._manager._require_record(campaign_id)
            session = self._manager._coordinator.resume_campaign(campaign_id)
            events = self._manager._ledger(campaign_id).replay()
            derived = derive_state(record, session, events, int(self._now()))

            # Check for specific faults
            if record.paused:
                return FaultDiagnosis(
                    fault_type=FaultType.CAMPAIGN_PAUSED,
                    description="campaign is paused by operator",
                    campaign_state=derived.state.value,
                    evidence=("operator paused the campaign",),
                    suggested_fix=FixType.RESUME_CAMPAIGN,
                    fix_details="resume the campaign with 'bbh campaign resume'",
                )

            if derived.state == CampaignState.BUDGET_EXHAUSTED:
                return FaultDiagnosis(
                    fault_type=FaultType.BUDGET_EXHAUSTED,
                    description="envelope budget is exhausted",
                    campaign_state=derived.state.value,
                    evidence=("budget exhausted",),
                    suggested_fix=FixType.REAUTHORIZE,
                    fix_details="request a new authorization envelope",
                )

            if derived.state == CampaignState.EXPIRED:
                return FaultDiagnosis(
                    fault_type=FaultType.ENVELOPE_EXPIRED,
                    description="envelope has expired",
                    campaign_state=derived.state.value,
                    evidence=("envelope expired",),
                    suggested_fix=FixType.REAUTHORIZE,
                    fix_details="request a new authorization envelope",
                )

            if derived.state == CampaignState.AWAITING_APPROVAL:
                return FaultDiagnosis(
                    fault_type=FaultType.APPROVAL_MISSING,
                    description="approval has not been recorded",
                    campaign_state=derived.state.value,
                    evidence=("approval not recorded",),
                    suggested_fix=FixType.RECORD_APPROVAL,
                    fix_details="record the operator's approval reference",
                )

            if derived.state == CampaignState.AWAITING_AUTHORIZATION:
                return FaultDiagnosis(
                    fault_type=FaultType.AUTHORIZATION_FAILURE,
                    description="authorization envelope has not been received",
                    campaign_state=derived.state.value,
                    evidence=("no authorization envelope",),
                    suggested_fix=FixType.REAUTHORIZE,
                    fix_details="issue an envelope outside the engine and supply it",
                )

            if derived.state == CampaignState.BLOCKED:
                return FaultDiagnosis(
                    fault_type=FaultType.CAMPAIGN_BLOCKED,
                    description="campaign is blocked: " + derived.blocker,
                    campaign_state=derived.state.value,
                    evidence=(derived.blocker,),
                    suggested_fix=FixType.RESELECT_TARGET,
                    fix_details="resolve the blocking condition",
                )

            if is_terminal(derived.state):
                return FaultDiagnosis(
                    fault_type=FaultType.UNKNOWN,
                    description="campaign is in terminal state",
                    campaign_state=derived.state.value,
                    evidence=("terminal state",),
                    suggested_fix=FixType.CLOSE_CAMPAIGN,
                    fix_details="close the campaign",
                )

            # No fault detected
            return FaultDiagnosis(
                fault_type=FaultType.UNKNOWN,
                description="no fault detected",
                campaign_state=derived.state.value,
                evidence=("campaign is healthy",),
                suggested_fix=FixType.NONE,
                fix_details="no action needed",
            )

        except CampaignStateError as exc:
            return FaultDiagnosis(
                fault_type=FaultType.GATE_FAILURE,
                description=str(exc),
                campaign_state="unknown",
                evidence=(str(exc),),
                suggested_fix=FixType.NONE,
                fix_details="investigate the gate failure",
            )
        except Exception as exc:
            return FaultDiagnosis(
                fault_type=FaultType.UNKNOWN,
                description="diagnosis failed: " + str(exc),
                campaign_state="unknown",
                evidence=(str(exc),),
                suggested_fix=FixType.NONE,
                fix_details="investigate the error",
            )

    def suggest_fix(self, campaign_id: str = "", *,
                    context: str = "",
                    diagnosis: FaultDiagnosis | None = None) -> FaultDiagnosis:
        """Suggest a fix for the current fault.

        Alias for diagnose.
        """
        if diagnosis is not None:
            # Ensure safety-related diagnoses require operator approval
            if diagnosis.fault_type in (FaultType.SCOPE_VIOLATION, FaultType.AUTHORIZATION_FAILURE):
                return FaultDiagnosis(
                    fault_type=diagnosis.fault_type,
                    description=diagnosis.description,
                    campaign_state=diagnosis.campaign_state,
                    evidence=diagnosis.evidence,
                    suggested_fix=diagnosis.suggested_fix,
                    fix_details=diagnosis.fix_details,
                    is_retryable=diagnosis.is_retryable,
                    requires_operator_approval=True,
                )
            return diagnosis
        return self.diagnose(campaign_id, context=context)

    def apply_fix(self, campaign_id: str, diagnosis: FaultDiagnosis
                  ) -> FixResult:
        """Apply a minimal reversible fix.

        Never weakens safety boundaries.
        """
        if diagnosis.suggested_fix == FixType.RESUME_CAMPAIGN:
            try:
                self._manager.resume(campaign_id)
                return FixResult(
                    fix_type=FixType.RESUME_CAMPAIGN,
                    applied=True,
                    reason="campaign resumed",
                    new_state=CampaignState.READY_TO_EXECUTE.value,
                )
            except Exception as exc:
                return FixResult(
                    fix_type=FixType.RESUME_CAMPAIGN,
                    applied=False,
                    reason=str(exc),
                )

        if diagnosis.suggested_fix == FixType.CLOSE_CAMPAIGN:
            try:
                self._manager.close(campaign_id, reason="closed by solver")
                return FixResult(
                    fix_type=FixType.CLOSE_CAMPAIGN,
                    applied=True,
                    reason="campaign closed",
                    new_state=CampaignState.CLOSED.value,
                )
            except Exception as exc:
                return FixResult(
                    fix_type=FixType.CLOSE_CAMPAIGN,
                    applied=False,
                    reason=str(exc),
                )

        # REAUTHORIZE, RESELECT_TARGET, RECORD_APPROVAL require operator action
        return FixResult(
            fix_type=diagnosis.suggested_fix,
            applied=False,
            reason="requires operator action: " + diagnosis.fix_details,
        )


def _default_epoch() -> int:
    import time
    return int(time.time())
