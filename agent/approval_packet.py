"""Phase 29.3: Human Approval Packets.

HUMAN DECISION SUPPORT — a frozen, deterministic, human-readable packet
built from a Phase 29.2 HuntingCandidate plus the ACTUAL workflow
context and the EXISTING ConfirmationTrustPolicy.

HARD BOUNDARIES (structurally enforced):
- The packet IS NOT approval. It contains no approval state, no
  approval action, and no method that could grant one. The packet IS
  NOT authorization. It IS NOT execution. It IS NOT vulnerability
  confirmation. `human_approval_required=True` is a structural
  constant on every packet.
- NO second approval system / AuthorizationGate / ScopeValidator /
  ConfirmationTrustPolicy. Confirmation semantics are READ from the
  existing `ConfirmationTrustPolicy.is_confirmable()` (default policy)
  and presented verbatim — approval never equals confirmation, and
  `is_confirmable("idor") == False` is surfaced as the existing policy
  states it.
- SANITIZATION: the packet re-applies the EXISTING Phase 28
  `ReportSanitizer` to the target reference (the planner already
  sanitizes; defense-in-depth, not a second sanitizer). Evidence
  references are the candidate's structured IDs only — raw HTTP
  bodies, credentials, tokens, and cookies never enter a packet.
- DETERMINISTIC: identical candidate + workflow inputs → byte-identical
  packet (dict, JSON, markdown). `packet_id` is a content digest over
  the candidate_id + program_id + schema version. No timestamps, no
  randomness, no runtime identity. Restart-stable (workflow_id is NOT
  part of packet identity).
- PURE: building a packet never mutates the workflow.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional, Tuple

from agent.hunting_planner import HuntingCandidate
from agent.report_generation import ReportSanitizer

__all__ = [
    "PACKET_SCHEMA_VERSION",
    "ApprovalPacketError",
    "ApprovalPacket",
    "build_approval_packet",
]

PACKET_SCHEMA_VERSION = "bbh-approval-packet-v1"

_MAX_PACKET_TEXT = 2000

# Safety restrictions carried verbatim from the existing bootstrap-task
# contract (agent/strategy_task_translation.py) — the project's canonical
# bounded-execution restriction terminology, not new semantics.
_CANONICAL_SAFETY_RESTRICTIONS: Tuple[str, ...] = (
    "Must remain within authorized program scope",
    "No automated scanning or exploitation",
    "Human approval required before execution",
    "Maximum one HTTP GET request per approved task",
    "No redirects, no retries, no recursive link following",
    "No automatic asset expansion or enumeration",
)
# IDOR executes on the existing differential surface with its own
# authorization/budget semantics (SingleSessionPairBudget; exactly one
# constrained GET per side) — restrictions adjusted honestly.
_IDOR_SAFETY_RESTRICTIONS: Tuple[str, ...] = (
    "Must remain within authorized program scope",
    "Existing differential authorization required (ScopeDerivedTargetAuthorization, disabled by default)",
    "Existing SingleSessionPairBudget applies (bounded pair execution)",
    "Channel suppression mandatory for credential-carrying requests (Phase 18.4)",
    "Human approval required before execution",
    "No generic IDOR confirmation (is_confirmable('idor') == False)",
)


class ApprovalPacketError(ValueError):
    """Fail-closed packet rejection (wrong types, cross-program
    mismatch, or context that cannot be established)."""


@dataclass(frozen=True)
class ApprovalPacket:
    """Frozen, typed human-decision-support packet.

    Contains NO approval state, NO authorization state, NO execution
    state, NO confirmation state, NO severity/confidence/scores.
    """
    schema_version: str
    packet_id: str                  # deterministic content digest
    program_id: str
    candidate_id: str
    category: str
    capability: str

    target_reference: str           # sanitized (planner + packet re-check)
    evidence_references: Tuple[str, ...]
    reason: str

    required_authorization: str
    authorization_details: Tuple[str, ...]
    execution_route: str
    expected_request_count: Optional[int]

    invalidation_conditions: Tuple[str, ...]
    safety_restrictions: Tuple[str, ...]

    # Confirmation semantics — READ verbatim from the EXISTING policy.
    category_confirmable: bool
    confirmation_note: str

    # Workflow context (bounded, structural fields only)
    workflow_state: str

    human_approval_required: bool = True  # structural constant

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "packet_id": self.packet_id,
            "program_id": self.program_id,
            "candidate_id": self.candidate_id,
            "category": self.category,
            "capability": self.capability,
            "target_reference": self.target_reference,
            "evidence_references": list(self.evidence_references),
            "reason": self.reason,
            "required_authorization": self.required_authorization,
            "authorization_details": list(self.authorization_details),
            "execution_route": self.execution_route,
            "expected_request_count": self.expected_request_count,
            "invalidation_conditions": list(self.invalidation_conditions),
            "safety_restrictions": list(self.safety_restrictions),
            "category_confirmable": self.category_confirmable,
            "confirmation_note": self.confirmation_note,
            "workflow_state": self.workflow_state,
            "human_approval_required": self.human_approval_required,
        }

    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False,
                          sort_keys=True)

    def to_markdown(self) -> str:
        """Deterministic human-readable rendering."""
        lines = []
        lines.append(f"# Approval Packet ({self.packet_id})")
        lines.append("")
        lines.append("## Candidate")
        lines.append(f"- Candidate ID: {self.candidate_id}")
        lines.append(f"- Program: {self.program_id}")
        lines.append(f"- Category: {self.category}")
        lines.append(f"- Capability: {self.capability}")
        lines.append(f"- Execution route: {self.execution_route}")
        lines.append(f"- Expected request count: "
                     f"{self.expected_request_count if self.expected_request_count is not None else 'not determinable'}")
        lines.append(f"- Workflow state (context): {self.workflow_state}")
        lines.append("")
        lines.append("## Target / resource")
        lines.append(f"- {self.target_reference}")
        lines.append("")
        lines.append("## Why this candidate exists (deterministic reason)")
        lines.append(self.reason)
        lines.append("")
        lines.append("## Evidence references (structured; no raw content)")
        for ref in self.evidence_references:
            lines.append(f"- {ref}")
        lines.append("")
        lines.append("## Required authorization (prerequisite — NOT granted by this packet)")
        lines.append(f"- Class: {self.required_authorization}")
        for d in self.authorization_details:
            lines.append(f"- {d}")
        lines.append("")
        lines.append("## Confirmation semantics (from the existing ConfirmationTrustPolicy)")
        lines.append(f"- Category confirmable: {self.category_confirmable}")
        lines.append(f"- {self.confirmation_note}")
        lines.append("")
        lines.append("## Invalidation conditions")
        for cond in self.invalidation_conditions:
            lines.append(f"- {cond}")
        lines.append("")
        lines.append("## Safety restrictions")
        for r in self.safety_restrictions:
            lines.append(f"- {r}")
        lines.append("")
        lines.append("## Decision")
        lines.append("- HUMAN APPROVAL REQUIRED — reviewing this packet is "
                     "NOT approval; granting it does NOT authorize execution "
                     "and is NOT vulnerability confirmation; existing "
                     "approval and authorization gates still apply.")
        lines.append("")
        lines.append(f"Schema: {self.schema_version}")
        return "\n".join(lines)


def _packet_id(candidate: HuntingCandidate, program_id: str) -> str:
    canonical = "|".join([
        PACKET_SCHEMA_VERSION, candidate.candidate_id, program_id,
        candidate.category, candidate.capability,
    ])
    return "pkt-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _confirmation_note(confirmable: bool, category: str) -> str:
    if confirmable:
        return (
            f"Category {category!r} MAY reach CONFIRMED under the existing "
            "ConfirmationTrustPolicy when trusted-operation provenance and "
            "the independent-test-case requirements are met. Human approval "
            "of this packet is NOT confirmation.")
    return (
        f"Category {category!r} is NOT confirmable under the existing "
        "ConfirmationTrustPolicy (is_confirmable() == False); the structural "
        "ceiling for this capability is POTENTIAL. Human approval of this "
        "packet can never produce a CONFIRMED result.")


def build_approval_packet(candidate: HuntingCandidate, workflow) -> ApprovalPacket:
    """Build a deterministic approval packet from an EXISTING
    HuntingCandidate and the ACTUAL workflow context.

    Fail-closed: rejects non-candidate objects, non-workflow objects,
    and any candidate whose program does not match the workflow's
    program (cross-program isolation). Building a packet never mutates
    the workflow.
    """
    from agent.workflow_orchestration import ResearchWorkflow
    from agent.trust_gate import DEFAULT_CONFIRMATION_TRUST_POLICY

    if not isinstance(candidate, HuntingCandidate):
        raise ApprovalPacketError(
            f"build_approval_packet requires a HuntingCandidate, got "
            f"{type(candidate).__name__}")
    if not isinstance(workflow, ResearchWorkflow):
        raise ApprovalPacketError(
            f"build_approval_packet requires a ResearchWorkflow, got "
            f"{type(workflow).__name__}")
    if candidate.program_id != workflow.program_id:
        raise ApprovalPacketError(
            f"candidate belongs to program {candidate.program_id!r}, "
            f"workflow program is {workflow.program_id!r}; cross-program "
            "packet construction is rejected")

    sanitizer = ReportSanitizer()
    # Defense-in-depth re-sanitization of the (already sanitized)
    # candidate reference — same existing sanitizer, not a new one.
    target = sanitizer.sanitize_url(candidate.target_reference)
    if len(target) > _MAX_PACKET_TEXT:
        target = target[:_MAX_PACKET_TEXT] + "[TRUNCATED]"

    # Confirmation semantics — read-only consult of the EXISTING policy.
    confirmable = DEFAULT_CONFIRMATION_TRUST_POLICY.is_confirmable(
        candidate.category)

    restrictions = (
        _IDOR_SAFETY_RESTRICTIONS
        if candidate.execution_route == "differential_dispatch"
        else _CANONICAL_SAFETY_RESTRICTIONS
    )

    return ApprovalPacket(
        schema_version=PACKET_SCHEMA_VERSION,
        packet_id=_packet_id(candidate, workflow.program_id),
        program_id=candidate.program_id,
        candidate_id=candidate.candidate_id,
        category=candidate.category,
        capability=candidate.capability,
        target_reference=target,
        evidence_references=tuple(candidate.evidence_references),
        reason=candidate.reason,
        required_authorization=candidate.required_authorization.value,
        authorization_details=tuple(candidate.authorization_details),
        execution_route=candidate.execution_route,
        expected_request_count=candidate.expected_request_count,
        invalidation_conditions=tuple(candidate.invalidation_conditions),
        safety_restrictions=restrictions,
        category_confirmable=confirmable,
        confirmation_note=_confirmation_note(confirmable, candidate.category),
        workflow_state=workflow.state.value,
        human_approval_required=True,
    )
