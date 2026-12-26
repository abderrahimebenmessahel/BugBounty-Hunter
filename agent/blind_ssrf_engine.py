"""Phase 30.5: Controlled Blind / OAST SSRF Capability (ARCHITECTURE).

ISOLATED by design. This is NOT a free-form SSRF exploitation system.

Architecture:
1. Candidate generated (existing planner flow, from recorded URL-shaped
   parameters — same "url-like param" shapes the SSRF profile uses).
2. Authorized input supplied: a human-registered AuthorizedTestInput
   (TestInputCategory.BLIND_SSRF — additive member) carrying the
   human-provided controlled callback identifier template.
3. Human approval recorded (existing per-TC approval).
4. Controlled execution REPRESENTED (deterministic schedule; no network
   in Phase 30).
5. Simulated callback events generated ONLY by the deterministic local
   simulator — typed CallbackProvenance.SIMULATED_OFFLINE.
6. Callback correlated deterministically (HMAC-derived correlation id
   from the authorized input id + candidate id — no arbitrary ids).
7. Evidence stored with provenance_class = SIMULATED_OFFLINE.
8. Assessment: POTENTIAL / NEEDS_MORE_EVIDENCE ceiling (blind_ssrf NOT
   in any CONFIRMABLE set).

ABSOLUTE BOUNDARIES:
- No external OAST infrastructure imports or contact. EVER.
- No DNS. No sockets. No HTTP client in this module.
- "candidate URL looks internal" is NEVER an SSRF confirmation.
- DNS behavior alone is NEVER an SSRF confirmation.
- A SIMULATED callback can NEVER be represented as a LIVE/REAL callback
  (separate enum members; no conversion function exists).
- Correlation mismatch → finding refused (fail-closed).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional, Tuple

from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate,
    HighValuePlan, hv_candidate_id)

__all__ = [
    "BLIND_SSRF_SCHEMA_VERSION",
    "CallbackProvenance",
    "CallbackEvent",
    "BlindSSRFError",
    "derive_callback_identifier",
    "correlate_callback",
    "build_simulated_callback",
    "plan_blind_ssrf_candidates",
]

BLIND_SSRF_SCHEMA_VERSION = "bbh-blind-ssrf-v1"


class CallbackProvenance(str, Enum):
    """Typed callback provenance. SIMULATED_OFFLINE and LIVE_REAL are
    separate members: a simulated callback is structurally a different
    TYPE and can never be reported as live (no conversion exists)."""
    SIMULATED_OFFLINE = "simulated_offline"
    LIVE_REAL = "live_real"


@dataclass(frozen=True)
class CallbackEvent:
    """One deterministic callback event (simulated in Phase 30)."""
    correlation_id: str
    provenance: CallbackProvenance
    description: str

    def to_dict(self) -> dict:
        return {
            "correlation_id": self.correlation_id,
            "provenance": self.provenance.value,
            "description": self.description,
        }


class BlindSSRFError(ValueError):
    """Fail-closed blind-SSRF rejection."""


def derive_callback_identifier(authorized_input_id: str,
                               candidate_id: str) -> str:
    """Deterministic controlled callback identifier: HMAC-SHA256 over the
    candidate id, keyed by the authorized input id. No arbitrary ids; the
    correlation is bound to BOTH the human-authorized input and the
    candidate."""
    if not authorized_input_id or not candidate_id:
        raise BlindSSRFError(
            "callback identifier requires an authorized input id and a "
            "candidate id (neither may be empty)")
    mac = hmac.new(authorized_input_id.encode("utf-8", errors="replace"),
                   candidate_id.encode("utf-8", errors="replace"),
                   hashlib.sha256)
    return "cb-" + mac.hexdigest()[:24]


def build_simulated_callback(correlation_id: str,
                             description: str) -> CallbackEvent:
    """Deterministic LOCAL/SIMULATED callback event. Clearly provenance-
    typed SIMULATED_OFFLINE; structurally distinct from any live event."""
    if not correlation_id.startswith("cb-"):
        raise BlindSSRFError(
            "simulated callback requires a derived correlation id (cb-*)")
    return CallbackEvent(
        correlation_id=correlation_id,
        provenance=CallbackProvenance.SIMULATED_OFFLINE,
        description=f"SIMULATED/OFFLINE callback event: {description}",
    )


def correlate_callback(event: CallbackEvent,
                       expected_correlation_id: str) -> bool:
    """Deterministic correlation: the callback's correlation id must match
    EXACTLY. A mismatch is fail-closed (the finding is refused)."""
    return event.correlation_id == expected_correlation_id


def plan_blind_ssrf_candidates(workflow) -> HighValuePlan:
    """Derive blind-SSRF candidates from the workflow's EXISTING
    discovered URL-shaped parameters (same parameter shapes the existing
    SSRF profile treats as relevant). Candidates require a human-
    registered blind-ssrf AuthorizedTestInput; provenance is
    SIMULATED_OFFLINE; NO callback infrastructure is contacted."""
    from agent.workflow_orchestration import ResearchWorkflow

    if not isinstance(workflow, ResearchWorkflow):
        raise BlindSSRFError(
            f"plan_blind_ssrf_candidates requires a ResearchWorkflow, got "
            f"{type(workflow).__name__}")
    pdr = (getattr(workflow, "parameter_discovery_results", None) or {}
           ).get(workflow.program_id)
    params: List[Tuple[str, DiscoveredParameter]] = []
    if pdr is not None:
        if pdr.program_id != workflow.program_id:
            raise BlindSSRFError(
                f"parameter discovery result belongs to program "
                f"{pdr.program_id!r}, workflow program is "
                f"{workflow.program_id!r}")
        for p in pdr.discovered_parameters:
            if p.location.value in ("query", "form", "json_body_reference"):
                low = p.parameter_name.lower()
                if (low in ("url", "uri", "endpoint", "target", "callback",
                            "webhook", "fetch", "proxy", "src", "dest",
                            "destination", "redirect")
                        or any(t in low for t in ("url", "uri", "endpoint",
                                                  "fetch", "proxy",
                                                  "callback"))):
                    params.append((p.parameter_id, p))

    sanitizer_url = None
    candidates: List[HighValueCandidate] = []
    for param_id, p in params:
        candidates.append(HighValueCandidate(
            candidate_id=hv_candidate_id(
                workflow.program_id, HighValueCapability.BLIND_SSRF,
                param_id, p.source_url),
            program_id=workflow.program_id,
            capability=HighValueCapability.BLIND_SSRF,
            target_reference=p.source_url,
            evidence_references=(
                f"parameter:{param_id}",
                f"evidence_result:{p.source_evidence_id}",
            ),
            reason=(
                f"URL-shaped parameter {p.parameter_name!r} "
                f"({p.location.value}) is a candidate for CONTROLLED "
                "blind-SSRF analysis. Parameter shape alone is NOT an "
                "SSRF confirmation; a correlated callback from a "
                "human-controlled callback infrastructure would be "
                "required, and live validation requires separate "
                "explicit human authorization"),
            required_authorization="authorized_test_input",
            authorization_details=(
                "requires a human-registered AuthorizedTestInput "
                "(blind-ssrf category) carrying the controlled callback "
                "identifier template; execution is bounded (deterministic "
                "schedule); no external OAST infrastructure is used by "
                "this architecture",),
            execution_route="blind_ssrf_simulated_offline",
            expected_request_count=1,
            invalidation_conditions=(
                "invalid while no human-registered blind-ssrf "
                "AuthorizedTestInput exists (missing authorization stays "
                "missing)",
                "invalid if a callback correlation id mismatches (fail-"
                "closed)",
                "'URL looks internal' or DNS behavior alone can never "
                "confirm SSRF; a correlated callback is required; "
                "POTENTIAL ceiling",
            ),
            provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
        ))

    candidates.sort(key=lambda c: (c.target_reference, c.candidate_id))
    return HighValuePlan(
        schema_version=BLIND_SSRF_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(candidates),
    )


# Late import to avoid a circular dependency at module load.
from agent.parameter_artifact import DiscoveredParameter  # noqa: E402
