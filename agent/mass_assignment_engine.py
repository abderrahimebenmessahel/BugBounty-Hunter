"""Phase 30.1: Mass Assignment / BOPLA Engine.

OBSERVATION-ONLY candidate derivation over ALREADY-RECORDED bounded JSON
body evidence. Identifies potential mass-assignment / Broken Object
Property Level Authorization patterns:

- privilege-sensitive properties (role/admin/is_admin/permission/...)
- ownership-sensitive properties (owner_id/user_id/account_id/...)
- state-transition properties (status/state/is_active/approved/...)
- server-controlled-looking properties (created_at/updated_at/internal/...)

DETERMINISTIC BOUNDARY: a suspicious property is a CANDIDATE, never a
vulnerability. Property presence proves NOTHING. The candidate's
invalidation conditions state this explicitly. Any actual mutation test
would be write-oriented and therefore requires a human-registered
AuthorizedTestInput (TestInputCategory extension) + the existing human
approval — the engine itself performs NO requests and creates NO
executable artifacts (execution_route = "mutation_authorized_input",
refused by the existing integration until a human registers the input).

Default assessment semantics for the eventual category:
POTENTIAL / NEEDS_MORE_EVIDENCE (never CONFIRMED — the category is not
in any CONFIRMABLE set; ConfirmationTrustPolicy unchanged).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate,
    HighValuePlan, hv_candidate_id)
from agent.report_generation import ReportSanitizer

__all__ = [
    "MASS_ASSIGNMENT_SCHEMA_VERSION",
    "MassAssignmentError",
    "MassAssignmentFinding",
    "analyze_mass_assignment_properties",
    "plan_mass_assignment_candidates",
]

MASS_ASSIGNMENT_SCHEMA_VERSION = "bbh-mass-assignment-v1"

_MAX_BODY_CHARS = 20_000
_MAX_FINDINGS = 20

# Privilege-sensitive property names (structural, name-based).
_PRIVILEGE_SENSITIVE = (
    "role", "roles", "is_admin", "admin", "permission", "permissions",
    "is_superuser", "user_type", "account_type", "access_level", "privilege",
    "group", "groups", "scopes", "authority",
)
# Ownership-sensitive property names.
_OWNERSHIP_SENSITIVE = (
    "owner_id", "ownerid", "user_id", "userid", "account_id", "accountid",
    "created_by", "owner", "assigned_to", "manager_id", "parent_id",
)
# State-transition property names.
_STATE_TRANSITION = (
    "status", "state", "is_active", "is_approved", "approved", "is_locked",
    "is_verified", "verified", "enabled", "active", "balance", "amount",
    "price", "quantity",
)
# Server-controlled-looking properties (writable suspicion, not proof).
_SERVER_CONTROLLED = (
    "created_at", "updated_at", "internal", "internal_note", "is_internal",
    "deleted", "is_deleted", "audit", "last_login",
)


class MassAssignmentError(ValueError):
    """Fail-closed mass-assignment derivation rejection."""


@dataclass(frozen=True)
class MassAssignmentFinding:
    """One deterministic property finding (observation, NOT a verdict)."""
    property_name: str
    category: str        # privilege | ownership | state | server_controlled
    evidence_reference: str   # structured ref to the SOURCE_FACT
    reason: str

    def to_dict(self) -> dict:
        return {
            "property_name": self.property_name,
            "category": self.category,
            "evidence_reference": self.evidence_reference,
            "reason": self.reason,
        }


def _digest12(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def _classify_property(name: str) -> Optional[str]:
    """Deterministic property classification (name-based, first match in
    the documented priority order)."""
    low = name.lower()
    for token in _PRIVILEGE_SENSITIVE:
        if low == token or low.endswith(f"_{token}") or token in low.split("_"):
            return "privilege"
    for token in _OWNERSHIP_SENSITIVE:
        if low == token or low.endswith(f"_{token}"):
            return "ownership"
    for token in _STATE_TRANSITION:
        if low == token or low.startswith(token):
            return "state"
    for token in _SERVER_CONTROLLED:
        if token in low:
            return "server_controlled"
    return None


def _extract_property_names(body: str) -> List[str]:
    """Deterministically extract top-level JSON property names from a
    recorded body. Bounded; malformed JSON contributes nothing."""
    try:
        parsed = json.loads(body[:_MAX_BODY_CHARS])
    except (ValueError, TypeError):
        return []
    names: List[str] = []

    def walk(obj, depth=0):
        if depth > 3 or not isinstance(obj, dict):
            return
        for key in obj:
            if isinstance(key, str):
                names.append(key)
            value = obj[key]
            if isinstance(value, dict):
                walk(value, depth + 1)

    walk(parsed if isinstance(parsed, dict) else {})
    seen = set()
    ordered = []
    for n in names:
        if n not in seen:
            seen.add(n)
            ordered.append(n)
    return ordered[:50]


def analyze_mass_assignment_properties(
    body: str, evidence_ref: str,
) -> Tuple[MassAssignmentFinding, ...]:
    """Deterministic property analysis of ONE recorded body.

    Returns findings for privilege/ownership/state/server-controlled
    properties. Findings are observations; the caller turns them into
    candidates. Malformed/empty bodies yield no findings (fail-closed
    contributes nothing)."""
    if not isinstance(body, str) or not body.strip():
        return ()
    findings: List[MassAssignmentFinding] = []
    for name in _extract_property_names(body):
        category = _classify_property(name)
        if category is None:
            continue
        findings.append(MassAssignmentFinding(
            property_name=name, category=category,
            evidence_reference=evidence_ref,
            reason=(
                f"property {name!r} is {category}-sensitive; its presence "
                "in a recorded response body is an OBSERVATION for "
                "potential mass-assignment/BOPLA analysis — NOT evidence "
                "of a vulnerability"),
        ))
        if len(findings) >= _MAX_FINDINGS:
            break
    return tuple(findings)


def plan_mass_assignment_candidates(workflow) -> HighValuePlan:
    """Derive mass-assignment/BOPLA candidates from the workflow's
    EXISTING bounded body evidence (bootstrap SOURCE_FACT http_body refs
    + existing EvidenceBodyExtractor results).

    Program isolation fail-closed. Candidates are observation-only:
    execution_route = "mutation_authorized_input" (refused by the
    existing integration until a human registers a mutation-class
    AuthorizedTestInput); provenance = SIMULATED_OFFLINE for Phase 30."""
    from agent.workflow_orchestration import ResearchWorkflow
    from agent.evidence_body_extractor import EvidenceBodyExtractor

    if not isinstance(workflow, ResearchWorkflow):
        raise MassAssignmentError(
            f"plan_mass_assignment_candidates requires a ResearchWorkflow, "
            f"got {type(workflow).__name__}")

    sanitizer = ReportSanitizer()
    bodies: List[Tuple[str, str]] = []  # (digest12, content)
    seen = set()

    for ref in getattr(workflow, "bootstrap_evidence_references", None) or []:
        if getattr(ref, "program_id", None) != workflow.program_id:
            raise MassAssignmentError(
                f"bootstrap evidence reference belongs to program "
                f"{getattr(ref, 'program_id', None)!r}, workflow program is "
                f"{workflow.program_id!r}")
        if getattr(ref, "source_field", None) != "http_body":
            continue
        content = getattr(ref, "source_value", None)
        if isinstance(content, str) and content.strip():
            d = _digest12(content)
            if d not in seen:
                seen.add(d)
                bodies.append((d, content))

    extractor = EvidenceBodyExtractor()
    results = []
    if getattr(workflow, "evidence_result", None) is not None:
        results.append(workflow.evidence_result)
    for er in (getattr(workflow, "test_case_evidence_results", None)
               or {}).values():
        results.append(er)
    for er in results:
        if getattr(er, "program_id", None) != workflow.program_id:
            raise MassAssignmentError(
                f"evidence result belongs to program "
                f"{getattr(er, 'program_id', None)!r}, workflow program is "
                f"{workflow.program_id!r}")
        for extracted in extractor.extract(er):
            content = extracted.body_content
            if isinstance(content, str) and content.strip():
                d = _digest12(content)
                if d not in seen:
                    seen.add(d)
                    bodies.append((d, content))

    candidates: List[HighValueCandidate] = []
    for digest12, body in bodies:
        findings = analyze_mass_assignment_properties(
            body, f"source_fact:http_body:{digest12}")
        if not findings:
            continue
        target_ref = f"recorded_body:{digest12}"
        by_cat: Dict[str, List[str]] = {}
        for f in findings:
            by_cat.setdefault(f.category, []).append(f.property_name)
        parts = "; ".join(
            f"{cat}: {', '.join(sorted(names))}"
            for cat, names in sorted(by_cat.items()))
        candidates.append(HighValueCandidate(
            candidate_id=hv_candidate_id(
                workflow.program_id, HighValueCapability.MASS_ASSIGNMENT,
                f"httpbody:{digest12}", target_ref),
            program_id=workflow.program_id,
            capability=HighValueCapability.MASS_ASSIGNMENT,
            target_reference=target_ref,
            evidence_references=(f"source_fact:http_body:{digest12}",),
            reason=(
                f"mass-assignment/BOPLA observation — sensitive properties "
                f"present in recorded response body: {parts}. Property "
                "presence is NOT a vulnerability; confirmation requires a "
                "human-authorized mutation test."),
            required_authorization="authorized_test_input",
            authorization_details=(
                "write-oriented mutation test requires a human-registered "
                "AuthorizedTestInput (mass-assignment category) BEFORE any "
                "executable artifact; the engine never fabricates one",),
            execution_route="mutation_authorized_input",
            expected_request_count=None,  # not determinable offline
            invalidation_conditions=(
                "invalid if the referenced SOURCE_FACT(http_body) is no "
                "longer present in the workflow evidence chain",
                "invalid while no human-registered mutation-class "
                "AuthorizedTestInput exists (missing authorization stays "
                "missing)",
                "property presence alone can never confirm a "
                "vulnerability; POTENTIAL/NEEDS_MORE_EVIDENCE ceiling",
            ),
            provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
        ))

    candidates.sort(key=lambda c: (c.target_reference, c.candidate_id))
    return HighValuePlan(
        schema_version=MASS_ASSIGNMENT_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(candidates),
    )
