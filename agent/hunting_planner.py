"""Phase 29.2: Deterministic Hunting Planner.

PURE, DETERMINISTIC evidence-to-candidate bridge. Converts ACTUAL
workflow evidence (bootstrap SOURCE_FACT body evidence, evidence results,
parameter discovery results) into frozen HuntingCandidate DTOs.

HARD BOUNDARIES (structurally enforced):
- The planner EXECUTES NOTHING. No network, no sockets, no HTTP client,
  no adapters, no differential dispatcher invocation, no LLM, no
  execution of any kind. It is a read-only projection over workflow
  data that already exists.
- NO authorization creation. Candidates carry authorization
  PREREQUISITES (metadata); missing prerequisites remain missing. The
  planner can never convert "missing authorization" into "authorized".
- NO vulnerability confirmation, severity, confidence, or status. A
  candidate means "this EXISTING capability is applicable to this
  observed evidence" — never "this vulnerability exists". No scoring
  model is created (existing replan_from_evidence / historical_yield
  remain the only feedback mechanisms).
- NO duplication of existing mechanisms: parameter relevance reuses the
  EXISTING SecurityTestGenerator._filter_relevant_parameters table;
  EDE/JWT applicability reuses the EXISTING registered profile
  analyzers; body extraction reuses the EXISTING EvidenceBodyExtractor;
  URL sanitization reuses the EXISTING Phase 28 ReportSanitizer.
- HUMAN APPROVAL REQUIRED is a structural constant on every candidate.
- ISOLATION: only evidence whose program_id equals the workflow's
  program_id is consumed; ownership mismatches raise (fail-closed, no
  guessing). Category isolation follows from per-category applicability
  sources (analyzers for EDE/JWT; the existing per-category table for
  parameter-driven candidates; the explicit IDOR identifier rule).

DETERMINISTIC CANDIDATE ID (canonical components, in order):
    "hc-v1" | program_id | category | capability | evidence_identity |
    target_reference
where evidence_identity is the existing deterministic parameter_id for
parameter-driven candidates, or "httpbody:" + sha256(body)[:12] for
body-evidence candidates. candidate_id = "hc-" + sha256(canonical)[:16].
Stable across repeated calls, process restart, and WorkflowRepository
reload (no workflow_id, no time, no randomness).

DETERMINISTIC ORDERING: candidates sorted by
(category, capability, target_reference, candidate_id) — no set/dict
iteration order, no filesystem order, no runtime dependence.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple

from agent.parameter_artifact import (
    DiscoveredParameter, ParameterDiscoveryResult, ParameterLocation)
from agent.report_generation import ReportSanitizer
from agent.vulnerability_hypothesis import (
    VulnerabilityCategory, VulnerabilityHypothesis)
from agent.evidence_body_extractor import EvidenceBodyExtractor

__all__ = [
    "PLANNER_SCHEMA_VERSION",
    "RequiredAuthorization",
    "HuntingPlannerError",
    "HuntingCandidate",
    "HuntingPlan",
    "plan_hunting_candidates",
]

PLANNER_SCHEMA_VERSION = "bbh-hunting-plan-v1"

_MAX_TARGET_REF_CHARS = 500
_MAX_REASON_CHARS = 600


class HuntingPlannerError(ValueError):
    """Fail-closed planner rejection (ownership/context cannot be
    established, or the supplied object is not a ResearchWorkflow)."""


class RequiredAuthorization(str, Enum):
    """Authorization PREREQUISITE class for a candidate (metadata only).

    Uses the repository's actual authorization vocabulary:
    - NONE: no special input authorization (existing deterministic
      marker-based capabilities / observation-only profiles).
    - AUTHORIZED_TEST_INPUT: requires an existing
      AuthorizedTestInputRegistry registration (TestInputCategory) —
      SSRF / Path Traversal / CORS.
    - TEST_ACCOUNTS_PAIR: requires an explicitly authorized two-account
      setup (IDOR differential).
    The planner NEVER authorizes; it only names the prerequisite.
    """
    NONE = "none"
    AUTHORIZED_TEST_INPUT = "authorized_test_input"
    TEST_ACCOUNTS_PAIR = "test_accounts_pair"


@dataclass(frozen=True)
class HuntingCandidate:
    """Frozen, explicitly typed hunting candidate.

    Contains NO approval state, NO execution state, NO confirmation
    state, NO severity, NO confidence, NO scores. Structured references
    only — raw evidence content and sensitive values never enter the
    DTO (URL-shaped references pass the existing Phase 28 sanitizer).
    """
    candidate_id: str                    # deterministic content digest
    program_id: str
    category: str                        # VulnerabilityCategory value
    capability: str                      # registered profile_id / "idor_differential"
    target_reference: str                # sanitized, bounded reference
    evidence_references: Tuple[str, ...] # structured ids, NOT raw content
    reason: str                          # deterministic applicability reason
    required_authorization: RequiredAuthorization
    authorization_details: Tuple[str, ...]
    execution_route: str                 # existing route terminology
    expected_request_count: Optional[int]  # only when determinable
    invalidation_conditions: Tuple[str, ...]
    human_approval_required: bool = True  # structural constant

    def to_dict(self) -> dict:
        return {
            "candidate_id": self.candidate_id,
            "program_id": self.program_id,
            "category": self.category,
            "capability": self.capability,
            "target_reference": self.target_reference,
            "evidence_references": list(self.evidence_references),
            "reason": self.reason,
            "required_authorization": self.required_authorization.value,
            "authorization_details": list(self.authorization_details),
            "execution_route": self.execution_route,
            "expected_request_count": self.expected_request_count,
            "invalidation_conditions": list(self.invalidation_conditions),
            "human_approval_required": self.human_approval_required,
        }


@dataclass(frozen=True)
class HuntingPlan:
    """Frozen planner output (pure projection of the supplied workflow)."""
    schema_version: str
    program_id: str
    candidates: Tuple[HuntingCandidate, ...]

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "candidates": [c.to_dict() for c in self.candidates],
        }


# ---------------------------------------------------------------------------
# Existing-capability routing metadata (verified against the repository)
# ---------------------------------------------------------------------------

# Parameter-driven categories: (category_value, capability/profile_id,
# required_authorization, authorization_details). Sources:
#   - category rows mirror the EXISTING SecurityTestGenerator
#     _filter_relevant_parameters table (reused, not re-implemented);
#   - only categories with a REGISTERED profile produce candidates
#     (capability must resolve via VulnerabilityProfileRegistry);
#   - authorization classes verified from each profile's existing
#     validate_test_case contract (SSRF/PT/CORS require
#     AuthorizedTestInput; XSS/SQLi use existing deterministic markers).
_PARAMETER_CAPABILITIES: Tuple[Tuple[str, str, RequiredAuthorization, Tuple[str, ...]], ...] = (
    ("potential_xss_indicator", "xss_reflection",
     RequiredAuthorization.NONE,
     ("Existing deterministic bbh_test_marker_ values (generated by SecurityTestGenerator)",)),
    ("potential_sqli_indicator", "sqli_error_based",
     RequiredAuthorization.NONE,
     ("Existing deterministic bbh_test_marker_ values (generated by SecurityTestGenerator)",)),
    ("server_side_request_forgery", "ssrf_response_analysis",
     RequiredAuthorization.AUTHORIZED_TEST_INPUT,
     ("AuthorizedTestInput (TestInputCategory.SSRF) required before execution",)),
    ("path_traversal", "path_traversal_analysis",
     RequiredAuthorization.AUTHORIZED_TEST_INPUT,
     ("AuthorizedTestInput (TestInputCategory.PATH_TRAVERSAL) required before execution",)),
    ("cors_misconfiguration", "cors_analysis",
     RequiredAuthorization.AUTHORIZED_TEST_INPUT,
     ("AuthorizedTestInput (TestInputCategory.CORS_MISCONFIGURATION origin) required before execution",)),
)

# IDOR applicability rule (29.2, metadata-only): a resource-identifier
# NAME shape must be present. IDOR has NO row in the existing parameter
# relevance table (its candidates historically come from declared
# differential specs), so this minimal explicit rule is the audit's
# "resource-identifier shape" condition. It never executes anything and
# routes only to the EXISTING differential dispatcher.
_IDOR_IDENTIFIER_NAMES = frozenset({
    "id", "ids", "uid", "uuid", "guid", "user_id", "userid", "account_id",
    "accountid", "order_id", "orderid", "doc_id", "document_id",
    "record_id", "resource_id", "item_id", "obj_id", "object_id",
    "ref_id", "reference_id", "customer_id", "invoice_id", "file_id",
    "message_id",
})
_IDOR_LOCATIONS = frozenset({
    ParameterLocation.QUERY.value, ParameterLocation.PATH.value,
    ParameterLocation.FORM.value, ParameterLocation.JSON_BODY_REFERENCE.value,
})
_IDOR_ROUTE = "differential_dispatch"  # existing ControlledDifferentialDispatcher surface


def _candidate_id(program_id: str, category: str, capability: str,
                  evidence_identity: str, target_reference: str) -> str:
    """Deterministic content digest over the documented canonical
    components (see module docstring). No randomness, no time."""
    canonical = "|".join([
        "hc-v1", program_id, category, capability,
        evidence_identity, target_reference,
    ])
    return "hc-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Evidence collection (read-only over the workflow)
# ---------------------------------------------------------------------------

def _collect_body_evidence(workflow) -> Tuple[List[Tuple[str, str]], bool]:
    """Bounded body evidence as (digest12, content) pairs, deduplicated.

    Sources (both existing): workflow.bootstrap_evidence_references
    (SOURCE_FACT/http_body produced by the existing automatic
    extraction) and the EXISTING EvidenceBodyExtractor over workflow
    evidence results. Returns (pairs, ownership_error_occurred).
    """
    bodies: List[Tuple[str, str]] = []
    seen: set = set()

    for ref in getattr(workflow, "bootstrap_evidence_references", None) or []:
        if getattr(ref, "program_id", None) != workflow.program_id:
            raise HuntingPlannerError(
                f"bootstrap evidence reference belongs to program "
                f"{getattr(ref, 'program_id', None)!r}, workflow program is "
                f"{workflow.program_id!r}; ownership cannot be established")
        if getattr(ref, "source_field", None) != "http_body":
            continue
        content = getattr(ref, "source_value", None)
        if not isinstance(content, str) or not content.strip():
            continue
        d = _digest(content)[:12]
        if d not in seen:
            seen.add(d)
            bodies.append((d, content))

    extractor = EvidenceBodyExtractor()
    results = []
    if getattr(workflow, "evidence_result", None) is not None:
        results.append(workflow.evidence_result)
    for er in (getattr(workflow, "test_case_evidence_results", None) or {}).values():
        results.append(er)
    for er in results:
        if getattr(er, "program_id", None) != workflow.program_id:
            raise HuntingPlannerError(
                f"evidence result {getattr(er, 'result_id', '?')} belongs to "
                f"program {getattr(er, 'program_id', None)!r}, workflow "
                f"program is {workflow.program_id!r}; ownership cannot be "
                "established")
        for extracted in extractor.extract(er):
            content = extracted.body_content
            if not isinstance(content, str) or not content.strip():
                continue
            d = _digest(content)[:12]
            if d not in seen:
                seen.add(d)
                bodies.append((d, content))

    return bodies, False


def _minimal_hypothesis(program_id: str, category_value: str) -> VulnerabilityHypothesis:
    """Minimal typed hypothesis so the EXISTING generator relevance table
    can be consulted for one category (the table reads only
    hypothesis.category.value). This is a planner-internal lookup key,
    NOT a workflow artifact and never persisted anywhere."""
    return VulnerabilityHypothesis(
        hypothesis_id=f"planner-lookup-{category_value}",
        program_id=program_id,
        category=VulnerabilityCategory(category_value),
        title="planner relevance lookup",
        description="planner relevance lookup",
    )


# ---------------------------------------------------------------------------
# Candidate derivation
# ---------------------------------------------------------------------------

def _parameter_candidates(workflow, params: List[DiscoveredParameter],
                          sanitizer: ReportSanitizer) -> List[HuntingCandidate]:
    from agent.security_test_case import SecurityTestGenerator

    candidates: List[HuntingCandidate] = []

    # Existing conservative relevance semantics — REUSED, per category,
    # exactly as the production generator/validator apply them.
    generator = SecurityTestGenerator()
    for category_value, capability, required_auth, auth_details in _PARAMETER_CAPABILITIES:
        relevant = generator._filter_relevant_parameters(
            _minimal_hypothesis(workflow.program_id, category_value),
            None, params)
        for param in relevant:
            # Ownership guard (fail-closed)
            if param.program_id != workflow.program_id:
                raise HuntingPlannerError(
                    f"discovered parameter {param.parameter_id} belongs to "
                    f"program {param.program_id!r}, workflow program is "
                    f"{workflow.program_id!r}; ownership cannot be established")
            target_ref = sanitizer.sanitize_url(param.source_url)
            evidence_identity = param.parameter_id
            reason = (
                f"parameter {param.parameter_name!r} "
                f"({param.location.value}) matches the EXISTING "
                f"{category_value} relevance semantics applied by "
                f"SecurityTestGenerator._filter_relevant_parameters")
            invalidations = (
                "invalid if the parameter is no longer present in "
                f"workflow.parameter_discovery_results[{workflow.program_id!r}]",
                "invalid if the target URL is no longer positively matched "
                "by the program scope (existing ScopeValidator semantics)",
                "invalid if the category no longer applies to this "
                "capability",
            )
            if required_auth is RequiredAuthorization.AUTHORIZED_TEST_INPUT:
                invalidations = invalidations + (
                    "invalid while the required AuthorizedTestInput is not "
                    "registered (missing authorization stays missing)",
                )
            candidates.append(HuntingCandidate(
                candidate_id=_candidate_id(
                    workflow.program_id, category_value, capability,
                    evidence_identity, target_ref),
                program_id=workflow.program_id,
                category=category_value,
                capability=capability,
                target_reference=target_ref,
                evidence_references=(
                    f"parameter:{param.parameter_id}",
                    f"evidence_result:{param.source_evidence_id}",
                ),
                reason=reason[:_MAX_REASON_CHARS],
                required_authorization=required_auth,
                authorization_details=auth_details,
                execution_route="http_get_evidence_check",
                expected_request_count=1,
                invalidation_conditions=invalidations,
            ))
    return candidates


def _idor_candidates(workflow, params: List[DiscoveredParameter],
                     sanitizer: ReportSanitizer) -> List[HuntingCandidate]:
    """IDOR candidates: resource-identifier NAME shape + explicit
    two-account prerequisite. Routes ONLY to the EXISTING differential
    dispatcher surface; performs no comparison and no execution."""
    candidates: List[HuntingCandidate] = []
    for param in params:
        if param.program_id != workflow.program_id:
            raise HuntingPlannerError(
                f"discovered parameter {param.parameter_id} belongs to "
                f"program {param.program_id!r}, workflow program is "
                f"{workflow.program_id!r}; ownership cannot be established")
        pname = param.parameter_name.lower()
        if param.location.value not in _IDOR_LOCATIONS:
            continue
        if pname not in _IDOR_IDENTIFIER_NAMES and not pname.endswith("_id"):
            continue
        target_ref = sanitizer.sanitize_url(param.source_url)
        candidates.append(HuntingCandidate(
            candidate_id=_candidate_id(
                workflow.program_id, "idor", "idor_differential",
                param.parameter_id, target_ref),
            program_id=workflow.program_id,
            category="idor",
            capability="idor_differential",
            target_reference=target_ref,
            evidence_references=(
                f"parameter:{param.parameter_id}",
                f"evidence_result:{param.source_evidence_id}",
            ),
            reason=(
                f"parameter {param.parameter_name!r} "
                f"({param.location.value}) has a resource-identifier shape; "
                "IDOR remains a DIFFERENTIAL capability on the existing "
                "dispatcher surface (is_confirmable('idor') == False; "
                "confirmation only via the validated differential path)"),
            required_authorization=RequiredAuthorization.TEST_ACCOUNTS_PAIR,
            authorization_details=(
                "two explicitly authorized test accounts required "
                "(planner never fabricates accounts or credentials)",),
            execution_route=_IDOR_ROUTE,
            expected_request_count=2,
            invalidation_conditions=(
                "invalid if the parameter is no longer present in "
                f"workflow.parameter_discovery_results[{workflow.program_id!r}]",
                "invalid unless two explicitly authorized test accounts "
                "are available",
                "invalid if the target URL is no longer positively matched "
                "by the program scope (existing ScopeValidator semantics)",
            ),
        ))
    return candidates


def _body_evidence_candidates(workflow, bodies: List[Tuple[str, str]],
                              sanitizer: ReportSanitizer) -> List[HuntingCandidate]:
    """EDE / JWT candidates derived ONLY from the EXISTING registered
    profile analyzers applied to bounded body evidence."""
    from agent.excessive_data_exposure_profile import (
        EXCESSIVE_DATA_EXPOSURE_PROFILE)
    from agent.jwt_session_profile import JWT_SESSION_ANALYSIS_PROFILE

    candidates: List[HuntingCandidate] = []
    for digest12, body in bodies:
        # EDE — existing analyzer; candidate only when it says applicable.
        ede_obs = EXCESSIVE_DATA_EXPOSURE_PROFILE.evidence_analyzer(body, "")
        if ede_obs.get("exposure_detected"):
            labels = ", ".join(
                p.get("pattern_label", "?")
                for p in ede_obs.get("matched_patterns", []))
            target_ref = "bootstrap_body:" + digest12
            candidates.append(HuntingCandidate(
                candidate_id=_candidate_id(
                    workflow.program_id, "excessive_data_exposure",
                    "excessive_data_exposure_analysis",
                    f"httpbody:{digest12}", target_ref),
                program_id=workflow.program_id,
                category="excessive_data_exposure",
                capability="excessive_data_exposure_analysis",
                target_reference=target_ref,
                evidence_references=(
                    f"source_fact:http_body:{digest12}",),
                reason=(
                    "existing EDE profile analyzer reported "
                    f"exposure_detected=true; matched patterns: {labels} "
                    "(applicability, not a vulnerability claim)"),
                required_authorization=RequiredAuthorization.NONE,
                authorization_details=(
                    "observation-only analysis of already-collected "
                    "bounded evidence; no AuthorizedTestInput required",),
                execution_route="http_get_evidence_check",
                expected_request_count=1,
                invalidation_conditions=(
                    "invalid if the referenced SOURCE_FACT(http_body) is "
                    "no longer present in the workflow evidence chain",
                    "invalid if the existing EDE analyzer no longer "
                    "reports applicability on the same evidence",
                    "invalid if the target URL is no longer positively "
                    "matched by the program scope (existing "
                    "ScopeValidator semantics)",
                ),
            ))

        # JWT — existing analyzer; candidate only when the analyzer reports
        # at least one structural FINDING (alg:none / missing exp / expired
        # / sensitive claim names) — the same findings set the profile's
        # own assess_evidence_support treats as supportive. A fully valid
        # token is structural presence only and yields NO candidate (no
        # new heuristics invented; no speculative candidates).
        jwt_obs = JWT_SESSION_ANALYSIS_PROFILE.evidence_analyzer(body, "")
        if jwt_obs.get("jwt_found"):
            flags = []
            if jwt_obs.get("alg_none_detected"):
                flags.append("alg:none")
            if jwt_obs.get("missing_expiration"):
                flags.append("missing exp")
            if jwt_obs.get("expired_token"):
                flags.append("expired")
            claims = jwt_obs.get("sensitive_payload_claims") or []
            if claims:
                flags.append("sensitive claim names: " + ", ".join(sorted(claims)))
            if not flags:
                continue
            flag_text = "; ".join(flags)
            target_ref = "bootstrap_body:" + digest12
            candidates.append(HuntingCandidate(
                candidate_id=_candidate_id(
                    workflow.program_id, "jwt_session_weakness",
                    "jwt_session_analysis",
                    f"httpbody:{digest12}", target_ref),
                program_id=workflow.program_id,
                category="jwt_session_weakness",
                capability="jwt_session_analysis",
                target_reference=target_ref,
                evidence_references=(
                    f"source_fact:http_body:{digest12}",),
                reason=(
                    "existing JWT profile analyzer reported jwt_found=true; "
                    f"structural findings: {flag_text} (OBSERVED TOKEN ≠ "
                    "CREDENTIAL CAPABILITY; structural analysis only)"),
                required_authorization=RequiredAuthorization.NONE,
                authorization_details=(
                    "structural observation only; the existing profile "
                    "prohibits replay/mutation/validation and the planner "
                    "never performs any",),
                execution_route="http_get_evidence_check",
                expected_request_count=1,
                invalidation_conditions=(
                    "invalid if the referenced SOURCE_FACT(http_body) is "
                    "no longer present in the workflow evidence chain",
                    "invalid if the existing JWT analyzer no longer "
                    "reports applicability on the same evidence",
                    "invalid if the target URL is no longer positively "
                    "matched by the program scope (existing "
                    "ScopeValidator semantics)",
                ),
            ))
    return candidates


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def plan_hunting_candidates(workflow) -> HuntingPlan:
    """Deterministically derive HuntingCandidates from ACTUAL workflow
    evidence. Pure, offline, read-only; empty evidence → empty plan.

    Isolation: only this workflow's program evidence is consumed;
    ownership mismatches raise HuntingPlannerError (fail-closed).
    """
    from agent.workflow_orchestration import ResearchWorkflow

    if not isinstance(workflow, ResearchWorkflow):
        raise HuntingPlannerError(
            f"plan_hunting_candidates requires a ResearchWorkflow, got "
            f"{type(workflow).__name__}")
    if not workflow.program_id or not workflow.program_id.strip():
        raise HuntingPlannerError("workflow.program_id is required")

    sanitizer = ReportSanitizer()

    # Parameter discovery — ONLY this program's result (isolation).
    pdr: Optional[ParameterDiscoveryResult] = (
        getattr(workflow, "parameter_discovery_results", None) or {}
    ).get(workflow.program_id)
    params: List[DiscoveredParameter] = []
    if pdr is not None:
        if pdr.program_id != workflow.program_id:
            raise HuntingPlannerError(
                f"parameter discovery result belongs to program "
                f"{pdr.program_id!r}, workflow program is "
                f"{workflow.program_id!r}; ownership cannot be established")
        params = list(pdr.discovered_parameters)

    candidates: List[HuntingCandidate] = []
    candidates.extend(_parameter_candidates(workflow, params, sanitizer))
    candidates.extend(_idor_candidates(workflow, params, sanitizer))
    bodies, _ = _collect_body_evidence(workflow)
    candidates.extend(_body_evidence_candidates(workflow, bodies, sanitizer))

    # Canonical deterministic ordering.
    candidates.sort(key=lambda c: (
        c.category, c.capability, c.target_reference, c.candidate_id))

    return HuntingPlan(
        schema_version=PLANNER_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(candidates),
    )
