"""Phase 29.4: Approved Candidate → Existing Execution Integration.

Narrow bridge between the Phase 29.2/29.3 hunting layer and the
EXISTING execution surfaces. The bridge:

    HuntingCandidate (already planner-derived, isolated)
        → ApprovalPacket (29.3, human decision support)
        → human approval (EXISTING per-TC approval record — recorded by
          the human via the existing orchestrator API; this module
          NEVER approves)
        → SecurityTestCase conversion (EXISTING deterministic model +
          EXISTING SecurityTestCaseValidator + EXISTING
          _generate_test_case_id)
        → existing per-TC execution (execute_security_test_cases) with
          ControlledExecutionGate, scope validation, fingerprint dedup
        → or, for IDOR / unauthorized-input capabilities, refusal with
          a deterministic reason naming the existing surface that
          must perform the work.

HARD BOUNDARIES:
- NO new execution engine / HTTP client / authorization system /
  scope validator / provenance system. The only request path is the
  EXISTING execute_security_test_cases → ControlledExecutionGate →
  adapter pipeline; this module never invokes it.
- AUTHORIZATION PRECEDES CONVERSION: the workflow must carry the
  EXISTING bounded research plan with an AUTHORIZED decision before
  any conversion into the executable path is attempted (fail-closed).
- APPROVAL PRECEDES EXECUTION: converted test cases carry
  task_id=None; the existing _create_controlled_request_from_test_case
  raises without a human per-TC APPROVED decision. This module
  performs NO approval and adds NO bypass.
- SSRF/PT: REFUSED deterministically. The existing generic binding
  validator constrains bound test values to deterministic
  bbh_test_marker_ values; the human-authorized SSRF/traversal values
  cannot be bound through this path. Their execution remains with the
  EXISTING Phase 25 AuthorizedTestInput profile flows. The packet
  names the prerequisite; missing authorization never becomes
  authorized here.
- CORS: convertible via the EXISTING URL-based GET path when the human
  supplies a registered AuthorizedTestInput (origin) — verified
  through the EXISTING registry (verify_test_parameters) before any
  conversion; the authorized origin is placed in cors_origin
  (the EXISTING Phase 25.3 mechanism) and authorized_test_input_id is
  recorded. No fabrication: the input object comes from the human.
- IDOR: NEVER converted to a generic SecurityTestCase. Refused with a
  deterministic reason pointing at the existing differential surface
  (ControlledDifferentialDispatcher; is_confirmable('idor') == False).
- EDE/JWT: observation-only conversion — an HTTP_GET_EVIDENCE_CHECK
  test case whose test_profile routes the EXISTING profile analyzers;
  no payload invention; non-confirmable semantics unchanged.
- Cross-program candidates are refused (fail-closed).
- Deterministic: same inputs → byte-identical conversion results
  (existing _generate_test_case_id), same refusal reasons.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from agent.hunting_planner import (
    HuntingCandidate, RequiredAuthorization, HuntingPlan)
from agent.security_test_case import (
    SecurityTestCase, SecurityTestCaseValidator, TestCaseValidationStatus,
    _generate_test_case_id)
from agent.controlled_execution import ControlledOperationCategory
from agent.research_planning import EvidenceReference, EvidenceType
from agent.vulnerability_hypothesis import VulnerabilityCategory

__all__ = [
    "INTEGRATION_SCHEMA_VERSION",
    "IntegrationError",
    "ConversionReport",
    "convert_approved_candidate",
    "convert_hunting_plan",
]

INTEGRATION_SCHEMA_VERSION = "bbh-hunting-integration-v1"

# TestInputCategory value per authorized-input capability (existing enum)
_AUTH_INPUT_CATEGORY_BY_CAPABILITY = {
    "ssrf_response_analysis": "ssrf",
    "path_traversal_analysis": "path_traversal",
    "cors_analysis": "cors_misconfiguration",
}

# Capabilities convertible WITHOUT an authorized input (marker-based or
# observation-only profiles)
_MARKER_CAPABILITIES = frozenset({
    "xss_reflection", "sqli_error_based",
    "excessive_data_exposure_analysis", "jwt_session_analysis",
})


class IntegrationError(ValueError):
    """Fail-closed integration rejection (caller/context errors)."""


@dataclass(frozen=True)
class ConversionReport:
    """Deterministic report of one conversion attempt.

    ``test_case`` carries the converted EXISTING SecurityTestCase for
    workflow attachment; it is excluded from to_dict (the serialized
    report stays a structured summary).
    """
    schema_version: str
    candidate_id: str
    converted: bool
    test_case_id: Optional[str]
    validation_status: str
    refusal_reason: str = ""
    test_case: Optional[SecurityTestCase] = None

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "candidate_id": self.candidate_id,
            "converted": self.converted,
            "test_case_id": self.test_case_id,
            "validation_status": self.validation_status,
            "refusal_reason": self.refusal_reason,
        }


def _refusal(candidate: HuntingCandidate, reason: str,
             test_case: Optional[SecurityTestCase] = None) -> ConversionReport:
    return ConversionReport(
        schema_version=INTEGRATION_SCHEMA_VERSION,
        candidate_id=candidate.candidate_id, converted=False,
        test_case_id=test_case.test_case_id if test_case else None,
        validation_status=(test_case.validation_status.value
                           if test_case else "not_converted"),
        refusal_reason=reason,
        test_case=test_case,
    )


def _require_authorized_context(workflow) -> None:
    """The EXISTING authorization record must precede any conversion
    into the executable path (approval ≠ authorization; both gates
    remain separate)."""
    plan = getattr(workflow, "bounded_research_plan", None)
    if plan is None:
        raise IntegrationError(
            "conversion requires the existing authorization record "
            "(workflow.bounded_research_plan); authorization must pass "
            "through the existing AuthorizationGate first")
    if getattr(plan.authorization_decision, "value", None) != "authorized":
        raise IntegrationError(
            "conversion requires an AUTHORIZED bounded research plan; "
            f"got {plan.authorization_decision!r}")


def _validate_candidate_context(candidate: HuntingCandidate, workflow) -> None:
    from agent.workflow_orchestration import ResearchWorkflow
    if not isinstance(candidate, HuntingCandidate):
        raise IntegrationError(
            f"convert_approved_candidate requires a HuntingCandidate, got "
            f"{type(candidate).__name__}")
    if not isinstance(workflow, ResearchWorkflow):
        raise IntegrationError(
            f"convert_approved_candidate requires a ResearchWorkflow, got "
            f"{type(workflow).__name__}")
    if candidate.program_id != workflow.program_id:
        raise IntegrationError(
            f"cross-program conversion rejected: candidate program "
            f"{candidate.program_id!r} != workflow program "
            f"{workflow.program_id!r}")
    _require_authorized_context(workflow)


def _resolve_parameter(candidate: HuntingCandidate, workflow):
    """Resolve the candidate's referenced DiscoveredParameter from the
    workflow's EXISTING discovery results (provenance-backed only)."""
    param_ref = None
    for ref in candidate.evidence_references:
        if ref.startswith("parameter:"):
            param_ref = ref.split(":", 1)[1]
            break
    if param_ref is None:
        return None
    pdr = (getattr(workflow, "parameter_discovery_results", None) or {}
           ).get(workflow.program_id)
    if pdr is not None:
        for p in pdr.discovered_parameters:
            if p.parameter_id == param_ref:
                return p
    return None


def _resolve_observation_url(workflow) -> Optional[str]:
    """Deterministically resolve the observation URL from the workflow's
    EXISTING recorded evidence. Sources, in order:
    1. current evidence result's URL references / recorded status lines
    2. URLs recorded inside the bootstrap SOURCE_FACT(http_body) content
       (recorded evidence only — never invented); sanitized before use."""
    from agent.report_generation import ReportSanitizer
    sanitizer = ReportSanitizer()
    er = getattr(workflow, "evidence_result", None)
    if er is not None:
        for ref in getattr(er, "evidence_references", None) or []:
            if (isinstance(ref, dict)
                    and ref.get("source_field") == "url"
                    and isinstance(ref.get("source_value"), str)
                    and ref["source_value"].startswith(("http://", "https://"))):
                return sanitizer.sanitize_url(ref["source_value"])
        import re
        for line in getattr(er, "evidence_collected", None) or []:
            m = re.match(r"^(?:GET|HEAD)\s+(\S+)\s+->\s+\d{3}$", line.strip())
            if m:
                return sanitizer.sanitize_url(m.group(1))
    # Fallback: first URL recorded inside the bootstrap body evidence.
    import re
    for ref in (getattr(workflow, "bootstrap_evidence_references", None)
                or []):
        if (getattr(ref, "source_field", None) == "http_body"
                and isinstance(getattr(ref, "source_value", None), str)):
            m = re.search(r"https?://[^\s\"'<>]+", ref.source_value)
            if m:
                return sanitizer.sanitize_url(m.group(0))
    return None


def _observation_target_for_scope(url: str,
                                  authorized_scope_summary: str) -> str:
    """Deterministically normalize the observation URL to the scope
    summary's netloc convention. The EXISTING validator compares
    scheme+netloc of target vs authorized_scope_summary; when the
    summary is a bare URL, drop the query component from the recorded
    observation URL so the host check matches. Never changes the
    hostname — the host is whatever the recorded evidence contained and
    is re-validated by the runtime scope gates at execution."""
    if (authorized_scope_summary
            and authorized_scope_summary.startswith(("http://", "https://"))):
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(url)
        scope_parsed = urlparse(authorized_scope_summary)
        if (parsed.scheme == scope_parsed.scheme
                and parsed.netloc == scope_parsed.netloc and parsed.query):
            return urlunparse(parsed._replace(query=""))
    return url


def _build_observation_test_case(candidate: HuntingCandidate, workflow,
                                 url: str,
                                 validator: SecurityTestCaseValidator,
                                 cors_origin: Optional[str] = None,
                                 authorized_input_id: Optional[str] = None,
                                 scope_summary_override: Optional[str] = None,
                                 ) -> SecurityTestCase:
    """Build a URL-based HTTP_GET_EVIDENCE_CHECK test case via the
    EXISTING SecurityTestCase model, EXISTING deterministic ID
    generator, and EXISTING validator. Used for the observation-only
    EDE/JWT profiles and the CORS origin check."""
    test_parameters = {
        "check_type": "http_get_evidence",
        "target_url": url,
        "test_profile": candidate.capability,
    }
    if cors_origin is not None:
        test_parameters["cors_origin"] = cors_origin
    if authorized_input_id is not None:
        test_parameters["authorized_test_input_id"] = authorized_input_id

    hypothesis = _hypothesis_for(candidate, workflow)
    test_case_id = _generate_test_case_id(
        hypothesis_id=hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters=test_parameters,
    )
    evidence_refs = [EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url", source_value=url,
        program_id=workflow.program_id,
        analyst_type="hunting_integration")]
    tc = SecurityTestCase(
        test_case_id=test_case_id,
        program_id=workflow.program_id,
        hypothesis_id=hypothesis.hypothesis_id,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_objective=(f"Hunting observation: {candidate.capability} at {url}"),
        test_parameters=test_parameters,
        authorized_scope_summary=(
            scope_summary_override
            if scope_summary_override is not None
            else (workflow.bounded_research_plan.authorized_scope_summary
                  if workflow.bounded_research_plan else "")),
        applicable_restrictions=(list(workflow.bounded_research_plan.applicable_restrictions)
                                 if workflow.bounded_research_plan else []),
        evidence_references=evidence_refs,
        validation_status=TestCaseValidationStatus.PENDING,
        generated_by="hunting_integration",
        provenance_notes=(f"HuntingCandidate:{candidate.candidate_id} "
                          f"| ObservationOnly:true"),
    )
    status = validator.validate(
        test_case=tc, hypothesis=hypothesis, strategy=None, task=None)
    return SecurityTestCase(
        test_case_id=tc.test_case_id,
        program_id=tc.program_id,
        hypothesis_id=tc.hypothesis_id,
        operation_category=tc.operation_category,
        test_objective=tc.test_objective,
        test_parameters=tc.test_parameters,
        authorized_scope_summary=tc.authorized_scope_summary,
        applicable_restrictions=tc.applicable_restrictions,
        evidence_references=tc.evidence_references,
        validation_status=status,
        validation_rationale=_rationale_for(status),
        generated_by=tc.generated_by,
        provenance_notes=tc.provenance_notes,
    )


def _rationale_for(status: TestCaseValidationStatus) -> str:
    """Deterministic rationale using the EXISTING validator vocabulary."""
    return {
        TestCaseValidationStatus.VALID: "All validation checks passed",
    }.get(status, f"Validation status: {status.value}")


def _observation_scope_summary(workflow, url: str) -> str:
    """Derive a parseable scope summary for the observation TC from the
    EXISTING program scope: the scheme://netloc of the observation URL
    when that netloc is positively matched by a program scope asset
    (deterministic, fail-closed — no match → empty string, which the
    existing validator treats as no summary rather than auto-authorization).
    The runtime scope gates re-validate at execution regardless."""
    from urllib.parse import urlparse
    program = getattr(workflow, "program", None)
    parsed = urlparse(url)
    if program is None or not program.scope or not parsed.netloc:
        return ""
    for asset in program.scope.in_scope:
        if asset.matches(parsed.netloc):
            return f"{parsed.scheme}://{parsed.netloc}"
    return ""


def _hypothesis_for(candidate: HuntingCandidate, workflow):
    from agent.vulnerability_hypothesis import VulnerabilityHypothesis
    return VulnerabilityHypothesis(
        hypothesis_id=f"hunting-{candidate.candidate_id}",
        program_id=workflow.program_id,
        category=VulnerabilityCategory(candidate.category),
        title=f"Hunting candidate {candidate.candidate_id}",
        description=candidate.reason[:200],
    )


def convert_approved_candidate(
    candidate: HuntingCandidate,
    workflow,
    registry=None,
    authorized_input=None,
    validator: Optional[SecurityTestCaseValidator] = None,
) -> ConversionReport:
    """Convert ONE HuntingCandidate into an EXISTING SecurityTestCase
    (PENDING → validated via the EXISTING validator; execution requires
    the existing human per-TC APPROVED decision). Refuses,
    deterministically, everything the existing architecture cannot
    execute. Performs NO approval and NO execution.
    """
    _validate_candidate_context(candidate, workflow)

    # IDOR: never a generic test case.
    if candidate.execution_route == "differential_dispatch":
        return _refusal(candidate, (
            "IDOR remains on the existing differential execution surface "
            "(ControlledDifferentialDispatcher + "
            "ScopeDerivedTargetAuthorization + SingleSessionPairBudget); "
            "generic SecurityTestCase conversion is refused; "
            "is_confirmable('idor') == False"))

    # SSRF/PT: the existing generic binding validator constrains bound
    # test values to deterministic markers, so the human-authorized
    # values cannot be bound here; their execution remains with the
    # EXISTING Phase 25 AuthorizedTestInput profile flows.
    if candidate.capability in ("ssrf_response_analysis",
                                "path_traversal_analysis"):
        return _refusal(candidate, (
            f"{candidate.capability} requires a human-authorized test "
            "input (AuthorizedTestInput); the existing generic binding "
            "validator constrains parameter-driven test values to "
            "deterministic markers, so execution of this candidate "
            "remains with the existing Phase 25 AuthorizedTestInput "
            "profile flows — prerequisite preserved, fail-closed"))

    # CORS: convertible via the existing URL-based origin check when the
    # human supplies the registered AuthorizedTestInput (origin).
    if candidate.capability == "cors_analysis":
        return _convert_cors(candidate, workflow, registry, authorized_input,
                             validator)

    # Remaining capabilities: marker-based / observation-only profiles.
    if candidate.capability not in _MARKER_CAPABILITIES:
        return _refusal(candidate, (
            f"capability {candidate.capability!r} has no existing "
            "execution semantics in this integration"))

    param = _resolve_parameter(candidate, workflow)
    if param is None:
        # EDE/JWT body-evidence candidates: observation GET at the
        # bootstrap URL (existing profile architecture re-observes).
        if candidate.capability in ("excessive_data_exposure_analysis",
                                    "jwt_session_analysis"):
            url = _resolve_observation_url(workflow)
            if url is None:
                return _refusal(candidate, (
                    "no discovered-parameter reference and no resolvable "
                    "observation URL in the workflow evidence chain"))
            validator = validator or SecurityTestCaseValidator()
            url = _observation_target_for_scope(
                url, workflow.bounded_research_plan.authorized_scope_summary
                if workflow.bounded_research_plan else "")
            tc = _build_observation_test_case(
                candidate, workflow, url, validator,
                scope_summary_override=_observation_scope_summary(
                    workflow, url))
            if tc.validation_status != TestCaseValidationStatus.VALID:
                return _refusal(candidate, (
                    "existing validator did not produce a VALID "
                    "observation test case"), tc)
            return ConversionReport(
                schema_version=INTEGRATION_SCHEMA_VERSION,
                candidate_id=candidate.candidate_id, converted=True,
                test_case_id=tc.test_case_id,
                validation_status=tc.validation_status.value,
                test_case=tc)
        return _refusal(candidate, (
            "candidate has no discovered-parameter evidence reference; "
            "conversion requires an existing provenance-backed "
            "DiscoveredParameter"))

    # Parameter-driven conversion via the EXISTING generator + validator.
    pdr = (getattr(workflow, "parameter_discovery_results", None) or {}
           ).get(workflow.program_id)
    if pdr is None:
        return _refusal(candidate, (
            "workflow has no parameter discovery results for this program"))
    hypothesis = _hypothesis_for(candidate, workflow)
    from agent.security_test_case import SecurityTestGenerator
    generator = SecurityTestGenerator(
        validator=validator or SecurityTestCaseValidator())
    evidence_refs = [EvidenceReference(
        evidence_type=EvidenceType.SOURCE_FACT,
        source_field="url", source_value=param.source_url,
        program_id=workflow.program_id,
        analyst_type="hunting_integration")]
    from agent.parameter_artifact import ParameterDiscoveryResult
    scoped_pdr = ParameterDiscoveryResult(
        result_id=pdr.result_id,
        controlled_request_id=pdr.controlled_request_id,
        bounded_plan_id=pdr.bounded_plan_id,
        program_id=pdr.program_id,
        discovered_parameters=[param],
    )
    test_cases = generator.generate_test_cases(
        hypothesis=hypothesis,
        parameter_discovery_results={workflow.program_id: scoped_pdr},
        authorized_scope_summary=(workflow.bounded_research_plan.authorized_scope_summary
                                  if workflow.bounded_research_plan else ""),
        applicable_restrictions=(workflow.bounded_research_plan.applicable_restrictions
                                 if workflow.bounded_research_plan else []),
        evidence_references=evidence_refs,
    )
    selected: Optional[SecurityTestCase] = None
    for tc in test_cases:
        binding = tc.test_parameters.get("parameter_binding") or {}
        if binding.get("discovered_parameter_id") == param.parameter_id:
            selected = tc
            break
    if selected is None or selected.validation_status != TestCaseValidationStatus.VALID:
        return _refusal(candidate, (
            "existing generator/validator did not produce a VALID "
            "parameter-driven test case for this candidate"), selected)
    return ConversionReport(
        schema_version=INTEGRATION_SCHEMA_VERSION,
        candidate_id=candidate.candidate_id, converted=True,
        test_case_id=selected.test_case_id,
        validation_status=selected.validation_status.value,
        test_case=selected,
    )


def _convert_cors(candidate: HuntingCandidate, workflow, registry,
                  authorized_input, validator) -> ConversionReport:
    """CORS conversion through the EXISTING URL-based origin mechanism
    (Phase 25.3), with the EXISTING registry verifying the human-
    supplied AuthorizedTestInput before anything is built."""
    from agent.authorized_test_input import AuthorizedTestInput, TestInputCategory

    if not isinstance(authorized_input, AuthorizedTestInput):
        return _refusal(candidate, (
            "cors_analysis requires a human-supplied registered "
            "AuthorizedTestInput (origin); missing authorization stays "
            "missing"))
    if authorized_input.category is not TestInputCategory.CORS_MISCONFIGURATION:
        return _refusal(candidate, (
            "supplied AuthorizedTestInput category does not match "
            "cors_analysis"))
    if authorized_input.program_id != workflow.program_id:
        return _refusal(candidate, (
            "supplied AuthorizedTestInput belongs to a different program"))
    # The registry (if supplied) is the authoritative registration check.
    if registry is not None:
        authorized, reason = registry.verify_test_parameters(
            TestInputCategory.CORS_MISCONFIGURATION,
            authorized_input.parameter_name,
            authorized_input.authorized_value)
        if not authorized:
            return _refusal(candidate, (
                "supplied AuthorizedTestInput is not registered in the "
                f"program registry: {reason}"))
    validator = validator or SecurityTestCaseValidator()
    url = _resolve_observation_url(workflow)
    if url is None:
        param = _resolve_parameter(candidate, workflow)
        if param is None:
            return _refusal(candidate, (
                "no resolvable observation URL for the CORS origin check"))
        url = param.source_url
    tc = _build_observation_test_case(
        candidate, workflow, url, validator,
        cors_origin=authorized_input.authorized_value,
        authorized_input_id=authorized_input.input_id)
    if tc.validation_status != TestCaseValidationStatus.VALID:
        return _refusal(candidate, (
            "existing validator did not produce a VALID CORS origin "
            "test case"), tc)
    return ConversionReport(
        schema_version=INTEGRATION_SCHEMA_VERSION,
        candidate_id=candidate.candidate_id, converted=True,
        test_case_id=tc.test_case_id,
        validation_status=tc.validation_status.value,
        test_case=tc,
    )


def convert_hunting_plan(plan: HuntingPlan, workflow, registry=None,
                         authorized_input=None,
                         validator: Optional[SecurityTestCaseValidator] = None,
                         ) -> Tuple[ConversionReport, ...]:
    """Deterministically convert every candidate in a plan."""
    return tuple(
        convert_approved_candidate(c, workflow, registry=registry,
                                   authorized_input=authorized_input,
                                   validator=validator)
        for c in plan.candidates
    )


def plan_parameter_discovery_task(workflow) -> Tuple[object, Optional[str]]:
    """Produce the no-AI bridge task: a PROPOSED PARAMETER_DISCOVERY
    ResearchTask consuming the workflow's EXISTING bootstrap SOURCE_FACT
    (http_body) references — the same deterministic-ID/approval-required
    pattern as the existing create_bootstrap_evidence_task.

    Returns (ResearchTask, None). Raises IntegrationError when the
    workflow carries no bootstrap evidence to discover from or context
    cannot be established. The task enters the workflow via the
    caller's workflow update; it still requires the full existing
    approval → authorization → controlled-execution pipeline.
    """
    from agent.workflow_orchestration import ResearchWorkflow
    from agent.research_planning import (
        ResearchTask, ResearchTaskCategory, ResearchTaskPriority)
    import hashlib as _hashlib

    if not isinstance(workflow, ResearchWorkflow):
        raise IntegrationError(
            f"plan_parameter_discovery_task requires a ResearchWorkflow, "
            f"got {type(workflow).__name__}")
    body_refs = [
        ref for ref in (workflow.bootstrap_evidence_references or [])
        if getattr(ref, "source_field", None) == "http_body"]
    for ref in body_refs:
        if getattr(ref, "program_id", None) != workflow.program_id:
            raise IntegrationError(
                "bootstrap evidence reference belongs to another program; "
                "cross-program discovery task refused")
    if not body_refs:
        raise IntegrationError(
            "workflow has no bootstrap SOURCE_FACT(http_body) references; "
            "run the bootstrap evidence stage first")

    content_digest = _hashlib.sha256(
        "|".join(sorted(ref.source_value for ref in body_refs))
        .encode("utf-8", errors="replace")).hexdigest()[:12]
    task_id = _hashlib.sha256(
        f"discovery:{workflow.program_id}:{content_digest}"
        .encode("utf-8", errors="replace")).hexdigest()[:16]

    restrictions = [
        "Must remain within authorized program scope",
        "Human approval required before execution",
        "Read-only discovery from already-collected authorized evidence",
        "No form submission, no POST, no brute-forcing, no crawling",
    ]
    task = ResearchTask(
        task_id=task_id,
        program_id=workflow.program_id,
        title="Hunting parameter discovery (no-AI bridge)",
        description=("Discover parameters from the existing bootstrap "
                     "SOURCE_FACT(http_body) evidence for the hunting "
                     "planner (Phase 29.4 no-AI bridge)"),
        category=ResearchTaskCategory.INFORMATION_GAP_INVESTIGATION,
        priority=ResearchTaskPriority.HIGH,
        rationale=("deterministic discovery bridge from hunting loop; "
                   f"evidence digest {content_digest}"),
        prerequisites=[
            "Bootstrap SOURCE_FACT(http_body) evidence present",
            "Human approval required before execution",
        ],
        restrictions=restrictions,
        evidence_references=list(body_refs),
        operation_category=ControlledOperationCategory.PARAMETER_DISCOVERY.value,
    )
    return task, None
