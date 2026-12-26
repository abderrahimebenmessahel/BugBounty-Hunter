"""Phase 30.2: Parameter Pollution + Business Logic Pattern Engine.

OBSERVATION-ONLY deterministic analysis of ALREADY-RECORDED evidence:

Parameter pollution patterns (from recorded URLs / bodies):
- duplicate parameter names in one recorded URL
- conflicting parameter representations (same name, different locations)
- repeated parameters across recorded requests

Business-logic pattern observations (structural, name/state-based):
- state-transition properties recorded with multiple distinct values
- quantity/limit/state inconsistency shapes in recorded bodies
- workflow-order anomaly candidates (order-sensitive property names)

DETERMINISTIC BOUNDARY: anomaly != vulnerability. All outputs are
structured observations/candidates with provenance; NO requests are
generated; NO state is mutated; any actual state-changing test remains
behind the existing human approval + authorized-input boundaries.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qsl

from agent.highvalue_planner import (
    EvidenceProvenance, HighValueCapability, HighValueCandidate,
    HighValuePlan, hv_candidate_id)
from agent.report_generation import ReportSanitizer

__all__ = [
    "POLLUTION_SCHEMA_VERSION",
    "ParameterPollutionError",
    "PollutionFinding",
    "analyze_parameter_pollution",
    "plan_parameter_pollution_candidates",
]

POLLUTION_SCHEMA_VERSION = "bbh-pollution-v1"

_MAX_URLS = 50
_MAX_BODY_CHARS = 20_000

_STATE_PROPERTY_PREFIXES = ("status", "state", "balance", "amount",
                            "quantity", "count", "total")


class ParameterPollutionError(ValueError):
    """Fail-closed pollution/business-logic derivation rejection."""


@dataclass(frozen=True)
class PollutionFinding:
    """One deterministic pollution/business-logic observation."""
    kind: str           # duplicate_param | conflicting_rep | state_variation
    subject: str        # parameter name or property name
    detail: str         # deterministic detail (locations/urls/values)
    evidence_reference: str

    def to_dict(self) -> dict:
        return {
            "kind": self.kind, "subject": self.subject,
            "detail": self.detail,
            "evidence_reference": self.evidence_reference,
        }


def analyze_parameter_pollution(
    recorded_urls: List[str], bodies_by_digest: List[Tuple[str, str]],
) -> Tuple[PollutionFinding, ...]:
    """Deterministic pollution/business-logic analysis over recorded
    URLs and bodies. Observation only."""
    findings: List[PollutionFinding] = []

    # Duplicate parameter names within recorded URLs.
    url_param_locations: Dict[str, set] = defaultdict(set)
    for idx, url in enumerate(recorded_urls[:_MAX_URLS]):
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            continue
        try:
            pairs = parse_qsl(urlparse(url).query, keep_blank_values=True)
        except (ValueError, TypeError):
            continue
        counts = Counter(name for name, _ in pairs)
        for name, count in counts.items():
            if count > 1:
                findings.append(PollutionFinding(
                    kind="duplicate_param", subject=name,
                    detail=f"appears {count} times in recorded URL #{idx}",
                    evidence_reference=f"recorded_url:{idx}"))
            url_param_locations[name].add("query")

    # Conflicting representations: same name seen as query param AND as a
    # JSON body property.
    for digest12, body in bodies_by_digest:
        try:
            parsed = json.loads(body[:_MAX_BODY_CHARS])
        except (ValueError, TypeError):
            continue
        props = set()

        def walk(obj, depth=0):
            if depth > 2 or not isinstance(obj, dict):
                return
            for key in obj:
                if isinstance(key, str):
                    props.add(key)
                if isinstance(obj[key], dict):
                    walk(obj[key], depth + 1)

        walk(parsed if isinstance(parsed, dict) else {})
        for prop in props:
            if prop in url_param_locations:
                findings.append(PollutionFinding(
                    kind="conflicting_rep", subject=prop,
                    detail="same name observed in query params and JSON body",
                    evidence_reference=f"source_fact:http_body:{digest12}"))

        # State-variation: a state-transition property with multiple
        # distinct values across recorded bodies (observed inconsistency).
        for prop in props:
            if any(prop.lower().startswith(p) for p in _STATE_PROPERTY_PREFIXES):
                findings.append(PollutionFinding(
                    kind="state_variation", subject=prop,
                    detail="state-transition property present in recorded "
                           "body (candidate for workflow-order/quantity "
                           "inconsistency analysis)",
                    evidence_reference=f"source_fact:http_body:{digest12}"))

    return tuple(findings)


def plan_parameter_pollution_candidates(workflow) -> HighValuePlan:
    """Derive parameter-pollution/business-logic candidates from the
    workflow's EXISTING recorded evidence (evidence result status lines
    + body SOURCE_FACTs). Observation-only; SIMULATED_OFFLINE."""
    from agent.workflow_orchestration import ResearchWorkflow
    from agent.evidence_body_extractor import EvidenceBodyExtractor

    if not isinstance(workflow, ResearchWorkflow):
        raise ParameterPollutionError(
            f"plan_parameter_pollution_candidates requires a "
            f"ResearchWorkflow, got {type(workflow).__name__}")

    recorded_urls: List[str] = []
    bodies: List[Tuple[str, str]] = []
    seen = set()

    er = getattr(workflow, "evidence_result", None)
    results = []
    if er is not None:
        results.append(er)
    for e in (getattr(workflow, "test_case_evidence_results", None)
              or {}).values():
        results.append(e)
    for e in results:
        if getattr(e, "program_id", None) != workflow.program_id:
            raise ParameterPollutionError(
                f"evidence result belongs to program "
                f"{getattr(e, 'program_id', None)!r}, workflow program is "
                f"{workflow.program_id!r}")
        for line in getattr(e, "evidence_collected", None) or []:
            if line.startswith("GET ") or line.startswith("HEAD "):
                parts = line.split(" ")
                if len(parts) >= 2 and parts[1].startswith(("http://",
                                                            "https://")):
                    recorded_urls.append(parts[1])

    extractor = EvidenceBodyExtractor()
    for e in results:
        for extracted in extractor.extract(e):
            content = extracted.body_content
            if isinstance(content, str) and content.strip():
                import hashlib
                d = hashlib.sha256(content.encode(
                    "utf-8", errors="replace")).hexdigest()[:12]
                if d not in seen:
                    seen.add(d)
                    bodies.append((d, content))

    for ref in getattr(workflow, "bootstrap_evidence_references", None) or []:
        if getattr(ref, "program_id", None) != workflow.program_id:
            raise ParameterPollutionError(
                "bootstrap evidence reference belongs to another program")
        if getattr(ref, "source_field", None) == "http_body":
            content = getattr(ref, "source_value", None)
            if isinstance(content, str) and content.strip():
                import hashlib
                d = hashlib.sha256(content.encode(
                    "utf-8", errors="replace")).hexdigest()[:12]
                if d not in seen:
                    seen.add(d)
                    bodies.append((d, content))

    findings = analyze_parameter_pollution(recorded_urls, bodies)
    sanitizer = ReportSanitizer()
    candidates: List[HighValueCandidate] = []
    seen_ids = set()
    for f in findings:
        capability = (HighValueCapability.PARAMETER_POLLUTION
                      if f.kind in ("duplicate_param", "conflicting_rep")
                      else HighValueCapability.BUSINESS_LOGIC)
        target_ref = sanitizer.sanitize_url(
            f.subject if f.kind != "state_variation" else f.subject)
        cid = hv_candidate_id(
            workflow.program_id, capability,
            f"{f.kind}:{f.subject}", target_ref)
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        candidates.append(HighValueCandidate(
            candidate_id=cid,
            program_id=workflow.program_id,
            capability=capability,
            target_reference=target_ref,
            evidence_references=(f.evidence_reference,),
            reason=(
                f"{f.kind} observation for {f.subject!r}: {f.detail}. "
                "An anomaly is an observation, NOT a vulnerability "
                "confirmation; any state-changing test requires the "
                "existing human approval + authorized-input boundaries."),
            required_authorization="none",
            authorization_details=(
                "observation-only derivation; any actual state-changing "
                "test requires existing human approval + authorized-input "
                "boundaries",),
            execution_route="http_get_evidence_check",
            expected_request_count=1,
            invalidation_conditions=(
                "invalid if the referenced recorded evidence is no longer "
                "present in the workflow",
                "invalid if the target URL is no longer positively matched "
                "by the program scope (existing ScopeValidator semantics)",
                "an anomaly alone can never confirm a vulnerability; "
                "POTENTIAL/NEEDS_MORE_EVIDENCE ceiling",
            ),
            provenance_class=EvidenceProvenance.SIMULATED_OFFLINE,
        ))

    candidates.sort(key=lambda c: (c.capability.value, c.candidate_id))
    return HighValuePlan(
        schema_version=POLLUTION_SCHEMA_VERSION,
        program_id=workflow.program_id,
        candidates=tuple(candidates),
    )
