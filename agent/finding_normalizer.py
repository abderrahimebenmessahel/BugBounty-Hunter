"""Canonical normalization of the platform's analytical outputs.

Six engine outputs can each carry a claim about a vulnerability: the
correlator's :class:`~agent.evidence_correlation.CorrelatedFinding`, the
candidate planner's :class:`~agent.vulnerability_intelligence.VulnerabilityCandidate`,
the high-value planner's :class:`~agent.highvalue_planner.HighValueCandidate`,
the semantic correlator's :class:`~agent.attack_surface_intelligence.ResearchHypothesis`,
the evidence collector's :class:`~agent.controlled_evidence.EvidenceResult`
and the test generator's :class:`~agent.security_test_case.SecurityTestCase`.

They have six different shapes, and none of them can express what a finding
*chain* is made of: the entry precondition, the trust boundary, the attacker
capability, the assumed security controls, the dependencies and the explicit
uncertainty.  This module maps all six into the one canonical record,
:class:`models.finding.Finding`, extended with exactly those fields.

TWO RULES GOVERN THE MAPPING.

**Nothing is inferred.**  A source that does not state a precondition has no
recorded precondition: the field stays empty and the record says so in
``uncertainty``.  An empty list means "not established", never "there are
none".  A source that states no severity gets ``Severity.UNKNOWN`` rather
than an invented ``INFO``.

**Nothing is promoted.**  The epistemic class of the normalized record is the
class the policy assigns to the *source*, and
:func:`agent.finding_class_policy.classify_finding_class` re-checks that claim
against the ceiling the source type is allowed to reach.  Normalization never
reaches ``CONFIRMED``, never sets ``FindingStatus.CONFIRMED``, and never
changes a source's confirmation eligibility.

An unsupported input type is refused, not guessed at.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from models.finding import Confidence, Finding, FindingStatus, Severity

__all__ = [
    "NormalizationError",
    "SUPPORTED_SOURCE_TYPES",
    "normalize_finding",
    "normalize_findings",
]

# Bumped when the mapping changes in a way that changes a normalized record.
NORMALIZATION_SCHEMA_VERSION = "bbh-finding-normalization-v1"

# The chain-relevant fields a source record may or may not establish.
CHAIN_FIELDS = (
    "preconditions", "trust_boundary", "attacker_capability",
    "security_control_assumptions", "dependencies",
)


class NormalizationError(ValueError):
    """An input the normalizer does not support.  Fail-closed."""


def _canonical(value: Any) -> str:
    """A deterministic, compact JSON rendering of ``value``."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, default=str)


def _enum_value(value: Any) -> str:
    """The value of an enum member, or the string form of a plain value."""
    return str(getattr(value, "value", value))


def _confidence_from_float(value: Any) -> Confidence:
    """Translate an explicit numeric confidence into the record's vocabulary.

    A source that expresses no confidence at all becomes ``UNKNOWN`` rather
    than a low confidence claim it never made.
    """
    try:
        number = float(value)
    except (TypeError, ValueError):
        return Confidence.UNKNOWN
    if number >= 0.9:
        return Confidence.CERTAIN
    if number >= 0.7:
        return Confidence.HIGH
    if number >= 0.4:
        return Confidence.MEDIUM
    if number > 0.0:
        return Confidence.LOW
    return Confidence.UNKNOWN


def _uncertainty(*, unknown: Sequence[str], notes: Sequence[str] = ()) -> str:
    """State exactly which chain fields the source did not establish."""
    parts = ["not established by the source record: "
             + (", ".join(sorted(unknown)) if unknown else "none")]
    parts.extend(note for note in notes if note)
    return "; ".join(parts)


def _unknown_chain_fields(values: Mapping[str, Any]) -> Tuple[str, ...]:
    """The chain fields the assembled record left empty."""
    return tuple(name for name in CHAIN_FIELDS if not values.get(name))


# --------------------------------------------------------------- the sources


def _from_correlated_finding(source: Any) -> Dict[str, Any]:
    """A correlated finding: corroborated evidence, still unverified."""
    references = [str(item) for item in source.source_references]
    supporting = [str(item) for item in source.supporting_evidence]
    provenance = [
        "correlation_requires_verification: " + str(source.requires_verification),
        "correlation_rationale: " + str(source.correlation_rationale),
    ]
    if source.provenance_notes:
        provenance.append("provenance_notes: " + str(source.provenance_notes))
    return {
        "program_id": source.program_id,
        "vuln_category": _enum_value(source.category),
        "title": str(source.title),
        "description": str(source.description),
        "confidence": _confidence_from_float(source.confidence),
        "evidence_refs": references,
        "supporting_evidence": supporting,
        "source_references": references + [str(item) for item in source.pattern_references],
        "provenance_notes": "; ".join(provenance),
    }


def _from_vulnerability_candidate(source: Any) -> Dict[str, Any]:
    """A candidate: a claim waiting for human verification."""
    references = [_canonical(ref.to_dict()) for ref in source.evidence_references]
    supporting = [str(item) for item in source.supporting_evidence]
    status = FindingStatus.REJECTED if _enum_value(source.status) == "false_positive" \
        else FindingStatus.DRAFT
    provenance = [
        "candidate_status: " + _enum_value(source.status),
        "verification_required: " + str(source.verification_required),
    ]
    if source.provenance_notes:
        provenance.append("provenance_notes: " + str(source.provenance_notes))
    return {
        "program_id": source.program_id,
        "vuln_category": _enum_value(source.category),
        "title": str(source.title),
        "description": str(source.description),
        "confidence": _confidence_from_float(source.confidence),
        "evidence_refs": references,
        "supporting_evidence": supporting,
        "status": status,
        "source_references": [str(source.candidate_id)],
        "provenance_notes": "; ".join(provenance),
    }


def _from_high_value_candidate(source: Any) -> Dict[str, Any]:
    """A high-value candidate: a planning artifact, not evidence.

    The only chain-relevant facts it states are the conditions under which it
    holds: the authorization it requires, the approval it requires and the
    conditions that would invalidate it.  Each is transferred with its origin
    spelled out, so the record never presents an invalidation condition as if
    it were an entry precondition.
    """
    preconditions = []
    if source.required_authorization:
        preconditions.append("authorization: " + str(source.required_authorization))
    if source.human_approval_required:
        preconditions.append("approval: human_approval_required")
    for condition in source.invalidation_conditions:
        preconditions.append("invalidation: " + str(condition))
    provenance = [
        "provenance_class: " + _enum_value(source.provenance_class),
        "execution_route: " + str(source.execution_route),
        "expected_request_count: " + str(source.expected_request_count),
        "human_approval_required: " + str(source.human_approval_required),
    ]
    if source.authorization_details:
        provenance.append("authorization_details: "
                          + ", ".join(str(item) for item in source.authorization_details))
    return {
        "program_id": source.program_id,
        "vuln_category": _enum_value(source.capability),
        "title": "",
        "description": str(source.reason),
        "asset": str(source.target_reference),
        "evidence_refs": [str(item) for item in source.evidence_references],
        "supporting_evidence": [],
        "preconditions": preconditions,
        "source_references": [str(source.candidate_id)],
        "provenance_notes": "; ".join(provenance),
    }


def _from_research_hypothesis(source: Any) -> Dict[str, Any]:
    """A research hypothesis: a question worth evidence, never a finding."""
    references = [str(item) for item in source.supporting_evidence]
    return {
        "program_id": source.program_id,
        "vuln_category": _enum_value(source.capability),
        "title": "",
        "description": "",
        "evidence_refs": references,
        "supporting_evidence": [],
        "source_references": [str(source.hypothesis_id)],
        "provenance_notes": "hypothesis_status: " + str(source.status),
    }


def _from_evidence_result(source: Any) -> Dict[str, Any]:
    """A retained evidence result: what was observed, and nothing more."""
    references = [_canonical(item) for item in source.evidence_references]
    supporting = [str(item) for item in source.evidence_collected]
    provenance = [
        "evidence_status: " + _enum_value(source.status),
        "operation_category: " + _enum_value(source.operation_category),
        "controlled_request_id: " + str(source.controlled_request_id),
        "bounded_plan_id: " + str(source.bounded_plan_id),
    ]
    if source.status_rationale:
        provenance.append("status_rationale: " + str(source.status_rationale))
    if source.decision:
        provenance.append("decision: " + str(source.decision))
    if source.reviewer:
        provenance.append("reviewer: " + str(source.reviewer))
    if source.authorization_decision:
        provenance.append("authorization_decision: " + str(source.authorization_decision))
    if source.provenance_token is not None:
        provenance.append("provenance_token: " + str(source.provenance_token))
    notes = [str(source.description), str(source.rationale)]
    if source.authorized_scope_summary:
        notes.append("authorized_scope_summary: " + str(source.authorized_scope_summary))
    if source.applicable_restrictions:
        notes.append("applicable_restrictions: "
                     + ", ".join(str(item) for item in source.applicable_restrictions))
    return {
        "program_id": source.program_id,
        "vuln_category": str(source.category),
        "title": str(source.title),
        "description": "; ".join(note for note in notes if note),
        "evidence_refs": references,
        "supporting_evidence": supporting,
        "source_references": [str(source.result_id)],
        "provenance_notes": "; ".join(provenance),
    }


def _from_security_test_case(source: Any) -> Dict[str, Any]:
    """A security test case: a specification of a question, not an answer."""
    references = [_canonical(ref.to_dict()) for ref in source.evidence_references]
    status = FindingStatus.REJECTED if _enum_value(source.validation_status).startswith(
        "invalid") else FindingStatus.DRAFT
    scope_match = source.scope_match
    asset = ""
    if scope_match is not None:
        asset = str(getattr(scope_match, "target_url", "") or
                    getattr(scope_match, "hostname", "") or "")
    provenance = [
        "validation_status: " + _enum_value(source.validation_status),
        "case_origin: " + _enum_value(source.case_origin),
        "operation_category: " + _enum_value(source.operation_category),
        "generated_by: " + str(source.generated_by),
    ]
    if source.validation_rationale:
        provenance.append("validation_rationale: " + str(source.validation_rationale))
    if source.provenance_notes:
        provenance.append("provenance_notes: " + str(source.provenance_notes))
    if scope_match is not None:
        provenance.append("scope_match: " + str(getattr(scope_match, "match_kind", "")))
    notes = [str(source.validation_rationale)]
    if source.authorized_scope_summary:
        notes.append("authorized_scope_summary: " + str(source.authorized_scope_summary))
    if source.applicable_restrictions:
        notes.append("applicable_restrictions: "
                     + ", ".join(str(item) for item in source.applicable_restrictions))
    if source.test_parameters:
        # Only the parameter *names* are carried: a test case's parameters can
        # contain request content, and a canonical record is not a place to
        # accumulate payloads.
        notes.append("test_parameter_keys: "
                     + ", ".join(sorted(str(key) for key in source.test_parameters)))
    references_out = [str(item) for item in (
        source.hypothesis_id, source.task_id, source.evidence_result_id,
        source.strategy_id, source.source_binding) if item]
    return {
        "program_id": source.program_id,
        "vuln_category": "",
        "title": str(source.test_objective),
        "description": "; ".join(note for note in notes if note),
        "asset": asset,
        "evidence_refs": references,
        "supporting_evidence": [],
        "status": status,
        "source_references": references_out,
        "provenance_notes": "; ".join(provenance),
        "timestamp": str(source.generation_timestamp),
    }


def _from_trusted_semantic_artifact(source: Any) -> Dict[str, Any]:
    """A replayed Phase 31 external record, as a bound observation.

    This is the existing representation of admitted retained evidence
    (``agent.trusted_capability_semantics.TrustedSemanticArtifact``), produced by
    the canonical replay producer.  It records what one controlled operation
    actually established -- never a security semantic, which is why its class
    is ``OBSERVATION`` and why nothing here may claim a vulnerability.
    """
    provenance = [
        "semantic_status: " + _enum_value(source.status),
        "provenance_reference: " + str(source.provenance_reference),
        "trusted_source: " + str(getattr(source, "source", "")),
    ]
    if source.scope_fingerprint:
        provenance.append("scope_fingerprint: " + str(source.scope_fingerprint))
    return {
        "program_id": source.program_id,
        "vuln_category": str(source.semantic_type.value
                            if hasattr(source.semantic_type, "value")
                            else source.semantic_type),
        "title": "",
        "description": ("a trusted semantic artifact records what one admitted "
                        "operation established: " + str(source.capability)),
        "evidence_refs": [str(item) for item in source.source_evidence_ids],
        "supporting_evidence": [str(source.candidate_binding)],
        "source_references": [str(source.artifact_id),
                              str(source.candidate_binding)],
        "provenance_notes": "; ".join(provenance),
    }


def _handlers() -> Dict[type, Callable[[Any], Dict[str, Any]]]:
    from agent.attack_surface_intelligence import ResearchHypothesis
    from agent.controlled_evidence import EvidenceResult
    from agent.evidence_correlation import CorrelatedFinding
    from agent.highvalue_planner import HighValueCandidate
    from agent.security_test_case import SecurityTestCase
    from agent.trusted_capability_semantics import TrustedSemanticArtifact
    from agent.vulnerability_intelligence import VulnerabilityCandidate

    return {
        CorrelatedFinding: _from_correlated_finding,
        VulnerabilityCandidate: _from_vulnerability_candidate,
        HighValueCandidate: _from_high_value_candidate,
        ResearchHypothesis: _from_research_hypothesis,
        EvidenceResult: _from_evidence_result,
        SecurityTestCase: _from_security_test_case,
        TrustedSemanticArtifact: _from_trusted_semantic_artifact,
    }


def SUPPORTED_SOURCE_TYPES() -> Tuple[str, ...]:
    """The source types the normalizer accepts, in a stable order."""
    return tuple(sorted(source_type.__name__ for source_type in _handlers()))


# ------------------------------------------------------------- the normalizer


def normalize_finding(source: Any) -> Finding:
    """Normalize one analytical output into the canonical finding record.

    The source's own epistemic class is preserved exactly: the normalized
    record is classified the same way the source was, and the policy's ceiling
    check refuses a record that claims more than its source could.

    Raises :class:`NormalizationError` for an unsupported input type and
    ``ValueError`` for a source the finding-class policy itself refuses.
    """
    from agent.finding_class_policy import classify_finding_class

    handlers = _handlers()
    handler = handlers.get(type(source))
    if handler is None:
        raise NormalizationError(
            "unsupported source type for finding normalization: "
            + type(source).__name__)

    classification = classify_finding_class(source)
    values = handler(source)

    program_id = str(values.get("program_id", ""))
    source_id = str(values.get("source_id", "") or _source_id(source))
    source_type = type(source).__name__

    assembled: Dict[str, Any] = {
        "program_id": program_id,
        "asset": str(values.get("asset", "")),
        "vuln_category": str(values.get("vuln_category", "")),
        "title": str(values.get("title", "")),
        "severity": values.get("severity", Severity.UNKNOWN),
        "confidence": values.get("confidence", Confidence.UNKNOWN),
        "evidence_refs": [str(item) for item in values.get("evidence_refs", ())],
        "status": values.get("status", FindingStatus.DRAFT),
        "analyst_notes": str(values.get("description", "")),
        "preconditions": [str(item) for item in values.get("preconditions", ())],
        "trust_boundary": str(values.get("trust_boundary", "")),
        "attacker_capability": str(values.get("attacker_capability", "")),
        "security_control_assumptions": [
            str(item) for item in values.get("security_control_assumptions", ())],
        "dependencies": [str(item) for item in values.get("dependencies", ())],
        "source_type": source_type,
        "source_id": source_id,
        "source_references": [str(item) for item in values.get("source_references", ())],
        "supporting_evidence": [str(item) for item in values.get("supporting_evidence", ())],
        "provenance_notes": str(values.get("provenance_notes", "")),
        "epistemic_class": classification.finding_class.value,
        "epistemic_basis": classification.basis,
    }
    assembled["uncertainty"] = _uncertainty(
        unknown=_unknown_chain_fields(assembled),
        notes=(str(values.get("uncertainty", "")),))

    timestamp = str(values.get("timestamp", "") or "")
    if timestamp:
        assembled["created_at"] = timestamp
        assembled["updated_at"] = timestamp

    assembled["finding_id"] = _content_addressed_id(assembled)
    return Finding(**assembled)


def normalize_findings(sources: Sequence[Any]) -> Tuple[Finding, ...]:
    """Normalize a sequence of sources, in the order they were given."""
    if isinstance(sources, (str, bytes)) or not isinstance(sources, Sequence):
        raise NormalizationError("a sequence of sources is required")
    return tuple(normalize_finding(source) for source in sources)


def _source_id(source: Any) -> str:
    """The identifier the source carries, under any of its own names."""
    for attribute in ("finding_id", "candidate_id", "hypothesis_id", "test_case_id",
                      "result_id", "correlation_id", "signal_id"):
        value = getattr(source, attribute, None)
        if isinstance(value, str) and value:
            return value
    return type(source).__name__


def _content_addressed_id(assembled: Mapping[str, Any]) -> str:
    """A deterministic identity for the normalized content.

    The same source always yields the same identifier, and two different
    sources never collide: the digest covers the schema version, the source
    type, the source identity and the normalized content itself.
    """
    material = {key: value for key, value in assembled.items()
                if key not in ("finding_id", "created_at", "updated_at")}
    digest = hashlib.sha256("|".join((
        NORMALIZATION_SCHEMA_VERSION,
        str(material.get("source_type", "")),
        str(material.get("source_id", "")),
        _canonical(material),
    )).encode("utf-8")).hexdigest()
    return "fnd-" + digest[:16]
