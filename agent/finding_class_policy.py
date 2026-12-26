"""Spec section 13: the finding-class policy that keeps seven claims apart.

The architecture produces objects at seven distinct epistemic levels.  Each
level is a different kind of claim about the evidence, and the levels are NOT
interchangeable: promoting one to another without the evidence that level
requires is exactly how a retained header line becomes a reported
vulnerability.  This module names the levels, classifies an object by what it
*is*, and states which promotions the architecture permits.

The seven classes and what each is a claim of:

* ``OBSERVATION``   -- something was seen.  A retained response header, a query
  key, a status code.  Never a security claim; never a finding.
* ``HYPOTHESIS``    -- a research question worth evidence.  Explicitly never a
  finding (``hypotheses_from_correlations``).
* ``CANDIDATE``     -- a candidate issue pending human verification.
* ``FINDING``       -- correlated evidence supports a candidate.  Still
  ``requires_verification``; correlation is not confirmation.
* ``POTENTIAL``     -- evidence supports the claim but is not definitive.  The
  ceiling for categories no bounded operation can verify, and for any
  assessment whose evidence lacks trusted operation provenance.
* ``CONFIRMED``     -- evidence definitively supports the claim *per the
  confirmation trust policy*: a confirmable category AND a trusted operation
  category AND matching evidence.  Still human-review-required.
* ``NEEDS_MORE_EVIDENCE`` -- not a weaker finding but an explicit research
  requirement: the assessment failed closed rather than guessing.

WHAT THIS MODULE IS NOT.  It is not a second trust root, not an assessment
engine, and not a new status machine -- the state machines in
``vulnerability_assessment``, ``campaign_manager`` and ``differential_assessment``
own transitions.  It classifies objects those modules already produce and
refuses promotions the architecture forbids, so a presentation layer can never
relable one class as another.  Every lookup is fail-closed: an object that is
none of the seven is refused rather than guessed.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, FrozenSet, Mapping, Tuple


class FindingClass(str, Enum):
    """The seven epistemic levels an architecture object may occupy."""

    OBSERVATION = "observation"
    HYPOTHESIS = "hypothesis"
    CANDIDATE = "candidate"
    FINDING = "finding"
    POTENTIAL = "potential"
    CONFIRMED = "confirmed"
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"


# The promotions the architecture permits.  Anything not listed is forbidden:
# an observation cannot leap to a finding, a hypothesis cannot become a
# finding at all, and nothing reaches CONFIRMED except an assessment verdict
# that the confirmation trust policy already authorised.
PERMITTED_PROMOTIONS: FrozenSet[Tuple[str, str]] = frozenset({
    (FindingClass.OBSERVATION.value, FindingClass.HYPOTHESIS.value),
    (FindingClass.OBSERVATION.value, FindingClass.CANDIDATE.value),
    (FindingClass.OBSERVATION.value, FindingClass.NEEDS_MORE_EVIDENCE.value),
    (FindingClass.HYPOTHESIS.value, FindingClass.CANDIDATE.value),
    (FindingClass.HYPOTHESIS.value, FindingClass.NEEDS_MORE_EVIDENCE.value),
    (FindingClass.CANDIDATE.value, FindingClass.FINDING.value),
    (FindingClass.CANDIDATE.value, FindingClass.NEEDS_MORE_EVIDENCE.value),
    (FindingClass.FINDING.value, FindingClass.POTENTIAL.value),
    (FindingClass.FINDING.value, FindingClass.CONFIRMED.value),
    (FindingClass.FINDING.value, FindingClass.NEEDS_MORE_EVIDENCE.value),
    (FindingClass.POTENTIAL.value, FindingClass.NEEDS_MORE_EVIDENCE.value),
    # Only a re-assessment with newly trusted evidence lifts a POTENTIAL; the
    # requirement is checked by confirmable_ceiling, not assumed here.
    (FindingClass.POTENTIAL.value, FindingClass.CONFIRMED.value),
})

# A HYPOTHESIS is deliberately absent from the right-hand side of FINDING: a
# research hypothesis never becomes a finding (research_intelligence_core).
FORBIDDEN_AS_FINDING: FrozenSet[str] = frozenset({
    FindingClass.OBSERVATION.value,
    FindingClass.HYPOTHESIS.value,
})


# The highest epistemic class a normalized record may carry for each source
# type.  The normalizer derives the class from the source object itself; this
# table is what the policy re-checks, so a hand-built record cannot promote
# itself by writing a class into a field.  No source type reaches CONFIRMED
# here: confirmation is an assessment verdict under the confirmation trust
# policy, never a property of a candidate, a hypothesis or an observation.
SOURCE_CLASS_CEILING: Mapping[str, FindingClass] = {
    "CorrelatedFinding": FindingClass.FINDING,
    "VulnerabilityCandidate": FindingClass.CANDIDATE,
    "HighValueCandidate": FindingClass.CANDIDATE,
    "ResearchHypothesis": FindingClass.HYPOTHESIS,
    "EvidenceResult": FindingClass.OBSERVATION,
    "SecurityTestCase": FindingClass.HYPOTHESIS,
    # A trusted semantic artifact is a bound observation with a declared
    # provenance origin: it is evidence about what was seen, never a security
    # claim (see the classification above).
    "TrustedSemanticArtifact": FindingClass.OBSERVATION,
}


# The ladder the permitted promotions describe.  NEEDS_MORE_EVIDENCE is not on
# it: it is an explicit research requirement, not a rung of the ladder, and it
# is never a promotion.
_CLASS_RANK: Mapping[FindingClass, int] = {
    FindingClass.OBSERVATION: 0,
    FindingClass.HYPOTHESIS: 1,
    FindingClass.CANDIDATE: 2,
    FindingClass.FINDING: 3,
    FindingClass.POTENTIAL: 4,
    FindingClass.CONFIRMED: 5,
}


@dataclass(frozen=True)
class FindingClassClassification:
    """What an object was classified as, and the evidence for that placement."""

    object_id: str
    finding_class: FindingClass
    basis: str

    def to_dict(self) -> dict:
        return {"object_id": self.object_id,
                "finding_class": self.finding_class.value, "basis": self.basis}


def _identity_of(obj: Any) -> str:
    for attr in ("candidate_id", "hypothesis_id", "finding_id", "correlation_id",
                 "result_id", "signal_id", "identity", "gap_id", "artifact_id"):
        value = getattr(obj, attr, None)
        if isinstance(value, str) and value:
            return value
    return type(obj).__name__


def _classify_normalized_finding(obj: Any, object_id: str) -> FindingClassClassification:
    """Classify a normalized finding by the class its source was entitled to.

    A normalized record carries the class the normalizer derived from the
    source object.  That claim is re-checked here against the source type's
    ceiling, so a record that declares a class above its source's ceiling is
    refused rather than believed -- a hand-built record cannot promote
    itself by writing a class into a field.  Under-claiming is harmless and is
    allowed: a record may always say less than its source could have said.
    """
    recorded = getattr(obj, "epistemic_class", "")
    if not recorded:
        raise ValueError("a normalized finding without a derived epistemic "
                         "class is unclassifiable")
    try:
        claimed = FindingClass(recorded)
    except ValueError:
        raise ValueError("a normalized finding names no known finding class: "
                         + str(recorded))
    source_type = getattr(obj, "source_type", "")
    ceiling = SOURCE_CLASS_CEILING.get(source_type)
    if ceiling is None:
        raise ValueError("a normalized finding from an unknown source type is "
                         "unclassifiable: " + str(source_type))
    if claimed is FindingClass.NEEDS_MORE_EVIDENCE:
        return FindingClassClassification(
            object_id, claimed,
            "the normalized record states an explicit research requirement")
    if _CLASS_RANK[claimed] > _CLASS_RANK[ceiling]:
        raise ValueError(
            "a normalized finding claims a class above its source ceiling: "
            + claimed.value + " > " + ceiling.value + " for " + source_type)
    basis = getattr(obj, "epistemic_basis", "") or (
        "the normalized record carries the class its source was classified as")
    return FindingClassClassification(object_id, claimed, basis)


def classify_finding_class(obj: Any) -> FindingClassClassification:
    """Classify an architecture object by what it is, never by a label it carries.

    The dispatch reads the object's own status field and type, so an object
    cannot self-declare a class: a candidate carrying a ``verified`` status is a
    CONFIRMED-class claim only if it is genuinely an assessment verdict, and a
    hypothesis stays a hypothesis regardless of the wording of its reason.
    Raises ValueError for anything outside the seven classes (fail-closed).
    """
    # Import lazily: the modules below import this policy's constants only for
    # type references, so a top-level cycle would otherwise form.
    from agent.evidence_correlation import CorrelatedFinding
    from agent.research_intelligence_core import ResearchHypothesis
    from agent.vulnerability_assessment import VulnerabilityAssessmentStatus
    from agent.vulnerability_intelligence import VulnerabilityCandidate

    object_id = _identity_of(obj)

    # An enum member whose value names a class is that class: covers the state
    # machines (campaign, differential verdict, hypothesis) whose members carry
    # these values.  An enum member is never a candidate or a finding.
    if isinstance(obj, Enum):
        try:
            return FindingClassClassification(
                object_id, FindingClass(obj.value),
                "a state machine member naming its own epistemic level")
        except ValueError:
            raise ValueError("enum member names no finding class: " + str(obj.value))

    from agent.attack_surface_intelligence import SemanticEvidenceGap
    from agent.controlled_evidence import EvidenceResult

    # A semantic gap is an explicit research requirement, not a weaker claim.
    if isinstance(obj, SemanticEvidenceGap):
        return FindingClassClassification(
            object_id, FindingClass.NEEDS_MORE_EVIDENCE,
            "a required semantic the evidence class cannot establish; a research "
            "requirement, never an assertion")
    # Retained evidence records what was seen; it carries no verdict of its own.
    if isinstance(obj, EvidenceResult):
        return FindingClassClassification(
            object_id, FindingClass.OBSERVATION,
            "a retained evidence result records what was observed, never a "
            "security claim")

    from models.finding import Finding
    if isinstance(obj, Finding):
        return _classify_normalized_finding(obj, object_id)

    if isinstance(obj, ResearchHypothesis):
        return FindingClassClassification(
            object_id, FindingClass.HYPOTHESIS,
            "a research hypothesis is a research question, never a finding")
    # A trusted semantic artifact is a bound observation with a declared origin
    # (RECORDED_EVIDENCE or TRUSTED_TEST_FIXTURE) and a status that only ever
    # says recorded/invalid.  It carries no verdict of its own, so it is an
    # OBSERVATION.  Recognising it keeps the class deterministic instead of
    # letting a presentation layer hit the fail-closed refusal below and then
    # treat the artifact as unclassifiable.
    from agent.trusted_capability_semantics import TrustedSemanticArtifact
    if isinstance(obj, TrustedSemanticArtifact):
        return FindingClassClassification(
            object_id, FindingClass.OBSERVATION,
            "a trusted semantic artifact is a bound observation with a declared "
            "provenance origin; it is evidence about what was seen, never a "
            "security claim")
    if isinstance(obj, CorrelatedFinding):
        return FindingClassClassification(
            object_id, FindingClass.FINDING,
            "correlated evidence supports a candidate; correlation is not "
            "confirmation and the finding still requires verification")
    if isinstance(obj, VulnerabilityCandidate):
        return FindingClassClassification(
            object_id, FindingClass.CANDIDATE,
            "a vulnerability candidate is pending human verification")

    # The high-value planner emits planning artifacts, never findings: they
    # say where to look and what authorization the step would need, and their
    # own provenance class says whether they were simulated or observed.
    from agent.highvalue_planner import HighValueCandidate
    if isinstance(obj, HighValueCandidate):
        return FindingClassClassification(
            object_id, FindingClass.CANDIDATE,
            "a high-value candidate is a planning artifact pending human "
            "verification, never evidence of a vulnerability")

    # A test case is a specification of a question, not an answer.  Its own
    # declared origin decides the class: a baseline observation stays an
    # observation, a vulnerability hypothesis stays a hypothesis.
    from agent.security_test_case import SecurityTestCase, SecurityTestCaseOrigin
    if isinstance(obj, SecurityTestCase):
        if obj.case_origin is SecurityTestCaseOrigin.BASELINE_OBSERVATION:
            return FindingClassClassification(
                object_id, FindingClass.OBSERVATION,
                "a test case over a baseline observation records what was seen, "
                "never a security claim")
        return FindingClassClassification(
            object_id, FindingClass.HYPOTHESIS,
            "a test case specifies a question to answer, never a finding")

    status = getattr(obj, "status", None)
    status_value = status.value if isinstance(status, Enum) else status

    if status_value in {item.value for item in VulnerabilityAssessmentStatus}:
        if status_value == VulnerabilityAssessmentStatus.CONFIRMED.value:
            return FindingClassClassification(object_id, FindingClass.CONFIRMED,
                                              "an assessment verdict with definitive supporting evidence")
        if status_value == VulnerabilityAssessmentStatus.POTENTIAL.value:
            return FindingClassClassification(object_id, FindingClass.POTENTIAL,
                                              "an assessment verdict supported but not definitive")
        if status_value == VulnerabilityAssessmentStatus.NEEDS_MORE_EVIDENCE.value:
            return FindingClassClassification(
                object_id, FindingClass.NEEDS_MORE_EVIDENCE,
                "the assessment failed closed for more evidence rather than guessing")
        # INCONCLUSIVE and REJECTED are not security claims at all; they are
        # the absence of one, reported honestly as needs-more-evidence-class.
        return FindingClassClassification(
            object_id, FindingClass.NEEDS_MORE_EVIDENCE,
            "the assessment produced no supporting security claim")

    # A retained evidence result or a structural surface observation: an
    # observation carries evidence about what was seen and no verdict.
    evidence_class = getattr(obj, "evidence_class", None)
    semantic_status = getattr(obj, "semantic_status", None)
    if evidence_class is not None or semantic_status is not None:
        return FindingClassClassification(
            object_id, FindingClass.OBSERVATION,
            "retained evidence or a structural observation records what was seen, "
            "never a security claim")

    raise ValueError("object is none of the seven finding classes: "
                     + type(obj).__name__)


def promotion_allowed(source: FindingClass, target: FindingClass) -> bool:
    """Whether the architecture permits promoting ``source`` to ``target``."""
    if source is target:
        return True
    return (source.value, target.value) in PERMITTED_PROMOTIONS


def assert_promotion(source: FindingClass, target: FindingClass) -> None:
    """Refuse a forbidden promotion with the classes named."""
    if not promotion_allowed(source, target):
        raise ValueError(
            "finding-class promotion is forbidden: "
            + source.value + " -> " + target.value)


def confirmable_ceiling(category_value: str, trust_policy: Any,
                        operation_category_value: str = "") -> FindingClass:
    """The highest class a category may reach under a confirmation trust policy.

    Composes the existing ``ConfirmationTrustPolicy`` rather than duplicating
    its configuration: CONFIRMED needs a confirmable category *and* a trusted
    operation category; anything else ceilings at POTENTIAL because no bounded
    operation can verify the claim.  An empty/unknown operation or category
    fails closed to POTENTIAL, never to CONFIRMED.
    """
    if not trust_policy.is_confirmable(category_value):
        return FindingClass.POTENTIAL
    if not operation_category_value:
        return FindingClass.POTENTIAL
    if not trust_policy.is_trusted_confirmation_operation(
            category_value, operation_category_value):
        return FindingClass.POTENTIAL
    return FindingClass.CONFIRMED
