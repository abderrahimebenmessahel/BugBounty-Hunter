"""Unified, deterministic comparison fabric for campaign evidence.

Two layers live here.

**The comparator layer** answers one question: do two observations share a
valid comparison context and differ in normalized application content?  Raw
body length, raw digest, CSP nonce, redirect destination and transport status
changes are not, by themselves, a semantic delta.  The registry is the single
place a capability is mapped to a comparator.  It reuses the normalized-body
facts already persisted by ``agent.response_observation`` and never reads a
raw body or a credential.

**The comparator packs** (W3) turn that answer into a defensible one: a
declared expectation, a same-principal negative control, re-validated public
semantic classifications, an impact/ownership statement and a second-context
requirement.  A pack is the only path that can emit Model 2's
``bbh-comparison-ref-v1``.  No candidate is produced by a 200 status, a digest
difference or a nonce; under an ``owner_scoped`` expectation, identical
normalized content can be the defect -- but only because the expectation, the
classification and the control say so, each named on the result.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

__all__ = [
    "SAME", "DELTA", "INCONCLUSIVE", "INVALID",
    "ComparisonContext", "ComparisonResult",
    "ComparatorDefinition", "COMPARATORS", "comparator_for",
    "compare_observations", "comparison_eligibility",
    # Deterministic comparator packs (W3 extension).
    "ComparisonExpectation", "PackClassification", "ComparatorPack",
    "COMPARATOR_PACKS", "pack_for", "ComparisonPackResult",
    "evaluate_comparison_pack", "compare_negative_control",
    "application_provenance_valid",
    "INCOMPLETE_COMPARATOR_CONTRACTS", "INCOMPLETE_CAPABILITY_CONTRACTS",
]

SAME = "SAME"
DELTA = "DELTA"
INCONCLUSIVE = "INCONCLUSIVE"
INVALID = "INVALID"

_MEANINGFUL_FIELDS = ("status_code", "content_type",
                      "normalized_body_digest", "structural_markers")


@dataclasses.dataclass(frozen=True)
class ComparisonContext:
    capability_id: str
    target_url: str
    baseline_authorization_id: str = ""
    variant_authorization_id: str = ""
    baseline_credential_reference: str = ""
    variant_credential_reference: str = ""
    baseline_provenance: Mapping[str, Any] = dataclasses.field(
        default_factory=dict)
    variant_provenance: Mapping[str, Any] = dataclasses.field(
        default_factory=dict)


@dataclasses.dataclass(frozen=True)
class ComparisonResult:
    verdict: str
    comparator: str
    reason: str
    fields: Tuple[str, ...] = ()
    field_deltas: Tuple[Mapping[str, Any], ...] = ()
    normalization: str = "csp_nonce_v1"
    eligible_for_reproduction: bool = False
    eligibility_reason: str = ""

    @property
    def meaningful(self) -> bool:
        return self.verdict == DELTA and bool(self.fields)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "type": self.comparator if self.verdict == DELTA else "",
            "comparator": self.comparator,
            "reason": self.reason,
            "fields": list(self.fields),
            "field_deltas": [dict(item) for item in self.field_deltas],
            "normalization": self.normalization,
            "meaningful": self.meaningful,
            "eligible_for_reproduction": self.eligible_for_reproduction,
            "eligibility_reason": self.eligibility_reason,
            "meaning": ("reproduce the normalized application-content "
                        "difference under a fresh independent context; this "
                        "is an observation comparator, not a vulnerability "
                        "verdict"),
        }


@dataclasses.dataclass(frozen=True)
class ComparatorDefinition:
    comparator_id: str
    capabilities: Tuple[str, ...]
    requires_two_principals: bool = False
    description: str = ""

    def applies(self, capability_id: str) -> bool:
        return capability_id in self.capabilities


#: The registered comparator vocabulary.  Add a capability here only when
#: its own operation contract produces the two observations the comparator
#: needs.
COMPARATORS: Tuple[ComparatorDefinition, ...] = (
    ComparatorDefinition(
        "principal_differential_v1",
        ("controlled_principal_differential_observation",
         "controlled_principal_object_observation"),
        requires_two_principals=True,
        description="the same evidence-named resource requested under two "
                    "distinct effective principals"),
    ComparatorDefinition(
        "parameter_variant_v1",
        ("controlled_duplicate_parameter_observation",
         "controlled_evidence_parameter_observation",
         "controlled_duplicate_binding_differential"),
        description="the same endpoint and query key under two distinct "
                    "evidence-named input variants"),
)


def comparator_for(capability_id: str) -> Optional[ComparatorDefinition]:
    for definition in COMPARATORS:
        if definition.applies(str(capability_id)):
            return definition
    return None


def _text(value: Any) -> str:
    return str(value or "").strip()


def _digest(observation: Mapping[str, Any]) -> str:
    return _text(observation.get("normalized_body_digest"))


def _provenance_ok(observation: Mapping[str, Any]) -> bool:
    provenance = observation.get("application_provenance")
    return (isinstance(provenance, Mapping)
            and bool(_text(provenance.get("source_evidence"))))


def _invalid(reason: str, comparator: str = "") -> ComparisonResult:
    return ComparisonResult(INVALID, comparator, reason)


def compare_observations(
        baseline: Mapping[str, Any], variant: Mapping[str, Any],
        *, context: Optional[ComparisonContext] = None,
        enforce_principal_separation: bool = True,
) -> ComparisonResult:
    """Compare two authorized observations under the registered comparator.

    ``enforce_principal_separation`` is the only extension the deterministic
    comparator packs need: a *negative control* compares two requests from the
    SAME principal, so it must not be refused by the two-principal rule.  Every
    other caller keeps the default and therefore the original gate.
    """
    if not baseline or not variant:
        return _invalid("one of the two observations is absent")
    capability = _text(baseline.get("capability_id"))
    if capability != _text(variant.get("capability_id")):
        return _invalid("the observations do not share one capability")
    definition = comparator_for(capability)
    if definition is None:
        return _invalid("no comparator is registered for capability %s"
                        % capability)
    target = _text(baseline.get("target_url"))
    if not target or target != _text(variant.get("target_url")):
        return _invalid("the observations do not share one canonical target")
    for observation in (baseline, variant):
        if not _provenance_ok(observation):
            return _invalid(
                "an observation lacks the application provenance of its "
                "request; a placeholder probe cannot be compared",
                definition.comparator_id)
    left_status = baseline.get("response_status", baseline.get("status_code"))
    right_status = variant.get("response_status",
                               variant.get("status_code"))
    try:
        left_code = int(left_status or 0)
        right_code = int(right_status or 0)
    except (TypeError, ValueError):
        return _invalid("the response status is not an integer",
                        definition.comparator_id)
    if left_code < 100 or right_code < 100:
        return _invalid("one of the observations has no comparable response",
                        definition.comparator_id)
    if left_code in (401, 403) or right_code in (401, 403):
        return ComparisonResult(
            INCONCLUSIVE, definition.comparator_id,
            "a denied response establishes denial, not object scoping or a "
            "semantic difference")
    if any(code >= 400 for code in (left_code, right_code)):
        return ComparisonResult(
            INCONCLUSIVE, definition.comparator_id,
            "an HTTP error response is not comparable application behaviour")
    left_digest = _digest(baseline)
    right_digest = _digest(variant)
    if not left_digest or not right_digest:
        return ComparisonResult(
            INCONCLUSIVE, definition.comparator_id,
            "normalized body evidence is missing; raw digests and lengths are "
            "not a substitute for normalization")
    if definition.requires_two_principals and enforce_principal_separation:
        left_auth = _text(baseline.get("authorization_id"))
        right_auth = _text(variant.get("authorization_id"))
        left_ref = _text(baseline.get("credential_reference"))
        right_ref = _text(variant.get("credential_reference"))
        if not left_ref or not right_ref or left_ref == right_ref:
            return _invalid(
                "two distinct effective principals are required for this "
                "comparator", definition.comparator_id)
        if not left_auth or not right_auth or left_auth == right_auth:
            return _invalid(
                "the two principals are not backed by distinct "
                "authorizations", definition.comparator_id)
    left_markers = tuple(sorted(set(baseline.get("structural_markers") or ())))
    right_markers = tuple(sorted(set(
        variant.get("structural_markers") or ())))
    if left_digest == right_digest and left_markers == right_markers:
        return ComparisonResult(
            SAME, definition.comparator_id,
            "the normalized body content and structural markers are "
            "indistinguishable; raw length, raw digest, nonce and redirect "
            "differences are not a semantic delta")
    fields: List[str] = []
    deltas: List[Dict[str, Any]] = []
    if left_digest != right_digest:
        fields.append("normalized_body_digest")
        deltas.append({"field": "normalized_body_digest",
                       "baseline": left_digest, "variant": right_digest})
    if _text(baseline.get("content_type")) != _text(
            variant.get("content_type")):
        fields.append("content_type")
        deltas.append({"field": "content_type",
                       "baseline": _text(baseline.get("content_type")),
                       "variant": _text(variant.get("content_type"))})
    if left_markers != right_markers:
        fields.append("structural_markers")
        deltas.append({"field": "structural_markers",
                       "baseline": list(left_markers),
                       "variant": list(right_markers)})
    if not fields:
        return ComparisonResult(
            SAME, definition.comparator_id,
            "no normalized application-content field differs")
    return ComparisonResult(
        DELTA, definition.comparator_id,
        "normalized application content differs between the two authorized "
        "observations",
        tuple(fields), tuple(deltas),
        eligible_for_reproduction=True,
        eligibility_reason=("a fresh independent context can re-run the "
                            "same comparator against the candidate's recipe"))


def comparison_eligibility(result: ComparisonResult,
                           capability_id: str) -> Dict[str, Any]:
    """Expose the eligibility decision in the candidate's own vocabulary."""
    if result.meaningful and result.eligible_for_reproduction:
        return {"eligible": True,
                "status": "awaiting_second_context",
                "reason": result.eligibility_reason}
    if result.verdict == SAME:
        return {"eligible": False, "status": "non_security_observation",
                "reason": result.reason}
    return {"eligible": False, "status": "verification_blocked",
            "reason": result.reason}


# ---------------------------------------------------------------------------
# Deterministic comparator packs (W3)
# ---------------------------------------------------------------------------
#
# A comparator alone answers "do the two normalized observations differ?"  That
# is not a security question.  A *pack* adds the four things a defensible
# comparison needs:
#
# 1. a DECLARED EXPECTATION -- what the hypothesis says must be true (the
#    variant must be denied, must receive its own owner-scoped content, or must
#    receive identical content as a public resource);
# 2. a NEGATIVE CONTROL -- two requests from the SAME principal; if the control
#    is not normalized-identical, the target is not stable enough to attribute
#    any treatment difference to the compared dimension;
# 3. OWNERSHIP/IMPACT SEMANTICS -- the public classification of each response,
#    re-validated against the observation's own status/length/markers, so a
#    hand-written "owner_specific" label cannot promote anything;
# 4. a SECOND-CONTEXT REQUIREMENT -- what a reproduction must supply before the
#    difference may be called independently observed.
#
# THE DECISIVE DISTINCTION.  Normalized-identical content is NOT a candidate by
# a content-difference rule, and a digest difference is not one either.  Under
# an ``owner_scoped`` expectation, identical content becomes a candidate only
# because the *variant* received a populated owner-specific resource it must
# not have received, the baseline classification says that resource is
# owner-specific, and the negative control held.  Every one of those facts is
# named on the result.


class ComparisonExpectation(str, enum.Enum):
    """What the hypothesis declares must be true of the variant."""

    OWNER_SCOPED = "owner_scoped"
    IDENTICAL_EXPECTED = "identical_expected"
    VARIANT_DENIED = "variant_denied"


class PackClassification(str, enum.Enum):
    """What the pack proved, in its own vocabulary."""

    EXPECTED = "expected_behaviour"
    NO_SECURITY_DIFFERENCE = "no_security_difference"
    CANDIDATE = "candidate_difference"
    INCONCLUSIVE = "inconclusive"
    INVALID = "invalid"


@dataclasses.dataclass(frozen=True)
class ComparatorPack:
    """One comparator plus the evidence contract its verdict depends on."""

    comparator_id: str
    capabilities: Tuple[str, ...]
    impact: str
    description: str
    evidence_contract_complete: bool = True
    missing_evidence: Tuple[str, ...] = ()
    requires_negative_control: bool = True
    second_context: str = (
        "a fresh independent authorization context with its own approval and "
        "authorization references; the original authorizations are never "
        "reused")

    def applies(self, capability_id: str) -> bool:
        return str(capability_id) in self.capabilities


#: The packs whose evidence contracts are complete enough to grade a
#: comparison.  Adding an entry here is a claim that the pack can produce and
#: validate every fact its classification reads.
COMPARATOR_PACKS: Tuple[ComparatorPack, ...] = (
    ComparatorPack(
        "principal_differential_v1",
        ("controlled_principal_differential_observation",
         "controlled_principal_object_observation"),
        impact="authorization_context",
        description="the same evidence-named resource observed under two "
                    "distinct effective principals"),
    ComparatorPack(
        "parameter_variant_v1",
        ("controlled_duplicate_parameter_observation",
         "controlled_evidence_parameter_observation",
         "controlled_duplicate_binding_differential"),
        impact="input_binding",
        description="the same endpoint and query key observed under two "
                    "distinct evidence-named input variants"),
)

#: Comparators the directive names but whose evidence contracts are NOT
#: complete.  They are deliberately NOT registered: a capability listed here
#: is refused with the missing evidence it would need, rather than compared on
#: incomplete facts.
INCOMPLETE_COMPARATOR_CONTRACTS: Mapping[str, Tuple[str, ...]] = {
    "reflection_context_v1": (
        "a normalized reflection-context profile (the syntactic context of "
        "the reflected input, not merely its presence)",
        "a negative control that reflects a value the server never echoed",
        "an ownership/impact declaration for the reflected context",
    ),
    "redirect_target_v1": (
        "a credential-free redirect destination per observation",
        "a normalization rule for state/enrolment destinations",
        "a negative control that does not redirect",
    ),
}

#: Capability -> the comparator id whose evidence contract is incomplete.
#: Asking by capability must name the missing evidence, not merely "no pack".
INCOMPLETE_CAPABILITY_CONTRACTS: Mapping[str, str] = {
    "controlled_reflection_context_observation": "reflection_context_v1",
}


def pack_for(capability_id: str) -> Optional[ComparatorPack]:
    for pack in COMPARATOR_PACKS:
        if pack.applies(str(capability_id)):
            return pack
    return None


def application_provenance_valid(observation: Mapping[str, Any]) -> bool:
    """Whether the observation's request provenance is application evidence.

    A model-derived, inferred, simulated or placeholder provenance is not: a
    comparison between two guesses is not an observation.  A
    ``provenance_class``, when present, may not be architecture-only or
    unknown.
    """
    provenance = observation.get("application_provenance")
    if not isinstance(provenance, Mapping):
        return False
    if not _text(provenance.get("source_evidence")):
        return False
    method = _text(provenance.get("extraction_method")).lower()
    if method in ("", "model", "inference", "inferred", "guess", "simulation",
                  "simulated", "synthetic", "placeholder"):
        return False
    if _text(provenance.get("origin")).lower() == "model":
        return False
    if _text(provenance.get("model_provenance")):
        return False
    provenance_class = _text(provenance.get("provenance_class")).lower()
    if provenance_class in ("architecture_only", "unknown"):
        return False
    return True


def _evidence_id(observation: Mapping[str, Any]) -> str:
    for name in ("evidence_id", "observation_id"):
        value = _text(observation.get(name))
        if value:
            return value
    return _text((observation.get("application_provenance") or {}).get(
        "source_evidence"))


def _status_of(observation: Mapping[str, Any]) -> int:
    raw = observation.get("response_status", observation.get("status_code"))
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


def _public_classification(
        observation: Mapping[str, Any]) -> Tuple[Optional[Any], str]:
    """Re-validate the observation's own public semantic classification."""
    from agent.semantic_contracts import PublicSemanticClassification
    raw = observation.get("semantic_classification")
    if not isinstance(raw, Mapping):
        return None, ("the observation carries no bbh-public-semantic-"
                      "classification-v1 record")
    try:
        classification = PublicSemanticClassification.from_dict(raw)
    except Exception as error:  # noqa: BLE001 - any invalid record refuses
        return None, ("the public semantic classification is invalid: %s"
                      % error)
    status = _status_of(observation)
    try:
        length = int(observation.get("body_length", 0) or 0)
    except (TypeError, ValueError):
        return None, "the observation body length is not an integer"
    markers = tuple(sorted({str(marker).lower()
                            for marker in observation.get(
                                "structural_markers") or ()}))
    if classification.status_code != status or \
            classification.body_length != length or \
            classification.structural_markers != markers:
        return None, ("the public semantic classification does not describe "
                      "this observation's own status, length and markers")
    # A resource claim cannot make a bounded generic envelope into populated
    # owner-specific content.  When the response's own structure contradicts
    # the claim, re-classify WITHOUT the resource: the downgrade can only
    # weaken a claim, never strengthen one, so a caller cannot smuggle
    # owner-specific status onto a "no results" page.
    from agent.semantic_contracts import (
        PublicContentClass, _GENERIC_NEGATIVE_MARKERS,
        classify_public_response)
    if classification.classification is \
            PublicContentClass.POPULATED_OWNER_SPECIFIC and \
            status < 400 and 0 < length <= 512 and \
            set(markers) & set(_GENERIC_NEGATIVE_MARKERS):
        classification = classify_public_response(
            status_code=status, body_length=length,
            structural_markers=markers)
    return classification, ""


@dataclasses.dataclass(frozen=True)
class ComparisonPackResult:
    """The pack's verdict, with every fact it read and the reference it emits."""

    classification: str
    expectation: str
    comparator: str
    impact: str
    treatment: ComparisonResult
    control: ComparisonResult
    ownership: Tuple[str, ...]
    eligible_for_reproduction: bool
    second_context_requirement: str
    reason: str
    reference: Optional[Any] = None
    schema_version: str = "bbh-comparator-pack-result-v1"

    @property
    def is_candidate(self) -> bool:
        return self.classification == PackClassification.CANDIDATE.value

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "classification": self.classification,
            "expectation": self.expectation,
            "comparator": self.comparator,
            "impact": self.impact,
            "treatment": self.treatment.to_dict(),
            "control": self.control.to_dict(),
            "ownership": list(self.ownership),
            "eligible_for_reproduction": self.eligible_for_reproduction,
            "second_context_requirement": self.second_context_requirement,
            "reason": self.reason,
            "reference": (self.reference.to_dict()
                          if self.reference is not None else None),
            "is_candidate": self.is_candidate,
        }


def _pack_result(
        *, classification: PackClassification, expectation: str,
        comparator: str, impact: str,
        treatment: Optional[ComparisonResult] = None,
        control: Optional[ComparisonResult] = None,
        ownership: Sequence[str] = (), reason: str,
        reference: Optional[Any] = None,
        second_context: str = "") -> ComparisonPackResult:
    eligible = classification is PackClassification.CANDIDATE and \
        control is not None and control.verdict == SAME and \
        bool(second_context)
    return ComparisonPackResult(
        classification=classification.value,
        expectation=str(expectation),
        comparator=str(comparator),
        impact=str(impact),
        treatment=treatment or ComparisonResult(
            INVALID, comparator, reason),
        control=control or ComparisonResult(INVALID, comparator, reason),
        ownership=tuple(ownership),
        eligible_for_reproduction=eligible,
        second_context_requirement=(second_context if eligible else ""),
        reason=reason,
        reference=reference,
    )


def compare_negative_control(
        left: Mapping[str, Any],
        right: Mapping[str, Any]) -> ComparisonResult:
    """Compare two observations of ONE principal; the control must be SAME.

    A control that differs by itself means the target's responses are not
    stable enough to attribute any treatment difference to the compared
    dimension.  Both control observations must name the same credential
    reference and two distinct authorization ids.
    """
    if not left or not right:
        return _invalid("one of the two control observations is absent")
    capability = _text(left.get("capability_id"))
    definition = comparator_for(capability)
    if definition is None:
        return _invalid("no comparator is registered for capability %s"
                        % capability)
    left_ref = _text(left.get("credential_reference"))
    right_ref = _text(right.get("credential_reference"))
    if not left_ref or left_ref != right_ref:
        return _invalid(
            "a negative control repeats one principal: both control "
            "observations must name the same credential reference",
            definition.comparator_id)
    left_auth = _text(left.get("authorization_id"))
    right_auth = _text(right.get("authorization_id"))
    if not left_auth or not right_auth or left_auth == right_auth:
        return _invalid(
            "a negative control needs two separate authorizations of the "
            "same principal", definition.comparator_id)
    return compare_observations(
        left, right, enforce_principal_separation=False)


def _reference(
        *, baseline: Mapping[str, Any], variant: Mapping[str, Any],
        comparator: str, outcome: str, fields: Sequence[str],
        confounds: Sequence[str]) -> Any:
    """Emit Model 2's ``bbh-comparison-ref-v1`` object."""
    from agent.semantic_contracts import (
        ComparisonOutcome, ComparisonReference)
    left = _evidence_id(baseline)
    right = _evidence_id(variant)
    material = {
        "comparator": comparator,
        "left": left,
        "right": right,
        "outcome": outcome,
        "fields": list(fields),
        "confounds": list(confounds),
    }
    comparison_id = "cmp-" + hashlib.sha256(
        json.dumps(material, sort_keys=True,
                   separators=(",", ":")).encode("utf-8")).hexdigest()[:16]
    mapping = {
        SAME: ComparisonOutcome.SAME,
        DELTA: ComparisonOutcome.DIFFERENT,
        INCONCLUSIVE: ComparisonOutcome.INCONCLUSIVE,
    }
    return ComparisonReference(
        comparison_id=comparison_id,
        left_evidence_id=left,
        right_evidence_id=right,
        comparator=comparator,
        fields=tuple(fields),
        outcome=mapping.get(outcome, ComparisonOutcome.INCONCLUSIVE),
        confounds=tuple(confounds))


def _confounds_of(*observations: Mapping[str, Any]) -> Tuple[str, ...]:
    found: List[str] = []
    for observation in observations:
        for item in observation.get("confounds") or ():
            token = str(item).strip()
            if token and token not in found:
                found.append(token)
    return tuple(found)


def _context_consistent(context: Any, baseline: Mapping[str, Any],
                        variant: Mapping[str, Any],
                        capability: str, target: str) -> str:
    """The typed context must name the same comparison, not a different one."""
    if context is None:
        return ""
    if str(getattr(context, "capability_id", "")) != capability:
        return "the comparison context names a different capability"
    if str(getattr(context, "target_url", "")) != target:
        return "the comparison context names a different canonical target"
    baseline_ref = _text(getattr(context, "baseline_credential_reference", ""))
    variant_ref = _text(getattr(context, "variant_credential_reference", ""))
    if baseline_ref and baseline_ref != _text(
            baseline.get("credential_reference")):
        return ("the comparison context names a different baseline principal "
                "than the observation")
    if variant_ref and variant_ref != _text(
            variant.get("credential_reference")):
        return ("the comparison context names a different variant principal "
                "than the observation")
    baseline_auth = _text(getattr(context, "baseline_authorization_id", ""))
    variant_auth = _text(getattr(context, "variant_authorization_id", ""))
    if baseline_auth and baseline_auth != _text(
            baseline.get("authorization_id")):
        return ("the comparison context names a different baseline "
                "authorization than the observation")
    if variant_auth and variant_auth != _text(
            variant.get("authorization_id")):
        return ("the comparison context names a different variant "
                "authorization than the observation")
    return ""


def evaluate_comparison_pack(
        *, baseline: Mapping[str, Any], variant: Mapping[str, Any],
        control_baseline: Mapping[str, Any],
        control_variant: Mapping[str, Any],
        expectation: str,
        context: Optional[ComparisonContext] = None) -> ComparisonPackResult:
    """Grade one comparison against a declared expectation and a control."""
    if not baseline or not variant:
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=str(expectation), comparator="", impact="",
            reason="one of the two treatment observations is absent")
    capability = _text(baseline.get("capability_id"))
    if capability != _text(variant.get("capability_id")):
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=str(expectation), comparator="", impact="",
            reason="the observations do not share one capability")
    target = _text(baseline.get("target_url"))
    if not target or target != _text(variant.get("target_url")):
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=str(expectation), comparator="", impact="",
            reason="the observations do not share one canonical target")
    try:
        declared = ComparisonExpectation(expectation)
    except ValueError:
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=str(expectation), comparator="", impact="",
            reason="a comparison must declare what must be true of the "
                   "variant; no digest difference is meaningful without it")
    pack = pack_for(capability)
    if pack is None:
        missing = INCOMPLETE_COMPARATOR_CONTRACTS.get(capability)
        if missing is None:
            comparator_id = INCOMPLETE_CAPABILITY_CONTRACTS.get(capability, "")
            missing = INCOMPLETE_COMPARATOR_CONTRACTS.get(comparator_id)
        if missing:
            reason = ("the comparator for %s is not registered because its "
                      "evidence contract is incomplete: %s"
                      % (capability, "; ".join(missing)))
        else:
            reason = ("no deterministic comparator pack is registered for "
                      "capability %s" % capability)
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=declared.value, comparator="", impact="",
            reason=reason)
    if not pack.evidence_contract_complete:
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact,
            reason=("the comparator's evidence contract is incomplete: %s"
                    % "; ".join(pack.missing_evidence)))
    context_error = _context_consistent(
        context, baseline, variant, capability, target)
    if context_error:
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact, reason=context_error)
    for label, observation in (("baseline", baseline), ("variant", variant),
                               ("control baseline", control_baseline),
                               ("control variant", control_variant)):
        if not application_provenance_valid(observation):
            return _pack_result(
                classification=PackClassification.INVALID,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact,
                reason=("the %s observation lacks valid application "
                        "provenance; an inferred or placeholder probe cannot "
                        "be compared" % label))
    left_evidence = _evidence_id(baseline)
    right_evidence = _evidence_id(variant)
    if not left_evidence or not right_evidence or \
            left_evidence == right_evidence:
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact,
            reason=("the comparison requires two distinct evidence "
                    "references; one observation cannot be compared with "
                    "itself"))
    left_class, left_error = _public_classification(baseline)
    right_class, right_error = _public_classification(variant)
    for error in (left_error, right_error):
        if error:
            return _pack_result(
                classification=PackClassification.INVALID,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, reason=error)
    ownership = (left_class.classification.value,
                 right_class.classification.value)
    classifier = _load_public_enum()
    if declared is ComparisonExpectation.OWNER_SCOPED:
        if left_class.classification is not classifier.POPULATED_OWNER_SPECIFIC:
            return _pack_result(
                classification=PackClassification.INVALID,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, ownership=ownership,
                reason=("the owner-scoped expectation is not grounded: the "
                        "baseline observation is not a populated "
                        "owner-specific resource"))
    control = compare_negative_control(control_baseline, control_variant)
    if control.verdict == INVALID:
        return _pack_result(
            classification=PackClassification.INVALID,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact, control=control, ownership=ownership,
            reason="the negative control is invalid: " + control.reason)
    if control.verdict != SAME:
        return _pack_result(
            classification=PackClassification.INCONCLUSIVE,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact, control=control, ownership=ownership,
            reason=("the negative control itself differs (%s); the target is "
                    "not stable enough to attribute the treatment difference "
                    "to the compared dimension" % control.verdict))
    confounds = _confounds_of(baseline, variant)
    treatment = compare_observations(baseline, variant, context=context)
    status = _status_of(variant)
    denied = status in (401, 403) or right_class.classification is \
        classifier.ACCESS_DENIED
    if declared is ComparisonExpectation.VARIANT_DENIED:
        baseline_status = _status_of(baseline)
        if baseline_status in (401, 403) or left_class.classification is \
                classifier.ACCESS_DENIED:
            return _pack_result(
                classification=PackClassification.INVALID,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, treatment=treatment, control=control,
                ownership=ownership,
                reason=("the baseline observation is itself denied; there is "
                        "no permitted side for the variant to differ from"))
        if denied:
            return _pack_result(
                classification=PackClassification.EXPECTED,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, treatment=treatment, control=control,
                ownership=ownership,
                reason=("the variant was denied; the authorization control "
                        "behaved as the hypothesis declared"))
        if 200 <= status < 300 and right_class.classification is \
                classifier.POPULATED_OWNER_SPECIFIC:
            fields = ("access_decision",)
            reference = _reference(
                baseline=baseline, variant=variant,
                comparator=pack.comparator_id, outcome=DELTA, fields=fields,
                confounds=confounds)
            return _pack_result(
                classification=PackClassification.CANDIDATE,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, treatment=treatment, control=control,
                ownership=ownership, reference=reference,
                second_context=pack.second_context,
                reason=("the variant received a populated owner-specific "
                        "resource the hypothesis declared it must be denied"))
        return _pack_result(
            classification=PackClassification.INCONCLUSIVE,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact, treatment=treatment, control=control,
            ownership=ownership,
            reason=("the variant's response is not a denial and not populated "
                    "owner-specific content; a 2xx is not proof of "
                    "authorization"))
    if declared is ComparisonExpectation.OWNER_SCOPED:
        if denied:
            return _pack_result(
                classification=PackClassification.EXPECTED,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, treatment=treatment, control=control,
                ownership=ownership,
                reason=("the variant was denied; the owner-scoped resource "
                        "was not readable by the other principal"))
        if right_class.classification is not classifier.POPULATED_OWNER_SPECIFIC:
            return _pack_result(
                classification=PackClassification.INCONCLUSIVE,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, treatment=treatment, control=control,
                ownership=ownership,
                reason=("the variant's response is not populated "
                        "owner-specific content; the question is unanswered"))
        if treatment.verdict == INVALID or treatment.verdict == INCONCLUSIVE:
            return _pack_result(
                classification=PackClassification.INCONCLUSIVE,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, treatment=treatment, control=control,
                ownership=ownership,
                reason="the treatment comparison is not decidable: " +
                       treatment.reason)
        if treatment.verdict == SAME:
            fields = ("ownership_specificity",)
            reference = _reference(
                baseline=baseline, variant=variant,
                comparator=pack.comparator_id, outcome=DELTA, fields=fields,
                confounds=confounds)
            return _pack_result(
                classification=PackClassification.CANDIDATE,
                expectation=declared.value, comparator=pack.comparator_id,
                impact=pack.impact, treatment=treatment, control=control,
                ownership=ownership, reference=reference,
                second_context=pack.second_context,
                reason=("the variant received content indistinguishable from "
                        "the baseline's populated owner-specific resource; "
                        "the declared owner scope did not hold, and the "
                        "negative control was stable"))
        return _pack_result(
            classification=PackClassification.INCONCLUSIVE,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact, treatment=treatment, control=control,
            ownership=ownership,
            reason=("both principals received different owner-specific "
                    "content; the comparison cannot establish whose data was "
                    "returned"))
    # IDENTICAL_EXPECTED
    if treatment.verdict == INVALID or treatment.verdict == INCONCLUSIVE:
        return _pack_result(
            classification=PackClassification.INCONCLUSIVE,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact, treatment=treatment, control=control,
            ownership=ownership,
            reason="the treatment comparison is not decidable: " +
                   treatment.reason)
    if treatment.verdict == SAME:
        return _pack_result(
            classification=PackClassification.NO_SECURITY_DIFFERENCE,
            expectation=declared.value, comparator=pack.comparator_id,
            impact=pack.impact, treatment=treatment, control=control,
            ownership=ownership,
            reason=("the normalized content and structural markers are "
                    "identical, exactly as the hypothesis declared; a raw "
                    "length, raw digest or nonce difference is not a "
                    "semantic delta"))
    fields = tuple(treatment.fields)
    reference = _reference(
        baseline=baseline, variant=variant, comparator=pack.comparator_id,
        outcome=DELTA, fields=fields, confounds=confounds)
    return _pack_result(
        classification=PackClassification.CANDIDATE,
        expectation=declared.value, comparator=pack.comparator_id,
        impact=pack.impact, treatment=treatment, control=control,
        ownership=ownership, reference=reference,
        second_context=pack.second_context,
        reason=("the normalized content differs on the named semantic fields "
                "%s although the hypothesis declared the observations must be "
                "identical" % ", ".join(fields)))


def _load_public_enum() -> Any:
    from agent.semantic_contracts import PublicContentClass
    return PublicContentClass
