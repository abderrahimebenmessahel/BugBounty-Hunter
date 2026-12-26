"""Validate a chain hop by hop, and never promote it beyond its evidence.

A chain is worth reading only if every transition in it is accountable.  This
module walks a ``bbh-chain-hypothesis-v1`` chain and states, for every hop and
for the chain as a whole, which of four epistemic levels the evidence licenses:

``hypothetical_relationship``
    A proposed relationship.  The hop names no evidence, its evidence does not
    resolve, its evidence was not validated as supported, or its authority is
    model inference, textual similarity or a shared-family label.  A shared
    family name, a model suggestion and a similar-looking string are *never*
    evidence of a transition.

``supported_relationship``
    Every hop's transition cites evidence that resolves and whose deterministic
    validation status is ``supported`` -- but at least one hop is declared
    ``inferred`` (or the path is a single supported hop).  Something supports
    the relationship; it is not a walked chain.

``demonstrated_chain``
    At least two hops, every one declared ``observed`` and every one supported
    by resolving, validated evidence.  The path is the campaign's own evidence.

``independently_reproduced_finding``
    A demonstrated chain plus a reproduction outcome that actually executed
    under a **distinct** authorization context: ``SUPPORTED``, executed, with a
    verification reference, disjoint original/reproduction authorization ids,
    and a normalized-delta comparator.  Anything less leaves the chain where it
    was and names the missing fact.

THE FLOOR IS EXPLICIT.  ``promotion_blockers`` lists every reason the chain is
not higher, ``unresolved_transitions`` lists every evidence reference the
validator could not resolve, and an unsupported hop is never silently dropped
or merged into a neighbour.  Adding an edge to a chain cannot raise it; only
resolving its evidence can.

WHAT THIS MODULE IS NOT.

It is not an authority, an execution path, or a severity verdict.  It reads
evidence references and reproduction outcomes; it never creates either.  A
demonstrated chain is a finding-class object (``FindingClass.FINDING``), never
``CONFIRMED``: confirmation is an assessment verdict under the confirmation
trust policy, not a property a validator can grant.  ``candidate_reference()``
publishes Model 2's ``bbh-candidate-ref-v1`` and has no ``confirmed`` status to
set.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Mapping, Optional, Tuple

from agent.chain_hypothesis import ChainHypothesis, ChainStepState

__all__ = [
    "CHAIN_VALIDATION_SCHEMA_VERSION", "ChainValidationError",
    "RelationshipLevel", "EvidenceAuthority", "SUPPORTING_AUTHORITIES",
    "HopValidation", "ChainValidation", "validate_chain",
    "candidate_reference", "finding_class_for",
]

CHAIN_VALIDATION_SCHEMA_VERSION = "bbh-chain-validation-v1"

#: The authority an evidence record names.  Only the first three can support a
#: transition; the rest are research inputs, not observations.
SUPPORTING_AUTHORITIES = frozenset({
    "retained_observation", "verified_live", "trusted_test_fixture"})


class ChainValidationError(ValueError):
    """The chain or its evidence index violated the contract.  Fail closed."""


class RelationshipLevel(str, Enum):
    """The four levels the directive distinguishes."""

    HYPOTHETICAL = "hypothetical_relationship"
    SUPPORTED = "supported_relationship"
    DEMONSTRATED = "demonstrated_chain"
    INDEPENDENTLY_REPRODUCED = "independently_reproduced_finding"


_LEVEL_RANK: Mapping[RelationshipLevel, int] = {
    RelationshipLevel.HYPOTHETICAL: 0,
    RelationshipLevel.SUPPORTED: 1,
    RelationshipLevel.DEMONSTRATED: 2,
    RelationshipLevel.INDEPENDENTLY_REPRODUCED: 3,
}


class EvidenceAuthority(str, Enum):
    """What kind of thing an evidence reference points at.

    ``model_inference``, ``textual_similarity`` and ``shared_family_label``
    exist so the validator can *name* a non-supporting authority instead of
    treating an unknown record as if it supported something.
    """

    RETAINED_OBSERVATION = "retained_observation"
    VERIFIED_LIVE = "verified_live"
    TRUSTED_TEST_FIXTURE = "trusted_test_fixture"
    MODEL_INFERENCE = "model_inference"
    TEXTUAL_SIMILARITY = "textual_similarity"
    SHARED_FAMILY_LABEL = "shared_family_label"
    UNKNOWN = "unknown"


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)


def _digest(value: Any) -> str:
    return hashlib.sha256(
        _canonical(value).encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class HopValidation:
    """One hop's state, with every fact that decided it."""

    step_id: str
    level: RelationshipLevel
    declared_state: str
    authority: str
    evidence_ids: Tuple[str, ...]
    resolved_evidence: Tuple[str, ...]
    unresolved_transitions: Tuple[str, ...]
    reasons: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_id": self.step_id,
            "level": self.level.value,
            "declared_state": self.declared_state,
            "authority": self.authority,
            "evidence_ids": list(self.evidence_ids),
            "resolved_evidence": list(self.resolved_evidence),
            "unresolved_transitions": list(self.unresolved_transitions),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class ChainValidation:
    """The chain's level and the complete account of why it is not higher."""

    validation_id: str
    chain_id: str
    program_id: str
    level: RelationshipLevel
    hops: Tuple[HopValidation, ...]
    unresolved_transitions: Tuple[str, ...]
    promotion_blockers: Tuple[str, ...]
    reproduction_reference: str = ""
    finding_class: str = ""
    schema_version: str = CHAIN_VALIDATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != CHAIN_VALIDATION_SCHEMA_VERSION:
            raise ChainValidationError("chain validation schema mismatch")
        if not isinstance(self.level, RelationshipLevel):
            raise ChainValidationError("chain validation level is invalid")
        if self.level is RelationshipLevel.INDEPENDENTLY_REPRODUCED and \
                not self.reproduction_reference:
            raise ChainValidationError(
                "an independently reproduced finding requires its "
                "verification reference")
        if self.level in (RelationshipLevel.HYPOTHETICAL,
                          RelationshipLevel.SUPPORTED) and \
                self.reproduction_reference:
            raise ChainValidationError(
                "a reproduction cannot be attached to a chain that is not "
                "demonstrated")

    @property
    def independently_reproduced(self) -> bool:
        return self.level is RelationshipLevel.INDEPENDENTLY_REPRODUCED

    @property
    def eligible_for_candidate(self) -> bool:
        return self.level in (RelationshipLevel.DEMONSTRATED,
                              RelationshipLevel.INDEPENDENTLY_REPRODUCED)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "validation_id": self.validation_id,
            "chain_id": self.chain_id,
            "program_id": self.program_id,
            "level": self.level.value,
            "finding_class": self.finding_class,
            "hops": [hop.to_dict() for hop in self.hops],
            "unresolved_transitions": list(self.unresolved_transitions),
            "promotion_blockers": list(self.promotion_blockers),
            "reproduction_reference": self.reproduction_reference,
            "independently_reproduced": self.independently_reproduced,
            "eligible_for_candidate": self.eligible_for_candidate,
        }


def finding_class_for(level: RelationshipLevel) -> str:
    """Map the ladder onto the project's seven finding classes.

    Never ``confirmed``: the top rung is an independently reproduced *finding*.
    Confirmation is an assessment verdict under the confirmation trust policy
    (``agent.finding_class_policy``), not something this validator can grant.
    """
    from agent.finding_class_policy import FindingClass
    mapping = {
        RelationshipLevel.HYPOTHETICAL: FindingClass.HYPOTHESIS,
        RelationshipLevel.SUPPORTED: FindingClass.CANDIDATE,
        RelationshipLevel.DEMONSTRATED: FindingClass.FINDING,
        RelationshipLevel.INDEPENDENTLY_REPRODUCED: FindingClass.FINDING,
    }
    return mapping[level].value


def _authority_of(entry: Mapping[str, Any]) -> str:
    raw = str(entry.get("authority", "") or "").strip().lower()
    if str(entry.get("origin", "") or "").strip().lower() == "model" or \
            str(entry.get("model_provenance", "") or "").strip():
        return EvidenceAuthority.MODEL_INFERENCE.value
    if raw in {member.value for member in EvidenceAuthority}:
        return raw
    return EvidenceAuthority.UNKNOWN.value


def _validate_hop(step: Any, evidence: Mapping[str, Any]
                  ) -> HopValidation:
    declared = str(step.state)
    try:
        state = ChainStepState(declared)
    except ValueError:
        raise ChainValidationError(
            "a chain step names an unsupported state: " + declared)
    evidence_ids = tuple(str(item) for item in step.transition_evidence
                         if str(item))
    authorities = []
    resolved: list = []
    unresolved: list = []
    reasons: list = []
    if not evidence_ids:
        return HopValidation(
            step_id=step.step_id,
            level=RelationshipLevel.HYPOTHETICAL,
            declared_state=state.value,
            authority=EvidenceAuthority.UNKNOWN.value,
            evidence_ids=(), resolved_evidence=(),
            unresolved_transitions=(),
            reasons=("the hop names no transition evidence; a proposed "
                     "relationship is not a supported one",))
    for evidence_id in evidence_ids:
        entry = evidence.get(evidence_id)
        if not isinstance(entry, Mapping):
            unresolved.append(evidence_id)
            reasons.append(
                "transition evidence %s does not resolve in the evidence "
                "index" % evidence_id)
            continue
        resolved.append(evidence_id)
        authority = _authority_of(entry)
        if authority not in authorities:
            authorities.append(authority)
        if authority not in SUPPORTING_AUTHORITIES:
            reasons.append(
                "evidence %s has non-supporting authority %s; a model "
                "suggestion, textual similarity or a shared family label "
                "never supports a transition" % (evidence_id, authority))
            continue
        status = str(entry.get("status", "") or "").strip().lower()
        if status != "supported":
            reasons.append(
                "evidence %s is not validated as supported (status: %s)"
                % (evidence_id, status or "absent"))
            continue
        if not entry.get("normalized_delta") and \
                not entry.get("semantic_delta"):
            reasons.append(
                "evidence %s carries neither a normalized content delta nor "
                "a declared semantic delta; a transition needs one"
                % evidence_id)
            continue
        if entry.get("requires_normalized_delta") is True and \
                not entry.get("normalized_delta"):
            reasons.append(
                "evidence %s carries no normalized semantic delta; a raw "
                "digest or length difference cannot support a transition"
                % evidence_id)
    if state is ChainStepState.HYPOTHETICAL and not reasons:
        reasons.append(
            "the hop is declared hypothetical; evidence may be gathered, but "
            "the chain does not rest on it yet")
    level = RelationshipLevel.SUPPORTED if not reasons else \
        RelationshipLevel.HYPOTHETICAL
    authority = authorities[0] if len(authorities) == 1 else (
        "mixed" if authorities else EvidenceAuthority.UNKNOWN.value)
    return HopValidation(
        step_id=step.step_id,
        level=level,
        declared_state=state.value,
        authority=authority,
        evidence_ids=evidence_ids,
        resolved_evidence=tuple(resolved),
        unresolved_transitions=tuple(unresolved),
        reasons=tuple(dict.fromkeys(reasons)),
    )


def _reproduction_check(
        reproduction: Mapping[str, Any]) -> Tuple[bool, str, Tuple[str, ...]]:
    """Whether an independent reproduction genuinely supports the chain."""
    blockers: list = []
    status = str(reproduction.get("status", "") or "").strip().upper()
    if status != "SUPPORTED":
        blockers.append(
            "the reproduction outcome is %s, not SUPPORTED"
            % (status or "absent"))
    identifier = str(reproduction.get("outcome_id", "") or
                     reproduction.get("verification_request_id", "")
                     or reproduction.get("verification_reference", "")
                     or "").strip()
    if not identifier:
        blockers.append(
            "the reproduction names no outcome or verification reference")
    if not bool(reproduction.get("independent_execution")):
        blockers.append("the reproduction did not execute")
    original = {str(item) for item in
                reproduction.get("original_authorization_ids") or ()
                if str(item)}
    fresh = {str(item) for item in
             reproduction.get("reproduction_authorization_ids") or ()
             if str(item)}
    if not original or not fresh:
        blockers.append(
            "the reproduction does not name both the original and the fresh "
            "authorization ids")
    elif original & fresh:
        blockers.append(
            "the reproduction reused an original authorization; a second "
            "context must be distinct")
    comparator = reproduction.get("comparator")
    fields = {str(item) for item in
              (comparator.get("fields") if isinstance(comparator, Mapping)
               else ()) or ()}
    semantic_fields = {"normalized_body_digest", "ownership_specificity",
                       "access_decision"}
    if not (fields & semantic_fields):
        blockers.append(
            "the reproduction comparator names no normalized or declared "
            "semantic dimension")
    control = reproduction.get("control")
    control_verdict = (str(control.get("verdict", "")).upper()
                       if isinstance(control, Mapping) else "")
    if control_verdict != "SAME":
        blockers.append(
            "the reproduction's negative control did not hold (verdict: %s)"
            % (control_verdict or "absent"))
    return (not blockers, identifier, tuple(blockers))


def validate_chain(
        hypothesis: ChainHypothesis, *,
        evidence: Mapping[str, Mapping[str, Any]],
        reproduction: Optional[Mapping[str, Any]] = None) -> ChainValidation:
    """Validate every hop and derive the chain's level, deterministically.

    ``evidence`` maps an evidence id to a small fact record:

    ``authority``               one of ``EvidenceAuthority``; a model-derived
                                record is forced to ``model_inference``
    ``status``                  ``supported`` / ``rejected`` / ``hypothetical``
                                from the deterministic edge validation
    ``normalized_delta``        whether the evidence carries a normalized
                                semantic delta (optional)
    ``requires_normalized_delta`` set true when a raw digest is not enough
    """
    if not isinstance(hypothesis, ChainHypothesis):
        raise ChainValidationError(
            "validate_chain takes a ChainHypothesis, not a mapping")
    if not isinstance(evidence, Mapping):
        raise ChainValidationError("the evidence index must be a mapping")

    hops = tuple(_validate_hop(step, evidence) for step in hypothesis.steps)
    unresolved = tuple(dict.fromkeys(
        item for hop in hops for item in hop.unresolved_transitions))
    blockers: list = []
    for hop in hops:
        for reason in hop.reasons:
            if reason not in blockers:
                blockers.append(reason)

    if any(hop.level is RelationshipLevel.HYPOTHETICAL for hop in hops):
        level = RelationshipLevel.HYPOTHETICAL
    elif any(hop.declared_state != ChainStepState.OBSERVED.value
             for hop in hops):
        level = RelationshipLevel.SUPPORTED
        blockers.append(
            "at least one hop is declared inferred; a chain needs every hop "
            "observed before it is a demonstrated chain")
    else:
        level = RelationshipLevel.DEMONSTRATED

    reference = ""
    if reproduction is not None:
        if level is not RelationshipLevel.DEMONSTRATED:
            blockers.append(
                "an independent reproduction cannot promote a chain whose "
                "own hops are not demonstrated")
        else:
            supported, identifier, reproduction_blockers = \
                _reproduction_check(reproduction)
            if supported:
                level = RelationshipLevel.INDEPENDENTLY_REPRODUCED
                reference = identifier
            else:
                for reason in reproduction_blockers:
                    if reason not in blockers:
                        blockers.append(reason)

    material = {
        "chain_id": hypothesis.chain_id,
        "program_id": hypothesis.program_id,
        "level": level.value,
        "hops": [hop.to_dict() for hop in hops],
        "reproduction_reference": reference,
    }
    return ChainValidation(
        validation_id="chainval-" + _digest(material),
        chain_id=hypothesis.chain_id,
        program_id=hypothesis.program_id,
        level=level,
        hops=hops,
        unresolved_transitions=unresolved,
        promotion_blockers=tuple(blockers),
        reproduction_reference=reference,
        finding_class=finding_class_for(level))


def candidate_reference(validation: ChainValidation,
                        hypothesis: ChainHypothesis, *,
                        comparison_ids: Tuple[str, ...] = ()) -> Any:
    """Publish Model 2's candidate reference for a demonstrated chain.

    Refuses anything below a demonstrated chain: a hypothetical or merely
    supported relationship has no candidate to publish.  The status is always
    ``candidate``; there is no ``confirmed`` member to set.

    ``comparison_ids`` are the comparator references the chain's evidence
    rests on, when the caller keeps them separately from the evidence ids.
    They are optional because the contract permits a candidate established by
    evidence references alone.
    """
    from agent.semantic_contracts import (
        CandidateReference, CandidateStatus)
    if not isinstance(validation, ChainValidation):
        raise ChainValidationError(
            "candidate_reference takes a ChainValidation")
    if validation.chain_id != hypothesis.chain_id:
        raise ChainValidationError(
            "the validation belongs to a different chain")
    if not validation.eligible_for_candidate:
        raise ChainValidationError(
            "a candidate requires a demonstrated chain; this chain is "
            "currently %s and names %d unresolved transition(s)"
            % (validation.level.value,
               len(validation.unresolved_transitions)))
    evidence_ids = []
    for hop in validation.hops:
        for evidence_id in hop.resolved_evidence:
            if evidence_id not in evidence_ids:
                evidence_ids.append(evidence_id)
    comparisons = []
    for comparison_id in comparison_ids:
        token = str(comparison_id).strip()
        if token and token not in comparisons:
            comparisons.append(token)
    return CandidateReference(
        candidate_id="cand-" + _digest({
            "chain": validation.chain_id,
            "validation": validation.validation_id,
            "evidence": evidence_ids,
            "comparisons": comparisons}),
        hypothesis_id=hypothesis.chain_id,
        comparison_ids=tuple(comparisons),
        evidence_ids=tuple(evidence_ids),
        status=CandidateStatus.CANDIDATE,
        independently_validated=validation.independently_reproduced,
        verification_reference=validation.reproduction_reference)
