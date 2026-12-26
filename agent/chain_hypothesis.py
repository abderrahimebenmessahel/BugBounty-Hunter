"""The vulnerability-chain hypothesis contract.

A chain is a *research hypothesis*: a claim that two or more findings are
connected by transitions that would carry an attacker from one to the next.
It is not a finding, not a confirmation, and never an authority.

THE CONTRACT.

``ChainStep`` is one position in the chain.  It names the finding it rests
on, the precondition that must hold to enter it, the evidence for the
transition that reaches it, the trust boundary it crosses, the attacker
capability it needs, the privilege change it effects, the impact it claims,
and the epistemic state of the step itself:

* ``OBSERVED``     -- the transition is carried by retained evidence.
* ``INFERRED``     -- the transition is derived, but not directly evidenced.
* ``HYPOTHETICAL`` -- the transition is a proposition, not yet evidence.

``ChainHypothesis`` is the chain as a whole: its identity, its program, its
ordered steps, the status the policy allows it, its confidence, what is
still missing, the alternative explanations that would also explain the
observations, and a validation plan.

WHAT THE STATUS MEANS.

The status is not a second vocabulary.  It is a
:class:`agent.finding_class_policy.FindingClass` value -- the same seven
epistemic levels the rest of the architecture uses -- derived from the
weakest relevant step and then bounded by the existing confirmation trust
policy.  A chain whose weakest step is only a potential is a potential; a
chain with a hypothetical transition is a research question; a chain whose
steps need more evidence says so.  A chain is never ``CONFIRMED`` while a
required step is unresolved.

WHAT THIS MODULE IS NOT.

It is not an execution path, an authorization path, or a second trust root.
It imports no adapter, no execution gate, no live runner and no
authorization envelope, and it cannot: its only project import is the
finding-class policy, which is configuration, not authority.  A chain's
validation plan is a *request* for operator review and authorization; it
confers nothing, and it never implies that any step may be executed.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from agent.finding_class_policy import FindingClass, confirmable_ceiling

__all__ = [
    "ChainStep", "ChainHypothesis", "ChainStepState", "ChainError",
    "build_chain_hypothesis", "derive_chain_status",
]

CHAIN_SCHEMA_VERSION = "bbh-chain-hypothesis-v1"


class ChainError(ValueError):
    """The chain contract was violated.  Fail-closed."""


class ChainStepState(str, Enum):
    """The epistemic state of one step's transition."""

    OBSERVED = "observed"
    INFERRED = "inferred"
    HYPOTHETICAL = "hypothetical"


# How far a step in each state can carry the chain.  An observed transition
# is bounded by the class of the finding it rests on; an inferred one cannot
# be definitive; a hypothetical one is a research question.
_STATE_CEILING: Mapping[ChainStepState, FindingClass] = {
    ChainStepState.OBSERVED: FindingClass.CONFIRMED,
    ChainStepState.INFERRED: FindingClass.POTENTIAL,
    ChainStepState.HYPOTHETICAL: FindingClass.HYPOTHESIS,
}

# The ladder the permitted promotions describe.  NEEDS_MORE_EVIDENCE is not
# on it: it is an explicit research requirement, not a rung.
_CLASS_RANK: Mapping[FindingClass, int] = {
    FindingClass.OBSERVATION: 0,
    FindingClass.HYPOTHESIS: 1,
    FindingClass.CANDIDATE: 2,
    FindingClass.FINDING: 3,
    FindingClass.POTENTIAL: 4,
    FindingClass.CONFIRMED: 5,
}


@dataclass(frozen=True)
class ChainStep:
    """One position in a chain.

    ``transition_evidence`` holds *references* to the evidence that supports
    the transition -- never the evidence body.  A step that claims an observed
    or inferred transition without such a reference is not a transition, and
    the builder downgrades it and records the gap.
    """

    step_id: str
    finding_id: str
    precondition: str = ""
    transition_evidence: Tuple[str, ...] = ()
    trust_boundary: str = ""
    attacker_capability: str = ""
    privilege_change: str = ""
    impact: str = ""
    state: str = ChainStepState.HYPOTHETICAL.value

    def __post_init__(self) -> None:
        if not self.step_id:
            raise ChainError("a chain step requires an identity")
        if not self.finding_id:
            raise ChainError("a chain step requires the finding it rests on")
        try:
            state = ChainStepState(self.state)
        except ValueError:
            raise ChainError("unsupported chain step state: " + str(self.state))
        object.__setattr__(self, "state", state.value)
        object.__setattr__(self, "transition_evidence",
                           tuple(str(item) for item in self.transition_evidence
                                 if str(item)))

    def to_dict(self) -> dict:
        return {
            "step_id": self.step_id,
            "finding_id": self.finding_id,
            "precondition": self.precondition,
            "transition_evidence": list(self.transition_evidence),
            "trust_boundary": self.trust_boundary,
            "attacker_capability": self.attacker_capability,
            "privilege_change": self.privilege_change,
            "impact": self.impact,
            "state": self.state,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ChainStep":
        required = ("step_id", "finding_id")
        for field_name in required:
            if field_name not in data:
                raise ChainError("a chain step is missing " + field_name)
        return cls(
            step_id=str(data["step_id"]),
            finding_id=str(data["finding_id"]),
            precondition=str(data.get("precondition", "")),
            transition_evidence=tuple(data.get("transition_evidence", ()) or ()),
            trust_boundary=str(data.get("trust_boundary", "")),
            attacker_capability=str(data.get("attacker_capability", "")),
            privilege_change=str(data.get("privilege_change", "")),
            impact=str(data.get("impact", "")),
            state=str(data.get("state", ChainStepState.HYPOTHETICAL.value)),
        )


@dataclass(frozen=True)
class ChainHypothesis:
    """A chain hypothesis: a research artifact, never an authority object.

    ``authorization_implied`` is fixed false and ``boundary`` is fixed
    ``STOP``: a chain cannot authorize its own steps, and a chain that exists
    does not mean a request may be made.
    """

    chain_id: str
    program_id: str
    steps: Tuple[ChainStep, ...]
    status: str
    confidence: float = 0.0
    missing_evidence: Tuple[str, ...] = ()
    alternative_explanations: Tuple[str, ...] = ()
    validation_plan: Tuple[str, ...] = ()
    authorization_implied: bool = False
    boundary: str = "STOP"

    def __post_init__(self) -> None:
        if not self.chain_id:
            raise ChainError("a chain hypothesis requires an identity")
        if not self.program_id:
            raise ChainError("a chain hypothesis requires its program")
        if len(self.steps) < 2:
            raise ChainError("a chain hypothesis requires at least two steps")
        object.__setattr__(self, "steps", tuple(self.steps))
        identifiers = [step.step_id for step in self.steps]
        if len(set(identifiers)) != len(identifiers):
            raise ChainError("chain step identities must be unique")
        findings = [step.finding_id for step in self.steps]
        if len(set(findings)) != len(findings):
            raise ChainError("a chain must rest on distinct findings")
        try:
            FindingClass(self.status)
        except ValueError:
            raise ChainError("unsupported chain status: " + str(self.status))
        object.__setattr__(self, "missing_evidence",
                           tuple(str(item) for item in self.missing_evidence))
        object.__setattr__(self, "alternative_explanations",
                           tuple(str(item) for item in self.alternative_explanations))
        object.__setattr__(self, "validation_plan",
                           tuple(str(item) for item in self.validation_plan))
        if self.authorization_implied:
            raise ChainError("a chain hypothesis never implies authorization")
        if self.boundary != "STOP":
            raise ChainError("a chain hypothesis always stops at the boundary")

    @property
    def step_states(self) -> Tuple[str, ...]:
        return tuple(step.state for step in self.steps)

    def to_dict(self) -> dict:
        return {
            "schema_version": CHAIN_SCHEMA_VERSION,
            "chain_id": self.chain_id,
            "program_id": self.program_id,
            "steps": [step.to_dict() for step in self.steps],
            "status": self.status,
            "confidence": self.confidence,
            "missing_evidence": list(self.missing_evidence),
            "alternative_explanations": list(self.alternative_explanations),
            "validation_plan": list(self.validation_plan),
            "authorization_implied": self.authorization_implied,
            "boundary": self.boundary,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False,
                          sort_keys=True)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ChainHypothesis":
        required = ("chain_id", "program_id", "steps", "status")
        for field_name in required:
            if field_name not in data:
                raise ChainError("a chain hypothesis is missing " + field_name)
        steps = tuple(ChainStep.from_dict(item) for item in data["steps"])
        return cls(
            chain_id=str(data["chain_id"]),
            program_id=str(data["program_id"]),
            steps=steps,
            status=str(data["status"]),
            confidence=float(data.get("confidence", 0.0)),
            missing_evidence=tuple(data.get("missing_evidence", ()) or ()),
            alternative_explanations=tuple(
                data.get("alternative_explanations", ()) or ()),
            validation_plan=tuple(data.get("validation_plan", ()) or ()),
            authorization_implied=bool(data.get("authorization_implied", False)),
            boundary=str(data.get("boundary", "STOP")),
        )

    @classmethod
    def from_json(cls, payload: str) -> "ChainHypothesis":
        return cls.from_dict(json.loads(payload))


# ------------------------------------------------------------- the derivation


def derive_chain_status(*, steps: Sequence[ChainStep],
                        finding_classes: Mapping[str, str],
                        ceiling: FindingClass) -> FindingClass:
    """Derive the chain's status from its steps and the confirmation ceiling.

    The weakest relevant step wins.  A step that is itself an explicit
    research requirement makes the whole chain one; a hypothetical step caps
    the chain at a research question; an inferred step caps it at a
    potential.  The confirmation trust policy has the last word.
    """
    if not steps:
        raise ChainError("a chain status needs at least one step")

    classes: list = []
    states: list = []
    for step in steps:
        raw = finding_classes.get(step.finding_id)
        if raw is None:
            # A step whose finding has no class at all is an unresolved step:
            # the chain fails closed to an explicit research requirement.
            return FindingClass.NEEDS_MORE_EVIDENCE
        try:
            step_class = FindingClass(raw)
        except ValueError:
            return FindingClass.NEEDS_MORE_EVIDENCE
        if step_class is FindingClass.NEEDS_MORE_EVIDENCE:
            return FindingClass.NEEDS_MORE_EVIDENCE
        state = ChainStepState(step.state)
        bound = _STATE_CEILING[state]
        classes.append(min(step_class, bound, key=lambda item: _CLASS_RANK[item]))
        states.append(state)

    weakest = min(classes, key=lambda item: _CLASS_RANK[item])
    bounded = min(weakest, ceiling, key=lambda item: _CLASS_RANK[item])
    return bounded


def build_chain_hypothesis(*, program_id: str,
                           steps: Sequence[ChainStep],
                           finding_classes: Mapping[str, str],
                           trust_policy: Any = None,
                           category_value: str = "",
                           operation_category_value: str = "",
                           confirmable_ceiling_value: Optional[str] = None,
                           confidence: float = 0.0,
                           alternative_explanations: Sequence[str] = (),
                           validation_plan: Sequence[str] = (),
                           missing_evidence: Sequence[str] = (),
                           ) -> ChainHypothesis:
    """Build a chain hypothesis from its steps, deterministically.

    A step that claims an observed or inferred transition without an evidence
    reference is downgraded to ``HYPOTHETICAL`` and the missing reference is
    recorded: an asserted transition always names the evidence behind it.

    The confirmation ceiling comes from the existing trust policy when one is
    supplied, otherwise from ``confirmable_ceiling_value``.  With neither, the
    ceiling is ``POTENTIAL``: without a policy nothing confirms.
    """
    if trust_policy is not None:
        ceiling = confirmable_ceiling(category_value, trust_policy,
                                      operation_category_value)
    elif confirmable_ceiling_value:
        try:
            ceiling = FindingClass(confirmable_ceiling_value)
        except ValueError:
            raise ChainError("unsupported confirmation ceiling: "
                             + str(confirmable_ceiling_value))
    else:
        ceiling = FindingClass.POTENTIAL

    coerced: list = []
    gaps: list = [str(item) for item in missing_evidence]
    for step in steps:
        state = ChainStepState(step.state)
        if state in (ChainStepState.OBSERVED, ChainStepState.INFERRED) \
                and not step.transition_evidence:
            state = ChainStepState.HYPOTHETICAL
            gaps.append("transition evidence is missing for step " + step.step_id)
        coerced.append(ChainStep(
            step_id=step.step_id,
            finding_id=step.finding_id,
            precondition=step.precondition,
            transition_evidence=step.transition_evidence,
            trust_boundary=step.trust_boundary,
            attacker_capability=step.attacker_capability,
            privilege_change=step.privilege_change,
            impact=step.impact,
            state=state.value,
        ))

    status = derive_chain_status(steps=coerced, finding_classes=finding_classes,
                                  ceiling=ceiling)
    chain = ChainHypothesis(
        chain_id="chain-pending",
        program_id=program_id,
        steps=tuple(coerced),
        status=status.value,
        confidence=float(confidence),
        missing_evidence=tuple(dict.fromkeys(gaps)),
        alternative_explanations=tuple(str(item) for item in alternative_explanations),
        validation_plan=tuple(str(item) for item in validation_plan),
    )
    return ChainHypothesis(
        chain_id=_content_addressed_id(chain),
        program_id=chain.program_id,
        steps=chain.steps,
        status=chain.status,
        confidence=chain.confidence,
        missing_evidence=chain.missing_evidence,
        alternative_explanations=chain.alternative_explanations,
        validation_plan=chain.validation_plan,
    )


def _content_addressed_id(chain: ChainHypothesis) -> str:
    """A deterministic identity for the chain's content."""
    material = chain.to_dict()
    material.pop("chain_id", None)
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True)
    return "chain-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
