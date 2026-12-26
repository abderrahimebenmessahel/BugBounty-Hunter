"""Machine-readable semantic capability decision (Master Task Objective C, sections 1-2).

The final principle of the master task is: do not build a bigger machine just
because the current machine cannot yet see something.  This module is the
machine-readable proof of that discipline.  It does not discover, does not
request, does not authorize and does not infer.  It *calculates*, from an
inventory of evidence that actually exists, which semantic capabilities the
retained evidence can legitimately support today.

Three families of input decide every rating:

* the frozen vocabulary contract
  (:mod:`agent.semantic_vocabulary_contract`) -- what each type means, which
  evidence origins may establish it, and which producer status is declared;
* the authorized-operation capability registry
  (:mod:`agent.authorized_operation_capabilities`) -- which bounded operation
  would establish each type, and at what request cost;
* an explicit :class:`EvidenceInventory` of what is actually retained.

Nothing is rated from a parameter name, a URL shape, a header, or an AI
statement.  A rating may be supported by a mechanical firing proof
(:class:`ProducerFiringProof`), never by an assertion.

Rating semantics (exactly one per capability):

* ``AVAILABLE`` -- a deterministic producer fires on actually-retained evidence
  today: zero new requests, zero new human declarations, zero new design.
* ``PARTIALLY_AVAILABLE`` -- the derivation path exists end to end and has been
  mechanically demonstrated to fire on a declared input, but retained evidence
  supplies none of the required input.  What is missing is evidence of an
  existing contract, not a new machine.
* ``EVIDENCE_REQUIRED`` -- no retained evidence can establish the type; it needs
  a new authorized operation or a human-declared artifact that does not exist.
* ``DESIGN_REQUIRED`` -- the contract itself marks the type design-only; no
  producer may be written for it until the design is changed.
* ``UNSUPPORTED`` -- the architecture refuses to derive the type at all.

Determinism: every identity and score is content-derived and order-independent.
Offline: no network, no DNS, no sockets, no credentials, no AI providers.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from typing import Dict, Tuple

from agent.authorized_operation_capabilities import CAPABILITIES
from agent.semantic_vocabulary_contract import (
    ProducerStatus, TypeClassification, VOCABULARY_INDEX,
)

DECISION_SCHEMA_VERSION = "bbh-semantic-capability-decision-v1"
DECISION_POLICY_VERSION = "evidence-inventory-rated-v1"
DERIVATION_RULE_VERSION = "capability-decision-v1"

#: The thirteen capability classes of master task section 7, A through M.
#: ``capability_id`` is the bounded operation that would establish the type
#: (``""`` when the type is human-declared rather than operation-produced).
CAPABILITY_CLASSES: Tuple[dict, ...] = (
    {"letter": "A", "semantic_type": "duplicate_parameter_semantics",
     "capability_id": "controlled_duplicate_parameter_observation"},
    {"letter": "B", "semantic_type": "object_identifier",
     "capability_id": "controlled_principal_object_observation"},
    {"letter": "C", "semantic_type": "principal_pair",
     "capability_id": "controlled_principal_object_observation"},
    {"letter": "D", "semantic_type": "authorization_context",
     "capability_id": "controlled_principal_differential_observation"},
    {"letter": "E", "semantic_type": "resource_relationship",
     "capability_id": "controlled_principal_object_observation"},
    {"letter": "F", "semantic_type": "field_semantics",
     "capability_id": "controlled_mutation_field_observation"},
    {"letter": "G", "semantic_type": "graphql_mutation",
     "capability_id": "controlled_graphql_mutation_observation"},
    {"letter": "H", "semantic_type": "graphql_input_definition",
     "capability_id": "controlled_graphql_schema_acquisition"},
    {"letter": "I", "semantic_type": "callback_input",
     "capability_id": "controlled_callback_input_observation"},
    {"letter": "J", "semantic_type": "server_side_fetch_semantics",
     "capability_id": "controlled_server_side_fetch_observation"},
    {"letter": "K", "semantic_type": "workflow_state",
     "capability_id": "controlled_workflow_state_observation"},
    {"letter": "L", "semantic_type": "state_transition",
     "capability_id": "controlled_state_transition_observation"},
    {"letter": "M", "semantic_type": "race_budget",
     "capability_id": "controlled_bounded_race_observation"},
)

_RATING_ORDER = {
    "AVAILABLE": 0, "PARTIALLY_AVAILABLE": 1, "EVIDENCE_REQUIRED": 2,
    "DESIGN_REQUIRED": 3, "UNSUPPORTED": 4,
}


class CapabilityRating(str, Enum):
    """Exactly one rating per capability class; the order is the rank order."""

    AVAILABLE = "AVAILABLE"
    PARTIALLY_AVAILABLE = "PARTIALLY_AVAILABLE"
    EVIDENCE_REQUIRED = "EVIDENCE_REQUIRED"
    DESIGN_REQUIRED = "DESIGN_REQUIRED"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass(frozen=True)
class ProducerFiringProof:
    """A mechanical demonstration that a producer fires, never an assertion.

    ``fired`` is True only when a real producer was invoked on a real retained
    or declared input and returned a bound artifact.  A False value means the
    proof was attempted and the producer refused; a missing proof means no
    demonstration was made, and the rating must not claim one.
    """

    semantic_type: str
    producer: str
    fired: bool
    artifact_id: str = ""
    refusal: str = ""

    def __post_init__(self) -> None:
        if not self.semantic_type or not self.producer:
            raise ValueError("firing proof requires semantic type and producer")
        if not self.fired and self.artifact_id:
            raise ValueError("a refusing producer produces no artifact id")
        if self.fired and not self.artifact_id:
            raise ValueError("a firing producer must cite its artifact id")

    def to_dict(self) -> dict:
        return {"semantic_type": self.semantic_type, "producer": self.producer,
                "fired": self.fired, "artifact_id": self.artifact_id,
                "refusal": self.refusal}


@dataclass(frozen=True)
class EvidenceInventory:
    """What is actually retained.  Counts, never payloads or credentials.

    Every field is a count of records that exist on disk; a producer may never
    be rated from a name, a shape or a suggestion.  ``declared_*`` counts
    observations explicitly declared by an authorized operation or a human
    submission, which is a different evidence class from a passive recurrence.
    """

    admitted_external_records: int = 0
    human_declared_artifacts: int = 0
    structural_parameters_observed: int = 0
    request_representations_derived: int = 0
    baseline_behaviors_bound: int = 0
    live_authorized_operations_executed: int = 0
    #: The passive, A-side fact: one query string carrying the same key twice.
    #: Recurrence of a key across *different* URLs is NOT this and is excluded.
    duplicate_representations_observed: int = 0
    #: The B-side fact: an explicitly declared duplicate-request binding.
    declared_duplicate_bindings: int = 0

    def to_dict(self) -> dict:
        return {
            "admitted_external_records": self.admitted_external_records,
            "human_declared_artifacts": self.human_declared_artifacts,
            "structural_parameters_observed": self.structural_parameters_observed,
            "request_representations_derived": self.request_representations_derived,
            "baseline_behaviors_bound": self.baseline_behaviors_bound,
            "live_authorized_operations_executed": self.live_authorized_operations_executed,
            "duplicate_representations_observed": self.duplicate_representations_observed,
            "declared_duplicate_bindings": self.declared_duplicate_bindings,
        }


@dataclass(frozen=True)
class CapabilityDecision:
    """One rated capability class with its deterministic justification."""

    letter: str
    semantic_type: str
    capability_id: str
    rating: CapabilityRating
    vocabulary_status: str
    classification: str
    live_operation_required: bool
    max_requests: int
    acceptable_evidence_origins: Tuple[str, ...]
    forbidden_inference_sources: Tuple[str, ...]
    retained_evidence_for_type: int
    firing_proof: ProducerFiringProof
    rationale: str
    blockers: Tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "letter": self.letter,
            "semantic_type": self.semantic_type,
            "capability_id": self.capability_id,
            "rating": self.rating.value,
            "vocabulary_status": self.vocabulary_status,
            "classification": self.classification,
            "live_operation_required": self.live_operation_required,
            "max_requests": self.max_requests,
            "acceptable_evidence_origins": list(self.acceptable_evidence_origins),
            "forbidden_inference_sources": list(self.forbidden_inference_sources),
            "retained_evidence_for_type": self.retained_evidence_for_type,
            "firing_proof": self.firing_proof.to_dict(),
            "rationale": self.rationale,
            "blockers": list(self.blockers),
        }


def _capability_max_requests(capability_id: str) -> int:
    if not capability_id:
        return 0
    for item in CAPABILITIES:
        if item.capability_id == capability_id:
            return int(getattr(item, "max_requests", 0))
    return 0


def _forbidden_for(entry) -> Tuple[str, ...]:
    """The inference sources the contract forbids for this type, as strings."""
    out = []
    for source in entry.unacceptable_inference_sources:
        out.append(source if isinstance(source, str) else str(source))
    return tuple(out)


def _retained_evidence_for(semantic_type: str, inventory: EvidenceInventory) -> int:
    """How many retained records can honestly feed this type's producers.

    Deliberately conservative: an admitted external GET establishes a recorded
    request representation and a baseline observation only.  It establishes no
    behavioural semantic, so every behavioural type counts zero against it.
    """
    if semantic_type == "duplicate_parameter_semantics":
        # The two sides of master task section 8 are counted separately and
        # never merged: a passive duplicate representation (A-side) cannot
        # establish server binding semantics (B-side), and a declared binding
        # is the only input the B-side producer accepts.
        return inventory.declared_duplicate_bindings
    if semantic_type in ("parameter", "request_representation"):
        return inventory.request_representations_derived
    if semantic_type == "baseline_behavior":
        return inventory.baseline_behaviors_bound
    if semantic_type in ("principal_pair", "resource_relationship",
                         "callback_identity", "graphql_schema_context",
                         "mutation_input", "race_configuration"):
        return inventory.human_declared_artifacts
    # Every remaining type is established only by an authorized method
    # behaviour that has not been executed.
    return inventory.live_authorized_operations_executed


def _rate_duplicate_parameter_semantics(entry, inventory: EvidenceInventory,
                                        proof: ProducerFiringProof) -> Tuple[CapabilityRating, str]:
    """Rate class A without collapsing its two sides (master task section 8).

    OBSERVED DUPLICATE REPRESENTATION is passively derivable from a retained
    query string that carries the same key twice; it is a structural fact
    about what was submitted.  SERVER DUPLICATE-PARAMETER SEMANTICS is what the
    server did with it -- which occurrence it bound -- and only a declared
    binding from an authorized duplicate-request observation establishes that.
    A recurrence of one key across *different* URLs is neither.
    """
    observed = inventory.duplicate_representations_observed
    declared = inventory.declared_duplicate_bindings
    if declared > 0:
        if not proof.fired:
            return (CapabilityRating.EVIDENCE_REQUIRED,
                    "a declared binding exists but the producer was not "
                    "demonstrated to fire on it")
        return (CapabilityRating.AVAILABLE,
                "a declared duplicate-request binding is retained and the "
                "producer fires on it; observed representation and server "
                "binding semantics are both established")
    if observed > 0:
        return (CapabilityRating.PARTIALLY_AVAILABLE,
                f"{observed} duplicate representation(s) are observed in "
                "retained query strings, which establishes only the submitted "
                "representation; server duplicate-parameter semantics -- which "
                "occurrence the server bound -- still requires a controlled "
                "behavioural observation, and the two are not collapsed")
    return (CapabilityRating.EVIDENCE_REQUIRED,
            "zero duplicate representations are observed in retained evidence "
            "and zero duplicate-request bindings are declared: the submitted "
            "representation is not observed at all, and server binding "
            "semantics would in any case require controlled behavioural "
            "evidence rather than a recurrence of a key across URLs")


def rate_capability(spec: dict, inventory: EvidenceInventory,
                    proofs: Dict[str, ProducerFiringProof]) -> CapabilityDecision:
    """Rate one capability class.  Deterministic; raises on contract drift."""
    semantic_type = spec["semantic_type"]
    if semantic_type not in VOCABULARY_INDEX:
        # A class the vocabulary refuses to define is unsupported rather than
        # silently rated from a name.
        return CapabilityDecision(
            letter=spec["letter"], semantic_type=semantic_type,
            capability_id=spec["capability_id"], rating=CapabilityRating.UNSUPPORTED,
            vocabulary_status="absent", classification="absent",
            live_operation_required=False, max_requests=0,
            acceptable_evidence_origins=(), forbidden_inference_sources=(),
            retained_evidence_for_type=0,
            firing_proof=ProducerFiringProof(semantic_type, "none", False, ""),
            rationale="semantic type has no vocabulary contract; the architecture "
                      "refuses to derive it",
            blockers=("no vocabulary entry",),
        )

    entry = VOCABULARY_INDEX[semantic_type]
    status = entry.producer_status
    retained = _retained_evidence_for(semantic_type, inventory)
    proof = proofs.get(semantic_type,
                       ProducerFiringProof(semantic_type, "none", False, ""))
    origins = tuple(sorted(origin.value for origin in entry.acceptable_evidence_sources))
    forbidden = _forbidden_for(entry)
    max_requests = _capability_max_requests(spec["capability_id"])

    if status == ProducerStatus.DESIGN_ONLY:
        # The contract itself forbids a producer; no evidence shortage can be
        # remedied by writing one.
        rating = CapabilityRating.DESIGN_REQUIRED
        rationale = ("the vocabulary contract marks this type design-only; no "
                     "producer may be derived until the design is changed")
    elif semantic_type == "duplicate_parameter_semantics":
        rating, rationale = _rate_duplicate_parameter_semantics(entry, inventory, proof)
    elif retained > 0 and proof.fired:
        # A producer was shown to fire on evidence of exactly the class its
        # contract accepts, and the contract demands no live operation.
        rating = CapabilityRating.AVAILABLE
        rationale = ("a deterministic producer fires on actually-retained "
                     "evidence today")
    elif retained == 0 and proof.fired:
        # The machine works and has been shown to work; what is absent is the
        # input, not the capability.
        rating = CapabilityRating.PARTIALLY_AVAILABLE
        rationale = ("the derivation path is implemented and has been "
                     "demonstrated to fire on a declared input, but no "
                     "evidence of the contract's accepted class is retained")
    elif entry.live_operation_required:
        rating = CapabilityRating.EVIDENCE_REQUIRED
        rationale = ("the type is established only by an authorized operation "
                     "that has not been executed; no retained evidence can "
                     "substitute for it and none may be inferred")
    elif retained > 0:
        rating = CapabilityRating.EVIDENCE_REQUIRED
        rationale = ("evidence of the contract's accepted class is retained but "
                     "no producer was demonstrated to fire on it, so the "
                     "capability is not claimed")
    else:
        rating = CapabilityRating.EVIDENCE_REQUIRED
        rationale = ("the type accepts a human-declared artifact, and none is "
                     "retained; a declaration is an input the architecture "
                     "already consumes, so what is missing is evidence rather "
                     "than a new machine")

    return CapabilityDecision(
        letter=spec["letter"], semantic_type=semantic_type,
        capability_id=spec["capability_id"], rating=rating,
        vocabulary_status=status.value,
        classification=entry.classification.value,
        live_operation_required=entry.live_operation_required,
        max_requests=max_requests,
        acceptable_evidence_origins=origins,
        forbidden_inference_sources=forbidden,
        retained_evidence_for_type=retained,
        firing_proof=proof,
        rationale=rationale,
        blockers=tuple(entry.blockers) if not isinstance(entry.blockers, str) else (),
    )


@dataclass(frozen=True)
class CapabilityDecisionRecord:
    """The machine-readable decision for master task section 2."""

    schema_version: str = DECISION_SCHEMA_VERSION
    policy_version: str = DECISION_POLICY_VERSION
    derivation_rule_version: str = DERIVATION_RULE_VERSION
    evidence_inventory: EvidenceInventory = field(default_factory=EvidenceInventory)
    decisions: Tuple[CapabilityDecision, ...] = ()
    boundary: str = "STOP"
    authorization_implied: bool = False
    requests_created: int = 0

    def to_dict(self) -> dict:
        ranked = sorted(self.decisions, key=lambda d: (
            _RATING_ORDER[d.rating.value], d.letter))
        return {
            "schema_version": self.schema_version,
            "policy_version": self.policy_version,
            "derivation_rule_version": self.derivation_rule_version,
            "boundary": self.boundary,
            "authorization_implied": self.authorization_implied,
            "requests_created": self.requests_created,
            "capability_class_count": len(self.decisions),
            "rating_counts": {
                rating.value: sum(1 for d in self.decisions if d.rating == rating)
                for rating in CapabilityRating
            },
            "evidence_inventory": self.evidence_inventory.to_dict(),
            "capability_decisions": [d.to_dict() for d in ranked],
        }

    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), sort_keys=True, indent=2,
                          ensure_ascii=False)

    @property
    def decision_id(self) -> str:
        canonical = self.schema_version + "|" + self.to_json()
        return "capdec-" + sha256(canonical.encode()).hexdigest()[:16]


def build_capability_decision(inventory: EvidenceInventory,
                              proofs: Dict[str, ProducerFiringProof] = (),
                              ) -> CapabilityDecisionRecord:
    """Rate all thirteen capability classes against one evidence inventory."""
    proof_map = dict(proofs) if proofs else {}
    decisions = tuple(
        rate_capability(spec, inventory, proof_map) for spec in CAPABILITY_CLASSES)
    return CapabilityDecisionRecord(evidence_inventory=inventory,
                                    decisions=decisions)


def derive_evidence_inventory(*, evidence_repository: str, program_id: str,
                              scope_fingerprint: str,
                              recorded_structure=(),
                              declaration_root: str | None = None) -> EvidenceInventory:
    """Count what is actually retained on disk for one pinned program.

    The production edge the decision layer was missing: nothing previously
    computed an :class:`EvidenceInventory` from real persisted records, so every
    rating was made against an empty inventory even when admitted evidence
    existed.  This counts, and only counts -- no payload is read into the
    decision, no credential is touched and no value is promoted.

    Reads only the retained repository, and derives the structural projection
    only when the caller supplies it (the same opt-in the boundary exposes).
    Every admitted external GET contributes one baseline behaviour and one
    request representation; a duplicate representation is counted only when a
    retained query string genuinely carries the same key twice, which is a
    structural fact about what was submitted and never a semantic about what the
    server did with it.
    """
    from agent.external_controlled_evidence_admission import (
        replay_admitted_external_evidence,
    )
    from agent.research_state_kernel import ResearchStateRepository

    repository = ResearchStateRepository(evidence_repository, program_id)
    records = tuple(replay_admitted_external_evidence(repository, program_id))
    duplicates = 0
    for record in records:
        target = str(record.get("target_url", ""))
        duplicates += _duplicate_keys_in_url(target)
    # Declared bindings are counted from the operator declaration store.  The
    # store is the only source for the B-side of class A, and the count is a
    # count of persisted declarations -- never an inference from a record.  A
    # synthetic-marked declaration is a test fixture and is deliberately
    # excluded so it cannot move a real capability rating.
    declared = 0
    if declaration_root:
        from agent.operator_semantic_declaration import DeclaredDuplicateBindingStore

        declarations = DeclaredDuplicateBindingStore(declaration_root).load_all(program_id)
        declared = sum(1 for item in declarations if not item.is_synthetic)
    return EvidenceInventory(
        admitted_external_records=len(records),
        baseline_behaviors_bound=sum(
            1 for _r in records
            if str(_r.get("method", "")).upper() == "GET"),
        request_representations_derived=len(tuple(recorded_structure)),
        duplicate_representations_observed=duplicates,
        declared_duplicate_bindings=declared,
        human_declared_artifacts=0,
        live_authorized_operations_executed=0,
        structural_parameters_observed=0,
    )


def _duplicate_keys_in_url(url: str) -> int:
    """Count query keys that genuinely repeat within ONE query string.

    A key recurring across *different* URLs is not a duplicate parameter: it is
    the same parameter observed twice independently.  Only a repetition inside a
    single query string is the submitted-representation fact, and even that
    establishes nothing about which occurrence the server bound.
    """
    if "?" not in url:
        return 0
    query = url.split("?", 1)[1]
    if not query:
        return 0
    seen: Dict[str, int] = {}
    for pair in query.split("&"):
        if not pair:
            continue
        key = pair.split("=", 1)[0]
        seen[key] = seen.get(key, 0) + 1
    return sum(1 for _key, count in seen.items() if count >= 2)


def validate_decision(record: CapabilityDecisionRecord) -> Tuple[str, ...]:
    """Fail-closed structural checks; the decision must not drift from the contracts."""
    violations = []
    if len(record.decisions) != len(CAPABILITY_CLASSES):
        violations.append("decision count does not match the thirteen capability classes")
    seen = set()
    for decision in record.decisions:
        if decision.letter in seen:
            violations.append("duplicate capability class letter " + decision.letter)
        seen.add(decision.letter)
        if decision.rating not in CapabilityRating:
            violations.append("unknown rating for " + decision.semantic_type)
        if decision.rating == CapabilityRating.AVAILABLE and decision.retained_evidence_for_type <= 0:
            violations.append(
                "AVAILABLE rating without retained evidence: " + decision.semantic_type)
        if decision.rating == CapabilityRating.AVAILABLE and not decision.firing_proof.fired:
            violations.append(
                "AVAILABLE rating without a producer firing proof: " + decision.semantic_type)
        if decision.rating == CapabilityRating.PARTIALLY_AVAILABLE and not decision.firing_proof.fired:
            violations.append(
                "PARTIALLY_AVAILABLE rating without a producer firing proof: "
                + decision.semantic_type)
        if decision.rating == CapabilityRating.PARTIALLY_AVAILABLE and decision.retained_evidence_for_type > 0:
            violations.append(
                "PARTIALLY_AVAILABLE rating with retained evidence of the "
                "accepted class must be AVAILABLE once the producer is shown "
                "to fire: " + decision.semantic_type)
        if decision.rating == CapabilityRating.DESIGN_REQUIRED and decision.vocabulary_status != ProducerStatus.DESIGN_ONLY.value:
            violations.append(
                "DESIGN_REQUIRED rating without a design-only contract: "
                + decision.semantic_type)
        # Class A never collapses its two sides (master task section 8): a
        # rating that claims server semantics must cite a declared binding, and
        # an observed representation alone may not rise above PARTIALLY_AVAILABLE.
        if decision.semantic_type == "duplicate_parameter_semantics":
            inv = record.evidence_inventory
            if decision.rating == CapabilityRating.AVAILABLE and inv.declared_duplicate_bindings <= 0:
                violations.append(
                    "duplicate_parameter_semantics rated AVAILABLE without a "
                    "declared binding; server semantics are not established by "
                    "an observed representation")
            if decision.rating == CapabilityRating.PARTIALLY_AVAILABLE and inv.duplicate_representations_observed <= 0:
                violations.append(
                    "duplicate_parameter_semantics rated PARTIALLY_AVAILABLE "
                    "without an observed duplicate representation")
            if decision.rating == CapabilityRating.PARTIALLY_AVAILABLE and (
                    "server" not in decision.rationale.lower()
                    or "only the submitted representation" not in decision.rationale):
                violations.append(
                    "duplicate_parameter_semantics rated PARTIALLY_AVAILABLE "
                    "must state that an observed representation establishes "
                    "only the submitted representation, keeping server binding "
                    "semantics distinct")
    if record.authorization_implied or record.requests_created:
        violations.append("a capability decision must never imply authorization or create requests")
    return tuple(violations)
