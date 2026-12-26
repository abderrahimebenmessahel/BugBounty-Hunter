"""Trusted semantic production boundary (Semantic Capability Completion Phase).

Spec section 16 requires ONE coherent production boundary, not many ad-hoc
producers.  This module is it.  It converts already-admitted evidence into
bindable observations through the existing admission architecture:

* :func:`derive_recorded_request_representation` consumes an already-admitted
  Phase 31 controlled external evidence record and produces ONE structural
  observation descriptor recording the request representation that was actually
  observed (method, target URL, response status).  No semantic is inferred: the
  descriptor records what the retained record states, nothing more.

* :func:`derive_duplicate_parameter_semantics` consumes an already-admitted
  record PLUS one explicit duplicate-binding observation and produces ONE
  trusted semantic artifact, and only when the binding's evidence contract is
  fully satisfied.  This is the producer that the future
  ``controlled_duplicate_parameter_observation`` operation feeds (spec section
  19): when that operation's evidence arrives, the architecture consumes it
  here without another implementation phase.

The descriptor is bound into the semantic surface by the existing
:mod:`agent.semantic_evidence_binding` producer, which remains the sole binding
authority.  This module never writes to a repository, never mints
authorization, never creates a scope, never invents a URL, and never issues
a request.

Why ``request_representation`` is structural and NOT a trusted semantic
(spec section 11): a retained record proves that a request with this method and
target was issued and that the server answered with this status.  It does not
prove how the server interpreted the representation.  Observed representation is
therefore an observation of shape.  ``duplicate_parameter_semantics`` by
contrast IS a trusted semantic, but only a declared duplicate-binding
observation can establish it — never text, never a parameter name, never an AI
statement.  Retained passive evidence cannot supply that binding, which is why
``duplicate_parameter_semantics`` stays out of
:data:`PRODUCER_REACHABLE_TYPES` and the vocabulary contract still reports the
``duplicate_parameter`` pattern as unreachable from passive evidence.

Synthetic isolation (spec section 32): a duplicate binding may be marked
``SYNTHETIC_TEST_ONLY``.  Such a binding is admitted as
``TRUSTED_TEST_FIXTURE`` with a ``synthetic-test-only:`` provenance reference,
never as ``RECORDED_EVIDENCE``, and a binding without the marker must come from
a verified Phase 31 record.  The two origins are structurally distinct and the
binding layer never crosses them.

Determinism: every identity is content-derived; output is canonical and sorted.
Provenance: every artifact carries the program, the pinned scope, the record
fingerprint and the evidence result identity.  Fail-closed: any missing field,
any verifier mismatch, any scope divergence, any ambiguity refuses rather than
degrading.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Mapping, Tuple

from agent.offline_snapshots import _canonical
from agent.trusted_capability_semantics import (
    SemanticStatus, SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
    semantic_artifact_id,
)
from agent.trusted_semantic_sources import classify_phase31_controlled_external

PRODUCER_SCHEMA_VERSION = "bbh-trusted-semantic-producers-v1"
PRODUCER_POLICY_VERSION = "admitted-record-structural-projection-v1"
DERIVATION_RULE_VERSION = "recorded-representation-v1"

DERIVATION_RULE = "recorded_request_representation_from_admitted_record"
NODE_TYPE = "request_representation"
EVIDENCE_CLASS = "recorded_request_representation"

# --- duplicate_parameter_semantics (spec section 19) ------------------------

DUPLICATE_SCHEMA_VERSION = "bbh-duplicate-parameter-semantics-v1"
DUPLICATE_POLICY_VERSION = "declared-binding-from-authorized-duplicate-request-v1"
DUPLICATE_DERIVATION_RULE = "duplicate_binding_from_authorized_duplicate_request"
DUPLICATE_DERIVATION_RULE_VERSION = "duplicate-binding-v1"
DUPLICATE_CAPABILITY = "parameter_pollution"

#: Marker a synthetic binding must carry and a real record must never carry.
#: Its presence routes the artifact to TRUSTED_TEST_FIXTURE provenance with a
#: ``synthetic-test-only:`` reference; its absence requires a verified Phase 31
#: record (spec section 32: synthetic and real origins stay distinguishable).
SYNTHETIC_MARKER = "SYNTHETIC_TEST_ONLY"

#: The origin label a synthetic observation carries, so that a synthetic and a
#: real observation are distinguishable at the node level and can never cross
#: (spec section 32).  Real observations use ``EVIDENCE_CLASS`` instead.
SYNTHETIC_ORIGIN = "synthetic_test_only"

#: The only unambiguous answers to "which occurrence did the server bind".
#: Anything else is an interpretation, not an observation, and is refused.
_BOUND_OCCURRENCES = frozenset({"first", "last", "combined"})

#: Types this module can emit from ALREADY-RETAINED evidence.  Enum membership
#: is deliberately NOT the rule here: ``duplicate_parameter_semantics`` is a
#: SemanticType member with a working producer, but that producer fires only on
#: an authorized duplicate-request binding which retained passive evidence
#: cannot supply.  Keeping it out of this set is what makes the vocabulary
#: contract report zero reachable patterns instead of one (spec section 44).
_CONTRACT_GATED_TYPES = frozenset({"duplicate_parameter_semantics"})
PRODUCER_REACHABLE_TYPES = frozenset(
    item.value for item in SemanticType) - _CONTRACT_GATED_TYPES


class ProducerRefusal(str, Enum):
    """Every refusal reason is auditable; none is silently degraded."""

    NOT_A_RECORD = "record is not verified Phase 31 controlled external evidence"
    NO_METHOD = "record carries no method"
    NO_TARGET = "record carries no target url"
    NO_STATUS = "record carries no response status"
    SCOPE_MISMATCH = "record is not pinned to the caller's scope"
    FOREIGN_PROGRAM = "record belongs to another program"
    DUPLICATE = "duplicate request representation for one endpoint"
    NOT_AN_AUTHORIZED_DUPLICATE = "binding does not establish an authorized duplicate request"
    AMBIGUOUS_BINDING = "the bound occurrence is ambiguous or unobserved"
    SYNTHETIC_ORIGIN_CONFLICT = "synthetic marker conflicts with the record's real origin"
    BINDING_RECORD_MISMATCH = "binding does not agree with the record it cites"


@dataclass(frozen=True)
class StructuralObservationDescriptor:
    """A pre-admitted structural fact awaiting binding to a surface.

    ``subject_id`` is the surface-local anchor (an endpoint id from the retained
    passive summary) so the binding producer can suppress the now-obsolete
    ``request_representation_unavailable`` gap for that subject alone.  The
    descriptor carries no payload, no credential and no authority.
    """

    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    node_type: str
    identity: str
    derivation_rule: str
    derivation_rule_version: str
    source_reference_id: str
    source_result_digest: str
    evidence_class: str
    evidence_origin: str
    subject_id: str
    target_url: str
    observed_summary: str

    def __post_init__(self) -> None:
        for field_name in ("program_id", "scope_fingerprint", "snapshot_id",
                           "node_type", "identity", "derivation_rule",
                           "derivation_rule_version", "source_reference_id",
                           "source_result_digest", "evidence_class",
                           "evidence_origin", "subject_id", "target_url",
                           "observed_summary"):
            if not getattr(self, field_name):
                raise ValueError("structural descriptor requires complete identity: "
                                 + field_name)

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "node_type": self.node_type,
            "identity": self.identity,
            "derivation_rule": self.derivation_rule,
            "derivation_rule_version": self.derivation_rule_version,
            "source_reference_id": self.source_reference_id,
            "source_result_digest": self.source_result_digest,
            "evidence_class": self.evidence_class,
            "evidence_origin": self.evidence_origin,
            "subject_id": self.subject_id,
            "target_url": self.target_url,
            "observed_summary": self.observed_summary,
        }


def _record_scope(record: Mapping[str, object]) -> str:
    return str(record.get("scope_fingerprint", ""))


def _endpoint_subject(program_id: str, target_url: str) -> str:
    """Deterministic surface anchor for one target url.

    The subject is derived from the program and the target url so that a record
    binds to the same anchor the passive summary uses for that endpoint.
    """
    return "endpoint-" + sha256((program_id + "|" + target_url).encode("utf-8")).hexdigest()[:16]


def derive_recorded_request_representation(
        record: Mapping[str, object],
        scope_fingerprint: str,
        snapshot_id: str,
        subject_override: str | None = None,
        synthetic_marker: str = "",
        ) -> StructuralObservationDescriptor:
    """Project ONE admitted Phase 31 record into one structural observation.

    Re-runs the existing external classifier (the only authority for this
    source kind); it re-checks status, schema version, provenance class, record
    identity and the record fingerprint.  This function never re-verifies Phase
    31 execution, never mints authorization and never alters scope.

    ``synthetic_marker`` (spec section 32): when it equals
    :data:`SYNTHETIC_MARKER` the record is treated as an explicitly synthetic
    test fixture instead.  The Phase 31 classifier is deliberately NOT run — a
    synthetic record must never be classified as verified Phase 31 evidence —
    and the resulting descriptor carries a ``synthetic_test_only`` origin so
    synthetic and real observations stay distinguishable at the node level.

    ``scope_fingerprint`` is the pinned scope identity of the caller's
    ActiveContext.  The record's own scope digest is the 16-character prefix of
    that fingerprint, so requiring the prefix to match proves the record's scope
    IS the pinned scope before anything is projected.

    Raises ``ValueError`` on any refusal; callers must treat refusal as the
    correct outcome, never as an error to retry around.
    """
    is_synthetic = bool(synthetic_marker)
    if is_synthetic and synthetic_marker != SYNTHETIC_MARKER:
        raise ValueError(ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value)
    if is_synthetic:
        # A record that would classify as verified Phase 31 evidence cannot also
        # be synthetic; the two origins are mutually exclusive by construction.
        if (str(record.get("status", "")) == "admitted"
                and str(record.get("schema_version", ""))
                == "bbh-external-controlled-evidence-v1"):
            raise ValueError(ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value)
        source_reference = "synthetic-test-only:" + sha256(
            _canonical(dict(record))).hexdigest()[:16]
        evidence_origin = SYNTHETIC_ORIGIN
    else:
        classify_phase31_controlled_external(record)  # raises on any mismatch
        source_reference = "phase31:" + str(record["fingerprint"])
        evidence_origin = EVIDENCE_CLASS
    program_id = str(record["program_id"])
    pinned = str(scope_fingerprint or "")
    record_scope = _record_scope(record)
    if not pinned or not pinned.startswith(record_scope) or not record_scope:
        raise ValueError(ProducerRefusal.SCOPE_MISMATCH.value)
    method = str(record.get("method", "")).upper().strip()
    target_url = str(record.get("target_url", "")).strip()
    status = record.get("response_status")
    if not method:
        raise ValueError(ProducerRefusal.NO_METHOD.value)
    if not target_url:
        raise ValueError(ProducerRefusal.NO_TARGET.value)
    if status is None or str(status).strip() == "":
        raise ValueError(ProducerRefusal.NO_STATUS.value)
    status_text = str(status).strip()

    subject = subject_override or _endpoint_subject(program_id, target_url)
    # The summary records exactly what the retained record states, and equally
    # exactly what it does not: headers and body are not part of this
    # observation.  This is the observed-representation claim (spec section 11).
    observed_summary = "method=" + method + ";target=" + target_url \
        + ";status=" + status_text \
        + ";representation=method_target_status_only"

    material = {
        "schema_version": PRODUCER_SCHEMA_VERSION,
        "program_id": program_id,
        "scope_fingerprint": pinned,
        "snapshot_id": snapshot_id,
        "node_type": NODE_TYPE,
        "derivation_rule": DERIVATION_RULE,
        "derivation_rule_version": DERIVATION_RULE_VERSION,
        "synthetic": is_synthetic,
        "record_id": str(record["record_id"]),
        "evidence_result_id": str(record["evidence_result_id"]),
        "subject_id": subject,
        "observed_summary": observed_summary,
    }
    identity = "reqrep-" + sha256(_canonical(material)).hexdigest()[:16]

    return StructuralObservationDescriptor(
        program_id=program_id,
        scope_fingerprint=pinned,
        snapshot_id=snapshot_id,
        node_type=NODE_TYPE,
        identity=identity,
        derivation_rule=DERIVATION_RULE,
        derivation_rule_version=DERIVATION_RULE_VERSION,
        source_reference_id=source_reference,
        source_result_digest=str(record["evidence_result_id"]),
        evidence_class=EVIDENCE_CLASS,
        evidence_origin=evidence_origin,
        subject_id=subject,
        target_url=target_url,
        observed_summary=observed_summary,
    )


def parameter_anchor(program_id: str, endpoint_id: str, name: str) -> str:
    """Canonical identity of one parameter node on the semantic surface.

    Single-sourced here because both the structural parameter node
    (:mod:`agent.semantic_evidence_binding`) and a duplicate-binding artifact
    must name the SAME parameter, or the artifact could not suppress the gap it
    resolves.  Moving the formula here removes any chance of the two drifting.
    """
    return "param-" + sha256(_canonical({
        "program_id": program_id, "endpoint_id": endpoint_id, "name": name,
    })).hexdigest()[:16]


def derive_recorded_structure(records: Tuple[Mapping[str, object], ...],
                              scope_fingerprint: str,
                              snapshot_id: str,
                              synthetic_marker: str = "",
                              ) -> Tuple[StructuralObservationDescriptor, ...]:
    """Project a set of records; duplicate subjects refuse.

    ``synthetic_marker`` applies to every record in the set (spec section 32):
    a set is either entirely synthetic or entirely verified Phase 31 evidence,
    never mixed, because mixing would let a synthetic record ride a real one
    past the classifier.

    Two records for one endpoint are not merged: an endpoint may legitimately
    be observed under two methods, and each observation keeps its own lineage.
    A byte-identical duplicate record is refused instead, because it would add
    a second node with the same identity and no new evidence.
    """
    out, seen_identity, seen_subject_method = [], set(), set()
    for record in records:
        descriptor = derive_recorded_request_representation(
            record, scope_fingerprint, snapshot_id,
            synthetic_marker=synthetic_marker)
        if descriptor.identity in seen_identity:
            raise ValueError(ProducerRefusal.DUPLICATE.value)
        key = (descriptor.subject_id, descriptor.observed_summary)
        if key in seen_subject_method:
            raise ValueError(ProducerRefusal.DUPLICATE.value)
        seen_identity.add(descriptor.identity)
        seen_subject_method.add(key)
        out.append(descriptor)
    return tuple(sorted(out, key=lambda d: d.identity))


@dataclass(frozen=True)
class DuplicateParameterBinding:
    """A DECLARED observation of which duplicate occurrence the server bound.

    This is never inferred from response text, a parameter name, a URL or an AI
    statement (spec sections 0 and 19).  It is an explicit record, produced by an
    authorized operation or by an explicitly-marked synthetic test fixture,
    stating: the parameter name, how many occurrences were submitted, and which
    occurrence the server bound.

    ``synthetic_marker`` must be exactly :data:`SYNTHETIC_MARKER` for a synthetic
    binding and empty for a real one.  The two never mix: the marker decides the
    artifact's provenance origin and a mismatch with the record refuses.
    """

    program_id: str
    target_url: str
    parameter_name: str
    submitted_occurrences: int
    bound_occurrence: str
    record_id: str
    evidence_result_id: str
    endpoint_id: str
    synthetic_marker: str = ""

    def __post_init__(self) -> None:
        for field_name in ("program_id", "target_url", "parameter_name",
                           "bound_occurrence", "record_id", "evidence_result_id",
                           "endpoint_id"):
            if not getattr(self, field_name):
                raise ValueError("duplicate binding requires complete identity: "
                                 + field_name)
        if self.submitted_occurrences < 2:
            raise ValueError(ProducerRefusal.NOT_AN_AUTHORIZED_DUPLICATE.value)
        if self.bound_occurrence not in _BOUND_OCCURRENCES:
            raise ValueError(ProducerRefusal.AMBIGUOUS_BINDING.value)
        if self.synthetic_marker and self.synthetic_marker != SYNTHETIC_MARKER:
            raise ValueError(ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value)

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "target_url": self.target_url,
            "parameter_name": self.parameter_name,
            "submitted_occurrences": self.submitted_occurrences,
            "bound_occurrence": self.bound_occurrence,
            "record_id": self.record_id,
            "evidence_result_id": self.evidence_result_id,
            "endpoint_id": self.endpoint_id,
            "synthetic_marker": self.synthetic_marker,
        }


def _duplicate_binding_anchor(binding: DuplicateParameterBinding) -> str:
    """The candidate binding string carrying the resolved parameter anchor.

    The surface binding layer reads the anchor back out of this string to
    suppress exactly one ``duplicate_parameter_semantics_unavailable`` gap.
    """
    return ("DuplicateParameterSemantics:" + parameter_anchor(
        binding.program_id, binding.endpoint_id, binding.parameter_name))


def derive_duplicate_parameter_semantics(
        record: Mapping[str, object],
        binding: DuplicateParameterBinding,
        scope_fingerprint: str,
        snapshot_id: str,
        ) -> TrustedSemanticArtifact:
    """Project ONE admitted duplicate-request record into ONE trusted semantic.

    Fires only when the evidence contract for ``duplicate_parameter_semantics``
    is actually satisfied (spec sections 6 and 19): an admitted record whose
    request contained the duplicated key, plus a declared binding that records
    which occurrence the server bound.  Neither element alone establishes
    anything, and nothing is inferred from names, text or AI output.

    Two origins, never crossed (spec section 32):

    * ``synthetic_marker == SYNTHETIC_TEST_ONLY`` -> the artifact is a
      ``TRUSTED_TEST_FIXTURE`` with a ``synthetic-test-only:`` reference.  The
      record is NOT classified as Phase 31 evidence; a synthetic record must not
      masquerade as a real one.
    * no marker -> the record must pass the Phase 31 controlled-external
      classifier (admitted, execution-authorized, schema, fingerprint), and the
      artifact is ``RECORDED_EVIDENCE`` pinned to the caller's scope.

    ``scope_fingerprint`` is the pinned scope identity of the caller's
    ActiveContext.  The record's own scope digest is the 16-character prefix of
    that fingerprint, so requiring the prefix to match proves the record's scope
    IS the pinned scope before any semantic is bound to it.

    Raises ``ValueError`` on any refusal; callers must treat refusal as the
    correct outcome, never as an error to retry around.
    """
    if not isinstance(binding, DuplicateParameterBinding):
        raise ValueError(ProducerRefusal.NOT_AN_AUTHORIZED_DUPLICATE.value)
    program_id = str(record.get("program_id", ""))
    pinned = str(scope_fingerprint or "")
    record_scope = str(record.get("scope_fingerprint", ""))

    # Identity agreement between the binding and the record it cites: a binding
    # quoting another program's record establishes nothing here.
    if (program_id != binding.program_id
            or str(record.get("record_id", "")) != binding.record_id
            or str(record.get("evidence_result_id", "")) != binding.evidence_result_id
            or str(record.get("target_url", "")).strip() != binding.target_url):
        raise ValueError(ProducerRefusal.BINDING_RECORD_MISMATCH.value)

    is_synthetic = binding.synthetic_marker == SYNTHETIC_MARKER
    if is_synthetic:
        # A synthetic record must never be presented as Phase 31 evidence.
        if str(record.get("status", "")) == "admitted" or str(
                record.get("schema_version", "")) == "bbh-external-controlled-evidence-v1":
            raise ValueError(ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value)
        source = TrustedSemanticSource.TRUSTED_TEST_FIXTURE
        provenance_reference = "synthetic-test-only:" + sha256(
            _canonical(binding.to_dict())).hexdigest()[:16]
    else:
        # A real record must be verified Phase 31 evidence and must not carry
        # the synthetic marker, which would be a forgery of its own origin.
        if str(record.get("synthetic_marker", "")):
            raise ValueError(ProducerRefusal.SYNTHETIC_ORIGIN_CONFLICT.value)
        classify_phase31_controlled_external(record)  # raises on any mismatch
        source = TrustedSemanticSource.RECORDED_EVIDENCE
        provenance_reference = "phase31:" + str(record["fingerprint"])

    if not pinned or not record_scope or not pinned.startswith(record_scope):
        raise ValueError(ProducerRefusal.SCOPE_MISMATCH.value)

    candidate_binding = _duplicate_binding_anchor(binding)
    evidence_ids = tuple(sorted({binding.record_id, binding.evidence_result_id}))
    artifact_id = semantic_artifact_id(
        program_id, candidate_binding, SemanticType.DUPLICATE_PARAMETER_SEMANTICS,
        evidence_ids)
    return TrustedSemanticArtifact(
        artifact_id, program_id, candidate_binding, DUPLICATE_CAPABILITY,
        SemanticType.DUPLICATE_PARAMETER_SEMANTICS, evidence_ids,
        provenance_reference, source, pinned, SemanticStatus.RECORDED)
