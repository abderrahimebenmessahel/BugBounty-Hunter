"""Formal semantic vocabulary contract (Semantic Capability Completion Phase).

The real controlled campaign proved that ``PATTERN_LIBRARY`` requires node
types that no production producer emits: 12 distinct strings were absent from
the reachable vocabulary, so all 8 patterns were blocked and the campaign
correctly produced zero correlations.  This module is the *contract* that makes
that fact explicit, machine-checkable and auditable instead of implicit.

For every semantic type the correlation library requires it records:

* the exact meaning, and explicitly what it does NOT mean,
* the minimum evidence that may establish it,
* which evidence origins are acceptable and which inferences are forbidden,
* the deterministic derivation rule and its version,
* the provenance / scope / snapshot binding the rule requires,
* negative cases, ambiguity behaviour and the fail-closed behaviour,
* which of the six evidence source categories may produce it,
* whether a live authorized operation is required and which capability,
* whether the result is a trusted semantic or merely a structural observation,
* the A-F classification and the honest producer status.

Design rules enforced here (spec sections 0, 3, 17, 32):

* A type is never added to the vocabulary merely because a pattern requires it.
* A producer is never declared for a type whose evidence cannot honestly
  establish it; such a type stays ``EVIDENCE_REQUIRED`` or ``DESIGN_ONLY``.
* Names, paths, filenames and AI text are never acceptable evidence sources.
* The contract is self-validating: ``validate_vocabulary()`` fails closed if it
  drifts from ``PATTERN_LIBRARY``, ``SemanticType`` or ``STRUCTURAL_FACT_TYPES``.

No network, no DNS, no sockets, no credentials, no AI providers, no execution.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from typing import Dict, FrozenSet, Tuple

CONTRACT_SCHEMA_VERSION = "bbh-semantic-vocabulary-contract-v1"
CONTRACT_POLICY_VERSION = "evidence-bound-vocabulary-v1"
DERIVATION_RULE_VERSION = "vocabulary-contract-v1"


class EvidenceOrigin(str, Enum):
    """The six evidence source categories a type may be derived from."""

    RETAINED_HTTP_RESPONSE = "retained_http_response"
    REQUEST_EVIDENCE = "request_evidence"
    AUTHORIZED_METHOD_BEHAVIOR = "authorized_method_behavior"
    STRUCTURED_APPLICATION_EVIDENCE = "structured_application_evidence"
    HUMAN_DECLARED_ARTIFACT = "human_declared_artifact"
    DERIVED_FROM_TRUSTED_SEMANTIC = "derived_from_trusted_semantic"


class TypeClassification(str, Enum):
    """Spec section 4 classification; exactly one per type."""

    A_RETAINED = "A_derivable_from_already_retained_evidence"
    B_EXTRACTOR = "B_requires_new_deterministic_extractor"
    C_OPERATION = "C_requires_new_authorized_operation"
    D_HUMAN_DECLARED = "D_human_declared_independently_verifiable"
    E_DESIGN_ONLY = "E_design_only_not_currently_safe_to_derive"
    F_UNNECESSARY = "F_unnecessary_should_be_removed_from_pattern"


class ProducerStatus(str, Enum):
    """Spec section 29 explicit statuses."""

    IMPLEMENTED = "IMPLEMENTED"
    EXPERIMENT_READY = "EXPERIMENT-READY"
    EVIDENCE_REQUIRED = "EVIDENCE-REQUIRED"
    DESIGN_ONLY = "DESIGN-ONLY"
    BLOCKED = "BLOCKED"
    NOT_AUTHORIZED = "NOT-AUTHORIZED"


# Evidence sources that never establish a security semantic.  These are the
# explicit prohibitions from spec sections 8-15 and the architectural principle
# in section 0: naming, URL shape, filename, UI label and AI text are structure
# or opinion, never behaviour.
FORBIDDEN_INFERENCE_SOURCES: Tuple[str, ...] = (
    "path_shape",              # /{id}, /:user_id, /account/123 are structural only
    "parameter_name",          # url, callback, webhook, redirect, uri, endpoint
    "query_key_text",          # a key occurring twice in source text is not behaviour
    "response_header_name",    # a header name is not a behavioural claim
    "ui_label",                # role names and labels are not authorization context
    "javascript_filename",     # an asset name is not a capability
    "ai_statement",            # AI proposes; deterministic evidence establishes
    "unauthenticated_observation",  # an anonymous GET cannot establish principal scope
)


@dataclass(frozen=True)
class SemanticTypeContract:
    """One vocabulary entry: what the type means and what may prove it."""

    semantic_type: str
    required_by: Tuple[str, ...]
    meaning: str
    does_not_mean: str
    minimum_evidence: Tuple[str, ...]
    acceptable_evidence_sources: Tuple[EvidenceOrigin, ...]
    unacceptable_inference_sources: Tuple[str, ...]
    derivation_rule: str
    derivation_rule_version: str
    provenance_requirements: Tuple[str, ...]
    scope_requirements: str
    snapshot_requirements: str
    negative_cases: Tuple[str, ...]
    ambiguity_behavior: str
    fail_closed_behavior: str
    derivable_from: Dict[str, bool] = field(default_factory=dict)
    live_operation_required: bool = False
    operation_capability: str = "none"
    result_kind: str = "structural_observation"
    classification: TypeClassification = TypeClassification.E_DESIGN_ONLY
    producer_status: ProducerStatus = ProducerStatus.DESIGN_ONLY
    blockers: Tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "semantic_type": self.semantic_type,
            "required_by": list(self.required_by),
            "meaning": self.meaning,
            "does_not_mean": self.does_not_mean,
            "minimum_evidence": list(self.minimum_evidence),
            "acceptable_evidence_sources": [s.value for s in self.acceptable_evidence_sources],
            "unacceptable_inference_sources": list(self.unacceptable_inference_sources),
            "derivation_rule": self.derivation_rule,
            "derivation_rule_version": self.derivation_rule_version,
            "provenance_requirements": list(self.provenance_requirements),
            "scope_requirements": self.scope_requirements,
            "snapshot_requirements": self.snapshot_requirements,
            "negative_cases": list(self.negative_cases),
            "ambigu_behavior": self.ambiguity_behavior,
            "fail_closed_behavior": self.fail_closed_behavior,
            "derivable_from": dict(self.derivable_from),
            "live_operation_required": self.live_operation_required,
            "operation_capability": self.operation_capability,
            "result_kind": self.result_kind,
            "classification": self.classification.value,
            "producer_status": self.producer_status.value,
            "blockers": list(self.blockers),
        }

    def contract_id(self) -> str:
        """Content-addressed contract identity (deterministic, no randomness)."""
        from agent.offline_snapshots import _canonical
        raw = "|".join((CONTRACT_SCHEMA_VERSION, self.semantic_type,
                        self.classification.value, self.producer_status.value,
                        self.derivation_rule, self.derivation_rule_version))
        return "svoc-" + sha256(raw.encode("utf-8")).hexdigest()[:16]


def _sources(*names: str) -> Tuple[EvidenceOrigin, ...]:
    return tuple(EvidenceOrigin(n) for n in names)


_SIX = lambda a=False, b=False, c=False, d=False, e=False, f=False: {
    "retained_http_response": a, "request_evidence": b,
    "authorized_method_behavior": c, "structured_application_evidence": d,
    "human_declared_artifact": e, "derived_from_trusted_semantic": f,
}


# ---------------------------------------------------------------------------
# The vocabulary.  Order is irrelevant; consumers sort canonically.
# ---------------------------------------------------------------------------

_PARAMETER = SemanticTypeContract(
    semantic_type="parameter",
    required_by=("duplicate_parameter",),
    meaning="A query parameter name was observed in a retained same-origin link.  "
            "This is observed structure of the surface, nothing more.",
    does_not_mean="It does not mean the parameter is processed server-side, that it is "
                  "mutable, that it selects an object, or that it carries any security "
                  "semantic.",
    minimum_evidence=("one retained observed link containing the query key",),
    acceptable_evidence_sources=_sources("retained_http_response"),
    unacceptable_inference_sources=("ai_statement",),
    derivation_rule="parameter_presence_from_retained_query",
    derivation_rule_version="semantic-binding-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "source_reference_id", "source_result_digest"),
    scope_requirements="pinned ActiveContext scope_fingerprint; cross-scope refused",
    snapshot_requirements="one pinned snapshot id; cross-snapshot refused",
    negative_cases=("empty query string", "cross-program link", "cross-scope link"),
    ambiguity_behavior="A key present in multiple links yields one parameter node; "
                       "presence is not multiplicity semantics.",
    fail_closed_behavior="A link without a resolvable source reference refuses rather "
                         "than emitting an unbound parameter.",
    derivable_from=_SIX(a=True),
    live_operation_required=False,
    operation_capability="none",
    result_kind="structural_observation",
    classification=TypeClassification.A_RETAINED,
    producer_status=ProducerStatus.IMPLEMENTED,
    blockers=(),
)

_REQUEST_REPRESENTATION = SemanticTypeContract(
    semantic_type="request_representation",
    required_by=("duplicate_parameter",),
    meaning="The observed representation of one controlled request and its response: "
            "method, target URL and response status as retained in an admitted Phase 31 "
            "external evidence record.  This records WHAT was observed, not what the "
            "server did with it.",
    does_not_mean="It does not mean the full representation (all headers and body) is "
                  "retained, and it does not establish how the server interprets the "
                  "representation.  Observed representation is explicitly distinct from "
                  "observed server behaviour (spec section 11).",
    minimum_evidence=("one admitted Phase 31 controlled external evidence record",
                      "the record's method, target_url and response_status",
                      "pinned scope prefix match against the caller's ActiveContext"),
    acceptable_evidence_sources=_sources("retained_http_response", "request_evidence"),
    unacceptable_inference_sources=("path_shape", "parameter_name", "query_key_text",
                                    "ui_label", "ai_statement"),
    derivation_rule="recorded_request_representation_from_admitted_record",
    derivation_rule_version="recorded-representation-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "phase31 record fingerprint", "evidence_result_id",
                             "controlled_request_id", "mission_id", "authorization_id"),
    scope_requirements="the record's 16-char scope digest must prefix the pinned "
                       "64-char scope_fingerprint, proving identical scope",
    snapshot_requirements="the record must belong to the pinned snapshot's operation",
    negative_cases=("record not admitted", "record without method",
                    "unsupported method with no recorded-representation contract",
                    "foreign scope", "foreign program", "tampered record fingerprint"),
    ambiguity_behavior="One record yields exactly one representation node keyed to its "
                       "endpoint; a second record for the same endpoint yields a second "
                       "node rather than merging, so each observation keeps its lineage.",
    fail_closed_behavior="Any verifier mismatch, missing field or scope divergence "
                         "refuses and no representation node is emitted.",
    derivable_from=_SIX(a=True, b=True),
    live_operation_required=False,
    operation_capability="none",
    result_kind="structural_observation",
    classification=TypeClassification.B_EXTRACTOR,
    producer_status=ProducerStatus.IMPLEMENTED,
    blockers=(),
)

_OBJECT_IDENTIFIER = SemanticTypeContract(
    semantic_type="object_identifier",
    required_by=("object_principal_differential",),
    meaning="A value observed to select a resource object whose content varies by "
            "principal.  Establishing it requires evidence that the same value "
            "addresses an object and that access to that object is principal-scoped.",
    does_not_mean="A path segment that looks like an identifier is NOT an object "
                  "identifier: /{id}, /:user_id, /account/123 are structural only "
                  "(spec section 8).  Neither is a parameter named id, user or account.",
    minimum_evidence=("two controlled observations of the same object value under "
                      "different principals, with differing authorized content",
                      "or one controlled observation plus a human-declared artifact "
                      "independently validated against the same differential evidence"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("path_shape", "parameter_name", "ui_label",
                                    "ai_statement", "unauthenticated_observation"),
    derivation_rule="differential_object_identity_from_authorized_pair",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "both observations' source_result_id and digest",
                             "distinct authorization identities per principal"),
    scope_requirements="both observations must share one pinned scope; a cross-scope "
                       "pair establishes nothing",
    snapshot_requirements="both observations under one pinned snapshot",
    negative_cases=("path-shaped identifier only", "single-principal observation",
                    "identical responses under distinct principals",
                    "parameter named id without behavioural evidence"),
    ambiguity_behavior="A value that selects the same content for every principal is a "
                       "structural key, not an object identifier; the type is refused.",
    fail_closed_behavior="Without a complete differential pair the type stays an "
                         "evidence requirement and is never emitted.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_principal_object_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized differential operation; the bounded "
              "capability contract is defined but must not be executed in this phase"),
)

_AUTHORIZATION_CONTEXT = SemanticTypeContract(
    semantic_type="authorization_context",
    required_by=("privilege_differential", "workflow_authorization"),
    meaning="Observed evidence that access to a resource is decided by principal "
            "identity or role, established by a behavioural difference between two "
            "authorized principals on the same target.",
    does_not_mean="An endpoint name, a UI role label, a role string in a response, or "
                  "the presence of an authorization header is NOT authorization context "
                  "(spec section 9).  Identity, principal, role, authorization context "
                  "and resource relationship are distinct concepts and none implies "
                  "another.",
    minimum_evidence=("a controlled differential pair: same target, two principals, "
                      "differing authorized outcome",
                      "both requests under separately authorized operations"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("path_shape", "parameter_name", "ui_label",
                                    "response_header_name", "ai_statement",
                                    "unauthenticated_observation"),
    derivation_rule="differential_authorization_context_from_authorized_pair",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "both observations' source_result_id and digest",
                             "distinct approval and authorization references"),
    scope_requirements="one pinned scope for the whole pair",
    snapshot_requirements="one pinned snapshot for the whole pair",
    negative_cases=("role label without behaviour", "403 on one principal only",
                    "identical outcomes", "inferred from endpoint naming"),
    ambiguity_behavior="A differing status code alone is insufficient: the difference "
                       "must be in authorized content, not in request validity.",
    fail_closed_behavior="A partial or single-principal observation produces an evidence "
                         "requirement, never an authorization context.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_principal_differential_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized differential operation; defined but "
              "not executed in this phase"),
)

_FIELD_SEMANTICS = SemanticTypeContract(
    semantic_type="field_semantics",
    required_by=("mutation_field_semantics",),
    meaning="Evidence that a submitted field is interpreted server-side and changes "
            "server-side state.  Field existence, field mutability, server-side "
            "interpretation and authorization sensitivity are four separate claims; "
            "only the third establishes this type (spec section 10).",
    does_not_mean="The presence of a JSON key in a request or response is NOT field "
                  "semantics.  A field that is echoed but not interpreted establishes "
                  "nothing.",
    minimum_evidence=("one authorized request containing the field",
                      "a response or subsequent observation proving the field changed "
                      "server-side state"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "structured_application_evidence",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("parameter_name", "query_key_text", "path_shape",
                                    "ui_label", "ai_statement"),
    derivation_rule="field_interpretation_from_authorized_mutation",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "mutation observation source_result_id and digest",
                             "state-change observation source_result_id and digest"),
    scope_requirements="mutation and state-change observations under one pinned scope",
    snapshot_requirements="one pinned snapshot spanning both observations",
    negative_cases=("field present but echoed unchanged", "field rejected by schema",
                    "field present in a GET response only", "arbitrary JSON key"),
    ambiguity_behavior="A field that changes only the requesting principal's own state "
                       "is not mass-assignment evidence; the type records interpretation "
                       "only, and the capability claim stays separate.",
    fail_closed_behavior="No state-change observation means no field semantics; an "
                         "evidence requirement is emitted instead.",
    derivable_from=_SIX(c=True, d=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_mutation_field_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an authorized mutation observation plus a state-change "
              "observation; defined but not executed in this phase"),
)

_DUPLICATE_PARAMETER_SEMANTICS = SemanticTypeContract(
    semantic_type="duplicate_parameter_semantics",
    required_by=("duplicate_parameter",),
    meaning="Observed server behaviour when the same query key occurs more than once in "
            "one request: which occurrence the server binds.  This is behaviour, not "
            "text (spec section 11).",
    does_not_mean="Seeing a duplicated key in source text, in a URL template, or in a "
                  "request that was never issued is NOT evidence of server behaviour.  "
                  "Observed representation is distinct from observed server behaviour.",
    minimum_evidence=("one authorized request containing the duplicated key",
                      "a response that reveals which occurrence the server bound"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("query_key_text", "parameter_name", "path_shape",
                                    "ai_statement"),
    derivation_rule="duplicate_binding_from_authorized_duplicate_request",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "duplicate request source_result_id and digest",
                             "response observation source_result_id and digest"),
    scope_requirements="one pinned scope for request and response",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("duplicate key in source text only", "server ignores duplicates",
                    "duplicate rejected as malformed", "single occurrence only"),
    ambiguity_behavior="If the response does not distinguish which occurrence was bound, "
                       "the evidence is insufficient and the type is refused.",
    fail_closed_behavior="Text-only duplicates produce an evidence requirement and never "
                         "a duplicate-parameter semantic.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_duplicate_parameter_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized duplicate-parameter observation; "
              "defined but not executed in this phase"),
)

_DUPLICATE_BINDING_DIFFERENTIAL = SemanticTypeContract(
    semantic_type="duplicate_binding_differential",
    required_by=(),
    meaning="Whether a duplicated query key binds positionally or by value, "
            "established by comparing two authorized responses to the same "
            "canonical target with the two occurrences swapped (spec "
            "section 11: behaviour, not text).",
    does_not_mean="Two identical requests establish nothing: the differential "
                  "requires two DISTINCT input orderings on the same target. "
                  "A single response cannot establish a binding differential.",
    minimum_evidence=("two authorized requests with the occurrences swapped",
                      "the two responses' derived observation facts",
                      "the comparison verdict between them"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("query_key_text", "parameter_name",
                                    "path_shape", "ai_statement"),
    derivation_rule="duplicate_binding_differential_from_swapped_pair",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "both requests' source_result_id and digest",
                             "both responses' observation ids"),
    scope_requirements="one pinned scope for both requests",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("identical requests", "single occurrence only",
                    "server ignores duplicates",
                    "response cannot distinguish the bound occurrence"),
    ambiguity_behavior="If either response cannot distinguish the bound "
                       "occurrence, the comparison is INDETERMINATE and the "
                       "type is refused.",
    fail_closed_behavior="Text-only duplicates produce an evidence requirement "
                         "and never a duplicate-binding differential.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_duplicate_binding_differential",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires two explicitly authorized swapped requests plus their "
              "derived response observations; defined but not executed in "
              "this phase"),
)

_REFLECTION_CONTEXT_SEMANTICS = SemanticTypeContract(
    semantic_type="reflection_context_semantics",
    required_by=(),
    meaning="Whether a query value the campaign's own differential observed "
            "to change the response's length by exactly its own length is "
            "rendered into an executable context by the endpoint, "
            "established by one bounded benign marker compared against "
            "that baseline (spec section 11: behaviour, not text).",
    does_not_mean="A length change alone establishes reflection, not its "
                  "context: a value may be reflected into an escaped or "
                  "text-only position.  A marker that does not change the "
                  "derived structure establishes no context at all.",
    minimum_evidence=("a value differential whose length change equals the "
                      "input's own length difference",
                      "one authorized request carrying the benign marker",
                      "the response's derived observation facts"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("query_key_text", "parameter_name",
                                    "path_shape", "ai_statement"),
    derivation_rule="reflection_context_from_length_matching_delta",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "the baseline and marker requests' source_result_ids",
                             "both responses' observation ids"),
    scope_requirements="one pinned scope for both requests",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("marker absent from the response",
                    "length change unrelated to the marker's own length",
                    "response is not a document the marker could render in"),
    ambiguity_behavior="If the marker request's derived facts cannot "
                       "distinguish a rendered from an escaped reflection, "
                       "the verdict is INDETERMINATE and the type is refused.",
    fail_closed_behavior="A length change with no marker request produces an "
                         "evidence requirement and never a reflection "
                         "context; the marker is never a payload that "
                         "executes on retrieval.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_reflection_context_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires one explicitly authorized benign-marker request on "
              "an endpoint whose value differential already matched the "
              "input's length; defined but not executed in this phase"),
)

_EVIDENCE_PARAMETER_SEMANTICS = SemanticTypeContract(
    semantic_type="evidence_parameter_semantics",
    required_by=(),
    meaning="Observed server behaviour when a query key that the campaign's own "
            "retained response evidence observed the application passing is "
            "duplicated in one request: which occurrence the server binds.  The "
            "key and its path come from the campaign's evidence, not from the "
            "operator's choice (spec section 11: behaviour, not text).",
    does_not_mean="A key named anywhere other than the campaign's retained "
                  "observed-link evidence (an operator guess, a documentation "
                  "name, source text) is NOT an evidence parameter.  Neither is "
                  "an evidence-named key whose request was never issued.",
    minimum_evidence=("the retained observation naming the key and its path",
                      "one authorized request containing the duplicated key",
                      "a response that reveals which occurrence the server bound"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("query_key_text", "parameter_name", "path_shape",
                                    "ai_statement"),
    derivation_rule="duplicate_binding_from_evidence_named_parameter",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "the retained observation id and source set digest",
                             "duplicate request source_result_id and digest",
                             "response observation source_result_id and digest"),
    scope_requirements="one pinned scope for request and response",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("key not named by retained evidence", "server ignores duplicates",
                    "duplicate rejected as malformed", "single occurrence only"),
    ambiguity_behavior="If the response does not distinguish which occurrence was bound, "
                       "the evidence is insufficient and the type is refused.",
    fail_closed_behavior="A derivation without the evidence-named provenance produces an "
                         "evidence requirement and never an evidence-parameter semantic.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_evidence_parameter_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized evidence-parameter observation whose "
              "inputs the derivation traced to retained evidence; defined but not "
              "executed in this phase"),
)

_WORKFLOW_STATE = SemanticTypeContract(
    semantic_type="workflow_state",
    required_by=("workflow_authorization",),
    meaning="A distinct state of an application workflow that the application itself "
            "recognizes and enforces, established by observing state-specific behaviour.",
    does_not_mean="A UI label, a URL path segment, a status string in a page, or a "
                  "step name is NOT workflow state (spec section 12).  A static "
                  "description of a state is not the state.",
    minimum_evidence=("an authorized observation whose response is only reachable in "
                      "one workflow state",
                      "and a second observation proving the state is enforced, not "
                      "merely named"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "structured_application_evidence",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("ui_label", "path_shape", "parameter_name",
                                    "ai_statement"),
    derivation_rule="workflow_state_from_state_specific_response",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "state-specific observation source_result_id and digest"),
    scope_requirements="one pinned scope for every state observation",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("UI step label only", "state named in a static page",
                    "state reachable regardless of workflow position"),
    ambiguity_behavior="If the observation cannot distinguish the enforced state from a "
                       "merely named one, the evidence is insufficient.",
    fail_closed_behavior="Static descriptions produce an evidence requirement, never a "
                         "workflow state.",
    derivable_from=_SIX(c=True, d=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_workflow_state_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an authorized workflow-state observation; defined but not "
              "executed in this phase"),
)

_STATE_TRANSITION = SemanticTypeContract(
    semantic_type="state_transition",
    required_by=("workflow_authorization", "bounded_race"),
    meaning="An observed, application-acknowledged transition from one workflow state "
            "to another, produced by an authorized request whose effect is independently "
            "observable.",
    does_not_mean="A link between two pages is not a transition.  A declared intent to "
                  "change state is not a transition.  Only observed before/after state "
                  "evidence counts (spec section 12).",
    minimum_evidence=("an authorized request that transitions the workflow",
                      "a before-state observation and an after-state observation"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("ui_label", "path_shape", "ai_statement"),
    derivation_rule="state_transition_from_before_after_pair",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "transition request source_result_id and digest",
                             "before and after observation identities"),
    scope_requirements="before, transition and after under one pinned scope",
    snapshot_requirements="one pinned snapshot spanning the whole sequence",
    negative_cases=("page-to-page link", "declared intent only",
                    "after-state not observable"),
    ambiguity_behavior="If the after-state is indistinguishable from the before-state, no "
                       "transition is established.",
    fail_closed_behavior="Missing before/after evidence leaves the type as a research "
                         "requirement.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_state_transition_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an authorized before/after observation pair; defined but not "
              "executed in this phase"),
)

_RACE_BUDGET = SemanticTypeContract(
    semantic_type="race_budget",
    required_by=("bounded_race",),
    meaning="A legitimate, explicitly bounded operation model for a concurrency "
            "hypothesis: the exact number of parallel requests, the single state "
            "transition they target, and the bounded observation that decides the "
            "outcome.",
    does_not_mean="Endpoint existence, a state-changing request, or any unbounded "
                  "concurrency is not a race budget (spec section 13).  No autonomous "
                  "race testing, no uncontrolled parallel requests, no concurrency "
                  "campaign.",
    minimum_evidence=("an authorized, bounded, single-purpose parallel observation",
                      "an explicit request budget fixed in advance",
                      "a deterministic outcome observation"),
    acceptable_evidence_sources=_sources("authorized_method_behavior"),
    unacceptable_inference_sources=("path_shape", "ui_label", "ai_statement"),
    derivation_rule="bounded_race_budget_from_authorized_burst",
    derivation_rule_version="not-defined-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "burst operation authorization with fixed max_requests",
                             "every request's source_result_id and digest"),
    scope_requirements="one pinned scope for the entire burst",
    snapshot_requirements="one pinned snapshot for the entire burst",
    negative_cases=("state-changing endpoint without a burst model",
                    "unbounded parallel requests", "no outcome observation"),
    ambiguity_behavior="A burst whose outcome observation is absent establishes no "
                       "budget, only requests.",
    fail_closed_behavior="Without a bounded, pre-authorized burst model the type is "
                         "refused; no race hypothesis may be produced.",
    derivable_from=_SIX(c=True),
    live_operation_required=True,
    operation_capability="controlled_bounded_race_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.E_DESIGN_ONLY,
    producer_status=ProducerStatus.DESIGN_ONLY,
    blockers=("spec section 21: the bounded-burst capability contract exists but no "
              "authorized burst observation exists; no live concurrency is permitted "
              "and the producer stays unwritten until legitimate authorized evidence "
              "appears"),
)

_CALLBACK_INPUT = SemanticTypeContract(
    semantic_type="callback_input",
    required_by=("server_side_fetch",),
    meaning="Observed evidence that the application interprets a submitted value as an "
            "input it uses to make or validate a server-side fetch or callback.",
    does_not_mean="A parameter named url, callback, webhook, redirect, endpoint or uri "
                  "is NOT callback input (spec section 14).  A name is a name.",
    minimum_evidence=("an authorized request submitting the candidate value",
                      "an observation that the server acted on the submitted value"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("parameter_name", "query_key_text", "ui_label",
                                    "ai_statement"),
    derivation_rule="callback_input_from_authorized_submission_and_effect",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "submission source_result_id and digest",
                             "effect observation source_result_id and digest"),
    scope_requirements="submission and effect under one pinned scope",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("parameter named url with no observed effect",
                    "value reflected but not fetched", "client-side redirect only"),
    ambiguity_behavior="An effect attributable to a different submitted value is not "
                       "evidence for this one.",
    fail_closed_behavior="Name-only candidates produce an evidence requirement; any "
                         "future validation must stay non-pivoting and non-credentialed.",
    derivable_from=_SIX(c=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_callback_input_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized, non-pivoting, non-credentialed "
              "callback observation; defined but not executed in this phase"),
)

_SERVER_SIDE_FETCH_SEMANTICS = SemanticTypeContract(
    semantic_type="server_side_fetch_semantics",
    required_by=("server_side_fetch",),
    meaning="Observed evidence that the application performed a server-side fetch as a "
            "result of a submitted value, established by an authorized, bounded, "
            "non-pivoting observation.",
    does_not_mean="A redirect, a client-side navigation, or a fetched static asset is not "
                  "server-side fetch semantics.  No internal-network scanning, no "
                  "metadata-service probing, no SSRF exploitation (spec section 14).",
    minimum_evidence=("an authorized request carrying the candidate fetch input",
                      "an observation attributable to the server's own fetch behaviour"),
    acceptable_evidence_sources=_sources("authorized_method_behavior"),
    unacceptable_inference_sources=("parameter_name", "response_header_name",
                                    "ai_statement"),
    derivation_rule="server_side_fetch_from_authorized_input_and_effect",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "input request source_result_id and digest",
                             "fetch-effect observation source_result_id and digest"),
    scope_requirements="one pinned scope for input and effect",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("client-side redirect", "static asset fetch",
                    "effect without a server-side attribution"),
    ambiguity_behavior="An effect with an alternative client-side explanation is "
                       "insufficient evidence.",
    fail_closed_behavior="Ambiguous effects refuse the type and emit an evidence "
                         "requirement instead.",
    derivable_from=_SIX(c=True),
    live_operation_required=True,
    operation_capability="controlled_server_side_fetch_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized, bounded, non-pivoting fetch "
              "observation; defined but not executed in this phase"),
)

_GRAPHQL_MUTATION = SemanticTypeContract(
    semantic_type="graphql_mutation",
    required_by=("graphql_mutation",),
    meaning="An observed GraphQL mutation operation: the endpoint, the operation name, "
            "and that the server executed a write rather than a read.",
    does_not_mean="The string graphql in a URL, path or script name is NOT a mutation "
                  "(spec section 15).  A query operation is not a mutation.",
    minimum_evidence=("an authorized GraphQL request whose operation is a mutation",
                      "a response or observation proving the write was executed"),
    acceptable_evidence_sources=_sources("authorized_method_behavior",
                                         "structured_application_evidence"),
    unacceptable_inference_sources=("path_shape", "javascript_filename", "parameter_name",
                                    "ai_statement"),
    derivation_rule="graphql_mutation_from_authorized_operation",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "mutation request source_result_id and digest",
                             "execution observation source_result_id and digest"),
    scope_requirements="one pinned scope for request and execution evidence",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("graphql string in a URL", "query operation only",
                    "introspection without a mutation", "rejected mutation"),
    ambiguity_behavior="An operation whose write effect is unobservable is treated as a "
                       "read and the type is refused.",
    fail_closed_behavior="No authorized mutation execution means no mutation semantic; "
                         "an evidence requirement is emitted instead.",
    derivable_from=_SIX(c=True, d=True),
    live_operation_required=True,
    operation_capability="controlled_graphql_mutation_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized GraphQL mutation observation; defined "
              "but not executed in this phase"),
)

_GRAPHQL_INPUT_DEFINITION = SemanticTypeContract(
    semantic_type="graphql_input_definition",
    required_by=("graphql_mutation",),
    meaning="A GraphQL input type definition obtained as evidence: the field set an "
            "input object accepts, from a schema the application itself served.",
    does_not_mean="A guessed field list, an AI-proposed input shape, or a JSON payload "
                  "seen in a request is not an input definition.  Autonomous "
                  "introspection of arbitrary targets is forbidden (spec section 15).",
    minimum_evidence=("an authorized acquisition of schema evidence containing the input "
                      "type definition",
                      "the definition must be attributable to the application's own schema"),
    acceptable_evidence_sources=_sources("structured_application_evidence",
                                         "authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("ai_statement", "parameter_name", "query_key_text",
                                    "path_shape"),
    derivation_rule="graphql_input_definition_from_schema_evidence",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "schema evidence source_result_id and digest",
                             "attribution of the schema to the application"),
    scope_requirements="schema evidence must come from the pinned scope's own assets",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("AI-proposed field list", "schema from a third-party project",
                    "schema not attributable to the application"),
    ambiguity_behavior="A partial schema yields only the definitions it contains; "
                       "nothing is inferred about absent fields.",
    fail_closed_behavior="Schema evidence without attribution refuses the type and "
                         "records an evidence requirement.",
    derivable_from=_SIX(b=True, c=True, d=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_graphql_schema_acquisition",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires explicitly authorized schema evidence acquisition; defined but "
              "not executed in this phase; no autonomous introspection"),
)

_OPENAPI_SCHEMA_DOCUMENT = SemanticTypeContract(
    semantic_type="openapi_schema_document",
    required_by=("openapi_schema",),
    meaning="An OpenAPI/Swagger schema document obtained as evidence from the "
            "application's own schema resource under an authorized credential, "
            "recording the endpoints and response fields the program documents.",
    does_not_mean="A guessed endpoint list, a third-party API description or an "
                  "AI-proposed API shape is not the application's schema "
                  "document.  Autonomous introspection of arbitrary targets is "
                  "forbidden (spec section 15).",
    minimum_evidence=("an authorized GET acquisition of the schema document",
                      "the document must be attributable to the application's "
                      "own schema resource",
                      "the acquisition must run under a legitimate credential "
                      "supplied by the operator"),
    acceptable_evidence_sources=_sources("structured_application_evidence",
                                         "authorized_method_behavior",
                                         "human_declared_artifact"),
    unacceptable_inference_sources=("ai_statement", "parameter_name", "query_key_text",
                                    "path_shape"),
    derivation_rule="openapi_schema_document_from_authorized_evidence",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "schema evidence source_result_id and digest",
                             "attribution of the schema to the application",
                             "credential principal identity for the acquisition"),
    scope_requirements="schema evidence must come from the pinned scope's own assets",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("AI-proposed endpoint list", "schema from a third-party project",
                    "schema not attributable to the application",
                    "schema acquired without an authorized credential"),
    ambiguity_behavior="A partial schema yields only the paths it contains; "
                       "nothing is inferred about absent endpoints.",
    fail_closed_behavior="Schema evidence without attribution, or without an "
                         "authorized credential, refuses the type and records "
                         "an evidence requirement.",
    derivable_from=_SIX(b=True, c=True, d=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_openapi_schema_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized schema acquisition under a "
              "legitimate operator-supplied credential; defined but not "
              "executed in this phase; no autonomous introspection"),
)

_ENDPOINT_AUTHORIZATION_SHAPE = SemanticTypeContract(
    semantic_type="endpoint_authorization_shape",
    # Consumed by the single-node authenticated_resource_authorization
    # pattern: the observation is the whole evidence parcel.  required_by is
    # derived from PATTERN_LIBRARY and must stay exact.
    required_by=("authenticated_resource_authorization",),
    meaning="The authorization semantics one program-documented endpoint "
            "exhibits for the caller, observed as a read-only GET under the "
            "operator's own credential: which of the caller's own resources "
            "the endpoint returns, and whether a resource identifier selects "
            "caller-scoped content.",
    does_not_mean="A guessed or fuzzed endpoint response is not this type.  "
                  "Only endpoints the program itself documents (its schema, "
                  "its developer console) qualify, and only the caller's own "
                  "resources may be requested.  Another user's resource is "
                  "never requested to establish this type.",
    minimum_evidence=("an authorized GET of a program-documented endpoint",
                      "the endpoint must be named by the program's own "
                      "documentation, not discovered by crawling",
                      "the acquisition must run under the operator's own "
                      "credential through the sanctioned lease path",
                      "only the caller's own resource identifiers, obtained "
                      "legitimately from the caller's own account"),
    acceptable_evidence_sources=_sources("structured_application_evidence",
                                         "authorized_method_behavior"),
    unacceptable_inference_sources=("ai_statement", "parameter_name",
                                    "query_key_text", "path_shape"),
    derivation_rule="endpoint_authorization_shape_from_authorized_observation",
    derivation_rule_version="evidence-required-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "evidence source_result_id and digest",
                             "credential principal identity for the "
                             "observation",
                             "the documented endpoint template the "
                             "observation targets"),
    scope_requirements="the endpoint must belong to the pinned scope's own "
                       "assets; cross-program or out-of-scope endpoints are "
                       "refused",
    snapshot_requirements="one pinned snapshot",
    negative_cases=("endpoint guessed rather than program-documented",
                    "another user's resource identifier requested",
                    "observation without an authorized credential",
                    "endpoint outside the pinned scope"),
    ambiguity_behavior="One observation yields the authorization semantics of "
                       "exactly one endpoint for exactly one caller; nothing "
                       "is inferred about other endpoints or other callers.",
    fail_closed_behavior="An observation without an authorized credential, or "
                         "naming an endpoint the program does not document, "
                         "refuses the type and records an evidence "
                         "requirement.",
    derivable_from=_SIX(b=True, c=True, d=True, e=True),
    live_operation_required=True,
    operation_capability="controlled_authenticated_endpoint_observation",
    result_kind="trusted_semantic",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized read of a "
              "program-documented endpoint under the operator's own "
              "credential; own-account resources only"),
)

# The types already present in the trusted-semantic enum are reachable in
# principle through the existing Phase 44 human-declared route; their contracts
# are recorded so the D classification is explicit rather than implicit.
_IN_VOCABULARY = {
    "principal_pair": ("object_principal_differential", "privilege_differential"),
    "resource_relationship": ("object_principal_differential", "privilege_differential"),
    "mutation_input": ("mutation_field_semantics",),
    "race_configuration": ("bounded_race",),
    "callback_identity": ("server_side_fetch",),
    "graphql_schema_context": ("graphql_mutation",),
}

_D_COMMON = dict(
    minimum_evidence=("one Phase 44 human-declared artifact",
                      "an exact task/requirement pair whose kind matches the type",
                      "architecture-only fixture provenance"),
    acceptable_evidence_sources=_sources("human_declared_artifact"),
    unacceptable_inference_sources=FORBIDDEN_INFERENCE_SOURCES,
    derivation_rule="admitted_human_declared_artifact",
    derivation_rule_version="phase44-admission-v1",
    provenance_requirements=("program_id", "candidate_binding", "capability",
                             "requirement_id", "content_digest", "result fingerprint",
                             "architecture-only provenance token"),
    scope_requirements="bound to the program's pinned scope; cross-program refused",
    snapshot_requirements="bound to the pinned snapshot's research state",
    negative_cases=("requirement kind mismatch", "foreign program",
                    "fixture provenance absent", "duplicate result id"),
    ambiguity_behavior="A declaration whose content digest does not match the submitted "
                       "artifact is rejected, not degraded.",
    fail_closed_behavior="Any check failure rejects the artifact; no semantic is minted "
                         "and the rejection is recorded as an audit event.",
    live_operation_required=False,
    operation_capability="none",
    result_kind="trusted_semantic",
    classification=TypeClassification.D_HUMAN_DECLARED,
    producer_status=ProducerStatus.IMPLEMENTED,
    blockers=(),
)

_D_EXPLANATIONS = {
    "principal_pair": (
        "Two principals are declared for the program with their binding evidence, "
        "independently validated against the task and requirement.",
        "A pair of role names, UI labels or assumed identities is NOT a principal pair; "
        "identity, principal and role remain distinct concepts (spec section 9).",
        "controlled_principal_object_observation"),
    "resource_relationship": (
        "A declared binding between a resource and the principal scope that governs it, "
        "validated against the exact acquisition requirement.",
        "A hyperlink, a URL hierarchy or a naming convention is NOT a resource "
        "relationship.",
        "controlled_principal_object_observation"),
    "mutation_input": (
        "A declared set of fields accepted by an authorized mutation, validated against "
        "the matching requirement.",
        "A JSON key seen in any request is NOT mutation input; only an authorized "
        "mutation's accepted field set counts (spec section 10).",
        "controlled_mutation_field_observation"),
    "race_configuration": (
        "A declared bounded configuration for a race hypothesis, validated against the "
        "matching requirement.",
        "An unbounded or autonomous concurrency assumption is NOT a race configuration "
        "(spec section 13).",
        "controlled_bounded_race_observation"),
    "callback_identity": (
        "A declared identity for a callback endpoint, validated against the matching "
        "requirement.",
        "A parameter named callback or webhook is NOT a callback identity "
        "(spec section 14).",
        "controlled_callback_input_observation"),
    "graphql_schema_context": (
        "Declared schema context obtained as evidence and validated against the matching "
        "requirement.",
        "The string graphql anywhere is NOT schema context (spec section 15).",
        "controlled_graphql_schema_acquisition"),
}

_IN_VOCAB_ENTRIES = tuple(
    SemanticTypeContract(
        semantic_type=name,
        required_by=_IN_VOCABULARY[name],
        meaning=_D_EXPLANATIONS[name][0],
        does_not_mean=_D_EXPLANATIONS[name][1],
        derivation_rule="admitted_human_declared_artifact",
        operation_capability=_D_EXPLANATIONS[name][2],
        **{k: v for k, v in _D_COMMON.items()
           if k not in ("derivation_rule", "operation_capability")},
    )
    for name in sorted(_IN_VOCABULARY)
)

_BASELINE_BEHAVIOR = SemanticTypeContract(
    semantic_type="baseline_behavior",
    required_by=("mutation_field_semantics", "workflow_authorization"),
    meaning="One immutable recorded observation of an endpoint's behaviour under an "
            "authorized GET: the method, target and response status as retained by "
            "Phase 31.  It is the honest semantic a passive controlled GET establishes.",
    does_not_mean="It does not establish object identity, principal scope, mutation "
                  "behaviour or any capability beyond the observed baseline.",
    minimum_evidence=("one admitted Phase 31 controlled external evidence record",
                      "method GET with a recorded response status",
                      "pinned scope prefix match"),
    acceptable_evidence_sources=_sources("retained_http_response", "request_evidence"),
    unacceptable_inference_sources=("ai_statement",),
    derivation_rule="baseline_observation",
    derivation_rule_version="external-method-semantics-v1",
    provenance_requirements=("program_id", "scope_fingerprint", "snapshot_id",
                             "phase31 record fingerprint", "evidence_result_id"),
    scope_requirements="record scope digest must prefix the pinned scope fingerprint",
    snapshot_requirements="record must belong to the pinned snapshot's operation",
    negative_cases=("non-GET method", "record not admitted", "foreign scope"),
    ambiguity_behavior="One record yields exactly one baseline; no aggregation across "
                       "records is performed.",
    fail_closed_behavior="Any verifier or scope mismatch refuses the artifact.",
    derivable_from=_SIX(a=True, b=True),
    live_operation_required=False,
    operation_capability="none",
    result_kind="trusted_semantic",
    classification=TypeClassification.A_RETAINED,
    producer_status=ProducerStatus.IMPLEMENTED,
    blockers=(),
)

_APPLICATION_SURFACE = SemanticTypeContract(
    semantic_type="application_surface",
    required_by=(),
    meaning="The same-origin endpoints, query parameter names, GET forms and "
            "workflow actions an authorized response itself named, recorded "
            "with the evidence identity and extractor that named each item.",
    does_not_mean="It does not mean an endpoint is vulnerable, that a "
                  "parameter is processed server-side, or that an unobserved "
                  "path exists.  A guessed path, a placeholder example or an "
                  "AI-proposed endpoint is not an application surface.",
    minimum_evidence=("one authorized response attributable to the in-scope "
                      "asset",
                      "the endpoint or field name must appear in that "
                      "response's own HTML, JavaScript, JSON or form markup"),
    acceptable_evidence_sources=_sources("retained_http_response",
                                         "structured_application_evidence"),
    unacceptable_inference_sources=("ai_statement", "path_shape",
                                    "parameter_name", "query_key_text"),
    derivation_rule="application_surface_from_authorized_response",
    derivation_rule_version="application-surface-v1",
    provenance_requirements=("program_id", "asset", "request_id",
                             "authorization_id", "capability_id",
                             "source evidence identity", "extraction method",
                             "confidence", "eligibility reason",
                             "scope_fingerprint"),
    scope_requirements="only same-origin endpoints on the pinned in-scope asset",
    snapshot_requirements="the response must belong to the pinned scope snapshot",
    negative_cases=("cross-origin link", "static asset path",
                    "placeholder or example input", "response error page"),
    ambiguity_behavior="When the response names nothing, the surface is empty "
                       "and every dependent capability stays blocked.",
    fail_closed_behavior="A surface item without provenance is discarded, and "
                         "no downstream operation is planned from it.",
    derivable_from=_SIX(a=True, d=True),
    live_operation_required=True,
    operation_capability="controlled_public_surface_observation",
    result_kind="structural_observation",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized public-surface observation; "
              "no endpoint, parameter or position is inferred without the "
              "application naming it"),
)

_BROWSER_APPLICATION_SURFACE = SemanticTypeContract(
    semantic_type="browser_application_surface",
    required_by=(),
    meaning="The same-origin endpoints, query parameter names, JSON field "
            "paths, GET forms and workflow actions an application page's own "
            "JavaScript issues or declares while loaded in an isolated, "
            "anonymous browser profile.",
    does_not_mean="It does not authorize a click, a form submission, a "
                  "state-changing method, a third-party request, or a Phase 31 "
                  "mutation.  It is observed structure, never a vulnerability "
                  "or a mutation permit.",
    minimum_evidence=("one authorized browser journey of an in-scope seed "
                      "page",
                      "each item attributed to the page/request that named it"),
    acceptable_evidence_sources=_sources("structured_application_evidence",
                                         "authorized_method_behavior"),
    unacceptable_inference_sources=("ai_statement", "path_shape",
                                    "parameter_name", "query_key_text"),
    derivation_rule="browser_application_surface_from_isolated_journey",
    derivation_rule_version="browser-surface-v1",
    provenance_requirements=("program_id", "asset", "request_id",
                             "authorization_id", "capability_id",
                             "source page/request", "extractor",
                             "principal context", "confidence",
                             "eligibility reason", "scope_fingerprint"),
    scope_requirements="only the exact in-scope asset and same-origin requests",
    snapshot_requirements="the journey belongs to the pinned scope snapshot",
    negative_cases=("third-party origin", "blocked mutation", "static asset",
                    "placeholder route"),
    ambiguity_behavior="Locale variants collapse to one semantic route "
                       "template; no parameter is inferred when none was used.",
    fail_closed_behavior="Any blocked or unproven request is recorded but "
                         "never becomes surface evidence.",
    derivable_from=_SIX(c=True, d=True),
    live_operation_required=True,
    operation_capability="controlled_browser_discovery",
    result_kind="structural_observation",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly approved isolated-browser journey; no "
              "clicks, form submissions or third-party requests"),
)

_APPLICATION_ENDPOINT_SURFACE = SemanticTypeContract(
    semantic_type="application_endpoint_surface",
    required_by=(),
    meaning="The same-origin endpoints, parameter names and GET forms one "
            "ENDPOINT named by an earlier authorized response declares when "
            "that exact endpoint is read with its own approval.",
    does_not_mean="It does not authorize following every link, crawling, or "
                  "testing a guessed path.  Only an endpoint the application "
                  "itself named in an authorized response may be read, and "
                  "each read needs its own exact approval.",
    minimum_evidence=("one authorized response of an endpoint the application "
                      "itself named",
                      "the endpoint and its parameters must appear in that "
                      "response's own markup or JavaScript"),
    acceptable_evidence_sources=_sources("retained_http_response",
                                         "structured_application_evidence"),
    unacceptable_inference_sources=("ai_statement", "path_shape",
                                    "parameter_name", "query_key_text"),
    derivation_rule="application_endpoint_surface_from_authorized_response",
    derivation_rule_version="application-surface-v1",
    provenance_requirements=("program_id", "asset", "request_id",
                             "authorization_id", "capability_id",
                             "source endpoint and source observation",
                             "extraction method", "confidence",
                             "eligibility reason", "scope_fingerprint"),
    scope_requirements="only the exact same-origin endpoint the application named",
    snapshot_requirements="the source response belongs to the pinned snapshot",
    negative_cases=("a language/directory link with no application content",
                    "cross-origin link", "static asset"),
    ambiguity_behavior="When the endpoint declares no parameter, the surface "
                       "is empty and the dependent capability stays blocked.",
    fail_closed_behavior="An endpoint without source provenance is discarded.",
    derivable_from=_SIX(a=True, d=True),
    live_operation_required=True,
    operation_capability="controlled_public_endpoint_observation",
    result_kind="structural_observation",
    classification=TypeClassification.C_OPERATION,
    producer_status=ProducerStatus.EVIDENCE_REQUIRED,
    blockers=("requires an explicitly authorized read of an endpoint the "
              "application already named; no crawling or guessing"),
)

SEMANTIC_VOCABULARY: Tuple[SemanticTypeContract, ...] = (
    _PARAMETER,
    _REQUEST_REPRESENTATION,
    _BASELINE_BEHAVIOR,
    _APPLICATION_SURFACE,
    _APPLICATION_ENDPOINT_SURFACE,
    _BROWSER_APPLICATION_SURFACE,
    _OBJECT_IDENTIFIER,
    _AUTHORIZATION_CONTEXT,
    _FIELD_SEMANTICS,
    _DUPLICATE_PARAMETER_SEMANTICS,
    _DUPLICATE_BINDING_DIFFERENTIAL,
    _REFLECTION_CONTEXT_SEMANTICS,
    _EVIDENCE_PARAMETER_SEMANTICS,
    _WORKFLOW_STATE,
    _STATE_TRANSITION,
    _RACE_BUDGET,
    _CALLBACK_INPUT,
    _SERVER_SIDE_FETCH_SEMANTICS,
    _GRAPHQL_MUTATION,
    _GRAPHQL_INPUT_DEFINITION,
    _OPENAPI_SCHEMA_DOCUMENT,
    _ENDPOINT_AUTHORIZATION_SHAPE,
    *_IN_VOCAB_ENTRIES,
)

VOCABULARY_INDEX: Dict[str, SemanticTypeContract] = {
    entry.semantic_type: entry for entry in SEMANTIC_VOCABULARY
}

#: Semantic types whose consumer is the campaign scheduler's evidence-driven
#: derivation rather than a research pattern: the derivation reads the
#: campaign's own retained evidence, derives the operation, and records the
#: input provenance, so no PATTERN_LIBRARY hypothesis needs the type in
#: advance.  Everything else in the vocabulary must be consumed by a live
#: research pattern.
SCHEDULER_CONSUMED_TYPES = frozenset({
    "application_surface",
    "application_endpoint_surface",
    "browser_application_surface",
    "evidence_parameter_semantics",
    "server_side_fetch_semantics",
    "duplicate_binding_differential",
    "reflection_context_semantics",
})


# ---------------------------------------------------------------------------
# Self-validation: the contract must match the code it governs.
# ---------------------------------------------------------------------------

def validate_vocabulary() -> Tuple[str, ...]:
    """Fail-closed check that the contract matches the live correlation library.

    Returns a tuple of violation descriptions; empty means the contract is
    consistent with ``PATTERN_LIBRARY``, ``SemanticType`` and
    ``STRUCTURAL_FACT_TYPES``.  Drift in either direction is reported, so a
    pattern can never silently require a type the contract does not define and
    a contract entry can never describe a type the code cannot emit.
    """
    from agent.attack_surface_intelligence import STRUCTURAL_FACT_TYPES
    from agent.research_intelligence_core import PATTERN_LIBRARY
    from agent.trusted_capability_semantics import SemanticType

    violations: list = []
    seen = set()

    for entry in SEMANTIC_VOCABULARY:
        if entry.semantic_type in seen:
            violations.append("duplicate vocabulary entry: " + entry.semantic_type)
        seen.add(entry.semantic_type)
        if not entry.required_by and \
                entry.semantic_type not in SCHEDULER_CONSUMED_TYPES:
            violations.append("vocabulary entry with no consuming pattern: "
                              + entry.semantic_type)
        if entry.producer_status is ProducerStatus.IMPLEMENTED and not entry.derivation_rule:
            violations.append("implemented type without a derivation rule: "
                              + entry.semantic_type)
        if entry.result_kind not in ("trusted_semantic", "structural_observation"):
            violations.append("unknown result kind: " + entry.semantic_type)
        if entry.classification is TypeClassification.C_OPERATION and not entry.live_operation_required:
            violations.append("C-classified type without a live requirement: "
                              + entry.semantic_type)
        if entry.live_operation_required and entry.operation_capability == "none":
            violations.append("live requirement without an operation capability: "
                              + entry.semantic_type)

    # Every pattern requirement must be defined here.
    for name, _capability, required in PATTERN_LIBRARY:
        for node_type in required:
            if node_type not in VOCABULARY_INDEX:
                violations.append("pattern " + name + " requires undefined type "
                                  + node_type)
            elif name not in VOCABULARY_INDEX[node_type].required_by:
                violations.append("pattern " + name + " is not recorded as a consumer of "
                                  + node_type)

    # Every contract entry that claims a pattern must really be required by it.
    pattern_requires = {}
    for name, _capability, required in PATTERN_LIBRARY:
        for node_type in required:
            pattern_requires.setdefault(node_type, set()).add(name)
    for entry in SEMANTIC_VOCABULARY:
        actual = pattern_requires.get(entry.semantic_type, set())
        if set(entry.required_by) != actual:
            violations.append("required_by mismatch for " + entry.semantic_type)

    # Structural producers must only emit structural node types.
    for entry in SEMANTIC_VOCABULARY:
        if entry.result_kind == "structural_observation" and entry.semantic_type not in STRUCTURAL_FACT_TYPES:
            violations.append("structural observation type outside STRUCTURAL_FACT_TYPES: "
                              + entry.semantic_type)

    # Any contract entry that names an operation capability must name one that
    # actually exists in the registry.  Without this, a descriptive reference on
    # a human-declared type can drift to a capability id that never existed.
    from agent.authorized_operation_capabilities import CAPABILITIES
    registered = {item.capability_id for item in CAPABILITIES}
    for entry in SEMANTIC_VOCABULARY:
        if entry.operation_capability != "none" \
                and entry.operation_capability not in registered:
            violations.append("contract names an unregistered operation capability: "
                              + entry.semantic_type
                              + " -> " + entry.operation_capability)

    # An enum member must either be a trusted semantic here or be unreachable
    # to the correlation library (in which case it is recorded for the record).
    enum_values = {item.value for item in SemanticType}
    for value in sorted(enum_values):
        if value not in VOCABULARY_INDEX and value not in {
                "parameter_semantics", "business_rule", "differential_context",
                "graphql_operation"}:
            violations.append("SemanticType member without a contract: " + value)

    return tuple(violations)


def _reachable_from_retained_evidence() -> FrozenSet[str]:
    """Types a producer can actually emit from already-retained evidence.

    Reachability is PRODUCER AVAILABILITY ON RETAINED EVIDENCE, never enum
    membership.  ``agent.trusted_semantic_producers`` owns this set and keeps
    ``duplicate_parameter_semantics`` out of it: that producer exists, but it
    fires only on an authorized duplicate-request binding which retained
    passive evidence cannot supply.  Counting it as reachable here would let the
    readiness gate claim the ``duplicate_parameter`` pattern is reachable from
    passive evidence when it is not (spec section 44).
    """
    from agent.attack_surface_intelligence import STRUCTURAL_FACT_TYPES
    from agent.trusted_semantic_producers import PRODUCER_REACHABLE_TYPES
    return frozenset(PRODUCER_REACHABLE_TYPES) | frozenset(STRUCTURAL_FACT_TYPES)


def missing_from_vocabulary() -> Tuple[str, ...]:
    """Types required by patterns but unreachable from retained evidence.

    The honest campaign blocker: these are the types whose evidence a passive
    authorized observation cannot supply, so they remain evidence requirements.
    """
    from agent.research_intelligence_core import PATTERN_LIBRARY

    reachable = _reachable_from_retained_evidence()
    required = set()
    for _name, _capability, types in PATTERN_LIBRARY:
        required.update(types)
    return tuple(sorted(required - reachable))


def pattern_reachability(reachable: FrozenSet[str] | None = None) -> Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...]:
    """Per pattern: (name, satisfied types, missing types) under a vocabulary."""
    from agent.research_intelligence_core import PATTERN_LIBRARY

    if reachable is None:
        reachable = _reachable_from_retained_evidence()
    out = []
    for name, _capability, required in PATTERN_LIBRARY:
        satisfied = tuple(t for t in required if t in reachable)
        missing = tuple(t for t in required if t not in reachable)
        out.append((name, satisfied, missing))
    return tuple(out)


def campaign_readiness() -> Dict[str, object]:
    """The honest readiness gate inputs (spec section 30), computed from code."""
    from agent.research_intelligence_core import PATTERN_LIBRARY

    reachable = _reachable_from_retained_evidence()
    implemented = tuple(sorted(
        entry.semantic_type for entry in SEMANTIC_VOCABULARY
        if entry.producer_status is ProducerStatus.IMPLEMENTED))
    evidence_required = tuple(sorted(
        entry.semantic_type for entry in SEMANTIC_VOCABULARY
        if entry.producer_status is ProducerStatus.EVIDENCE_REQUIRED))
    design_only = tuple(sorted(
        entry.semantic_type for entry in SEMANTIC_VOCABULARY
        if entry.producer_status is ProducerStatus.DESIGN_ONLY))
    reachable_patterns = tuple(name for name, _cap, required in PATTERN_LIBRARY
                               if all(t in reachable for t in required))
    return {
        "contract_schema_version": CONTRACT_SCHEMA_VERSION,
        "reachable_vocabulary": sorted(reachable),
        "reachable_vocabulary_count": len(reachable),
        "missing_from_vocabulary": missing_from_vocabulary(),
        "missing_from_vocabulary_count": len(missing_from_vocabulary()),
        "patterns_total": len(PATTERN_LIBRARY),
        "patterns_reachable_from_passive_evidence": list(reachable_patterns),
        "implemented_types": implemented,
        "evidence_required_types": evidence_required,
        "design_only_types": design_only,
        "violations": validate_vocabulary(),
    }


def to_dict() -> dict:
    return {
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "policy_version": CONTRACT_POLICY_VERSION,
        "derivation_rule_version": DERIVATION_RULE_VERSION,
        "forbidden_inference_sources": list(FORBIDDEN_INFERENCE_SOURCES),
        "vocabulary": [entry.to_dict() for entry in sorted(
            SEMANTIC_VOCABULARY, key=lambda e: e.semantic_type)],
        "readiness": campaign_readiness(),
    }
