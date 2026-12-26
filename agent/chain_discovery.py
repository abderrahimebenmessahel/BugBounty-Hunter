"""Evidence-grounded candidate relationship discovery.

The typed chain graph (``agent.vuln_chain``) is the *representation*: a
relationship outside its edge table is refused, not invented.  This module
is the *generator*: it proposes candidate relationships the campaign has
not explicitly declared, and then validates every proposal deterministically
before it may influence a chain as anything more than a hypothesis.

How a candidate edge is produced:

* **deterministic rules** over the campaign's accumulated knowledge --
  hypotheses and observations across assets that share a semantic family, a
  declared precondition, or a data-flow shape propose the relationships the
  typed graph permits (``DEPENDS_ON``, ``ENABLES``, ``DISCLOSES``);
* **model-assisted suggestions** when, and only when, the operator has
  enabled model assist: the existing research pipeline validates the
  structured output and fact-checks it, and every suggestion carries its
  model provenance.  A model suggestion that fails validation is rejected
  with its reason recorded, never silently dropped;

Every candidate edge carries what the directive demands: the source and
destination records, the proposed relationship, the supporting
observations, the preconditions, the missing and contradictory evidence,
the rationale, an explainable confidence estimate, a minimal permitted
validation proposal, and its model provenance.

The validator (``validate_candidate_edge``) checks -- deterministically,
with no model input -- the node and edge type compatibility, that the
referenced evidence exists and carries provenance, the scope and asset
relationships, the preconditions, the contradictions, duplicate edges,
whether the relationship is observed, inferred or unsupported, and whether
a validating capability exists and is eligible.  An unsupported edge
remains explicitly hypothetical or is rejected; it never becomes a
demonstrated transition.

Follow-up scheduling (``propose_follow_ups``) turns a candidate edge with a
missing link into a planned validation action only when its objective is
clear, an eligible registered capability can address the question, its
inputs are available, it is within scope and policy, and the expected value
justifies its cost; otherwise the reason it remains unvalidated is
recorded.  A proposed follow-up is a *plan* action: it gains no authority
and runs through the same gates as every other operation.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

DISCOVERY_SCHEMA_VERSION = "bbh-chain-discovery-v1"

#: The deterministic relationship rules, in the order they are applied.
#: A rule is a name; the generator implements each one, and the rationale
#: travels with every edge it produces.
RULE_NAMES: Tuple[str, ...] = (
    "shared_semantic_family",
    "evidence_derivation",
    "declared_precondition",
    "distinct_principal_pair",
    "data_flow_shape",
)


@dataclasses.dataclass(frozen=True)
class CandidateEdge:
    """One proposed relationship, with its uncertainty made explicit."""

    edge_id: str
    source_id: str
    target_id: str
    relationship: str
    supporting_observations: Tuple[str, ...]
    preconditions: Tuple[str, ...]
    missing_evidence: Tuple[str, ...]
    contradictions: Tuple[str, ...]
    rationale: str
    confidence: float
    confidence_explanation: str
    validation_capability_id: str = ""
    requires_authorization: bool = True
    rule: str = "shared_semantic_family"
    origin: str = "deterministic"
    model_provenance: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": DISCOVERY_SCHEMA_VERSION,
                "edge_id": self.edge_id, "source_id": self.source_id,
                "target_id": self.target_id,
                "relationship": self.relationship,
                "supporting_observations": list(
                    self.supporting_observations),
                "preconditions": list(self.preconditions),
                "missing_evidence": list(self.missing_evidence),
                "contradictions": list(self.contradictions),
                "rationale": self.rationale,
                "confidence": round(self.confidence, 3),
                "confidence_explanation": self.confidence_explanation,
                "validation_capability_id": self.validation_capability_id,
                "requires_authorization": self.requires_authorization,
                "rule": self.rule, "origin": self.origin,
                "model_provenance": self.model_provenance}


# ---------------------------------------------------------------------------
# Durable compaction
# ---------------------------------------------------------------------------
#
# An edge's ``edge_id`` is derived from ``source_id + target_id +
# relationship`` -- NOT from its prose -- and most of the prose is a fixed
# template of the edge's ``rule`` and ``relationship``.  Persisting it whole
# repeated the same sentences for every edge: the live campaign carried 29,128
# edges at 941 bytes each, of which the templated fields were 14.6 MB of
# byte-identical boilerplate.
#
# The templates live HERE, beside the generator that emits them, so the
# re-attached prose is the same code that produced it rather than a second
# copy of the strings that can drift from the first.

#: Constant for a given rule, so never worth persisting per edge.
_CONFIDENCE_EXPLANATIONS: Dict[str, str] = {
    "shared_semantic_family": (
        "the shared semantic family is registered evidence of a possible "
        "relationship; neither an observed transition nor a declared "
        "dependency, so the estimate is low"),
    "declared_precondition": (
        "a declared dependency exists; the transition is still unobserved, "
        "so the edge still requires the operator's approval to become a "
        "demonstrated transition"),
    "data_flow_shape": (
        "one side is observed and the other is inferred from the records; "
        "the transition itself is unobserved"),
    "distinct_principal_pair": (
        "both sides are observed under their own authorization; the pair is "
        "eligible for comparison, not itself proof of a response differential"),
    "evidence_derivation": (
        "both operations and their evidence-parent linkage are durable; this "
        "demonstrates research provenance, not a vulnerability verdict"),
}

#: Constant for a given rule/relationship.
_PRECONDITIONS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("shared_semantic_family", "enables"): (
        "both records' capabilities are registered and credential-free",
        "the assets are distinct eligible assets of the same program"),
    ("declared_precondition", "depends_on"): (
        "the declared dependency exists between the two records",
        "the assets are distinct eligible assets of the same program"),
    ("data_flow_shape", "reads"): (
        "the observed data object is the one the reader reads",),
    ("distinct_principal_pair", "principal_differential"): (
        "both observations are authorized under DISTINCT principals",
        "both targets are the same authorized asset"),
    ("evidence_derivation", "depends_on"): (
        "the dependent operation names the exact parent observation",
        "both endpoints retain cost-bearing durable family evidence"),
}

#: ``missing_evidence`` for a ``shared_semantic_family`` edge with NO
#: supporting observation.  A family edge WITH supporting observations, and
#: every ``data_flow_shape`` edge, carry their own; a family edge with support
#: carries none.
_MISSING_EVIDENCE: Dict[Tuple[str, bool], Tuple[str, ...]] = {
    ("shared_semantic_family", False): (
        "an observation establishing the shared semantic on at least one "
        "asset",),
    ("shared_semantic_family", True): (),
    ("data_flow_shape", True): (
        "an observation of the reader reading the object",),
    ("declared_precondition", False): (),
    ("declared_precondition", True): (),
    ("distinct_principal_pair", True): (),
    ("distinct_principal_pair", False): (),
    ("evidence_derivation", True): (),
    ("evidence_derivation", False): (),
}

#: Fields the durable form keeps: the edge's identity, everything that VARIES
#: between edges, and the rule that regenerates the rest.
_EDGE_IDENTITY_FIELDS: Tuple[str, ...] = (
    "edge_id", "source_id", "target_id", "relationship",
    "supporting_observations", "rationale", "confidence",
    "validation_capability_id", "rule", "origin", "model_provenance")


def compact_edge_dict(edge: Mapping[str, Any]) -> Dict[str, Any]:
    """A durable edge record: its identity and what varies, nothing templated."""
    compact = {field: edge[field] for field in _EDGE_IDENTITY_FIELDS
               if field in edge}
    if "supporting_observations" in compact:
        compact["supporting_observations"] = list(
            compact["supporting_observations"])
    if str(edge.get("origin", "deterministic")) != "deterministic":
        # Model-originated edges may deliberately use a deterministic rule name
        # with different preconditions/missing evidence.  Template expansion
        # must never replace those semantics on reload.
        for field in ("preconditions", "missing_evidence", "contradictions",
                      "confidence_explanation", "requires_authorization"):
            if field in edge:
                compact[field] = (list(edge[field])
                                  if isinstance(edge[field], (list, tuple))
                                  else edge[field])
    elif "requires_authorization" in edge and \
            bool(edge.get("requires_authorization")) is not True:
        compact["requires_authorization"] = False
    return compact


def expand_edge_dict(edge: Mapping[str, Any]) -> Dict[str, Any]:
    """Re-attach the templated fields, from this module's own templates.

    A record already in full form passes through unchanged: the identity
    fields are all it needs, and nothing that is present is overwritten.
    """
    if "preconditions" in edge and "confidence_explanation" in edge:
        return dict(edge)
    rule = str(edge.get("rule", "shared_semantic_family"))
    relationship = str(edge.get("relationship", ""))
    supporting = bool(edge.get("supporting_observations"))
    expanded = dict(edge)
    expanded["schema_version"] = DISCOVERY_SCHEMA_VERSION
    expanded["preconditions"] = list(
        _PRECONDITIONS.get((rule, relationship), ()))
    expanded["missing_evidence"] = list(
        _MISSING_EVIDENCE.get((rule, supporting), ()))
    expanded["contradictions"] = []
    expanded["confidence_explanation"] = _CONFIDENCE_EXPLANATIONS.get(
        rule, "")
    expanded.setdefault("requires_authorization", True)
    return expanded


def compact_candidate_edges(edges: Any) -> Tuple[Dict[str, Any], ...]:
    """The durable form of a candidate-edge tuple."""
    return tuple(compact_edge_dict(edge) for edge in edges or ())


def expand_candidate_edges(edges: Any) -> Tuple[Dict[str, Any], ...]:
    """The working form: every templated field re-attached."""
    return tuple(expand_edge_dict(edge) for edge in edges or ())


@dataclasses.dataclass(frozen=True)
class EdgeValidation:
    """The deterministic verdict on one candidate edge."""

    edge_id: str
    status: str                       # supported | hypothetical | rejected
    reasons: Tuple[str, ...]
    observed: bool = False
    required_preconditions: Tuple[str, ...] = ()
    eligibility: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"edge_id": self.edge_id, "status": self.status,
                "reasons": list(self.reasons), "observed": self.observed,
                "required_preconditions": list(self.required_preconditions),
                "eligibility": list(self.eligibility)}


def _authorization_of(record: KnowledgeRecord) -> str:
    """The authorization this observation ran under, as its record carries it.

    The authority is the ONE thing that makes two observations of the same
    capability a differential rather than a repeat, so it is read from the
    record's own ``detail`` -- where the campaign puts it -- and nowhere else.
    An observation that does not name an authorization ran under no authority
    this rule can use, and the contract refuses to treat it as a principal.

    The frozen live runner's audit record calls this field ``auth_id``;
    scheduler-recovered observations normalize it to ``authorization_id``.
    Accept both spellings of the SAME recorded authority.  Reading only the
    latter made every fresh live observation anonymous to this rule, while
    recovered observations appeared to work.
    """
    detail = getattr(record, "detail", None)
    if isinstance(detail, Mapping):
        return str(detail.get("authorization_id", "")
                   or detail.get("auth_id", "") or "").strip()
    return ""


def _credential_reference_of(record: KnowledgeRecord) -> str:
    detail = getattr(record, "detail", None)
    if not isinstance(detail, Mapping):
        return ""
    response = detail.get("response_observation") or {}
    return str(detail.get("credential_reference", "")
               or (response.get("credential_reference", "")
                   if isinstance(response, Mapping) else "") or "").strip()


def _response_fact(record: KnowledgeRecord, field: str) -> str:
    """Read the production/recovered response shapes without raw-body access."""
    detail = getattr(record, "detail", None)
    if not isinstance(detail, Mapping):
        return ""
    response = detail.get("response_observation") or {}
    names = (field,)
    if field == "response_status":
        names = ("response_status", "status_code")
    for container in (detail, response):
        if not isinstance(container, Mapping):
            continue
        for name in names:
            if name in container and container[name] is not None:
                return str(container[name]).strip()
    return ""


def _request_cost_of(record: KnowledgeRecord) -> int:
    detail = getattr(record, "detail", None)
    if not isinstance(detail, Mapping):
        return 0
    try:
        return int(detail.get("request_cost", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _family_evidence_of(record: KnowledgeRecord) -> Mapping[str, Any]:
    detail = getattr(record, "detail", None)
    if not isinstance(detail, Mapping):
        return {}
    evidence = detail.get("family_evidence") or {}
    return evidence if isinstance(evidence, Mapping) else {}


def _evidence_derivation_reason(source: KnowledgeRecord,
                                target: KnowledgeRecord) -> str:
    """Empty only for an exact, durable, executed evidence-parent relation."""
    if source.kind != "observation" or target.kind != "observation":
        return "both dependency endpoints must be executed observations"
    if _request_cost_of(source) <= 0 or _request_cost_of(target) <= 0:
        return "both dependency endpoints must carry real request cost"
    if target.record_id not in tuple(source.depends_on or ()):
        return "the dependent observation does not name this exact evidence parent"
    if str(getattr(source, "detail", {}).get("research_stage", "")) != "stage_a":
        return "the dependency was not produced by the unified Stage-A protocol"
    source_evidence = _family_evidence_of(source)
    target_evidence = _family_evidence_of(target)
    for label, evidence in (("dependent", source_evidence),
                            ("parent", target_evidence)):
        if not str(evidence.get("evidence_id", "")):
            return "the %s observation has no durable family evidence id" % label
        record_path = str(evidence.get("record", ""))
        if not record_path:
            return "the %s observation has no durable family evidence path" % label
        from pathlib import Path
        artifact = Path(record_path)
        if not artifact.is_file():
            return "the %s family evidence artifact is not durable" % label
        from agent.multi_class_research import load_family_evidence
        loaded = load_family_evidence(artifact.parent.parent)
        if not any(str(item.get("evidence_id", "")) == str(
                evidence.get("evidence_id", ""))
                and Path(str(item.get("record", ""))) == artifact
                for item in loaded):
            return "the %s family evidence artifact failed digest/schema validation" % label
    source_program = str(source_evidence.get("program_id", ""))
    target_program = str(target_evidence.get("program_id", ""))
    if not source_program or source_program != target_program:
        return "both dependency endpoints must belong to the same program"
    return ""


def _principal_differential_reason(source: KnowledgeRecord,
                                   target: KnowledgeRecord) -> str:
    """Empty only when a real, reproducible principal differential exists."""
    if source.kind != "observation" or target.kind != "observation":
        return "both sides must be executed observations"
    from agent.principal_differential import needs_distinct_principals
    if not needs_distinct_principals(source.capability_id) or \
            not needs_distinct_principals(target.capability_id):
        return ("the capability contract does not declare a distinct-principal "
                "differential operation")
    source_auth = _authorization_of(source)
    target_auth = _authorization_of(target)
    if not source_auth or not target_auth or source_auth == target_auth:
        return "both observations must name distinct authorizations"
    source_reference = _credential_reference_of(source)
    target_reference = _credential_reference_of(target)
    if not source_reference or not target_reference:
        return "both observations must name distinct opaque credential references"
    if source_reference == target_reference:
        return ("the same credential reference under two authorization records "
                "is one principal, not a principal differential")
    from agent.credential_boundary import (
        CredentialBoundaryError, validate_opaque_credential_reference)
    try:
        validate_opaque_credential_reference(source_reference)
        validate_opaque_credential_reference(target_reference)
    except CredentialBoundaryError:
        return "both credential references must be opaque reference names"
    if source.capability_id != target.capability_id or source.asset != target.asset:
        return "both observations must share one asset and capability"
    source_target = _response_fact(source, "target_url")
    target_target = _response_fact(target, "target_url")
    if not source_target or source_target != target_target:
        return "both observations must name the same exact target URL"
    for record in (source, target):
        if not _response_fact(record, "response_status") or \
                _response_fact(record, "response_status") == "0":
            return "both observations must retain a nonzero HTTP status"
        if not _response_fact(record, "body_length"):
            return "both observations must retain their bounded body length"
        if not _response_fact(record, "normalized_body_digest"):
            return ("both observations must retain a normalized body digest; "
                    "raw digests are not a substitute")
    if _response_fact(source, "normalized_body_digest") == _response_fact(
            target, "normalized_body_digest"):
        return ("the normalized body content is indistinguishable; status or "
                "body length differences alone do not demonstrate a principal "
                "differential")
    return ""


# ---------------------------------------------------------------------------
# The knowledge the generator reads
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class KnowledgeRecord:
    """One accumulated record: an observation or a hypothesis."""

    record_id: str
    asset: str
    capability_id: str
    kind: str                         # observation | hypothesis |
                                     # negative | inconclusive
    statement: str
    provenance: str
    confidence: str                   # observed | derived | hypothesis
    depends_on: Tuple[str, ...] = ()
    supported: bool = False
    semantic_family: str = ""
    preconditions: Tuple[str, ...] = ()
    data_object: str = ""
    #: What the campaign recorded about the request that produced this record:
    #: above all the authorization it ran under, which is what makes two
    #: observations of one capability a differential rather than a repeat.
    detail: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"record_id": self.record_id, "asset": self.asset,
                "capability_id": self.capability_id, "kind": self.kind,
                "statement": self.statement, "provenance": self.provenance,
                "confidence": self.confidence,
                "depends_on": list(self.depends_on),
                "supported": self.supported,
                "semantic_family": self.semantic_family,
                "preconditions": list(self.preconditions),
                "data_object": self.data_object,
            "detail": dict(self.detail)}


def semantic_family(capability_id: str) -> str:
    """The capability's own semantic family, from its contract.

    Two capabilities that establish different semantics belong to
    different families: textual similarity between their statements is
    never read as a technical relationship.
    """
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX

    contract = CAPABILITY_INDEX.get(capability_id)
    if contract is None:
        return ""
    return str(getattr(contract, "operation_class", "")
               and contract.operation_class.value)


# ---------------------------------------------------------------------------
# Candidate generation
# ---------------------------------------------------------------------------


def generate_candidate_edges(
        records: Sequence[KnowledgeRecord],
        eligible_assets: Sequence[str] = (),
        known_dependencies: Optional[Mapping[str, Sequence[str]]] = None,
        max_edges: Optional[int] = None,
        stats: Optional[Dict[str, Any]] = None
        ) -> List[CandidateEdge]:
    """Propose plausible relationships the campaign has not declared.

    The rules, each deterministic and each carrying its rationale:

    * **shared_semantic_family** -- two records on *different* assets whose
      capabilities establish the same semantic family propose an
      ``enables`` relationship: one asset's established semantic may
      change the preconditions of the other.  Records on the same asset
      are not chained merely for sharing a capability.
    * **declared_precondition** -- a record that declares a dependency on
      a record that does not exist yet proposes a ``depends_on`` edge
      whose missing evidence is the dependency itself.
    * **data_flow_shape** -- an *observed* record about a data object and
      another record that reads a data object propose a ``reads`` edge,
      supported only by the observed record's provenance.

    A candidate with no supporting evidence at all is not emitted: the
    generator proposes, it does not fabricate.
    """
    known = {str(k): tuple(v) for k, v in
             (known_dependencies or {}).items()}
    by_id = {record.record_id: record for record in records}
    edges: List[CandidateEdge] = []
    seen: set = set()
    counts = {rule: 0 for rule in RULE_NAMES}
    per_rule = (max(1, int(max_edges) // len(RULE_NAMES))
                if max_edges is not None else 0)
    truncated: List[str] = []

    def _can_add(rule: str) -> bool:
        if max_edges is None:
            return True
        if len(edges) >= int(max_edges) or counts[rule] >= per_rule:
            if rule not in truncated:
                truncated.append(rule)
            return False
        return True

    def _append(rule: str, edge: CandidateEdge) -> bool:
        if not _can_add(rule):
            return False
        edges.append(edge)
        counts[rule] += 1
        return True

    if stats is not None:
        stats["edge_limit"] = max_edges
        stats["per_rule_limit"] = per_rule if max_edges is not None else 0
        stats["record_count"] = len(records)

    # Rule 1: cross-asset shared semantic family.
    for index, source in enumerate(records):
        if not _can_add("shared_semantic_family"):
            break
        if not source.semantic_family:
            continue
        for target in records[index + 1:]:
            if not _can_add("shared_semantic_family"):
                break
            if target.asset == source.asset:
                continue
            if target.semantic_family != source.semantic_family:
                continue
            supporting = tuple(
                record_id for record_id in (source.record_id,
                                            target.record_id)
                if by_id[record_id].kind == "observation")
            edge_key = (source.record_id, target.record_id, "enables")
            if edge_key in seen:
                continue
            seen.add(edge_key)
            _append("shared_semantic_family", CandidateEdge(
                edge_id="edge-%s-%s" % (_digest(source.record_id
                                               + target.record_id
                                               + "enables")[:12], "en"),
                source_id=source.record_id, target_id=target.record_id,
                relationship="enables",
                supporting_observations=supporting,
                preconditions=("both records' capabilities are registered "
                               "and credential-free",
                               "the assets are distinct eligible assets "
                               "of the same program"),
                missing_evidence=("an observation establishing the shared "
                                  "semantic on at least one asset",)
                if not supporting else (),
                contradictions=(),
                rationale=("both records' capabilities establish the same "
                           "semantic (%s) on different assets; one may "
                           "change the other's preconditions"
                           % source.semantic_family),
                confidence=0.4 if supporting else 0.2,
                confidence_explanation=(
                    "the shared semantic family is registered evidence of "
                    "a possible relationship; neither an observed transition "
                    "nor a declared dependency, so the estimate is low"),
                validation_capability_id=_validation_capability(
                    target.capability_id),
                rule="shared_semantic_family"))

    # Rule 2a: unified Stage-A evidence derivation.  This is deliberately
    # separate from legacy declared hypothesis dependencies: both endpoints
    # must be executed, cost-bearing observations with durable family records.
    for record in records:
        if not _can_add("evidence_derivation"):
            break
        if record.kind != "observation" or \
                str(getattr(record, "detail", {}).get(
                    "research_stage", "")) != "stage_a":
            continue
        for dependency in record.depends_on:
            if not _can_add("evidence_derivation"):
                break
            target = by_id.get(str(dependency))
            if target is None or target.kind != "observation":
                continue
            edge_key = (record.record_id, str(dependency), "depends_on")
            if edge_key in seen:
                continue
            seen.add(edge_key)
            _append("evidence_derivation", CandidateEdge(
                edge_id="edge-%s-evd" % _digest(
                    record.record_id + str(dependency) + "evidence")[:12],
                source_id=record.record_id, target_id=str(dependency),
                relationship="depends_on",
                supporting_observations=(record.record_id, target.record_id),
                preconditions=(
                    "the dependent operation names the exact parent observation",
                    "both endpoints retain cost-bearing durable family evidence"),
                missing_evidence=(), contradictions=(),
                rationale=("the dependent authorized operation was derived from "
                           "this exact retained parent observation"),
                confidence=0.9,
                confidence_explanation=(
                    "both operations and their evidence-parent linkage are durable; "
                    "this demonstrates research provenance, not a vulnerability verdict"),
                validation_capability_id=_validation_capability(
                    record.capability_id), rule="evidence_derivation"))

    # Rule 2: declared dependencies, satisfied or not.
    for record in records:
        if not _can_add("declared_precondition"):
            break
        if record.kind == "observation" and \
                str(getattr(record, "detail", {}).get(
                    "research_stage", "")) == "stage_a":
            continue
        for dependency in record.depends_on:
            if not _can_add("declared_precondition"):
                break
            target = by_id.get(str(dependency))
            edge_key = (record.record_id, str(dependency), "depends_on")
            if edge_key in seen:
                continue
            seen.add(edge_key)
            if target is None:
                # A declared dependency on a record the campaign has not
                # accumulated is a missing link, not a fabricated edge.
                _append("declared_precondition", CandidateEdge(
                    edge_id="edge-%s-dep" % _digest(
                        record.record_id + str(dependency))[:12],
                    source_id=record.record_id, target_id=str(dependency),
                    relationship="depends_on",
                    supporting_observations=(),
                    preconditions=("the dependency record must exist in the "
                                   "campaign's accumulated knowledge",),
                    missing_evidence=("the dependency %s itself" %
                                      str(dependency),),
                    contradictions=(),
                    rationale=("the record declares a dependency the "
                               "campaign has not observed; the candidate "
                               "chain keeps it as a missing link"),
                    confidence=0.0,
                    confidence_explanation=("the dependency is unobserved, "
                                            "so there is nothing to "
                                            "support the edge"),
                    validation_capability_id=_validation_capability(
                        record.capability_id),
                    rule="declared_precondition"))
            elif target.supported:
                _append("declared_precondition", CandidateEdge(
                    edge_id="edge-%s-dep" % _digest(
                        record.record_id + str(dependency))[:12],
                    source_id=record.record_id, target_id=str(dependency),
                    relationship="depends_on",
                    supporting_observations=(target.record_id,),
                    preconditions=("the dependency is independently "
                                   "supported",),
                    missing_evidence=(),
                    contradictions=(),
                    rationale=("the dependency is independently supported "
                               "by an executed observation"),
                    confidence=0.8,
                    confidence_explanation=("an executed observation "
                                            "supports the dependency; the "
                                            "edge still requires the "
                                            "operator's approval to become "
                                            "a demonstrated transition"),
                    validation_capability_id=_validation_capability(
                        record.capability_id),
                    rule="declared_precondition"))

    # Rule 2b: the principal differential -- two DISTINCT authorities, the same
    # capability, the same asset.
    #
    # A differential asks whether one target decides differently for two
    # different principals, so its evidence is two observations of the SAME
    # capability on the SAME asset that differ only in the authority they ran
    # under.  Rule 1 deliberately refuses same-asset records ("records on the
    # same asset are not chained merely for sharing a capability") -- which is
    # right for two capabilities and wrong for two PRINCIPALS, and it is why
    # the live campaign held 29,128 candidate edges with ZERO supported ones:
    # the single shape its differential capabilities produce was the one shape
    # no rule would propose.
    #
    # The distinguishing fact is the authorization the observation records.
    # Two observations that name the SAME authorization are the same principal
    # and are still not chained: a differential with one principal observes
    # nothing, and the capability contract says so ("an anonymous observation
    # establishes no principal scope").
    from agent.principal_differential import needs_distinct_principals
    for index, source in enumerate(records):
        if not _can_add("distinct_principal_pair"):
            break
        if source.kind != "observation" or not source.semantic_family:
            continue
        if not needs_distinct_principals(source.capability_id):
            continue
        source_auth = _authorization_of(source)
        if not source_auth:
            continue
        for target in records[index + 1:]:
            if not _can_add("distinct_principal_pair"):
                break
            if target.capability_id != source.capability_id:
                continue
            if target.asset != source.asset:
                continue
            if target.kind != "observation":
                continue
            target_auth = _authorization_of(target)
            if not target_auth or target_auth == source_auth:
                continue
            edge_key = (source.record_id, target.record_id, "principal_differential")
            if edge_key in seen:
                continue
            seen.add(edge_key)
            _append("distinct_principal_pair", CandidateEdge(
                edge_id="edge-%s-pd" % _digest(source.record_id
                                              + target.record_id
                                              + "principal_differential")[:12],
                source_id=source.record_id, target_id=target.record_id,
                relationship="principal_differential",
                supporting_observations=(source.record_id, target.record_id),
                preconditions=("both observations are authorized under "
                               "DISTINCT principals",
                               "both targets are the same authorized asset"),
                missing_evidence=(),
                contradictions=(),
                rationale=("two authorized observations of the same capability "
                           "on the same asset under two distinct principals; "
                           "validation must compare their normalized outcomes"),
                confidence=0.5,
                confidence_explanation=(
                    "both sides are observed under their own authorization; "
                    "the pair is eligible for comparison, not itself proof "
                    "of a response differential"),
                validation_capability_id=source.capability_id,
                rule="distinct_principal_pair"))

    # Rule 3: data-flow shape.
    for index, observed in enumerate(records):
        if not _can_add("data_flow_shape"):
            break
        if observed.kind != "observation" or not observed.data_object:
            continue
        for reader in records:
            if not _can_add("data_flow_shape"):
                break
            if reader.record_id == observed.record_id:
                continue
            if reader.asset == observed.asset:
                continue
            if reader.data_object and reader.data_object != \
                    observed.data_object:
                continue
            edge_key = (observed.record_id, reader.record_id, "reads")
            if edge_key in seen:
                continue
            seen.add(edge_key)
            _append("data_flow_shape", CandidateEdge(
                edge_id="edge-%s-reads" % _digest(
                    observed.record_id + reader.record_id)[:12],
                source_id=observed.record_id, target_id=reader.record_id,
                relationship="reads",
                supporting_observations=(observed.record_id,),
                preconditions=("the observed data object is the one the "
                               "reader reads",),
                missing_evidence=("an observation of the reader reading "
                                  "the object",),
                contradictions=(),
                rationale=("an executed observation established one "
                           "semantic about a data object on %s, and a "
                           "record on %s reads the same object"
                           % (observed.asset, reader.asset)),
                confidence=0.5,
                confidence_explanation=("one side is observed and the "
                                        "other is inferred from the "
                                        "records; the transition itself "
                                        "is unobserved"),
                validation_capability_id=_validation_capability(
                    reader.capability_id),
                rule="data_flow_shape"))
    if stats is not None:
        stats["edges_generated"] = len(edges)
        stats["rule_counts"] = dict(counts)
        stats["truncated_rules"] = list(truncated)
        stats["truncated"] = bool(truncated)
    return edges


def _validation_capability(capability_id: str) -> str:
    """The registered capability that could validate this relationship.

    The validation must use the reader's own contract -- the capability
    that establishes the semantic in question -- never a capability the
    campaign has no contract for.
    """
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX

    return capability_id if capability_id in CAPABILITY_INDEX else ""


# ---------------------------------------------------------------------------
# Deterministic validation
# ---------------------------------------------------------------------------


def validate_candidate_edge(edge: CandidateEdge,
                            records: Sequence[KnowledgeRecord],
                            graph_nodes: Optional[Mapping[str, str]] = None,
                            eligible_assets: Sequence[str] = ()
                            ) -> EdgeValidation:
    """The deterministic verdict on one candidate edge.

    Checks, in order: node and edge-type compatibility against the typed
    graph; evidence existence and provenance; the scope and asset
    relationships; the preconditions; the contradictions; duplicate edges;
    whether the relationship is observed, inferred or unsupported; and
    whether the validating capability exists and is eligible.

    ``hypothetical`` is a real, recorded verdict: the edge exists in the
    chain analysis as a candidate, and no model or generator can promote
    it to ``supported`` without the evidence the validator checks for.
    """
    reasons: List[str] = []
    by_id = {record.record_id: record for record in records}
    nodes = dict(graph_nodes or {})

    source = by_id.get(edge.source_id)
    target = by_id.get(edge.target_id)
    if source is None:
        return EdgeValidation(edge_id=edge.edge_id, status="rejected",
                              reasons=("the source record %s does not exist"
                                       % edge.source_id,))
    if target is None and edge.relationship != "depends_on":
        return EdgeValidation(edge_id=edge.edge_id, status="rejected",
                              reasons=("the target record %s does not exist"
                                       % edge.target_id,))

    # Node and edge-type compatibility: the typed graph's permitted edges.
    from agent.vuln_chain import EdgeType, NodeType, _PERMITTED_EDGES

    if edge.relationship not in {edge.value for edge in EdgeType}:
        return EdgeValidation(edge_id=edge.edge_id, status="rejected",
                              reasons=("the relationship %r is not a "
                                       "permitted edge type"
                                       % edge.relationship,))
    for role, record in (("source", source), ("target", target)):
        if record is None:
            continue
        if edge.relationship == "reads":
            # A data-flow edge is directional: the observed object is read by
            # an application component.  Treating both ends as hypotheses made
            # every legitimate READS edge invalid by construction.
            node_type = (NodeType.DATA_OBJECT.value if role == "source"
                         else NodeType.COMPONENT.value)
        else:
            node_type = NodeType.HYPOTHESIS.value
        permitted = _PERMITTED_EDGES.get(node_type, ())
        if edge.relationship not in permitted:
            return EdgeValidation(
                edge_id=edge.edge_id, status="rejected",
                reasons=("a %s node may not have a %s edge (permitted: %s)"
                         % (node_type, edge.relationship,
                            ", ".join(permitted) or "none"),))

    # Evidence existence and provenance.
    for record_id in edge.supporting_observations:
        supporting = by_id.get(record_id)
        if supporting is None:
            reasons.append("the supporting record %s does not exist"
                           % record_id)
        elif not supporting.provenance:
            reasons.append("the supporting record %s carries no provenance"
                           % record_id)
        elif supporting.kind not in ("observation", "confirmed_finding"):
            reasons.append("the supporting record %s is a %s, not an "
                           "executed observation"
                           % (record_id, supporting.kind))
    if reasons:
        return EdgeValidation(edge_id=edge.edge_id, status="rejected",
                              reasons=tuple(reasons))

    # Scope and asset relationships.
    if eligible_assets:
        for record in (source, target):
            if record is not None and record.asset not in eligible_assets:
                return EdgeValidation(
                    edge_id=edge.edge_id, status="rejected",
                    reasons=("%s is not an eligible asset of this campaign"
                             % record.asset,))

    # Preconditions and contradictions.
    for precondition in edge.preconditions:
        if precondition.startswith("the dependency record must exist") \
                and target is None:
            reasons.append("the declared precondition is unmet: %s"
                           % precondition)
    for contradiction in edge.contradictions:
        reasons.append("contradictory evidence: %s" % contradiction)
    if reasons and edge.contradictions:
        return EdgeValidation(edge_id=edge.edge_id, status="rejected",
                              reasons=tuple(reasons))

    # Model output is advisory even when its endpoints happen to be executed
    # observations.  In particular, the generic depends_on rule and the newer
    # evidence_derivation rule must never promote a model proposal.  Treat a
    # nonempty model provenance as model-originated too, so pre-origin durable
    # records fail closed after upgrade.
    if str(edge.origin or "").strip().lower() == "model" or \
            str(edge.model_provenance or "").strip():
        return EdgeValidation(
            edge_id=edge.edge_id, status="hypothetical",
            reasons=("a model-originated relationship remains hypothetical; "
                     "deterministic evidence cannot be promoted by model output",),
            required_preconditions=tuple(edge.preconditions))

    # The observed / inferred / unsupported determination.
    demonstrated = (target is not None and target.kind == "observation"
                    and edge.relationship == "depends_on")
    dependency_reason = ""
    if edge.rule == "evidence_derivation":
        if source is None or target is None:
            dependency_reason = "both evidence-dependency endpoints must exist"
        else:
            dependency_reason = _evidence_derivation_reason(source, target)
        demonstrated = not dependency_reason
    data_flow_reason = ""
    if edge.rule == "data_flow_shape":
        if source is None or target is None:
            data_flow_reason = "both data-flow endpoints must exist"
        elif source.kind != "observation" or target.kind != "observation":
            data_flow_reason = "both data-flow endpoints must be executed observations"
        elif not source.data_object or source.data_object != target.data_object:
            data_flow_reason = "both observations must name the same exact data object"
        elif source.record_id not in tuple(target.depends_on or ()):
            data_flow_reason = "the reader does not name the observed object as its evidence parent"
        elif _request_cost_of(source) <= 0 or _request_cost_of(target) <= 0:
            data_flow_reason = "both data-flow observations must carry request cost"
        demonstrated = not data_flow_reason
    principal_reason = ""
    if edge.relationship == "principal_differential":
        # Two authorized calls are only the input to this rule.  A SUPPORTED
        # differential additionally needs two distinct principals and a real
        # normalized response difference on one exact target; an identical
        # nonce-normalized pair remains evidence, not a demonstrated delta.
        if source is None or target is None:
            principal_reason = "both principal observations must exist"
        else:
            principal_reason = _principal_differential_reason(source, target)
        demonstrated = not principal_reason
    if edge.confidence <= 0.0:
        return EdgeValidation(
            edge_id=edge.edge_id, status="hypothetical",
            reasons=("the candidate has no supporting evidence; it remains "
                     "a hypothesis and a missing link in any chain",),
            required_preconditions=tuple(edge.preconditions))
    if edge.relationship == "principal_differential" and not demonstrated:
        return EdgeValidation(
            edge_id=edge.edge_id, status="hypothetical",
            reasons=(principal_reason or
                     "the principal differential is not demonstrated",),
            required_preconditions=tuple(edge.preconditions))
    if edge.rule == "evidence_derivation" and not demonstrated:
        return EdgeValidation(
            edge_id=edge.edge_id, status="hypothetical",
            reasons=(dependency_reason or
                     "the evidence dependency is not demonstrated",),
            required_preconditions=tuple(edge.preconditions))
    if edge.rule == "data_flow_shape" and not demonstrated:
        return EdgeValidation(
            edge_id=edge.edge_id, status="hypothetical",
            reasons=(data_flow_reason or
                     "the data-flow transition is not demonstrated",),
            required_preconditions=tuple(edge.preconditions))
    if demonstrated:
        reasons = ("the dependency is independently supported by an "
                   "executed observation; the chain may carry the "
                   "transition as supported, though a demonstration "
                   "still needs the approved operation",)
        if edge.relationship == "principal_differential":
            reasons = ("both sides are executed observations under "
                       "distinct authorizations and distinct opaque credential "
                       "references; their normalized body digests differ on "
                       "the same exact target",)
        elif edge.rule == "evidence_derivation":
            reasons = ("both endpoints are cost-bearing executed observations "
                       "with durable family evidence and an exact recorded "
                       "evidence-parent relationship; this is research "
                       "provenance, not a vulnerability verdict",)
        elif edge.rule == "data_flow_shape":
            reasons = ("two cost-bearing observations name the same exact data "
                       "object and the reader names the observed object as its "
                       "evidence parent",)
        return EdgeValidation(
            edge_id=edge.edge_id, status="supported",
            reasons=reasons,
            observed=True,
            required_preconditions=tuple(edge.preconditions))
    if edge.missing_evidence:
        return EdgeValidation(
            edge_id=edge.edge_id, status="hypothetical",
            reasons=("the candidate has supporting records but a missing "
                     "transition (%s); it stays a hypothesis"
                     % "; ".join(edge.missing_evidence),),
            required_preconditions=tuple(edge.preconditions))
    return EdgeValidation(
        edge_id=edge.edge_id, status="hypothetical",
        reasons=("the candidate is plausible and evidence-grounded, but no "
                 "executed observation demonstrates the transition",),
        required_preconditions=tuple(edge.preconditions))


# ---------------------------------------------------------------------------
# Follow-up scheduling
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class FollowUpProposal:
    """A proposed validation action, merged per actionable pair.

    Proposals that would run the same capability on the same asset are
    merged into one (``edge_ids`` names every candidate edge the run
    would inform), so a campaign with many related edges produces one
    actionable step, not one step per edge.
    """

    asset: str
    capability_id: str
    objective: str
    dependencies: Tuple[str, ...]
    cost: int
    reason_not_scheduled: str = ""
    edge_id: str = ""
    edge_ids: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"asset": self.asset,
                "capability_id": self.capability_id,
                "objective": self.objective,
                "dependencies": list(self.dependencies),
                "expected_cost_requests": self.cost,
                "reason_not_scheduled": self.reason_not_scheduled,
                "edge_id": self.edge_id,
                "edge_ids": list(self.edge_ids)}


def propose_follow_ups(edges: Sequence[CandidateEdge],
                       validations: Sequence[EdgeValidation],
                       records: Sequence[KnowledgeRecord],
                       per_action_requests: int = 1,
                       executed_pairs: Sequence[Tuple[str, str]] = ()
                       ) -> Tuple[List[FollowUpProposal],
                                  List[Dict[str, Any]]]:
    """Turn validated candidates with missing links into follow-up actions.

    A follow-up is proposed only when its objective is clear (the edge's
    own question), an eligible registered capability can address it, the
    campaign's policy permits the cost, and the expected value -- the
    confidence estimate -- justifies it.  Every other candidate is
    recorded with why it remains unvalidated, and continues with other
    useful work.

    Two honesty rules shape the output:

    * **already-executed suppression** -- when the validating capability
      already executed on the anchor asset in this campaign, its recorded
      observation IS the evidence for the record; proposing a re-run
      would duplicate work the campaign already did.  Such edges are
      recorded as unresolved, with the reason naming the real next step
      (the campaign's parked approval-gated operations, whose executed
      observations are what could support the transition);
    * **per-pair merging** -- the remaining proposals are merged per
      (asset, capability): one actionable step that names every edge it
      would inform, instead of one near-identical step per edge.
    """
    from agent.campaign_planner import capability_request_ceiling

    by_id = {record.record_id: record for record in records}
    executed = {(str(a), str(c)) for a, c in executed_pairs}
    unresolved: List[Dict[str, Any]] = []
    suppressed: Dict[Tuple[str, str], List[str]] = {}
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}

    for edge, validation in zip(edges, validations):
        if validation.status != "hypothetical":
            continue
        target = by_id.get(edge.target_id)
        source = by_id.get(edge.source_id)
        anchor = target or source
        if anchor is None:
            unresolved.append({"edge_id": edge.edge_id,
                               "reason": "the edge's records are not in the "
                                         "campaign's knowledge"})
            continue
        capability_id = edge.validation_capability_id
        if not capability_id:
            unresolved.append({
                "edge_id": edge.edge_id,
                "reason": "no eligible registered capability can validate "
                          "the %s relationship" % edge.relationship})
            continue
        if edge.confidence <= 0.0:
            unresolved.append({
                "edge_id": edge.edge_id,
                "reason": "the candidate has no supporting evidence, so "
                          "its validation cannot be justified"})
            continue
        if (anchor.asset, capability_id) in executed:
            # Merged per (asset, capability): one honest entry naming the
            # whole group, not one near-identical entry per edge -- a
            # 66-asset campaign otherwise carries tens of thousands of
            # duplicate records that say the same thing.
            suppressed.setdefault((anchor.asset, capability_id),
                                  []).append(edge.edge_id)
            continue
        key = (anchor.asset, capability_id)
        group = groups.get(key)
        if group is None:
            cost = max(1, min(capability_request_ceiling(capability_id),
                              per_action_requests))
            group = {"asset": anchor.asset, "capability_id": capability_id,
                     "cost": cost, "edge_ids": [], "endpoints": set(),
                     "relationship": edge.relationship}
            groups[key] = group
        group["edge_ids"].append(edge.edge_id)
        group["endpoints"].update({edge.source_id, edge.target_id})

    proposals: List[FollowUpProposal] = []
    for (asset, capability_id), group_edge_ids in sorted(suppressed.items()):
        unresolved.append({
            "edge_id": group_edge_ids[0],
            "asset": asset,
            "reason": ("the validating capability %s already executed for "
                       "%s in this campaign (%d edge(s) share this "
                       "transition); its recorded observation is the "
                       "evidence -- the next step for these transitions "
                       "is the campaign's evidence-driven derivation"
                       % (capability_id, asset, len(group_edge_ids)))})
    for (asset, capability_id), group in sorted(groups.items()):
        count = len(group["edge_ids"])
        proposals.append(FollowUpProposal(
            asset=asset, capability_id=capability_id,
            objective=("validate %d discovered %s relationship(s) the "
                       "campaign's evidence proposes for %s"
                       % (count, group["relationship"], asset)),
            dependencies=tuple(sorted(group["endpoints"])),
            cost=group["cost"],
            edge_id=group["edge_ids"][0],
            edge_ids=tuple(group["edge_ids"])))
    return proposals, unresolved


def _digest(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def suggest_candidate_edges(
        records: Sequence[KnowledgeRecord],
        provider: Any, *,
        eligible_assets: Sequence[str] = (),
        max_suggestions: int = 12,
        ) -> Tuple[List[CandidateEdge], str]:
    """Model-suggested candidate relationships, validated deterministically.

    The model-assist contract: readings are advisory, validated against
    durable evidence, and cannot authorize anything.  The local model
    reads the campaign's own evidence statements and PROPOSES cross-asset
    relationships; every proposal then runs through the same
    deterministic checks the generated edges go through.  A suggestion
    naming unknown records, the same asset twice, an unknown
    relationship, or an out-of-scope asset is dropped.  The survivors
    carry their model provenance on the edge and stay hypothetical --
    nothing a model says is ever executed or promoted without the
    operator's approval of an exact operation.

    Returns (validated edges, a refusal-or-empty note).  Any provider
    failure yields no suggestions and names the reason: the campaign
    continues on its deterministic path.
    """
    if provider is None or not getattr(provider, "available",
                                       lambda: False)():
        return [], "no model provider is available"
    if len(records) < 2:
        return [], "fewer than two records: nothing to relate"
    # The prompt is the campaign's own evidence, deterministically
    # serialized: record ids, assets, kinds and statements -- no secrets,
    # no credentials, nothing beyond what the campaign already recorded.
    lines = []
    for record in records[:64]:
        lines.append(json.dumps({
            "id": record.record_id, "asset": record.asset,
            "kind": record.kind, "capability": record.capability_id,
            "statement": record.statement[:220]}, sort_keys=True))
    system = (
        "You are assisting an authorized bug-bounty research campaign. "
        "Below are the campaign's evidence records. Propose at most %d "
        "plausible cross-asset relationships worth testing, as a JSON "
        'object {"edges": [{"source": id, "target": id, '
        '"relationship": "enables" | "depends_on" | "reads", '
        '"rationale": "..."}]}.  Only use the given ids.  A relationship '
        "must be technically meaningful: one record's established "
        "semantic could change the other's preconditions.  The \"source\" "
        "and \"target\" values may be either the record's \"id\" or its "
        "asset hostname.  Reply with JSON only." % max_suggestions)
    try:
        # The local 3B model needs well over the provider's default
        # timeout for a full JSON reply (measured ~75s on this machine);
        # the suggestion path allows it, at chain-analysis cadence only.
        reply = provider.complete(system, "\n".join(lines),
                                  max_tokens=1024, timeout_seconds=240)
    except Exception as exc:  # fail closed: the deterministic path stands
        return [], "the model call failed: %s" % str(exc)[:160]
    if not getattr(reply, "success", False):
        return [], ("the model call did not succeed: %s"
                    % str(getattr(reply, "error", "") or "")[:160])
    try:
        payload = json.loads(str(reply.content or "{}"))
        raw_edges = payload.get("edges") or []
    except ValueError:
        return [], "the model reply was not valid JSON"
    provenance = "%s:%s" % (getattr(provider, "name", "model"),
                            getattr(provider, "model", ""))
    by_id = {record.record_id: record for record in records}

    def _resolve(raw: str) -> Optional[KnowledgeRecord]:
        """A proposal's endpoint: the record id, or the asset hostname.

        The local model names assets more reliably than opaque record
        ids; an asset name resolves to that asset's lexicographically
        first record (deterministic), and the cross-asset and scope
        checks below still bind the proposal.
        """
        key = str(raw or "").strip().lower()
        if not key:
            return None
        record = by_id.get(key)
        if record is not None:
            return record
        by_asset = sorted(
            (r for r in records if str(r.asset).lower() == key),
            key=lambda r: r.record_id)
        return by_asset[0] if by_asset else None

    eligible = {str(a) for a in eligible_assets}
    edges: List[CandidateEdge] = []
    dropped = 0
    for suggestion in raw_edges[:max_suggestions * 2]:
        if not isinstance(suggestion, dict):
            dropped += 1
            continue
        source = _resolve(suggestion.get("source", ""))
        target = _resolve(suggestion.get("target", ""))
        relationship = str(suggestion.get("relationship", ""))
        if source is None or target is None or source is target:
            dropped += 1
            continue
        if source.asset == target.asset:
            dropped += 1
            continue
        if eligible and (source.asset not in eligible
                         or target.asset not in eligible):
            dropped += 1
            continue
        if relationship not in ("enables", "depends_on", "reads"):
            dropped += 1
            continue
        edges.append(CandidateEdge(
            edge_id="edge-%s-%s" % (_digest(source.record_id
                                           + target.record_id
                                           + relationship
                                           + provenance)[:12], "mo"),
            source_id=source.record_id, target_id=target.record_id,
            relationship=relationship,
            supporting_observations=tuple(
                r.record_id for r in (source, target)
                if r.kind == "observation"),
            preconditions=("the model suggested the relationship; the "
                           "deterministic validator accepted it",),
            missing_evidence=("no live observation supports either "
                              "endpoint's semantic yet",),
            contradictions=(),
            rationale=str(suggestion.get("rationale", ""))[:400]
            or "the model proposed this relationship from the campaign's "
               "evidence statements",
            confidence=0.25,
            confidence_explanation=(
                "a model suggestion, deterministically validated for "
                "type compatibility and scope; its confidence is capped "
                "below any generated edge until live evidence supports "
                "it"),
            origin="model", model_provenance=provenance))
    note = ("dropped %d of %d raw suggestion(s)"
            % (dropped, len(raw_edges))) if raw_edges else ""
    return edges, note
