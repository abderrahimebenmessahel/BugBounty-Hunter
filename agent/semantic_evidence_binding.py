"""Deterministic, provenance-bound semantic producer (Grand Integration Phase).

Closes the semantic gap identified by RESEARCH_INTELLIGENCE_CORE_GAP_AUDIT_REPORT.md
by typing retained surface observations into the Phase 40 trusted vocabulary,
honestly:

- A retained observed link establishes STRUCTURE only.  It can legitimately
  become a structural ``parameter`` fact, never an ``object_identifier``,
  ``principal_pair`` or any behavioural semantic.
- Trusted semantics come only from already-admitted ``TrustedSemanticArtifact``
  objects (Phase 44 human fixture ingestion or verified Phase 31 controlled
  external evidence).  This module invents no semantics and admits none.
- Every semantic the evidence class cannot establish becomes a
  ``SemanticEvidenceGap``: a research question and an evidence requirement,
  never an assertion.

Determinism: content-derived identities, canonical sorted output, no
timestamps, no randomness, no memory addresses.  Provenance: every emitted node
carries program, scope, snapshot, source-result and observation identity, plus
the deterministic rule and rule version that produced it.  Fail-closed: every
mismatch, unknown class or insufficient evidence refuses rather than degrading.

No network, no DNS, no sockets, no credentials, no AI providers, no execution.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass

from pathlib import Path
import sys

from agent.provenance_identity import ProvenanceClass

from agent.attack_surface_intelligence import (
    SemanticEvidenceGap, SemanticObservation, SemanticStatus, SemanticSurfaceGraph,
    STRUCTURAL_FACT_TYPES, build_semantic_graph,
)
from agent.offline_research_presentation import ActiveContext
from agent.offline_snapshots import (
    SnapshotConflictError, SnapshotCorruptError, SnapshotError, SnapshotStore,
    SnapshotValidationError, _canonical, _digest, _parse, _read, _publish,
)
from agent.passive_observation_inventory import PassiveResearchSummary, PassiveSummaryStore
from agent.trusted_capability_semantics import (
    SemanticStatus as ArtifactStatus, SemanticType, TrustedSemanticArtifact,
    TrustedSemanticSource,
)
from agent.trusted_semantic_producers import (
    DERIVATION_RULE_VERSION as RECORDED_REPRESENTATION_RULE_VERSION,
    StructuralObservationDescriptor,
    parameter_anchor,
)

PRODUCER_SCHEMA_VERSION = "bbh-semantic-evidence-binding-v1"
PRODUCER_POLICY_VERSION = "structural-fact-or-trusted-semantic-v1"
DERIVATION_RULE_VERSION = "semantic-binding-v1"

MAX_SEMANTIC_OBSERVATIONS = 256
MAX_SEMANTIC_GAPS = 128
MAX_TRUSTED_ARTIFACTS = 64
MAX_REFERENCE_BINDINGS = 512
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_PRESENTATION_BYTES = 256 * 1024

# Evidence classes this producer is permitted to bind.  Anything else refuses.
PERMITTED_EVIDENCE_CLASSES = frozenset({
    "retained_observed_link",      # structural facts from a passive summary
    "trusted_semantic_artifact",   # semantics admitted by an existing boundary
})


# Structural facts this producer may derive, and the only node types that
# retained observed-link evidence can establish without behavioural semantics.
_STRUCTUREAL_RULES = {
    "parameter": "parameter_presence_from_retained_query",
}

# Semantic types that retained link evidence cannot establish, anchored at a
# parameter-bearing endpoint because that is the structural precondition which
# makes them relevant research questions.  Category names extend the existing
# EvidenceRequirement vocabulary in passive_evidence_requirements._RULES.
_PARAMETER_ANCHORED_GAPS = (
    ("object_identity_unavailable", "object_identifier"),
    ("principal_context_unavailable", "principal_pair"),
    ("resource_relationship_unavailable", "resource_relationship"),
    ("authorization_context_unavailable", "authorization_context"),
    ("duplicate_parameter_semantics_unavailable", "duplicate_parameter_semantics"),
    ("request_representation_unavailable", "request_representation"),
)

# Every endpoint raises the request-representation question, whether or not it
# has observed parameters.
_ENDPOINT_ANCHORED_GAPS = (
    ("request_representation_unavailable", "request_representation"),
)

_GAP_REASONS = {
    "object_identity_unavailable":
        "Retained link evidence establishes parameter presence only; object-identifier semantics require behavioural or documentation evidence that is unavailable.",
    "principal_context_unavailable":
        "Retained link evidence establishes no principal pair; principal context requires authenticated-request evidence that is unavailable.",
    "resource_relationship_unavailable":
        "Retained link evidence establishes hyperlink structure only; resource-relationship semantics require binding evidence that is unavailable.",
    "authorization_context_unavailable":
        "Retained link evidence establishes no authorization behaviour; authorization context requires differential evidence that is unavailable.",
    "duplicate_parameter_semantics_unavailable":
        "Retained link evidence establishes a single occurrence only; duplicate-parameter handling behaviour is unavailable.",
    "request_representation_unavailable":
        "Retained link evidence establishes a URL only; the full request representation, including method, headers and body, is unavailable.",
}


def _refuse(message: str) -> None:
    raise SnapshotValidationError(message)


def _budget(size: int, limit: int, name: str) -> None:
    if size > limit:
        _refuse(name + " budget exceeded")


def _identity(data: dict, field: str) -> str:
    from hashlib import sha256
    return sha256(_canonical({k: v for k, v in data.items() if k != field})).hexdigest()[:16]


def _surface_id_token(surface_id: str) -> str:
    """Validate a content-derived surface identity token.

    Surface identities are prefixed short fingerprints (``surf-<sha16>``), not
    full record digests; the store keys on them but must still refuse anything
    that is not a canonical token.
    """
    if (type(surface_id) is not str or not surface_id.startswith("surf-")
            or len(surface_id) > 64
            or not all(c.islower() or c.isdigit() or c == "-" for c in surface_id)):
        _refuse("expected canonical surface identity token")
    return surface_id


def _isolate(active: ActiveContext) -> dict:
    context = active.to_dict()
    return {key: context[key] for key in ("program_id", "snapshot_id", "scope_fingerprint")}


def _source(active_context: ActiveContext, summary: PassiveResearchSummary):
    """Validate the pinned context and re-derive the summary independently."""
    if type(active_context) is not ActiveContext or type(summary) is not PassiveResearchSummary:
        _refuse("exact active context and passive summary required")
    active = ActiveContext(active_context.binding, active_context.snapshot)
    summary = PassiveResearchSummary(summary.payload_json)
    data = summary.to_dict()
    if (data["context"] != active.to_dict() or data["binding"] != active.binding.to_dict()
            or data["snapshot"] != active.snapshot.to_dict()):
        raise SnapshotConflictError("semantic producer context mismatch")
    return active, summary, data


def _parameter_identity(program_id: str, endpoint_id: str, name: str) -> str:
    # Single-sourced in agent.trusted_semantic_producers so a duplicate-binding
    # artifact names the SAME parameter node this loop creates; without that, an
    # artifact could never suppress the gap it resolves.
    return parameter_anchor(program_id, endpoint_id, name)


def _artifact_identity(program_id: str, artifact: TrustedSemanticArtifact) -> str:
    return "tsem-" + _identity(
        {"program_id": program_id, "artifact_id": artifact.artifact_id,
         "semantic_type": artifact.semantic_type.value,
         "candidate_binding": artifact.candidate_binding}, None)


def _bind_recorded_structure(isolation: dict, descriptors, inventory) -> tuple:
    """Project pre-derived structural observations from admitted records.

    The descriptors are produced by
    :func:`agent.trusted_semantic_producers.derive_recorded_structure`, which
    re-runs the existing external classifier.  This function only binds what
    that authority already established; it derives nothing from record content.

    ``inventory`` is the retained passive summary's endpoint inventory.  A
    descriptor's provisional subject anchor is resolved to a real retained
    endpoint only when that endpoint's observed url equals the record's target
    url; otherwise the observation binds at source level and suppresses no gap.
    So a representation can never be anchored to an endpoint the retained
    surface does not contain.

    Returns the bound observations together with the set of subjects for which
    a retained request representation now exists, so the caller can suppress
    the obsolete ``request_representation_unavailable`` gap for those subjects
    alone (spec section 11: an observed representation is not server behaviour,
    so the gap is suppressed only where an observation exists, never removed as
    a category).
    """
    observations = []
    seen = set()
    represented = set()
    by_url = {}
    for item in inventory:
        by_url.setdefault(str(item.get("observed_url", "")), item)
    for descriptor in descriptors:
        if not isinstance(descriptor, StructuralObservationDescriptor):
            _refuse("only pre-derived structural observation descriptors are bindable")
        if descriptor.program_id != isolation["program_id"]:
            _refuse("cross-program structural observation descriptor refused")
        if descriptor.scope_fingerprint != isolation["scope_fingerprint"]:
            _refuse("cross-scope structural observation descriptor refused")
        if descriptor.snapshot_id != isolation["snapshot_id"]:
            _refuse("cross-snapshot structural observation descriptor refused")
        if descriptor.node_type not in STRUCTURAL_FACT_TYPES:
            _refuse("structural descriptor node type is outside the structural vocabulary")
        # Only a real retained endpoint may have its representation gap
        # suppressed; a source-level anchor stays informative and inert.
        item = by_url.get(descriptor.target_url)
        subject_id = str(item["endpoint_id"]) if item is not None else descriptor.subject_id
        if item is not None:
            represented.add(subject_id)
        _budget(len(observations) + 1, MAX_SEMANTIC_OBSERVATIONS, "semantic observation")
        if descriptor.identity in seen:
            _refuse("duplicate structural observation descriptor refused")
        seen.add(descriptor.identity)
        observations.append(SemanticObservation(
            program_id=isolation["program_id"],
            scope_fingerprint=isolation["scope_fingerprint"],
            snapshot_id=isolation["snapshot_id"],
            node_type=descriptor.node_type,
            identity=descriptor.identity,
            semantic_status=SemanticStatus.STRUCTURAL_FACT,
            evidence_class=descriptor.evidence_class,
            derivation_rule=descriptor.derivation_rule,
            derivation_rule_version=descriptor.derivation_rule_version,
            source_reference_id=descriptor.source_reference_id,
            source_result_digest=descriptor.source_result_digest,
            evidence_origin=descriptor.evidence_origin,
        ))
    return tuple(observations), frozenset(represented)


def _established_duplicate_anchors(artifacts) -> set:
    """Parameter anchors a trusted duplicate-binding artifact resolves.

    The producer encodes the resolved parameter in the artifact's
    ``candidate_binding`` as ``DuplicateParameterSemantics:<param-anchor>`` so
    this layer never re-derives semantics from the artifact; it only reads back
    an identity the producer already computed.  Anything not carrying the
    canonical prefix contributes nothing.
    """
    out = set()
    for artifact in artifacts:
        if not isinstance(artifact, TrustedSemanticArtifact):
            _refuse("only admitted TrustedSemanticArtifact objects are bindable")
        if artifact.semantic_type is not SemanticType.DUPLICATE_PARAMETER_SEMANTICS:
            continue
        binding = artifact.candidate_binding
        prefix = "DuplicateParameterSemantics:"
        if binding.startswith(prefix):
            out.add(binding[len(prefix):])
    return out


def _bind_trusted_artifacts(isolation: dict, artifacts) -> tuple:
    """Project already-admitted trusted semantics into provenance-bound nodes.

    The artifacts must already be admitted by an existing boundary (Phase 44
    fixture ingestion or verified Phase 31 controlled external evidence).  This
    function never admits, mints or infers a semantic; it only binds what an
    existing authority already established.
    """
    observations = []
    seen = set()
    for artifact in artifacts:
        if not isinstance(artifact, TrustedSemanticArtifact):
            _refuse("only admitted TrustedSemanticArtifact objects are bindable")
        if artifact.program_id != isolation["program_id"]:
            _refuse("cross-program trusted semantic artifact refused")
        if artifact.status is not ArtifactStatus.RECORDED:
            _refuse("untrusted or invalid semantic artifact refused")
        _budget(len(observations) + 1, MAX_TRUSTED_ARTIFACTS, "trusted artifact")
        identity = _artifact_identity(isolation["program_id"], artifact)
        if identity in seen:
            _refuse("duplicate trusted semantic observation refused")
        seen.add(identity)
        if artifact.source is TrustedSemanticSource.RECORDED_EVIDENCE:
            # Phase 47 external evidence is pinned to one scope; a record bound
            # to any other scope must never project into this surface.
            if artifact.scope_fingerprint != isolation["scope_fingerprint"]:
                _refuse("cross-scope recorded evidence semantic artifact refused")
            evidence_origin = "recorded_evidence"
        else:
            evidence_origin = "trusted_test_fixture"
        # Read back the subject the producer already resolved, never re-derive
        # it: the artifact's candidate_binding names the parameter a duplicate
        # binding concerns, so correlation can be anchored rather than matched
        # by node type alone (spec section 11).
        anchor = ""
        if artifact.semantic_type is SemanticType.DUPLICATE_PARAMETER_SEMANTICS:
            prefix = "DuplicateParameterSemantics:"
            if artifact.candidate_binding.startswith(prefix):
                anchor = artifact.candidate_binding[len(prefix):]
        observations.append(SemanticObservation(
            program_id=isolation["program_id"],
            scope_fingerprint=isolation["scope_fingerprint"],
            snapshot_id=isolation["snapshot_id"],
            node_type=artifact.semantic_type.value,
            identity=identity,
            semantic_status=SemanticStatus.TRUSTED_SEMANTIC,
            evidence_class="trusted_semantic_artifact",
            derivation_rule="admitted_trusted_semantic_artifact",
            derivation_rule_version=DERIVATION_RULE_VERSION,
            source_reference_id=artifact.provenance_reference,
            source_result_digest=artifact.provenance_reference,
            evidence_origin=evidence_origin,
            semantic_anchor=anchor,
        ))
    return tuple(observations)


def _derive(active: ActiveContext, data: dict, artifacts, recorded_structure=()) -> dict:
    """Pure structural-to-semantic derivation; no semantic is ever invented."""
    isolation = _isolate(active)
    inventory = data["inventory"]
    references = {ref["reference_id"]: ref for ref in data["references"]}
    if not references:
        _refuse("canonical source references required")

    # Structural observations projected from already-admitted Phase 31 records.
    # These exist only when a caller supplies them, so a replay that supplies
    # none derives the byte-identical surface it did before this parameter
    # existed (the historical campaign binding stays reproducible).
    represented_structure, represented_subjects = _bind_recorded_structure(
        isolation, recorded_structure, inventory)

    # Parameters whose duplicate-binding semantics an admitted artifact already
    # establishes.  A surface must never say of one parameter both "the
    # duplicate-binding semantic is established" (a trusted node) and "it is
    # unavailable" (a gap); the gap is suppressed for that parameter alone.
    established_duplication = _established_duplicate_anchors(artifacts)

    observations, gaps = {}, {}
    bindings = 0

    def gap(category: str, required_type: str, subject_id: str,
            source_references: tuple) -> None:
        if not set(source_references) <= set(references):
            _refuse("unresolved semantic gap source reference")
        # An endpoint whose request representation is now retained no longer
        # lacks one; the remaining requirement is server behaviour, which the
        # duplicate_parameter_semantics gap already records.  The category
        # itself is never removed, so endpoints without a retained record still
        # raise the question.
        if category == "request_representation_unavailable" and subject_id in represented_subjects:
            return
        # A parameter whose duplicate binding an admitted artifact establishes no
        # longer lacks the semantic.  Only that parameter is affected; every
        # other parameter still raises the honest question.
        if (category == "duplicate_parameter_semantics_unavailable"
                and subject_id in established_duplication):
            return
        material = dict(isolation, category=category, required_semantic_type=required_type,
                        subject_id=subject_id, reason=_GAP_REASONS[category],
                        source_references=sorted(set(source_references)),
                        status="not_established")
        gap_id = "sgap-" + _identity(material, None)
        _budget(len(gaps) + (gap_id not in gaps), MAX_SEMANTIC_GAPS, "semantic gap")
        gaps[gap_id] = SemanticEvidenceGap(
            gap_id=gap_id, program_id=isolation["program_id"],
            scope_fingerprint=isolation["scope_fingerprint"],
            snapshot_id=isolation["snapshot_id"], category=category,
            required_semantic_type=required_type, subject_id=subject_id,
            reason=_GAP_REASONS[category],
            source_references=tuple(sorted(set(source_references))))

    for item in sorted(inventory, key=lambda x: x["endpoint_id"]):
        endpoint_id = item["endpoint_id"]
        references_for_item = tuple(item.get("source_references") or ())
        if not references_for_item:
            _refuse("inventory item without source references")
        anchor = sorted(references_for_item)[0]
        _budget(bindings + 1, MAX_REFERENCE_BINDINGS, "reference binding")
        bindings += 1

        # Request representation is a question for every endpoint.
        for category, required_type in _ENDPOINT_ANCHORED_GAPS:
            gap(category, required_type, endpoint_id, references_for_item)

        for name in sorted(item.get("parameter_names") or ()):
            param_identity = _parameter_identity(isolation["program_id"], endpoint_id, name)
            if param_identity in observations:
                continue
            _budget(len(observations) + 1, MAX_SEMANTIC_OBSERVATIONS, "semantic observation")
            observations[param_identity] = SemanticObservation(
                program_id=isolation["program_id"],
                scope_fingerprint=isolation["scope_fingerprint"],
                snapshot_id=isolation["snapshot_id"],
                node_type="parameter",
                identity=param_identity,
                semantic_status=SemanticStatus.STRUCTURAL_FACT,
                evidence_class="retained_observed_link",
                derivation_rule=_STRUCTUREAL_RULES["parameter"],
                derivation_rule_version=DERIVATION_RULE_VERSION,
                source_reference_id=anchor,
                source_result_digest=references[anchor]["source_result_digest"],
                evidence_origin="retained_observed_link",
            )
            # A structural parameter makes the missing semantics a precise,
            # answerable research question instead of a fabricated claim.
            for category, required_type in _PARAMETER_ANCHORED_GAPS:
                gap(category, required_type, param_identity, references_for_item)

    trusted = _bind_trusted_artifacts(isolation, artifacts)
    # A duplicate-binding artifact must resolve a parameter the retained surface
    # actually observes.  Correlation matches by semantic TYPE, so an artifact
    # anchored at an unobserved parameter would otherwise lend its evidence to an
    # unrelated parameter node -- cross-parameter contamination (spec section 24).
    # Refusing is fail-closed: the artifact is admitted evidence, but it has no
    # subject on this surface and cannot be honestly attached to another one.
    parameter_nodes = {identity for identity, node in observations.items()
                       if node.node_type == "parameter"}
    for anchor in sorted(established_duplication):
        if anchor not in parameter_nodes:
            _refuse("duplicate-binding artifact resolves no observed parameter: "
                    + anchor)
    for node in trusted:
        if node.identity in observations:
            _refuse("trusted semantic collides with a structural identity")
        _budget(len(observations) + 1, MAX_SEMANTIC_OBSERVATIONS, "semantic observation")
        observations[node.identity] = node

    for node in represented_structure:
        if node.identity in observations:
            _refuse("recorded structure collides with an existing identity")
        _budget(len(observations) + 1, MAX_SEMANTIC_OBSERVATIONS, "semantic observation")
        observations[node.identity] = node

    surface = build_semantic_graph(
        program_id=isolation["program_id"],
        scope_fingerprint=isolation["scope_fingerprint"],
        snapshot_id=isolation["snapshot_id"],
        observations=tuple(observations[key] for key in sorted(observations)),
        gaps=tuple(gaps[key] for key in sorted(gaps)),
        source_summary_id=data["summary_id"],
    )
    return {
        "schema_version": PRODUCER_SCHEMA_VERSION,
        "policy_version": PRODUCER_POLICY_VERSION,
        "derivation_rule_version": DERIVATION_RULE_VERSION,
        "surface": surface.to_dict(),
        "provenance_class": ProvenanceClass.DETERMINISTIC_EVIDENCE_BOUND.value,
        "trusted_semantic_count": len(trusted),
        "structural_fact_count": len(surface.structural_observations),
        "semantic_gap_count": len(surface.gaps),
        "authorization_implied": False,
        "execution_ready": False,
        "vulnerability_confirmed": False,
        "boundary": "STOP",
    }


@dataclass(frozen=True, slots=True)
class SemanticEvidenceBinding:
    """Immutable semantic surface plus the derivation that produced it.

    Construction re-derives the whole surface from the retained summary, the
    same admitted artifacts and the same recorded structural observations, then
    byte-compares.  Replay therefore requires all of them to be supplied again:
    they remain durably retained by the existing admission boundary, which stays
    the sole semantic authority.
    """

    payload_json: bytes
    source_summary: PassiveResearchSummary
    semantic_artifacts: tuple = ()
    recorded_structure: tuple = ()

    def __post_init__(self) -> None:
        data = _parse(self.payload_json, MAX_OUTPUT_BYTES)
        if type(self.source_summary) is not PassiveResearchSummary:
            _refuse("canonical source summary required")
        summary = PassiveResearchSummary(self.source_summary.payload_json)
        from agent.offline_snapshots import OperationBinding, ProgramScopeSnapshot
        raw = summary.to_dict()
        active = ActiveContext(OperationBinding(_canonical(raw["binding"])),
                               ProgramScopeSnapshot(_canonical(raw["snapshot"])))
        expected = _derive(active, raw, self.semantic_artifacts, self.recorded_structure)
        if _canonical(data["surface"]) != _canonical(expected["surface"]):
            _refuse("semantic binding provenance, policy or derived content mismatch")
        object.__setattr__(self, "payload_json", _canonical(data))
        object.__setattr__(self, "source_summary", summary)

    def to_dict(self) -> dict:
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)

    @property
    def surface_id(self) -> str:
        return self.to_dict()["surface"]["surface_id"]

    @property
    def provenance_class(self) -> str:
        return self.to_dict()["provenance_class"]

    @property
    def semantic_artifact_ids(self) -> tuple:
        return tuple(sorted({o.source_reference_id for o in self.surface.observations
                             if o.evidence_class == "trusted_semantic_artifact"}))

    @property
    def surface(self) -> SemanticSurfaceGraph:
        return _surface_from_dict(self.to_dict()["surface"])

    def to_json(self) -> str:
        return self.payload_json.decode("utf-8")

    def present(self) -> str:
        data = self.to_dict()
        lines = ["SEMANTIC EVIDENCE BINDING",
                 "Structural facts and trusted semantics only; no authority is created.",
                 "Surface: " + data["surface"]["surface_id"],
                 "Provenance class: " + data["provenance_class"],
                 "Counts: structural=" + str(data["structural_fact_count"])
                 + " trusted=" + str(data["trusted_semantic_count"])
                 + " gaps=" + str(data["semantic_gap_count"])]
        for gap in data["surface"]["gaps"]:
            lines.append("Semantic question: " + _canonical(gap).decode())
        lines.append("Every node is traceable to program, scope, snapshot and source result. STOP")
        text = "\n".join(lines) + "\n"
        _budget(len(text.encode("utf-8")), MAX_PRESENTATION_BYTES, "presentation")
        return text


def _surface_from_dict(data: dict) -> SemanticSurfaceGraph:
    observations = tuple(
        SemanticObservation(
            program_id=item["program_id"], scope_fingerprint=item["scope_fingerprint"],
            snapshot_id=item["snapshot_id"], node_type=item["node_type"],
            identity=item["identity"],
            semantic_status=SemanticStatus(item["semantic_status"]),
            evidence_class=item["evidence_class"],
            derivation_rule=item["derivation_rule"],
            derivation_rule_version=item["derivation_rule_version"],
            source_reference_id=item["source_reference_id"],
            source_result_digest=item["source_result_digest"],
            evidence_origin=item["evidence_origin"],
            # Surfaces persisted before the anchor field carry no key; they hold
            # no anchored trusted semantic, so an empty anchor round-trips them
            # exactly rather than refusing to load the historical campaign.
            semantic_anchor=item.get("semantic_anchor", ""))
        for item in data["observations"])
    gaps = tuple(
        SemanticEvidenceGap(
            gap_id=item["gap_id"], program_id=item["program_id"],
            scope_fingerprint=item["scope_fingerprint"], snapshot_id=item["snapshot_id"],
            category=item["category"], required_semantic_type=item["required_semantic_type"],
            subject_id=item["subject_id"], reason=item["reason"],
            source_references=tuple(item["source_references"]), status=item["status"])
        for item in data["gaps"])
    return build_semantic_graph(
        program_id=data["program_id"], scope_fingerprint=data["scope_fingerprint"],
        snapshot_id=data["snapshot_id"], observations=observations, gaps=gaps,
        source_summary_id=data["source_summary_id"])


def build_semantic_surface(*, active_context: ActiveContext,
                           summary: PassiveResearchSummary,
                           semantic_artifacts: tuple = (),
                           recorded_structure: tuple = (),
                           ) -> SemanticSurfaceGraph:
    """Deterministic producer: retained surface -> provenance-bound semantics.

    Emits structural facts, binds already-admitted trusted semantics and
    already-derived recorded structural observations, and turns every
    unestablishable semantic into an explicit evidence gap.  Pure: no repository
    reads or writes; presentation STOP.
    """
    active, summary, data = _source(active_context, summary)
    for artifact in semantic_artifacts:
        if not isinstance(artifact, TrustedSemanticArtifact):
            _refuse("only admitted trusted semantic artifacts are accepted")
    for descriptor in recorded_structure:
        if not isinstance(descriptor, StructuralObservationDescriptor):
            _refuse("only pre-derived structural observation descriptors are accepted")
    result = _derive(active, data, semantic_artifacts, recorded_structure)
    return _surface_from_dict(result["surface"])


def build_semantic_binding(*, active_context: ActiveContext,
                           summary: PassiveResearchSummary,
                           semantic_artifacts: tuple = (),
                           recorded_structure: tuple = (),
                           ) -> SemanticEvidenceBinding:
    """Build the replayable envelope around a provenance-bound surface.

    Construction re-derives the surface from the retained summary, the same
    admitted artifacts and the same recorded structural observations, then
    byte-compares, so a binding is proof that the artifacts and descriptors
    supplied at replay are the ones that were admitted.
    """
    active, summary, data = _source(active_context, summary)
    for artifact in semantic_artifacts:
        if not isinstance(artifact, TrustedSemanticArtifact):
            _refuse("only admitted trusted semantic artifacts are accepted")
    for descriptor in recorded_structure:
        if not isinstance(descriptor, StructuralObservationDescriptor):
            _refuse("only pre-derived structural observation descriptors are accepted")
    data = _derive(active, data, semantic_artifacts, recorded_structure)
    return SemanticEvidenceBinding(_canonical(data), summary,
                                   tuple(semantic_artifacts), tuple(recorded_structure))


@dataclass(frozen=True, slots=True)
class _StoredBinding:
    payload_json: bytes

    def __post_init__(self) -> None:
        _parse(self.payload_json, MAX_OUTPUT_BYTES)

    def to_dict(self) -> dict:
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)


class SemanticBindingStore:
    """Explicit immutable publication; replay re-derives from the retained summary."""

    def __init__(self, base_dir) -> None:
        self.base_dir = Path(base_dir)

    def _path(self, surface_id: str) -> Path:
        _surface_id_token(surface_id)
        return self.base_dir / (surface_id + ".json")

    def publish(self, binding: SemanticEvidenceBinding) -> SemanticEvidenceBinding:
        if type(binding) is not SemanticEvidenceBinding:
            _refuse("canonical semantic binding required")
        binding = SemanticEvidenceBinding(binding.payload_json, binding.source_summary,
                                          binding.semantic_artifacts,
                                          binding.recorded_structure)
        _publish(self._path(binding.surface_id), _StoredBinding(binding.payload_json))
        return binding

    def load(self, surface_id: str, *, snapshot_store: SnapshotStore,
             designation, summary_store: PassiveSummaryStore,
             summary_id: str, semantic_artifacts: tuple = (),
             recorded_structure: tuple = ()) -> SemanticEvidenceBinding:
        if type(summary_store) is not PassiveSummaryStore:
            _refuse("canonical retained summary store required")
        active = ActiveContext.resolve(snapshot_store, designation)
        summary = summary_store.load(summary_id, active_context=active)
        record = _read(self._path(surface_id), _StoredBinding)
        binding = SemanticEvidenceBinding(record.payload_json, summary,
                                          semantic_artifacts, recorded_structure)
        if binding.surface_id != surface_id:
            raise SnapshotConflictError("semantic binding key mismatch")
        return binding


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("snapshot-root", "operation-id", "program-id", "platform",
                 "snapshot-id", "scope-fingerprint", "summary-root", "summary-id"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--binding-root")
    parser.add_argument("--replay-surface-id")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    args = parser.parse_args(argv)
    try:
        from agent.offline_snapshots import OperationBinding
        designation = OperationBinding.designate(
            operation_id=args.operation_id, expected_program_id=args.program_id,
            expected_platform=args.platform, expected_snapshot_id=args.snapshot_id,
            expected_scope_fingerprint=args.scope_fingerprint)
        snapshots = SnapshotStore(args.snapshot_root)
        summaries = PassiveSummaryStore(args.summary_root)
        active = ActiveContext.resolve(snapshots, designation)
        summary = summaries.load(args.summary_id, active_context=active)
        if args.replay_surface_id:
            if not args.binding_root:
                _refuse("replay requires explicit binding root")
            binding = SemanticBindingStore(args.binding_root).load(
                args.replay_surface_id, snapshot_store=snapshots, designation=designation,
                summary_store=summaries, summary_id=args.summary_id)
        else:
            if args.binding_root:
                _refuse("binding root is replay only")
            data = _derive(active, summary.to_dict(), ())
            binding = SemanticEvidenceBinding(_canonical(data), summary)
    except (SnapshotError, ValueError, OSError, RecursionError):
        sys.stderr.write("Semantic binding refused: invalid or unavailable pinned input.\n")
        return 2
    sys.stdout.write(binding.present() if args.format == "text" else binding.to_json() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
