"""Phase 36 typed, offline semantics.  This module never infers or executes."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from agent.capability_aware_test_construction import ArtifactKind, TrustedArtifact

SEMANTICS_SCHEMA_VERSION = "bbh-trusted-capability-semantics-v1"

class SemanticType(str, Enum):
    MUTATION_INPUT = "mutation_input"
    PARAMETER_SEMANTICS = "parameter_semantics"
    BUSINESS_RULE = "business_rule"
    RACE_CONFIGURATION = "race_configuration"
    PRINCIPAL_PAIR = "principal_pair"
    RESOURCE_RELATIONSHIP = "resource_relationship"
    CALLBACK_IDENTITY = "callback_identity"
    GRAPHQL_SCHEMA_CONTEXT = "graphql_schema_context"
    GRAPHQL_OPERATION = "graphql_operation"
    DIFFERENTIAL_CONTEXT = "differential_context"
    BASELINE_BEHAVIOR = "baseline_behavior"
    DUPLICATE_PARAMETER_SEMANTICS = "duplicate_parameter_semantics"

class SemanticStatus(str, Enum):
    RECORDED = "recorded"
    INVALID = "invalid"

class TrustedSemanticSource(str, Enum):
    RECORDED_EVIDENCE = "recorded_evidence"
    TRUSTED_TEST_FIXTURE = "trusted_test_fixture"

_KIND = {
    SemanticType.MUTATION_INPUT: ArtifactKind.AUTHORIZED_MUTATION_INPUT,
    SemanticType.PARAMETER_SEMANTICS: ArtifactKind.DUPLICATE_PARAMETER_SEMANTICS,
    SemanticType.BUSINESS_RULE: ArtifactKind.AUTHORIZED_BUSINESS_SEMANTICS,
    SemanticType.RACE_CONFIGURATION: ArtifactKind.PRESERVED_RACE_BUDGET,
    SemanticType.PRINCIPAL_PAIR: ArtifactKind.PRINCIPAL_PAIR,
    SemanticType.RESOURCE_RELATIONSHIP: ArtifactKind.RESOURCE_BINDING,
    SemanticType.CALLBACK_IDENTITY: ArtifactKind.CALLBACK_IDENTITY,
    SemanticType.GRAPHQL_SCHEMA_CONTEXT: ArtifactKind.GRAPHQL_MUTATION_SEMANTICS,
    SemanticType.GRAPHQL_OPERATION: ArtifactKind.GRAPHQL_MUTATION_SEMANTICS,
    SemanticType.DIFFERENTIAL_CONTEXT: ArtifactKind.DIFFERENTIAL_CONTEXT,
    SemanticType.BASELINE_BEHAVIOR: ArtifactKind.IMMUTABLE_EVIDENCE,
    # The twelfth member.  It exists so an authorized duplicate-request binding
    # can be carried as a trusted semantic artifact; its producer is contract
    # gated and never fires on retained passive evidence (see
    # agent.trusted_semantic_producers.PRODUCER_REACHABLE_TYPES).
    SemanticType.DUPLICATE_PARAMETER_SEMANTICS: ArtifactKind.DUPLICATE_PARAMETER_SEMANTICS,
}

@dataclass(frozen=True)
class TrustedSemanticArtifact:
    """Opaque semantic reference, never a payload, authority, or credential."""
    artifact_id: str
    program_id: str
    candidate_binding: str
    capability: str
    semantic_type: SemanticType
    source_evidence_ids: Tuple[str, ...]
    provenance_reference: str
    source: TrustedSemanticSource
    scope_fingerprint: str = ""
    status: SemanticStatus = SemanticStatus.RECORDED

    def __post_init__(self):
        if not self.artifact_id or not self.program_id or not self.candidate_binding:
            raise ValueError("semantic artifact requires exact identity binding")
        if not self.source_evidence_ids or not self.provenance_reference:
            raise ValueError("semantic artifact requires recorded evidence and provenance reference")
        if self.source not in TrustedSemanticSource or self.status is not SemanticStatus.RECORDED:
            raise ValueError("untrusted or invalid semantic artifact is refused")
        if self.source is TrustedSemanticSource.RECORDED_EVIDENCE and not self.scope_fingerprint:
            raise ValueError("recorded evidence semantic artifact requires pinned scope fingerprint")

    def to_trusted_artifact(self) -> TrustedArtifact:
        """Narrow projection for the existing Phase 35 resolver; no trust is minted."""
        return TrustedArtifact(self.artifact_id, self.program_id, _KIND[self.semantic_type],
                               self.candidate_binding, self.provenance_reference)

    def to_dict(self) -> dict:
        """Serialization contract for read-only presentation layers.

        Exposes only identity, binding and provenance fields — never a payload,
        credential or authority.  Enum members are narrowed to their string
        values so the projection stays stable across schema versions.
        """
        return {
            "artifact_id": self.artifact_id,
            "program_id": self.program_id,
            "candidate_binding": self.candidate_binding,
            "capability": self.capability,
            "semantic_type": self.semantic_type.value,
            "source_evidence_ids": list(self.source_evidence_ids),
            "provenance_reference": self.provenance_reference,
            "source": self.source.value,
            "scope_fingerprint": self.scope_fingerprint,
            "status": self.status.value,
        }

def semantic_artifact_id(program_id: str, candidate_binding: str, semantic_type: SemanticType,
                         source_evidence_ids: Tuple[str, ...]) -> str:
    """Stable identity; duplicate inputs derive the same ID and are detectable."""
    canonical = "|".join((SEMANTICS_SCHEMA_VERSION, program_id, candidate_binding,
                            semantic_type.value, *sorted(source_evidence_ids)))
    return "sem-" + hashlib.sha256(canonical.encode()).hexdigest()[:16]

def project_semantics(artifacts: Tuple[TrustedSemanticArtifact, ...], program_id: str,
                      candidate_binding: str, capability: str) -> Tuple[TrustedArtifact, ...]:
    """Reject cross-program/candidate/capability/duplicate semantics fail-closed."""
    seen, projected = set(), []
    for item in artifacts:
        if item.program_id != program_id or item.candidate_binding != candidate_binding or item.capability != capability:
            raise ValueError("semantic artifact identity mismatch")
        if item.artifact_id in seen:
            raise ValueError("duplicate semantic artifact identity")
        seen.add(item.artifact_id)
        projected.append(item.to_trusted_artifact())
    return tuple(projected)
