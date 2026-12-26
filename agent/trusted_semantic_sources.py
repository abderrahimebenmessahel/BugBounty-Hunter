"""Phase 45 source-specific policy for offline semantic evidence.

There are no collectors here.  The policy only classifies existing local
fixture submissions and records already admitted by Phase 44.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Tuple
import hashlib
import json

from ingestion.transport import ProvenanceClassification, ProvenanceToken
from agent.research_state_kernel import ResearchStateRepository
from agent.trusted_capability_semantics import SemanticStatus, SemanticType, TrustedSemanticArtifact, TrustedSemanticSource, semantic_artifact_id

class SemanticSourceKind(str, Enum):
    LOCAL_ARCHITECTURE_FIXTURE="local_architecture_fixture"
    PERSISTED_ADMISSION_RECORD="persisted_admission_record"
    FUTURE_EXTERNAL="future_external"
    PHASE31_CONTROLLED_EXTERNAL="phase31_controlled_external"

@dataclass(frozen=True)
class SemanticSourcePolicy:
    kind: SemanticSourceKind
    admitted: bool
    provenance_classification: ProvenanceClassification | None
    allowed_semantic_types: Tuple[SemanticType,...]
    reason: str

_ALL=tuple(SemanticType)
POLICIES={
    SemanticSourceKind.LOCAL_ARCHITECTURE_FIXTURE: SemanticSourcePolicy(SemanticSourceKind.LOCAL_ARCHITECTURE_FIXTURE,True,ProvenanceClassification.ARCHITECTURE_ONLY,_ALL,"existing LocalFixtureTransport fixture provenance only"),
    SemanticSourceKind.PERSISTED_ADMISSION_RECORD: SemanticSourcePolicy(SemanticSourceKind.PERSISTED_ADMISSION_RECORD,True,ProvenanceClassification.ARCHITECTURE_ONLY,_ALL,"existing Phase 44 admitted records only"),
    SemanticSourceKind.FUTURE_EXTERNAL: SemanticSourcePolicy(SemanticSourceKind.FUTURE_EXTERNAL,False,None,(),"future boundary only; no collector or admission in Phase 45"),
    # This is intentionally not a generic external policy.  The admission
    # boundary independently verifies a complete Phase 31 record before a
    # record can be classified under this source kind.
    SemanticSourceKind.PHASE31_CONTROLLED_EXTERNAL: SemanticSourcePolicy(SemanticSourceKind.PHASE31_CONTROLLED_EXTERNAL,True,ProvenanceClassification.EXECUTION_AUTHORIZED,_ALL,"verified Phase 31 controlled external evidence only"),
}

def classify_submission(provenance: ProvenanceToken, semantic_type: SemanticType)->SemanticSourcePolicy:
    policy=POLICIES[SemanticSourceKind.LOCAL_ARCHITECTURE_FIXTURE]
    if (provenance.transport_type!="LocalFixtureTransport" or provenance.classification is not policy.provenance_classification
            or semantic_type not in policy.allowed_semantic_types):
        raise ValueError("submission source is not an admitted offline semantic source")
    return policy

def classify_phase31_controlled_external(record: Mapping[str, object]) -> SemanticSourcePolicy:
    """Classify only a persisted record admitted by the dedicated Phase 31 boundary."""
    policy=POLICIES[SemanticSourceKind.PHASE31_CONTROLLED_EXTERNAL]
    material=dict(record); supplied=material.pop("fingerprint",None)
    expected=hashlib.sha256(json.dumps(material,sort_keys=True,separators=(",",":")).encode()).hexdigest()[:16]
    if (record.get("status") != "admitted" or record.get("schema_version") != "bbh-external-controlled-evidence-v1"
            or record.get("provenance_classification") != ProvenanceClassification.EXECUTION_AUTHORIZED.value
            or not str(record.get("record_id","")).startswith("external-evidence-")
            or supplied != expected):
        raise ValueError("source is not verified Phase 31 controlled external evidence")
    return policy

def external_candidate_binding(record: Mapping[str, object]) -> str:
    """Deterministic candidate binding for an admitted Phase 31 external record."""
    return "ExternalControlledEvidence:" + str(record["record_id"])

# A verified Phase 31 controlled GET establishes exactly one honest semantic: an
# immutable recorded baseline observation of the target endpoint.  It never
# establishes object identity, callback identity, mutation input or any other
# capability semantic, because the record carries no behavioural evidence for
# them.  Every method outside this table is refused, so the rule stays fail
# closed and cannot inflate a passive observation into a vulnerability class.
_EXTERNAL_METHOD_SEMANTICS = {
    "GET": (SemanticType.BASELINE_BEHAVIOR, "baseline_observation"),
}

def admit_recorded_evidence(record: Mapping[str, object], scope_fingerprint: str) -> TrustedSemanticArtifact:
    """Bind ONE already-admitted Phase 31 external record as RECORDED_EVIDENCE.

    This consumes an existing admission result produced by the Phase 31
    boundary and re-runs the existing external classifier; it never re-verifies
    Phase 31 execution itself, never mints authorization, never alters scope and
    never infers a semantic beyond what the recorded method honestly supports.

    ``scope_fingerprint`` is the pinned scope identity of the caller's
    ActiveContext.  A record's own scope digest is the 16-character prefix of
    that fingerprint, so requiring the prefix to match proves the record's scope
    IS the pinned scope before any semantic is bound to it.
    """
    policy = classify_phase31_controlled_external(record)
    program_id = str(record["program_id"])
    pinned = str(scope_fingerprint or "")
    record_scope = str(record.get("scope_fingerprint", ""))
    if not pinned.startswith(record_scope) or not record_scope:
        raise ValueError("recorded evidence record is not pinned to this scope")
    method = str(record.get("method", "")).upper()
    if method not in _EXTERNAL_METHOD_SEMANTICS:
        raise ValueError("recorded evidence method establishes no trusted semantic")
    semantic_type, capability = _EXTERNAL_METHOD_SEMANTICS[method]
    if semantic_type not in policy.allowed_semantic_types:
        raise ValueError("recorded evidence semantic is outside the admitted policy")
    binding = external_candidate_binding(record)
    evidence_ids = tuple(sorted({str(record["record_id"]), str(record["evidence_result_id"])}))
    provenance_reference = "phase31:" + str(record["fingerprint"])
    artifact_id = semantic_artifact_id(program_id, binding, semantic_type, evidence_ids)
    return TrustedSemanticArtifact(
        artifact_id, program_id, binding, capability, semantic_type, evidence_ids,
        provenance_reference, TrustedSemanticSource.RECORDED_EVIDENCE,
        pinned, SemanticStatus.RECORDED)

def replay_admitted_semantics(repository: ResearchStateRepository, program_id: str, candidate_binding: str,
                              capability: str, scope_fingerprint: str = None
                              )->Tuple[TrustedSemanticArtifact,...]:
    """Reproject only existing, fingerprint-verified admission records.

    Two record families replay, and nothing else: Phase 44 fixture admissions
    (TRUSTED_TEST_FIXTURE, LocalFixtureTransport + ARCHITECTURE_ONLY) and
    verified Phase 31 controlled external evidence (RECORDED_EVIDENCE).  Any
    other persisted record is refused rather than degraded.

    External records are bound to the caller's pinned scope fingerprint, which
    the record's own scope digest must prefix.
    """
    if repository.program_id!=program_id or not capability:
        raise ValueError("source replay identity mismatch")
    if not (candidate_binding.startswith("HighValueCandidate:")
            or candidate_binding.startswith("ExternalControlledEvidence:")):
        raise ValueError("source replay identity mismatch")
    result=[]; seen=set()
    for record in repository.load_records():
        if record.get("status")!="admitted": continue
        if record.get("schema_version")=="bbh-external-controlled-evidence-v1":
            # Phase 47: verified Phase 31 controlled external evidence replays
            # as RECORDED_EVIDENCE.  The existing classifier is the only
            # authority for this source kind; it re-checks status, schema,
            # provenance class, record identity and the record fingerprint.
            classify_phase31_controlled_external(record)
            if record.get("program_id")!=program_id:
                raise ValueError("cross-program recorded evidence replay refused")
            if external_candidate_binding(record)!=candidate_binding: continue
            method_semantics=_EXTERNAL_METHOD_SEMANTICS.get(str(record.get("method","")).upper())
            if method_semantics is None or capability!=method_semantics[1]:
                continue
            if not scope_fingerprint:
                raise ValueError("recorded evidence replay requires the pinned scope fingerprint")
            artifact=admit_recorded_evidence(record, scope_fingerprint)
            if artifact.artifact_id in seen: raise ValueError("duplicate persisted semantic source")
            seen.add(artifact.artifact_id)
            result.append(artifact)
            continue
            if (record.get("candidate_binding"),record.get("capability"))!=(candidate_binding,capability): continue
            # Schema isolation: an external-schema record rewritten to carry
            # fixture fields is refused here instead of being degraded into a
            # fixture artifact, so the two record families can never cross.
            if record.get("schema_version")=="bbh-external-controlled-evidence-v1":
                raise ValueError("untrusted persisted source")
        if record.get("provenance_transport")!="LocalFixtureTransport" or record.get("provenance_classification")!=ProvenanceClassification.ARCHITECTURE_ONLY.value:
            raise ValueError("untrusted persisted source")
        semantic_type=SemanticType(record["semantic_type"])
        artifact_id=semantic_artifact_id(program_id,candidate_binding,semantic_type,tuple(record["evidence_ids"]))
        if artifact_id in seen: raise ValueError("duplicate persisted semantic source")
        seen.add(artifact_id)
        result.append(TrustedSemanticArtifact(artifact_id,program_id,candidate_binding,capability,semantic_type,tuple(record["evidence_ids"]),"phase44:"+record["result_fingerprint"],TrustedSemanticSource.TRUSTED_TEST_FIXTURE,SemanticStatus.RECORDED))
    return tuple(sorted(result,key=lambda item:item.artifact_id))
