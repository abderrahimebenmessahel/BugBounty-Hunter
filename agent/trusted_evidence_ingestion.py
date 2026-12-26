"""Phase 44 offline admission of human-acquired research results.

This is a narrow trust boundary, not a collector.  It accepts only an existing
architecture-only provenance token and an exact Phase 35 task/requirement pair.
Human input remains untrusted until every deterministic check succeeds.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from typing import Tuple

from ingestion.transport import ProvenanceClassification, ProvenanceToken
from agent.capability_aware_test_construction import AcquisitionRequirement, ArtifactKind
from agent.evidence_acquisition_planner import AcquisitionTask
from agent.research_state_kernel import ResearchEventType, ResearchStateRepository, ResearchStateSnapshot, replay
from agent.trusted_capability_semantics import SemanticType, TrustedSemanticArtifact, TrustedSemanticSource, semantic_artifact_id
from agent.trusted_semantic_sources import classify_submission

PHASE44_SCHEMA_VERSION = "bbh-trusted-evidence-ingestion-v1"

class AdmissionStatus(str, Enum):
    ADMITTED = "admitted"
    REJECTED = "rejected"

class RejectionReason(str, Enum):
    MALFORMED = "malformed"
    UNKNOWN_TASK = "unknown_task"
    IDENTITY_MISMATCH = "identity_mismatch"
    REQUIREMENT_MISMATCH = "requirement_mismatch"
    UNSUPPORTED_SEMANTIC_TYPE = "unsupported_semantic_type"
    INVALID_PROVENANCE = "invalid_provenance"
    INVALID_INTEGRITY = "invalid_integrity"
    STALE = "stale"
    DUPLICATE = "duplicate"

_KINDS = {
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
}

def _digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]

@dataclass(frozen=True)
class HumanAcquisitionResult:
    """Opaque submission: digest/reference only, never credentials or payload text."""
    result_id: str
    task_id: str
    program_id: str
    candidate_binding: str
    capability: str
    requirement_id: str
    semantic_type: SemanticType
    evidence_ids: Tuple[str, ...]
    content_digest: str
    provenance: ProvenanceToken
    schema_version: str = PHASE44_SCHEMA_VERSION

    def __post_init__(self):
        if (not self.result_id or not self.task_id or not self.program_id or not self.candidate_binding.startswith("HighValueCandidate:")
                or not self.capability or not self.requirement_id or not self.evidence_ids or any(not x for x in self.evidence_ids)
                or len(self.content_digest) != 16 or self.schema_version != PHASE44_SCHEMA_VERSION):
            raise ValueError("malformed human acquisition result")

    @property
    def fingerprint(self) -> str:
        return _digest((self.schema_version, self.result_id, self.task_id, self.program_id, self.candidate_binding,
                        self.capability, self.requirement_id, self.semantic_type.value, tuple(sorted(self.evidence_ids)),
                        self.content_digest, self.provenance.transport_type, self.provenance.classification.value,
                        self.provenance.timestamp, self.provenance.request_id))

    def to_record(self, status: AdmissionStatus, reason: str) -> dict:
        body={"record_id":"result-"+self.result_id,"program_id":self.program_id,"result_id":self.result_id,
              "task_id":self.task_id,"candidate_binding":self.candidate_binding,"capability":self.capability,
              "requirement_id":self.requirement_id,"semantic_type":self.semantic_type.value,
              "evidence_ids":list(sorted(self.evidence_ids)),"content_digest":self.content_digest,
              "provenance_transport":self.provenance.transport_type,"provenance_classification":self.provenance.classification.value,
              "result_fingerprint":self.fingerprint,"status":status.value,"reason":reason}
        body["fingerprint"]=_digest(body)
        return body

@dataclass(frozen=True)
class AdmissionDecision:
    status: AdmissionStatus
    result_id: str
    reason: str
    semantic_artifact: TrustedSemanticArtifact | None
    snapshot: ResearchStateSnapshot
    execution_authorized: bool = False

def _rejected(repository: ResearchStateRepository, result: HumanAcquisitionResult, reason: RejectionReason) -> AdmissionDecision:
    record=result.to_record(AdmissionStatus.REJECTED, reason.value)
    # Multiple independent rejections of one result are auditable without
    # overwriting the immutable prior record.
    record["record_id"]="rejection-"+result.result_id+"-"+reason.value+"-"+result.fingerprint
    material=dict(record); material.pop("fingerprint",None); record["fingerprint"]=_digest(material)
    snapshot=repository.append_batch(((ResearchEventType.ACQUISITION_RESULT_SUBMITTED,result.result_id,(result.task_id,)),
                                      (ResearchEventType.ACQUISITION_RESULT_REJECTED,result.result_id,(reason.value,result.task_id))), (record,))
    return AdmissionDecision(AdmissionStatus.REJECTED,result.result_id,reason.value,None,snapshot)

def admit_human_result(repository: ResearchStateRepository, result: HumanAcquisitionResult,
                       task: AcquisitionTask, requirement: AcquisitionRequirement,
                       stale: bool = False) -> AdmissionDecision:
    """Validate and atomically promote one exact offline fixture-backed result.

    The only accepted provenance is the existing immutable architecture-only
    fixture token.  A submitted string cannot claim recorded/live provenance.
    """
    if repository.program_id != result.program_id:
        # Foreign input never enters this program's durable state.
        return AdmissionDecision(AdmissionStatus.REJECTED,result.result_id,RejectionReason.IDENTITY_MISMATCH.value,None,repository.load_snapshot() if repository.path.exists() else replay(repository.program_id,()))
    if stale: return _rejected(repository,result,RejectionReason.STALE)
    if any(r.get("result_id")==result.result_id for r in repository.load_records()):
        # Keep the original immutable admission record intact; a duplicate is
        # auditable as an event but can never create another semantic artifact.
        snapshot=repository.append(ResearchEventType.ACQUISITION_RESULT_REJECTED,"duplicate:"+result.result_id,(RejectionReason.DUPLICATE.value,result.task_id))
        return AdmissionDecision(AdmissionStatus.REJECTED,result.result_id,RejectionReason.DUPLICATE.value,None,snapshot)
    if (task.task_id!=result.task_id or task.program_id!=result.program_id or task.candidate_binding!=result.candidate_binding
            or task.capability!=result.capability): return _rejected(repository,result,RejectionReason.UNKNOWN_TASK)
    if (task.requirement_id!=result.requirement_id or requirement.requirement_id!=result.requirement_id
            or requirement.source_binding!=result.candidate_binding): return _rejected(repository,result,RejectionReason.REQUIREMENT_MISMATCH)
    if _KINDS.get(result.semantic_type)!=requirement.kind: return _rejected(repository,result,RejectionReason.UNSUPPORTED_SEMANTIC_TYPE)
    try:
        classify_submission(result.provenance,result.semantic_type)
    except ValueError:
        return _rejected(repository,result,RejectionReason.INVALID_PROVENANCE)
    expected=semantic_artifact_id(result.program_id,result.candidate_binding,result.semantic_type,tuple(sorted(result.evidence_ids)))
    semantic=TrustedSemanticArtifact(expected,result.program_id,result.candidate_binding,result.capability,result.semantic_type,
                                     tuple(sorted(result.evidence_ids)),"phase44:"+result.fingerprint,TrustedSemanticSource.TRUSTED_TEST_FIXTURE)
    record=result.to_record(AdmissionStatus.ADMITTED,"exact task, requirement, semantic type, and fixture provenance")
    snapshot=repository.append_batch(((ResearchEventType.ACQUISITION_RESULT_SUBMITTED,result.result_id,(task.task_id,)),
                                      (ResearchEventType.ACQUISITION_RESULT_ADMITTED,result.result_id,(semantic.artifact_id,)),
                                      (ResearchEventType.SEMANTIC_ARTIFACT_PROMOTED,semantic.artifact_id,(result.result_id,requirement.requirement_id)),
                                      (ResearchEventType.REQUIREMENT_SATISFIED,requirement.requirement_id,(semantic.artifact_id,))), (record,))
    return AdmissionDecision(AdmissionStatus.ADMITTED,result.result_id,"admitted as architecture-only trusted fixture semantics",semantic,snapshot)
