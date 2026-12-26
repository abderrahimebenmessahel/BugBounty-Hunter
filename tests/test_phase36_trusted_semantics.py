import pytest

from agent.capability_aware_test_construction import ArtifactKind
from agent.trusted_capability_semantics import (SemanticStatus, SemanticType, TrustedSemanticArtifact,
    TrustedSemanticSource, project_semantics, semantic_artifact_id)

def artifact(**changes):
    values = dict(artifact_id="sem-1", program_id="p36", candidate_binding="HighValueCandidate:c36",
                  capability="blind_ssrf", semantic_type=SemanticType.CALLBACK_IDENTITY,
                  source_evidence_ids=("e36",), provenance_reference="fixture:e36",
                  source=TrustedSemanticSource.TRUSTED_TEST_FIXTURE)
    values.update(changes)
    return TrustedSemanticArtifact(**values)

def test_exact_typed_projection_is_deterministic_and_opaque():
    item = artifact()
    first = project_semantics((item,), "p36", "HighValueCandidate:c36", "blind_ssrf")
    second = project_semantics((item,), "p36", "HighValueCandidate:c36", "blind_ssrf")
    assert first == second and first[0].kind is ArtifactKind.CALLBACK_IDENTITY
    assert semantic_artifact_id("p36", "HighValueCandidate:c36", SemanticType.CALLBACK_IDENTITY, ("e36",)) == semantic_artifact_id("p36", "HighValueCandidate:c36", SemanticType.CALLBACK_IDENTITY, ("e36",))

@pytest.mark.parametrize("changes", [{"program_id":"other"}, {"candidate_binding":"HighValueCandidate:other"}, {"capability":"graphql_mutation"}])
def test_identity_confusion_is_rejected(changes):
    with pytest.raises(ValueError):
        project_semantics((artifact(**changes),), "p36", "HighValueCandidate:c36", "blind_ssrf")

def test_untrusted_claim_and_missing_provenance_are_refused():
    with pytest.raises(ValueError): artifact(source_evidence_ids=())
    with pytest.raises(ValueError): artifact(status=SemanticStatus.INVALID)

def test_duplicate_identity_and_static_no_egress():
    with pytest.raises(ValueError): project_semantics((artifact(), artifact()), "p36", "HighValueCandidate:c36", "blind_ssrf")
    import agent.trusted_capability_semantics as module
    source = open(module.__file__, encoding="utf-8").read()
    for banned in ("import requests", "import httpx", "import socket", "import urllib", "ControlledExecutionGate(", "HttpGetEvidenceAdapter(", "LiveAuthorization("):
        assert banned not in source
