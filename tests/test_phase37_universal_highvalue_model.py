import pytest
from agent.capability_aware_test_construction import Capability
from agent.trusted_capability_semantics import SemanticType, TrustedSemanticArtifact, TrustedSemanticSource
from agent.universal_highvalue_test_model import ConstructionStatus, construct_universal_test, research_queue_item

def sem(kind, capability="blind_ssrf", ident="s1"):
    return TrustedSemanticArtifact(ident, "p37", "HighValueCandidate:c37", capability, kind, ("e37",), "fixture:e37", TrustedSemanticSource.TRUSTED_TEST_FIXTURE)

def build(capability, items=()):
    return construct_universal_test("p37", "HighValueCandidate:c37", capability, "https://api.example.test/x", ("e37",), items)

def test_missing_semantics_blocks_and_emits_read_only_research_queue():
    result = build(Capability.BLIND_SSRF)
    assert result.status is ConstructionStatus.BLOCKED
    assert research_queue_item(result)["execution_authorized"] is False

def test_complete_semantics_yields_intent_not_false_testcase():
    result = build(Capability.BLIND_SSRF, (sem(SemanticType.MUTATION_INPUT), sem(SemanticType.CALLBACK_IDENTITY, ident="s2"), sem(SemanticType.BASELINE_BEHAVIOR, ident="s3")))
    assert result.status is ConstructionStatus.TEST_INTENT_READY
    assert "cannot faithfully" in result.blocked_reasons[0]

def test_differential_and_observation_statuses_are_preserved():
    idor = build(Capability.IDOR_BOLA, (sem(SemanticType.PRINCIPAL_PAIR, "idor_bola"), sem(SemanticType.RESOURCE_RELATIONSHIP, "idor_bola", "s2"), sem(SemanticType.DIFFERENTIAL_CONTEXT, "idor_bola", "s3")))
    ede = build(Capability.EXCESSIVE_DATA_EXPOSURE)
    assert idor.status is ConstructionStatus.TEST_INTENT_READY
    assert ede.status is ConstructionStatus.TEST_INTENT_READY

@pytest.mark.parametrize("changes", [("other", "HighValueCandidate:c37", "blind_ssrf"), ("p37", "HighValueCandidate:other", "blind_ssrf"), ("p37", "HighValueCandidate:c37", "graphql_mutation")])
def test_identity_and_capability_confusion_fail_closed(changes):
    item = TrustedSemanticArtifact("s", changes[0], changes[1], changes[2], SemanticType.CALLBACK_IDENTITY, ("e",), "fixture:e", TrustedSemanticSource.TRUSTED_TEST_FIXTURE)
    with pytest.raises(ValueError): build(Capability.BLIND_SSRF, (item,))

def test_replay_and_static_no_execution():
    a, b = build(Capability.BLIND_SSRF), build(Capability.BLIND_SSRF)
    assert a.to_dict() == b.to_dict()
    import agent.universal_highvalue_test_model as module
    source = open(module.__file__, encoding="utf-8").read()
    for banned in ("import requests", "import socket", "ControlledExecutionGate(", "HttpGetEvidenceAdapter(", "LiveAuthorization("):
        assert banned not in source
