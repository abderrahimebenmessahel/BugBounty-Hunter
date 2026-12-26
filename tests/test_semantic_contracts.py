"""Focused contract tests for W2 semantic evidence (Model 2).

Every test is offline.  The required proofs from the workstream are here:

* populated owner-specific resources produce meaningful semantic evidence;
* empty / generic responses stay inconclusive (never a refutation);
* cross-principal and cross-tenant data cannot leak through public projections;
* historical records remain readable or are quarantined with a reason;
* restart/reload preserves provenance and semantics;
* no secret canary appears in durable public artifacts.

The C6 readiness contract is tested here as a pure contract; the execution-path
module ``agent/test_state_readiness.py`` belongs to Model 1 (amendment A-1).
"""
from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest

from agent.semantic_contracts import (
    AcquisitionContext, AcquisitionMode, AdapterStatus, ApplicationRouteReference,
    AttestationConfidence, AttestationProducer, AuthState, CandidateReference,
    CandidateStatus, ClaimAssertion, ClaimDimension, ComparisonClass,
    ComparisonOutcome, ComparisonReference,
    EvidenceProvenanceReference, HypothesisReference, HypothesisStatus,
    OperationReference, PreconditionName, PrincipalRole, PrincipalSessionReference,
    PrincipalTestState, ProvenanceClass, PublicContentClass,
    PublicSemanticClassification, RedactionClass,
    ResourceOperationBinding, ResourceOwnership, ResourceProvisioning,
    ResourceReference, ResourceState, RetentionStatus, SemanticAttestation,
    SemanticClaim, SemanticContractError, SemanticEvidenceRecord,
    SurfaceAdapterOutcome,
    TestStateReadiness as Readiness, TestStateRequirements as ReadinessRequirements,
    WorkflowPositionReference,
    adapt_application_surface, attestation_from_trusted_artifact,
    blocked_by_test_state, bridge_resource_to_operation, canonical_route,
    claims_from_public_classification, classify_comparison,
    classify_public_response, derive_resource_id,
    empty_review_readiness, evaluate_test_state_readiness,
    state_transition_claim,
    provenance_from_evidence_result, provenance_from_external_record,
    provenance_from_response_observation, provenance_from_retention_outcome,
    validate_principal_pair,
)
from agent.trusted_capability_semantics import (
    SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
)

PROGRAM = "1078"
SCOPE = "ab4bb23b67b36226"
OPFP = "opfp-" + "a" * 16
OTHER_OPFP = "opfp-" + "b" * 16
NOW = 1_700_000_000
CANARY = "sk-live-CANARY0123456789abcdef"
ASSET = "account.example.test"


def _principal(ref="principal-a", role=PrincipalRole.SINGLE, cred=None,
               tenant="tenant-1", pair="", program=PROGRAM):
    return PrincipalSessionReference(
        principal_ref=ref, auth_state=AuthState.AUTHENTICATED,
        session_handle="session-" + ref.replace("principal-", ""),
        credential_reference=cred or ("credential-ref-" + ref[-1]),
        program_id=program, role=role, pair_id=pair,
        issued_epoch=NOW - 100, expires_epoch=NOW + 1000,
        tenant_handle=tenant)


def _acquisition(mode=AcquisitionMode.CONTROLLED_OPERATION, opfp=OPFP):
    return AcquisitionContext(
        acquisition_mode=mode, capability_id="controlled_observation",
        authorization_reference="lauth-1", approval_reference="appr-1",
        operation_fingerprint=opfp, observed_epoch=NOW)


def _resource(principal_ref="principal-a", *, state=ResourceState.POPULATED,
              ownership=ResourceOwnership.OWNER_SPECIFIC,
              provisioning=ResourceProvisioning.OPERATOR_OWNED_EXISTING,
              source="evidence:resource-1", program=PROGRAM, rtype="account"):
    return ResourceReference(
        resource_id=derive_resource_id(program, rtype, source, principal_ref),
        resource_type=rtype, ownership=ownership, populated_state=state,
        program_id=program, principal_ref=principal_ref,
        source_reference=source, provisioning=provisioning)


def _route(program=PROGRAM, method="GET", source="evidence:route"):
    return ApplicationRouteReference(
        route_id="route-0123456789abcdef", program_id=program,
        asset=ASSET, method=method,
        canonical_route="https://%s/account/1" % ASSET,
        path="/account/1", query_keys=(), resource_type="account",
        source_evidence_id=source)


def _provenance(*, program=PROGRAM, principal_ref="principal-a",
                status=RetentionStatus.RECORDED, operation=OPFP,
                evidence="response-observation:abc123"):
    return EvidenceProvenanceReference(
        evidence_id=evidence, program_id=program,
        operation_fingerprint=operation, principal_ref=principal_ref,
        observed_epoch=NOW, transport="http",
        provenance_class=ProvenanceClass.EXECUTION_AUTHORIZED,
        retention_schema="bbh-response-observation-v1",
        retention_status=status, redaction=RedactionClass.FULL,
        source_reference=evidence, acquisition=_acquisition(opfp=operation))


def _observation(**over):
    record = {
        "schema_version": "bbh-response-observation-v1",
        "program_id": PROGRAM,
        "asset": ASSET,
        "target_url": "https://%s/account/1?token=%s" % (ASSET, CANARY),
        "status_code": 200,
        "content_length": 400,
        "body_length": 400,
        "body_digest": "a" * 64,
        "normalized_body_digest": "b" * 64,
        "response_classification": "html_document",
        "content_type": "text/html",
        "server": "test",
        "observation_digest": "c" * 16,
        "response_payload_digest": "d" * 64,
        "response_payload_integrity": "verified",
        "structural_markers": ["html_document"],
    }
    record.update(over)
    return record


def _external(**over):
    record = {
        "record_id": "external-evidence-" + "a" * 16,
        "schema_version": "bbh-external-controlled-evidence-v1",
        "status": "admitted",
        "provenance_classification": "execution_authorized",
        "program_id": PROGRAM,
        "scope_fingerprint": SCOPE,
        "method": "GET",
        "target_url": "https://%s/account/1" % ASSET,
        "execution_epoch": NOW,
    }
    record.update(over)
    material = {key: value for key, value in record.items()
                if key != "fingerprint"}
    record["fingerprint"] = sha256(
        json.dumps(material, sort_keys=True,
                   separators=(",", ":")).encode()).hexdigest()[:16]
    return record


def _artifact(semantic_type=SemanticType.BASELINE_BEHAVIOR,
              source=TrustedSemanticSource.RECORDED_EVIDENCE,
              program=PROGRAM,
              evidence=("response-observation:abc123",)):
    return TrustedSemanticArtifact(
        artifact_id="sem-0123456789abcdef", program_id=program,
        candidate_binding="ExternalControlledEvidence:rec-1",
        capability="baseline_observation", semantic_type=semantic_type,
        source_evidence_ids=tuple(evidence),
        provenance_reference="phase31:abc", source=source,
        scope_fingerprint=SCOPE + "0" * (64 - len(SCOPE)))


def _ready_state(principal, *, baseline=True):
    resource = _resource(principal.principal_ref)
    return PrincipalTestState(
        principal=principal, effective=True,
        effectiveness_evidence_id="evidence:effective-" +
        principal.principal_ref,
        resources=(resource,), routes=(_route(),),
        baseline=(classify_public_response(status_code=200, body_length=400,
                                           resource=resource)
                  if baseline else None),
        baseline_evidence_id="evidence:baseline" if baseline else "")


# ---------------------------------------------------------------------------
# C1 -- principal / session / tenant
# ---------------------------------------------------------------------------

class TestPrincipalContract:
    def test_public_projection_hides_session_and_authority(self):
        principal = _principal()
        public = principal.to_public_dict()
        assert public["principal_ref"] == "principal-a"
        assert public["tenant_handle"] == "tenant-1"
        assert "session_handle" not in public
        assert "credential_reference" not in public
        serialized = json.dumps(public)
        assert "session-a" not in serialized
        assert "credential-ref-a" not in serialized

    @pytest.mark.parametrize("bad", [
        CANARY, "alice@example.com", "Bearer abcdefghijklmnop",
        "password=hunter2",
    ])
    def test_secret_shaped_identity_is_refused(self, bad):
        with pytest.raises(SemanticContractError):
            _principal(ref=bad)

    def test_pair_requires_distinct_isolated_authorities(self):
        baseline = _principal("principal-a", PrincipalRole.BASELINE,
                              cred="credential-ref-a", pair="pair-1")
        variant = _principal("principal-b", PrincipalRole.VARIANT,
                             cred="credential-ref-b", pair="pair-1")
        validate_principal_pair(baseline, variant)
        with pytest.raises(SemanticContractError):
            validate_principal_pair(baseline, baseline)
        same_authority = _principal("principal-c", PrincipalRole.VARIANT,
                                    cred="credential-ref-a", pair="pair-1")
        with pytest.raises(SemanticContractError):
            validate_principal_pair(baseline, same_authority)
        unauth = PrincipalSessionReference(
            principal_ref="unauthenticated",
            auth_state=AuthState.UNAUTHENTICATED, session_handle="",
            credential_reference="", program_id=PROGRAM,
            role=PrincipalRole.BASELINE, pair_id="pair-1")
        with pytest.raises(SemanticContractError):
            validate_principal_pair(unauth, variant)

    def test_fingerprint_tamper_is_refused(self):
        data = _principal().to_dict()
        data["program_id"] = "9999"
        with pytest.raises(SemanticContractError):
            PrincipalSessionReference.from_dict(data)

    def test_unauthenticated_reference_carries_no_session(self):
        with pytest.raises(SemanticContractError):
            PrincipalSessionReference(
                principal_ref="unauthenticated",
                auth_state=AuthState.UNAUTHENTICATED,
                session_handle="session-x", credential_reference="",
                program_id=PROGRAM, role=PrincipalRole.SINGLE)


# ---------------------------------------------------------------------------
# C2 -- resource and the envelope bridge
# ---------------------------------------------------------------------------

class TestResourceBridge:
    def test_bridge_binds_the_exact_operation_route(self):
        binding = bridge_resource_to_operation(
            resource={"program_id": PROGRAM,
                      "url": "https://%s/account/1?tab=settings&token=%s"
                             % (ASSET, CANARY),
                      "provenance_kind": "observed_source_evidence",
                      "provenance_ref": "evidence:resource-1"},
            operation={"program_id": PROGRAM, "scope_fingerprint": SCOPE,
                       "snapshot_id": "snap-1",
                       "target_url": "https://%s/account/1?page=2&tab=settings"
                                     % ASSET,
                       "capability_id": "controlled_observation",
                       "method": "GET"},
            operation_fingerprint=OPFP, resource_type="account",
            ownership=ResourceOwnership.OWNER_SPECIFIC,
            populated_state=ResourceState.POPULATED,
            principal_ref="principal-a", evidence_id="evidence:resource-1")
        assert isinstance(binding, ResourceOperationBinding)
        assert CANARY not in binding.target_canonical
        assert binding.target_canonical.endswith("?page&tab")
        assert binding.operation_fingerprint == OPFP

    def test_bridge_refuses_identity_mismatches(self):
        resource = {"program_id": PROGRAM,
                    "url": "https://%s/account/1" % ASSET,
                    "provenance_kind": "observed_source_evidence",
                    "provenance_ref": "evidence:1"}
        operation = {"program_id": PROGRAM, "scope_fingerprint": SCOPE,
                     "snapshot_id": "snap-1",
                     "target_url": "https://%s/account/1" % ASSET,
                     "capability_id": "cap", "method": "GET"}
        with pytest.raises(SemanticContractError):
            bridge_resource_to_operation(
                resource=dict(resource, program_id="9999"),
                operation=operation, operation_fingerprint=OPFP,
                resource_type="account",
                ownership=ResourceOwnership.OWNER_SPECIFIC,
                populated_state=ResourceState.POPULATED,
                principal_ref="principal-a", evidence_id="evidence:1")
        with pytest.raises(SemanticContractError):
            bridge_resource_to_operation(
                resource=dict(resource, url="https://%s/other" % ASSET),
                operation=operation, operation_fingerprint=OPFP,
                resource_type="account",
                ownership=ResourceOwnership.OWNER_SPECIFIC,
                populated_state=ResourceState.POPULATED,
                principal_ref="principal-a", evidence_id="evidence:1")
        with pytest.raises(SemanticContractError):
            bridge_resource_to_operation(
                resource=resource, operation=operation,
                operation_fingerprint="not-an-operation-fingerprint",
                resource_type="account",
                ownership=ResourceOwnership.OWNER_SPECIFIC,
                populated_state=ResourceState.POPULATED,
                principal_ref="principal-a", evidence_id="evidence:1")

    def test_resource_claims_require_the_evidence_that_established_them(self):
        with pytest.raises(SemanticContractError):
            ResourceReference(
                resource_id="res-0123456789abcdef",
                resource_type="account",
                ownership=ResourceOwnership.OWNER_SPECIFIC,
                populated_state=ResourceState.UNKNOWN, program_id=PROGRAM,
                source_reference="evidence:1")
        with pytest.raises(SemanticContractError):
            ResourceReference(
                resource_id="res-0123456789abcdef",
                resource_type="account",
                ownership=ResourceOwnership.UNKNOWN,
                populated_state=ResourceState.POPULATED,
                program_id=PROGRAM, source_reference="")
        with pytest.raises(SemanticContractError):
            ResourceReference(
                resource_id="res-0123456789abcdef",
                resource_type="account",
                ownership=ResourceOwnership.GENERIC,
                populated_state=ResourceState.POPULATED,
                program_id=PROGRAM, source_reference="evidence:1",
                provisioning=ResourceProvisioning.AUTHORIZED_CREATION_APPROVED)

    def test_public_projection_hides_evidence_references(self):
        public = _resource().to_public_dict()
        assert "source_reference" not in public
        assert "provisioning_reference" not in public
        assert public["ownership"] == "owner_specific"


# ---------------------------------------------------------------------------
# C3 -- provenance adapters
# ---------------------------------------------------------------------------

class TestProvenanceAdapters:
    def test_signed_observation_is_recorded_not_verified_live(self):
        outcome = provenance_from_response_observation(
            _observation(), principal_ref="principal-a",
            acquisition=_acquisition(), operation_fingerprint=OPFP)
        assert outcome.status is AdapterStatus.CONVERTED
        provenance = outcome.provenance
        assert provenance.retention_status is RetentionStatus.RECORDED
        assert provenance.is_execution_evidence is False
        assert provenance.retention_schema == "bbh-response-observation-v1"
        assert provenance.program_id == PROGRAM

    def test_legacy_and_unknown_observations_are_quarantined_readably(self):
        legacy = _observation()
        legacy.pop("response_payload_digest")
        legacy.pop("response_payload_integrity")
        outcome = provenance_from_response_observation(
            legacy, principal_ref="principal-a",
            acquisition=_acquisition(), operation_fingerprint=OPFP)
        assert outcome.status is AdapterStatus.QUARANTINED
        assert outcome.quarantine_reason == "legacy_unsigned_observation"
        assert outcome.legacy_view["observation_digest"] == "c" * 16
        assert "target_url" not in outcome.legacy_view
        unknown = provenance_from_response_observation(
            {"schema_version": "future-observation-v9",
             "observation_digest": "e" * 16},
            principal_ref="principal-a", acquisition=_acquisition())
        assert unknown.status is AdapterStatus.QUARANTINED
        assert unknown.quarantine_reason == "unsupported_observation_schema"

    def test_admitted_external_record_is_verified_live(self):
        outcome = provenance_from_external_record(
            _external(), principal_ref="principal-a",
            acquisition=_acquisition())
        assert outcome.status is AdapterStatus.CONVERTED
        provenance = outcome.provenance
        assert provenance.retention_status is RetentionStatus.VERIFIED_LIVE
        assert provenance.is_execution_evidence is True
        assert provenance.provenance_class is \
            ProvenanceClass.EXECUTION_AUTHORIZED

    def test_external_record_requires_operation_and_integrity(self):
        passive = _acquisition(mode=AcquisitionMode.PASSIVE_LINK_INVENTORY,
                               opfp="")
        missing = provenance_from_external_record(
            _external(), principal_ref="principal-a", acquisition=passive)
        assert missing.status is AdapterStatus.QUARANTINED
        tampered = _external()
        tampered["execution_epoch"] = NOW + 1
        outcome = provenance_from_external_record(
            tampered, principal_ref="principal-a",
            acquisition=_acquisition())
        assert outcome.status is AdapterStatus.QUARANTINED
        assert outcome.quarantine_reason == \
            "external_record_fingerprint_invalid"

    def test_adapters_bind_to_the_expected_program_and_scope(self):
        converted = provenance_from_response_observation(
            _observation(), principal_ref="principal-a",
            acquisition=_acquisition(), operation_fingerprint=OPFP,
            expected_program_id=PROGRAM)
        assert converted.status is AdapterStatus.CONVERTED
        wrong_program = provenance_from_response_observation(
            _observation(), principal_ref="principal-a",
            acquisition=_acquisition(), operation_fingerprint=OPFP,
            expected_program_id="9999")
        assert wrong_program.quarantine_reason == \
            "observation_program_mismatch"
        external = provenance_from_external_record(
            _external(), principal_ref="principal-a",
            acquisition=_acquisition(), expected_program_id=PROGRAM,
            expected_scope_fingerprint=SCOPE + "0" * (64 - len(SCOPE)))
        assert external.status is AdapterStatus.CONVERTED
        wrong_external_program = provenance_from_external_record(
            _external(), principal_ref="principal-a",
            acquisition=_acquisition(), expected_program_id="9999")
        assert wrong_external_program.quarantine_reason == \
            "external_record_program_mismatch"
        wrong_scope = provenance_from_external_record(
            _external(), principal_ref="principal-a",
            acquisition=_acquisition(),
            expected_scope_fingerprint="f" * 64)
        assert wrong_scope.quarantine_reason == \
            "external_record_scope_mismatch"

    def test_retention_outcome_distinguishes_retained_from_failed(self):
        retained = provenance_from_retention_outcome(
            {"schema_version": "bbh-live-evidence-retention-v1",
             "status": "retained", "program_id": PROGRAM,
             "source_result_id": "res-1", "source_result_digest": "f" * 16},
            principal_ref="principal-a", acquisition=_acquisition())
        assert retained.provenance.retention_status is RetentionStatus.RETAINED
        failed = provenance_from_retention_outcome(
            {"schema_version": "bbh-live-evidence-retention-v1",
             "status": "failed", "program_id": PROGRAM,
             "source_result_id": "res-2", "source_result_digest": "f" * 16},
            principal_ref="principal-a", acquisition=_acquisition())
        assert failed.provenance.retention_status is \
            RetentionStatus.NOT_RETAINED
        assert failed.provenance.is_execution_evidence is False

    def test_unversioned_evidence_result_is_never_execution_evidence(self):
        from types import SimpleNamespace
        result = SimpleNamespace(result_id="res-1", program_id=PROGRAM)
        outcome = provenance_from_evidence_result(
            result, principal_ref="principal-a",
            acquisition=_acquisition(), tenant_handle="tenant-1")
        assert outcome.status is AdapterStatus.CONVERTED
        assert outcome.provenance.retention_schema == "unversioned"
        assert outcome.provenance.is_execution_evidence is False

    def test_public_projection_hides_source_and_authorization(self):
        provenance = _provenance()
        public = provenance.to_public_dict()
        assert "source_reference" not in public
        assert "authorization_reference" not in public["acquisition"]
        assert "approval_reference" not in public["acquisition"]
        assert public["operation_fingerprint"] == OPFP


# ---------------------------------------------------------------------------
# C4 -- semantic attestation
# ---------------------------------------------------------------------------

class TestAttestation:
    def test_trusted_recorded_artifact_is_observed(self):
        attestation = attestation_from_trusted_artifact(_artifact())
        assert attestation.producer is AttestationProducer.TRUSTED_PRODUCER
        assert attestation.confidence is AttestationConfidence.OBSERVED
        assert attestation.vocabulary_type == "baseline_behavior"

    def test_fixture_confidence_is_inferred_and_cannot_be_upgraded(self):
        attestation = attestation_from_trusted_artifact(
            _artifact(source=TrustedSemanticSource.TRUSTED_TEST_FIXTURE))
        assert attestation.confidence is AttestationConfidence.INFERRED
        with pytest.raises(SemanticContractError):
            attestation_from_trusted_artifact(
                _artifact(source=TrustedSemanticSource.TRUSTED_TEST_FIXTURE),
                confidence=AttestationConfidence.OBSERVED)

    def test_human_declared_type_requires_operator_declaration(self):
        attestation = attestation_from_trusted_artifact(
            _artifact(semantic_type=SemanticType.PRINCIPAL_PAIR))
        assert attestation.producer is \
            AttestationProducer.OPERATOR_DECLARATION
        with pytest.raises(SemanticContractError):
            SemanticAttestation(
                artifact_id="sem-0123456789abcdef",
                evidence_ids=("evidence:1",),
                vocabulary_type="principal_pair",
                derivation_rule_version="phase44-admission-v1",
                producer=AttestationProducer.TRUSTED_PRODUCER,
                producer_authority="trusted_semantic_source:recorded_evidence",
                confidence=AttestationConfidence.OBSERVED,
                program_id=PROGRAM)

    def test_ai_authority_and_unknown_vocabulary_are_refused(self):
        with pytest.raises(SemanticContractError):
            SemanticAttestation(
                artifact_id="sem-0123456789abcdef",
                evidence_ids=("evidence:1",),
                vocabulary_type="baseline_behavior",
                derivation_rule_version="external-method-semantics-v1",
                producer=AttestationProducer.TRUSTED_PRODUCER,
                producer_authority="ai_statement",
                confidence=AttestationConfidence.OBSERVED,
                program_id=PROGRAM)
        with pytest.raises(SemanticContractError):
            SemanticAttestation(
                artifact_id="sem-0123456789abcdef",
                evidence_ids=("evidence:1",),
                vocabulary_type="made_up_semantic",
                derivation_rule_version="v1",
                producer=AttestationProducer.TRUSTED_PRODUCER,
                producer_authority="trusted_semantic_source:recorded_evidence",
                confidence=AttestationConfidence.OBSERVED,
                program_id=PROGRAM)

    def test_human_declared_confidence_is_derived_not_observed(self):
        attestation = attestation_from_trusted_artifact(
            _artifact(semantic_type=SemanticType.PRINCIPAL_PAIR))
        assert attestation.confidence is AttestationConfidence.DERIVED
        with pytest.raises(SemanticContractError):
            attestation_from_trusted_artifact(
                _artifact(semantic_type=SemanticType.PRINCIPAL_PAIR),
                confidence=AttestationConfidence.OBSERVED)

    def test_attestation_requires_evidence(self):
        with pytest.raises(SemanticContractError):
            SemanticAttestation(
                artifact_id="sem-0123456789abcdef", evidence_ids=(),
                vocabulary_type="baseline_behavior",
                derivation_rule_version="external-method-semantics-v1",
                producer=AttestationProducer.TRUSTED_PRODUCER,
                producer_authority="trusted_semantic_source:recorded_evidence",
                confidence=AttestationConfidence.OBSERVED,
                program_id=PROGRAM)


# ---------------------------------------------------------------------------
# Controlled attestation claims -- the five distinctions
# ---------------------------------------------------------------------------

class TestAttestationClaims:
    EVIDENCE = "response-observation:abc123"

    def test_classifier_claims_cover_the_five_distinctions(self):
        def claims(classification):
            return {(item.dimension, item.assertion) for item in
                    claims_from_public_classification(
                        classification, evidence_id=self.EVIDENCE,
                        program_id=PROGRAM)}

        owner = claims(classify_public_response(
            status_code=200, body_length=400, resource=_resource()))
        assert (ClaimDimension.OWNERSHIP_SPECIFICITY,
                ClaimAssertion.OWNER_SPECIFIC) in owner
        assert (ClaimDimension.POPULATED_EMPTY,
                ClaimAssertion.POPULATED) in owner
        empty = claims(classify_public_response(
            status_code=204, body_length=0, resource=_resource()))
        assert (ClaimDimension.POPULATED_EMPTY,
                ClaimAssertion.EMPTY) in empty
        public = claims(classify_public_response(
            status_code=200, body_length=400,
            resource=_resource(principal_ref="",
                               ownership=ResourceOwnership.PUBLIC)))
        assert (ClaimDimension.VISIBILITY, ClaimAssertion.PUBLIC) in public
        denied = claims(classify_public_response(status_code=403,
                                                 body_length=100))
        assert (ClaimDimension.ACCESS_DECISION,
                ClaimAssertion.DENIED) in denied
        generic = claims(classify_public_response(
            status_code=200, body_length=400,
            resource=_resource(ownership=ResourceOwnership.GENERIC)))
        assert (ClaimDimension.OWNERSHIP_SPECIFICITY,
                ClaimAssertion.GENERIC) in generic
        assert claims(classify_public_response(status_code=404,
                                               body_length=100)) == set()
        assert claims(classify_public_response(status_code=200,
                                               body_length=400)) == set()

    def test_observed_state_transition_is_explicit(self):
        claim = state_transition_claim(
            evidence_id=self.EVIDENCE, program_id=PROGRAM,
            from_position="wfpos-a", to_position="wfpos-b")
        assert claim.dimension is ClaimDimension.STATE_TRANSITION
        assert claim.assertion is ClaimAssertion.TRANSITION_OBSERVED
        assert claim.from_position == "wfpos-a"
        with pytest.raises(SemanticContractError):
            state_transition_claim(
                evidence_id=self.EVIDENCE, program_id=PROGRAM,
                from_position="wfpos-a", to_position="wfpos-a")

    def test_allowed_and_private_require_an_operator_declaration(self):
        for dimension, assertion in (
                (ClaimDimension.ACCESS_DECISION, ClaimAssertion.ALLOWED),
                (ClaimDimension.VISIBILITY, ClaimAssertion.PRIVATE)):
            with pytest.raises(SemanticContractError):
                SemanticClaim(
                    claim_id="clm-0123456789abcdef",
                    evidence_id=self.EVIDENCE, program_id=PROGRAM,
                    dimension=dimension, assertion=assertion,
                    producer=AttestationProducer.TRUSTED_PRODUCER,
                    producer_authority="structural_response_classifier",
                    confidence=AttestationConfidence.DERIVED)
            declared = SemanticClaim(
                claim_id="clm-0123456789abcdef",
                evidence_id=self.EVIDENCE, program_id=PROGRAM,
                dimension=dimension, assertion=assertion,
                producer=AttestationProducer.OPERATOR_DECLARATION,
                producer_authority="operator_declaration",
                confidence=AttestationConfidence.DERIVED)
            assert declared.assertion is assertion

    def test_dimension_assertion_mismatch_is_refused(self):
        with pytest.raises(SemanticContractError):
            SemanticClaim(
                claim_id="clm-0123456789abcdef",
                evidence_id=self.EVIDENCE, program_id=PROGRAM,
                dimension=ClaimDimension.VISIBILITY,
                assertion=ClaimAssertion.DENIED,
                producer=AttestationProducer.TRUSTED_PRODUCER,
                producer_authority="structural_response_classifier",
                confidence=AttestationConfidence.DERIVED)

    def test_claim_tamper_and_cross_program_binding_are_refused(self):
        claim = claims_from_public_classification(
            classify_public_response(status_code=403, body_length=100),
            evidence_id=self.EVIDENCE, program_id=PROGRAM)[0]
        tampered = claim.to_dict()
        tampered["assertion"] = "allowed"
        with pytest.raises(SemanticContractError):
            SemanticClaim.from_dict(tampered)
        tampered_authority = claim.to_dict()
        tampered_authority["producer_authority"] = "different_authority"
        with pytest.raises(SemanticContractError):
            SemanticClaim.from_dict(tampered_authority)
        record = SemanticEvidenceRecord(provenance=_provenance(),
                                        claims=(claim,))
        assert record.claims[0].evidence_id == self.EVIDENCE
        wrong_evidence = SemanticClaim(
            claim_id="clm-0123456789abcdef",
            evidence_id="response-observation:other",
            program_id=PROGRAM, dimension=ClaimDimension.ACCESS_DECISION,
            assertion=ClaimAssertion.DENIED,
            producer=AttestationProducer.TRUSTED_PRODUCER,
            producer_authority="structural_response_classifier",
            confidence=AttestationConfidence.DERIVED)
        with pytest.raises(SemanticContractError):
            SemanticEvidenceRecord(provenance=_provenance(),
                                   claims=(wrong_evidence,))
        cross_program = SemanticClaim(
            claim_id="clm-0123456789abcdef", evidence_id=self.EVIDENCE,
            program_id="9999", dimension=ClaimDimension.ACCESS_DECISION,
            assertion=ClaimAssertion.DENIED,
            producer=AttestationProducer.TRUSTED_PRODUCER,
            producer_authority="structural_response_classifier",
            confidence=AttestationConfidence.DERIVED)
        with pytest.raises(SemanticContractError):
            SemanticEvidenceRecord(provenance=_provenance(),
                                   claims=(cross_program,))

    def test_claims_reload_with_the_record(self):
        classification = classify_public_response(
            status_code=200, body_length=400, resource=_resource())
        record = SemanticEvidenceRecord(
            provenance=_provenance(),
            claims=claims_from_public_classification(
                classification, evidence_id="response-observation:abc123",
                program_id=PROGRAM),
            classification=classification, resource=_resource())
        reloaded = SemanticEvidenceRecord.from_dict(record.to_dict())
        assert reloaded.fingerprint == record.fingerprint
        assert len(reloaded.claims) == 2
        assert {item.assertion for item in reloaded.claims} == {
            ClaimAssertion.OWNER_SPECIFIC, ClaimAssertion.POPULATED}


# ---------------------------------------------------------------------------
# Public semantic layer
# ---------------------------------------------------------------------------

class TestPublicSemanticLayer:
    def test_populated_owner_specific_is_meaningful(self):
        classification = classify_public_response(
            status_code=200, body_length=400, resource=_resource())
        assert classification.classification is \
            PublicContentClass.POPULATED_OWNER_SPECIFIC
        assert classification.meaningful is True
        assert classification.authorization_refuted is False

    def test_empty_and_generic_are_inconclusive_never_refutation(self):
        empty = classify_public_response(status_code=204, body_length=0,
                                         resource=_resource())
        generic = classify_public_response(status_code=404, body_length=120)
        small_negative = classify_public_response(
            status_code=200, body_length=80,
            structural_markers=("error_envelope",))
        for classification in (empty, generic, small_negative):
            assert classification.meaningful is False
            assert classification.authorization_refuted is False
        assert empty.classification is PublicContentClass.EMPTY
        assert generic.classification is PublicContentClass.GENERIC_NEGATIVE
        assert small_negative.classification is \
            PublicContentClass.GENERIC_NEGATIVE
        comparison = classify_comparison(
            left=empty, right=generic, normalized_content_equal=False)
        assert comparison.classification is ComparisonClass.INCONCLUSIVE

    def test_access_denied_is_a_state_not_a_refutation(self):
        denied = classify_public_response(status_code=403, body_length=200)
        assert denied.classification is PublicContentClass.ACCESS_DENIED
        assert denied.meaningful is False
        assert denied.authorization_refuted is False
        soft = classify_public_response(
            status_code=200, body_length=200,
            structural_markers=("access_denied",))
        assert soft.classification is PublicContentClass.ACCESS_DENIED

    def test_a_hand_built_classification_cannot_contradict_its_facts(self):
        with pytest.raises(SemanticContractError):
            PublicSemanticClassification(
                classification=PublicContentClass.POPULATED_OWNER_SPECIFIC,
                meaningful=True, reason="forged",
                status_code=403, body_length=400)
        with pytest.raises(SemanticContractError):
            PublicSemanticClassification(
                classification=PublicContentClass.EMPTY, meaningful=False,
                reason="forged", status_code=200, body_length=400)
        with pytest.raises(SemanticContractError):
            PublicSemanticClassification(
                classification=PublicContentClass.ACCESS_DENIED,
                meaningful=False, reason="forged",
                status_code=200, body_length=400)

    def test_public_content_is_not_security_meaningful(self):
        public = classify_public_response(
            status_code=200, body_length=800,
            resource=_resource(principal_ref="", ownership=ResourceOwnership.PUBLIC))
        assert public.classification is PublicContentClass.PUBLIC_CONTENT
        assert public.meaningful is False

    def test_superficial_delta_versus_meaningful_difference(self):
        baseline = classify_public_response(
            status_code=200, body_length=400, resource=_resource())
        identical = classify_public_response(
            status_code=200, body_length=401, resource=_resource())
        denied = classify_public_response(status_code=403, body_length=50)
        superficial = classify_comparison(
            left=baseline, right=identical, normalized_content_equal=True,
            changed_fields=("body_length",))
        assert superficial.classification is ComparisonClass.SUPERFICIAL_DELTA
        meaningful = classify_comparison(
            left=denied, right=baseline,
            normalized_content_equal=False,
            changed_semantic_dimensions=("access_decision",))
        assert meaningful.classification is \
            ComparisonClass.MEANINGFUL_DIFFERENCE
        raw_only = classify_comparison(
            left=baseline, right=identical, normalized_content_equal=False)
        assert raw_only.classification is ComparisonClass.INCONCLUSIVE

    def test_public_artifacts_never_carry_the_secret_canary(self, tmp_path):
        adapter = adapt_application_surface(
            {"schema_version": "bbh-application-surface-v1",
             "asset": ASSET, "program_id": PROGRAM, "root_path": "/",
             "endpoints": [{
                 "endpoint": "https://%s/account/1?tab=1&token=%s"
                             % (ASSET, CANARY),
                 "method": "GET", "kind": "html_link",
                 "parameters": ["tab"]}],
             "workflows": [], "resources": ["/account/1"]},
            evidence_id="evidence:surface-1")
        assert adapter.status is AdapterStatus.CONVERTED
        route = adapter.routes[0]
        assert CANARY not in route.canonical_route
        assert "token" not in route.query_keys
        attestation = attestation_from_trusted_artifact(_artifact())
        record = SemanticEvidenceRecord(
            provenance=_provenance(), attestations=(attestation,),
            resource=_resource(), route=route,
            classification=classify_public_response(
                status_code=200, body_length=400, resource=_resource()))
        artifact_path = tmp_path / "public.json"
        artifact_path.write_text(json.dumps(record.to_public_dict()),
                                 encoding="utf-8")
        durable = artifact_path.read_bytes()
        assert CANARY.encode() not in durable
        assert b"credential-ref" not in durable
        assert b"session-" not in durable


# ---------------------------------------------------------------------------
# Application surface adapter
# ---------------------------------------------------------------------------

class TestSurfaceAdapter:
    def _surface(self, **over):
        data = {
            "schema_version": "bbh-application-surface-v1",
            "asset": ASSET, "program_id": PROGRAM, "root_path": "/",
            "endpoints": [{
                "endpoint": "https://%s/account/1?tab=settings&q=1#frag"
                            % ASSET,
                "method": "GET", "kind": "html_link",
                "parameters": ["tab"]}],
            "workflows": [{
                "action_path": "/account/edit", "method": "GET",
                "field_names": ["name", "company"],
                "provenance": {}}],
            "resources": ["/account/1", "/account/edit"],
        }
        data.update(over)
        return data

    def test_routes_are_query_value_free_and_program_scoped(self):
        outcome = adapt_application_surface(
            self._surface(), evidence_id="evidence:surface-1")
        assert outcome.status is AdapterStatus.CONVERTED
        route = outcome.routes[0]
        assert route.schema_version == "bbh-app-route-ref-v1"
        assert route.program_id == PROGRAM
        assert route.canonical_route == \
            "https://%s/account/1?q&tab" % ASSET
        assert route.query_keys == ("q", "tab")
        assert route.operation_fingerprint == ""

    def test_workflows_and_resources_are_not_overclaimed(self):
        outcome = adapt_application_surface(
            self._surface(), evidence_id="evidence:surface-1")
        workflow = outcome.workflows[0]
        assert workflow.field_names == ("company", "name")
        assert workflow.predecessor_position == ""
        for resource in outcome.resources:
            assert resource.ownership is ResourceOwnership.UNKNOWN
            assert resource.populated_state is ResourceState.UNKNOWN
            assert resource.provisioning is ResourceProvisioning.UNKNOWN

    def test_unsupported_surface_schema_is_quarantined(self):
        outcome = adapt_application_surface(
            {"schema_version": "future-surface-v9", "asset": ASSET},
            evidence_id="evidence:surface-1")
        assert outcome.status is AdapterStatus.QUARANTINED
        assert outcome.quarantine_reason == "unsupported_surface_schema"
        assert outcome.routes == ()


# ---------------------------------------------------------------------------
# C5 -- references only
# ---------------------------------------------------------------------------

class TestReferences:
    def test_supported_hypothesis_requires_evidence_and_attestation(self):
        with pytest.raises(SemanticContractError):
            HypothesisReference(
                hypothesis_id="hyp-0123456789abcdef",
                claim="a claim", capability_id="cap",
                supporting_evidence=(), attestation_ids=(),
                status=HypothesisStatus.SUPPORTED)
        reference = HypothesisReference(
            hypothesis_id="hyp-0123456789abcdef", claim="a claim",
            capability_id="cap", supporting_evidence=("evidence:1",),
            attestation_ids=("sem-0123456789abcdef",),
            status=HypothesisStatus.SUPPORTED)
        assert reference.status is HypothesisStatus.SUPPORTED

    def test_different_comparison_must_name_its_fields(self):
        with pytest.raises(SemanticContractError):
            ComparisonReference(
                comparison_id="cmp-0123456789abcdef",
                left_evidence_id="evidence:1", right_evidence_id="evidence:2",
                comparator="parameter_variant_v1", fields=(),
                outcome=ComparisonOutcome.DIFFERENT)
        reference = ComparisonReference(
            comparison_id="cmp-0123456789abcdef",
            left_evidence_id="evidence:1", right_evidence_id="evidence:2",
            comparator="parameter_variant_v1",
            fields=("body_length",), outcome=ComparisonOutcome.DIFFERENT)
        assert reference.fields == ("body_length",)

    def test_a_candidate_can_never_be_confirmed_by_construction(self):
        assert "confirmed" not in {item.value for item in CandidateStatus}
        with pytest.raises(SemanticContractError):
            CandidateReference(
                candidate_id="cand-0123456789abcdef",
                hypothesis_id="hyp-0123456789abcdef",
                comparison_ids=(), evidence_ids=("evidence:1",),
                status=CandidateStatus.CANDIDATE,
                independently_validated=True)
        candidate = CandidateReference(
            candidate_id="cand-0123456789abcdef",
            hypothesis_id="hyp-0123456789abcdef",
            comparison_ids=("cmp-0123456789abcdef",),
            evidence_ids=("evidence:1",),
            status=CandidateStatus.CANDIDATE,
            independently_validated=True,
            verification_reference="verification:independent-1")
        assert candidate.status is CandidateStatus.CANDIDATE


# ---------------------------------------------------------------------------
# Cross-principal / cross-tenant public projection isolation
# ---------------------------------------------------------------------------

class TestProjectionIsolation:
    def test_cross_principal_and_cross_tenant_do_not_leak(self):
        def record_for(ref, tenant):
            principal = _principal(ref=ref, tenant=tenant)
            resource = _resource(principal_ref=ref)
            provenance = _provenance(principal_ref=ref)
            attestation = attestation_from_trusted_artifact(_artifact())
            return SemanticEvidenceRecord(
                provenance=provenance, attestations=(attestation,),
                resource=resource,
                classification=classify_public_response(
                    status_code=200, body_length=400, resource=resource))

        left = json.dumps(record_for("principal-a", "tenant-1").to_public_dict())
        right = json.dumps(record_for("principal-b", "tenant-2").to_public_dict())
        assert "principal-b" not in left and "tenant-2" not in left
        assert "principal-a" not in right and "tenant-1" not in right
        for serialized in (left, right):
            assert "credential-ref" not in serialized
            assert "session-" not in serialized

    def test_cross_program_attestation_is_refused(self):
        with pytest.raises(SemanticContractError):
            SemanticEvidenceRecord(
                provenance=_provenance(),
                attestations=(attestation_from_trusted_artifact(
                    _artifact(program="9999")),))

    def test_reload_preserves_provenance_and_semantics(self):
        record = SemanticEvidenceRecord(
            provenance=_provenance(),
            attestations=(attestation_from_trusted_artifact(_artifact()),),
            resource=_resource(), route=_route(),
            classification=classify_public_response(
                status_code=200, body_length=400, resource=_resource()))
        reloaded = SemanticEvidenceRecord.from_dict(record.to_dict())
        assert reloaded.fingerprint == record.fingerprint
        assert reloaded.provenance.fingerprint == record.provenance.fingerprint
        assert reloaded.attestations[0].fingerprint == \
            record.attestations[0].fingerprint
        tampered = record.to_dict()
        tampered["provenance"]["program_id"] = "9999"
        with pytest.raises(SemanticContractError):
            SemanticEvidenceRecord.from_dict(tampered)


# ---------------------------------------------------------------------------
# C6 -- readiness contract (pure; Model 1 owns the execution-path module)
# ---------------------------------------------------------------------------

class TestReadinessContract:
    def _pair(self):
        baseline = _principal("principal-a", PrincipalRole.BASELINE, pair="pair-1")
        variant = _principal("principal-b", PrincipalRole.VARIANT, pair="pair-1")
        return _ready_state(baseline), _ready_state(variant)

    def test_ready_iff_every_precondition_is_true(self):
        left, right = self._pair()
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.schema_version == "bbh-test-state-v1"
        assert readiness.ready is True
        assert readiness.blocking_reasons == ()
        assert readiness.authorization_refuted is False
        readiness.require_ready(now=NOW, operation_fingerprint=OPFP)

    def test_single_unknown_blocks_and_is_named(self):
        left, right = self._pair()
        left = PrincipalTestState(
            principal=left.principal, effective=True,
            effectiveness_evidence_id="evidence:effective-a",
            resources=left.resources, routes=left.routes,
            baseline=None, baseline_evidence_id="")
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.ready is False
        assert "distinguishable_baseline:unknown" in readiness.blocking_reasons
        assert readiness.outcome(now=NOW).value == "blocked_by_test_state"

    def test_empty_and_generic_baseline_are_not_ready(self):
        left, right = self._pair()
        empty = classify_public_response(status_code=204, body_length=0,
                                         resource=left.resources[0])
        left = PrincipalTestState(
            principal=left.principal, effective=True,
            effectiveness_evidence_id="evidence:effective-a",
            resources=left.resources, routes=left.routes,
            baseline=empty, baseline_evidence_id="evidence:empty")
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.ready is False
        assert "distinguishable_baseline:not_satisfied" in \
            readiness.blocking_reasons
        assert readiness.authorization_refuted is False

    def test_empty_review_is_inconclusive_not_a_refutation(self):
        readiness = empty_review_readiness(operation_fingerprint=OPFP, now=NOW)
        assert readiness.ready is False
        assert readiness.outcome(now=NOW).value == "inconclusive"
        assert readiness.authorization_refuted is False
        assert all(item.satisfied is None
                   for item in readiness.preconditions)

    def test_blocked_by_test_state_is_explicit(self):
        readiness = blocked_by_test_state(
            operation_fingerprint=OPFP, principal_ref="principal-a", now=NOW,
            reason="test_state_no_populated_owner_resource")
        assert readiness.ready is False
        assert readiness.outcome(now=NOW).value == "blocked_by_test_state"
        assert readiness.blocking_reasons == \
            ("populated_owner_resource:not_satisfied",)
        assert readiness.authorization_refuted is False

    def test_readiness_is_operation_bound_and_expires(self):
        left, right = self._pair()
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW,
            ttl_seconds=60)
        assert readiness.outcome(now=NOW, operation_fingerprint=OTHER_OPFP).value \
            == "stale"
        assert readiness.outcome(now=NOW + 60).value == "expired"
        with pytest.raises(SemanticContractError):
            readiness.require_ready(now=NOW + 60)

    def test_caller_cannot_assert_readiness(self):
        failing = (PreconditionName.POPULATED_OWNER_RESOURCE,)
        from agent.semantic_contracts import PreconditionResult
        with pytest.raises(SemanticContractError):
            Readiness(
                operation_fingerprint=OPFP, principal_ref="principal-a",
                preconditions=(PreconditionResult(
                    PreconditionName.POPULATED_OWNER_RESOURCE, False,
                    detail="no resource"),),
                evaluated_epoch=NOW, expires_epoch=NOW + 60, ready=True)

    def test_reload_preserves_readiness_and_tamper_is_refused(self):
        left, right = self._pair()
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        reloaded = Readiness.from_dict(readiness.to_dict())
        assert reloaded.fingerprint == readiness.fingerprint
        assert reloaded.ready is True
        tampered = readiness.to_dict()
        tampered["expires_epoch"] = NOW + 10_000
        with pytest.raises(SemanticContractError):
            Readiness.from_dict(tampered)

    def test_pair_must_be_distinct_inside_readiness(self):
        baseline = _principal("principal-a", PrincipalRole.BASELINE, pair="pair-1")
        variant = _principal("principal-a", PrincipalRole.VARIANT, pair="pair-1")
        # Duplicate principal refs are constructible; the evaluator refuses
        # them through the pair precondition.
        left = _ready_state(baseline)
        right = _ready_state(variant)
        readiness = evaluate_test_state_readiness(
            operation_fingerprint=OPFP, principals=(left, right), now=NOW)
        assert readiness.ready is False
        assert "principal_pair_distinct:not_satisfied" in \
            readiness.blocking_reasons

    def test_requirements_are_typed(self):
        with pytest.raises(SemanticContractError):
            ReadinessRequirements(
                min_populated_owner_resources_per_principal=0)

    def test_effectiveness_adapter_adopts_the_existing_validation(self):
        from types import SimpleNamespace
        from agent.semantic_contracts import (
            effectiveness_from_principal_validation)
        effective, reference = effectiveness_from_principal_validation(
            SimpleNamespace(outcome="authenticated_effective"),
            evidence_id="evidence:validation-1")
        assert effective is True
        assert reference == "evidence:validation-1"
        ineffective, _ = effectiveness_from_principal_validation(
            SimpleNamespace(outcome="public_response"),
            evidence_id="evidence:validation-1")
        assert ineffective is False
        unknown, _ = effectiveness_from_principal_validation(
            SimpleNamespace(outcome="something-new"),
            evidence_id="evidence:validation-1")
        assert unknown is None
        with pytest.raises(SemanticContractError):
            effectiveness_from_principal_validation(
                SimpleNamespace(outcome="authenticated_effective"),
                evidence_id="")
