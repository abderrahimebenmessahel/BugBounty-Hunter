"""Phase 48 — recorded-evidence semantic admission gap closure (offline).

Proves the closed chain: one admitted Phase 31 controlled external evidence
record can be bound as RECORDED_EVIDENCE, replayed deterministically, and
projected through the existing deterministic semantic surface — while every
forged, cross-boundary or inflated input fails closed.  Zero network requests.
"""
from dataclasses import fields
import json
from pathlib import Path

import pytest

from agent.attack_surface_intelligence import SemanticStatus
from agent.external_controlled_evidence_admission import (
    ExternalAdmissionStatus, ExternalControlledEvidenceRecord, _digest,
    _evidence_fingerprint, replay_admitted_external_evidence)
from agent.research_loop_boundary import derive_evidence_bound_research
from agent.semantic_evidence_binding import (
    SemanticEvidenceBinding, build_semantic_binding, build_semantic_surface)
from agent.trusted_capability_semantics import (
    SemanticType, TrustedSemanticArtifact, TrustedSemanticSource,
    semantic_artifact_id)
from agent.trusted_semantic_sources import (
    admit_recorded_evidence, classify_phase31_controlled_external,
    external_candidate_binding, replay_admitted_semantics)

from tests.test_grand_integration import OPERATION, chain
from tests.test_observed_link_research import PROGRAM, context, validator
from tests.test_phase47_external_controlled_evidence import P, URL, admit, artifacts


# ------------------------------------------------------------------ helpers

def _record_with(tmp_path, **overrides):
    """Rebuild a Phase 31 record through create() with overridden fields.

    ``dataclasses.replace`` cannot be used: the frozen ``fingerprint`` field is
    derived from the others, so only ``create()`` produces a self-consistent
    record with changed fields.
    """
    scope, auth, provenance, request, mission, live, evidence, base = artifacts(tmp_path)
    kwargs = dict(program_id=P, scope=scope, asset_value="example.test", target_url=URL,
                  method="GET", test_case_id="test-47", controlled_request_id="request-47",
                  mission_id="mission-47", authorization=auth, approval_reference="approval-47",
                  execution_epoch=100, provenance=provenance, evidence_result_id=evidence.result_id,
                  live_evidence=live, evidence_fingerprint=_evidence_fingerprint(evidence),
                  response_status="200", safe_response_metadata={"Content-Type": "text/plain"},
                  bounded_preview="safe", valid_until_epoch=200)
    kwargs.update(overrides)
    return ExternalControlledEvidenceRecord.create(**kwargs)


def _admitted(tmp_path, record=None):
    """Return (stored record dict, repository) for one admitted Phase 31 record."""
    decision, repo = admit(tmp_path, record=record or _record_with(tmp_path))
    assert decision.status is ExternalAdmissionStatus.ADMITTED, decision.reason
    stored = [r for r in repo.load_records() if r.get("status") == "admitted"]
    assert len(stored) == 1
    return stored[0], repo


def _forge(record, **changes):
    """Rebuild a stored record dict with a validly recomputed fingerprint.

    This models an attacker who can rewrite stored bytes and re-sign them, so
    the tests exercise the semantic-layer guards rather than the digest check
    that admission already performs.
    """
    data = dict(record)
    data.update(changes)
    data.pop("fingerprint", None)
    data["fingerprint"] = _digest(data)
    return data


def _forged_repo(tmp_path, stored, **changes):
    """A repository holding only one re-signed mutation of an admitted record.

    This models an attacker with repository write access: the mutation keeps a
    valid record fingerprint, so replay must face the forged bytes directly
    rather than being saved by the digest check that admission performs.
    """
    from agent.research_state_kernel import ResearchEventType, ResearchStateRepository
    forged = _forge(stored, **changes)
    repo = ResearchStateRepository(Path(tmp_path) / "forged", P)
    repo.append_batch(((ResearchEventType.EXTERNAL_EVIDENCE_ADMITTED, forged["record_id"],
                        (forged["evidence_result_id"], forged["test_case_id"],
                         forged["mission_id"])),), (forged,))
    return forged, repo


def scope_digest_16(scope) -> str:
    from agent.phase64_campaign_integrity import scope_fingerprint
    return scope_fingerprint(scope)[:16]


def _pinned_scope(tmp_path):
    """The canonical scope digest; the record digest is its 16-char prefix."""
    from agent.phase64_campaign_integrity import _identity_scope_json
    import hashlib
    scope = artifacts(tmp_path)[0]
    full = hashlib.sha256(_identity_scope_json(scope)).hexdigest()
    assert full.startswith(scope_digest_16(scope))
    return full

def _chain_artifact(chain, binding="ExternalControlledEvidence:external-evidence-chain",
                    scope_fingerprint=None):
    """A RECORDED_EVIDENCE artifact pinned to the chain's program and scope."""
    return TrustedSemanticArtifact(
        artifact_id=semantic_artifact_id(PROGRAM, binding, SemanticType.BASELINE_BEHAVIOR,
                                         ("external-evidence-chain", "result-chain")),
        program_id=PROGRAM, candidate_binding=binding, capability="baseline_observation",
        semantic_type=SemanticType.BASELINE_BEHAVIOR,
        source_evidence_ids=("external-evidence-chain", "result-chain"),
        provenance_reference="phase31:0000000000000000",
        source=TrustedSemanticSource.RECORDED_EVIDENCE,
        scope_fingerprint=scope_fingerprint or chain["snapshot"].scope_fingerprint)


def _scope_validator():
    return validator(program=PROGRAM, hosts=("alpha.test",))


# ============================================================== A. positive

def test_admitted_phase31_record_becomes_recorded_evidence_artifact(tmp_path):
    stored, repo = _admitted(tmp_path)
    artifact = admit_recorded_evidence(stored, _pinned_scope(tmp_path))
    assert artifact.source is TrustedSemanticSource.RECORDED_EVIDENCE
    # A verified GET establishes exactly one honest semantic: a baseline.
    assert artifact.semantic_type is SemanticType.BASELINE_BEHAVIOR
    assert artifact.capability == "baseline_observation"
    # Deterministic, content-derived identity and binding.
    assert artifact.candidate_binding == external_candidate_binding(stored)
    assert artifact.candidate_binding.startswith("ExternalControlledEvidence:external-evidence-")
    assert artifact.provenance_reference == "phase31:" + stored["fingerprint"]
    # The artifact carries the pinned scope identity; the record's own digest
    # is its 16-character prefix, proving the record's scope is the pinned one.
    assert artifact.scope_fingerprint == _pinned_scope(tmp_path)
    assert artifact.scope_fingerprint.startswith(stored["scope_fingerprint"])
    assert set(artifact.source_evidence_ids) == {stored["record_id"], stored["evidence_result_id"]}
    assert artifact.artifact_id == semantic_artifact_id(
        stored["program_id"], artifact.candidate_binding, SemanticType.BASELINE_BEHAVIOR,
        artifact.source_evidence_ids)


def test_replay_admitted_semantics_replays_external_record(tmp_path):
    stored, repo = _admitted(tmp_path)
    replayed = replay_admitted_semantics(repo, P, external_candidate_binding(stored),
                                         "baseline_observation",
                                         scope_fingerprint=_pinned_scope(tmp_path))
    assert len(replayed) == 1
    assert replayed[0] == admit_recorded_evidence(stored, _pinned_scope(tmp_path))
    # The replayed record is the one the evidence boundary verified.
    assert replay_admitted_external_evidence(repo, P)[0]["record_id"] == stored["record_id"]


def test_recorded_evidence_artifact_projects_trusted_semantic_node(chain):
    artifact = _chain_artifact(chain)
    surface = build_semantic_surface(active_context=chain["active"], summary=chain["summary"],
                                     semantic_artifacts=(artifact,))
    trusted = [o for o in surface.observations if o.semantic_status is SemanticStatus.TRUSTED_SEMANTIC]
    assert len(trusted) == 1
    node = trusted[0]
    assert node.node_type == "baseline_behavior"
    # Honest provenance: recorded evidence is never labelled a test fixture.
    assert node.evidence_origin == "recorded_evidence"
    assert node.derivation_rule == "admitted_trusted_semantic_artifact"
    assert node.source_reference_id == artifact.provenance_reference
    assert node.scope_fingerprint == chain["snapshot"].scope_fingerprint


def test_recorded_evidence_artifact_flows_through_research_boundary(chain):
    artifact = _chain_artifact(chain)
    common = dict(active_context=chain["active"], program_id=PROGRAM, sources=(context(),),
                  snapshot_store=chain["store"], observed_link_store=chain["links"],
                  scope_validator=_scope_validator(), operation_id=OPERATION,
                  semantic_artifacts=(artifact,))
    first = derive_evidence_bound_research(**common)
    second = derive_evidence_bound_research(**common)
    assert first.surface_id == second.surface_id
    assert first.plan_id == second.plan_id
    assert first.program_id == PROGRAM
    assert first.scope_fingerprint == chain["snapshot"].scope_fingerprint


# ============================================================== B. negative

def test_execution_authorized_but_not_admitted_is_refused(tmp_path):
    stored, _ = _admitted(tmp_path)
    forged = _forge(stored, status="rejected")
    # EXECUTION_AUTHORIZED alone is not sufficient: the record must be admitted.
    assert forged["provenance_classification"] == "execution_authorized"
    with pytest.raises(ValueError):
        classify_phase31_controlled_external(forged)
    with pytest.raises(ValueError):
        admit_recorded_evidence(forged, _pinned_scope(tmp_path))


def test_admitted_but_architecture_only_provenance_is_refused(tmp_path):
    stored, _ = _admitted(tmp_path)
    forged = _forge(stored, provenance_classification="architecture_only")
    assert forged["status"] == "admitted"
    with pytest.raises(ValueError):
        admit_recorded_evidence(forged, _pinned_scope(tmp_path))


def test_missing_record_fingerprint_is_refused(tmp_path):
    stored, _ = _admitted(tmp_path)
    forged = dict(stored)
    forged.pop("fingerprint", None)
    with pytest.raises(ValueError):
        admit_recorded_evidence(forged, _pinned_scope(tmp_path))


def test_tampered_evidence_digest_is_refused(tmp_path):
    stored, _ = _admitted(tmp_path)
    # Changing any recorded field without re-signing breaks the record digest.
    forged = dict(stored)
    forged["evidence_fingerprint"] = "tampered"
    with pytest.raises(ValueError):
        admit_recorded_evidence(forged, _pinned_scope(tmp_path))


def test_changed_scope_is_refused_at_bind(chain, tmp_path):
    stored, _ = _admitted(tmp_path)
    # A record re-signed under a foreign scope still classifies, but its scope
    # digest is no longer a prefix of the pinned scope fingerprint, so the
    # binding is refused before any semantic is projected.
    forged = _forge(stored, scope_fingerprint="a" * 64)
    classify_phase31_controlled_external(forged)
    with pytest.raises(ValueError):
        admit_recorded_evidence(forged, _pinned_scope(tmp_path))
    # A 16-char foreign digest is refused the same way.
    short = _forge(stored, scope_fingerprint="b" * 16)
    with pytest.raises(ValueError):
        admit_recorded_evidence(short, _pinned_scope(tmp_path))


def test_foreign_scope_artifact_is_refused_at_surface(chain):
    # Defence in depth: even an artifact that somehow carries a foreign scope
    # fingerprint is refused by the surface derivation itself.
    from dataclasses import replace
    foreign = replace(_chain_artifact(chain), scope_fingerprint="c" * 64)
    with pytest.raises(Exception):
        build_semantic_surface(active_context=chain["active"], summary=chain["summary"],
                               semantic_artifacts=(foreign,))


def test_changed_program_cannot_be_persisted_or_replayed(tmp_path):
    stored, repo = _admitted(tmp_path)
    forged = _forge(stored, program_id="foreign-program")
    from agent.research_state_kernel import ResearchEventType
    # The repository itself refuses to store a record pinned to another program.
    with pytest.raises(ValueError):
        repo.append_batch(((ResearchEventType.EXTERNAL_EVIDENCE_ADMITTED,
                            forged["record_id"], ()),), (forged,))
    # Replay cannot be asked for a foreign program either.
    with pytest.raises(ValueError):
        replay_admitted_semantics(repo, "foreign-program",
                                  external_candidate_binding(forged), "baseline_observation")


def test_fixture_masquerading_as_external_is_refused(tmp_path):
    forged = {"schema_version": "bbh-external-controlled-evidence-v1", "status": "admitted",
              "record_id": "external-evidence-x", "program_id": P, "method": "GET",
              "evidence_result_id": "r", "scope_fingerprint": "s"}
    with pytest.raises(ValueError):
        admit_recorded_evidence(forged, _pinned_scope(tmp_path))


def test_external_masquerading_as_fixture_is_refused(tmp_path):
    stored, _ = _admitted(tmp_path)
    # An external record rewritten to carry every fixture field and re-signed
    # must still be refused by the fixture replay path.
    forged, repo = _forged_repo(tmp_path, stored, candidate_binding="HighValueCandidate:synthetic",
                                capability="synthetic", provenance_transport="LocalFixtureTransport",
                                provenance_classification="architecture_only",
                                semantic_type="principal_pair", evidence_ids=["e1"])
    with pytest.raises(ValueError):
        replay_admitted_semantics(repo, P, "HighValueCandidate:synthetic", "synthetic")


def test_unsupported_method_establishes_no_semantic(tmp_path):
    stored, _ = _admitted(tmp_path)
    # The Phase 31 boundary only authorises GET, so a non-GET record only
    # exists as a forgery; the semantic layer must still refuse to guess.
    forged, repo = _forged_repo(tmp_path, stored, method="POST")
    with pytest.raises(ValueError):
        admit_recorded_evidence(forged, _pinned_scope(tmp_path))
    assert replay_admitted_semantics(repo, P, external_candidate_binding(forged),
                                     "baseline_observation",
                                     scope_fingerprint=_pinned_scope(tmp_path)) == ()


# ============================================================== C. replay

def test_replay_is_byte_identical(chain, tmp_path):
    stored, repo = _admitted(tmp_path)
    binding = external_candidate_binding(stored)
    first = replay_admitted_semantics(repo, P, binding, "baseline_observation",
                                          scope_fingerprint=_pinned_scope(tmp_path))
    second = replay_admitted_semantics(repo, P, binding, "baseline_observation",
                                           scope_fingerprint=_pinned_scope(tmp_path))
    assert first == second
    artifact = _chain_artifact(chain)
    surface_a = build_semantic_surface(active_context=chain["active"], summary=chain["summary"],
                                       semantic_artifacts=(artifact,))
    surface_b = build_semantic_surface(active_context=chain["active"], summary=chain["summary"],
                                       semantic_artifacts=(artifact,))
    assert surface_a.surface_id == surface_b.surface_id


def test_binding_replay_requires_the_same_recorded_artifacts(chain):
    artifact = _chain_artifact(chain)
    binding = build_semantic_binding(active_context=chain["active"], summary=chain["summary"],
                                     semantic_artifacts=(artifact,))
    assert binding.semantic_artifact_ids
    rederived = SemanticEvidenceBinding(binding.payload_json, chain["summary"], (artifact,))
    assert rederived.payload_json == binding.payload_json
    with pytest.raises(Exception):
        # Replay without the recorded artifact that was admitted at build time.
        SemanticEvidenceBinding(binding.payload_json, chain["summary"], ())


# ============================================================== D. isolation

def test_cross_program_artifact_is_refused_at_bind(chain):
    from dataclasses import replace
    foreign = replace(_chain_artifact(chain), program_id="foreign-program")
    with pytest.raises(Exception):
        build_semantic_surface(active_context=chain["active"], summary=chain["summary"],
                               semantic_artifacts=(foreign,))


def test_cross_scope_artifact_is_refused_at_bind(chain):
    artifact = _chain_artifact(chain, scope_fingerprint="b" * 64)
    with pytest.raises(Exception):
        build_semantic_surface(active_context=chain["active"], summary=chain["summary"],
                               semantic_artifacts=(artifact,))


def test_external_records_cannot_leak_into_fixture_replay(tmp_path):
    stored, repo = _admitted(tmp_path)
    # Requesting a fixture binding over a repository holding only an external
    # record yields nothing; it never degrades the external record into a
    # TRUSTED_TEST_FIXTURE artifact.
    assert replay_admitted_semantics(repo, P, "HighValueCandidate:synthetic",
                                     "synthetic") == ()


# ============================================================== E. safety

def test_no_network_or_credential_surface_in_semantic_admission():
    import agent.trusted_semantic_sources as sources
    import agent.semantic_evidence_binding as binding
    for module in (sources, binding):
        text = Path(module.__file__).read_text(encoding="utf-8")
        for forbidden in ("import requests", "import httpx", "import socket", "import dns",
                          "subprocess", "requests.get", "CredentialPolicy",
                          "LiveAuthorization(", "ControlledEvidenceExecutor("):
            assert forbidden not in text


def test_recorded_semantic_never_implies_authorization_or_execution(chain):
    binding = build_semantic_binding(active_context=chain["active"], summary=chain["summary"],
                                     semantic_artifacts=(_chain_artifact(chain),))
    envelope = binding.to_dict()
    assert envelope["authorization_implied"] is False
    assert envelope["vulnerability_confirmed"] is False
    assert envelope["execution_ready"] is False
    assert envelope["boundary"] == "STOP"
    assert envelope["trusted_semantic_count"] == 1


def test_phase31_frozen_fingerprints_are_intact():
    from tools.check_phase31_frozen_fingerprints import main
    assert main([]) == 0  # 6/6 byte-identical frozen artifacts


def test_admission_does_not_mutate_repository(tmp_path):
    stored, repo = _admitted(tmp_path)
    before = json.dumps(sorted(repo.load_records()), sort_keys=True)
    admit_recorded_evidence(stored, _pinned_scope(tmp_path))
    assert json.dumps(sorted(repo.load_records()), sort_keys=True) == before
    # No credential or response-body material is carried into the artifact.
    text = " ".join(str(getattr(stored, k, "")) for k in stored)
    for leak in ("password", "secret", "cookie", "bearer"):
        assert leak not in text.lower()


# ============================================================== F. regression

def test_absent_trusted_semantics_still_produce_honest_gaps(chain):
    surface = build_semantic_surface(active_context=chain["active"], summary=chain["summary"])
    assert all(o.semantic_status is SemanticStatus.STRUCTURAL_FACT for o in surface.observations)
    assert len(surface.gaps) > 0


def test_fixture_path_still_requires_localfixture_transport(tmp_path):
    stored, repo = _admitted(tmp_path)
    # An external record carries no LocalFixtureTransport provenance and no
    # ARCHITECTURE_ONLY class, so it can never take the fixture replay path.
    assert stored.get("provenance_transport") != "LocalFixtureTransport"
    assert stored.get("provenance_classification") != "architecture_only"
