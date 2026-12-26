"""Blocker 3 repair: operator-declared duplicate-binding persistence and replay.

Focused regression for :mod:`agent.operator_semantic_declaration` and its wiring
into the evidence-bound research boundary.  Every test is offline and
deterministic; no network, no authorization, no execution.

The eight requirements from the operator task (PHASE 2) are each covered:

1. persistence/replay path       -- publish, load, replay artifacts
2. provenance preserved          -- program, pinned scope, record fingerprint
3. bound to exact evidence       -- record, result, target, endpoint, parameter
4. deterministic replay          -- same inputs, byte-identical artifacts
5. forged declarations rejected  -- tamper detection on id, digest and context
6. unrelated evidence rejected   -- a foreign or unknown record is refused
7. never inferred from a GET     -- no record->declaration path exists or fires
8. not a vulnerability on its own -- a declaration suppresses one gap, nothing more
"""
import json
from hashlib import sha256
from pathlib import Path

import pytest

from agent.offline_research_presentation import ActiveContext
from agent.offline_snapshots import (
    OperationBinding, ProgramScopeSnapshot, SnapshotConflictError, SnapshotCorruptError,
    SnapshotStore, SnapshotValidationError,
)
from agent.operator_semantic_declaration import (
    DECLARATION_SCHEMA_VERSION, DeclaredDuplicateBinding, DeclaredDuplicateBindingStore,
    DeclarationRefusal, declare_duplicate_binding, replay_declared_duplicate_semantics,
)
from agent.research_state_kernel import ResearchEvent, ResearchEventType, ResearchStateRepository
from agent.trusted_capability_semantics import SemanticStatus, TrustedSemanticSource
from agent.observed_links import ObservedLinkStore
from agent.trusted_semantic_producers import (
    SYNTHETIC_MARKER, DuplicateParameterBinding, parameter_anchor,
)

from tests.test_observed_link_research import PROGRAM, validator
from tests.test_offline_research_presentation import setup_operation

SCOPE_FP = "7b883551a5261407bab53dd646825d9660f179d702da6050f84ad0ffdcbec44f"
SNAPSHOT_ID = "snap-declaration-test-0000000000000000000000000000000000000000"
OPERATION_ID = "op-declaration-test"
RECORD_ID = "external-evidence-aaaaaaaaaaaaaaaa"
RESULT_ID = "res-declaration-test"
TARGET_URL = "https://alpha.test/latest?page=1&page=2"
ENDPOINT_ID = "endpoint-alpha-test-latest"
PARAMETER = "page"


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _admitted_record(record_id=RECORD_ID, target_url=TARGET_URL,
                     scope_prefix=None, program_id=PROGRAM):
    """Build ONE record that passes the Phase 31 controlled-external classifier."""
    record = {
        "schema_version": "bbh-external-controlled-evidence-v1",
        "program_id": program_id,
        "record_id": record_id,
        "evidence_result_id": RESULT_ID,
        "status": "admitted",
        "provenance_classification": "execution_authorized",
        "method": "GET",
        "target_url": target_url,
        "scope_fingerprint": (scope_prefix or SCOPE_FP)[:16],
        "reason": "verified Phase 31 controlled external evidence",
    }
    material = dict(record)
    record["fingerprint"] = sha256(_canonical(material)).hexdigest()[:16]
    return record


def _repository(tmp_path, record, extra=()):
    repository = ResearchStateRepository(tmp_path / "research", PROGRAM)
    records = (record,) + tuple(extra)
    repository.append_batch(
        ((ResearchEventType.EXTERNAL_EVIDENCE_ADMITTED, record["record_id"],
          (record["record_id"],)),), records)
    return repository


def _synthetic_record(record_id="external-evidence-synthetic0000",
                      result_id="res-synthetic"):
    """A NON-admitted record: the only kind a synthetic declaration may cite."""
    record = {
        "schema_version": "bbh-test-fixture-v1",
        "program_id": PROGRAM,
        "record_id": record_id,
        "evidence_result_id": result_id,
        "status": "fixture",
        "provenance_classification": "architecture_only",
        "method": "GET",
        "target_url": TARGET_URL,
        "scope_fingerprint": SCOPE_FP[:16],
    }
    material = dict(record)
    record["fingerprint"] = sha256(_canonical(material)).hexdigest()[:16]
    return record


def _binding(**changes):
    values = dict(program_id=PROGRAM, target_url=TARGET_URL, parameter_name=PARAMETER,
                  submitted_occurrences=2, bound_occurrence="last", record_id=RECORD_ID,
                  evidence_result_id=RESULT_ID, endpoint_id=ENDPOINT_ID,
                  synthetic_marker="")
    values.update(changes)
    return DuplicateParameterBinding(**values)


def _declaration(**changes):
    values = dict(program_id=PROGRAM, scope_fingerprint=SCOPE_FP,
                  snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID,
                  binding=_binding())
    values.update(changes)
    return declare_duplicate_binding(**values)


@pytest.fixture
def chain(tmp_path):
    store, designation, snapshot = setup_operation(tmp_path)
    record = _admitted_record()
    return dict(tmp_path=tmp_path, record=record,
                repository=_repository(tmp_path, record),
                active=ActiveContext(designation, snapshot),
                designation=designation, snapshot=snapshot)


# ------------------------------------------------- 1: persistence and replay

def test_01a_persistence_and_replay_produces_one_artifact(chain, tmp_path):
    """Requirement 1: a persisted declaration replays as exactly one artifact."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration())
    artifacts = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)
    assert len(artifacts) == 1
    artifact = artifacts[0]
    assert artifact.semantic_type.value == "duplicate_parameter_semantics"
    assert artifact.capability == "parameter_pollution"
    assert artifact.status is SemanticStatus.RECORDED
    assert artifact.source is TrustedSemanticSource.RECORDED_EVIDENCE


# ------------------------------------------------------ 2: provenance intact

def test_02_provenance_is_preserved_and_pinned(chain, tmp_path):
    """Requirement 2: the artifact names the program, scope and record fingerprint."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration())
    artifact = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)[0]
    assert artifact.program_id == PROGRAM
    assert artifact.scope_fingerprint == SCOPE_FP
    assert artifact.provenance_reference == "phase31:" + chain["record"]["fingerprint"]
    assert set(artifact.source_evidence_ids) == {RECORD_ID, RESULT_ID}


# ------------------------------------------ 3: bound to the exact occurrence

def test_03_binding_is_bound_to_exact_evidence_endpoint_and_parameter(chain, tmp_path):
    """Requirement 3: the artifact's anchor names exactly the declared parameter."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration())
    artifact = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)[0]
    expected_anchor = "DuplicateParameterSemantics:" + parameter_anchor(
        PROGRAM, ENDPOINT_ID, PARAMETER)
    assert artifact.candidate_binding == expected_anchor
    # A declaration naming a different parameter or endpoint is a DIFFERENT
    # artifact, never the same one re-labelled.
    other = _declaration(binding=_binding(parameter_name="sort",
                                          endpoint_id="endpoint-other"))
    store.publish(other)
    artifacts = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)
    assert len(artifacts) == 2
    assert {item.candidate_binding for item in artifacts} == {
        expected_anchor,
        "DuplicateParameterSemantics:" + parameter_anchor(PROGRAM, "endpoint-other", "sort")}


def test_03a_occurrence_count_and_answer_are_carried_verbatim(chain, tmp_path):
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration(binding=_binding(submitted_occurrences=3,
                                               bound_occurrence="first")))
    declaration = store.load_all(PROGRAM)[0]
    assert declaration.binding.submitted_occurrences == 3
    assert declaration.binding.bound_occurrence == "first"


# ------------------------------------------------- 4: deterministic replay

def test_04_replay_is_byte_identical_across_runs(chain, tmp_path):
    """Requirement 4: identical inputs yield identical artifacts, every time."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration())
    first = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)
    second = replay_declared_duplicate_semantics(
        declarations=DeclaredDuplicateBindingStore(tmp_path / "declarations").load_all(PROGRAM),
        repository=ResearchStateRepository(chain["tmp_path"] / "research", PROGRAM),
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)
    assert [item.artifact_id for item in first] == [item.artifact_id for item in second]
    assert [item.to_dict() for item in first] == [item.to_dict() for item in second]
    assert store.load_all(PROGRAM)[0].payload_json == _declaration().payload_json


# ------------------------------------------------- 5: forged declarations

def test_05_a_tampered_stored_declaration_is_refused(chain, tmp_path):
    """Requirement 5: editing any stored field is detected on load, not trusted."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    declaration = store.publish(_declaration())
    path = tmp_path / "declarations" / (declaration.declaration_id + ".json")
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["binding"]["bound_occurrence"] = "first"
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    with pytest.raises(SnapshotCorruptError):
        DeclaredDuplicateBindingStore(tmp_path / "declarations").load(
            declaration.declaration_id, active_context=chain["active"])


def test_05a_a_forged_declaration_id_is_refused():
    payload = json.loads(_declaration().payload_json.decode("utf-8"))
    payload["declaration_id"] = "0" * 64
    with pytest.raises(ValueError, match="identity or digest"):
        DeclaredDuplicateBinding(_canonical(payload))


def test_05b_an_incomplete_declaration_is_refused():
    with pytest.raises(ValueError):
        declare_duplicate_binding(program_id=PROGRAM, scope_fingerprint="",
                                  snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID,
                                  binding=_binding())


def test_05c_a_declaration_from_another_operation_is_not_replayed(chain, tmp_path):
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    declaration = store.publish(_declaration())
    with pytest.raises(SnapshotConflictError):
        store.load(declaration.declaration_id, active_context=_foreign_context(chain))


def _foreign_context(chain):
    from agent.offline_snapshots import OperationBinding
    designation = OperationBinding.designate(
        operation_id=OPERATION_ID + "-foreign", expected_program_id=PROGRAM,
        expected_platform=chain["designation"].expected_platform,
        expected_snapshot_id=chain["snapshot"].snapshot_id,
        expected_scope_fingerprint=chain["snapshot"].scope_fingerprint)
    return ActiveContext(designation, chain["snapshot"])


def test_05d_the_declaration_id_is_the_content_so_conflicts_cannot_exist(chain, tmp_path):
    """The id IS the digest of the content, so distinct content gets a distinct
    id and republishing identical content is idempotent, never a silent rewrite."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    original = store.publish(_declaration())
    again = store.publish(_declaration())
    assert again.declaration_id == original.declaration_id
    different = store.publish(_declaration(binding=_binding(bound_occurrence="first")))
    assert different.declaration_id != original.declaration_id
    assert len(store.load_all(PROGRAM)) == 2


# ------------------------------------- 6: declarations against unrelated data

def test_06_a_declaration_citing_an_unknown_record_is_refused(chain, tmp_path):
    """Requirement 6: a declaration against evidence that is not admitted refuses."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration(binding=_binding(record_id="external-evidence-nonexistent")))
    with pytest.raises(ValueError, match="not admitted"):
        replay_declared_duplicate_semantics(
            declarations=store.load_all(PROGRAM), repository=chain["repository"],
            program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)


def test_06b_a_declaration_from_another_program_is_invisible_here(chain, tmp_path):
    """A foreign declaration is filtered out by program, never replayed here."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration(program_id="other-program",
                               binding=_binding(program_id="other-program")))
    assert store.load_all(PROGRAM) == ()
    artifacts = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)
    assert artifacts == ()


def test_06b1_a_binding_whose_program_disagrees_with_the_declaration_is_refused():
    with pytest.raises(ValueError, match="another program"):
        declare_duplicate_binding(program_id=PROGRAM, scope_fingerprint=SCOPE_FP,
                                  snapshot_id=SNAPSHOT_ID, operation_id=OPERATION_ID,
                                  binding=_binding(program_id="other-program"))


def test_06c_a_declaration_under_a_superseded_snapshot_is_refused(chain, tmp_path):
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration(snapshot_id="snap-superseded"))
    with pytest.raises(ValueError):
        replay_declared_duplicate_semantics(
            declarations=store.load_all(PROGRAM), repository=chain["repository"],
            program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)


def test_06d_a_record_whose_scope_is_not_the_pinned_scope_is_refused(tmp_path):
    record = _admitted_record(scope_prefix="ffffffffffffffff")
    repository = _repository(tmp_path, record)
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration())
    with pytest.raises(ValueError):
        replay_declared_duplicate_semantics(
            declarations=store.load_all(PROGRAM), repository=repository,
            program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)


# ------------------------------------------- 7: never inferred from a GET

def test_07_no_declaration_is_ever_inferred_from_a_record(chain, tmp_path):
    """Requirement 7: replaying zero declarations yields zero artifacts."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    artifacts = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)
    assert artifacts == ()


def test_07a_the_module_exposes_no_record_to_declaration_constructor():
    """There is deliberately no API that manufactures a declaration from a record."""
    import agent.operator_semantic_declaration as module
    public = {name for name in dir(module) if not name.startswith("_")}
    assert not any("from_record" in name or "infer" in name or "derive_binding" in name
                   for name in public)
    assert "declare_duplicate_binding" in public  # explicit construction only


def test_07b_a_binding_must_state_two_or_more_occurrences():
    with pytest.raises(ValueError):
        _binding(submitted_occurrences=1)


def test_07c_an_ambiguous_bound_occurrence_is_refused():
    with pytest.raises(ValueError):
        _binding(bound_occurrence="maybe")


# ------------------------- 8: a declaration is an observation, not a finding

def test_08_a_declaration_suppresses_one_gap_and_classifies_nothing(chain, tmp_path):
    """Requirement 8: the artifact is RECORDED, never a vulnerability verdict."""
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration())
    artifact = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=chain["repository"],
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)[0]
    data = artifact.to_dict()
    assert data["status"] == SemanticStatus.RECORDED.value
    assert not any(word in json.dumps(data).lower()
                   for word in ("vulnerab", "confirmed", "finding"))


def test_08a_the_boundary_replays_declarations_and_stays_read_only(chain, tmp_path):
    from agent.research_loop_boundary import _admitted_semantic_artifacts

    root = tmp_path / "declarations"
    root.mkdir()
    store = DeclaredDuplicateBindingStore(root)
    store.publish(_declaration())
    artifacts = _admitted_semantic_artifacts(
        evidence_repository=str(chain["tmp_path"] / "research"),
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID,
        declaration_root=str(root))
    ids = {item.candidate_binding for item in artifacts}
    assert "DuplicateParameterSemantics:" + parameter_anchor(
        PROGRAM, ENDPOINT_ID, PARAMETER) in ids


def test_08b_without_a_declaration_root_the_boundary_is_unchanged(chain, tmp_path):
    from agent.research_loop_boundary import _admitted_semantic_artifacts

    artifacts = _admitted_semantic_artifacts(
        evidence_repository=str(chain["tmp_path"] / "research"),
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)
    assert not any(item.semantic_type.value == "duplicate_parameter_semantics"
                   for item in artifacts)


def test_08c_the_capability_inventory_counts_only_real_declarations(chain, tmp_path):
    from agent.semantic_capability_decision import derive_evidence_inventory

    root = tmp_path / "declarations"
    store = DeclaredDuplicateBindingStore(root)
    store.publish(_declaration())  # real
    store.publish(_declaration(binding=_binding(synthetic_marker=SYNTHETIC_MARKER)))
    inventory = derive_evidence_inventory(
        evidence_repository=str(chain["tmp_path"] / "research"), program_id=PROGRAM,
        scope_fingerprint=SCOPE_FP, declaration_root=str(root))
    data = inventory.to_dict()
    assert data["declared_duplicate_bindings"] == 1
    assert data["duplicate_representations_observed"] >= 1


def test_08d_without_a_declaration_root_the_inventory_is_unchanged(chain, tmp_path):
    from agent.semantic_capability_decision import derive_evidence_inventory

    inventory = derive_evidence_inventory(
        evidence_repository=str(chain["tmp_path"] / "research"), program_id=PROGRAM,
        scope_fingerprint=SCOPE_FP)
    assert inventory.to_dict()["declared_duplicate_bindings"] == 0


# ------------------------------------------------------ synthetic isolation

def test_09_a_synthetic_declaration_can_only_be_a_test_fixture(chain, tmp_path):
    """Spec section 32: synthetic and real origins never cross."""
    fixture = _synthetic_record()
    repository = _repository(chain["tmp_path"] / "research2", _admitted_record(),
                             extra=(fixture,))
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration(binding=_binding(
        record_id=fixture["record_id"],
        evidence_result_id=fixture["evidence_result_id"],
        synthetic_marker=SYNTHETIC_MARKER)))
    artifact = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=repository,
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)[0]
    assert artifact.source is TrustedSemanticSource.TRUSTED_TEST_FIXTURE
    assert artifact.provenance_reference.startswith("synthetic-test-only:")


def test_09a_a_synthetic_marker_on_a_real_record_is_refused(chain, tmp_path):
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration(binding=_binding(synthetic_marker=SYNTHETIC_MARKER)))
    # The cited record is real admitted Phase 31 evidence; the two-origin lookup
    # refuses to route a synthetic declaration at it at all, and the producer's
    # own origin check is still in force behind it.
    with pytest.raises(ValueError, match="not admitted"):
        replay_declared_duplicate_semantics(
            declarations=store.load_all(PROGRAM), repository=chain["repository"],
            program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)


def test_09b_a_real_declaration_cannot_address_a_fixture_record(chain, tmp_path):
    """The reverse isolation: a real declaration citing a fixture record refuses."""
    fixture = _synthetic_record()
    repository = _repository(chain["tmp_path"] / "research2", _admitted_record(),
                             extra=(fixture,))
    store = DeclaredDuplicateBindingStore(tmp_path / "declarations")
    store.publish(_declaration(binding=_binding(
        record_id=fixture["record_id"],
        evidence_result_id=fixture["evidence_result_id"])))
    with pytest.raises(ValueError, match="not admitted"):
        replay_declared_duplicate_semantics(
            declarations=store.load_all(PROGRAM), repository=repository,
            program_id=PROGRAM, scope_fingerprint=SCOPE_FP, snapshot_id=SNAPSHOT_ID)


# --------------------------------------------------------------- schema

def test_10_the_store_reports_declared_schema_versions():
    assert DECLARATION_SCHEMA_VERSION == "bbh-operator-semantic-declaration-v1"
    declaration = _declaration()
    data = json.loads(declaration.payload_json.decode("utf-8"))
    assert data["schema_version"] == DECLARATION_SCHEMA_VERSION
    assert declaration.declaration_id.startswith("decl-") or len(declaration.declaration_id) == 64
    assert data["declaration_id"] == declaration.declaration_id


# ------------------------------------------- spec 24: anchor must resolve

def test_10_an_artifact_anchored_off_the_surface_is_refused(chain, tmp_path):
    """Spec section 24: a declaration naming an endpoint the surface does not
    observe cannot lend its evidence to any parameter, so binding refuses."""
    from agent.passive_observation_inventory import build_passive_summary
    from agent.semantic_evidence_binding import build_semantic_surface

    # Pin everything to the fixture's REAL scope so the artifact is in-scope for
    # the surface; only the endpoint anchor is wrong.
    scope = chain["snapshot"].scope_fingerprint
    record = _admitted_record(scope_prefix=scope)
    repository = _repository(chain["tmp_path"] / "research2", record)
    root = tmp_path / "declarations"
    store = DeclaredDuplicateBindingStore(root)
    store.publish(_declaration(scope_fingerprint=scope))
    artifacts = replay_declared_duplicate_semantics(
        declarations=store.load_all(PROGRAM), repository=repository,
        program_id=PROGRAM, scope_fingerprint=scope, snapshot_id=SNAPSHOT_ID)
    assert artifacts  # the declaration replays into an artifact
    # The retained surface observes /items?page -- a real `page` parameter, but
    # under a DIFFERENT endpoint id than the declaration names, so the artifact's
    # anchor has no subject on this surface and the binding layer must refuse
    # rather than attach it to the unrelated parameter (spec section 24).
    links = ObservedLinkStore(str(tmp_path / "links"))
    links.save(observed_link_record())
    summary = build_passive_summary(active_context=chain["active"],
                                    observed_link_store=links,
                                    sources=(chain_context(),))
    with pytest.raises(ValueError, match="resolves no observed parameter"):
        build_semantic_surface(active_context=chain["active"], summary=summary,
                               semantic_artifacts=artifacts)


def observed_link_record():
    from tests.test_observed_link_research import record

    return record(urls=("https://alpha.test/items?page",))


def chain_context():
    from agent.observed_link_research import ObservedLinkResearchContext

    return ObservedLinkResearchContext(
        program_id=PROGRAM, expected_source_result_id="synthetic-result",
        expected_source_result_digest=sha256(b"synthetic-result").hexdigest(),
        source_url="https://alpha.test/source")
