"""Durable chain artifacts: persist the pipeline's result, and reload it.

Directive §9 requires the existing chain pipeline be completed without
weakening the canonical evidence-admission boundary, and §12-F requires that
synthetic admitted evidence traverses the real pipeline, that results are
persisted and reloaded, and that provenance and validation status survive the
reload.  These tests exercise the real store (``agent.chain_artifacts``) and
the real entry points (``bbh research chain --artifact-root`` and
``bbh research chain-artifact``) over the same admitted-evidence fixture the
pipeline tests use.

The fixtures are labelled, exactly as the pipeline tests label theirs:
admitted retained evidence is what the pipeline consumes; synthetic payloads
exercise store behaviour only.  Every reload is fail-closed, and no test
asserts or permits an artifact marked "verified" -- an offline analytical
output is a hypothesis.

Every test is offline.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from agent.chain_artifacts import (
    CHAIN_ARTIFACT_SCHEMA_VERSION,
    STATUS_EMPTY,
    STATUS_HYPOTHESES_ONLY,
    STATUS_REFUSED,
    ChainArtifact,
    ChainArtifactError,
    ChainArtifactStore,
    validation_status_for,
    validate_chain_artifact_contract,
)
from tests.test_chain_pipeline import (
    PROGRAM,
    chain,
    pipeline_args,
    run_cli,
    run_pipeline,
)
from tests.test_master_activation import admit_external


def _synthetic_result(**changes):
    """SYNTHETIC TEST DATA: a pipeline-shaped payload, not derived evidence."""
    payload = {
        "schema_version": "bbh-chain-pipeline-v1",
        "program_id": PROGRAM,
        "scope_fingerprint": "synthetic-scope-fingerprint",
        "snapshot_id": "snap-synthetic",
        "surface_id": "surface-synthetic",
        "finding_count": 1,
        "findings": [],
        "relationships": [],
        "gaps": [],
        "partials": [],
        "chains": [],
        "refusal": "",
        "authorization_implied": False,
        "boundary": "STOP",
    }
    payload.update(changes)
    return payload


def _provenance():
    """SYNTHETIC TEST DATA: the provenance a caller records, never inferred."""
    return {
        "source_evidence_references": ["recorded:synthetic-evidence-1"],
        "snapshot_id": "snap-synthetic",
        "scope_fingerprint": "synthetic-scope-fingerprint",
        "surface_id": "surface-synthetic",
        "boundary": "STOP",
    }


# ---------------------------------------- 1. the identity is the content's own


def test_the_artifact_id_is_the_digest_of_its_content(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    first = store.save(result=_synthetic_result(), provenance=_provenance(),
                       produced_by={"entrypoint": "test"}, created_epoch=1000)
    second = store.save(result=_synthetic_result(), provenance=_provenance(),
                        produced_by={"entrypoint": "test"}, created_epoch=1000)
    assert first.artifact_id == second.artifact_id
    assert first.artifact_id.startswith("chain-")
    assert first.content_digest == second.content_digest
    # Idempotent by identity: one derivation, one record, never a second file.
    assert len(list((tmp_path / "chains").glob("*.json"))) == 1


def test_a_different_derivation_is_a_different_artifact(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    first = store.save(result=_synthetic_result(), provenance=_provenance(),
                       produced_by={"entrypoint": "test"})
    changed = _synthetic_result(surface_id="surface-different")
    second = store.save(result=changed, provenance=_provenance(),
                        produced_by={"entrypoint": "test"})
    assert first.artifact_id != second.artifact_id
    assert len(store.list_all()) == 2


def test_the_write_is_atomic_and_leaves_no_temporary_files(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    store.save(result=_synthetic_result(), provenance=_provenance(),
               produced_by={"entrypoint": "test"})
    root = tmp_path / "chains"
    assert not list(root.glob(".chain-*")), "an atomic write left a temp file"
    assert len(list(root.glob("*.json"))) == 1


def test_concurrent_saves_of_one_derivation_stay_one_record(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    results = []
    errors = []

    def _save():
        try:
            results.append(store.save(result=_synthetic_result(),
                                      provenance=_provenance(),
                                      produced_by={"entrypoint": "test"}))
        except Exception as exc:  # noqa: BLE001 - recorded, then asserted
            errors.append(exc)

    threads = [threading.Thread(target=_save) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    assert len({a.artifact_id for a in results}) == 1
    assert len(list((tmp_path / "chains").glob("*.json"))) == 1


# --------------------------------------------- 2. the validation status is content's


def test_the_status_vocabulary_can_never_mark_a_chain_verified():
    assert validate_chain_artifact_contract() == ()
    for result in (_synthetic_result(), _synthetic_result(refusal="refused"),
                   _synthetic_result(chains=[{"id": "chain-1"}])):
        assert validation_status_for(result) != "verified"


def test_a_result_with_chains_is_hypotheses_only_never_verified(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    result = _synthetic_result(chains=[{"chain_id": "chain-1",
                                        "steps": ["a", "b"]}])
    artifact = store.save(result=result, provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    assert artifact.validation_status == STATUS_HYPOTHESES_ONLY
    reloaded = store.load(artifact.artifact_id)
    assert reloaded.validation_status == STATUS_HYPOTHESES_ONLY
    assert reloaded.to_dict()["authorization_implied"] is False
    assert reloaded.to_dict()["boundary"] == "STOP"


def test_a_refused_pipeline_result_persists_as_refused(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(result=_synthetic_result(refusal="correlation refused"),
                          provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    assert artifact.validation_status == STATUS_REFUSED
    assert store.load(artifact.artifact_id).validation_status == STATUS_REFUSED


def test_an_empty_result_says_empty_rather_than_inventing_chains(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(result=_synthetic_result(), provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    assert artifact.validation_status == STATUS_EMPTY
    assert store.load(artifact.artifact_id).validation_status == STATUS_EMPTY


# --------------------------------------- 3. provenance survives the reload


def test_a_reload_restores_provenance_and_validation_status(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    provenance = _provenance()
    produced_by = {"entrypoint": "test", "invocation_epoch": 4242}
    result = _synthetic_result(chains=[{"chain_id": "chain-1"}])
    artifact = store.save(result=result, provenance=provenance,
                          produced_by=produced_by, operation_id="op-42",
                          created_epoch=777000)
    reloaded = store.load(artifact.artifact_id)
    assert reloaded.artifact_id == artifact.artifact_id
    assert reloaded.program_id == PROGRAM
    assert reloaded.scope_fingerprint == "synthetic-scope-fingerprint"
    assert reloaded.snapshot_id == "snap-synthetic"
    assert reloaded.surface_id == "surface-synthetic"
    assert reloaded.operation_id == "op-42"
    assert reloaded.pipeline_schema_version == "bbh-chain-pipeline-v1"
    assert reloaded.created_epoch == 777000
    assert reloaded.provenance == provenance
    assert reloaded.produced_by == produced_by
    assert reloaded.validation_status == STATUS_HYPOTHESES_ONLY
    assert reloaded.result == result


def test_a_saved_result_round_trips_through_the_records_own_reader(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(result=_synthetic_result(chains=[{"chain_id": "c"}]),
                          provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    path = store.root / ("%s.json" % artifact.artifact_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == CHAIN_ARTIFACT_SCHEMA_VERSION
    restored = ChainArtifact.from_dict(payload)
    assert restored.artifact_id == artifact.artifact_id
    assert restored.content_digest == artifact.content_digest


# ------------------------------------- 4. every reload failure is fail-closed


def test_a_tampered_payload_is_refused_not_repaired(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(result=_synthetic_result(chains=[{"chain_id": "c"}]),
                          provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    path = store.root / ("%s.json" % artifact.artifact_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    # Edit the content but keep the id and digest: the record now lies about
    # what it holds, and a reload must refuse it rather than trust the file.
    payload["result"]["chains"] = [{"chain_id": "tampered"}]
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    with pytest.raises(ChainArtifactError):
        store.load(artifact.artifact_id)
    # The tampered record is not served by the listing either.
    assert store.list_all() == ()


def test_a_renamed_artifact_is_refused(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(result=_synthetic_result(), provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    other = store.save(result=_synthetic_result(surface_id="surface-other"),
                       provenance=_provenance(),
                       produced_by={"entrypoint": "test"})
    payload = json.loads(
        (store.root / ("%s.json" % artifact.artifact_id)).read_text(
            encoding="utf-8"))
    payload["artifact_id"] = other.artifact_id
    payload["content_digest"] = artifact.content_digest
    (store.root / ("%s.json" % other.artifact_id)).write_text(
        json.dumps(payload, sort_keys=True), encoding="utf-8")
    with pytest.raises(ChainArtifactError):
        store.load(other.artifact_id)


def test_a_torn_record_is_refused_rather_than_half_loaded(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(result=_synthetic_result(), provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    raw = (store.root / ("%s.json" % artifact.artifact_id)).read_bytes()
    # Simulate a crash mid-write: a torn tail, exactly what an interrupted
    # write leaves behind.  The loader must refuse, never parse a prefix.
    (store.root / ("%s.json" % artifact.artifact_id)).write_bytes(raw[:64])
    with pytest.raises(ChainArtifactError):
        store.load(artifact.artifact_id)
    assert store.list_all() == ()


def test_a_record_with_a_foreign_schema_is_refused(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    artifact = store.save(result=_synthetic_result(), provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    path = store.root / ("%s.json" % artifact.artifact_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["schema_version"] = "bbh-chain-artifact-v0-legacy"
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    with pytest.raises(ChainArtifactError):
        store.load(artifact.artifact_id)


def test_an_unknown_artifact_id_is_a_refusal_not_an_empty_result(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    with pytest.raises(ChainArtifactError):
        store.load("chain-does-not-exist")


def test_the_store_status_is_honest_about_what_it_holds(tmp_path):
    store = ChainArtifactStore(tmp_path / "chains")
    empty = store.status()
    assert empty["total"] == 0
    assert empty["authorization_implied"] is False
    artifact = store.save(result=_synthetic_result(chains=[{"chain_id": "c"}]),
                          provenance=_provenance(),
                          produced_by={"entrypoint": "test"})
    status = store.status()
    assert status["total"] == 1
    assert status["programs"] == [PROGRAM]
    assert store.latest_for_program(PROGRAM).artifact_id == artifact.artifact_id
    assert store.latest_for_program("other-program") is None


# ------------------------------- 5. the supported entry points persist and reload


def test_the_cli_persists_and_reloads_a_real_derivation(chain, tmp_path):
    """Admitted retained evidence traverses the pipeline and is persisted."""
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    artifact_root = tmp_path / "artifacts"
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory),
        artifact_root=str(artifact_root)))
    assert code == 0, err
    payload = json.loads(out)
    artifact = payload["chain_artifact"]
    assert artifact["artifact_id"].startswith("chain-")
    assert artifact["reload_verified"] is True
    # An offline analytical output is never a verified finding.
    assert artifact["verified_finding"] is False
    assert artifact["validation_status"] in (STATUS_HYPOTHESES_ONLY,
                                             STATUS_EMPTY, STATUS_REFUSED)
    assert (artifact_root / ("%s.json" % artifact["artifact_id"])).is_file()

    # The reload route restores exactly what was derived.
    reload_code, reload_out, reload_err = run_cli(
        ["research", "chain-artifact", "--artifact-root", str(artifact_root),
         "--artifact-id", artifact["artifact_id"]])
    assert reload_code == 0, reload_err
    reloaded = json.loads(reload_out)["artifact"]
    assert reloaded["artifact_id"] == artifact["artifact_id"]
    assert reloaded["validation_status"] == artifact["validation_status"]
    assert reloaded["result"]["program_id"] == PROGRAM
    assert reloaded["provenance"]["snapshot_id"] == \
        payload["chain_pipeline"]["snapshot_id"]
    assert reloaded["provenance"]["scope_fingerprint"] == \
        payload["chain_pipeline"]["scope_fingerprint"]
    assert json.loads(reload_out)["verified_finding"] is False


def test_the_cli_reload_refuses_a_tampered_artifact(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    artifact_root = tmp_path / "artifacts"
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory),
        artifact_root=str(artifact_root)))
    assert code == 0, err
    artifact_id = json.loads(out)["chain_artifact"]["artifact_id"]
    path = artifact_root / ("%s.json" % artifact_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["result"]["chains"] = [{"chain_id": "tampered"}]
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    code, out, err = run_cli(
        ["research", "chain-artifact", "--artifact-root", str(artifact_root),
         "--artifact-id", artifact_id])
    assert code == 2
    assert "Chain artifact refused" in err
    assert not out.strip(), "a refused reload printed a result"


def test_the_cli_without_an_artifact_root_writes_nothing(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory)))
    assert code == 0, err
    payload = json.loads(out)
    assert "chain_artifact" not in payload
    assert list(tmp_path.glob("artifacts/**")) == []
    # The stdout shape is unchanged for the callers who already parse it.
    assert payload["chain_pipeline"]["program_id"] == PROGRAM


def test_the_cli_reload_lists_the_store_summary(chain, tmp_path):
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")
    artifact_root = tmp_path / "artifacts"
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory),
        artifact_root=str(artifact_root)))
    assert code == 0, err
    code, out, err = run_cli(
        ["research", "chain-artifact", "--artifact-root", str(artifact_root)])
    assert code == 0, err
    payload = json.loads(out)
    assert payload["status"]["total"] == 1
    assert payload["status"]["authorization_implied"] is False
    assert len(payload["artifacts"]) == 1
    assert payload["verified_finding"] is False


def test_a_store_failure_refuses_the_command_rather_than_reporting_a_save(
        chain, tmp_path, monkeypatch):
    """A save that cannot be reloaded is not a save: the command refuses."""
    _decision, repo, _record = admit_external(chain, tmp_path / "repo")

    from agent import chain_artifacts as chain_artifacts_module

    class _BrokenStore(chain_artifacts_module.ChainArtifactStore):
        def load(self, artifact_id):  # noqa: ANN001 - mirrors the real loader
            raise chain_artifacts_module.ChainArtifactError("simulated failure")

    monkeypatch.setattr(chain_artifacts_module, "ChainArtifactStore",
                        _BrokenStore)
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, evidence_repository=str(repo.directory),
        artifact_root=str(tmp_path / "artifacts")))
    assert code == 2
    assert "Chain artifact refused" in err
    assert not out.strip()


def test_the_pipeline_still_refuses_inadmissible_input_without_persisting(
        chain, tmp_path):
    """A refused precondition produces no artifact and no partial result."""
    artifact_root = tmp_path / "artifacts"
    code, out, err = run_cli(["research", "chain"] + pipeline_args(
        chain, artifact_root=str(artifact_root),
        scope_fingerprint="not-the-pinned-fingerprint"))
    assert code == 2
    assert not out.strip()
    assert not artifact_root.exists() or list(artifact_root.glob("*.json")) == []


# ------------------------------------------- 6. no execution or network surface


def test_the_store_module_has_no_execution_or_network_surface():
    source = Path(chain_artifacts_path()).read_text(encoding="utf-8")
    for forbidden in ("import socket", "import subprocess", "urllib",
                      "requests", "httpx", "os.system", "import pty"):
        assert forbidden not in source, forbidden


def chain_artifacts_path():
    from agent import chain_artifacts
    return chain_artifacts.__file__
