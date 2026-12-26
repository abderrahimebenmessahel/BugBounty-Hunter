"""Synthetic operation-pinned research tests; no targets or execution."""
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest import mock
from agent.phase64_campaign_integrity import scope_fingerprint

import pytest

from agent.offline_snapshots import (
    OperationBinding, ProgramScopeSnapshot, SnapshotStore, SnapshotError,
)
from agent.offline_research_presentation import (
    ActiveContext, OfflineResearchPresentation, main, present_offline_research,
)
from agent.observed_link_consumer import ObservedLinkConsumerError
from agent.observed_links import ObservedLinkStore
from tests.test_observed_link_research import (
    PROGRAM, KEY, SOURCE, RESULT_ID, context, record, saved, validator,
)


def setup_operation(root, hosts=("alpha.test",), operation="offline-operation"):
    scope = validator(hosts=hosts).get_scope(PROGRAM)
    material = json.dumps(scope.to_dict(), sort_keys=True,
                          separators=(",", ":")).encode()
    snapshot = ProgramScopeSnapshot.capture(
        program_id=PROGRAM, platform="other", scope_json=material,
        expected_scope_fingerprint=scope_fingerprint(scope),
        origin_kind="explicit-scope-capture", origin_record_id="synthetic-program",
    )
    store = SnapshotStore(root / "snapshots")
    store.publish_snapshot(snapshot)
    designation = store.bind_operation(
        operation, expected_program_id=PROGRAM, expected_platform="other",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint,
    )
    return store, designation, snapshot


def present(root, designation):
    return present_offline_research(
        snapshot_store=SnapshotStore(root / "snapshots"), designation=designation,
        observed_link_store=ObservedLinkStore(str(root / "evidence")), source=context(),
    )


def inventory(root):
    return {str(path.relative_to(root)): path.read_bytes()
            for path in root.rglob("*") if path.is_file()}


def test_full_provenance_determinism_and_read_only(tmp_path):
    store, designation, snapshot = setup_operation(tmp_path)
    original = record()
    saved(tmp_path / "evidence", original)
    before = inventory(tmp_path)
    result = present(tmp_path, designation)
    assert result.to_json() == present(tmp_path, designation).to_json()
    assert inventory(tmp_path) == before
    assert result.research_result.source_evidence == original
    assert result.to_dict()["research"] == result.research_result.to_dict()
    ctx = result.to_dict()["context"]
    assert ctx["operation_binding"] == designation.to_dict()
    assert ctx["snapshot_id"] == snapshot.snapshot_id
    assert ctx["scope_fingerprint"] == original.scope_fingerprint
    assert ctx["semantics_version"] == 2
    assert result.to_dict()["source_identity"]["source_url_digest"] == original.source_url_digest
    for item, obs in zip(result.research_result.items, original.observations):
        assert item.observation_binding_digest == obs.binding_digest
        assert item.observation_index == obs.observation_index
    assert [i.rejection_reason for i in result.research_result.items] == [
        "", "protocol_downgrade", "external_url", "port_mismatch"]
    for obj, field in ((result, "research_result"), (result.active_context, "snapshot"),
                       (snapshot, "payload_json")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(obj, field, None)
    detached = result.to_dict()
    detached["context"]["origin"]["record_id"] = "changed"
    assert result.to_json() == present(tmp_path, designation).to_json()


def test_no_filesystem_writes_including_missing_roots(tmp_path):
    _, designation, _ = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    with mock.patch("pathlib.Path.mkdir", side_effect=AssertionError("mkdir")), \
         mock.patch("os.makedirs", side_effect=AssertionError("makedirs")), \
         mock.patch("os.link", side_effect=AssertionError("link")), \
         mock.patch("os.replace", side_effect=AssertionError("replace")):
        assert present(tmp_path, designation).research_result.items
        with pytest.raises(SnapshotError):
            ActiveContext.resolve(SnapshotStore(tmp_path / "absent"), designation)
    assert not (tmp_path / "absent").exists()


@pytest.mark.parametrize("changed", ["program", "platform", "snapshot", "scope", "operation"])
def test_designation_mismatch_refused(tmp_path, changed):
    store, pin, snapshot = setup_operation(tmp_path)
    fields = dict(operation_id=pin.operation_id, expected_program_id=PROGRAM,
                  expected_platform="other", expected_snapshot_id=snapshot.snapshot_id,
                  expected_scope_fingerprint=snapshot.scope_fingerprint)
    key = {"program": "expected_program_id", "platform": "expected_platform",
           "snapshot": "expected_snapshot_id", "scope": "expected_scope_fingerprint",
           "operation": "operation_id"}[changed]
    fields[key] = "0" * 64 if changed in ("snapshot", "scope") else (
        "hackerone" if changed == "platform" else "different")
    with pytest.raises(SnapshotError):
        ActiveContext.resolve(store, OperationBinding.designate(**fields))


@pytest.mark.parametrize("source_change", [
    {"program_id": "another-program"}, {"source_url": "https://alpha.test/changed"},
    {"source_url": "https://another.test/source"},
    {"expected_source_result_id": "other", "expected_source_result_digest": hashlib.sha256(b"other").hexdigest()},
])
def test_source_identity_cannot_select_context(tmp_path, source_change):
    store, designation, _ = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    before = inventory(tmp_path)
    with pytest.raises((SnapshotError, ObservedLinkConsumerError)):
        present_offline_research(
            snapshot_store=store, designation=designation,
            observed_link_store=ObservedLinkStore(str(tmp_path / "evidence")),
            source=context(**source_change))
    assert inventory(tmp_path) == before


def test_scope_mismatch_uses_unchanged_research_refusal(tmp_path):
    _, designation, _ = setup_operation(tmp_path, hosts=("alpha.test", "extra.test"))
    saved(tmp_path / "evidence")
    with pytest.raises(ObservedLinkConsumerError, match="cross-scope replay"):
        present(tmp_path, designation)


def test_mutable_sources_and_validators_cannot_change_replay(tmp_path):
    from models.program import Program
    from state.program_repository import ProgramRepository
    from state.workflow_repository import WorkflowRepository
    from agent.workflow_orchestration import ResearchWorkflow, WorkflowState

    scope = validator().get_scope(PROGRAM)
    program = Program(PROGRAM, "Synthetic", scope=scope)
    programs = ProgramRepository(tmp_path / "programs")
    workflows = WorkflowRepository(tmp_path / "workflows")
    programs.create(program)
    workflow = ResearchWorkflow(workflow_id="workflow", program_id=PROGRAM,
                                state=WorkflowState.CREATED, program=program)
    workflows.create(workflow)
    _, designation, snapshot = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    before = present(tmp_path, designation).to_json()
    program.scope.notes = "Changed mutable Program"
    programs.update(program)
    workflows.update(workflow)
    snapshot.to_scope().notes = "Detached mutation"
    active = ActiveContext.resolve(SnapshotStore(tmp_path / "snapshots"), designation)
    active._private_validator().clear()
    assert present(tmp_path, designation).to_json() == before


def test_runtime_no_execution_or_ai_boundaries(tmp_path):
    _, designation, _ = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    forbidden = ("http_head", "http_get_evidence_adapter", "parameter_discovery_adapter",
                 "controlled_evidence", "controlled_execution", "live_validation",
                 "live_authorization", "live_scope_gate", "mission_control", "live_dynamic_discovery",
                 "hunting_", "analyst", "providers", "hackerone", "requests", "socket",
                 "authorization", "approval_gate", "security_test")
    forbidden_names = {"separate_candidates", "consume_observed_links", "TestIntent", "SecurityTestCase"}
    calls = []
    def trace(frame, event, arg):
        if event == "call":
            filename = frame.f_code.co_filename.lower()
            if any(part in filename for part in forbidden) or frame.f_code.co_name in forbidden_names:
                calls.append((filename, frame.f_code.co_name))
                raise AssertionError("presentation entered forbidden boundary")
    old = sys.getprofile()
    with mock.patch("agent.dynamic_discovery.DiscoveryObservation", side_effect=AssertionError("discovery")):
        try:
            sys.setprofile(trace)
            output = present(tmp_path, designation).to_json()
        finally:
            sys.setprofile(old)
    assert output and calls == []


def cli_args(tmp_path, pin, snapshot):
    return ["--snapshot-root", str(tmp_path / "snapshots"),
            "--observed-link-root", str(tmp_path / "evidence"),
            "--operation-id", pin.operation_id, "--program-id", PROGRAM,
            "--platform", "other", "--snapshot-id", snapshot.snapshot_id,
            "--scope-fingerprint", snapshot.scope_fingerprint,
            "--source-result-id", RESULT_ID, "--source-result-digest", KEY,
            "--source-url", SOURCE]


def test_cli_read_only_deterministic_and_safe_errors(tmp_path, capsys):
    _, pin, snapshot = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    args = cli_args(tmp_path, pin, snapshot)
    before = inventory(tmp_path)
    assert main(args) == 0
    assert capsys.readouterr().out == present(tmp_path, pin).to_json() + "\n"
    assert inventory(tmp_path) == before
    args[-1] = "https://alpha.test/?password=synthetic-value"
    assert main(args) == 2
    captured = capsys.readouterr()
    assert not captured.out
    assert "synthetic-value" not in captured.err


def test_reordered_json_members_and_fresh_process_replay(tmp_path):
    store, pin, snapshot = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    expected = present(tmp_path, pin).to_json()
    for path in (tmp_path / "snapshots").rglob("*.json"):
        data = json.loads(path.read_bytes())
        path.write_text(json.dumps(dict(reversed(list(data.items())))), encoding="utf-8")
    assert present(tmp_path, pin).to_json() == expected
    args_path = tmp_path / "worker-args.json"
    args_path.write_text(json.dumps(cli_args(tmp_path, pin, snapshot)), encoding="utf-8")
    env = dict(os.environ, OFFLINE_PRESENTATION_ARGS=str(args_path), PYTHONDONTWRITEBYTECODE="1")
    root = Path(__file__).resolve().parents[1]
    for _ in range(2):
        child = subprocess.run([sys.executable, "-B", str(root / "tests/offline_presentation_worker.py")],
                               cwd=root, env=env, capture_output=True, text=True, timeout=90)
        assert child.returncode == 0, child.stdout + child.stderr
        assert "RECOVERY_NETWORK_ATTEMPTS: 0 []" in child.stdout
        assert (tmp_path / "worker-output.json").read_text(encoding="utf-8") == expected + "\n"


def test_presentation_direct_constructor_mismatches_refuse(tmp_path):
    _, pin, _ = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    result = present(tmp_path, pin)
    with pytest.raises(SnapshotError):
        dataclasses.replace(result, source_identity=context(source_url="https://alpha.test/other"))
    with pytest.raises(SnapshotError):
        ActiveContext(None, result.active_context.snapshot)
    assert not hasattr(result, "execute")
    assert not hasattr(result, "candidate")
