"""Synthetic failure and resource boundaries for offline snapshot persistence."""
import io
from unittest import mock

import pytest

import agent.offline_snapshots as snapshots
import agent.offline_research_presentation as presentation
from tests.test_offline_snapshots import base_scope_dict, canonical, capture, binding
from tests.test_offline_research_presentation import setup_operation, saved, present


def test_identifier_utf8_byte_boundary():
    snapshot = capture(program_id="p" * snapshots.MAX_ID_BYTES)
    assert snapshot.program_id == "p" * snapshots.MAX_ID_BYTES
    with pytest.raises(snapshots.SnapshotValidationError, match="string exceeds"):
        capture(program_id="p" * (snapshots.MAX_ID_BYTES + 1))
    assert binding("é" * 128, snapshot).operation_id == "é" * 128
    with pytest.raises(snapshots.SnapshotValidationError, match="string exceeds"):
        binding("é" * 129, snapshot)


def test_unicode_preserved_not_normalized():
    one = capture(base_scope_dict() | {"notes": "café 界"})
    two = capture(base_scope_dict() | {"notes": "cafe\u0301 界"})
    assert one.to_scope().notes == "café 界"
    assert one.snapshot_id != two.snapshot_id
    maximum = capture(base_scope_dict() | {"notes": "é" * 4096})
    assert len(maximum.to_scope().notes.encode()) == snapshots.MAX_STRING_BYTES
    with pytest.raises(snapshots.SnapshotValidationError, match="string exceeds"):
        capture(base_scope_dict() | {"notes": "é" * 4097})


def test_exact_total_scope_entry_budget():
    data = base_scope_dict()
    existing = sum(len(data[key]) for key in (
        "in_scope", "out_of_scope", "allowed_types", "restrictions"))
    data["testing_limitations"] = ["bounded"] * (snapshots.MAX_ENTRIES - existing)
    assert capture(data).to_scope().testing_limitations == data["testing_limitations"]
    data["testing_limitations"].append("one extra")
    with pytest.raises(snapshots.SnapshotValidationError, match="total Scope entries"):
        capture(data)


def test_unknown_nested_and_binding_fields_refused():
    data = base_scope_dict()
    data["in_scope"][0]["raw_body"] = "synthetic"
    with pytest.raises(snapshots.SnapshotValidationError, match="schema mismatch"):
        capture(data)
    envelope = capture().to_dict()
    envelope["origin"]["fallback"] = "other"
    with pytest.raises(snapshots.SnapshotValidationError, match="schema mismatch"):
        snapshots.ProgramScopeSnapshot(canonical(envelope))
    pin = binding(snapshot=capture()).to_dict() | {"latest": True}
    with pytest.raises(snapshots.SnapshotValidationError, match="schema mismatch"):
        snapshots.OperationBinding(canonical(pin))


@pytest.mark.parametrize("failure", ["fsync", "link", "unsupported_link"])
def test_publication_failure_has_no_fallback(tmp_path, failure):
    store = snapshots.SnapshotStore(tmp_path)
    snapshot = capture()
    target = "os.fsync" if failure == "fsync" else "os.link"
    error = NotImplementedError() if failure == "unsupported_link" else OSError()
    with mock.patch(target, side_effect=error), \
         mock.patch("os.replace", side_effect=AssertionError("replacement forbidden")):
        with pytest.raises(snapshots.SnapshotStorageError):
            store.publish_snapshot(snapshot)
    assert list((tmp_path / "snapshots").iterdir()) == []
    store.publish_snapshot(snapshot)
    assert store.load_snapshot(snapshot.snapshot_id) == snapshot


def test_actual_open_stream_read_budget(tmp_path):
    store = snapshots.SnapshotStore(tmp_path)
    snapshot = capture()
    store.publish_snapshot(snapshot)
    real_fdopen = snapshots.os.fdopen
    bounded_reads = []

    def substituted(fd, mode):
        real_fdopen(fd, mode).close()
        stream = mock.MagicMock(wraps=io.BytesIO(b" " * (snapshots.MAX_FILE_BYTES + 2)))
        stream.__enter__.return_value = stream
        bounded_reads.append(stream)
        return stream

    with mock.patch.object(snapshots.os, "fdopen", side_effect=substituted):
        with pytest.raises(snapshots.SnapshotCorruptError):
            store.load_snapshot(snapshot.snapshot_id)
    bounded_reads[0].read.assert_called_once_with(snapshots.MAX_FILE_BYTES + 1)


def test_file_and_scope_bytes_limits(tmp_path):
    store = snapshots.SnapshotStore(tmp_path)
    snapshot = capture()
    store.publish_snapshot(snapshot)
    path = store._snapshot_path(snapshot.snapshot_id)
    payload = snapshot.payload_json
    path.write_bytes(payload + b" " * (snapshots.MAX_FILE_BYTES - len(payload)))
    assert store.load_snapshot(snapshot.snapshot_id).snapshot_id == snapshot.snapshot_id
    with path.open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(snapshots.SnapshotCorruptError):
        store.load_snapshot(snapshot.snapshot_id)
    scope = snapshot.scope_json
    kwargs = dict(program_id=snapshot.program_id, platform=snapshot.platform,
                  expected_scope_fingerprint=snapshot.scope_fingerprint,
                  origin_kind=snapshot.origin_kind, origin_record_id=snapshot.origin_record_id)
    padded = scope + b" " * (snapshots.MAX_SCOPE_BYTES - len(scope))
    assert snapshots.ProgramScopeSnapshot.capture(scope_json=padded, **kwargs) == snapshot
    with pytest.raises(snapshots.SnapshotValidationError, match="bounded immutable"):
        snapshots.ProgramScopeSnapshot.capture(scope_json=padded + b" ", **kwargs)


def test_platform_program_and_independent_operation_identity(tmp_path):
    one = capture()
    two = capture(platform="other")
    three = capture(program_id="another")
    assert len({one.snapshot_id, two.snapshot_id, three.snapshot_id}) == 3
    assert one.scope_fingerprint == two.scope_fingerprint
    store = snapshots.SnapshotStore(tmp_path)
    for index, snapshot in enumerate((one, two, three)):
        store.publish_snapshot(snapshot)
        pin = binding("operation-" + str(index), snapshot).to_dict()
        pin.pop("binding_version")
        pin.pop("policy_version")
        store.bind_operation(**pin)
        assert store.resolve_operation(**pin) == snapshot
    assert len(list((tmp_path / "operations").iterdir())) == 3


def test_missing_retained_snapshot_does_not_recapture(tmp_path):
    store, pin, snapshot = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    store._snapshot_path(snapshot.snapshot_id).unlink()
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    with pytest.raises(snapshots.SnapshotMissingError):
        present(tmp_path, pin)
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


def test_presentation_output_budget_enforced(tmp_path):
    _, pin, _ = setup_operation(tmp_path)
    saved(tmp_path / "evidence")
    output = present(tmp_path, pin).to_json()
    with mock.patch.object(presentation, "MAX_PRESENTATION_BYTES", len(output.encode())):
        assert present(tmp_path, pin).to_json() == output
    with mock.patch.object(presentation, "MAX_PRESENTATION_BYTES", len(output.encode()) - 1):
        with pytest.raises(snapshots.SnapshotValidationError, match="output budget"):
            present(tmp_path, pin)
