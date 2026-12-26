"""Guarded offline tests for operation-pinned Program/Scope snapshots.

Must be run via python -B _phase82b_recovery_offline.py pytest so network
attempts are refused by audit hook and basetemp is outside the workspace.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import threading
from dataclasses import FrozenInstanceError

import pytest

from agent.offline_snapshots import (
    MAX_DEPTH,
    MAX_ENTRIES,
    MAX_FILE_BYTES,
    MAX_STRING_BYTES,
    POLICY_VERSION,
    OperationBinding,
    ProgramScopeSnapshot,
    SnapshotConflictError,
    SnapshotCorruptError,
    SnapshotError,
    SnapshotMissingError,
    SnapshotStore,
    SnapshotValidationError,
)
from models.scope import Scope


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


#: The scope's provenance keys, excluded from the DIGEST (they move on a
#: re-read without the scope changing) while remaining part of the CAPTURED
#: bytes.  This mirrors agent/offline_snapshots._NON_IDENTITY_SCOPE_KEYS.
_NON_IDENTITY = ("last_validated", "notes")


def digest(value) -> str:
    identity = {k: v for k, v in value.items() if k not in _NON_IDENTITY}
    return hashlib.sha256(canonical(identity)).hexdigest()


def base_scope_dict() -> dict:
    return {
        "program_id": "acme",
        "in_scope": [{"value": "example.com", "asset_type": "domain",
                      "description": "primary", "authoritative_value": ""}],
        "out_of_scope": [{"value": "support.example.com", "asset_type": "subdomain",
                          "description": "", "authoritative_value": ""}],
        "allowed_types": ["domain", "subdomain"],
        "restrictions": ["no_ddos"],
        "testing_limitations": ["no active scanning", "no social engineering"],
        "notes": "research copy",
        "source": "designated record",
        "last_validated": "2026-09-17T00:00:00+00:00",
        "semantics_version": 2,
    }


def capture(scope_dict=None, program_id="acme", platform="hackerone") -> ProgramScopeSnapshot:
    data = base_scope_dict() if scope_dict is None else scope_dict
    if program_id:
        data = data | {"program_id": program_id}
    return ProgramScopeSnapshot.capture(
        program_id=program_id, platform=platform, scope_json=canonical(data),
        expected_scope_fingerprint=digest(data), origin_kind="ingest_record",
        origin_record_id="rec-0001")


def binding(operation_id="op-1", snapshot=None) -> OperationBinding:
    return OperationBinding.designate(
        operation_id=operation_id, expected_program_id=snapshot.program_id,
        expected_platform=snapshot.platform, expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint)


def expect(error, action):
    with pytest.raises(error):
        action()


def test_capture_matches_existing_canonical_fingerprint():
    data = base_scope_dict()
    snapshot = capture()
    assert snapshot.scope_fingerprint == digest(data)
    # The identity form, over the same canonical serialization the
    # production digest uses: the captured bytes include ``last_validated``
    # and ``notes``, but the DIGEST excludes them so a re-read cannot move
    # the pin.
    assert snapshot.scope_fingerprint == digest(Scope.from_dict(data).to_dict())
    envelope = snapshot.to_dict()
    assert envelope["policy_version"] == POLICY_VERSION
    assert envelope["origin"] == {"kind": "ingest_record", "record_id": "rec-0001"}
    envelope.pop("snapshot_id")
    assert snapshot.snapshot_id == digest(envelope)
    assert snapshot.program_id == "acme"
    assert snapshot.platform == "hackerone"
    assert snapshot.origin_kind == "ingest_record"
    assert snapshot.origin_record_id == "rec-0001"
    assert snapshot.scope_json == canonical(data)


def test_capture_preserves_scope_payload_without_normalization():
    data = base_scope_dict() | {"in_scope": [dict(base_scope_dict()["in_scope"][0],
                                                  description="  padding  ")]}
    snapshot = capture(data)
    assert snapshot.to_dict()["scope"]["in_scope"][0]["description"] == "  padding  "
    assert snapshot.to_scope().in_scope[0].description == "  padding  "


def test_to_dict_and_to_scope_detached():
    snapshot = capture()
    mutable = snapshot.to_dict()
    mutable["scope"]["in_scope"].clear()
    mutable["scope"]["notes"] = "tampered"
    assert snapshot.to_dict()["scope"]["notes"] == "research copy"
    assert snapshot.to_dict()["scope"]["in_scope"]
    model = snapshot.to_scope()
    model.notes = "tampered"
    model.in_scope.clear()
    assert snapshot.to_scope().notes == "research copy"
    assert snapshot.to_scope().in_scope


def test_capture_refuses_fingerprint_and_identity_mismatch():
    expect(SnapshotValidationError, lambda: ProgramScopeSnapshot.capture(
        program_id="acme", platform="other", scope_json=canonical(base_scope_dict()),
        expected_scope_fingerprint="0" * 64, origin_kind="k", origin_record_id="r"))
    expect(SnapshotValidationError, lambda: ProgramScopeSnapshot.capture(
        program_id="other", platform="other", scope_json=canonical(base_scope_dict()),
        expected_scope_fingerprint=digest(base_scope_dict()),
        origin_kind="k", origin_record_id="r"))


def test_capture_requires_semantics_v2_and_exact_schema():
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"semantics_version": 1}))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"unexpected": "value"}))
    expect(SnapshotValidationError, lambda: capture(
        {k: v for k, v in base_scope_dict().items() if k != "source"}))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"allowed_types": ["not_a_type"]}))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"notes": None}))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"last_validated": "2026-09-17T00:00:00+00:00\n"}))


def test_capture_refuses_wrong_types_and_platform():
    expect(SnapshotValidationError, lambda: capture(platform="galaxy"))
    expect(SnapshotValidationError, lambda: ProgramScopeSnapshot.capture(
        program_id="acme", platform="other", scope_json=canonical(base_scope_dict()),
        expected_scope_fingerprint=digest(base_scope_dict()),
        origin_kind="k", origin_record_id=7))


def test_capture_refuses_credential_bearing_scope():
    for replacement in (
            {"notes": "Authorization: Bearer abc123"},
            {"notes": "Cookie: session=abc"},
            {"notes": "-----BEGIN PRIVATE KEY-----"},
            {"notes": "api%20key%3A%20supersecret123"},
            {"source": "https://x.example/?token=abc"}):
        expect(SnapshotValidationError, lambda r=replacement: capture(
            base_scope_dict() | r))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"in_scope": [dict(base_scope_dict()["in_scope"][0],
                                               description="https://user:pass@example.com/")]},
    ))


def test_capture_accepts_markdown_links_in_scope_descriptions():
    # A scope that cites a URL inside Markdown link syntax must not be refused as
    # a malformed URL: the URL extractor used to cross the "](" separator, which
    # handed urlsplit a netloc containing "]" and was rejected as an invalid
    # IPv6 literal.  Both sides of the link must still be inspected, so the
    # credential checks below continue to fire.
    markdown = '[https://cloud.example.com](https://cloud.example.com "title") is internal'
    snapshot = capture(base_scope_dict() | {"out_of_scope": [
        dict(base_scope_dict()["out_of_scope"][0], description=markdown)]})
    assert snapshot.scope_fingerprint == digest(base_scope_dict() | {
        "out_of_scope": [dict(base_scope_dict()["out_of_scope"][0], description=markdown)]})

    # IPv6 literals and balanced parentheses in a path are unrelated to Markdown
    # and must keep validating exactly as before.
    capture(base_scope_dict() | {"notes": "see https://[::1]:8080/internal"})
    capture(base_scope_dict() | {"notes": "see https://en.wikipedia.org/wiki/Foo_(bar)"})

    # Credential detection is not weakened by the Markdown fix.
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"notes": "[x](https://user:pass@evil.example.com/leak)"}))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"notes": "[x](https://evil.example.com/?token=[REDACTED]"}))


def test_capture_still_refuses_genuinely_malformed_urls():
    # The malformed-string rejection path itself is preserved: a URL that
    # urlsplit genuinely cannot parse is still refused.
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"notes": "see https://[::unclosed/x here"}))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"source": "https://[::also-unclosed"}))


def test_bounds_entries_strings_and_depth():
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"testing_limitations": ["x"] * (MAX_ENTRIES + 1)}))
    expect(SnapshotValidationError, lambda: capture(
        base_scope_dict() | {"notes": "x" * (MAX_STRING_BYTES + 1)}))
    payload = b'{"a":' * (MAX_DEPTH + 2) + b"1" + b"}" * (MAX_DEPTH + 2)
    expect(SnapshotValidationError, lambda: ProgramScopeSnapshot(payload))


def test_direct_constructor_revalidates():
    snapshot = capture()
    assert ProgramScopeSnapshot(snapshot.payload_json + b" ").to_dict() \
        == snapshot.to_dict()
    envelope = snapshot.to_dict()
    envelope["scope"]["program_id"] = "someone-else"
    expect(SnapshotValidationError, lambda: ProgramScopeSnapshot(canonical(envelope)))
    expect(SnapshotValidationError, lambda: ProgramScopeSnapshot(b"not json"))


def test_store_publish_load_roundtrip(tmp_path):
    store = SnapshotStore(tmp_path / "store")
    snapshot = capture()
    assert not (tmp_path / "store").exists()  # constructor and read never mkdir
    expect(SnapshotMissingError, lambda: store.load_snapshot(snapshot.snapshot_id))
    assert not (tmp_path / "store").exists()
    assert store.publish_snapshot(snapshot).snapshot_id == snapshot.snapshot_id
    assert (tmp_path / "store" / "snapshots").is_dir()  # explicit write only
    loaded = store.load_snapshot(snapshot.snapshot_id)
    assert loaded.payload_json == snapshot.payload_json


def test_publish_idempotent_conflict_and_corrupt_destination(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    first = capture()
    second = capture(base_scope_dict() | {"notes": "different designation"})
    store.publish_snapshot(first)
    store.publish_snapshot(first)  # identical content is idempotent
    store.publish_snapshot(second)  # distinct snapshot id, distinct destination
    # Planted rival record at first's destination is a conflict, never a replace.
    destination = store._snapshot_path(first.snapshot_id)
    (tmp_path / "rival").mkdir()
    rival_store = SnapshotStore(tmp_path / "rival")
    rival_store.publish_snapshot(second)
    shutil.copyfile(rival_store._snapshot_path(second.snapshot_id), destination)
    expect(SnapshotConflictError, lambda: store.publish_snapshot(first))
    # Corrupt existing destination is corrupt, not overwritten.
    destination.write_bytes(b"corrupt")
    expect(SnapshotCorruptError, lambda: store.publish_snapshot(first))


def test_load_missing_corrupt_and_key_mismatch(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    expect(SnapshotMissingError, lambda: store.load_snapshot("a" * 64))
    snapshot = capture()
    store.publish_snapshot(snapshot)
    path = store._snapshot_path(snapshot.snapshot_id)
    path.write_bytes(b"{")
    expect(SnapshotCorruptError, lambda: store.load_snapshot(snapshot.snapshot_id))
    path.write_bytes(canonical(snapshot.to_dict()).replace(b'"acme"', b'"acme2"', 1))
    expect(SnapshotCorruptError, lambda: store.load_snapshot(snapshot.snapshot_id))
    expect(SnapshotValidationError, lambda: store.load_snapshot("short"))
    store2 = SnapshotStore(tmp_path / "s2")
    other = capture(base_scope_dict() | {"notes": "other"})
    store2.publish_snapshot(other)
    # Planted wrong content at the "b"*64 destination is corrupt, not missing.
    store2._snapshot_path("b" * 64).write_bytes(snapshot.payload_json)
    expect(SnapshotCorruptError, lambda: store2.load_snapshot("b" * 64))


def test_bind_requires_existing_matching_snapshot(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    snapshot = capture()
    expect(SnapshotMissingError, lambda: store.bind_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint))
    store.publish_snapshot(snapshot)
    expect(SnapshotConflictError, lambda: store.bind_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id, expected_scope_fingerprint="0" * 64))
    expect(SnapshotConflictError, lambda: store.bind_operation(
        "op-1", expected_program_id="other", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint))
    assert binding(snapshot=snapshot).operation_id == "op-1"
    assert store.bind_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint).to_dict() \
        == binding(snapshot=snapshot).to_dict()


def test_resolve_returns_designated_snapshot_only(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    snapshot = capture()
    store.publish_snapshot(snapshot)
    store.bind_operation("op-1", expected_program_id="acme",
                         expected_platform="hackerone",
                         expected_snapshot_id=snapshot.snapshot_id,
                         expected_scope_fingerprint=snapshot.scope_fingerprint)
    assert store.resolve_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint).payload_json \
        == snapshot.payload_json
    expect(SnapshotMissingError, lambda: store.resolve_operation(
        "op-absent", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint))
    expect(SnapshotConflictError, lambda: store.resolve_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint="f" * 64))
    expect(SnapshotConflictError, lambda: store.resolve_operation(
        "op-1", expected_program_id="acme", expected_platform="other",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint))


def test_operation_binding_cannot_be_switched(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    first = capture()
    second = capture(base_scope_dict() | {"notes": "rival designation"})
    store.publish_snapshot(first)
    store.publish_snapshot(second)
    store.bind_operation("op-1", expected_program_id="acme",
                         expected_platform="hackerone",
                         expected_snapshot_id=first.snapshot_id,
                         expected_scope_fingerprint=first.scope_fingerprint)
    expect(SnapshotConflictError, lambda: store.bind_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=second.snapshot_id,
        expected_scope_fingerprint=second.scope_fingerprint))
    resolved = store.resolve_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=first.snapshot_id,
        expected_scope_fingerprint=first.scope_fingerprint)
    assert resolved.snapshot_id == first.snapshot_id
    assert second.snapshot_id != first.snapshot_id


def test_concurrent_competing_bindings_never_switch(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    first = capture()
    second = capture(base_scope_dict() | {"notes": "competing"})
    store.publish_snapshot(first)
    store.publish_snapshot(second)
    winner: list = []

    def compete(snapshot):
        for _ in range(50):
            try:
                result = store.bind_operation(
                    "shared-op", expected_program_id="acme",
                    expected_platform="hackerone",
                    expected_snapshot_id=snapshot.snapshot_id,
                    expected_scope_fingerprint=snapshot.scope_fingerprint)
                winner.append(result)
                return
            except SnapshotConflictError:
                continue

    threads = [threading.Thread(target=compete, args=(first,)),
               threading.Thread(target=compete, args=(second,))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(winner) == 1  # exactly one designation retained, never switched
    pinned = winner[0]
    expect(SnapshotConflictError, lambda: store.resolve_operation(
        "shared-op", expected_program_id=pinned.expected_program_id,
        expected_platform=pinned.expected_platform,
        expected_snapshot_id=second.snapshot_id
        if pinned.expected_snapshot_id == first.snapshot_id else first.snapshot_id,
        expected_scope_fingerprint=second.scope_fingerprint
        if pinned.expected_snapshot_id == first.snapshot_id else first.scope_fingerprint))
    assert store.resolve_operation(
        "shared-op", expected_program_id=pinned.expected_program_id,
        expected_platform=pinned.expected_platform,
        expected_snapshot_id=pinned.expected_snapshot_id,
        expected_scope_fingerprint=pinned.expected_scope_fingerprint).snapshot_id \
        == pinned.expected_snapshot_id


def test_snapshot_payload_frozen(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    snapshot = capture()
    original = bytes(snapshot.payload_json)
    store.publish_snapshot(snapshot)
    with pytest.raises(FrozenInstanceError):
        snapshot.payload_json += b" "
    assert snapshot.payload_json == original
    assert store.load_snapshot(snapshot.snapshot_id).payload_json == original
    operation = binding(snapshot=snapshot)
    with pytest.raises(FrozenInstanceError):
        operation.payload_json += b" "


def test_json_member_reorder_and_reload_deterministic(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    data = base_scope_dict()
    reordered = dict(reversed(list(data.items())))
    one = capture(data)
    two = capture(reordered)
    assert one.snapshot_id == two.snapshot_id  # member order is not identity
    assert one.payload_json == two.payload_json
    store.publish_snapshot(one)
    store.publish_snapshot(two)  # same canonical identity: idempotent, no conflict
    reordered_array = base_scope_dict() | {"testing_limitations": list(reversed(
        data["testing_limitations"]))}
    three = capture(reordered_array)
    assert three.snapshot_id != one.snapshot_id  # array order IS identity-bearing
    store.publish_snapshot(three)
    assert store.load_snapshot(three.snapshot_id).payload_json == three.payload_json


def test_reload_after_reopen_matches(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    snapshot = capture()
    store.publish_snapshot(snapshot)
    store.bind_operation("op-1", expected_program_id="acme",
                         expected_platform="hackerone",
                         expected_snapshot_id=snapshot.snapshot_id,
                         expected_scope_fingerprint=snapshot.scope_fingerprint)
    reopened = SnapshotStore(tmp_path / "s")
    loaded = reopened.load_snapshot(snapshot.snapshot_id)
    assert loaded.payload_json == snapshot.payload_json
    assert reopened.resolve_operation(
        "op-1", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint).payload_json \
        == snapshot.payload_json
    assert loaded.to_dict()["policy_version"] == POLICY_VERSION


def test_no_overwrite_or_gc_apis_and_hashed_path_keys(tmp_path):
    store = SnapshotStore(tmp_path / "s")
    for name in dir(store):
        if name.startswith("_") or name == "base_dir":
            continue
        assert name in ("publish_snapshot", "load_snapshot", "bind_operation",
                        "resolve_operation")
    snapshot = capture()
    store.publish_snapshot(snapshot)
    key = store._snapshot_path(snapshot.snapshot_id)
    assert ".." not in str(key) and str(key).startswith(str(tmp_path / "s"))
    # Invalid identifiers are refused before any filesystem access.
    expect(SnapshotValidationError, lambda: store.load_snapshot("../escape"))
    # Operation IDs are hash-keyed, so a slash-bearing id is safe and succeeds.
    pinned = store.bind_operation(
        "bad/op", expected_program_id="acme", expected_platform="hackerone",
        expected_snapshot_id=snapshot.snapshot_id,
        expected_scope_fingerprint=snapshot.scope_fingerprint)
    assert pinned.operation_id == "bad/op"
    operation_key = store._binding_path("bad/op")
    assert ".." not in str(operation_key)
    assert operation_key.parent == tmp_path / "s" / "operations"
    assert not hasattr(store, "delete") and not hasattr(store, "gc")


def test_oversize_scope_bytes_refused_before_identity():
    big = base_scope_dict() | {"notes": "x" * (MAX_FILE_BYTES + 1)}
    expect(SnapshotValidationError, lambda: ProgramScopeSnapshot.capture(
        program_id="acme", platform="other", scope_json=canonical(big),
        expected_scope_fingerprint=digest(big), origin_kind="k", origin_record_id="r"))


def test_malformed_json_and_numbers_refused():
    data = base_scope_dict()
    valid = canonical(data)

    def capture_bytes(payload):
        return ProgramScopeSnapshot.capture(
            program_id="acme", platform="hackerone", scope_json=payload,
            expected_scope_fingerprint=digest(data), origin_kind="k",
            origin_record_id="r")

    assert capture_bytes(valid).scope_fingerprint == digest(data)
    cases = [
        (json.dumps(data).encode("utf-16-le"), "invalid UTF-8 JSON"),
        (valid[:-1] + b',"notes":"dup"}', "duplicate JSON object member"),
        (valid + b"\xff\xfe", "invalid UTF-8 JSON"),
        (canonical(data | {"notes": "\ud800"}), "invalid Unicode string"),
    ]
    for token, message in (
        (b"2.0", "non-integer JSON number refused"),
        (b"true", "unsupported or incorrectly typed version"),
        (b"NaN", "non-integer JSON number refused"),
        (b"Infinity", "non-integer JSON number refused"),
        (b"1234567890", "JSON integer exceeds limit"),
    ):
        payload = valid.replace(b'"semantics_version":2',
                                b'"semantics_version":' + token)
        assert payload != valid
        cases.append((payload, message))
    for payload, message in cases:
        with pytest.raises(SnapshotValidationError, match=message):
            capture_bytes(payload)


def test_binding_policy_version_and_error_hierarchy():
    snapshot = capture()
    assert binding(snapshot=snapshot).to_dict()["policy_version"] == POLICY_VERSION
    tampered = canonical(binding(snapshot=snapshot).to_dict() |
                         {"policy_version": "other"})
    expect(SnapshotValidationError, lambda: OperationBinding(tampered))
    for error in (SnapshotValidationError, SnapshotConflictError,
                  SnapshotCorruptError, SnapshotMissingError):
        assert issubclass(error, SnapshotError)


def test_no_recapture_no_fallback_no_gc_names():
    for name in dir(SnapshotStore) + dir(ProgramScopeSnapshot) + dir(OperationBinding):
        if name.startswith("_"):
            continue
        for marker in ("recapture", "fetch", "refresh", "fallback", "delete",
                       "gc", "cleanup", "overwrite", "replace", "precedence"):
            assert marker not in name.lower()
