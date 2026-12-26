"""Strict persisted-format regression using synthetic local records."""

import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
from dataclasses import replace

from unittest import mock

import pytest

from agent.observed_links import ObservedLinkObservation, ObservedLinkStore
from tests.test_phase82b_observed_link_inspection import KEY, run, saved

from agent.observed_links import ObservedLinkSet
from tests.test_phase82b_observed_link_inspection import record


@pytest.mark.parametrize("level,field,value,missing", [
    ("observation", "binding_digest", None, True),
    ("observation", "provenance_version", True, False),
    ("observation", "provenance_version", 1.0, False),
    ("set", "provenance_version", True, False),
    ("set", "provenance_version", 1.0, False),
    ("set", "truncated", "false", False),
    ("set", "truncated", 0, False),
    ("set", "truncated", 1, False),
])
def test_persisted_critical_fields_are_not_repaired(level, field, value, missing):
    data = record().to_dict()
    target = data if level == "set" else data["observations"][0]
    if missing:
        del target[field]
    else:
        target[field] = value
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


SHARED = (
    "schema_version", "provenance_version", "program_id", "scope_fingerprint",
    "source_result_id", "source_result_digest", "source_url_digest",
    "controlled_request_id", "bounded_plan_id", "mission_id", "authorization_id",
)


@pytest.mark.parametrize("level", ["set", "observation"])
@pytest.mark.parametrize("field", SHARED + ("digest",))
def test_required_shared_fields(level, field):
    data = record().to_dict()
    target = data if level == "set" else data["observations"][0]
    if field == "digest":
        field = "set_binding_digest" if level == "set" else "binding_digest"
    del target[field]
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("field", ["observations", "truncated"])
def test_empty_set_still_requires_explicit_fields(field):
    data = record(urls=()).to_dict()
    del data[field]
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("level", ["set", "observation"])
@pytest.mark.parametrize("value", [None, False, True, 1.0, "1", 0, 2, [], {}])
def test_version_exact_type_and_current_only(level, value):
    data = record().to_dict()
    target = data if level == "set" else data["observations"][0]
    target["provenance_version"] = value
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("level", ["set", "observation"])
@pytest.mark.parametrize("value", [None, False, 1, "", "old-v0", "future-v2", [], {}])
def test_schema_version_refusals(level, value):
    data = record().to_dict()
    target = data if level == "set" else data["observations"][0]
    target["schema_version"] = value
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("value", [None, "false", "true", 0, 1, [], {}])
def test_truncated_never_coerced(value):
    data = record().to_dict()
    data["truncated"] = value
    with pytest.raises(ValueError, match="truncated"):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("level", ["set", "observation"])
@pytest.mark.parametrize("value", [None, "", False, 1, "a" * 63, "a" * 65, "G" * 64, "0" * 64])
def test_binding_digests(level, value):
    data = record().to_dict()
    target = data if level == "set" else data["observations"][0]
    target["set_binding_digest" if level == "set" else "binding_digest"] = value
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("value", [None, False, True, 0.0, "0", -1, [], {}])
def test_observation_index_exact_type(value):
    data = record().to_dict()
    data["observations"][0]["observation_index"] = value
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("value", [None, 0, 1, "false", [], {}])
def test_present_marker_must_be_literal_false(value):
    data = record().to_dict()
    data["observations"][0]["authorization_implied"] = value
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("value", [None, False, 0, "wrong", [], {}])
def test_present_display_identity_must_match(value):
    data = record().to_dict()
    data["observations"][0]["observation_id"] = value
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


def test_optional_derived_display_metadata():
    original = record()
    data = original.to_dict()
    for obs in data["observations"]:
        del obs["observation_id"]
        del obs["authorization_implied"]
    assert ObservedLinkSet.from_dict(data) == original


@pytest.mark.parametrize("count", [0, 1, 255, 256, 257])
def test_legitimate_roundtrip(count):
    original = record(urls=tuple(f"https://inspection.test/{i}" for i in range(count)))
    assert ObservedLinkSet.from_dict(original.to_dict()) == original
    assert original.truncated is (count > 256)


@pytest.mark.parametrize("mutation", ["duplicate", "overbound", "rebound_member", "wrong_source"])
def test_semantic_invalidity(mutation):
    data = record().to_dict()
    if mutation == "overbound":
        data["observations"] *= 129
    else:
        obs = data["observations"][0]
        if mutation == "duplicate":
            obs = dict(data["observations"][1], observation_index=0)
        elif mutation == "rebound_member":
            obs["program_id"] = "other"
        else:
            obs["source_result_id"] = "other-result"
        payload = {k: v for k, v in obs.items()
                   if k not in {"binding_digest", "observation_id", "authorization_implied"}}
        obs["binding_digest"] = hashlib.sha256(json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
        obs.pop("observation_id", None)
        data["observations"][0] = obs
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("url", [
    "javascript:example", "https://user:example@inspection.test/x",
    "https://inspection.test/\\bad", "https://inspection.test/x#fragment",
    "https://inspection.test/x?q=value",
])
def test_persisted_unsafe_url_refused(url):
    data = record().to_dict()
    data["observations"][0]["observed_url"] = url
    with pytest.raises(ValueError):
        ObservedLinkSet.from_dict(data)


@pytest.mark.parametrize("text", ["{", "null", "[]", "1", '"text"', '{"observations":{}}'])
def test_invalid_serialized_record(tmp_path, text):
    store = saved(tmp_path)
    Path(store.path_for(KEY)).write_text(text)
    with pytest.raises(ValueError):
        run(store)


def test_seeded_malformed_matrix():
    rng = random.Random(82)
    fields = list(SHARED) + ["digest"]
    invalid = [None, [], {}, False, ""]
    for _ in range(1000):
        data = record().to_dict()
        level = rng.choice(["set", "observation"])
        target = data if level == "set" else data["observations"][0]
        field = rng.choice(fields)
        if field == "digest":
            field = "set_binding_digest" if level == "set" else "binding_digest"
        target[field] = rng.choice(invalid)
        with pytest.raises(ValueError):
            ObservedLinkSet.from_dict(data)


def test_oversized_provenance_identifier_refused():
    original = record(urls=("https://inspection.test/a",))
    large = "p" * 257
    with pytest.raises(ValueError, match="MAX_PROVENANCE_ID_LENGTH"):
        replace(original, mission_id=large, set_binding_digest="")


@pytest.mark.parametrize("level", ["set", "observation"])
def test_persisted_oversized_provenance_identifier_refused(level):
    data = record().to_dict()
    target = data if level == "set" else data["observations"][0]
    target["mission_id"] = "p" * 257
    with pytest.raises(ValueError, match="MAX_PROVENANCE_ID_LENGTH"):
        ObservedLinkSet.from_dict(data)


def test_oversized_serialized_record_refused_before_parse(tmp_path):
    store = saved(tmp_path)
    path = Path(store.path_for(KEY))
    raw = path.read_text()
    path.write_text(raw[:-1] + ', "future_note": "' + " " * 5_000_000 + '"}')
    with mock.patch("agent.observed_links._load_json_object",
                    side_effect=AssertionError("parse must not run")):
        with pytest.raises(ValueError, match="MAX_SERIALIZED_RECORD_BYTES"):
            store.load(KEY)


def test_unknown_padding_field_within_bound_still_loads(tmp_path):
    store = saved(tmp_path)
    path = Path(store.path_for(KEY))
    raw = path.read_text()
    path.write_text(raw[:-1] + ', "future_note": "' + " " * 600_000 + '"}')
    assert len(store.load(KEY).observations) == 2


def test_duplicate_json_members_refused(tmp_path):
    store = saved(tmp_path)
    path = Path(store.path_for(KEY))
    raw = path.read_text()
    first = sorted(json.loads(raw))[0]
    duplicated = json.dumps({first: json.loads(raw)[first]})[:-1]
    path.write_text(duplicated + ", " + raw[1:])
    with pytest.raises(ValueError, match="duplicate JSON member"):
        store.load(KEY)


def test_at_limit_provenance_identifier_roundtrip():
    original = record(urls=("https://inspection.test/a",))
    long_id = "p" * 256
    obs = replace(original.observations[0], mission_id=long_id, binding_digest="")
    larger = replace(original, mission_id=long_id, observations=(obs,),
                     set_binding_digest="")
    data = larger.to_dict()
    assert ObservedLinkSet.from_dict(data) == larger


def test_independent_process_write_then_reload(tmp_path):
    root = Path(__file__).resolve().parents[1]
    worker = root / "tests" / "phase82_format_worker.py"
    env = dict(os.environ, P82_FORMAT_ROOT=str(tmp_path))
    for mode in ("write", "read"):
        env["P82_FORMAT_MODE"] = mode
        result = subprocess.run([sys.executable, str(worker)], cwd=root,
                                env=env, capture_output=True, text=True, timeout=90)
        assert result.returncode == 0, result.stdout + result.stderr
        assert "RECOVERY_NETWORK_ATTEMPTS: 0 []" in result.stdout
        assert "1 passed" in result.stdout
