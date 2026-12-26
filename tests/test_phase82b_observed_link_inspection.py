"""Synthetic on-disk inspection tests; no live runner or credentials."""

import ast
from dataclasses import FrozenInstanceError, fields
import hashlib
import inspect
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from agent.observed_link_consumer import ObservedLinkConsumerError
from agent.observed_link_inspection import (
    InspectedObservedLink, ObservedLinkInspection, inspect_observed_links)
from agent.observed_links import ObservedLinkStore, build_observed_link_set
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator

SOURCE = "https://inspection.test/source"
KEY = hashlib.sha256(b"inspection-result").hexdigest()
OTHER_KEY = hashlib.sha256(b"other-result").hexdigest()


def validator(program="a", extra=False, semantics=2):
    result = ScopeValidator()
    hosts = ["inspection.test"] + (["extra.test"] if extra else [])
    result.load_scope(Scope(
        program_id=program, in_scope=[ScopeAsset(value=h) for h in hosts],
        semantics_version=semantics))
    return result


def record(*, program="a", extra=False, urls=None, xhr=(), source=SOURCE):
    if urls is None:
        urls = ("https://inspection.test/before", "https://inspection.test/after")
    structured = SimpleNamespace(
        program_id=program, source_result_id="inspection-result",
        source_url_digest=hashlib.sha256(source.encode()).hexdigest(),
        controlled_request_id="synthetic-request", bounded_plan_id="synthetic-plan",
        mission_id="synthetic-mission", authorization_id="synthetic-provenance-only",
        links=tuple(SimpleNamespace(url=u) for u in urls),
        xhr_references=tuple(SimpleNamespace(url=u) for u in xhr))
    fingerprint = validator(program, extra).match(
        program, "inspection.test").scope_snapshot_fingerprint
    return build_observed_link_set(
        structured, source_result_digest=KEY, scope_fingerprint=fingerprint)


def saved(tmp_path, **kwargs):
    store = ObservedLinkStore(str(tmp_path))
    store.save(record(**kwargs))
    return store


def run(store, **kwargs):
    args = dict(source_url=SOURCE, program_id="a", scope_validator=validator())
    args.update(kwargs)
    return inspect_observed_links(store, KEY, **args)


def test_restart_and_read_only(tmp_path):
    store = saved(tmp_path)
    path = Path(store.path_for(KEY))
    before = path.read_bytes()
    del store
    result = run(ObservedLinkStore(str(tmp_path)))
    assert isinstance(result, ObservedLinkInspection)
    assert [item.observation_index for item in result.links] == [0, 1]
    assert all(not item.rejection_reason for item in result.links)
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]
    assert run(ObservedLinkStore(str(tmp_path))) == result


@pytest.mark.parametrize("program", ["a", "b"])
def test_both_program_directions(tmp_path, program):
    store = saved(tmp_path, program=program)
    assert run(store, program_id=program, scope_validator=validator(program)).links
    other = "b" if program == "a" else "a"
    with pytest.raises(ObservedLinkConsumerError, match="cross-program replay"):
        run(store, program_id=other, scope_validator=validator(other))


@pytest.mark.parametrize("extra", [False, True])
def test_both_scope_directions(tmp_path, extra):
    store = saved(tmp_path, extra=extra)
    assert run(store, scope_validator=validator(extra=extra)).links
    with pytest.raises(ObservedLinkConsumerError, match="cross-scope replay"):
        run(store, scope_validator=validator(extra=not extra))


@pytest.mark.parametrize("expected", ["", KEY, OTHER_KEY, "bad"])
def test_optional_independent_result_binding(tmp_path, expected):
    store = saved(tmp_path)
    if expected in ("", KEY):
        result = run(store, expected_source_result_digest=expected)
        assert result.expected_source_result_checked is bool(expected)
    else:
        with pytest.raises(ObservedLinkConsumerError):
            run(store, expected_source_result_digest=expected)


@pytest.mark.parametrize("context", [
    {"source_url": SOURCE + "/wrong"}, {"source_url": ""},
    {"source_url": "javascript:alert(1)"}, {"program_id": ""},
    {"scope_validator": None}, {"scope_validator": SimpleNamespace(match=lambda *a: None)},
])
def test_invalid_context(tmp_path, context):
    with pytest.raises(ObservedLinkConsumerError):
        run(saved(tmp_path), **context)


def test_legacy_scope_refused(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="legacy"):
        run(saved(tmp_path), scope_validator=validator(semantics=1))


def test_missing_scope_refused(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="outside"):
        run(saved(tmp_path), scope_validator=ScopeValidator())


def test_missing_record_and_invalid_store(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="not found"):
        run(ObservedLinkStore(str(tmp_path)))
    with pytest.raises(ObservedLinkConsumerError, match="ObservedLinkStore"):
        run(None)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("mutation", [
    "url", "digest", "program", "index", "binding", "forbidden", "schema", "invalid_url",
])
def test_corrupt_record_refused_without_partial_result(tmp_path, mutation):
    store = saved(tmp_path)
    path = Path(store.path_for(KEY))
    data = json.loads(path.read_text())
    if mutation == "url":
        data["observations"][0]["observed_url"] += "/changed"
    elif mutation == "digest":
        data["source_result_digest"] = OTHER_KEY
    elif mutation == "program":
        data["program_id"] = "b"
    elif mutation == "index":
        data["observations"][0]["observation_index"] = 10
    elif mutation == "binding":
        data["set_binding_digest"] = "0" * 64
    elif mutation == "forbidden":
        data["raw_body"] = "synthetic-secret"
    elif mutation == "schema":
        data["schema_version"] = "unsupported"
    else:
        data["observations"][0]["observed_url"] = "https://inspection.test/\\bad"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        run(store)


@pytest.mark.parametrize("key", ["", "../record", "a" * 63, "G" * 64, None])
def test_store_refuses_invalid_key_before_file_access(tmp_path, key):
    store = ObservedLinkStore(str(tmp_path))
    with mock.patch("builtins.open", side_effect=AssertionError("unexpected file access")):
        with pytest.raises(ValueError, match="sha256"):
            inspect_observed_links(store, key, source_url=SOURCE,
                                   program_id="a", scope_validator=validator())


def test_consistently_rebound_record_under_wrong_filename(tmp_path):
    from dataclasses import replace
    original = record()
    observations = tuple(replace(obs, source_result_digest=OTHER_KEY, binding_digest="")
                         for obs in original.observations)
    rebound = replace(original, source_result_digest=OTHER_KEY,
                      observations=observations, set_binding_digest="")
    store = ObservedLinkStore(str(tmp_path))
    store.save(rebound)
    Path(store.path_for(KEY)).write_bytes(Path(store.path_for(OTHER_KEY)).read_bytes())
    with pytest.raises(ValueError, match="stored source_result_digest mismatch"):
        run(store)


def test_malformed_json_and_storage_failure(tmp_path):
    store = saved(tmp_path)
    Path(store.path_for(KEY)).write_text("{")
    with pytest.raises(ValueError):
        run(store)
    with mock.patch.object(store, "load", side_effect=PermissionError("denied")):
        with pytest.raises(PermissionError):
            run(store)


@pytest.mark.parametrize("channel", ["urls", "xhr"])
@pytest.mark.parametrize("unsafe", [
    "https://inspection.test/\\bad", "https://user:pass@inspection.test/x",
    "https://inspection.test/x#fragment", "https://inspection.test/x?q=secret",
    "javascript:alert(1)",
])
def test_invalid_member_preserves_neighbors(tmp_path, channel, unsafe):
    urls = ("https://inspection.test/before", unsafe,
            "https://inspection.test/after", "https://inspection.test/before")
    kwargs = {"urls": ()} if channel == "xhr" else {}
    kwargs[channel] = urls
    result = run(saved(tmp_path, **kwargs))
    assert [item.observed_url for item in result.links] == [urls[0], urls[2]]
    assert [item.observation_index for item in result.links] == [0, 1]
    assert not result.truncated


def test_origin_classification_preserves_literal_urls(tmp_path):
    urls = ("https://inspection.test/a", "http://inspection.test/a",
            "https://external.test/a", "https://inspection.test:444/a",
            "https://inspection.test:443/a")
    result = run(saved(tmp_path, urls=urls))
    assert tuple(item.observed_url for item in result.links) == urls
    assert tuple(item.rejection_reason for item in result.links) == (
        "", "protocol_downgrade", "external_url", "port_mismatch", "")


@pytest.mark.parametrize("count", [0, 255, 256, 257, 400])
def test_bound_dedup_and_truncation(tmp_path, count):
    urls = tuple(f"https://inspection.test/{i}" for i in range(count))
    result = run(saved(tmp_path, urls=urls + urls, xhr=urls))
    assert len(result.links) == min(count, 256)
    assert tuple(x.observation_index for x in result.links) == tuple(range(min(count, 256)))
    assert result.truncated is (count > 256)


def test_markers_and_minimal_schema(tmp_path):
    result = run(saved(tmp_path))
    assert result.approval_required is True
    assert result.test_authorized is False
    assert result.authorization_implied is False
    with pytest.raises(FrozenInstanceError):
        result.test_authorized = True
    with pytest.raises(TypeError):
        ObservedLinkInspection(test_authorized=True)
    assert {f.name for f in fields(InspectedObservedLink)} == {
        "observation_index", "observed_url", "link_kind", "rejection_reason"}
    payload = result.to_dict()
    assert set(payload) == {
        "inspection_only", "source_result_digest", "source_url_digest",
        "scope_fingerprint", "expected_source_result_checked", "links", "truncated",
        "approval_required", "test_authorized", "authorization_implied"}
    serialized = json.dumps(payload)
    for forbidden in ("synthetic-provenance", "synthetic-mission", "raw_body",
                      "payload", "TestIntent", "SecurityTestCase", "authorization_id"):
        assert forbidden not in serialized


def test_no_discovery_construction_or_storage_write(tmp_path):
    store = saved(tmp_path)
    with mock.patch("agent.observed_link_consumer.DiscoveryObservation", side_effect=AssertionError), \
         mock.patch("agent.observed_link_consumer.consume_observed_links", side_effect=AssertionError), \
         mock.patch("agent.dynamic_discovery.separate_candidates", side_effect=AssertionError), \
         mock.patch.object(store, "save", side_effect=AssertionError):
        assert run(store).links


def test_inspection_call_graph_stops_at_data():
    import agent.observed_link_inspection as module
    tree = ast.parse(inspect.getsource(module))
    calls = {node.func.id if isinstance(node.func, ast.Name) else node.func.attr
             for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, (ast.Name, ast.Attribute))}
    assert not calls.intersection({"DiscoveryObservation", "consume_observed_links",
                                  "separate_candidates", "TestIntent", "SecurityTestCase"})
    imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert imports <= {"__future__", "dataclasses", "typing", "agent.dynamic_discovery",
                       "agent.observed_link_consumer", "agent.observed_links", "scope_validator"}
