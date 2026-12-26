"""Synthetic, offline contract tests; no research output feeds discovery."""

import dataclasses
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest import mock

import pytest

from agent.observed_link_consumer import ObservedLinkConsumerError
from agent.observed_link_research import (
    OfflineObservedLinkResearch, ObservedLinkResearchContext,
    ObservedLinkResearchItem, ObservedLinkResearchResult,
)
from agent.observed_links import (
    MAX_SERIALIZED_RECORD_BYTES, ObservedLinkObservation,
    ObservedLinkSet, ObservedLinkStore,
)
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator

PROGRAM = "research-a"
SOURCE = "https://alpha.test/source"
RESULT_ID = "synthetic-result"
KEY = hashlib.sha256(RESULT_ID.encode()).hexdigest()


def validator(program=PROGRAM, hosts=("alpha.test",), semantics=2):
    result = ScopeValidator()
    result.load_scope(Scope(program_id=program,
                            in_scope=[ScopeAsset(value=h) for h in hosts],
                            semantics_version=semantics))
    return result


def context(**changes):
    values = dict(program_id=PROGRAM, expected_source_result_id=RESULT_ID,
                  expected_source_result_digest=KEY, source_url=SOURCE)
    values.update(changes)
    return ObservedLinkResearchContext(**values)


def record(urls=("https://alpha.test/items?page", "http://alpha.test/old",
                 "https://other.test/x", "https://alpha.test:8443/x"), **changes):
    shared = dict(program_id=PROGRAM,
                  scope_fingerprint=validator().match(PROGRAM, "alpha.test").scope_snapshot_fingerprint,
                  source_result_id=RESULT_ID, source_result_digest=KEY,
                  source_url_digest=hashlib.sha256(SOURCE.encode()).hexdigest(),
                  controlled_request_id="synthetic-request", bounded_plan_id="historical-plan",
                  mission_id="historical-mission", authorization_id="historical-authorization")
    shared.update(changes)
    return ObservedLinkSet(**shared, observations=tuple(
        ObservedLinkObservation(**shared, observed_url=url, link_kind="html_href",
                                observation_index=i) for i, url in enumerate(urls)))


def saved(root, value=None):
    store = ObservedLinkStore(str(root))
    store.save(record() if value is None else value)
    return store


def run(store, active=None, scope=None, key=KEY):
    return OfflineObservedLinkResearch(store).classify(
        key, context=context() if active is None else active,
        scope_validator=validator() if scope is None else scope)


def test_valid_classification_full_provenance_and_immutable_replay(tmp_path):
    original = record()
    store = saved(tmp_path, original)
    before = Path(store.path_for(KEY)).read_bytes()
    result = run(store)
    assert result == run(ObservedLinkStore(str(tmp_path))) == run(store)
    assert result.source_evidence == original
    assert [i.classification for i in result.items] == ["structurally_eligible"] + ["rejected"] * 3
    assert [i.rejection_reason for i in result.items] == ["", "protocol_downgrade", "external_url", "port_mismatch"]
    for item in result.items:
        obs = result.source_evidence.observations[item.observation_index]
        assert obs == original.observations[item.observation_index]
        assert item.observation_binding_digest == obs.binding_digest
    assert result.to_dict()["source_evidence"] == original.to_dict()
    assert Path(store.path_for(KEY)).read_bytes() == before
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.source_evidence.program_id = "changed"
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.items[0].classification = "approved"


@pytest.mark.parametrize("level,field,value", [
    ("set", "set_binding_digest", "0" * 64),
    ("set", "set_binding_digest", None),
    ("obs", "binding_digest", "0" * 64),
    ("obs", "binding_digest", None),
    ("obs", "mission_id", "foreign"),
    ("obs", "observation_index", 2),
    ("obs", "observed_url", "https://alpha.test/x?password=secret"),
    ("obs", "observed_url", "https://user:password@alpha.test/"),
    ("obs", "observed_url", "https://alpha.test/x#fragment"),
    ("obs", "observed_url", "https://alpha.test/" + "x" * 2000),
    ("set", "program_id", "p" * 257),
    ("set", "body", "RAW-BODY"),
    ("obs", "headers", {"Authorization": "secret"}),
])
def test_corrupt_persisted_record_refused(tmp_path, level, field, value):
    store = saved(tmp_path)
    payload = record().to_dict()
    target = payload if level == "set" else payload["observations"][0]
    target[field] = value
    Path(store.path_for(KEY)).write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError):
        run(store)


@pytest.mark.parametrize("text", ["{", "[]", "null", '{"observations":[],"observations":[]}'])
def test_malformed_json_refused(tmp_path, text):
    store = saved(tmp_path)
    Path(store.path_for(KEY)).write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        run(store)


@pytest.mark.parametrize("case", ["program", "scope", "source", "result", "lookup", "legacy", "no_scope"])
def test_active_context_mismatches(tmp_path, case):
    store = saved(tmp_path)
    active, scope, key = context(), validator(), KEY
    if case == "program":
        active, scope = context(program_id="research-b"), validator("research-b")
    elif case == "scope":
        scope = validator(hosts=("alpha.test", "extra.test"))
    elif case == "source":
        active = context(source_url="https://alpha.test/other")
    elif case == "result":
        active = context(expected_source_result_id="other", expected_source_result_digest=hashlib.sha256(b"other").hexdigest())
    elif case == "lookup":
        key = "0" * 64
    elif case == "legacy":
        scope = validator(semantics=1)
    else:
        scope = validator(hosts=("other.test",))
    with pytest.raises(ObservedLinkConsumerError):
        run(store, active, scope, key)


def test_source_id_substitution_even_with_consistent_record(tmp_path):
    store = saved(tmp_path, record(source_result_id="other"))
    with pytest.raises(ObservedLinkConsumerError, match="source result identity"):
        run(store)


def test_filename_binding_refused(tmp_path):
    store = saved(tmp_path, record(source_result_digest="0" * 64))
    Path(store.path_for(KEY)).write_bytes(Path(store.path_for("0" * 64)).read_bytes())
    with pytest.raises(ValueError, match="stored source_result_digest"):
        run(store)


@pytest.mark.parametrize("changes", [
    {"expected_source_result_digest": ""}, {"expected_source_result_id": ""},
    {"program_id": "p" * 257}, {"source_url": "https://alpha.test/x?token=secret"},
    {"source_url": "https://alpha.test/x#fragment"}, {"source_url": None},
])
def test_invalid_context(changes):
    with pytest.raises(ObservedLinkConsumerError):
        context(**changes)


def test_missing_is_insufficient_not_empty_success(tmp_path):
    with pytest.raises(ObservedLinkConsumerError, match="insufficient evidence"):
        run(ObservedLinkStore(str(tmp_path)))
    assert run(saved(tmp_path, record(urls=()))).items == ()


def test_duplicates_and_reordered_observations_refused(tmp_path):
    store = saved(tmp_path)
    for observations in ([record().to_dict()["observations"][0]] * 2,
                         list(reversed(record().to_dict()["observations"]))):
        payload = record().to_dict()
        payload["observations"] = observations
        Path(store.path_for(KEY)).write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError):
            run(store)


def test_irrelevant_json_member_order_and_scope_order(tmp_path):
    value = record(scope_fingerprint=validator(hosts=("alpha.test", "extra.test")).match(PROGRAM, "alpha.test").scope_snapshot_fingerprint)
    store = saved(tmp_path, value)
    first = run(store, scope=validator(hosts=("alpha.test", "extra.test")))
    payload = dict(reversed(list(value.to_dict().items())))
    payload["ignored_metadata"] = {"z": 1, "a": 2}
    Path(store.path_for(KEY)).write_text(json.dumps(payload), encoding="utf-8")
    assert run(store, scope=validator(hosts=("alpha.test", "extra.test"))) == first


def test_maximum_links_and_no_expansion(tmp_path):
    value = record(urls=tuple(f"https://alpha.test/{i}" for i in range(256)))
    result = run(saved(tmp_path, value))
    assert len(result.items) == 256
    assert result.source_evidence == value
    with pytest.raises(ValueError, match="MAX_OBSERVED_LINKS"):
        record(urls=tuple(f"https://alpha.test/{i}" for i in range(257)))


def test_actual_stream_read_is_capped_despite_stale_stat(tmp_path):
    store = saved(tmp_path)
    stream = mock.MagicMock(wraps=io.BytesIO(b" " * (MAX_SERIALIZED_RECORD_BYTES + 2)))
    stream.__enter__.return_value = stream
    with mock.patch("agent.observed_links.os.path.getsize", return_value=1), mock.patch("builtins.open", return_value=stream), mock.patch("agent.observed_links._load_json_object") as parser:
        with pytest.raises(ValueError, match="MAX_SERIALIZED_RECORD_BYTES"):
            run(store)
    stream.read.assert_called_once_with(MAX_SERIALIZED_RECORD_BYTES + 1)
    parser.assert_not_called()


def test_http_source_preserved_and_no_proposal_fields(tmp_path):
    source = SOURCE.replace("https:", "http:")
    value = record(urls=("http://alpha.test/one", "https://alpha.test/two"),
                   source_url_digest=hashlib.sha256(source.encode()).hexdigest())
    result = run(saved(tmp_path, value), context(source_url=source))
    assert result.source_evidence == value
    assert [i.classification for i in result.items] == ["structurally_eligible", "rejected"]
    for obj in (result, *result.items):
        for name in ("authorized", "approved", "execution_ready", "request_ready", "method", "normalized_url", "parameter_names", "test_case_id"):
            assert not hasattr(obj, name)
    assert "RAW-BODY" not in json.dumps(result.to_dict())


def test_no_execution_provider_or_transport_calls(tmp_path):
    store = saved(tmp_path)
    forbidden = ("http_head_evidence_adapter", "http_get_evidence_adapter", "parameter_discovery_adapter",
                 "controlled_evidence", "controlled_execution", "live_validation", "live_authorization",
                 "live_scope_gate", "mission_control", "live_dynamic_discovery", "hunting_integration",
                 "analyst", "providers", "hackerone", "requests", "socket")
    calls = []
    def trace(frame, event, arg):
        if event == "call" and any(part in frame.f_code.co_filename.lower() for part in forbidden):
            calls.append(frame.f_code.co_filename)
            raise AssertionError("research entered forbidden boundary")
    previous = sys.getprofile()
    try:
        sys.setprofile(trace)
        result = run(store)
    finally:
        sys.setprofile(previous)
    assert result.items
    assert calls == []


def test_results_refused_by_candidate_intent_and_request_converters(tmp_path):
    from agent.hunting_integration import convert_approved_candidate, IntegrationError
    from agent.evidence_acquisition_planner import plan_acquisition, resolve_requirements
    from agent.controlled_execution import ControlledExecutionGate
    from agent.dynamic_discovery import separate_candidates

    result = run(saved(tmp_path))
    for unrelated in (result, result.items[0], result.to_dict()):
        with pytest.raises(IntegrationError):
            convert_approved_candidate(unrelated, None)
        with pytest.raises(TypeError, match="TestIntent"):
            plan_acquisition(unrelated)
        with pytest.raises(TypeError, match="TestIntent"):
            resolve_requirements(unrelated)
        with pytest.raises(ValueError, match="Failed to create controlled request"):
            ControlledExecutionGate().create_controlled_request(unrelated)
        normalizer = mock.Mock()
        with pytest.raises(AttributeError):
            separate_candidates((unrelated,), program_id=PROGRAM,
                                normalizer=normalizer, deduplicator=mock.Mock(),
                                scorer=mock.Mock(), prioritizer=mock.Mock(), session_id="offline")
        normalizer.normalize.assert_not_called()


def test_reordered_scope_is_a_changed_snapshot(tmp_path):
    value = record(scope_fingerprint=validator(hosts=("alpha.test", "extra.test")).match(PROGRAM, "alpha.test").scope_snapshot_fingerprint)
    with pytest.raises(ObservedLinkConsumerError, match="cross-scope replay"):
        run(saved(tmp_path, value), scope=validator(hosts=("extra.test", "alpha.test")))


def test_independent_process_research(tmp_path):
    root = Path(__file__).resolve().parents[1]
    store = saved(tmp_path)
    expected = run(store).to_dict()
    env = dict(os.environ, OBSERVED_RESEARCH_ROOT=str(tmp_path))
    for _ in range(2):
        child = subprocess.run([sys.executable, str(root / "tests" / "observed_link_research_worker.py")],
                               cwd=root, env=env, capture_output=True, text=True, timeout=60)
        assert child.returncode == 0, child.stdout + child.stderr
        assert "RECOVERY_NETWORK_ATTEMPTS: 0 []" in child.stdout
        assert json.loads((tmp_path / "research-output.json").read_text()) == expected
