"""REAL RECONSTRUCTION from pinned files; mutations are SYNTHETIC TEST inputs."""
import dataclasses
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from unittest import mock

import pytest

from agent import historical_reconstruction_import as h
from agent.offline_snapshots import SnapshotError, _canonical

ROOT = Path(__file__).resolve().parents[1]
REAL_RECONSTRUCTION_ID = ('020bcbe4f7071a5a0fff503f24f334ad848e732b5c712'
                          '21e42758aa50ddf00e9')


@pytest.fixture
def sources():
    return h.read_historical_sources(ROOT)


def test_real_all_entries_and_provenance(sources):
    record = h.build_historical_reconstruction(sources=sources)
    data = record.to_dict()
    original = json.loads(sources[0])
    assert [e['url'] for e in data['entries']] == original['observed_links']
    assert [e['original_index'] for e in data['entries']] == list(range(33))
    assert [e['url'].rsplit('/', 1)[-1] for e in data['entries'][18:21]] == ['contacts', 'memories', 'spreed']
    assert data['coverage']['represented_count'] == 33
    assert data['coverage']['omitted_count'] == 0
    assert data['coverage']['native_admitted_count'] == 0
    assert data['coverage']['source_truncated'] is None
    assert all(e['source_kind'] == 'historical_derived_discovery_artifact' for e in data['entries'])
    assert data['scope_interpretation']['source_semantics_version'] == 1
    assert data['scope_interpretation']['snapshot_id'] is None
    assert data['pipeline']['native_admission'] == 'BLOCKED'
    assert data['pipeline']['approval_state'] == 'not_requested'
    assert not data['authorization_implied'] and not data['execution_ready']
    assert not data['vulnerability_confirmed']
    assert data['operation']['snapshot_id'] is None
    assert record.present().endswith('STOP\n')
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.payload_json = b'{}'


@pytest.mark.parametrize('index', range(5))
@pytest.mark.parametrize('change', ['space', 'corrupt', 'empty'])
def test_exact_source_mutation_refuses(sources, index, change):
    inputs = list(sources)
    inputs[index] = inputs[index] + b' ' if change == 'space' else b'{' if change == 'corrupt' else b''
    with pytest.raises(SnapshotError):
        h.build_historical_reconstruction(sources=tuple(inputs))


@pytest.mark.parametrize('field,value', [
    ('authorization_implied', True), ('execution_ready', True), ('vulnerability_confirmed', True),
    ('boundary', 'CONTINUE'), ('schema_version', 'observed-link-set'), ('reconstruction_id', '0' * 64),
    ('operation', {'operation_id': 'other', 'snapshot_id': '0' * 64}),
    ('historical', {'program_id': 'other'}), ('scope_interpretation', {'snapshot_id': '0' * 64}),
    ('coverage', {'recorded_count': 32}), ('pipeline', {'approval_state': 'approved'}),
])
def test_manifest_tampering_refuses(sources, field, value):
    data = h.build_historical_reconstruction(sources=sources).to_dict()
    data[field] = value
    with pytest.raises(SnapshotError):
        h.HistoricalReconstruction(_canonical(data), sources)


@pytest.mark.parametrize('kind', ['duplicate', 'scheme', 'path', 'count', 'program', 'scope', 'result'])
def test_synthetic_semantic_substitutions_refused(sources, kind):
    inputs = list(sources)
    index = 1 if kind in ('program', 'scope') else 4 if kind == 'result' else 0
    value = json.loads(inputs[index])
    if kind == 'duplicate': value['observed_links'][20] = value['observed_links'][19]
    if kind == 'scheme': value['observed_links'][18] = value['observed_links'][18].replace('https:', 'http:')
    if kind == 'path': value['observed_links'][18] += '/changed'
    if kind == 'count': value['accounting']['stage1_links_observed'] = 32
    if kind == 'program': value['program_id'] = 'another'
    if kind == 'scope': value['scope']['semantics_version'] = 2
    if kind == 'result': value['evidence_result']['result_id'] = 'another'
    inputs[index] = json.dumps(value).encode()
    with pytest.raises(SnapshotError):
        h.build_historical_reconstruction(sources=tuple(inputs))


def test_pure_build_zero_socket_and_no_filesystem(sources):
    with mock.patch('builtins.open', side_effect=AssertionError('file access')), \
         mock.patch.object(Path, 'open', side_effect=AssertionError('file access')), \
         mock.patch.object(socket, 'socket', side_effect=AssertionError('socket construction')), \
         mock.patch.object(socket, 'getaddrinfo', side_effect=AssertionError('DNS')):
        a = h.build_historical_reconstruction(sources=sources)
        b = h.build_historical_reconstruction(sources=sources)
        assert a.payload_json == b.payload_json


def test_store_replay_read_only_and_conflict(sources, tmp_path):
    record = h.build_historical_reconstruction(sources=sources)
    store = h.HistoricalReconstructionStore(tmp_path / 'new')
    assert not store.root.exists()
    store.publish(record)
    store.publish(record)
    before = {p: p.read_bytes() for p in store.root.iterdir()}
    with mock.patch.object(Path, 'mkdir', side_effect=AssertionError('mkdir')), \
         mock.patch.object(os, 'link', side_effect=AssertionError('link')), \
         mock.patch.object(os, 'replace', side_effect=AssertionError('replace')), \
         mock.patch.object(socket, 'socket', side_effect=AssertionError('socket construction')):
        loaded = store.load(record.reconstruction_id, source_root=ROOT)
        assert loaded.payload_json == record.payload_json
    assert before == {p: p.read_bytes() for p in store.root.iterdir()}
    store._path(record.reconstruction_id).write_bytes(b'{}')
    with pytest.raises(SnapshotError): store.load(record.reconstruction_id, source_root=ROOT)
    with pytest.raises(SnapshotError): store.publish(record)


def test_explicit_sources_ignore_unrelated_and_refuse_changed(sources, tmp_path):
    # Pinned sources are resolved inside the frozen archive, mirroring the
    # pinned relative names; the live paths the pins name are not consulted.
    for payload, (_, name, _) in zip(sources, h.SOURCE_PINS):
        path = tmp_path / h.FROZEN_SOURCE_ROOT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
    original = h.build_historical_reconstruction(sources=h.read_historical_sources(tmp_path))
    (tmp_path / 'unrelated-program.json').write_text('{"program_id":"other"}')
    assert original.payload_json == h.build_historical_reconstruction(sources=h.read_historical_sources(tmp_path)).payload_json
    path = tmp_path / h.FROZEN_SOURCE_ROOT / h.SOURCE_PINS[1][1]
    path.write_bytes(path.read_bytes() + b' ')
    with pytest.raises(SnapshotError): h.read_historical_sources(tmp_path)
    path.unlink()
    with pytest.raises(OSError): h.read_historical_sources(tmp_path)


def test_live_program_record_is_not_consulted(tmp_path):
    """The live program record is outside the reconstruction's read path.

    A legitimately re-ingested ``data/programs/13291.json`` that no longer
    matches its historical pin must not disturb the frozen contract: the
    archive copy is what the digest verifies.
    """
    archive = tmp_path / h.FROZEN_SOURCE_ROOT
    for _, name, _ in h.SOURCE_PINS:
        dst = archive / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((Path(__file__).resolve().parents[1] / 'data'
                         / 'reconstruction' / 'nextcloud-historical-v1'
                         / 'sources' / name).read_bytes())
    live = tmp_path / h.SOURCE_PINS[1][1]
    live.parent.mkdir(parents=True, exist_ok=True)
    live.write_bytes(b'{"program_id": "13291", "scope": {"reingested": true}}')
    # The live file exists, mismatches the pin, and is simply never read.
    assert live.exists()
    record = h.build_historical_reconstruction(sources=h.read_historical_sources(tmp_path))
    assert record.reconstruction_id == REAL_RECONSTRUCTION_ID


def test_limits_and_noncanonical_inputs(sources, monkeypatch):
    for invalid in [None, list(sources), sources[:-1], tuple(reversed(sources))]:
        with pytest.raises(SnapshotError): h.build_historical_reconstruction(sources=invalid)
    monkeypatch.setattr(h, 'MAX_ENTRIES', 32)
    with pytest.raises(SnapshotError): h.build_historical_reconstruction(sources=sources)


def test_scope_semantics_difference_is_not_migrated(sources):
    from models.scope import Scope
    from scope_validator import ScopeValidator
    old = json.loads(sources[1])['scope']
    hypothetical = dict(old, semantics_version=2)
    a, b = ScopeValidator(), ScopeValidator()
    a.load_scope(Scope.from_dict(old))
    b.load_scope(Scope.from_dict(hypothetical))
    # Local semantic counterexample, never a request or a published scope.
    candidates = ('APPS.NEXTCLOUD.COM', 'apps.nextcloud.com.', 'https://apps.nextcloud.com/not-a-root')
    assert any(bool(a.match('13291', x)) != bool(b.match('13291', x)) for x in candidates)
    assert json.loads(sources[1])['scope']['semantics_version'] == 1
    assert h.build_historical_reconstruction(sources=sources).to_dict()['scope_interpretation']['status'] == 'REFUSED'


def test_native_consumer_refuses_reconstruction(sources):
    from agent.observed_link_consumer import validate_observed_link_set_for_consumer, ObservedLinkConsumerError
    record = h.build_historical_reconstruction(sources=sources)
    with pytest.raises(ObservedLinkConsumerError):
        validate_observed_link_set_for_consumer(record, source_url='https://apps.nextcloud.com/',
                                               program_id='13291', scope_validator=None)


def test_fresh_process_replay_twice(sources, tmp_path):
    record = h.build_historical_reconstruction(sources=sources)
    h.HistoricalReconstructionStore(tmp_path).publish(record)
    env = dict(os.environ, HIMPORT_STORE=str(tmp_path), HIMPORT_ID=record.reconstruction_id)
    results = []
    for _ in range(2):
        result = subprocess.run([sys.executable, '-B', '_phase82b_recovery_offline.py', 'pytest',
                                 'tests/historical_import_replay_worker.py'], cwd=ROOT, env=env,
                                capture_output=True, text=True, timeout=90)
        assert result.returncode == 0, result.stdout + result.stderr
        assert 'RECOVERY_NETWORK_ATTEMPTS: 0 []' in result.stdout
        results.append((tmp_path / 'replay-output.json').read_bytes())
    assert results == [record.payload_json, record.payload_json]
