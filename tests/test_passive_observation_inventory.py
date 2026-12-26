"""Synthetic-only passive foundation contract. Run under the recovery guard."""
import dataclasses
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest import mock

import pytest

import agent.passive_observation_inventory as passive
from agent.offline_snapshots import SnapshotError, SnapshotConflictError, _canonical
from agent.offline_research_presentation import ActiveContext
from agent.observed_link_consumer import ObservedLinkConsumerError
from agent.observed_links import ObservedLinkStore
from tests.test_observed_link_research import PROGRAM, KEY, context, record, saved
from tests.test_offline_research_presentation import setup_operation, inventory


@pytest.fixture
def inputs(tmp_path):
    store, pin, _ = setup_operation(tmp_path)
    links = saved(tmp_path / 'evidence')
    return ActiveContext.resolve(store, pin), links


def build(inputs, sources=None):
    active, links = inputs
    return passive.build_passive_summary(active_context=active, observed_link_store=links,
                                         sources=(context(),) if sources is None else sources)


def test_valid_immutable_complete_provenance(inputs, tmp_path):
    before = inventory(tmp_path)
    summary = build(inputs)
    data = summary.to_dict()
    assert data['counts']['observations'] == 4
    assert data['counts']['unique_endpoints'] == 4
    assert data['authorization_implied'] is False
    assert summary.to_json() == build(inputs).to_json()
    assert inventory(tmp_path) == before
    with pytest.raises(dataclasses.FrozenInstanceError):
        summary.payload_json = b'{}'
    data['counts']['observations'] = 0
    assert summary.to_dict()['counts']['observations'] == 4
    refs = {r['reference_id']: r for r in data['references']}
    for item in data['inventory']:
        assert item['method'] is None
        for ref_id in item['source_references']:
            ref = refs[ref_id]
            assert ref['snapshot_id'] == inputs[0].snapshot.snapshot_id
            assert ref['program_id'] == PROGRAM
            assert ref['source_result_digest'] == KEY
            assert ref['observation_binding_digest']
            assert ref['set_binding_digest']
    for node, details in zip(data['graph']['nodes'], data['entity_details']):
        assert node['identity'] == details['entity_id']
        assert all(ref in refs for ref in details['source_references'])
    assert 'STOP' in summary.present()


def test_exact_dedup_preserves_multiple_sources(inputs):
    second_id = 'synthetic-second'
    second_key = hashlib.sha256(second_id.encode()).hexdigest()
    inputs[1].save(record(source_result_id=second_id, source_result_digest=second_key))
    second = context(expected_source_result_id=second_id, expected_source_result_digest=second_key)
    one = build(inputs, (context(), second))
    two = build(inputs, (second, context(), second))
    assert one.to_json() == two.to_json()
    assert one.to_dict()['counts']['duplicate_observations'] == 4
    for item in one.to_dict()['inventory']:
        assert len(item['source_references']) == 2
    assert build(inputs, (context(), context())).to_json() == build(inputs).to_json()


def test_origin_path_parameter_relationship_semantics(inputs):
    urls = ('https://alpha.test/a/x?q', 'https://alpha.test:443/a/y?q',
            'http://alpha.test/a/x?q', 'https://alpha.test:8443/a/x?q',
            'https://alpha.test/A/x?q', 'https://alpha.test/a/x/?q')
    inputs[1].save(record(urls=urls))
    data = build(inputs).to_dict()
    ids = {x['observed_url']: x['endpoint_id'] for x in data['inventory']}
    relations = {(e['relation'], frozenset((e['source'], e['target']))) for e in data['graph']['edges']}
    def pair(kind, a, b):
        return (kind, frozenset((ids[urls[a]], ids[urls[b]]))) in relations
    assert pair('same_origin', 0, 1)
    assert pair('same_path_family', 0, 1)
    assert not pair('same_origin', 0, 2)
    assert not pair('same_origin', 0, 3)
    assert not pair('same_path_family', 0, 4)
    assert not pair('same_path_family', 0, 5)
    assert pair('same_host', 0, 2)
    assert data['counts']['unique_endpoints'] == 6
    assert sum(e['relation'] == 'parameter_of' for e in data['graph']['edges']) == 6


@pytest.mark.parametrize('field', ['program_id', 'scope_fingerprint', 'source_url_digest',
                                    'source_result_id', 'set_binding_digest'])
def test_bad_source_provenance_refused(inputs, field):
    path = Path(inputs[1].path_for(KEY))
    data = json.loads(path.read_bytes())
    data[field] = 'foreign' if field.endswith('_id') else '0' * 64
    path.write_bytes(_canonical(data))
    with pytest.raises((SnapshotError, ObservedLinkConsumerError, ValueError)):
        build(inputs)


@pytest.mark.parametrize('field', ['binding_digest', 'observation_index', 'program_id', 'source_result_digest'])
def test_missing_observation_provenance_refused(inputs, field):
    path = Path(inputs[1].path_for(KEY))
    data = json.loads(path.read_bytes())
    del data['observations'][0][field]
    path.write_bytes(_canonical(data))
    with pytest.raises((SnapshotError, ValueError)):
        build(inputs)


@pytest.mark.parametrize('payload', [b'{}', b'{', b'[]', b'{"x":1,"x":2}',
                                     b'{"x":NaN}', b'{"x":1.0}', b'\xff',
                                     b'{"x":' + b'[' * 20 + b'0' + b']' * 20 + b'}'])
def test_malformed_persistence_refused(payload):
    with pytest.raises(SnapshotError):
        passive.PassiveResearchSummary(payload)


@pytest.mark.parametrize('field,value', [('body', '<html>raw</html>'), ('headers', {'Authorization': 'Bearer synthetic'}),
                                        ('cookies', 'synthetic'), ('api_key', 'synthetic')])
def test_unknown_raw_secret_fields_refused(inputs, field, value):
    path = Path(inputs[1].path_for(KEY))
    data = json.loads(path.read_bytes())
    data[field] = value
    path.write_bytes(_canonical(data))
    with pytest.raises((SnapshotError, ValueError)):
        build(inputs)


@pytest.mark.parametrize('value', ['Bearer synthetic', 'Cookie: synthetic', 'api_key=synthetic',
                                   'https://user:pass@alpha.test/', 'token=synthetic'])
def test_credential_like_opaque_provenance_refused(inputs, value):
    inputs[1].save(record(mission_id=value))
    with pytest.raises(SnapshotError):
        build(inputs)


@pytest.mark.parametrize('limit', ['MAX_SOURCES', 'MAX_OBSERVATIONS', 'MAX_ENTITIES',
                                   'MAX_RELATIONSHIPS', 'MAX_GAPS', 'MAX_OUTPUT_BYTES'])
def test_independent_budgets_fail_closed(inputs, monkeypatch, limit):
    monkeypatch.setattr(passive, limit, 0)
    with pytest.raises(SnapshotError):
        build(inputs)


def test_output_and_traversal_budgets(inputs, monkeypatch):
    summary = build(inputs)
    entity = summary.to_dict()['graph']['nodes'][0]['identity']
    assert isinstance(summary.neighbors(entity), tuple)
    with pytest.raises(SnapshotError):
        summary.neighbors('0' * 64)
    monkeypatch.setattr(passive, 'MAX_PRESENTATION_BYTES', 1)
    with pytest.raises(SnapshotError):
        summary.present()
    monkeypatch.setattr(passive, 'MAX_TRAVERSAL_STEPS', 0)
    with pytest.raises(SnapshotError):
        summary.neighbors(entity)


def test_actual_observation_cap(inputs):
    inputs[1].save(record(urls=tuple(f'https://alpha.test/{i}' for i in range(33))))
    with pytest.raises(SnapshotError, match='observation'):
        build(inputs)


def test_actual_relationship_cap(inputs):
    inputs[1].save(record(urls=tuple(f'https://alpha.test/a/{i}' for i in range(20))))
    with pytest.raises(SnapshotError, match='relationship'):
        build(inputs)


def test_missing_required_evidence_refuses_not_partial(inputs):
    Path(inputs[1].path_for(KEY)).unlink()
    with pytest.raises(SnapshotError):
        build(inputs)


def test_empty_and_truncated_source_gaps(inputs):
    inputs[1].save(dataclasses.replace(record(urls=()), truncated=True, set_binding_digest=''))
    data = build(inputs).to_dict()
    assert {g['category'] for g in data['gaps']} == {'no_retained_links', 'source_inventory_truncated'}
    for gap in data['gaps']:
        assert gap['status'] == 'not_established'
        assert gap['source_references']
        assert gap['snapshot_id'] == inputs[0].snapshot.snapshot_id


def test_persistence_replay_context_isolation(inputs, tmp_path):
    summary = build(inputs)
    store = passive.PassiveSummaryStore(tmp_path / 'summaries')
    assert not store.base_dir.exists()
    store.publish(summary)
    before = inventory(tmp_path)
    assert store.publish(summary).to_json() == summary.to_json()
    assert store.load(summary.summary_id, active_context=inputs[0]).to_json() == summary.to_json()
    assert before == inventory(tmp_path)
    _, other_pin, other_snapshot = setup_operation(tmp_path / 'other', hosts=('alpha.test', 'extra.test'))
    with pytest.raises(SnapshotConflictError):
        store.load(summary.summary_id, active_context=ActiveContext(other_pin, other_snapshot))
    _, pin, snap = setup_operation(tmp_path / 'same-scope', operation='different-operation')
    with pytest.raises(SnapshotConflictError):
        store.load(summary.summary_id, active_context=ActiveContext(pin, snap))
    store._path(summary.summary_id).write_bytes(b'{}')
    with pytest.raises(SnapshotError):
        store.publish(summary)


def test_cross_program_sources_and_snapshot_refused(inputs, tmp_path):
    with pytest.raises(SnapshotError):
        build(inputs, (context(program_id='another-program'),))
    _, pin, snapshot = setup_operation(tmp_path / 'changed', hosts=('alpha.test', 'extra.test'))
    with pytest.raises((SnapshotError, ObservedLinkConsumerError)):
        build((ActiveContext(pin, snapshot), inputs[1]))


def test_reordered_json_and_derived_tamper(inputs):
    summary = build(inputs)
    data = summary.to_dict()
    reordered = json.dumps(data, sort_keys=False, indent=2).encode()
    assert passive.PassiveResearchSummary(reordered).to_json() == summary.to_json()
    data['inventory'][0]['method'] = 'GET'
    data['summary_id'] = passive._id({k: v for k, v in data.items() if k != 'summary_id'})
    with pytest.raises(SnapshotError):
        passive.PassiveResearchSummary(_canonical(data))


def test_duplicate_json_members_at_nested_boundary(inputs):
    summary = build(inputs)
    payload = summary.payload_json.replace(b'"method":null', b'"method":null,"method":null', 1)
    with pytest.raises(SnapshotError):
        passive.PassiveResearchSummary(payload)


def test_repository_mutation_and_retained_replay(inputs, tmp_path):
    from models.program import Program
    from state.program_repository import ProgramRepository
    summary = build(inputs)
    repository = ProgramRepository(tmp_path / 'programs')
    program = Program(PROGRAM, 'Synthetic', scope=inputs[0].snapshot.to_scope())
    repository.create(program)
    program.scope.notes = 'Changed current scope'
    repository.update(program)
    repository.create(Program('unrelated', 'Unrelated'))
    assert build(inputs).to_json() == summary.to_json()
    store = passive.PassiveSummaryStore(tmp_path / 'summary')
    store.publish(summary)
    inputs[1].save(record(urls=('https://alpha.test/different',)))
    assert build(inputs).to_json() != summary.to_json()
    assert store.load(summary.summary_id, active_context=inputs[0]).to_json() == summary.to_json()


def test_read_only_no_directory_creation(inputs, tmp_path):
    summary = build(inputs)
    store = passive.PassiveSummaryStore(tmp_path / 'absent')
    before = inventory(tmp_path)
    with mock.patch('pathlib.Path.mkdir', side_effect=AssertionError('mkdir')), \
         mock.patch('os.makedirs', side_effect=AssertionError('makedirs')), \
         mock.patch('os.replace', side_effect=AssertionError('replace')), \
         mock.patch('os.link', side_effect=AssertionError('link')):
        build(inputs).present()
        with pytest.raises(SnapshotError):
            store.load(summary.summary_id, active_context=inputs[0])
    assert inventory(tmp_path) == before


def test_negative_execution_ai_network_boundary(inputs):
    summary = build(inputs)  # imports are already loaded; inspect runtime calls
    forbidden = ('http_get_evidence_adapter', 'controlled_execution', 'live_validation',
                 'live_authorization', 'mission_control', 'providers.py', 'requests/',
                 'requests\\', 'socket.py', 'credential_resolution')
    forbidden_names = {'derive_signals', 'hypotheses', 'approval_readiness', 'build_graph',
                       'consume_observed_links', 'separate_candidates', 'SecurityTestCase', 'TestIntent'}
    calls = []
    def trace(frame, event, arg):
        if event == 'call' and (any(p in frame.f_code.co_filename.lower() for p in forbidden)
                                or frame.f_code.co_name in forbidden_names):
            calls.append(frame.f_code.co_name)
            raise AssertionError('forbidden runtime boundary')
    previous = sys.getprofile()
    try:
        sys.setprofile(trace)
        assert build(inputs).to_json() == summary.to_json()
        summary.present()
    finally:
        sys.setprofile(previous)
    assert not calls


def test_fresh_process_guarded_replay(inputs, tmp_path):
    summary = build(inputs)
    store = passive.PassiveSummaryStore(tmp_path / 'summary')
    store.publish(summary)
    active = inputs[0]
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1',
               PASSIVE_REPLAY_ROOT=str(tmp_path), PASSIVE_REPLAY_ID=summary.summary_id,
               PASSIVE_REPLAY_BINDING=json.dumps(active.binding.to_dict()))
    command = [sys.executable, '-B', str(root / '_phase82b_recovery_offline.py'),
               'pytest', str(root / 'tests' / 'passive_replay_worker.py')]
    for _ in range(2):
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stdout + result.stderr
        assert 'RECOVERY_NETWORK_ATTEMPTS: 0 []' in result.stdout
        assert (tmp_path / 'replayed.json').read_text() == summary.to_json()


@pytest.mark.parametrize('location', ['policies', 'context', 'references', 'graph', 'gaps', 'sources'])
def test_recomputed_digest_cannot_mask_structural_tamper(inputs, location):
    data = build(inputs).to_dict()
    if location == 'policies':
        data[location]['relationships'] = 'unsupported'
    elif location == 'context':
        data[location]['program_id'] = 'foreign'
    elif location == 'references':
        data[location][0]['snapshot_id'] = '0' * 64
    elif location == 'graph':
        data[location]['edges'][0]['relation'] = 'documented_by'
    elif location == 'gaps':
        data[location][0]['status'] = 'established'
    else:
        data[location][0]['evidence']['observations'][0]['unexpected'] = 'unsupported'
    data['summary_id'] = passive._id({k: v for k, v in data.items() if k != 'summary_id'})
    with pytest.raises(SnapshotError):
        passive.PassiveResearchSummary(_canonical(data))


def test_exact_budget_boundaries(inputs, monkeypatch):
    data = build(inputs).to_dict()
    for constant, count in [('MAX_SOURCES', 'sources'), ('MAX_OBSERVATIONS', 'observations'),
                            ('MAX_ENTITIES', 'entities'), ('MAX_RELATIONSHIPS', 'relationships'),
                            ('MAX_GAPS', 'gaps')]:
        monkeypatch.setattr(passive, constant, data['counts'][count])
    assert build(inputs).to_dict()['counts'] == data['counts']


def test_reordered_source_members_are_equivalent(inputs):
    summary = build(inputs)
    path = Path(inputs[1].path_for(KEY))
    data = json.loads(path.read_bytes())
    path.write_text(json.dumps(dict(reversed(list(data.items()))), indent=2), encoding='utf-8')
    assert build(inputs).to_json() == summary.to_json()


def test_same_source_conflicting_designation_refused(inputs):
    with pytest.raises((SnapshotError, ObservedLinkConsumerError)):
        build(inputs, (context(), context(source_url='https://alpha.test/other')))


def test_publish_concurrency_is_idempotent(inputs, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    summary = build(inputs)
    store = passive.PassiveSummaryStore(tmp_path / 'concurrent')
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(store.publish, [summary] * 8))
    assert all(result.to_json() == summary.to_json() for result in results)
    assert list(store.base_dir.iterdir()) == [store._path(summary.summary_id)]


def test_summary_key_substitution_refused(inputs, tmp_path):
    summary = build(inputs)
    store = passive.PassiveSummaryStore(tmp_path / 'summary')
    store.publish(summary)
    store._path('0' * 64).write_bytes(summary.payload_json)
    with pytest.raises(SnapshotError):
        store.load('0' * 64, active_context=inputs[0])


def test_explicit_atomic_publication_has_no_replace_fallback(inputs, tmp_path):
    summary = build(inputs)
    store = passive.PassiveSummaryStore(tmp_path / 'summary')
    with mock.patch('os.link', side_effect=OSError('unsupported')), \
         mock.patch('os.replace', side_effect=AssertionError('replace fallback')):
        with pytest.raises(SnapshotError):
            store.publish(summary)
    assert not list(store.base_dir.iterdir())


def test_cli_retained_replay(inputs, tmp_path, capsys):
    summary = build(inputs)
    store = passive.PassiveSummaryStore(tmp_path / 'summary')
    store.publish(summary)
    active = inputs[0]
    args = ['--snapshot-root', str(tmp_path / 'snapshots'),
            '--operation-id', active.binding.operation_id, '--program-id', PROGRAM,
            '--platform', 'other', '--snapshot-id', active.snapshot.snapshot_id,
            '--scope-fingerprint', active.snapshot.scope_fingerprint,
            '--summary-root', str(store.base_dir), '--replay-summary-id', summary.summary_id]
    before = inventory(tmp_path)
    assert passive.main(args) == 0
    assert capsys.readouterr().out.strip() == summary.to_json()
    assert inventory(tmp_path) == before


def test_cli_read_only_and_safe_refusal(inputs, capsys):
    active, links = inputs
    binding = active.binding
    args = ['--snapshot-root', str(Path(links.root).parent / 'snapshots'),
            '--operation-id', binding.operation_id, '--program-id', PROGRAM,
            '--platform', 'other', '--snapshot-id', active.snapshot.snapshot_id,
            '--scope-fingerprint', active.snapshot.scope_fingerprint,
            '--observed-link-root', links.root, '--source-result-id', context().expected_source_result_id,
            '--source-result-digest', KEY, '--source-url', context().source_url]
    assert passive.main(args) == 0
    assert capsys.readouterr().out.strip() == build(inputs).to_json()
    assert passive.main(args + ['--format', 'text']) == 0
    assert 'STOP' in capsys.readouterr().out
    assert passive.main(args + ['--source-url', 'https://alpha.test/extra']) == 2
    output = capsys.readouterr()
    assert not output.out and 'alpha.test' not in output.err
