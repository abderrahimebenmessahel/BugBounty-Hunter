"""Synthetic retained-evidence consistency tests; run with unchanged offline guard."""
import dataclasses
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest import mock
from agent.phase64_campaign_integrity import scope_fingerprint

import pytest

import agent.passive_evidence_satisfaction as satisfaction
from agent.offline_snapshots import SnapshotError, _canonical
from agent.offline_research_presentation import ActiveContext
from agent.passive_observation_inventory import build_passive_summary, PassiveSummaryStore
from agent.passive_evidence_requirements import build_passive_research_plan, PassiveResearchPlanStore
from tests.test_observed_link_research import context, record, saved
from tests.test_offline_research_presentation import setup_operation, inventory


@pytest.fixture
def bundle(tmp_path):
    snapshots, pin, snapshot = setup_operation(tmp_path)
    active = ActiveContext.resolve(snapshots, pin)
    links = saved(tmp_path / 'evidence')
    links.save(dataclasses.replace(record(urls=()), truncated=True, set_binding_digest=''))
    original = build_passive_summary(active_context=active, observed_link_store=links, sources=(context(),))
    plan = build_passive_research_plan(active_context=active, summary=original)
    summaries = PassiveSummaryStore(tmp_path / 'summaries')
    summaries.publish(original)
    plans = PassiveResearchPlanStore(tmp_path / 'plans')
    plans.publish(plan)
    links.save(record())
    new = build_passive_summary(active_context=active, observed_link_store=links, sources=(context(),))
    summaries.publish(new)
    store = satisfaction.EvidenceSatisfactionStore(tmp_path / 'states')
    return active, plan, new, snapshots, summaries, plans, links, store


def build(bundle, evidence=None):
    return satisfaction.build_evidence_satisfaction(active_context=bundle[0], requirement_plan=bundle[1],
        evidence_summaries=(bundle[2],) if evidence is None else evidence)


def load(bundle, key, **overrides):
    args = dict(snapshot_store=bundle[3], designation=bundle[0].binding,
                summary_store=bundle[4], source_summary_id=bundle[1].source_summary.summary_id,
                plan_store=bundle[5], original_plan_id=bundle[1].plan_id,
                evidence_summary_ids=(bundle[2].summary_id,), observed_link_store=bundle[6])
    args.update(overrides)
    return bundle[7].load(key, **args)


def test_structural_positive_preserves_historical_and_truncation(bundle):
    old = bundle[1].payload_json
    state = build(bundle)
    decisions = state.to_dict()['decisions']
    assert sorted(d['resulting_status'] for d in decisions) == ['satisfied', 'unresolved']
    assert len(state.acquisition_requirements) == 1
    assert state.acquisition_requirements[0].to_dict()['category'] == 'source_inventory_truncated'
    assert all(r.to_dict()['status'] == 'unresolved' for r in bundle[1].requirements)
    assert old == bundle[1].payload_json
    refs = {r['reference_id']: r for r in bundle[2].to_dict()['references']}
    for decision in decisions:
        for match in decision['evidence_references']:
            assert refs[match['reference_id']]['observation_binding_digest']
            assert match['summary_id'] == bundle[2].summary_id
            assert len(match['evidence_identity']) == 64
    assert state.present().endswith('STOP\n')
    assert state.to_dict()['authorization_implied'] is False
    with pytest.raises(dataclasses.FrozenInstanceError):
        state.payload_json = b'{}'


def test_absent_or_insufficient_evidence_stays_unresolved(bundle):
    for evidence in ((), (bundle[1].source_summary,)):
        state = build(bundle, evidence)
        assert all(d['resulting_status'] == 'unresolved' for d in state.to_dict()['decisions'])
        assert len(state.acquisition_requirements) == 2


def test_behavior_not_established_by_links(bundle):
    plan = build_passive_research_plan(active_context=bundle[0], summary=bundle[2])
    state = satisfaction.build_evidence_satisfaction(active_context=bundle[0], requirement_plan=plan,
                                                      evidence_summaries=(bundle[2],))
    assert all(d['resulting_status'] == 'unresolved' for d in state.to_dict()['decisions'])


def test_deterministic_duplicates_and_replay(bundle):
    one = build(bundle)
    assert one.payload_json == build(bundle, (bundle[2], bundle[2])).payload_json
    bundle[7].publish(one)
    bundle[7].publish(one)
    assert load(bundle, one.state_id).payload_json == one.payload_json
    assert load(bundle, one.state_id, evidence_summary_ids=(bundle[2].summary_id,)*2).payload_json == one.payload_json
    path = bundle[7]._path(one.state_id)
    path.write_text(json.dumps(dict(reversed(list(one.to_dict().items())))))
    assert load(bundle, one.state_id).payload_json == one.payload_json


@pytest.mark.parametrize('field', ['state_id', 'schema_version', 'policy_version', 'boundary',
    'context', 'source_summary_id', 'original_plan_id', 'evidence_summary_ids',
    'acquisition_requirement_ids', 'decisions', 'approval_required', 'authorization_implied',
    'execution_ready', 'vulnerability_confirmed'])
def test_rehashed_state_tampering_refuses(bundle, field):
    state = build(bundle)
    data = state.to_dict()
    data[field] = 'tampered'
    data['state_id'] = satisfaction._identity(data, 'state_id') if field != 'state_id' else '0'*64
    with pytest.raises(SnapshotError):
        satisfaction.EvidenceSatisfactionState(_canonical(data), bundle[1], (bundle[2],))


@pytest.mark.parametrize('field', ['requirement_id', 'previous_status', 'resulting_status',
    'source_summary_id', 'source_references', 'evidence_references', 'deterministic_reason'])
def test_rehashed_decision_tampering_refuses(bundle, field):
    data = build(bundle).to_dict()
    data['decisions'][0][field] = 'tampered'
    data['decisions'][0]['decision_id'] = satisfaction._identity(data['decisions'][0], 'decision_id')
    data['state_id'] = satisfaction._identity(data, 'state_id')
    with pytest.raises(SnapshotError):
        satisfaction.EvidenceSatisfactionState(_canonical(data), bundle[1], (bundle[2],))


@pytest.mark.parametrize('limit', ['MAX_REQUIREMENTS', 'MAX_EVIDENCE_SUMMARIES',
    'MAX_EVIDENCE_REFERENCES', 'MAX_DECISIONS', 'MAX_DEPENDENCIES', 'MAX_ATTACHMENTS',
    'MAX_PLAN_SIZE', 'MAX_OUTPUT_BYTES'])
def test_bounds_refuse(bundle, monkeypatch, limit):
    monkeypatch.setattr(satisfaction, limit, 0)
    with pytest.raises(SnapshotError):
        build(bundle)


@pytest.mark.parametrize('payload', [b'{}', b'[]', b'{', b'\xff', b'{"a":1,"a":2}',
    b'{"a":NaN}', b'{"a":1.2}', b'{"a":' + b'['*9 + b'0' + b']'*9 + b'}'])
def test_malformed_records(bundle, payload):
    with pytest.raises(SnapshotError):
        satisfaction.EvidenceSatisfactionState(payload, bundle[1], (bundle[2],))


@pytest.mark.parametrize('value', ['Bearer synthetic', 'Cookie: synthetic', 'token=synthetic',
    'api_key=synthetic', 'https://user:pass@alpha.test/'])
def test_credentials_refuse(bundle, value):
    data = build(bundle).to_dict()
    data['decisions'][0]['deterministic_reason'] = value
    with pytest.raises(SnapshotError):
        satisfaction.EvidenceSatisfactionState(_canonical(data), bundle[1], (bundle[2],))


@pytest.mark.parametrize('field', ['headers', 'body', 'authorization', 'cookies', 'payload',
    'priority', 'attack_instruction', 'unknown'])
def test_forbidden_fields(bundle, field):
    data = build(bundle).to_dict()
    data[field] = 'synthetic'
    with pytest.raises(SnapshotError):
        satisfaction.EvidenceSatisfactionState(_canonical(data), bundle[1], (bundle[2],))


def test_replaced_retained_evidence_refuses(bundle):
    state = build(bundle)
    bundle[7].publish(state)
    bundle[6].save(record(urls=('https://alpha.test/different',)))
    with pytest.raises(SnapshotError):
        load(bundle, state.state_id)


def test_read_only_and_missing_store(bundle, tmp_path):
    state = build(bundle)
    bundle[7].publish(state)
    before = inventory(tmp_path)
    with mock.patch('pathlib.Path.mkdir', side_effect=AssertionError('mkdir')), \
         mock.patch('os.makedirs', side_effect=AssertionError('makedirs')), \
         mock.patch('os.replace', side_effect=AssertionError('replace')), \
         mock.patch('os.link', side_effect=AssertionError('link')):
        build(bundle).present()
        load(bundle, state.state_id)
        with pytest.raises(SnapshotError):
            satisfaction.EvidenceSatisfactionStore(tmp_path/'absent').load(state.state_id,
                snapshot_store=bundle[3], designation=bundle[0].binding, summary_store=bundle[4],
                source_summary_id=bundle[1].source_summary.summary_id, plan_store=bundle[5],
                original_plan_id=bundle[1].plan_id, evidence_summary_ids=(bundle[2].summary_id,),
                observed_link_store=bundle[6])
    assert inventory(tmp_path) == before


@pytest.mark.parametrize('missing', ['pin', 'snapshot', 'original_summary', 'evidence_summary', 'plan', 'evidence'])
def test_missing_independent_dependencies(bundle, missing):
    state = build(bundle)
    bundle[7].publish(state)
    paths = dict(pin=bundle[3]._binding_path(bundle[0].binding.operation_id),
        snapshot=bundle[3]._snapshot_path(bundle[0].snapshot.snapshot_id),
        original_summary=bundle[4]._path(bundle[1].source_summary.summary_id),
        evidence_summary=bundle[4]._path(bundle[2].summary_id),
        plan=bundle[5]._path(bundle[1].plan_id),
        evidence=Path(bundle[6].path_for(context().expected_source_result_digest)))
    paths[missing].unlink()
    with pytest.raises(SnapshotError):
        load(bundle, state.state_id)


@pytest.mark.parametrize('variation', ['operation', 'snapshot', 'scope', 'program'])
def test_context_isolation(bundle, variation):
    import hashlib
    from agent.offline_snapshots import ProgramScopeSnapshot, OperationBinding
    snapshot = bundle[0].snapshot
    scope = snapshot.to_scope()
    if variation == 'scope':
        scope.notes = 'Different scope'
    if variation == 'program':
        scope.program_id = 'synthetic-other'
    if variation != 'operation':
        material = _canonical(scope.to_dict())
        snapshot = ProgramScopeSnapshot.capture(program_id=scope.program_id, platform='other',
            scope_json=material, expected_scope_fingerprint=scope_fingerprint(scope),
            origin_kind='synthetic', origin_record_id='different')
    pin = OperationBinding.designate(operation_id='different-operation',
        expected_program_id=snapshot.program_id, expected_platform=snapshot.platform,
        expected_snapshot_id=snapshot.snapshot_id, expected_scope_fingerprint=snapshot.scope_fingerprint)
    other = ActiveContext(pin, snapshot)
    with pytest.raises(SnapshotError):
        satisfaction.build_evidence_satisfaction(active_context=other, requirement_plan=bundle[1],
                                                evidence_summaries=(bundle[2],))
    if variation == 'operation':
        summary = build_passive_summary(active_context=other, observed_link_store=bundle[6], sources=(context(),))
        with pytest.raises(SnapshotError):
            build(bundle, (summary,))
    state = build(bundle)
    bundle[7].publish(state)
    with pytest.raises(SnapshotError):
        load(bundle, state.state_id, designation=pin)


@pytest.mark.parametrize('original_kind', ['empty', 'behavior'])
@pytest.mark.parametrize('field', ['mission_id', 'source_url'])
def test_lineage_conflicts_regardless_of_gap_category(bundle, original_kind, field):
    import hashlib
    original = bundle[1] if original_kind == 'empty' else build_passive_research_plan(
        active_context=bundle[0], summary=bundle[2])
    source = context()
    if field == 'source_url':
        url = 'https://alpha.test/other-source'
        bundle[6].save(record(source_url_digest=hashlib.sha256(url.encode()).hexdigest()))
        source = context(source_url=url)
    else:
        bundle[6].save(record(mission_id='different-history'))
    summary = build_passive_summary(active_context=bundle[0], observed_link_store=bundle[6], sources=(source,))
    with pytest.raises(SnapshotError):
        satisfaction.build_evidence_satisfaction(active_context=bundle[0], requirement_plan=original,
                                                evidence_summaries=(summary,))


def test_same_url_different_result_does_not_satisfy(bundle):
    import hashlib
    rid = 'synthetic-unrelated-source'
    key = hashlib.sha256(rid.encode()).hexdigest()
    bundle[6].save(record(source_result_id=rid, source_result_digest=key))
    other = context(expected_source_result_id=rid, expected_source_result_digest=key)
    summary = build_passive_summary(active_context=bundle[0], observed_link_store=bundle[6], sources=(other,))
    state = build(bundle, (summary,))
    assert all(d['resulting_status'] == 'unresolved' for d in state.to_dict()['decisions'])
    # Multiple independent source dependencies retain provenance; duplicate refs canonicalize.
    assert build(bundle, (summary, bundle[2])).payload_json == build(bundle, (bundle[2], summary)).payload_json


def test_conflicting_evidence_designations(bundle):
    with pytest.raises(SnapshotError):
        build(bundle, (bundle[2], bundle[1].source_summary))


@pytest.mark.parametrize('location', ['source', 'observation', 'set_digest', 'summary'])
def test_corrupted_retained_provenance(bundle, location):
    state = build(bundle)
    bundle[7].publish(state)
    if location == 'summary':
        path = bundle[4]._path(bundle[2].summary_id)
        data = bundle[2].to_dict()
        data['references'][0]['source_result_digest'] = '0'*64
    else:
        path = Path(bundle[6].path_for(context().expected_source_result_digest))
        data = json.loads(path.read_text())
        if location == 'observation':
            del data['observations'][0]['binding_digest']
        elif location == 'source':
            del data['source_result_id']
        else:
            data['set_binding_digest'] = '0'*64
    path.write_bytes(_canonical(data))
    with pytest.raises(SnapshotError):
        load(bundle, state.state_id)


def test_duplicate_requirement_and_json_member_refuse(bundle):
    state = build(bundle)
    data = state.to_dict()
    data['decisions'].append(data['decisions'][0])
    data['state_id'] = satisfaction._identity(data, 'state_id')
    with pytest.raises(SnapshotError):
        satisfaction.EvidenceSatisfactionState(_canonical(data), bundle[1], (bundle[2],))
    payload = state.payload_json.replace(b'"previous_status":"unresolved"',
        b'"previous_status":"unresolved","previous_status":"unresolved"', 1)
    with pytest.raises(SnapshotError):
        satisfaction.EvidenceSatisfactionState(payload, bundle[1], (bundle[2],))


def test_publication_conflicts_and_no_replace_fallback(bundle):
    state = build(bundle)
    with mock.patch('os.link', side_effect=OSError('unsupported')), \
         mock.patch('os.replace', side_effect=AssertionError('replace')):
        with pytest.raises(SnapshotError):
            bundle[7].publish(state)
    assert not list(bundle[7].base_dir.iterdir())
    bundle[7].publish(state)
    bundle[7]._path('0'*64).write_bytes(state.payload_json)
    with pytest.raises(SnapshotError):
        load(bundle, '0'*64)
    bundle[7]._path(state.state_id).write_bytes(b'{}')
    with pytest.raises(SnapshotError):
        load(bundle, state.state_id)
    with pytest.raises(SnapshotError):
        bundle[7].publish(state)


def test_exact_budgets_and_actual_overflow(bundle, monkeypatch):
    state = build(bundle)
    with monkeypatch.context() as patch:
        patch.setattr(satisfaction, 'MAX_OUTPUT_BYTES', len(state.payload_json))
        assert build(bundle).payload_json == state.payload_json
        patch.setattr(satisfaction, 'MAX_OUTPUT_BYTES', len(state.payload_json)-1)
        with pytest.raises(SnapshotError):
            build(bundle)
    with monkeypatch.context() as patch:
        size = len(state.present().encode())
        patch.setattr(satisfaction, 'MAX_PRESENTATION_BYTES', size)
        state.present()
        patch.setattr(satisfaction, 'MAX_PRESENTATION_BYTES', size-1)
        with pytest.raises(SnapshotError):
            state.present()
    with pytest.raises(SnapshotError):
        build(bundle, (bundle[2],)*9)
    for payload in ({'x':['x']*1025}, {'x':'x'*8193}, {'x':'x'*(2*1024*1024)}):
        with pytest.raises(SnapshotError):
            satisfaction.EvidenceSatisfactionState(_canonical(payload), bundle[1], (bundle[2],))


def test_repository_mutation_and_reordered_dependencies(bundle, tmp_path):
    from models.program import Program
    from state.program_repository import ProgramRepository
    state = build(bundle)
    bundle[7].publish(state)
    repository = ProgramRepository(tmp_path/'programs')
    program = Program(bundle[0].snapshot.program_id, 'Synthetic', scope=bundle[0].snapshot.to_scope())
    repository.create(program)
    program.scope.notes = 'Changed current repository'
    repository.update(program)
    repository.create(Program('synthetic-unrelated', 'Unrelated'))
    for summary in (bundle[1].source_summary, bundle[2]):
        bundle[4]._path(summary.summary_id).write_text(json.dumps(dict(reversed(list(summary.to_dict().items())))))
    assert load(bundle, state.state_id).payload_json == state.payload_json
    with mock.patch('os.open', side_effect=AssertionError('pure read')), \
         mock.patch('builtins.open', side_effect=AssertionError('pure read')):
        assert build(bundle).payload_json == state.payload_json


def test_runtime_boundary(bundle):
    state = build(bundle)
    bundle[7].publish(state)
    forbidden = ('http_get_evidence_adapter', 'controlled_execution', 'live_validation',
        'live_authorization', 'mission_control', 'providers.py', 'requests/', 'requests\\',
        'socket.py', 'credential_resolution', 'live_dynamic_discovery',
        'security_test_case.py', 'testcase_conversion', 'ai_validation.py')
    names = {'consume_observed_links', 'persist_observed_links', 'separate_candidates',
        'SecurityTestCase', 'TestIntent', 'derive_signals', 'hypotheses', 'approval_readiness',
        'build_graph', 'generate_security_test_cases'}
    calls = []
    def trace(frame, event, arg):
        owner = frame.f_locals.get('self')
        bad_class = owner is not None and type(owner).__name__ in ('SecurityTestCase', 'TestIntent')
        discovery = (frame.f_code.co_filename.lower().endswith('dynamic_discovery.py')
                     and frame.f_code.co_name not in {'_sanitize_url', '_authority_carries_credentials'})
        if event == 'call' and (any(p in frame.f_code.co_filename.lower() for p in forbidden)
                or frame.f_code.co_name in names or bad_class or discovery):
            calls.append(frame.f_code.co_name)
            raise AssertionError('forbidden runtime boundary')
    previous = sys.getprofile()
    try:
        sys.setprofile(trace)
        build(bundle).present()
        load(bundle, state.state_id).present()
    finally:
        sys.setprofile(previous)
    assert calls == []  # after-import call trace; not import-absence proof


def test_fresh_process_restart_twice(bundle, tmp_path):
    state = build(bundle)
    bundle[7].publish(state)
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', ESAT_ROOT=str(tmp_path),
        ESAT_PLAN=bundle[1].plan_id, ESAT_SOURCE=bundle[1].source_summary.summary_id,
        ESAT_EVIDENCE=bundle[2].summary_id, ESAT_STATE=state.state_id,
        ESAT_BINDING=json.dumps(bundle[0].binding.to_dict()),
        ESAT_SNAPSHOTS=str(bundle[3].base_dir))
    command = [sys.executable, '-B', str(root/'_phase82b_recovery_offline.py'),
               'pytest', str(root/'tests'/'evidence_satisfaction_replay_worker.py')]
    for run in range(2):
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=60)
        (tmp_path/f'esat-worker-{run}.log').write_text(result.stdout+result.stderr)
        assert result.returncode == 0, result.stdout+result.stderr
        assert 'RECOVERY_NETWORK_ATTEMPTS: 0 []' in result.stdout
        assert (tmp_path/'satisfaction-replayed.json').read_bytes() == state.payload_json
