"""Synthetic-only evidence needs; all pytest invocations use the recovery guard."""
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

import agent.passive_evidence_requirements as requirements
import agent.passive_observation_inventory as passive
from agent.offline_research_presentation import ActiveContext
from agent.offline_snapshots import (
    SnapshotError, SnapshotConflictError, SnapshotMissingError, OperationBinding,
    ProgramScopeSnapshot, _canonical,
)
from tests.test_observed_link_research import PROGRAM, KEY, context, record, saved
from tests.test_offline_research_presentation import setup_operation, inventory


@pytest.fixture
def bundle(tmp_path):
    snapshots, pin, snapshot = setup_operation(tmp_path)
    active = ActiveContext.resolve(snapshots, pin)
    links = saved(tmp_path / 'evidence')
    summary = passive.build_passive_summary(active_context=active, observed_link_store=links,
                                            sources=(context(),))
    summaries = passive.PassiveSummaryStore(tmp_path / 'summaries')
    summaries.publish(summary)
    plans = requirements.PassiveResearchPlanStore(tmp_path / 'plans')
    return active, summary, snapshots, summaries, plans, links


def build(bundle):
    return requirements.build_passive_research_plan(active_context=bundle[0], summary=bundle[1])


def load(bundle, plan_id):
    return bundle[4].load(plan_id, snapshot_store=bundle[2], designation=bundle[0].binding,
                          summary_store=bundle[3], summary_id=bundle[1].summary_id)


def test_valid_requirements_identity_provenance_and_immutable_plan(bundle):
    plan = build(bundle)
    source = bundle[1].to_dict()
    gaps = {g['gap_id']: g for g in source['gaps']}
    assert plan.payload_json == build(bundle).payload_json
    assert plan.to_dict()['summary_dependencies'] == [bundle[1].summary_id]
    assert plan.to_dict()['context'] == bundle[0].to_dict()
    assert requirements.ResearchRequirement is requirements.EvidenceRequirement
    assert len(plan.requirements) == len(gaps)
    for requirement in plan.requirements:
        data = requirement.to_dict()
        gap = gaps[data['gap_id']]
        assert data['source_references'] == gap['source_references']
        assert data['subject_id'] == gap['subject_id']
        assert data['deterministic_reason'] == gap['reason']
        assert data['source_summary_id'] == source['summary_id']
        assert data['status'] == 'unresolved'
        assert data['category'] == gap['category']
        assert data['requirement_id'] == requirements._identity(data, 'requirement_id')
        with pytest.raises(dataclasses.FrozenInstanceError):
            requirement.payload_json = b'{}'
    assert plan.source_summary.to_dict()['references'] == source['references']
    for ref in source['references']:
        assert {'program_id', 'snapshot_id', 'scope_fingerprint', 'source_result_id',
                'source_result_digest', 'source_url_digest', 'observation_index',
                'observation_binding_digest', 'set_binding_digest', 'controlled_request_id',
                'bounded_plan_id', 'mission_id', 'authorization_id'} <= ref.keys()
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.payload_json = b'{}'
    with pytest.raises(dataclasses.FrozenInstanceError):
        plan.source_summary = None
    detached = plan.to_dict()
    detached['requirements'].clear()
    assert plan.requirements
    detached = plan.source_summary.to_dict()
    detached['references'].clear()
    assert plan.source_summary.to_dict()['references']
    assert plan.to_dict()['boundary'] == 'STOP'
    assert plan.to_dict()['authorization_implied'] is False
    assert plan.present().endswith('STOP\n')


def test_all_five_categories_multiple_sources_duplicate_designations(bundle):
    active, _, _, _, _, links = bundle
    second_id = 'synthetic-second'
    second_key = hashlib.sha256(second_id.encode()).hexdigest()
    links.save(record(source_result_id=second_id, source_result_digest=second_key))
    second = context(expected_source_result_id=second_id, expected_source_result_digest=second_key)
    empty_id = 'synthetic-empty'
    empty_key = hashlib.sha256(empty_id.encode()).hexdigest()
    links.save(dataclasses.replace(record(urls=(), source_result_id=empty_id,
        source_result_digest=empty_key), truncated=True, set_binding_digest=''))
    empty = context(expected_source_result_id=empty_id, expected_source_result_digest=empty_key)
    def derive(sources):
        summary = passive.build_passive_summary(active_context=active, observed_link_store=links, sources=sources)
        return requirements.build_passive_research_plan(active_context=active, summary=summary)
    one, two = derive((context(), second, empty)), derive((empty, second, context(), second))
    assert one.payload_json == two.payload_json
    structural = set(requirements._RULES) - requirements.SEMANTIC_GAP_CATEGORIES
    semantic = set(requirements._RULES) & requirements.SEMANTIC_GAP_CATEGORIES
    # This plan is derived under the historical retain-all surface policy, which
    # can never emit the classified-only gap vocabulary.
    expected = structural - requirements.CLASSIFIED_SURFACE_GAP_CATEGORIES
    categories = {r.to_dict()['category'] for r in one.requirements}
    assert categories == expected
    # Semantic gap categories require a provenance-bound semantic surface; a
    # purely structural plan must never emit them.
    assert not (categories & semantic)
    assert 'semantic_dependencies' not in one.to_dict()
    assert len(one.requirements) == len(one.source_summary.to_dict()['gaps'])
    for r in one.requirements:
        if r.to_dict()['category'] not in ('no_retained_links', 'source_inventory_truncated'):
            assert len(r.to_dict()['source_references']) == 2
    assert derive((context(), context())).payload_json == build(bundle).payload_json


@pytest.mark.parametrize('variation', ['operation', 'snapshot', 'scope', 'program'])
def test_context_mismatch_and_distinct_operation_identity(bundle, tmp_path, variation):
    active = bundle[0]
    snapshot = active.snapshot
    scope = snapshot.to_scope()
    if variation == 'scope':
        scope.notes = 'Changed scope'
    if variation == 'program':
        scope.program_id = 'synthetic-other-program'
    if variation != 'operation':
        material = _canonical(scope.to_dict())
        snapshot = ProgramScopeSnapshot.capture(program_id=scope.program_id, platform='other',
            scope_json=material, expected_scope_fingerprint=scope_fingerprint(scope),
            origin_kind='explicit-scope-capture', origin_record_id='synthetic-other-snapshot')
    pin = OperationBinding.designate(operation_id='different-operation',
        expected_program_id=snapshot.program_id, expected_platform=snapshot.platform,
        expected_snapshot_id=snapshot.snapshot_id, expected_scope_fingerprint=snapshot.scope_fingerprint)
    other = ActiveContext(pin, snapshot)
    with pytest.raises(SnapshotConflictError):
        requirements.build_passive_research_plan(active_context=other, summary=bundle[1])
    if variation == 'operation':
        summary = passive.build_passive_summary(active_context=other, observed_link_store=bundle[5], sources=(context(),))
        assert summary.to_dict()['gaps'] == bundle[1].to_dict()['gaps']
        plan = requirements.build_passive_research_plan(active_context=other, summary=summary)
        assert {r.requirement_id for r in plan.requirements}.isdisjoint(r.requirement_id for r in build(bundle).requirements)


@pytest.mark.parametrize('bad', [None, {}, (), b'{}', 'summary'])
def test_exact_input_types_required(bundle, bad):
    with pytest.raises(SnapshotError):
        requirements.build_passive_research_plan(active_context=bad, summary=bundle[1])
    with pytest.raises(SnapshotError):
        requirements.build_passive_research_plan(active_context=bundle[0], summary=bad)


def test_subclasses_refused(bundle):
    class OtherSummary(passive.PassiveResearchSummary):
        pass
    with pytest.raises(SnapshotError):
        requirements.build_passive_research_plan(active_context=bundle[0], summary=OtherSummary(bundle[1].payload_json))


@pytest.mark.parametrize('payload', [b'{}', b'{', b'[]', b'{"x":1,"x":1}', b'{"x":NaN}',
    b'{"x":1.2}', b'\xff', b'{"x":' + b'[' * 9 + b'0' + b']' * 9 + b'}', bytearray(b'{}')])
def test_malformed_plan_refused(bundle, payload):
    with pytest.raises(SnapshotError):
        requirements.PassiveResearchPlan(payload, bundle[1])


@pytest.mark.parametrize('location', ['description', 'completion_criterion', 'status', 'gap_id',
    'subject_id', 'source_references', 'source_summary_id', 'category', 'deterministic_reason',
    'context', 'summary_dependencies', 'requirements', 'schema_version', 'policy_version', 'boundary'])
def test_recomputed_digests_cannot_mask_derived_tampering(bundle, location):
    plan = build(bundle)
    data = plan.to_dict()
    req = data['requirements'][0]
    if location == 'context':
        data['context']['operation_binding']['operation_id'] = 'changed-operation'
    elif location == 'summary_dependencies':
        data[location] = ['0' * 64]
    elif location == 'requirements':
        data[location].append(dict(req))
    elif location in ('schema_version', 'policy_version', 'boundary'):
        data[location] = 'changed'
    elif location == 'source_references':
        req[location] = ['0' * 64]
    elif location.endswith('_id'):
        req[location] = '0' * 64
    else:
        req[location] = 'changed'
    req['requirement_id'] = requirements._identity(req, 'requirement_id')
    data['plan_id'] = requirements._identity(data, 'plan_id')
    with pytest.raises(SnapshotError):
        requirements.PassiveResearchPlan(_canonical(data), bundle[1])


@pytest.mark.parametrize('field', ['body', 'headers', 'cookies', 'authorization', 'payload',
                                  'priority', 'attack_instruction', 'unknown'])
def test_unknown_forbidden_fields_refuse_at_both_levels(bundle, field):
    for nested in (False, True):
        data = build(bundle).to_dict()
        (data['requirements'][0] if nested else data)[field] = 'synthetic'
        with pytest.raises(SnapshotError):
            requirements.PassiveResearchPlan(_canonical(data), bundle[1])


@pytest.mark.parametrize('value', ['Bearer synthetic', 'Cookie: synthetic', 'api_key=synthetic',
                                  'token=synthetic', 'https://user:pass@alpha.test/'])
def test_credential_like_values_refused(bundle, value):
    data = build(bundle).to_dict()
    data['requirements'][0]['deterministic_reason'] = value
    with pytest.raises(SnapshotError):
        requirements.PassiveResearchPlan(_canonical(data), bundle[1])
    bundle[5].save(record(mission_id=value))
    with pytest.raises(SnapshotError):
        passive.build_passive_summary(active_context=bundle[0], observed_link_store=bundle[5], sources=(context(),))


@pytest.mark.parametrize('limit', ['MAX_SUMMARIES', 'MAX_GAPS', 'MAX_REQUIREMENTS',
    'MAX_SOURCE_REFERENCES', 'MAX_REFERENCE_ATTACHMENTS', 'MAX_DEPENDENCIES', 'MAX_OUTPUT_BYTES'])
def test_limits_fail_closed(bundle, monkeypatch, limit):
    monkeypatch.setattr(requirements, limit, 0)
    with pytest.raises(SnapshotError):
        build(bundle)


def test_exact_limits_and_bounded_presentation(bundle, monkeypatch):
    plan = build(bundle)
    source = bundle[1].to_dict()
    for name, size in [('MAX_GAPS', len(source['gaps'])), ('MAX_REQUIREMENTS', len(plan.requirements)),
        ('MAX_SOURCE_REFERENCES', len(source['references'])),
        ('MAX_REFERENCE_ATTACHMENTS', sum(len(r.to_dict()['source_references']) for r in plan.requirements)),
        ('MAX_OUTPUT_BYTES', len(plan.payload_json)), ('MAX_PRESENTATION_BYTES', len(plan.present().encode()))]:
        monkeypatch.setattr(requirements, name, size)
    assert build(bundle).payload_json == plan.payload_json
    plan.present()
    monkeypatch.setattr(requirements, 'MAX_PRESENTATION_BYTES', len(plan.present().encode()) - 1)
    with pytest.raises(SnapshotError):
        plan.present()
    monkeypatch.setattr(requirements, 'MAX_OUTPUT_BYTES', len(plan.payload_json) - 1)
    with pytest.raises(SnapshotError):
        build(bundle)


def test_real_source_overflow_and_strict_parser_limits(bundle):
    bundle[5].save(record(urls=tuple(f'https://alpha.test/{i}' for i in range(33))))
    with pytest.raises(SnapshotError):
        passive.build_passive_summary(active_context=bundle[0], observed_link_store=bundle[5], sources=(context(),))
    for data in ({'x': ['x'] * 1025}, {'x': 'x' * 8193}, {'x': 'x' * (2 * 1024 * 1024)}):
        with pytest.raises(SnapshotError):
            requirements.PassiveResearchPlan(_canonical(data), bundle[1])


def test_persistence_idempotence_restart_reordering_key_and_conflict(bundle, tmp_path):
    plan = build(bundle)
    bundle[4].publish(plan)
    before = inventory(tmp_path)
    assert bundle[4].publish(plan).payload_json == plan.payload_json
    assert load(bundle, plan.plan_id).payload_json == plan.payload_json
    assert inventory(tmp_path) == before
    path = bundle[4]._path(plan.plan_id)
    data = plan.to_dict()
    path.write_text(json.dumps(dict(reversed(list(data.items()))), indent=2), encoding='utf-8')
    assert load(bundle, plan.plan_id).payload_json == plan.payload_json
    bundle[4].publish(plan)
    bundle[4]._path('0' * 64).write_bytes(plan.payload_json)
    with pytest.raises(SnapshotError):
        load(bundle, '0' * 64)
    path.write_bytes(b'{}')
    with pytest.raises(SnapshotError):
        load(bundle, plan.plan_id)
    with pytest.raises(SnapshotError):
        bundle[4].publish(plan)


@pytest.mark.parametrize('missing', ['summary', 'snapshot', 'pin'])
def test_missing_independent_dependency_refuses_even_with_in_memory_source(bundle, missing):
    plan = build(bundle)
    bundle[4].publish(plan)
    paths = {'summary': bundle[3]._path(bundle[1].summary_id),
             'snapshot': bundle[2]._snapshot_path(bundle[0].snapshot.snapshot_id),
             'pin': bundle[2]._binding_path(bundle[0].binding.operation_id)}
    paths[missing].unlink()
    with pytest.raises(SnapshotMissingError):
        load(bundle, plan.plan_id)
    # Pure API explicitly needs only its supplied exact immutable records.
    assert build(bundle).payload_json == plan.payload_json


def test_summary_corruption_and_substitution_refuse(bundle):
    plan = build(bundle)
    bundle[4].publish(plan)
    data = bundle[1].to_dict()
    data['gaps'][0]['status'] = 'established'
    data['summary_id'] = passive._id({k: v for k, v in data.items() if k != 'summary_id'})
    bundle[3]._path(bundle[1].summary_id).write_bytes(_canonical(data))
    with pytest.raises(SnapshotError):
        load(bundle, plan.plan_id)


def test_different_retained_summary_and_pin_refuse(bundle, tmp_path):
    plan = build(bundle)
    bundle[4].publish(plan)
    bundle[5].save(record(urls=('https://alpha.test/new',)))
    summary = passive.build_passive_summary(active_context=bundle[0], observed_link_store=bundle[5], sources=(context(),))
    bundle[3].publish(summary)
    with pytest.raises(SnapshotError):
        bundle[4].load(plan.plan_id, snapshot_store=bundle[2], designation=bundle[0].binding,
                       summary_store=bundle[3], summary_id=summary.summary_id)
    snapshots, pin, _ = setup_operation(tmp_path / 'other', operation='other-operation')
    with pytest.raises(SnapshotError):
        bundle[4].load(plan.plan_id, snapshot_store=snapshots, designation=pin,
                       summary_store=bundle[3], summary_id=bundle[1].summary_id)


def test_nested_duplicate_json_member_refuses(bundle):
    plan = build(bundle)
    payload = plan.payload_json.replace(b'"status":"unresolved"',
        b'"status":"unresolved","status":"unresolved"', 1)
    with pytest.raises(SnapshotError):
        requirements.PassiveResearchPlan(payload, bundle[1])


def test_repository_mutation_and_retained_source_reordering(bundle, tmp_path):
    from models.program import Program
    from state.program_repository import ProgramRepository
    plan = build(bundle)
    bundle[4].publish(plan)
    repository = ProgramRepository(tmp_path / 'programs')
    program = Program(PROGRAM, 'Synthetic', scope=bundle[0].snapshot.to_scope())
    repository.create(program)
    program.scope.notes = 'Changed current scope'
    repository.update(program)
    repository.create(Program('synthetic-unrelated', 'Unrelated'))
    bundle[5].save(record(urls=('https://alpha.test/changed',)))
    summary_path = bundle[3]._path(bundle[1].summary_id)
    summary_path.write_text(json.dumps(dict(reversed(list(bundle[1].to_dict().items()))), indent=2), encoding='utf-8')
    assert build(bundle).payload_json == plan.payload_json
    assert load(bundle, plan.plan_id).payload_json == plan.payload_json


def test_read_only_boundaries_absent_store_and_pure_no_reads(bundle, tmp_path):
    plan = build(bundle)
    bundle[4].publish(plan)
    before = inventory(tmp_path)
    with mock.patch('pathlib.Path.mkdir', side_effect=AssertionError('mkdir')), \
         mock.patch('os.makedirs', side_effect=AssertionError('makedirs')), \
         mock.patch('os.replace', side_effect=AssertionError('replace')), \
         mock.patch('os.link', side_effect=AssertionError('link')):
        assert load(bundle, plan.plan_id).payload_json == plan.payload_json
        build(bundle).present()
        absent = requirements.PassiveResearchPlanStore(tmp_path / 'absent')
        with pytest.raises(SnapshotError):
            absent.load(plan.plan_id, snapshot_store=bundle[2], designation=bundle[0].binding,
                        summary_store=bundle[3], summary_id=bundle[1].summary_id)
        with mock.patch('os.open', side_effect=AssertionError('pure read')), \
             mock.patch('builtins.open', side_effect=AssertionError('pure read')):
            build(bundle).present()
    assert inventory(tmp_path) == before


def test_runtime_execution_ai_credentials_discovery_and_network_boundary(bundle):
    plan = build(bundle)
    bundle[4].publish(plan)
    forbidden = ('http_get_evidence_adapter', 'controlled_execution', 'live_validation',
        'live_authorization', 'mission_control', 'providers.py', 'requests/', 'requests\\',
        'socket.py', 'credential_resolution', 'live_dynamic_discovery',
        'security_test_case.py', 'testcase_conversion', 'ai_validation.py')
    forbidden_names = {'consume_observed_links', 'separate_candidates', 'SecurityTestCase',
                       'TestIntent', 'derive_signals', 'hypotheses', 'approval_readiness',
                       'build_graph', 'generate_security_test_cases'}
    calls = []
    def trace(frame, event, arg):
        owner = frame.f_locals.get('self')
        bad_class = owner is not None and type(owner).__name__ in ('SecurityTestCase', 'TestIntent')
        # Canonical admission reuses the pure sanitizer, not discovery execution.
        discovery_call = (frame.f_code.co_filename.lower().endswith('dynamic_discovery.py')
                          and frame.f_code.co_name not in {'_sanitize_url', '_authority_carries_credentials'})
        if event == 'call' and (any(p in frame.f_code.co_filename.lower() for p in forbidden)
            or frame.f_code.co_name in forbidden_names or bad_class or discovery_call):
            calls.append(frame.f_code.co_name)
            raise AssertionError('forbidden runtime boundary')
    previous = sys.getprofile()
    try:
        sys.setprofile(trace)
        assert build(bundle).payload_json == plan.payload_json
        load(bundle, plan.plan_id).present()
    finally:
        sys.setprofile(previous)
    assert calls == []  # trace begins after imports, not an import absence claim


def test_atomic_publication_no_overwrite_fallback_and_concurrency(bundle):
    from concurrent.futures import ThreadPoolExecutor
    plan = build(bundle)
    with mock.patch('os.link', side_effect=OSError('unsupported')), \
         mock.patch('os.replace', side_effect=AssertionError('replace fallback')):
        with pytest.raises(SnapshotError):
            bundle[4].publish(plan)
    assert not list(bundle[4].base_dir.iterdir())
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(bundle[4].publish, [plan] * 8))
    assert all(p.payload_json == plan.payload_json for p in results)
    assert list(bundle[4].base_dir.iterdir()) == [bundle[4]._path(plan.plan_id)]


def cli_args(bundle):
    active = bundle[0]
    return ['--snapshot-root', str(bundle[2].base_dir), '--operation-id', active.binding.operation_id,
        '--program-id', PROGRAM, '--platform', 'other', '--snapshot-id', active.snapshot.snapshot_id,
        '--scope-fingerprint', active.snapshot.scope_fingerprint,
        '--summary-root', str(bundle[3].base_dir), '--summary-id', bundle[1].summary_id]


def test_cli_read_only_build_text_replay_and_value_free_refusals(bundle, tmp_path, capsys):
    plan = build(bundle)
    bundle[4].publish(plan)
    args = cli_args(bundle)
    before = inventory(tmp_path)
    assert requirements.main(args) == 0
    assert capsys.readouterr().out.strip() == plan.to_json()
    assert requirements.main(args + ['--format', 'text']) == 0
    assert capsys.readouterr().out.endswith('STOP\n')
    replay = ['--plan-root', str(bundle[4].base_dir), '--replay-plan-id', plan.plan_id]
    assert requirements.main(args + replay) == 0
    assert capsys.readouterr().out.strip() == plan.to_json()
    for extra in (['--plan-root', str(bundle[4].base_dir)], ['--replay-plan-id', plan.plan_id],
                  ['--summary-id', 'invalid-synthetic-summary']):
        assert requirements.main(args + extra) == 2
        output = capsys.readouterr()
        assert not output.out and 'invalid-synthetic-summary' not in output.err
    assert inventory(tmp_path) == before


def test_fresh_process_guarded_restart_twice(bundle, tmp_path):
    plan = build(bundle)
    bundle[4].publish(plan)
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', EGR_ROOT=str(tmp_path),
        EGR_PLAN_ID=plan.plan_id, EGR_SUMMARY_ID=bundle[1].summary_id,
        EGR_BINDING=json.dumps(bundle[0].binding.to_dict()))
    command = [sys.executable, '-B', str(root / '_phase82b_recovery_offline.py'),
               'pytest', str(root / 'tests' / 'evidence_requirements_replay_worker.py')]
    for run in range(2):
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=60)
        (tmp_path / f'worker-{run}.log').write_text(result.stdout + result.stderr, encoding='utf-8')
        assert result.returncode == 0, result.stdout + result.stderr
        assert 'RECOVERY_NETWORK_ATTEMPTS: 0 []' in result.stdout
        assert (tmp_path / 'requirements-replayed.json').read_bytes() == plan.payload_json
