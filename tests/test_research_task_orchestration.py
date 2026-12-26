"""Synthetic proposal and review checks under the unchanged offline guard."""
import dataclasses
import json
import os
from pathlib import Path
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

import pytest

from agent.offline_snapshots import SnapshotError, SnapshotValidationError, _canonical
import agent.research_task_orchestration as proposals
from tests.test_passive_evidence_satisfaction import bundle, build


def test_review_request_rejects_noncanonical_plan():
    with pytest.raises(SnapshotValidationError, match='canonical proposal plan required'):
        proposals.request_proposal_review(proposal_plan=object(), task_id='0' * 64)


def candidate(bundle):
    return proposals.build_research_proposals(active_context=bundle[0],
        satisfaction_state=build(bundle))


def test_proposals_derive_only_unresolved_evidence_needs(bundle):
    historical = bundle[1].payload_json
    plan = candidate(bundle)
    assert plan.payload_json == candidate(bundle).payload_json
    tasks = plan.to_dict()['tasks']
    assert len(tasks) == 1
    assert tasks[0]['requirement_ids'] == [build(bundle).acquisition_requirements[0].requirement_id]
    assert tasks[0]['status'] == 'proposed'
    assert tasks[0]['execution_ready'] is False
    assert tasks[0]['authorization_implied'] is False
    assert tasks[0]['source_references']
    assert bundle[1].payload_json == historical
    assert plan.present().endswith('STOP\n')


@pytest.mark.parametrize('decision', ['approved', 'rejected'])
def test_explicit_review_remains_non_authorizing(bundle, decision):
    plan = candidate(bundle)
    request = proposals.request_proposal_review(proposal_plan=plan,
        task_id=plan.to_dict()['tasks'][0]['task_id'])
    result = proposals.record_proposal_review(request=request, decision=decision,
        reviewer_reference='synthetic-reviewer', rationale='Synthetic offline review only.')
    assert request.to_dict()['status'] == 'awaiting_approval'
    assert result.to_dict()['status'] == decision
    assert result.to_dict()['request_id'] == request.review_id
    assert result.to_dict()['execution_ready'] is False
    assert result.to_dict()['authorization_implied'] is False
    assert result.present().endswith('STOP\n')


def test_rehashed_proposal_content_change_refuses(bundle):
    plan = candidate(bundle)
    data = plan.to_dict()
    data['tasks'][0]['evidence_objective'] = 'Substituted objective'
    data['tasks'][0]['task_id'] = proposals._identity(data['tasks'][0], 'task_id')
    data['plan_id'] = proposals._identity(data, 'plan_id')
    with pytest.raises(SnapshotError):
        proposals.ResearchProposalPlan(_canonical(data), bundle[0], build(bundle))


def test_rehashed_review_context_substitution_refuses(bundle):
    plan = candidate(bundle)
    request = proposals.request_proposal_review(proposal_plan=plan,
        task_id=plan.to_dict()['tasks'][0]['task_id'])
    result = proposals.record_proposal_review(request=request, decision='approved',
        reviewer_reference='synthetic-reviewer', rationale='Synthetic review only.')
    data = result.to_dict()
    data['context']['program_id'] = 'synthetic-other'
    data['review_id'] = proposals._identity(data, 'review_id')
    with pytest.raises(SnapshotError):
        proposals.ProposalReviewRecord(_canonical(data), plan, request)


def dependencies(bundle, state):
    return dict(satisfaction_store=bundle[7], satisfaction_state_id=state.state_id,
        snapshot_store=bundle[3], designation=bundle[0].binding, summary_store=bundle[4],
        source_summary_id=bundle[1].source_summary.summary_id, plan_store=bundle[5],
        original_plan_id=bundle[1].plan_id, evidence_summary_ids=(bundle[2].summary_id,),
        observed_link_store=bundle[6])


@pytest.fixture
def retained(bundle, tmp_path):
    state = build(bundle)
    bundle[7].publish(state)
    plan = candidate(bundle)
    store = proposals.ResearchProposalStore(tmp_path / 'proposals')
    store.publish_plan(plan)
    request = proposals.request_proposal_review(proposal_plan=plan,
        task_id=plan.to_dict()['tasks'][0]['task_id'])
    store.publish_review(request)
    decision = proposals.record_proposal_review(request=request, decision='approved',
        reviewer_reference='synthetic-reviewer', rationale='Synthetic review only.')
    return store, plan, request, decision, dependencies(bundle, state)


def test_retained_replay_and_immutable_records(retained):
    store, plan, request, decision, deps = retained
    store.publish_review(decision)
    store.publish_review(decision)
    assert store.load_plan(plan.plan_id, **deps).payload_json == plan.payload_json
    for record, terminal in ((request, False), (decision, True)):
        assert store.load_review(record.review_id, request_id=request.review_id,
            terminal=terminal, plan_id=plan.plan_id, **deps).payload_json == record.payload_json
        with pytest.raises(dataclasses.FrozenInstanceError):
            record.payload_json = b'{}'
    assert plan.to_dict()['status'] == 'proposed'
    assert request.to_dict()['status'] == 'awaiting_approval'
    for kind, key in (('plans', plan.plan_id), ('requests', request.review_id),
                      ('decisions', request.review_id)):
        path = store._path(kind, key)
        data = json.loads(path.read_text())
        path.write_text(json.dumps(dict(reversed(list(data.items())))))
    assert store.load_review(decision.review_id, request_id=request.review_id,
        terminal=True, plan_id=plan.plan_id, **deps).payload_json == decision.payload_json


@pytest.mark.parametrize('identical', [True, False])
def test_concurrent_terminal_publication(retained, identical):
    store, plan, request, approved, deps = retained
    rejected = proposals.record_proposal_review(request=request, decision='rejected',
        reviewer_reference='synthetic-reviewer', rationale='Synthetic rejection.')
    records = (approved, approved if identical else rejected)
    def publish(record):
        try:
            store.publish_review(record)
            return record.review_id
        except SnapshotError:
            return None
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(publish, records))
    assert sum(r is not None for r in results) == (2 if identical else 1)
    winner = next(r for r in results if r is not None)
    assert store.load_review(winner, request_id=request.review_id, terminal=True,
        plan_id=plan.plan_id, **deps).review_id == winner
    assert len(list((store.base_dir / 'decisions').glob('*.json'))) == 1


def test_concurrent_identical_plan_publication(retained):
    store, plan, _, _, _ = retained
    with ThreadPoolExecutor(max_workers=3) as executor:
        assert all(p.plan_id == plan.plan_id for p in executor.map(store.publish_plan, (plan,) * 3))


@pytest.mark.parametrize('missing', ['pin', 'snapshot', 'summary', 'evidence_summary',
    'original_plan', 'satisfaction', 'evidence', 'proposal', 'request'])
def test_missing_dependency_refuses(bundle, retained, missing):
    store, plan, request, decision, deps = retained
    store.publish_review(decision)
    paths = dict(pin=bundle[3]._binding_path(bundle[0].binding.operation_id),
        snapshot=bundle[3]._snapshot_path(bundle[0].snapshot.snapshot_id),
        summary=bundle[4]._path(bundle[1].source_summary.summary_id),
        evidence_summary=bundle[4]._path(bundle[2].summary_id),
        original_plan=bundle[5]._path(bundle[1].plan_id),
        satisfaction=bundle[7]._path(plan.satisfaction_state.state_id),
        evidence=Path(bundle[6].path_for(bundle[2].to_dict()['sources'][0]['evidence']['source_result_digest'])),
        proposal=store._path('plans', plan.plan_id), request=store._path('requests', request.review_id))
    paths[missing].unlink()
    with pytest.raises(SnapshotError):
        store.load_review(decision.review_id, request_id=request.review_id,
            terminal=True, plan_id=plan.plan_id, **deps)


@pytest.mark.parametrize('kind', ['plans', 'requests', 'decisions'])
def test_corrupt_stored_record_refuses(retained, kind):
    store, plan, request, decision, deps = retained
    store.publish_review(decision)
    key = plan.plan_id if kind == 'plans' else request.review_id
    store._path(kind, key).write_bytes(b'{}')
    with pytest.raises(SnapshotError):
        store.load_review(decision.review_id, request_id=request.review_id,
            terminal=True, plan_id=plan.plan_id, **deps)


@pytest.mark.parametrize('field', ['plan_id', 'task_id', 'task_content_digest', 'request_id',
    'satisfaction_state_id', 'context', 'status', 'authorization_implied', 'execution_ready',
    'vulnerability_confirmed', 'boundary', 'approval_required', 'policy_version', 'schema_version'])
def test_rehashed_review_tampering(retained, field):
    _, plan, request, decision, _ = retained
    data = decision.to_dict()
    data[field] = 'tampered'
    data['review_id'] = proposals._identity(data, 'review_id')
    with pytest.raises(SnapshotError):
        proposals.ProposalReviewRecord(_canonical(data), plan, request)


@pytest.mark.parametrize('field', ['requirement_ids', 'source_summary_id', 'original_plan_id',
    'source_references', 'required_source_lineage', 'required_scope_context', 'completion_criterion',
    'required_evidence_type', 'capability_description', 'status', 'context', 'satisfaction_state_id'])
def test_rehashed_task_tampering(bundle, field):
    plan = candidate(bundle)
    data = plan.to_dict()
    data['tasks'][0][field] = 'tampered'
    data['tasks'][0]['task_id'] = proposals._identity(data['tasks'][0], 'task_id')
    data['plan_id'] = proposals._identity(data, 'plan_id')
    with pytest.raises(SnapshotError):
        proposals.ResearchProposalPlan(_canonical(data), bundle[0], build(bundle))


@pytest.mark.parametrize('payload', [b'{}', b'[]', b'{', b'\xff', b'{"a":1,"a":2}',
    b'{"a":NaN}', b'{"a":1.2}', b'{"x":' + b'['*9 + b'0' + b']'*9 + b'}'])
def test_malformed_record_refusal(bundle, payload):
    plan = candidate(bundle)
    with pytest.raises(SnapshotError):
        proposals.ResearchProposalPlan(payload, bundle[0], build(bundle))
    with pytest.raises(SnapshotError):
        proposals.ProposalReviewRecord(payload, plan)


@pytest.mark.parametrize('field', ['headers', 'payload', 'authorization', 'cookies', 'priority',
    'severity', 'target', 'method', 'test_intent', 'security_test_case', 'candidate'])
def test_forbidden_fields_refuse(bundle, field):
    plan = candidate(bundle)
    data = plan.to_dict()
    data[field] = 'synthetic'
    data['plan_id'] = proposals._identity(data, 'plan_id')
    with pytest.raises(SnapshotError):
        proposals.ResearchProposalPlan(_canonical(data), bundle[0], build(bundle))


@pytest.mark.parametrize('value', ['Bearer synthetic', 'Cookie: synthetic', 'token=synthetic',
    'api_key=synthetic', 'https://user:pass@alpha.test/'])
def test_credential_syntax_refuses(retained, value):
    request = retained[2]
    with pytest.raises(SnapshotError):
        proposals.record_proposal_review(request=request, decision='approved',
            reviewer_reference='synthetic-reviewer', rationale=value)


@pytest.mark.parametrize('limit', ['MAX_REQUIREMENTS', 'MAX_TASKS', 'MAX_SOURCE_REFERENCES',
    'MAX_ATTACHMENTS', 'MAX_DEPENDENCIES', 'MAX_TASK_BYTES', 'MAX_PLAN_BYTES'])
def test_plan_resource_limits(bundle, monkeypatch, limit):
    monkeypatch.setattr(proposals, limit, 0)
    with pytest.raises(SnapshotError):
        candidate(bundle)


@pytest.mark.parametrize('limit', ['MAX_APPROVAL_RECORDS', 'MAX_REVIEW_BYTES', 'MAX_PRESENTATION_BYTES'])
def test_review_resource_limits(retained, monkeypatch, limit):
    monkeypatch.setattr(proposals, limit, 0)
    with pytest.raises(SnapshotError):
        if limit == 'MAX_PRESENTATION_BYTES':
            retained[3].present()
        else:
            proposals.record_proposal_review(request=retained[2], decision='approved',
                reviewer_reference='synthetic-reviewer', rationale='Synthetic review.')


def test_lowered_exact_size_boundaries(bundle, monkeypatch):
    plan = candidate(bundle)
    for limit, size in (('MAX_PLAN_BYTES', len(plan.payload_json)),
                        ('MAX_PRESENTATION_BYTES', len(plan.present().encode()))):
        with monkeypatch.context() as patch:
            patch.setattr(proposals, limit, size)
            candidate(bundle).present()
            patch.setattr(proposals, limit, size - 1)
            with pytest.raises(SnapshotError):
                candidate(bundle).present()


def test_multitask_dedup_and_provenance(bundle):
    from agent.passive_evidence_satisfaction import build_evidence_satisfaction
    state = build_evidence_satisfaction(active_context=bundle[0], requirement_plan=bundle[1],
        evidence_summaries=())
    plan = proposals.build_research_proposals(active_context=bundle[0], satisfaction_state=state)
    tasks = plan.to_dict()['tasks']
    assert len(tasks) == 2
    assert [t['task_id'] for t in tasks] == sorted(t['task_id'] for t in tasks)
    assert {r for t in tasks for r in t['requirement_ids']} == set(state.to_dict()['acquisition_requirement_ids'])
    refs = {r['reference_id']: r for r in bundle[1].source_summary.to_dict()['references']}
    for task in tasks:
        assert all(refs[r['reference_id']] == r for r in task['source_references'])
    duplicate = build_evidence_satisfaction(active_context=bundle[0], requirement_plan=bundle[1],
        evidence_summaries=(bundle[2], bundle[2]))
    assert proposals.build_research_proposals(active_context=bundle[0],
        satisfaction_state=duplicate).payload_json == candidate(bundle).payload_json
    data = plan.to_dict()
    data['tasks'].append(data['tasks'][0])
    data['plan_id'] = proposals._identity(data, 'plan_id')
    with pytest.raises(SnapshotError):
        proposals.ResearchProposalPlan(_canonical(data), bundle[0], state)


@pytest.mark.parametrize('field', ['program_id', 'snapshot_id', 'scope_fingerprint', 'operation_binding'])
def test_review_context_fields_refuse(retained, field):
    _, plan, request, decision, _ = retained
    data = decision.to_dict()
    data['context'][field] = 'different'
    data['review_id'] = proposals._identity(data, 'review_id')
    with pytest.raises(SnapshotError):
        proposals.ProposalReviewRecord(_canonical(data), plan, request)


def test_invalid_transitions_and_missing_retained_request(retained):
    store, plan, request, decision, _ = retained
    with pytest.raises(SnapshotError):
        proposals.record_proposal_review(request=decision, decision='approved',
            reviewer_reference='synthetic-reviewer', rationale='Synthetic review.')
    for status in ('proposed', 'awaiting_approval', 'authorized', None):
        with pytest.raises(SnapshotError):
            proposals.record_proposal_review(request=request, decision=status,
                reviewer_reference='synthetic-reviewer', rationale='Synthetic review.')
    store._path('requests', request.review_id).unlink()
    with pytest.raises(SnapshotError):
        store.publish_review(decision)


def test_read_only_no_replace_and_repository_isolation(bundle, retained, tmp_path):
    from tests.test_offline_research_presentation import inventory
    from models.program import Program
    from state.program_repository import ProgramRepository
    store, plan, request, decision, deps = retained
    store.publish_review(decision)
    repository = ProgramRepository(tmp_path / 'programs')
    program = Program(bundle[0].snapshot.program_id, 'Synthetic', scope=bundle[0].snapshot.to_scope())
    repository.create(program)
    program.scope.notes = 'Changed current scope'
    repository.update(program)
    repository.create(Program('synthetic-unrelated', 'Unrelated'))
    before = inventory(tmp_path)
    state = build(bundle)
    with mock.patch('os.open', side_effect=AssertionError('read')), \
         mock.patch('builtins.open', side_effect=AssertionError('read')):
        proposals.build_research_proposals(active_context=bundle[0], satisfaction_state=state).present()
    with mock.patch('pathlib.Path.mkdir', side_effect=AssertionError('mkdir')), \
         mock.patch('os.link', side_effect=AssertionError('link')), \
         mock.patch('os.replace', side_effect=AssertionError('replace')):
        assert store.load_review(decision.review_id, request_id=request.review_id, terminal=True,
            plan_id=plan.plan_id, **deps).payload_json == decision.payload_json
    assert inventory(tmp_path) == before
    new_store = proposals.ResearchProposalStore(tmp_path / 'new')
    with mock.patch('os.link', side_effect=OSError('unsupported')), \
         mock.patch('os.replace', side_effect=AssertionError('replace')):
        with pytest.raises(SnapshotError):
            new_store.publish_plan(plan)


def test_runtime_boundaries(bundle, retained):
    store, plan, request, decision, deps = retained
    store.publish_review(decision)
    forbidden = ('http_get_evidence_adapter', 'controlled_execution', 'live_validation',
        'live_authorization', 'mission_control', 'providers.py', 'requests/', 'requests\\',
        'socket.py', 'credential_resolution', 'live_dynamic_discovery', 'security_test_case.py',
        'testcase_conversion', 'ai_validation.py', 'phase31')
    names = {'consume_observed_links', 'persist_observed_links', 'separate_candidates',
        'SecurityTestCase', 'TestIntent', 'derive_signals', 'hypotheses', 'approval_readiness',
        'build_graph', 'generate_security_test_cases', 'generate_candidates', 'generate_test_cases'}
    calls = []
    def trace(frame, event, arg):
        if event == 'call' and (any(p in frame.f_code.co_filename.lower() for p in forbidden)
                or frame.f_code.co_name in names):
            calls.append(frame.f_code.co_name)
            raise AssertionError('forbidden runtime call')
    previous = sys.getprofile()
    try:
        sys.setprofile(trace)
        candidate(bundle).present()
        fresh = proposals.request_proposal_review(proposal_plan=plan, task_id=request.to_dict()['task_id'])
        proposals.record_proposal_review(request=fresh, decision='rejected',
            reviewer_reference='synthetic-reviewer', rationale='Synthetic review.').present()
        store.load_review(decision.review_id, request_id=request.review_id, terminal=True,
            plan_id=plan.plan_id, **deps).present()
    finally:
        sys.setprofile(previous)
    assert calls == []


def test_fresh_process_restart_twice(bundle, retained, tmp_path):
    store, plan, request, decision, _ = retained
    store.publish_review(decision)
    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', RPROP_ROOT=str(tmp_path),
        RPROP_SNAPSHOTS=str(bundle[3].base_dir), RPROP_BINDING=json.dumps(bundle[0].binding.to_dict()),
        RPROP_PLAN=bundle[1].plan_id, RPROP_SOURCE=bundle[1].source_summary.summary_id,
        RPROP_EVIDENCE=bundle[2].summary_id, RPROP_STATE=plan.satisfaction_state.state_id,
        RPROP_PROPOSAL=plan.plan_id, RPROP_REQUEST=request.review_id, RPROP_DECISION=decision.review_id)
    command = [sys.executable, '-B', str(root / '_phase82b_recovery_offline.py'), 'pytest',
               str(root / 'tests' / 'research_proposal_replay_worker.py')]
    for index in range(2):
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=90)
        (tmp_path / f'research-worker-{index}.log').write_text(result.stdout + result.stderr)
        assert result.returncode == 0, result.stdout + result.stderr
        assert 'RECOVERY_NETWORK_ATTEMPTS: 0 []' in result.stdout
        assert (tmp_path / 'research-proposal-replayed.json').read_bytes() == decision.payload_json
