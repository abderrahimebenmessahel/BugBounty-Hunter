"""Deterministic evidence-need proposals and inert, content-bound review records.

Human-supplied review assertions are not authenticated identities or execution
permission. This module has no acquisition, authorization or dispatch interface.
"""
from dataclasses import dataclass
from pathlib import Path

from agent.offline_snapshots import (
    SnapshotValidationError, SnapshotConflictError, _canonical, _sha, _parse,
    _digest, _string, _read, _publish,
)
from agent.offline_research_presentation import ActiveContext
from agent.passive_evidence_satisfaction import (
    EvidenceSatisfactionState, EvidenceSatisfactionStore, build_evidence_satisfaction,
)

SCHEMA_VERSION = 'research-proposal-v1'
POLICY_VERSION = 'unresolved-evidence-human-review-only-v1'
MAX_REQUIREMENTS = 128
MAX_TASKS = 128
MAX_SOURCE_REFERENCES = 40
MAX_ATTACHMENTS = 512
MAX_DEPENDENCIES = 11
MAX_APPROVAL_RECORDS = 2
MAX_TASK_BYTES = 64 * 1024
MAX_PLAN_BYTES = 2 * 1024 * 1024
MAX_REVIEW_BYTES = 64 * 1024
MAX_PRESENTATION_BYTES = 256 * 1024


def _budget(size, limit):
    if size > limit:
        raise SnapshotValidationError('proposal resource limit exceeded')


def _identity(data, key):
    return _sha(_canonical({k: v for k, v in data.items() if k != key}))


def _boundary():
    return dict(approval_required=True, authorization_implied=False,
                execution_ready=False, vulnerability_confirmed=False, boundary='STOP')


def _validated(active_context, state):
    if type(active_context) is not ActiveContext or type(state) is not EvidenceSatisfactionState:
        raise SnapshotValidationError('canonical context and satisfaction state required')
    checked = build_evidence_satisfaction(active_context=active_context,
        requirement_plan=state.original_plan, evidence_summaries=state.evidence_summaries)
    if checked.payload_json != state.payload_json:
        raise SnapshotConflictError('satisfaction content mismatch')
    return checked


def _derive(active_context, state):
    raw = state.to_dict()
    requirements = state.acquisition_requirements
    _budget(len(requirements), MAX_REQUIREMENTS)
    _budget(3 + len(raw['evidence_summary_ids']), MAX_DEPENDENCIES)
    references = {r['reference_id']: r for r in state.original_plan.source_summary.to_dict()['references']}
    tasks, attachments = {}, 0
    for requirement in requirements:
        need = requirement.to_dict()
        refs = sorted(set(need['source_references']))
        _budget(len(refs), MAX_SOURCE_REFERENCES)
        if any(ref not in references for ref in refs):
            raise SnapshotValidationError('missing source reference')
        task = dict(schema_version=SCHEMA_VERSION, policy_version=POLICY_VERSION,
            context=active_context.to_dict(), satisfaction_state_id=state.state_id,
            original_plan_id=raw['original_plan_id'], source_summary_id=raw['source_summary_id'],
            requirement_ids=[need['requirement_id']], evidence_objective=need['description'],
            completion_criterion=need['completion_criterion'],
            required_evidence_type=need['required_evidence_type'],
            capability_description='Evidence acquisition by a separately authorized process is required.',
            required_scope_context=active_context.snapshot.snapshot_id,
            required_source_lineage=refs, source_references=[references[r] for r in refs],
            status='proposed', **_boundary())
        task['task_id'] = _identity(task, 'task_id')
        _budget(len(_canonical(task)), MAX_TASK_BYTES)
        if task['task_id'] not in tasks:
            attachments += len(refs)
            _budget(attachments, MAX_ATTACHMENTS)
            tasks[task['task_id']] = task
    _budget(len(tasks), MAX_TASKS)
    data = dict(schema_version=SCHEMA_VERSION, policy_version=POLICY_VERSION,
        context=active_context.to_dict(), satisfaction_state_id=state.state_id,
        tasks=[tasks[k] for k in sorted(tasks)], status='proposed', **_boundary())
    data['plan_id'] = _identity(data, 'plan_id')
    _budget(len(_canonical(data)), MAX_PLAN_BYTES)
    return data


@dataclass(frozen=True, slots=True)
class ResearchProposalPlan:
    payload_json: bytes
    active_context: ActiveContext
    satisfaction_state: EvidenceSatisfactionState

    def __post_init__(self):
        data = _parse(self.payload_json, MAX_PLAN_BYTES)
        state = _validated(self.active_context, self.satisfaction_state)
        expected = _derive(self.active_context, state)
        if _canonical(data) != _canonical(expected):
            raise SnapshotValidationError('proposal schema, derivation or provenance mismatch')
        object.__setattr__(self, 'payload_json', _canonical(expected))
        object.__setattr__(self, 'satisfaction_state', state)

    @property
    def plan_id(self):
        return self.to_dict()['plan_id']

    def to_dict(self):
        return _parse(self.payload_json, MAX_PLAN_BYTES)

    def present(self):
        text = ('RESEARCH PROPOSALS — HUMAN REVIEW ONLY\n' + self.payload_json.decode()
                + '\nApproval is not authorization. No acquisition or execution. STOP\n')
        _budget(len(text.encode()), MAX_PRESENTATION_BYTES)
        return text


def build_research_proposals(*, active_context, satisfaction_state):
    state = _validated(active_context, satisfaction_state)
    return ResearchProposalPlan(_canonical(_derive(active_context, state)), active_context, state)


def _review_data(plan, task_id, status, reviewer, rationale, request_id):
    _digest(task_id)
    tasks = {t['task_id']: t for t in plan.to_dict()['tasks']}
    if task_id not in tasks:
        raise SnapshotConflictError('task is not in exact proposal plan')
    if status not in ('awaiting_approval', 'approved', 'rejected'):
        raise SnapshotValidationError('unsupported review state')
    if status == 'awaiting_approval':
        if reviewer != '' or rationale != '' or request_id is not None:
            raise SnapshotValidationError('review request must not imply a decision')
    else:
        _string(reviewer, identifier=True)
        _string(rationale, nonempty=True)
        _digest(request_id)
    data = dict(schema_version=SCHEMA_VERSION, policy_version=POLICY_VERSION,
        plan_id=plan.plan_id, task_id=task_id, task_content_digest=_sha(_canonical(tasks[task_id])),
        context=plan.active_context.to_dict(), satisfaction_state_id=plan.satisfaction_state.state_id,
        status=status, reviewer_reference=reviewer, rationale=rationale,
        request_id=request_id, **_boundary())
    data['review_id'] = _identity(data, 'review_id')
    _budget(len(_canonical(data)), MAX_REVIEW_BYTES)
    return data


@dataclass(frozen=True, slots=True)
class ProposalReviewRecord:
    payload_json: bytes
    proposal_plan: ResearchProposalPlan
    request: object = None

    def __post_init__(self):
        if type(self.proposal_plan) is not ResearchProposalPlan:
            raise SnapshotValidationError('canonical proposal plan required')
        plan = ResearchProposalPlan(self.proposal_plan.payload_json,
            self.proposal_plan.active_context, self.proposal_plan.satisfaction_state)
        data = _parse(self.payload_json, MAX_REVIEW_BYTES)
        status = data.get('status')
        if status == 'awaiting_approval':
            if self.request is not None:
                raise SnapshotValidationError('request cannot have an ancestor')
            _budget(1, MAX_APPROVAL_RECORDS)
        else:
            _budget(2, MAX_APPROVAL_RECORDS)
            if type(self.request) is not ProposalReviewRecord or self.request.request is not None:
                raise SnapshotValidationError('explicit review request required')
            request = ProposalReviewRecord(self.request.payload_json, plan)
            if (request.to_dict()['status'] != 'awaiting_approval'
                    or data.get('request_id') != request.review_id
                    or data.get('task_id') != request.to_dict()['task_id']):
                raise SnapshotConflictError('review request binding mismatch')
        expected = _review_data(plan, data.get('task_id'), status,
            data.get('reviewer_reference'), data.get('rationale'), data.get('request_id'))
        if _canonical(data) != _canonical(expected):
            raise SnapshotValidationError('review content or context binding mismatch')
        object.__setattr__(self, 'payload_json', _canonical(expected))
        object.__setattr__(self, 'proposal_plan', plan)

    @property
    def review_id(self):
        return self.to_dict()['review_id']

    def to_dict(self):
        return _parse(self.payload_json, MAX_REVIEW_BYTES)

    def present(self):
        text = self.payload_json.decode() + '\nLocal review assertion; not authenticated authority. STOP\n'
        _budget(len(text.encode()), MAX_PRESENTATION_BYTES)
        return text


def request_proposal_review(*, proposal_plan, task_id):
    if type(proposal_plan) is not ResearchProposalPlan:
        raise SnapshotValidationError('canonical proposal plan required')
    return ProposalReviewRecord(_canonical(_review_data(proposal_plan, task_id,
        'awaiting_approval', '', '', None)), proposal_plan)


def record_proposal_review(*, request, decision, reviewer_reference, rationale):
    if type(request) is not ProposalReviewRecord or request.to_dict()['status'] != 'awaiting_approval':
        raise SnapshotValidationError('review request required')
    if decision not in ('approved', 'rejected'):
        raise SnapshotValidationError('explicit terminal decision required')
    data = _review_data(request.proposal_plan, request.to_dict()['task_id'], decision,
        reviewer_reference, rationale, request.review_id)
    return ProposalReviewRecord(_canonical(data), request.proposal_plan, request)


@dataclass(frozen=True, slots=True)
class _StoredRecord:
    payload_json: bytes

    def __post_init__(self):
        _parse(self.payload_json, MAX_PLAN_BYTES)

    def to_dict(self):
        return _parse(self.payload_json, MAX_PLAN_BYTES)


class ResearchProposalStore:
    """Explicit publication; replay independently resolves the retained chain.

    A request has a single create-if-absent terminal slot. Contradictory decisions
    cannot both publish successfully, even when their content identities differ.
    There is no multi-record transaction or authenticated reviewer identity.
    """
    def __init__(self, base_dir):
        self.base_dir = Path(base_dir)

    def _path(self, kind, identity):
        if kind not in ('plans', 'requests', 'decisions'):
            raise SnapshotValidationError('unsupported record namespace')
        _digest(identity)
        return self.base_dir / kind / (identity + '.json')

    def publish_plan(self, plan):
        if type(plan) is not ResearchProposalPlan:
            raise SnapshotValidationError('canonical proposal plan required')
        plan = ResearchProposalPlan(plan.payload_json, plan.active_context, plan.satisfaction_state)
        _publish(self._path('plans', plan.plan_id), _StoredRecord(plan.payload_json))
        return plan

    def publish_review(self, review):
        if type(review) is not ProposalReviewRecord:
            raise SnapshotValidationError('canonical review required')
        review = ProposalReviewRecord(review.payload_json, review.proposal_plan, review.request)
        plan = review.proposal_plan
        retained = _read(self._path('plans', plan.plan_id), _StoredRecord)
        if _canonical(retained.to_dict()) != plan.payload_json:
            raise SnapshotConflictError('retained proposal mismatch')
        if review.request is None:
            path = self._path('requests', review.review_id)
        else:
            retained = _read(self._path('requests', review.request.review_id), _StoredRecord)
            if _canonical(retained.to_dict()) != review.request.payload_json:
                raise SnapshotConflictError('retained review request mismatch')
            path = self._path('decisions', review.request.review_id)
        _publish(path, _StoredRecord(review.payload_json))
        return review

    def load_plan(self, plan_id, *, satisfaction_store, satisfaction_state_id,
                  snapshot_store, designation, summary_store, source_summary_id,
                  plan_store, original_plan_id, evidence_summary_ids, observed_link_store):
        if type(satisfaction_store) is not EvidenceSatisfactionStore:
            raise SnapshotValidationError('canonical satisfaction store required')
        active = ActiveContext.resolve(snapshot_store, designation)
        state = satisfaction_store.load(satisfaction_state_id, snapshot_store=snapshot_store,
            designation=designation, summary_store=summary_store, source_summary_id=source_summary_id,
            plan_store=plan_store, original_plan_id=original_plan_id,
            evidence_summary_ids=evidence_summary_ids, observed_link_store=observed_link_store)
        record = _read(self._path('plans', plan_id), _StoredRecord)
        plan = ResearchProposalPlan(record.payload_json, active, state)
        if plan.plan_id != plan_id:
            raise SnapshotConflictError('proposal key mismatch')
        return plan

    def load_review(self, review_id, *, request_id, terminal, plan_id, **dependencies):
        if type(terminal) is not bool:
            raise SnapshotValidationError('explicit review stage required')
        _digest(review_id)
        plan = self.load_plan(plan_id, **dependencies)
        record = _read(self._path('requests', request_id), _StoredRecord)
        request = ProposalReviewRecord(record.payload_json, plan)
        if request.review_id != request_id:
            raise SnapshotConflictError('request key mismatch')
        review = request
        if terminal:
            record = _read(self._path('decisions', request_id), _StoredRecord)
            review = ProposalReviewRecord(record.payload_json, plan, request)
        if review.review_id != review_id:
            raise SnapshotConflictError('review identity mismatch')
        return review
