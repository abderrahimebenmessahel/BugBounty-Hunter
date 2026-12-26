"""Offline retained-evidence consistency and sufficiency; presentation -> STOP.

Original requirements stay immutable/unresolved. This derived immutable envelope
records decisions and references remaining EvidenceRequirements as abstract
acquisition needs, not collection actions. Only no_retained_links can be
established by this link-only model. Behavioral and omitted-coverage evidence
remain unresolved. Digests establish local consistency, not authenticity.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from agent.offline_snapshots import (
    OperationBinding, SnapshotError, SnapshotConflictError, SnapshotCorruptError,
    SnapshotValidationError, SnapshotStore, _canonical, _sha, _parse, _digest,
    _read, _publish,
)
from agent.offline_research_presentation import ActiveContext
from agent.observed_link_consumer import ObservedLinkConsumerError
from agent.passive_observation_inventory import PassiveResearchSummary, PassiveSummaryStore, _EvidenceRecord
from agent.passive_evidence_requirements import (
    PassiveResearchPlan, PassiveResearchPlanStore, EvidenceRequirement,
    build_passive_research_plan, _source,
)
from agent.observed_links import ObservedLinkStore

SCHEMA_VERSION = 'passive-evidence-satisfaction-v1'
POLICY_VERSION = 'exact-retained-source-structural-presence-v1'
MAX_REQUIREMENTS = 128
MAX_EVIDENCE_SUMMARIES = 8
MAX_EVIDENCE_REFERENCES = 320
MAX_DECISIONS = 128
MAX_DEPENDENCIES = 10  # original plan + original summary + eight evidence summaries
MAX_ATTACHMENTS = 512
MAX_PLAN_SIZE = 128
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_PRESENTATION_BYTES = 256 * 1024


def _refuse(message):
    raise SnapshotValidationError(message)


def _budget(size, limit, name):
    if size > limit:
        _refuse(name + ' budget exceeded')


def _identity(data, field):
    return _sha(_canonical({k: v for k, v in data.items() if k != field}))


def _lineage(evidence):
    # All provenance labels participate; neither URL-only nor digest-only.
    return {k: v for k, v in evidence.items()
            if k not in ('observations', 'truncated', 'set_binding_digest')}


def _inputs(active_context, requirement_plan, evidence_summaries):
    if type(requirement_plan) is not PassiveResearchPlan:
        _refuse('canonical original requirement plan required')
    active, source, _ = _source(active_context, requirement_plan.source_summary)
    original = PassiveResearchPlan(requirement_plan.payload_json, source)
    if type(evidence_summaries) is not tuple:
        _refuse('bounded explicit evidence summary tuple required')
    _budget(len(evidence_summaries), MAX_EVIDENCE_SUMMARIES, 'evidence summary')
    summaries, sources = {}, {}
    original_sources = {s['evidence']['source_result_digest']: s
                        for s in original.source_summary.to_dict()['sources']}
    references = 0
    for summary in evidence_summaries:
        _, summary, data = _source(active, summary)
        if summary.summary_id in summaries:
            continue  # identical duplicate reference; no provenance loss
        summaries[summary.summary_id] = summary
        references += len(data['references'])
        _budget(references, MAX_EVIDENCE_REFERENCES, 'evidence reference')
        for source in data['sources']:
            key = source['evidence']['source_result_digest']
            if key in original_sources:
                old = original_sources[key]
                if (source['designation'] != old['designation']
                        or _lineage(source['evidence']) != _lineage(old['evidence'])):
                    raise SnapshotConflictError('same source key with different lineage')
            if key in sources and sources[key] != source:
                raise SnapshotConflictError('conflicting evidence designation')
            sources[key] = source
    _budget(2 + len(summaries), MAX_DEPENDENCIES, 'dependency')
    return active, original, tuple(summaries[k] for k in sorted(summaries))


def _derive(active, original, summaries):
    requirements = original.requirements
    _budget(len(requirements), MAX_REQUIREMENTS, 'requirement')
    _budget(len(requirements), MAX_DECISIONS, 'decision')
    source = original.source_summary.to_dict()
    original_refs = {r['reference_id']: r for r in source['references']}
    original_sources = {s['evidence']['source_result_digest']: s for s in source['sources']}
    candidates = []
    for summary in summaries:
        raw = summary.to_dict()
        for ref in raw['references']:
            if ref['observation_index'] is not None:
                candidates.append((raw, ref))
    decisions, unresolved, attachments = [], [], 0
    for requirement in requirements:
        r = requirement.to_dict()
        matches = []
        if r['category'] == 'no_retained_links':
            for ref_id in r['source_references']:
                old_ref = original_refs[ref_id]
                old = original_sources[old_ref['source_result_digest']]
                for raw, ref in candidates:
                    if ref['source_result_digest'] != old_ref['source_result_digest']:
                        continue
                    new = next(s for s in raw['sources'] if s['evidence']['source_result_digest'] == ref['source_result_digest'])
                    if (new['designation'] != old['designation']
                            or _lineage(new['evidence']) != _lineage(old['evidence'])):
                        raise SnapshotConflictError('same source key with different lineage')
                    # Presence is structural evidence only; it says nothing about
                    # behavior, completeness, eligibility for execution or truth.
                    matches.append({'summary_id': raw['summary_id'],
                                    'reference_id': ref['reference_id'],
                                    'evidence_identity': _sha(_canonical(new['evidence']))})
        matches = sorted(matches, key=lambda m: (m['summary_id'], m['reference_id']))
        attachments += len(matches) + len(r['source_references'])
        _budget(attachments, MAX_ATTACHMENTS, 'reference attachment')
        status = 'satisfied' if matches else 'unresolved'
        if not matches:
            unresolved.append(r['requirement_id'])
        reason = ('retained_same_lineage_structural_observations' if matches else
                  'coverage_not_established' if r['category'] == 'source_inventory_truncated' else
                  'structural_observations_not_established' if r['category'] == 'no_retained_links' else
                  'link_model_cannot_establish_behavior_or_response_type')
        decision = dict(requirement_id=r['requirement_id'], source_summary_id=source['summary_id'],
                        previous_status='unresolved', resulting_status=status,
                        source_references=r['source_references'], evidence_references=matches,
                        deterministic_reason=reason)
        decision['decision_id'] = _identity(decision, 'decision_id')
        decisions.append(decision)
    _budget(len(unresolved), MAX_PLAN_SIZE, 'plan size')
    data = dict(schema_version=SCHEMA_VERSION, policy_version=POLICY_VERSION,
                context=active.to_dict(), original_plan_id=original.plan_id,
                source_summary_id=source['summary_id'],
                evidence_summary_ids=[s.summary_id for s in summaries], decisions=decisions,
                acquisition_requirement_ids=unresolved,
                approval_required=True, authorization_implied=False,
                execution_ready=False, vulnerability_confirmed=False, boundary='STOP')
    data['state_id'] = _identity(data, 'state_id')
    _budget(len(_canonical(data)), MAX_OUTPUT_BYTES, 'serialized state')
    return data


@dataclass(frozen=True, slots=True)
class EvidenceSatisfactionState:
    """State decisions and bounded remaining-needs plan in one immutable record.

    Dependencies supply full provenance including every observation/set binding.
    Constructor rederives every decision: a rehashed assertion cannot satisfy.
    """
    payload_json: bytes
    original_plan: PassiveResearchPlan
    evidence_summaries: tuple

    def __post_init__(self):
        data = _parse(self.payload_json, MAX_OUTPUT_BYTES)
        if type(self.original_plan) is not PassiveResearchPlan:
            _refuse('canonical original plan required')
        from agent.offline_snapshots import OperationBinding, ProgramScopeSnapshot
        raw = self.original_plan.source_summary.to_dict()
        active = ActiveContext(OperationBinding(_canonical(raw['binding'])),
                               ProgramScopeSnapshot(_canonical(raw['snapshot'])))
        active, original, summaries = _inputs(active, self.original_plan, self.evidence_summaries)
        expected = _derive(active, original, summaries)
        if _canonical(data) != _canonical(expected):
            _refuse('state schema, provenance, transition or derivation mismatch')
        object.__setattr__(self, 'payload_json', _canonical(expected))
        object.__setattr__(self, 'original_plan', original)
        object.__setattr__(self, 'evidence_summaries', summaries)

    @property
    def state_id(self):
        return self.to_dict()['state_id']

    def to_dict(self):
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)

    @property
    def acquisition_requirements(self):
        ids = set(self.to_dict()['acquisition_requirement_ids'])
        return tuple(r for r in self.original_plan.requirements if r.requirement_id in ids)

    def to_json(self):
        return self.payload_json.decode('utf-8')

    def present(self):
        lines = ['PASSIVE EVIDENCE SATISFACTION / ABSTRACT EVIDENCE NEEDS',
                 'Research requirements are not permission; satisfaction is not vulnerability confirmation.',
                 self.to_json()]
        for requirement in self.acquisition_requirements:
            lines.append('Evidence needed: ' + _canonical(requirement.to_dict()).decode())
        lines.append('Content-keyed dependencies preserve provenance. Digests are not authenticity. STOP')
        text = '\n'.join(lines) + '\n'
        _budget(len(text.encode()), MAX_PRESENTATION_BYTES, 'presentation')
        return text


def build_evidence_satisfaction(*, active_context, requirement_plan,
                                evidence_summaries=()) -> EvidenceSatisfactionState:
    """Pure evaluation of validated retained summaries. No files or collection."""
    active, original, summaries = _inputs(active_context, requirement_plan, evidence_summaries)
    return EvidenceSatisfactionState(_canonical(_derive(active, original, summaries)), original, summaries)


@dataclass(frozen=True, slots=True)
class _StoredState:
    payload_json: bytes

    def __post_init__(self):
        _parse(self.payload_json, MAX_OUTPUT_BYTES)

    def to_dict(self):
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)


class EvidenceSatisfactionStore:
    """Explicit immutable publication, independent retained dependencies on replay.

    Current ObservedLinkStore bytes must still match the evidence-summary pin.
    That older store is replaceable; replacement/missing evidence refuses rather
    than silently selecting newer evidence. Original summary is historical.
    """
    def __init__(self, base_dir):
        self.base_dir = Path(base_dir)

    def _path(self, state_id):
        _digest(state_id)
        return self.base_dir / (state_id + '.json')

    def publish(self, state):
        if type(state) is not EvidenceSatisfactionState:
            _refuse('canonical satisfaction state required')
        state = EvidenceSatisfactionState(state.payload_json, state.original_plan, state.evidence_summaries)
        _publish(self._path(state.state_id), _StoredState(state.payload_json))
        return state

    def load(self, state_id, *, snapshot_store, designation, summary_store,
             source_summary_id, plan_store, original_plan_id, evidence_summary_ids,
             observed_link_store):
        if (type(summary_store) is not PassiveSummaryStore
                or type(plan_store) is not PassiveResearchPlanStore
                or type(observed_link_store) is not ObservedLinkStore
                or type(evidence_summary_ids) is not tuple):
            _refuse('canonical retained stores and bounded explicit identities required')
        _budget(len(evidence_summary_ids), MAX_EVIDENCE_SUMMARIES, 'evidence summary')
        active = ActiveContext.resolve(snapshot_store, designation)
        original = plan_store.load(original_plan_id, snapshot_store=snapshot_store,
            designation=designation, summary_store=summary_store, summary_id=source_summary_id)
        summaries = []
        for key in sorted(set(evidence_summary_ids)):
            _digest(key)
            summary = summary_store.load(key, active_context=active)
            for source in summary.to_dict()['sources']:
                evidence = source['evidence']
                try:
                    retained = _read(Path(observed_link_store.path_for(evidence['source_result_digest'])), _EvidenceRecord)
                except (ValueError, TypeError, KeyError) as exc:
                    if isinstance(exc, SnapshotError):
                        raise
                    raise SnapshotCorruptError('retained evidence validation failed') from None
                if _canonical(retained.evidence.to_dict()) != _canonical(evidence):
                    raise SnapshotConflictError('retained evidence differs from content pin')
            summaries.append(summary)
        expected = build_evidence_satisfaction(active_context=active,
            requirement_plan=original, evidence_summaries=tuple(summaries))
        record = _read(self._path(state_id), _StoredState)
        state = EvidenceSatisfactionState(record.payload_json, original, tuple(summaries))
        if state.state_id != state_id:
            raise SnapshotCorruptError('state key mismatch')
        if state.payload_json != expected.payload_json:
            raise SnapshotConflictError('state dependency mismatch')
        return state
