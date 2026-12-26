"""Deterministic evidence needs from a pinned passive summary; presentation -> STOP.

No collection actions, satisfaction decisions, priority, approval or execution.
A plan retains one content-addressed summary dependency, not a nested copy of
its envelope. Replay requires both the independently designated retained pin
and retained summary. Shared parser/storage caps are never enlarged.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys

from agent.offline_snapshots import (
    OperationBinding, SnapshotStore, SnapshotError, SnapshotValidationError,
    SnapshotConflictError, SnapshotCorruptError, _canonical, _sha, _parse,
    _keys, _digest, _read, _publish,
)
from agent.offline_research_presentation import ActiveContext
from agent.passive_observation_inventory import PassiveResearchSummary, PassiveSummaryStore

SCHEMA_VERSION = 'passive-evidence-requirements-v1'
POLICY_VERSION = 'retained-gap-evidence-needs-v1'
MAX_SUMMARIES = 1
MAX_GAPS = 128
MAX_REQUIREMENTS = 128
MAX_SOURCE_REFERENCES = 40  # eight source-level + 32 observation-level references
MAX_REFERENCE_ATTACHMENTS = 512
MAX_DEPENDENCIES = 1  # the source summary; no invented requirement dependencies
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_PRESENTATION_BYTES = 256 * 1024

# Fixed evidence descriptions, never instructions for collecting that evidence.
_RULES = {
    'method_behavior_unavailable': (
        'request_method_behavior',
        'Evidence establishing the observed resource\'s request-method behavior is unavailable.',
        'Retained evidence establishes request-method behavior for the referenced resource.'),
    'parameter_behavior_unavailable': (
        'parameter_behavior',
        'Evidence of parameter behavior beyond presence in a retained URL is unavailable.',
        'Retained evidence establishes behavior beyond the referenced parameter names\' presence.'),
    'resource_type_unavailable': (
        'resource_response_type',
        'Evidence establishing resource or response type is unavailable.',
        'Retained evidence establishes resource or response type for the referenced resource.'),
    'no_retained_links': (
        'structural_resource_evidence',
        'Additional retained evidence representing structural resources is missing.',
        'Retained evidence represents structural resources for the referenced source.'),
    'source_inventory_truncated': (
        'source_coverage_evidence',
        'The retained source inventory has explicitly incomplete coverage.',
        'Retained evidence establishes the coverage omitted by the referenced truncated inventory.'),
    # Surface-selection gaps from the classified navigable surface
    # (asset-classified-v1).  Both are honest evidence needs, not policy
    # complaints: an excluded subresource or a deferred endpoint pair is
    # structure the retained evidence does not establish.
    'static_assets_excluded_from_research_surface': (
        'document_subresource_relevance',
        'Evidence establishing that an excluded page subresource is relevant to the security research surface is unavailable.',
        'Retained or admitted evidence establishes research relevance for the referenced excluded subresources.'),
    'pairwise_relationship_budget_deferred': (
        'endpoint_relationship_structure',
        'Evidence establishing host, origin or path-family structure for endpoint pairs the bounded pairwise pass deferred is unavailable.',
        'Retained or admitted evidence establishes the deferred endpoint-relationship structure.'),
    # Semantic gap classes (Grand Integration Phase).  These extend the same
    # requirement vocabulary so that a structural observation which cannot
    # establish a security semantic becomes an explicit evidence need instead
    # of a fabricated claim.  Derived from the Phase 40 pattern vocabulary.
    'object_identity_unavailable': (
        'object_identifier_semantics',
        'Evidence establishing whether the observed parameter identifies a resource object is unavailable.',
        'Retained or admitted evidence establishes object-identifier semantics for the referenced parameter.'),
    'principal_context_unavailable': (
        'principal_pair_semantics',
        'Evidence establishing the principal pair context for the referenced parameter is unavailable.',
        'Retained or admitted evidence establishes principal-pair semantics for the referenced parameter.'),
    'resource_relationship_unavailable': (
        'resource_relationship_semantics',
        'Evidence establishing resource-relationship semantics for the referenced parameter is unavailable.',
        'Retained or admitted evidence establishes resource-relationship semantics for the referenced parameter.'),
    'authorization_context_unavailable': (
        'authorization_context_semantics',
        'Evidence establishing authorization context for the referenced resource is unavailable.',
        'Retained or admitted evidence establishes authorization context for the referenced resource.'),
    'duplicate_parameter_semantics_unavailable': (
        'duplicate_parameter_semantics',
        'Evidence establishing duplicate-parameter handling behavior for the referenced parameter is unavailable.',
        'Retained or admitted evidence establishes duplicate-parameter semantics for the referenced parameter.'),
    'request_representation_unavailable': (
        'request_representation',
        'Evidence establishing the full request representation for the referenced endpoint is unavailable.',
        'Retained or admitted evidence establishes the request representation for the referenced endpoint.'),
}

# Categories produced by the semantic evidence binding producer.  Structural
# categories come from the passive summary; semantic categories come from the
# provenance-bound semantic surface.  Both produce the same EvidenceRequirement.
SEMANTIC_GAP_CATEGORIES = frozenset({
    'object_identity_unavailable', 'principal_context_unavailable',
    'resource_relationship_unavailable', 'authorization_context_unavailable',
    'duplicate_parameter_semantics_unavailable', 'request_representation_unavailable',
})

# Structural categories that the historical ``retain-all-v1`` surface policy can
# never emit: they describe the asset classification and bounded pairwise pass
# of the ``asset-classified-v1`` policy.  A plan derived under retain-all must
# not contain them, so tests and callers must not expect the full structural
# vocabulary from every policy.
CLASSIFIED_SURFACE_GAP_CATEGORIES = frozenset({
    'static_assets_excluded_from_research_surface',
    'pairwise_relationship_budget_deferred',
})


def _refuse(message):
    raise SnapshotValidationError(message)


def _budget(size, limit, name):
    if size > limit:
        _refuse(name + ' budget exceeded')


def _identity(data, field):
    return _sha(_canonical({k: v for k, v in data.items() if k != field}))


def _identity_token(value, name):
    """Validate a content-derived surface identity token (not a record digest)."""
    if type(value) is not str or not value:
        _refuse(name + ' required')
    if len(value) > 64 or not all(c.islower() or c.isdigit() or c == '-' for c in value):
        _refuse('noncanonical ' + name)


@dataclass(frozen=True, slots=True)
class EvidenceRequirement:
    """One evidence need, also the research requirement; not an executable task.

    Source references resolve through source_summary_id to the canonical full
    provenance, including pinned context and inert historical labels.
    """
    payload_json: bytes

    def __post_init__(self):
        data = _parse(self.payload_json, MAX_OUTPUT_BYTES)
        _keys(data, {'requirement_id', 'schema_version', 'policy_version',
                    'source_summary_id', 'gap_id', 'subject_id', 'category',
                    'required_evidence_type', 'description', 'completion_criterion',
                    'deterministic_reason', 'source_references', 'status'})
        if (data['schema_version'] != SCHEMA_VERSION or data['policy_version'] != POLICY_VERSION
                or data['status'] != 'unresolved' or type(data['category']) is not str
                or data['category'] not in _RULES):
            _refuse('requirement policy mismatch')
        for name in ('requirement_id', 'source_summary_id'):
            _digest(data[name])
        if data['category'] in SEMANTIC_GAP_CATEGORIES:
            # Semantic gaps anchor on provenance-bound surface identities (e.g.
            # "sgap-<sha16>", "param-<sha16>"), not on retained-record digests.
            # The binding to retained evidence is carried by source_references,
            # which remain strict digests, and by the plan's semantic_dependencies.
            for name in ('gap_id', 'subject_id'):
                _identity_token(data[name], name)
        else:
            for name in ('gap_id', 'subject_id'):
                _digest(data[name])
        refs = data['source_references']
        if type(refs) is not list or not refs:
            _refuse('nonempty source references required')
        _budget(len(refs), MAX_SOURCE_REFERENCES, 'source reference')
        for ref in refs:
            _digest(ref)
        if refs != sorted(set(refs)):
            _refuse('noncanonical source references')
        if type(data['deterministic_reason']) is not str or not data['deterministic_reason']:
            _refuse('gap reason required')
        expected = _RULES[data['category']]
        if tuple(data[k] for k in ('required_evidence_type', 'description', 'completion_criterion')) != expected:
            _refuse('evidence description mismatch')
        if data['requirement_id'] != _identity(data, 'requirement_id'):
            _refuse('requirement identity mismatch')
        object.__setattr__(self, 'payload_json', _canonical(data))

    def to_dict(self):
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)

    @property
    def requirement_id(self):
        return self.to_dict()['requirement_id']


# Semantic equivalence is intentional; do not create a second task abstraction.
ResearchRequirement = EvidenceRequirement


def _source(active_context, summary):
    if type(active_context) is not ActiveContext or type(summary) is not PassiveResearchSummary:
        _refuse('exact active context and passive summary required')
    active = ActiveContext(active_context.binding, active_context.snapshot)
    summary = PassiveResearchSummary(summary.payload_json)  # full source rederivation
    data = summary.to_dict()
    if (data['context'] != active.to_dict() or data['binding'] != active.binding.to_dict()
            or data['snapshot'] != active.snapshot.to_dict()):
        raise SnapshotConflictError('summary context mismatch')
    return active, summary, data


def _semantic_gap_dicts(semantic_surface):
    """Normalize a provenance-bound semantic surface's gaps to requirement input.

    Returns () when no surface is supplied, so plans built without semantic
    gaps stay byte-identical to their pre-semantic form.
    """
    if semantic_surface is None:
        return ()
    from agent.attack_surface_intelligence import SemanticSurfaceGraph
    if type(semantic_surface) is not SemanticSurfaceGraph:
        _refuse('canonical semantic surface required')
    return tuple(gap.__dict__ if hasattr(gap, '__dict__') else dict(gap)
                 for gap in semantic_surface.gaps)


def _derive(active, source, semantic_surface=None):
    _budget(1, MAX_SUMMARIES, 'summary')
    _budget(1, MAX_DEPENDENCIES, 'dependency')
    gaps, refs = source['gaps'], source['references']
    _budget(len(gaps), MAX_GAPS, 'gap')
    _budget(len(refs), MAX_SOURCE_REFERENCES, 'source reference')
    available = {r['reference_id'] for r in refs}
    requirements = {}
    attachments = 0
    semantic_gaps = _semantic_gap_dicts(semantic_surface)
    semantic_dependency = None
    if semantic_gaps:
        # The semantic surface is an additional content-keyed dependency; its
        # isolation must agree with the pinned context exactly.
        head = semantic_gaps[0]
        if (head['program_id'] != active.snapshot.program_id
                or head['scope_fingerprint'] != active.snapshot.scope_fingerprint
                or head['snapshot_id'] != active.snapshot.snapshot_id):
            raise SnapshotConflictError('semantic surface context mismatch')
        from agent.attack_surface_intelligence import SemanticSurfaceGraph
        semantic_dependency = semantic_surface.surface_id
    for gap in list(gaps) + list(semantic_gaps):
        category = gap['category']
        if category not in _RULES or gap['status'] != 'not_established':
            _refuse('unsupported passive gap')
        if not set(gap['source_references']) <= available:
            _refuse('unresolved source reference')
        evidence_type, description, criterion = _RULES[category]
        data = dict(schema_version=SCHEMA_VERSION, policy_version=POLICY_VERSION,
                    source_summary_id=source['summary_id'], gap_id=gap['gap_id'],
                    subject_id=gap['subject_id'], category=category,
                    required_evidence_type=evidence_type, description=description,
                    completion_criterion=criterion, deterministic_reason=gap['reason'],
                    source_references=gap['source_references'], status='unresolved')
        # Summary identity binds the entire operation, unlike gap_id alone.
        data['requirement_id'] = _identity(data, 'requirement_id')
        requirement = EvidenceRequirement(_canonical(data))
        if requirement.requirement_id not in requirements:
            attachments += len(data['source_references'])
            _budget(attachments, MAX_REFERENCE_ATTACHMENTS, 'reference attachment')
            _budget(len(requirements) + 1, MAX_REQUIREMENTS, 'requirement')
            requirements[requirement.requirement_id] = requirement.to_dict()
    result = dict(schema_version=SCHEMA_VERSION, policy_version=POLICY_VERSION,
                  context=active.to_dict(), summary_dependencies=[source['summary_id']],
                  requirements=[requirements[key] for key in sorted(requirements)],
                  status='unresolved', authorization_implied=False, boundary='STOP')
    if semantic_dependency is not None:
        # Key present only for semantic plans, so structural plans stay
        # byte-identical to their pre-semantic serialization.
        result['semantic_dependencies'] = [semantic_dependency]
    result['plan_id'] = _identity(result, 'plan_id')
    _budget(len(_canonical(result)), MAX_OUTPUT_BYTES, 'serialized plan')
    return result


@dataclass(frozen=True, slots=True)
class PassiveResearchPlan:
    """Immutable bytes plus the validated canonical source dependency.

    Persisted bytes contain only its summary ID. Construction validates all
    derived output against the supplied summary; the store separately requires
    independent retained pin resolution. No satisfaction evaluator is provided.

    A provenance-bound semantic surface may be supplied to extend the plan with
    semantic evidence requirements.  It is optional and content-keyed: a plan
    built without one is byte-identical to its pre-semantic form.
    """
    payload_json: bytes
    source_summary: PassiveResearchSummary
    semantic_surface: object = None

    def __post_init__(self):
        data = _parse(self.payload_json, MAX_OUTPUT_BYTES)
        if type(self.source_summary) is not PassiveResearchSummary:
            _refuse('canonical summary dependency required')
        source = PassiveResearchSummary(self.source_summary.payload_json)
        raw = source.to_dict()
        # The source constructor already revalidated its embedded snapshot/binding.
        from agent.offline_snapshots import ProgramScopeSnapshot
        active = ActiveContext(OperationBinding(_canonical(raw['binding'])),
                               ProgramScopeSnapshot(_canonical(raw['snapshot'])))
        if self.semantic_surface is not None:
            from agent.attack_surface_intelligence import SemanticSurfaceGraph
            if type(self.semantic_surface) is not SemanticSurfaceGraph:
                _refuse('canonical semantic surface required')
            if self.semantic_surface.source_summary_id != raw['summary_id']:
                raise SnapshotConflictError('semantic surface summary mismatch')
        expected = _derive(active, raw, self.semantic_surface)
        if _canonical(data) != _canonical(expected):
            _refuse('plan schema, provenance, policy or derived content mismatch')
        object.__setattr__(self, 'payload_json', _canonical(expected))
        object.__setattr__(self, 'source_summary', source)

    def to_dict(self):
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)

    @property
    def plan_id(self):
        return self.to_dict()['plan_id']

    @property
    def requirements(self):
        return tuple(EvidenceRequirement(_canonical(r)) for r in self.to_dict()['requirements'])

    @property
    def semantic_requirement_count(self):
        return sum(1 for r in self.to_dict()['requirements']
                   if r['category'] in SEMANTIC_GAP_CATEGORIES)

    def to_json(self):
        return self.payload_json.decode('utf-8')

    def present(self):
        data = self.to_dict()
        lines = ['PASSIVE EVIDENCE REQUIREMENTS',
                 'Unresolved evidence needs only; no acquisition, permission or satisfaction.',
                 'Context: ' + _canonical(data['context']).decode(),
                 'Summary dependency: ' + _canonical(data['summary_dependencies']).decode()]
        for requirement in data['requirements']:
            lines.append('Evidence needed: ' + _canonical(requirement).decode())
        lines.append('Canonical source provenance: ' + _canonical(self.source_summary.to_dict()['references']).decode())
        lines.append('Digests establish consistency, not authenticity. STOP')
        text = '\n'.join(lines) + '\n'
        _budget(len(text.encode('utf-8')), MAX_PRESENTATION_BYTES, 'presentation')
        return text


def build_passive_research_plan(*, active_context: ActiveContext,
                                summary: PassiveResearchSummary,
                                semantic_surface=None) -> PassiveResearchPlan:
    """Pure exact-context derivation. No repository reads or writes; STOP.

    An optional provenance-bound semantic surface extends the requirement
    vocabulary with semantic evidence gaps.  Without one the plan is
    byte-identical to its pre-semantic form.
    """
    active, summary, source = _source(active_context, summary)
    return PassiveResearchPlan(_canonical(_derive(active, source, semantic_surface)),
                               summary, semantic_surface)


@dataclass(frozen=True, slots=True)
class _StoredPlan:
    """Bounded storage envelope only, never exposed as a validated research plan.

    Full derivation requires the independently loaded source and follows _read.
    This carrier lets the unchanged atomic publisher compare existing bytes.
    """
    payload_json: bytes

    def __post_init__(self):
        _parse(self.payload_json, MAX_OUTPUT_BYTES)

    def to_dict(self):
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)


class PassiveResearchPlanStore:
    """Explicit append-only publication; replay never creates directories."""
    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)

    def _path(self, plan_id):
        _digest(plan_id)
        return self.base_dir / (plan_id + '.json')

    def publish(self, plan: PassiveResearchPlan):
        if type(plan) is not PassiveResearchPlan:
            _refuse('canonical plan required')
        plan = PassiveResearchPlan(plan.payload_json, plan.source_summary,
                                   plan.semantic_surface)
        _publish(self._path(plan.plan_id), _StoredPlan(plan.payload_json))
        return plan

    def load(self, plan_id: str, *, snapshot_store: SnapshotStore,
             designation: OperationBinding, summary_store: PassiveSummaryStore,
             summary_id: str, semantic_surface=None) -> PassiveResearchPlan:
        if type(summary_store) is not PassiveSummaryStore:
            _refuse('canonical retained summary store required')
        active = ActiveContext.resolve(snapshot_store, designation)
        summary = summary_store.load(summary_id, active_context=active)
        expected = build_passive_research_plan(active_context=active, summary=summary,
                                               semantic_surface=semantic_surface)
        record = _read(self._path(plan_id), _StoredPlan)
        plan = PassiveResearchPlan(record.payload_json, summary, semantic_surface)
        if plan.plan_id != plan_id:
            raise SnapshotCorruptError('plan key mismatch')
        if plan.payload_json != expected.payload_json:
            raise SnapshotConflictError('plan context mismatch')
        return plan


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('snapshot-root', 'operation-id', 'program-id', 'platform',
                 'snapshot-id', 'scope-fingerprint', 'summary-root', 'summary-id'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--plan-root')
    parser.add_argument('--replay-plan-id')
    parser.add_argument('--format', choices=('json', 'text'), default='json')
    args = parser.parse_args(argv)
    try:
        designation = OperationBinding.designate(operation_id=args.operation_id,
            expected_program_id=args.program_id, expected_platform=args.platform,
            expected_snapshot_id=args.snapshot_id, expected_scope_fingerprint=args.scope_fingerprint)
        snapshots = SnapshotStore(args.snapshot_root)
        summaries = PassiveSummaryStore(args.summary_root)
        if args.replay_plan_id:
            if not args.plan_root:
                _refuse('replay requires explicit plan root')
            plan = PassiveResearchPlanStore(args.plan_root).load(args.replay_plan_id,
                snapshot_store=snapshots, designation=designation,
                summary_store=summaries, summary_id=args.summary_id)
        else:
            if args.plan_root:
                _refuse('plan root is replay only')
            active = ActiveContext.resolve(snapshots, designation)
            summary = summaries.load(args.summary_id, active_context=active)
            plan = build_passive_research_plan(active_context=active, summary=summary)
        sys.stdout.write(plan.present() if args.format == 'text' else plan.to_json() + '\n')
    except (SnapshotError, ValueError, OSError, RecursionError):
        sys.stderr.write('Passive requirements refused: invalid or unavailable pinned input.\n')
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
