"""Provenance-aware evidence admission boundary for weaker evidence classes.

The native observation chain (ObservedLinkSet -> consumer -> passive inventory ->
requirements -> satisfaction -> proposals) is structurally unable to represent
evidence whose provenance is weaker than a live machine-verified observation.
That is a deliberate property, not a defect: every stage of that chain embeds and
revalidates an ``ActiveContext`` whose ``ProgramScopeSnapshot`` requires
``semantics_version == 2`` and a live ``ScopeValidator`` fingerprint, and the
inventory's strict ``_EvidenceRecord`` byte admission refuses any extra
provenance field rather than silently preserving it.

This module does NOT weaken any of those points.  It introduces a sibling
boundary that makes the architecture *explicitly understand* a weaker evidence
class without upgrading it:

    pinned historical reconstruction
        -> provenance-aware admission gate (exact program identity)
        -> explicit EvidenceAdmissionRecord (origin, permitted/prohibited uses)
        -> deterministic analytical surface + evidence gaps + inert questions
        -> human review boundary
        -> STOP

Central principle, enforced structurally: a record is never admissible merely
because its URL, hash, program ID, schema or scope *label* is valid.  Those
establish consistency, not authority.  Admission here grants ANALYTICAL USE ONLY.
``authorization_implied``, ``execution_ready`` and ``vulnerability_confirmed``
are always False; there is no field capable of carrying a permission.

Terminology reuses the classes the reconstruction itself already declares
(``HISTORICAL`` / ``DERIVED`` / ``RECONSTRUCTED`` / ``UNAVAILABLE``); no parallel
vocabulary is invented.  The module is general: it reads only the record's own
declared fields.  The pinned Nextcloud reconstruction is the first real example,
never a hard-coded dependency.
"""
from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from agent.offline_snapshots import (
    SnapshotConflictError, SnapshotCorruptError, SnapshotError,
    SnapshotValidationError, _canonical, _digest, _keys, _parse, _publish,
    _read, _sha,
)
from agent.historical_reconstruction_import import (
    HistoricalReconstruction, HistoricalReconstructionStore)
from agent.observed_link_consumer import _origin_of

ADMISSION_SCHEMA_VERSION = 'provenance-aware-evidence-admission-v1'
ADMISSION_POLICY_VERSION = 'reconstructed-evidence-analytical-only-v1'
ANALYSIS_SCHEMA_VERSION = 'admitted-evidence-analysis-v1'
ANALYSIS_POLICY_VERSION = 'historical-surface-gap-analysis-v1'

# --- closed deterministic classes ------------------------------------------- #
# Unknown provenance is rejected; these sets are the entire vocabulary.

EVIDENCE_ORIGINS = frozenset({
    'NATIVE_RETAINED',
    'HISTORICAL_DERIVED',
    'RECONSTRUCTED',
    'UNAVAILABLE',
})

PROVENANCE_CLASSES = frozenset({
    'HISTORICAL',
    'DERIVED',
    'RECONSTRUCTED',
    'UNAVAILABLE',
})

VALUE_CLASSES = frozenset({'HISTORICAL', 'DERIVED', 'RECONSTRUCTED', 'UNAVAILABLE'})
EVIDENCE_CLASSES = frozenset({'HISTORICAL', 'DERIVED', 'RECONSTRUCTED', 'UNAVAILABLE'})

# Only this origin may be admitted by this boundary.  NATIVE_RETAINED evidence
# has its own canonical consumer and must never be routed through here; doing so
# would downgrade it.  UNAVAILABLE evidence has nothing to admit.
ADMISSIBLE_ORIGIN = 'HISTORICAL_DERIVED'

ADMISSION_STATUSES = frozenset({
    'ADMITTED_ANALYTICAL_ONLY',
    'NOT_ADMISSIBLE_FOR_OPERATION',
    'REFUSED',
})

# An honest, verified scope-interpretation status.  EQUIVALENT would assert a
# v1/v2 semantic equivalence this boundary cannot verify, so it is refused.
HONEST_SCOPE_STATUSES = frozenset({'REFUSED', 'UNAVAILABLE'})

PERMITTED_USES = frozenset({
    'historical_surface_representation',
    'passive_analytical_inspection',
    'evidence_gap_analysis',
    'research_question_generation',
})

PROHIBITED_INTERPRETATIONS = frozenset({
    'native_observation',
    'authorization',
    'scope_authority',
    'current_target_permission',
    'live_testing',
    'execution',
    'vulnerability_confirmation',
    'complete_page_coverage',
})

# Deterministic consumer classification, justified by source audit of each
# consumer's entry validation.  Static policy: it does not depend on record
# content beyond the program identity check the gate already performed.
DOWNSTREAM_CLASSIFICATION = (
    ('agent.observed_links.ObservedLinkStore', 'REFUSES',
     'requires canonical ObservedLinkSet bytes; reconstruction is a separate type'),
    ('agent.observed_link_consumer.validate_observed_link_set_for_consumer', 'REFUSES',
     'structural isinstance(ObservedLinkSet) plus live v2 scope fingerprint'),
    ('agent.observed_link_inspection.inspect_observed_links', 'REFUSES',
     'routes through the same consumer boundary'),
    ('agent.observed_link_research.OfflineObservedLinkResearch.classify', 'REFUSES',
     'requires ObservedLinkResearchContext pinned to a native source result'),
    ('agent.passive_observation_inventory.build_passive_summary', 'REFUSES',
     'strict _EvidenceRecord canonical bytes plus ActiveContext with v2 snapshot'),
    ('agent.passive_evidence_requirements.build_passive_research_plan', 'NOT_ADMISSIBLE_FOR_OPERATION',
     'derives only from a PassiveResearchSummary, which requires ActiveContext'),
    ('agent.passive_evidence_satisfaction.build_evidence_satisfaction', 'NOT_ADMISSIBLE_FOR_OPERATION',
     'requires a native PassiveResearchPlan and retained evidence summaries'),
    ('agent.research_task_orchestration.build_research_proposals', 'NOT_ADMISSIBLE_FOR_OPERATION',
     'requires ActiveContext plus an EvidenceSatisfactionState'),
    ('agent.historical_reconstruction_import.HistoricalReconstructionStore', 'ACCEPTS_WITH_PROVENANCE',
     'the originating analytical import; provenance is its contract'),
)

# Bounded analytical output.  Shared strict parser caps (depth 8, 16384 nodes,
# arrays 1024, strings 8192 bytes, 256-byte identifiers) also apply unchanged.
MAX_ENTRIES = 64
MAX_SURFACE = 64
MAX_HOSTS = 32
MAX_GAPS = 256
MAX_QUESTIONS = 64
MAX_PARAMETER_NAMES = 20
MAX_OUTPUT_BYTES = 512 * 1024
MAX_ANALYSIS_BYTES = 512 * 1024
MAX_PRESENTATION_BYTES = 256 * 1024

GAP_CATEGORIES = frozenset({
    'source_coverage_unavailable',
    'method_behavior_unavailable',
    'resource_type_unavailable',
    'parameter_behavior_unavailable',
    'scope_authority_unavailable',
    'native_lineage_unavailable',
})


def _refuse(message: str) -> None:
    raise SnapshotValidationError(message)


def _budget(size: int, limit: int, name: str) -> None:
    if size > limit:
        _refuse(name + ' budget exceeded')


def _identity(data: dict, field: str) -> str:
    return _sha(_canonical({k: v for k, v in data.items() if k != field}))


def _enum(value, choices, label):
    if value not in choices:
        _refuse('unsupported or unknown ' + label)
    return value


# --------------------------------------------------------------------------- #
# Admission gate
# --------------------------------------------------------------------------- #

def _validate_reconstruction_record(data: dict) -> None:
    """Require the record's own declared provenance to be honest and complete."""
    _keys(data, {
        'schema_version', 'policy_version', 'provenance_class', 'source_kind',
        'source_artifacts', 'historical', 'entries', 'scope_interpretation',
        'coverage', 'discrepancies', 'unavailable', 'pipeline', 'operation',
        'reconstruction_id', 'authorization_implied', 'execution_ready',
        'vulnerability_confirmed', 'boundary',
    })
    _enum(data['provenance_class'], PROVENANCE_CLASSES, 'provenance_class')
    if data['provenance_class'] != 'RECONSTRUCTED':
        _refuse('admission expects a RECONSTRUCTED provenance class')
    if data['source_kind'] != 'historical_derived_discovery_artifact':
        _refuse('unsupported source_kind for admission')
    # An admission boundary must never be the thing that asserts equivalence.
    interpretation = data['scope_interpretation']
    if not isinstance(interpretation, dict) or 'status' not in interpretation:
        _refuse('scope interpretation declaration required')
    _enum(interpretation['status'], HONEST_SCOPE_STATUSES | {'REFUSED', 'UNAVAILABLE'},
          'scope interpretation status')
    if interpretation['status'] not in HONEST_SCOPE_STATUSES:
        _refuse('scope equivalence claims are not admissible without separate verification')
    # The three authority fields must be false; a record asserting any of them
    # is not the weaker evidence class this boundary admits.
    for field in ('authorization_implied', 'execution_ready', 'vulnerability_confirmed'):
        if data[field] is not False:
            _refuse(field + ' must be false for analytical admission')
    if data['boundary'] != 'STOP':
        _refuse('reconstruction boundary must be STOP')
    entries = data['entries']
    if type(entries) is not list or not entries:
        _refuse('bounded nonempty entry list required')
    _budget(len(entries), MAX_ENTRIES, 'entry')
    seen = set()
    for entry in entries:
        _keys(entry, {
            'url', 'original_index', 'artifact_location', 'source_artifact_sha256',
            'value_class', 'evidence_class', 'source_kind', 'rejections',
            'url_digest', 'imported_entry_id', 'identity_class',
        })
        _enum(entry['value_class'], VALUE_CLASSES, 'entry value_class')
        _enum(entry['evidence_class'], EVIDENCE_CLASSES, 'entry evidence_class')
        if entry['source_kind'] != 'historical_derived_discovery_artifact':
            _refuse('entry source_kind mismatch')
        _digest(entry['url_digest'])
        _digest(entry['imported_entry_id'])
        _digest(entry['source_artifact_sha256'])
        if type(entry['url']) is not str or not entry['url']:
            _refuse('entry url required')
        # Verbatim representation: no scheme, host, port, path or query change.
        if _sha(entry['url'].encode('utf-8')) != entry['url_digest']:
            _refuse('entry url digest mismatch')
        if entry['url'] in seen:
            _refuse('duplicate entry url; provenance would be collapsed')
        seen.add(entry['url'])
        if entry['value_class'] != 'HISTORICAL':
            _refuse('entry value_class must be HISTORICAL for this evidence class')


def _derive_admission(data: dict, program_id: str) -> dict:
    historical = data['historical']
    if not isinstance(historical, dict) or historical.get('program_id') != program_id:
        # Cross-program reuse is refused on EXACT program identity agreement;
        # hostname, URL or path similarity is never authority.
        _refuse('exact program identity agreement required (cross-program reuse refused)')
    coverage = data['coverage']
    if not isinstance(coverage, dict):
        _refuse('coverage declaration required')
    for key in ('recorded_count', 'represented_count', 'omitted_count'):
        if type(coverage.get(key)) is not int or coverage[key] < 0:
            _refuse('coverage count must be a non-negative int')
    if coverage['represented_count'] != len(data['entries']):
        _refuse('represented_count must equal the entry count')
    if coverage['recorded_count'] < coverage['represented_count']:
        _refuse('represented entries cannot exceed recorded entries')
    if coverage.get('native_admitted_count') != 0:
        _refuse('admission requires native_admitted_count == 0')

    interpretation = data['scope_interpretation']
    scope_identity = {
        'semantics_version': interpretation.get('source_semantics_version'),
        'recorded_scope_digest': interpretation.get('scope_content_digest'),
        'snapshot_id': None,
        'snapshot_class': 'UNAVAILABLE',
        'scope_authority': 'UNAVAILABLE',
        'equivalence_established': False,
        'reason': interpretation.get('reason', 'unavailable'),
    }
    if scope_identity['semantics_version'] != 1 or not scope_identity['recorded_scope_digest']:
        _refuse('historical scope identity must be recorded to admit analytically')
    _digest(scope_identity['recorded_scope_digest'])

    downstream = tuple(
        dict(consumer=name, classification=classification, reason=reason)
        for name, classification, reason in DOWNSTREAM_CLASSIFICATION)

    record = dict(
        schema_version=ADMISSION_SCHEMA_VERSION,
        policy_version=ADMISSION_POLICY_VERSION,
        reconstruction_id=data['reconstruction_id'],
        reconstruction_schema_version=data['schema_version'],
        source_kind=data['source_kind'],
        provenance_class=data['provenance_class'],
        origin=ADMISSIBLE_ORIGIN,
        program_id=program_id,
        platform=historical.get('platform'),
        historical_scope_identity=scope_identity,
        source_identity={
            'source_result_id': historical.get('source_result_id'),
            'source_url': historical.get('source_url'),
            'campaign_id': historical.get('campaign_id'),
            'mission_id': historical.get('mission_id'),
            'workflow_id': historical.get('workflow_id'),
        },
        permitted_uses=tuple(sorted(PERMITTED_USES)),
        prohibited_interpretations=tuple(sorted(PROHIBITED_INTERPRETATIONS)),
        coverage={
            'recorded_count': coverage['recorded_count'],
            'represented_count': coverage['represented_count'],
            'omitted_count': coverage['omitted_count'],
            'admitted_analytical_count': len(data['entries']),
            'omission_policy': coverage.get('omission_policy'),
            'page_coverage_established': False,
            'coverage_class': 'UNAVAILABLE',
        },
        downstream_classifications=downstream,
        active_context_constructable=False,
        canonical_operation_binding=False,
        authorization_implied=False,
        execution_ready=False,
        vulnerability_confirmed=False,
        human_review_required=True,
        boundary='STOP',
    )
    record['admission_id'] = _identity(record, 'admission_id')
    _budget(len(_canonical(record)), MAX_OUTPUT_BYTES, 'serialized admission')
    return record


@dataclass(frozen=True, slots=True)
class EvidenceAdmissionRecord:
    """Immutable, content-derived admission decision; never authority.

    ``admission_id`` is derived from every field, so any tamper is detected on
    reload.  Reconstruction of this object from bytes re-runs the whole gate.
    """

    payload_json: bytes
    reconstruction: HistoricalReconstruction

    def __post_init__(self):
        data = _parse(self.payload_json, MAX_OUTPUT_BYTES)
        _keys(data, {
            'schema_version', 'policy_version', 'admission_id', 'reconstruction_id',
            'reconstruction_schema_version', 'source_kind', 'provenance_class',
            'origin', 'program_id', 'platform', 'historical_scope_identity',
            'source_identity', 'permitted_uses', 'prohibited_interpretations',
            'coverage', 'downstream_classifications', 'active_context_constructable',
            'canonical_operation_binding', 'authorization_implied', 'execution_ready',
            'vulnerability_confirmed', 'human_review_required', 'boundary',
        })
        if (data['schema_version'] != ADMISSION_SCHEMA_VERSION
                or data['policy_version'] != ADMISSION_POLICY_VERSION):
            _refuse('admission schema or policy mismatch')
        if data['origin'] != ADMISSIBLE_ORIGIN:
            _refuse('admission origin mismatch')
        _enum(data['provenance_class'], PROVENANCE_CLASSES, 'provenance_class')
        for field in ('authorization_implied', 'execution_ready',
                      'vulnerability_confirmed', 'active_context_constructable',
                      'canonical_operation_binding', 'human_review_required'):
            if type(data[field]) is not bool:
                _refuse(field + ' must be a bool')
        for field in ('authorization_implied', 'execution_ready',
                      'vulnerability_confirmed', 'active_context_constructable',
                      'canonical_operation_binding'):
            if data[field] is not False:
                _refuse(field + ' must be false')
        if data['boundary'] != 'STOP':
            _refuse('admission boundary must be STOP')
        for use in data['permitted_uses']:
            _enum(use, PERMITTED_USES, 'permitted use')
        for use in data['prohibited_interpretations']:
            _enum(use, PROHIBITED_INTERPRETATIONS, 'prohibited interpretation')
        if set(data['permitted_uses']) & set(data['prohibited_interpretations']):
            _refuse('permitted and prohibited sets must be disjoint')
        for item in data['downstream_classifications']:
            _keys(item, {'consumer', 'classification', 'reason'})
            _enum(item['classification'], ADMISSION_STATUSES | {'REFUSES', 'ACCEPTS_WITH_PROVENANCE'},
                  'downstream classification')
        _digest(data['admission_id'])
        _digest(data['reconstruction_id'])

        # Full independent rederivation: a rehashed assertion cannot admit.
        r = HistoricalReconstruction(self.reconstruction.payload_json,
                                     self.reconstruction.sources)
        expected = _derive_admission(r.to_dict(), data['program_id'])
        if _canonical(data) != _canonical(expected):
            _refuse('admission derivation mismatch')
        object.__setattr__(self, 'payload_json', _canonical(expected))
        object.__setattr__(self, 'reconstruction', r)

    @property
    def admission_id(self) -> str:
        return self.to_dict()['admission_id']

    @property
    def program_id(self) -> str:
        return self.to_dict()['program_id']

    def to_dict(self) -> dict:
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)

    def to_json(self) -> str:
        return self.payload_json.decode('utf-8')

    def present(self) -> str:
        data = self.to_dict()
        lines = ['PROVENANCE-AWARE EVIDENCE ADMISSION',
                 'Analytical admission only; never authorization or native evidence.',
                 'Origin: ' + data['origin'],
                 'Program: ' + data['program_id'],
                 'Reconstruction: ' + data['reconstruction_id'],
                 'Permitted uses: ' + _canonical(list(data['permitted_uses'])).decode(),
                 'Prohibited interpretations: ' + _canonical(
                     list(data['prohibited_interpretations'])).decode()]
        for item in data['downstream_classifications']:
            lines.append('Downstream ' + item['consumer'] + ': ' + item['classification'])
        lines.append('Coverage uncertainty: page coverage is NOT established. STOP')
        text = '\n'.join(lines) + '\n'
        _budget(len(text.encode('utf-8')), MAX_PRESENTATION_BYTES, 'presentation')
        return text


def admit_reconstruction_evidence(*, reconstruction: HistoricalReconstruction,
                                  program_id: str) -> EvidenceAdmissionRecord:
    """Gate a pinned reconstruction into an explicit analytical evidence class.

    Refuses: unknown provenance, cross-program reuse, asserted scope equivalence,
    any authority flag set true, and any entry whose URL is not byte-verbatim
    against its recorded digest.  No network access, no scope coercion.
    """
    if type(reconstruction) is not HistoricalReconstruction:
        _refuse('canonical historical reconstruction required')
    if type(program_id) is not str or not program_id:
        _refuse('explicit program identity required')
    data = reconstruction.to_dict()
    _validate_reconstruction_record(data)
    return EvidenceAdmissionRecord(_canonical(_derive_admission(data, program_id)),
                                   reconstruction)


# --------------------------------------------------------------------------- #
# Deterministic analytical surface, gaps and inert research questions
# --------------------------------------------------------------------------- #

def _parameter_names(url: str) -> tuple:
    query = urlsplit(url).query
    names = tuple(name for name in
                  (pair.split('=', 1)[0] for pair in query.split('&') if pair)
                  if name)
    return tuple(sorted(set(names)))[:MAX_PARAMETER_NAMES]


def _derive_analysis(admission: EvidenceAdmissionRecord) -> dict:
    data = admission.to_dict()
    r = admission.reconstruction.to_dict()
    entries = r['entries']
    _budget(len(entries), MAX_SURFACE, 'surface entry')

    surface, hosts, gaps = [], {}, {}
    isolation = {'program_id': data['program_id'],
                 'admission_id': data['admission_id'],
                 'reconstruction_id': data['reconstruction_id']}

    def gap(category, reason, subject, entries_refs):
        g = dict(isolation, category=category, reason=reason, subject_id=subject,
                 source_entry_ids=sorted(set(entries_refs)),
                 status='not_established')
        key = _identity(g, 'gap_id')
        _budget(len(gaps) + (key not in gaps), MAX_GAPS, 'gap')
        g['gap_id'] = key
        gaps[key] = g
        return key

    for entry in entries:
        url = entry['url']
        origin = _origin_of(url)
        if origin is None:
            _refuse('unrepresentable historical url origin')
        parts = urlsplit(url)
        names = _parameter_names(url)
        classification = ('historically_rejected' if entry['rejections']
                          else 'historically_recorded')
        item = dict(isolation, original_index=entry['original_index'], url=url,
                    url_digest=entry['url_digest'], entry_id=entry['imported_entry_id'],
                    origin=list(origin), host=origin[1], path=parts.path,
                    parameter_names=names, classification=classification,
                    value_class=entry['value_class'],
                    evidence_class=entry['evidence_class'],
                    source_kind=entry['source_kind'])
        item['surface_id'] = _identity(item, 'surface_id')
        surface.append(item)
        hosts.setdefault(origin[1], []).append(item['surface_id'])

    surface.sort(key=lambda item: item['original_index'])
    for item in surface:
        _budget(len(gaps) + 1, MAX_GAPS, 'gap')
        gap('native_lineage_unavailable',
            'A reconstructed entry is not a native observation extracted from the retained response carrier.',
            item['entry_id'], [item['entry_id']])
        gap('method_behavior_unavailable',
            'A recorded discovery URL does not establish request method or behavior.',
            item['entry_id'], [item['entry_id']])
        gap('resource_type_unavailable',
            'A recorded discovery URL does not establish response resource type.',
            item['entry_id'], [item['entry_id']])
        if item['parameter_names']:
            gap('parameter_behavior_unavailable',
                'Recorded query names do not establish parameter behavior.',
                item['entry_id'], [item['entry_id']])

    # Coverage uncertainty stays explicit: 33 recorded entries is not page coverage.
    all_ids = [item['entry_id'] for item in surface]
    gap('source_coverage_unavailable',
        'Recorded discovery entries do not establish complete page, endpoint or response coverage.',
        data['reconstruction_id'], all_ids)
    gap('scope_authority_unavailable',
        'The historical scope is recorded for identity only; it confers no current scope authority.',
        data['reconstruction_id'], all_ids)

    questions = {}
    for host in sorted(hosts):
        _budget(len(questions) + 1, MAX_QUESTIONS, 'research question')
        entry_ids = hosts[host]
        q = dict(isolation, subject_kind='host', subject=host,
                 question='Which historically recorded surface on this host remains reproducible, '
                          'and what retained evidence would establish its response type and behavior?',
                 linked_gap_categories=['method_behavior_unavailable',
                                        'resource_type_unavailable',
                                        'source_coverage_unavailable'],
                 source_entry_ids=sorted(entry_ids),
                 status='analytical_only')
        q['question_id'] = _identity(q, 'question_id')
        questions[q['question_id']] = q

    _budget(len(hosts), MAX_HOSTS, 'host')

    analysis = dict(
        schema_version=ANALYSIS_SCHEMA_VERSION,
        policy_version=ANALYSIS_POLICY_VERSION,
        admission_id=data['admission_id'],
        reconstruction_id=data['reconstruction_id'],
        program_id=data['program_id'],
        origin=data['origin'],
        surface=surface,
        hosts=sorted(hosts),
        gaps=[gaps[key] for key in sorted(gaps)],
        research_questions=[questions[key] for key in sorted(questions)],
        counts={'entries': len(surface), 'hosts': len(hosts),
                'gaps': len(gaps), 'research_questions': len(questions)},
        research_question_class='analytical_only_inert',
        canonical_research_proposal_created=False,
        authorization_implied=False,
        execution_ready=False,
        vulnerability_confirmed=False,
        human_review_required=True,
        boundary='STOP',
    )
    analysis['analysis_id'] = _identity(analysis, 'analysis_id')
    _budget(len(_canonical(analysis)), MAX_ANALYSIS_BYTES, 'serialized analysis')
    return analysis


@dataclass(frozen=True, slots=True)
class AdmittedEvidenceAnalysis:
    """Deterministic analytical view of admitted weaker evidence; not a proposal.

    Research questions are inert analytical text bound to the reconstruction,
    its entries and their unresolved gaps.  No ``ResearchProposalPlan`` is
    created: that canonical type requires an ``ActiveContext`` that the
    historical scope cannot supply, so the correct result there is
    ``NOT_ADMISSIBLE_FOR_OPERATION`` rather than a coerced proposal.
    """

    payload_json: bytes
    admission: EvidenceAdmissionRecord

    def __post_init__(self):
        data = _parse(self.payload_json, MAX_ANALYSIS_BYTES)
        expected = _derive_analysis(self.admission)
        if _canonical(data) != _canonical(expected):
            _refuse('analysis derivation mismatch')
        object.__setattr__(self, 'payload_json', _canonical(expected))

    @property
    def analysis_id(self) -> str:
        return self.to_dict()['analysis_id']

    def to_dict(self) -> dict:
        return _parse(self.payload_json, MAX_ANALYSIS_BYTES)

    def to_json(self) -> str:
        return self.payload_json.decode('utf-8')

    def present(self) -> str:
        data = self.to_dict()
        lines = ['ADMITTED EVIDENCE ANALYSIS — HISTORICAL SURFACE AND GAPS',
                 'Analytical only; no acquisition, authorization, execution or confirmation.',
                 'Counts: ' + _canonical(data['counts']).decode()]
        for item in data['surface']:
            lines.append('Recorded: ' + _canonical(
                {k: v for k, v in item.items()
                 if k not in ('program_id', 'admission_id', 'reconstruction_id')}).decode())
        for g in data['gaps']:
            lines.append('Not established: ' + _canonical(g).decode())
        for q in data['research_questions']:
            lines.append('Question: ' + _canonical(q).decode())
        lines.append('Canonical proposal NOT created (requires ActiveContext). STOP')
        text = '\n'.join(lines) + '\n'
        _budget(len(text.encode('utf-8')), MAX_PRESENTATION_BYTES, 'presentation')
        return text


def build_admitted_evidence_analysis(*, admission: EvidenceAdmissionRecord) -> AdmittedEvidenceAnalysis:
    if type(admission) is not EvidenceAdmissionRecord:
        _refuse('canonical admission record required')
    return AdmittedEvidenceAnalysis(_canonical(_derive_analysis(admission)), admission)


# --------------------------------------------------------------------------- #
# Immutable, content-addressed, create-if-absent persistence
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, slots=True)
class _StoredAdmission:
    payload_json: bytes

    def __post_init__(self):
        _parse(self.payload_json, MAX_OUTPUT_BYTES)

    def to_dict(self) -> dict:
        return _parse(self.payload_json, MAX_OUTPUT_BYTES)


@dataclass(frozen=True, slots=True)
class _StoredAnalysis:
    payload_json: bytes

    def __post_init__(self):
        _parse(self.payload_json, MAX_ANALYSIS_BYTES)

    def to_dict(self) -> dict:
        return _parse(self.payload_json, MAX_ANALYSIS_BYTES)


class EvidenceAdmissionStore:
    """Append-only content-keyed admission records; replay re-runs the gate.

    Reuses the shared fsynced unique-temp + hard-link create-if-absent publisher:
    no replacement, no silent repair, no mutable latest, no automatic migration.
    Reload independently re-reads the exact pinned sources and rederives.
    """

    def __init__(self, base_dir) -> None:
        self.base_dir = Path(base_dir)

    def _path(self, identity: str) -> Path:
        _digest(identity)
        return self.base_dir / (identity + '.json')

    def publish_admission(self, admission: EvidenceAdmissionRecord) -> EvidenceAdmissionRecord:
        if type(admission) is not EvidenceAdmissionRecord:
            _refuse('canonical admission record required')
        checked = EvidenceAdmissionRecord(admission.payload_json, admission.reconstruction)
        _publish(self._path(checked.admission_id), _StoredAdmission(checked.payload_json))
        return checked

    def load_admission(self, admission_id: str, *, reconstruction_root: str,
                       source_root: str, program_id: str) -> EvidenceAdmissionRecord:
        """Reload an admission, re-reading the exact pinned sources it binds.

        ``reconstruction_root`` is the published-reconstruction directory;
        ``source_root`` is the repository root holding the pinned historical
        sources.  The two are deliberately distinct, mirroring
        ``HistoricalReconstructionStore``.
        """
        stored = _read(self._path(admission_id), _StoredAdmission)
        try:
            reconstruction = HistoricalReconstructionStore(reconstruction_root).load(
                stored.to_dict()['reconstruction_id'], source_root=source_root)
        except OSError:
            # Absent or unreadable pinned sources fail closed as corruption,
            # never as a bare filesystem error the caller might treat as absent.
            raise SnapshotCorruptError('pinned historical sources unavailable') from None
        record = EvidenceAdmissionRecord(stored.payload_json, reconstruction)
        if record.admission_id != admission_id:
            raise SnapshotCorruptError('admission key mismatch')
        if record.program_id != program_id:
            raise SnapshotConflictError('admission program mismatch')
        return record

    def publish_analysis(self, analysis: AdmittedEvidenceAnalysis) -> AdmittedEvidenceAnalysis:
        if type(analysis) is not AdmittedEvidenceAnalysis:
            _refuse('canonical analysis record required')
        checked = AdmittedEvidenceAnalysis(analysis.payload_json, analysis.admission)
        _publish(self._path(checked.analysis_id), _StoredAnalysis(checked.payload_json))
        return checked

    def load_analysis(self, analysis_id: str, *, reconstruction_root: str,
                      source_root: str, program_id: str) -> AdmittedEvidenceAnalysis:
        stored = _read(self._path(analysis_id), _StoredAnalysis)
        admission = self.load_admission(stored.to_dict()['admission_id'],
                                        reconstruction_root=reconstruction_root,
                                        source_root=source_root, program_id=program_id)
        analysis = AdmittedEvidenceAnalysis(stored.payload_json, admission)
        if analysis.analysis_id != analysis_id:
            raise SnapshotCorruptError('analysis key mismatch')
        return analysis


# --------------------------------------------------------------------------- #
# Read-only CLI (explicit pinned inputs only)
# --------------------------------------------------------------------------- #


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source-root', 'program-id', 'reconstruction-root', 'reconstruction-id'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--admission-root')
    parser.add_argument('--replay-analysis-id')
    parser.add_argument('--publish', action='store_true')
    parser.add_argument('--format', choices=('json', 'text'), default='json')
    args = parser.parse_args(argv)
    try:
        if args.replay_analysis_id:
            if not args.admission_root or args.publish:
                _refuse('replay requires only an admission root and pinned inputs')
            analysis = EvidenceAdmissionStore(args.admission_root).load_analysis(
                args.replay_analysis_id, reconstruction_root=args.reconstruction_root,
                source_root=args.source_root, program_id=args.program_id)
        else:
            reconstruction = HistoricalReconstructionStore(
                args.reconstruction_root).load(args.reconstruction_id,
                                               source_root=args.source_root)
            admission = admit_reconstruction_evidence(
                reconstruction=reconstruction, program_id=args.program_id)
            analysis = build_admitted_evidence_analysis(admission=admission)
            if args.publish:
                if not args.admission_root:
                    _refuse('publish requires an explicit admission root')
                store = EvidenceAdmissionStore(args.admission_root)
                store.publish_admission(admission)
                store.publish_analysis(analysis)
        payload = analysis.present() if args.format == 'text' else analysis.to_json() + '\n'
        sys.stdout.write(payload)
    except (SnapshotError, ValueError, OSError, RecursionError):
        sys.stderr.write('Evidence admission refused: invalid or unavailable pinned input.\n')
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
