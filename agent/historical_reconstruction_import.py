"""Explicit import of pinned historical discovery output, not native observations.

This case-specific analytical format has no conversion to ObservedLinkSet,
ProgramScopeSnapshot, authorization, or execution. File digests establish local
consistency, not remote authenticity. Source files remain external dependencies.
"""
from dataclasses import dataclass
import json
from pathlib import Path

from agent.offline_snapshots import (
    SnapshotValidationError, SnapshotConflictError, _canonical, _sha, _parse,
    _digest, _read, _publish,
)

SCHEMA_VERSION = 'nextcloud-historical-import-v1'
POLICY_VERSION = 'p79b-exact-artifacts-no-native-admission-v1'
MAX_SOURCE_BYTES = 128 * 1024
MAX_MANIFEST_BYTES = 128 * 1024
MAX_ENTRIES = 64
# Historical provenance must not depend on mutable live state.  Every pinned
# path is resolved inside this frozen archive, which mirrors the repository
# layout of the pinned relative names.  The pin strings stay exactly as
# published -- they are the historical references the manifest records as
# ``source_artifacts``, and changing them would change ``reconstruction_id``
# and invalidate every published record that binds it.  Re-ingestion may
# therefore freely rewrite ``data/programs/13291.json``; the bytes this
# contract verifies are the immutable archived copies, digest-identical to the
# ones the reconstruction was originally derived from.
FROZEN_SOURCE_ROOT = 'data/reconstruction/nextcloud-historical-v1/sources'
SOURCE_PINS = (
    ('discovery', '_phase79b_results.json', '9f687700af70dd078a4df6aa40270ab9170e966d2ff1253b63e4d2cf73b3e3c5'),
    ('program', 'data/programs/13291.json', 'da1940c437db9e670857786ef0735facf71aed6d77d05502238a283b87a8d3e0'),
    ('campaign', 'data/missions/phase79b-deep-quality-appstore-1-state.json', '8c729c1f415e4cb9c6dff43059895d52d97777247448a2b81ed31c3f5dafb95a'),
    ('mission', 'data/missions/msn-92ee5627f4025460.json', '332c5c0eb77347370a13eff2c15692e2c9c0f6f8091035dfcf660c6bdde5aab9'),
    ('result', 'data/missions/phase64_execution_records/8a0f45e78ec00dea2be1ed809fb2f9e5670737aac8841403d63df5270ffd9054.json', 'f706d59e499c48388caf93b5d5f3b67d4000ba397be314562e88372382d744e1'),
)


def _require(condition):
    if not condition:
        raise SnapshotValidationError('historical import contract mismatch')


def read_historical_sources(root):
    """Read only the five explicit pinned paths from the frozen source archive.

    Each pinned relative name is resolved under ``FROZEN_SOURCE_ROOT`` inside
    ``root``.  The archive is the immutable substrate of the reconstruction:
    there is deliberately no fallback to the live paths the pins name, so a
    legitimate re-ingestion that rewrites a live file can never change what the
    historical contract verifies.  No scan, no fallback, no directory creation.
    """
    values = []
    for _, name, digest in SOURCE_PINS:
        with (Path(root) / FROZEN_SOURCE_ROOT / name).open('rb') as stream:
            payload = stream.read(MAX_SOURCE_BYTES + 1)
        _require(len(payload) <= MAX_SOURCE_BYTES and _sha(payload) == digest)
        values.append(payload)
    return tuple(values)


def _derive(sources):
    _require(type(sources) is tuple and len(sources) == len(SOURCE_PINS))
    records = {}
    identities = []
    for payload, (role, name, digest) in zip(sources, SOURCE_PINS):
        _require(type(payload) is bytes and len(payload) <= MAX_SOURCE_BYTES)
        _require(_sha(payload) == digest)
        # Historical JSON contains legacy floats. Only independently pinned bytes
        # reach this decoder; it is not an admission parser for arbitrary reports.
        records[role] = json.loads(payload.decode('utf-8'))
        identities.append(dict(role=role, path=name, sha256=digest, identity_class='DERIVED'))
    d, p, c, m, r = (records[k] for k in ('discovery', 'program', 'campaign', 'mission', 'result'))
    e = r['evidence_result']
    source = d['target']
    provenance = c['provenance'][source]
    _require(p['program_id'] == r['program_id'] == e['program_id'] == m['plan']['program_id'] == provenance['program_id'] == '13291')
    _require(p['platform'] == 'hackerone' and p['name'] == 'nextcloud')
    _require(c['programs'] == ['13291'] and d['campaign_id'] == c['campaign_id'] == provenance['campaign_id'])
    _require(source == r['target_url'] == m['plan']['target_reference'] == provenance['target_url'])
    _require(d['mission_id'] == r['mission_id'] == m['plan']['mission_id'])
    _require(d['workflow_id'] == r['workflow_id'] == provenance['workflow_id'])
    _require(d['provenance_id'] == provenance['acquisition_request_id'])
    _require(d['stage1']['evidence_result_id'] == e['result_id'])
    _require(r['request_id'] == e['controlled_request_id'] == provenance['request_id'])
    _require(r['task_id'] == r['bounded_plan_id'] == e['bounded_plan_id'] == provenance['task_id'])
    _require(d['scope_fingerprint'] == provenance['scope_fingerprint'][:16])
    _require(p['scope']['program_id'] == '13291' and p['scope']['semantics_version'] == 1)
    urls = d['observed_links']
    _require(type(urls) is list and len(urls) == d['accounting']['stage1_links_observed'] == 33)
    _require(len(urls) <= MAX_ENTRIES and len(set(urls)) == len(urls))
    _require(d['accounting']['rejected_links'] == d['stage2']['rejected_links'])
    entries = []
    for index, url in enumerate(urls):
        rejections = [dict(location=f'/accounting/rejected_links/{i}', value=pair)
                      for i, pair in enumerate(d['accounting']['rejected_links']) if pair[0] == url]
        item = dict(url=url, original_index=index, artifact_location=f'/observed_links/{index}',
                    source_artifact_sha256=SOURCE_PINS[0][2], value_class='HISTORICAL',
                    evidence_class='DERIVED', source_kind='historical_derived_discovery_artifact',
                    rejections=rejections, url_digest=_sha(url.encode('utf-8')),
                    identity_class='DERIVED')
        item['imported_entry_id'] = _sha(_canonical(item))
        entries.append(item)
    historical = dict(program_id=p['program_id'], platform=p['platform'], campaign_id=c['campaign_id'],
                      mission_id=r['mission_id'], request_id=r['request_id'], source_result_id=e['result_id'],
                      source_url=source, workflow_id=r['workflow_id'], bounded_plan_id=r['bounded_plan_id'],
                      acquisition_request_id=provenance['acquisition_request_id'],
                      recorded_scope_fingerprint=provenance['scope_fingerprint'],
                      recorded_scope_fingerprint_prefix=d['scope_fingerprint'], provenance_class='HISTORICAL')
    interpretation = dict(status='REFUSED', source_semantics_version=1, requested_semantics_version=2,
        reason='security_semantic_equivalence_not_established',
        differences=['v1_literal_vs_v2_canonical_host_and_url', 'v1_literal_vs_v2_subdomain_wildcards',
                     'v1_first_match_vs_v2_ambiguity_refusal', 'v2_malformed_wildcard_exclusion_refusal'],
        rule_references=['models/scope.py:141-177', 'scope_validator.py:63-144'],
        historical_scope_location='program:/scope', historical_scope_bytes_preserved=True,
        # The identity form of the scope content: ``last_validated`` and
        # ``notes`` are provenance, so hashing them here made this digest drift
        # from every other scope consumer's on any re-read.  Mirrors
        # agent/phase64_campaign_integrity.scope_fingerprint.
        scope_content_digest=_sha(_canonical({
            k: v for k, v in p['scope'].items()
            if k not in ('last_validated', 'notes')})), digest_class='DERIVED',
        snapshot_id=None, snapshot_class='UNAVAILABLE')
    data = dict(schema_version=SCHEMA_VERSION, policy_version=POLICY_VERSION,
        provenance_class='RECONSTRUCTED', source_kind='historical_derived_discovery_artifact',
        source_artifacts=identities, historical=historical, entries=entries,
        scope_interpretation=interpretation,
        coverage=dict(recorded_count=33, represented_count=33, omitted_count=0,
                      native_admitted_count=0, native_not_admitted_count=33,
                      omission_policy='none_all_recorded_entries_preserved',
                      native_inventory_limit=32, native_limit_kind='resource_limit_unchanged',
                      source_complete=None, source_truncated=None, coverage_class='UNAVAILABLE'),
        discrepancies=[dict(kind='missing_native_lineage', historical_claim='recorded_discovery_urls',
                            established='artifact_entries_not_response_byte_observations'),
                       dict(kind='historical_mission_label', location='mission:/execution_history',
                            established='Phase 78C labels retained in Phase 79B mission; not repaired')],
        unavailable=['original_extraction_carrier', 'source_byte_offsets', 'native_observation_bindings',
                     'historical_v2_snapshot', 'scope_equivalence', 'response_type', 'method_behavior',
                     'parameter_behavior', 'authorization_behavior', 'page_coverage', 'source_authenticity'],
        pipeline=dict(native_admission='BLOCKED', passive_summary_id=None, satisfaction_state_id=None,
                      proposal_id=None, review_id=None, approval_state='not_requested'),
        authorization_implied=False, execution_ready=False, vulnerability_confirmed=False, boundary='STOP')
    # The analytical operation binds the manifest core, not an invented snapshot.
    data['operation'] = dict(operation_id=_sha(_canonical(data)), provenance_class='DERIVED',
                             kind='offline_reconstruction_only', snapshot_id=None,
                             canonical_operation_binding=False)
    data['reconstruction_id'] = _sha(_canonical(data))
    _require(len(_canonical(data)) <= MAX_MANIFEST_BYTES)
    return data


@dataclass(frozen=True, slots=True)
class HistoricalReconstruction:
    payload_json: bytes
    sources: tuple

    def __post_init__(self):
        actual = _parse(self.payload_json, MAX_MANIFEST_BYTES)
        expected = _derive(self.sources)
        _require(_canonical(actual) == _canonical(expected))
        object.__setattr__(self, 'payload_json', _canonical(expected))

    @property
    def reconstruction_id(self):
        return self.to_dict()['reconstruction_id']

    def to_dict(self):
        return _parse(self.payload_json, MAX_MANIFEST_BYTES)

    def present(self):
        return self.payload_json.decode('utf-8') + '\nRECONSTRUCTED; not native evidence or authority. STOP\n'


def build_historical_reconstruction(*, sources):
    return HistoricalReconstruction(_canonical(_derive(sources)), sources)


@dataclass(frozen=True, slots=True)
class _StoredManifest:
    payload_json: bytes

    def __post_init__(self):
        _parse(self.payload_json, MAX_MANIFEST_BYTES)

    def to_dict(self):
        return _parse(self.payload_json, MAX_MANIFEST_BYTES)


class HistoricalReconstructionStore:
    def __init__(self, root):
        self.root = Path(root)

    def _path(self, identity):
        _digest(identity)
        return self.root / (identity + '.json')

    def publish(self, record):
        _require(type(record) is HistoricalReconstruction)
        checked = HistoricalReconstruction(record.payload_json, record.sources)
        _publish(self._path(checked.reconstruction_id), _StoredManifest(checked.payload_json))
        return checked

    def load(self, identity, *, source_root):
        sources = read_historical_sources(source_root)
        stored = _read(self._path(identity), _StoredManifest)
        checked = HistoricalReconstruction(stored.payload_json, sources)
        if checked.reconstruction_id != identity:
            raise SnapshotConflictError('reconstruction identity mismatch')
        return checked
