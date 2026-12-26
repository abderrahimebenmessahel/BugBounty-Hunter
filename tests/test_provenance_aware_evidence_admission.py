"""Deterministic tests for the provenance-aware evidence admission boundary.

All tests are offline. The real pinned Nextcloud reconstruction is the first
production integration; mutation cases build a synthetic-but-valid record so
tamper semantics can be exercised without touching historical artifacts.
"""
import json
import sys
import os
from pathlib import Path

import pytest

from agent.offline_snapshots import (
    SnapshotConflictError, SnapshotCorruptError, SnapshotError,
    SnapshotValidationError, _canonical,
)
from agent import historical_reconstruction_import as h
from agent.provenance_aware_evidence_admission import (
    ADMISSIBLE_ORIGIN, ADMISSION_POLICY_VERSION, ADMISSION_SCHEMA_VERSION,
    ANALYSIS_POLICY_VERSION, ANALYSIS_SCHEMA_VERSION,
    AdmittedEvidenceAnalysis, EvidenceAdmissionRecord, EvidenceAdmissionStore,
    admit_reconstruction_evidence, build_admitted_evidence_analysis,
)

ROOT = Path(__file__).resolve().parents[1]
RECON_DIR = 'data/reconstruction/nextcloud-historical-v1'
#: The id the FIVE PINNED SOURCES derive today.  This literal used to carry
#: ``ced869b6…``, the id the same sources produced under the full-payload
#: scope digest.  The 2026-11-08 identity-digest rule (exclude ``last_validated``
#: and ``notes`` from a scope's fingerprint) changed the derived
#: ``scope_content_digest``, hence ``operation_id`` and ``reconstruction_id``;
#: the store kept only the superseded record, which its own contract can no
#: longer replay.  The migration re-published the derivation append-only
#: (``.migrate_reconstruction.py``), preserving ``ced869b6…`` unchanged, and
#: ``test_historical_provenance_live_reingestion_separation.py`` already pins
#: this value as the canonical derivation.
REAL_RECONSTRUCTION_ID = ('020bcbe4f7071a5a0fff503f24f334ad848e732b5c71221'
                          'e42758aa50ddf00e9')
REAL_PROGRAM_ID = '13291'


@pytest.fixture(scope='module')
def sources():
    return h.read_historical_sources(ROOT)


@pytest.fixture(scope='module')
def reconstruction(sources):
    return h.build_historical_reconstruction(sources=sources)


@pytest.fixture(scope='module')
def admission(reconstruction):
    return admit_reconstruction_evidence(reconstruction=reconstruction,
                                         program_id=REAL_PROGRAM_ID)


@pytest.fixture
def record_dict(reconstruction):
    """Deep copy of a valid reconstruction dict for mutation tests."""
    return json.loads(_canonical(reconstruction.to_dict()))


def _rebuild(data, sources):
    return h.HistoricalReconstruction(_canonical(data), sources)


# --------------------------------------------------------------------------- #
# Real integration
# --------------------------------------------------------------------------- #


def test_real_artifact_admits_analytically(admission):
    data = admission.to_dict()
    assert data['origin'] == ADMISSIBLE_ORIGIN
    assert data['program_id'] == REAL_PROGRAM_ID
    assert data['provenance_class'] == 'RECONSTRUCTED'
    assert data['admission_id'] == data['admission_id']
    assert data['coverage']['admitted_analytical_count'] == 33
    assert data['coverage']['recorded_count'] == 33
    assert data['coverage']['omitted_count'] == 0
    assert data['coverage']['page_coverage_established'] is False


def test_real_artifact_no_authority(admission):
    data = admission.to_dict()
    for field in ('authorization_implied', 'execution_ready',
                  'vulnerability_confirmed', 'active_context_constructable',
                  'canonical_operation_binding'):
        assert data[field] is False
    assert data['human_review_required'] is True
    assert data['boundary'] == 'STOP'


def test_permitted_and_prohibited_are_closed_and_disjoint(admission):
    data = admission.to_dict()
    from agent.provenance_aware_evidence_admission import (
        PERMITTED_USES, PROHIBITED_INTERPRETATIONS)
    assert set(data['permitted_uses']) == set(PERMITTED_USES)
    assert set(data['prohibited_interpretations']) == set(PROHIBITED_INTERPRETATIONS)
    assert not (set(data['permitted_uses']) & set(data['prohibited_interpretations']))


def test_downstream_classification_table(admission):
    table = {item['consumer']: item for item in
             admission.to_dict()['downstream_classifications']}
    assert table['agent.observed_link_consumer.validate_observed_link_set_for_consumer'][
        'classification'] == 'REFUSES'
    assert table['agent.passive_observation_inventory.build_passive_summary'][
        'classification'] == 'REFUSES'
    assert table['agent.research_task_orchestration.build_research_proposals'][
        'classification'] == 'NOT_ADMISSIBLE_FOR_OPERATION'
    assert table[
        'agent.historical_reconstruction_import.HistoricalReconstructionStore'][
        'classification'] == 'ACCEPTS_WITH_PROVENANCE'


def test_historical_scope_identity_is_descriptive_only(admission):
    identity = admission.to_dict()['historical_scope_identity']
    assert identity['snapshot_id'] is None
    assert identity['scope_authority'] == 'UNAVAILABLE'
    assert identity['equivalence_established'] is False
    assert identity['semantics_version'] == 1
    assert identity['recorded_scope_digest']


def test_analysis_surface_preserves_all_entries_verbatim(admission):
    analysis = build_admitted_evidence_analysis(admission=admission)
    data = analysis.to_dict()
    assert data['counts']['entries'] == 33
    assert data['counts']['hosts'] == 1
    assert data['counts']['gaps'] > 33
    urls = [item['url'] for item in data['surface']]
    assert len(set(urls)) == 33
    # /apps/contacts, /apps/memories, /apps/spreed preserved verbatim.
    for path in ('/apps/contacts', '/apps/memories', '/apps/spreed'):
        assert any(url.endswith(path) for url in urls)
    # No http<->https mutation anywhere in the surface.
    assert all(url.startswith('https://') for url in urls)


def test_analysis_rejected_entries_classified(admission):
    analysis = build_admitted_evidence_analysis(admission=admission)
    surface = {item['url']: item for item in analysis.to_dict()['surface']}
    assert surface['https://apps.nextcloud.com/apps/contacts'][
        'classification'] == 'historically_rejected'
    assert surface['https://apps.nextcloud.com/categories/dashboard'][
        'classification'] == 'historically_recorded'


def test_analysis_gaps_and_inert_questions(admission):
    analysis = build_admitted_evidence_analysis(admission=admission)
    data = analysis.to_dict()
    categories = {gap['category'] for gap in data['gaps']}
    assert 'method_behavior_unavailable' in categories
    assert 'source_coverage_unavailable' in categories
    assert 'scope_authority_unavailable' in categories
    assert data['research_question_class'] == 'analytical_only_inert'
    assert data['canonical_research_proposal_created'] is False
    assert data['research_questions']
    question = data['research_questions'][0]
    assert question['status'] == 'analytical_only'
    assert question['source_entry_ids']


def test_analysis_no_authority(admission):
    data = build_admitted_evidence_analysis(admission=admission).to_dict()
    for field in ('authorization_implied', 'execution_ready',
                  'vulnerability_confirmed'):
        assert data[field] is False
    assert data['human_review_required'] is True
    assert data['boundary'] == 'STOP'


def test_presentation_is_bounded(admission):
    analysis = build_admitted_evidence_analysis(admission=admission)
    text = analysis.present()
    assert 'STOP' in text
    assert len(text.encode('utf-8')) < 256 * 1024
    assert 'STOP' in admission.present()


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #


def test_byte_identical_rederivation(sources):
    a = admit_reconstruction_evidence(
        reconstruction=h.build_historical_reconstruction(sources=sources),
        program_id=REAL_PROGRAM_ID)
    b = admit_reconstruction_evidence(
        reconstruction=h.build_historical_reconstruction(sources=sources),
        program_id=REAL_PROGRAM_ID)
    assert a.payload_json == b.payload_json
    na, nb = (build_admitted_evidence_analysis(admission=x) for x in (a, b))
    assert na.payload_json == nb.payload_json


# --------------------------------------------------------------------------- #
# Provenance / source tampering
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize('role', ['discovery', 'program', 'campaign', 'mission', 'result'])
@pytest.mark.parametrize('mutation', ['space', 'corrupt', 'empty'])
def test_source_mutation_refuses(sources, role, mutation):
    values = list(sources)
    index = [r for r, _, _ in h.SOURCE_PINS].index(role)
    if mutation == 'space':
        values[index] = values[index] + b' '
    elif mutation == 'corrupt':
        values[index] = b'not json'
    else:
        values[index] = b''
    with pytest.raises(SnapshotError):
        h.build_historical_reconstruction(sources=tuple(values))


def test_unknown_provenance_class_refuses(record_dict, sources):
    record_dict['provenance_class'] = 'NATIVE_RETAINED'
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_unsupported_source_kind_refuses(record_dict, sources):
    record_dict['source_kind'] = 'native_machine_verified'
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_scope_equivalence_claim_refuses(record_dict, sources):
    record_dict['scope_interpretation']['status'] = 'EQUIVALENT'
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_authority_flag_true_refuses(record_dict, sources):
    for field in ('authorization_implied', 'execution_ready',
                  'vulnerability_confirmed'):
        bad = json.loads(_canonical(record_dict))
        bad[field] = True
        with pytest.raises(SnapshotError):
            _rebuild(bad, sources)


def test_entry_url_digest_mismatch_refuses(record_dict, sources):
    record_dict['entries'][0]['url'] = record_dict['entries'][0]['url'] + 'x'
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_http_https_mutation_refuses(record_dict, sources):
    url = record_dict['entries'][0]['url']
    record_dict['entries'][0]['url'] = 'http://' + url.split('://', 1)[1]
    record_dict['entries'][0]['url_digest'] = h._sha(
        record_dict['entries'][0]['url'].encode('utf-8'))
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_duplicate_entry_url_refuses(record_dict, sources):
    record_dict['entries'][1]['url'] = record_dict['entries'][0]['url']
    record_dict['entries'][1]['url_digest'] = record_dict['entries'][0]['url_digest']
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_coverage_truncation_refuses(record_dict, sources):
    record_dict['coverage']['represented_count'] = 32
    record_dict['entries'] = record_dict['entries'][:32]
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_native_admitted_count_nonzero_refuses(record_dict, sources):
    record_dict['coverage']['native_admitted_count'] = 1
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_entry_value_class_must_be_historical(record_dict, sources):
    record_dict['entries'][0]['value_class'] = 'RECONSTRUCTED'
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


def test_missing_entry_field_refuses(record_dict, sources):
    del record_dict['entries'][0]['source_artifact_sha256']
    with pytest.raises(SnapshotError):
        _rebuild(record_dict, sources)


# --------------------------------------------------------------------------- #
# Program / scope / snapshot mismatch
# --------------------------------------------------------------------------- #


def test_cross_program_reuse_refuses(reconstruction):
    with pytest.raises(SnapshotValidationError):
        admit_reconstruction_evidence(reconstruction=reconstruction,
                                      program_id='9999')


def test_empty_program_id_refuses(reconstruction):
    with pytest.raises(SnapshotValidationError):
        admit_reconstruction_evidence(reconstruction=reconstruction, program_id='')


def test_non_canonical_reconstruction_type_refuses(sources):
    class Lookalike:
        def to_dict(self):
            return h.build_historical_reconstruction(sources=sources).to_dict()
    with pytest.raises(SnapshotValidationError):
        admit_reconstruction_evidence(reconstruction=Lookalike(),
                                      program_id=REAL_PROGRAM_ID)


def test_replay_program_mismatch_refuses(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    with pytest.raises(SnapshotError):
        store.load_admission(admission.admission_id,
                             reconstruction_root=str(ROOT / RECON_DIR),
                             source_root=str(ROOT), program_id='9999')


# --------------------------------------------------------------------------- #
# Persistence, replay, read-only, tamper
# --------------------------------------------------------------------------- #


def test_publish_and_replay_byte_identical(admission, tmp_path):
    analysis = build_admitted_evidence_analysis(admission=admission)
    store = EvidenceAdmissionStore(tmp_path / 'adm')
    store.publish_admission(admission)
    store.publish_analysis(analysis)
    back = store.load_admission(admission.admission_id,
                                reconstruction_root=str(ROOT / RECON_DIR),
                                source_root=str(ROOT), program_id=REAL_PROGRAM_ID)
    assert back.payload_json == admission.payload_json
    back_analysis = store.load_analysis(analysis.analysis_id,
                                        reconstruction_root=str(ROOT / RECON_DIR),
                                        source_root=str(ROOT),
                                        program_id=REAL_PROGRAM_ID)
    assert back_analysis.payload_json == analysis.payload_json


def test_publish_idempotent_for_identical_bytes(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    store.publish_admission(admission)  # same bytes -> no conflict
    assert store._path(admission.admission_id).exists()


def test_conflicting_bytes_refuse(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    from agent.offline_snapshots import _publish
    from agent.provenance_aware_evidence_admission import _StoredAdmission
    raw = json.loads(store._path(admission.admission_id).read_bytes())
    raw['human_review_required'] = False  # content change, not authority
    with pytest.raises(SnapshotError):
        _publish(store._path(admission.admission_id),
                 _StoredAdmission(_canonical(raw)))


def test_admission_tamper_authority_flag_refuses(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    path = store._path(admission.admission_id)
    raw = json.loads(path.read_bytes())
    raw['vulnerability_confirmed'] = True
    path.write_text(json.dumps(raw))
    with pytest.raises(SnapshotError):
        store.load_admission(admission.admission_id,
                             reconstruction_root=str(ROOT / RECON_DIR),
                             source_root=str(ROOT), program_id=REAL_PROGRAM_ID)


def test_admission_tamper_permitted_uses_refuses(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    path = store._path(admission.admission_id)
    raw = json.loads(path.read_bytes())
    raw['permitted_uses'] = list(raw['permitted_uses']) + ['authorization']
    path.write_text(json.dumps(raw))
    with pytest.raises(SnapshotError):
        store.load_admission(admission.admission_id,
                             reconstruction_root=str(ROOT / RECON_DIR),
                             source_root=str(ROOT), program_id=REAL_PROGRAM_ID)


def test_admission_tamper_origin_refuses(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    path = store._path(admission.admission_id)
    raw = json.loads(path.read_bytes())
    raw['origin'] = 'NATIVE_RETAINED'
    path.write_text(json.dumps(raw))
    with pytest.raises(SnapshotError):
        store.load_admission(admission.admission_id,
                             reconstruction_root=str(ROOT / RECON_DIR),
                             source_root=str(ROOT), program_id=REAL_PROGRAM_ID)


def test_analysis_tamper_refuses(admission, tmp_path):
    analysis = build_admitted_evidence_analysis(admission=admission)
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    store.publish_analysis(analysis)
    path = store._path(analysis.analysis_id)
    raw = json.loads(path.read_bytes())
    raw['canonical_research_proposal_created'] = True
    path.write_text(json.dumps(raw))
    with pytest.raises(SnapshotError):
        store.load_analysis(analysis.analysis_id,
                            reconstruction_root=str(ROOT / RECON_DIR),
                            source_root=str(ROOT), program_id=REAL_PROGRAM_ID)


def test_analysis_key_mismatch_refuses(admission, tmp_path):
    analysis = build_admitted_evidence_analysis(admission=admission)
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    store.publish_analysis(analysis)
    with pytest.raises(SnapshotError):
        store.load_analysis('0' * 64, reconstruction_root=str(ROOT / RECON_DIR),
                            source_root=str(ROOT), program_id=REAL_PROGRAM_ID)


def test_missing_reconstruction_refuses(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path)
    with pytest.raises(SnapshotError):
        store.load_admission(admission.admission_id,
                             reconstruction_root=str(tmp_path),
                             source_root=str(ROOT), program_id=REAL_PROGRAM_ID)


def test_missing_source_root_refuses(admission, tmp_path):
    store = EvidenceAdmissionStore(tmp_path / 'adm')
    store.publish_admission(admission)
    with pytest.raises(SnapshotError):
        store.load_admission(admission.admission_id,
                             reconstruction_root=str(ROOT / RECON_DIR),
                             source_root=str(tmp_path), program_id=REAL_PROGRAM_ID)


def test_load_never_writes(tmp_path):
    before = {p.stat().st_mtime_ns for p in tmp_path.rglob('*') if p.is_file()}
    store = EvidenceAdmissionStore(tmp_path)
    with pytest.raises(SnapshotError):
        store.load_admission('0' * 64, reconstruction_root=str(ROOT / RECON_DIR),
                             source_root=str(ROOT), program_id=REAL_PROGRAM_ID)
    after = {p.stat().st_mtime_ns for p in tmp_path.rglob('*') if p.is_file()}
    assert before == after


# --------------------------------------------------------------------------- #
# Schema version pins
# --------------------------------------------------------------------------- #


def test_schema_and_policy_versions_pinned(admission):
    data = admission.to_dict()
    assert data['schema_version'] == ADMISSION_SCHEMA_VERSION
    assert data['policy_version'] == ADMISSION_POLICY_VERSION
    analysis = build_admitted_evidence_analysis(admission=admission)
    adata = analysis.to_dict()
    assert adata['schema_version'] == ANALYSIS_SCHEMA_VERSION
    assert adata['policy_version'] == ANALYSIS_POLICY_VERSION


def test_reconstruction_rebind_on_reload(admission, tmp_path):
    """Reload must bind the reconstruction whose bytes are actually retained."""
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    path = store._path(admission.admission_id)
    raw = json.loads(path.read_bytes())
    raw['reconstruction_id'] = 'a' * 64
    path.write_text(json.dumps(raw))
    with pytest.raises(SnapshotError):
        store.load_admission(admission.admission_id,
                             reconstruction_root=str(ROOT / RECON_DIR),
                             source_root=str(ROOT), program_id=REAL_PROGRAM_ID)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def test_cli_replay_matches_api(admission, tmp_path):
    analysis = build_admitted_evidence_analysis(admission=admission)
    store = EvidenceAdmissionStore(tmp_path)
    store.publish_admission(admission)
    store.publish_analysis(analysis)
    from agent import provenance_aware_evidence_admission as p
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = p.main(['--source-root', str(ROOT), '--program-id', REAL_PROGRAM_ID,
                       '--reconstruction-root', str(ROOT / RECON_DIR),
                       '--reconstruction-id', REAL_RECONSTRUCTION_ID,
                       '--admission-root', str(tmp_path),
                       '--replay-analysis-id', analysis.analysis_id])
    assert code == 0
    assert json.loads(buf.getvalue())['analysis_id'] == analysis.analysis_id


def test_cli_refuses_missing_input(tmp_path):
    from agent import provenance_aware_evidence_admission as p
    code = p.main(['--source-root', str(ROOT), '--program-id', REAL_PROGRAM_ID,
                   '--reconstruction-root', str(tmp_path),
                   '--reconstruction-id', '0' * 64])
    assert code == 2


# --------------------------------------------------------------------------- #
# Fresh-process replay under the offline guard
# --------------------------------------------------------------------------- #


WORKER = 'tests/admission_replay_worker.py'


def _run_replay_worker(tmp_path):
    env = dict(os.environ,
               PADMISSION_ROOT=str(tmp_path),
               PADMISSION_SOURCE_ROOT=str(ROOT),
               PADMISSION_RECON_ROOT=str(ROOT / RECON_DIR),
               PADMISSION_PROGRAM=REAL_PROGRAM_ID,
               PADMISSION_RECON_ID=REAL_RECONSTRUCTION_ID)
    import subprocess
    result = subprocess.run(
        [sys.executable, '-B', '_phase82b_recovery_offline.py', 'pytest',
         WORKER], cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    return result


def test_fresh_process_replay_twice(admission, tmp_path):
    """Two independent fresh processes must produce byte-identical output."""
    analysis = build_admitted_evidence_analysis(admission=admission)
    store = EvidenceAdmissionStore(tmp_path / 'adm')
    store.publish_admission(admission)
    store.publish_analysis(analysis)

    first = _run_replay_worker(tmp_path)
    assert first.returncode == 0, first.stdout[-2000:] + first.stderr[-2000:]
    assert 'RECOVERY_NETWORK_ATTEMPTS: 0' in first.stderr + first.stdout
    out_first = json.loads((tmp_path / 'replay-output.json').read_text())

    (tmp_path / 'replay-output.json').unlink()
    second = _run_replay_worker(tmp_path)
    assert second.returncode == 0, second.stdout[-2000:] + second.stderr[-2000:]
    assert 'RECOVERY_NETWORK_ATTEMPTS: 0' in second.stderr + second.stdout
    out_second = json.loads((tmp_path / 'replay-output.json').read_text())

    assert out_first == out_second
    assert out_first['admission_id'] == admission.admission_id
    assert out_first['analysis_id'] == analysis.analysis_id


def test_real_publication_replay_matches():
    """The real published production artifacts must reload byte-identically."""
    import os as _os
    pub = ROOT / 'data' / 'admission' / 'nextcloud-historical-v1'
    store = EvidenceAdmissionStore(pub)
    ids = sorted(name[:-5] for name in _os.listdir(pub))

    # The admission record is the one that reloads as an EvidenceAdmissionRecord.
    loaded = None
    for identity in ids:
        try:
            candidate = store.load_admission(
                identity, reconstruction_root=str(ROOT / RECON_DIR),
                source_root=str(ROOT), program_id=REAL_PROGRAM_ID)
        except (SnapshotError, ValueError):
            continue
        loaded = candidate
        break
    assert loaded is not None, 'no published admission record found'

    # The analysis is selected by the relation this test already asserts --
    # it must be the one that BELONGS to the loaded admission -- not by "the
    # other record in the directory".  The store holds both the pre-migration
    # pair (preserved, binding the superseded reconstruction) and the
    # migrated one, so "the other id" is no longer a single answer.
    analysis_id = None
    for identity in ids:
        if identity == loaded.admission_id:
            continue
        try:
            candidate = store.load_analysis(
                identity, reconstruction_root=str(ROOT / RECON_DIR),
                source_root=str(ROOT), program_id=REAL_PROGRAM_ID)
        except (SnapshotError, ValueError):
            continue
        if candidate.to_dict().get('admission_id') == loaded.admission_id:
            analysis_id = identity
            break
    assert analysis_id is not None, (
        'no analysis record belongs to admission %s' % loaded.admission_id)
    analysis = store.load_analysis(analysis_id,
                                   reconstruction_root=str(ROOT / RECON_DIR),
                                   source_root=str(ROOT),
                                   program_id=REAL_PROGRAM_ID)
    assert analysis.admission.admission_id == loaded.admission_id
    assert analysis.to_dict()['counts']['entries'] == 33
    assert analysis.to_dict()['counts']['hosts'] == 1
