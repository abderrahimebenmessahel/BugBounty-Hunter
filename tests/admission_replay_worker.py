"""Fresh-process replay of a published admission + analysis under the offline guard.

Loaded explicitly by the focused test; not collected by default. Every socket
constructor is patched to refuse so a replay cannot reach the network.
"""
import json
import os
from pathlib import Path

import socket

from agent.historical_reconstruction_import import HistoricalReconstructionStore
from agent.provenance_aware_evidence_admission import (
    EvidenceAdmissionStore, admit_reconstruction_evidence,
    build_admitted_evidence_analysis)


def _refuse_socket(*args, **kwargs):
    raise AssertionError('network access attempted during offline replay')


socket.socket = _refuse_socket
socket.getaddrinfo = _refuse_socket
socket.gethostbyaddr = _refuse_socket


def test_admission_replay():
    root = Path(os.environ['PADMISSION_ROOT'])
    source_root = Path(os.environ['PADMISSION_SOURCE_ROOT'])
    recon_root = Path(os.environ['PADMISSION_RECON_ROOT'])
    program_id = os.environ['PADMISSION_PROGRAM']
    reconstruction_id = os.environ['PADMISSION_RECON_ID']

    reconstruction = HistoricalReconstructionStore(recon_root).load(
        reconstruction_id, source_root=source_root)
    admission = admit_reconstruction_evidence(reconstruction=reconstruction,
                                              program_id=program_id)
    analysis = build_admitted_evidence_analysis(admission=admission)

    store = EvidenceAdmissionStore(root / 'adm')
    back_admission = store.load_admission(
        admission.admission_id, reconstruction_root=recon_root,
        source_root=source_root, program_id=program_id)
    back_analysis = store.load_analysis(
        analysis.analysis_id, reconstruction_root=recon_root,
        source_root=source_root, program_id=program_id)

    assert back_admission.payload_json == admission.payload_json
    assert back_analysis.payload_json == analysis.payload_json
    (root / 'replay-output.json').write_text(json.dumps({
        'admission_id': admission.admission_id,
        'analysis_id': analysis.analysis_id,
        'admission_sha256': __import__('hashlib').sha256(
            admission.payload_json).hexdigest(),
        'analysis_sha256': __import__('hashlib').sha256(
            analysis.payload_json).hexdigest(),
    }, sort_keys=True), encoding='utf-8')
