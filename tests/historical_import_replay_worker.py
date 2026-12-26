"""Explicit fresh-process replay worker; not default-collected."""
import os
from pathlib import Path
import socket
from unittest import mock

from agent.historical_reconstruction_import import HistoricalReconstructionStore


def test_replay():
    root = Path(__file__).resolve().parents[1]
    store = Path(os.environ['HIMPORT_STORE'])
    with mock.patch.object(socket, 'socket', side_effect=AssertionError('socket construction')):
        record = HistoricalReconstructionStore(store).load(os.environ['HIMPORT_ID'], source_root=root)
        assert record.to_dict()['pipeline']['native_admission'] == 'BLOCKED'
    (store / 'replay-output.json').write_bytes(record.payload_json)
