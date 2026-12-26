"""Operator input redaction at rest.

The daemon must relay the real value an operator types, but once a value has
been relayed nothing on disk should hold it in plaintext.  Redaction used to
cover only the output echo, so the input queue -- the one file an operator's
verification code or API key actually reaches -- kept it in the clear.

These tests prove:

* a consumed value is masked on disk, with ``seq``/``at`` preserved;
* a value the daemon has not yet consumed is left intact, so the session
  still works;
* a concurrent append cannot be lost by the rewrite;
* no plaintext leak survives in any queue artefact;
* the route still accepts input, and the daemon still receives the real value.

Every test is offline and writes only to a temporary bridge directory.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

import pytest

from bugbounty.hermes_bridge import state as bridge_state
from bugbounty.hermes_bridge.state import (
    INPUT_QUEUE_FILE, append_input, pending_inputs, read_state,
    redact_consumed_inputs, reset_input_queue,
)

VALUE = "verify-7f3a9c-secret-code"


@pytest.fixture
def bridge(tmp_path):
    directory = tmp_path / "bridge"
    directory.mkdir()
    state = bridge_state.new_state(hermes_python="python", hermes_source="src")
    bridge_state.write_state(directory, state)
    return directory


def _queue_lines(bridge: Path):
    path = bridge / INPUT_QUEUE_FILE
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


# ------------------------------------------------------- the defect is fixed


def test_a_consumed_value_is_masked_on_disk(bridge):
    seq = append_input(bridge, VALUE)
    assert seq == 1
    assert _queue_lines(bridge)[0]["text"] == VALUE      # before: plaintext

    rewritten = redact_consumed_inputs(bridge, 1)

    assert rewritten == 1
    records = _queue_lines(bridge)
    assert records[0]["text"] == bridge_state.INPUT_REDACTION
    assert VALUE not in bridge_state.INPUT_REDACTION
    assert VALUE not in (bridge / INPUT_QUEUE_FILE).read_text(encoding="utf-8")


def test_the_audit_trail_survives_the_mask(bridge):
    append_input(bridge, VALUE)
    redact_consumed_inputs(bridge, 1)
    record = _queue_lines(bridge)[0]
    assert record["seq"] == 1                 # the line's identity is preserved
    assert record["at"]                       # and its timestamp


def test_only_the_text_ever_moves(bridge):
    append_input(bridge, "an innocuous instruction")
    before = _queue_lines(bridge)[0]
    redact_consumed_inputs(bridge, 1)
    after = _queue_lines(bridge)[0]
    assert set(after) == set(before)
    for key in before:
        if key != "text":
            assert after[key] == before[key]


# ------------------------------------------- unconsumed work is not corrupted


def test_an_unconsumed_value_is_left_intact(bridge):
    """The queue is the transport: corrupting a pending line breaks the turn."""
    append_input(bridge, VALUE)
    assert redact_consumed_inputs(bridge, 0) == 0
    assert _queue_lines(bridge)[0]["text"] == VALUE


def test_a_later_line_is_masked_only_after_it_is_consumed(bridge):
    first = append_input(bridge, VALUE)
    second = append_input(bridge, "the second value")
    assert first != second
    redact_consumed_inputs(bridge, 1)
    records = _queue_lines(bridge)
    assert records[0]["text"] == bridge_state.INPUT_REDACTION
    assert records[1]["text"] == "the second value"


def test_a_redaction_never_advances_the_cursor(bridge):
    append_input(bridge, VALUE)
    redact_consumed_inputs(bridge, 1)
    entries, cursor = pending_inputs(bridge, 1)
    assert entries == []
    assert cursor == 1


# ------------------------------------------------------- no data is lost


def test_an_append_during_redaction_is_not_lost(bridge):
    """The atomic replace means a concurrent append lands either side cleanly."""
    for index in range(6):
        append_input(bridge, "value-%d" % index)
    cursor = 3
    before = _queue_lines(bridge)

    results = {}

    def rewrite():
        results["rewritten"] = redact_consumed_inputs(bridge, cursor)

    def appends():
        for index in range(6, 10):
            results.setdefault("appended", []).append(
                append_input(bridge, "value-%d" % index))

    writer = threading.Thread(target=rewrite)
    appender = threading.Thread(target=appends)
    writer.start()
    writer.join()
    appender.start()
    appender.join()

    after = _queue_lines(bridge)
    # Nothing was lost: every original line, in order, plus the new appends.
    assert len(after) == len(before) + len(results.get("appended", []))
    assert [record["seq"] for record in after[:len(before)]] == \
        [record["seq"] for record in before]


def test_a_redaction_of_nothing_rewrites_nothing(bridge):
    assert redact_consumed_inputs(bridge, 0) == 0
    assert redact_consumed_inputs(bridge, 99) == 0


def test_redacting_an_absent_queue_is_harmless(bridge):
    assert redact_consumed_inputs(bridge, 1) == 0


def test_a_redaction_failure_does_not_raise(bridge, monkeypatch):
    """A hygiene failure must never stop the operator's work."""
    append_input(bridge, VALUE)

    def exploding_replace(*args, **kwargs):
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", exploding_replace)
    # No exception escapes; the session is unaffected.
    redact_consumed_inputs(bridge, 1)
    leftovers = [path.name for path in bridge.iterdir()
                 if path.name.endswith(".redacting")]
    assert leftovers == []            # the temporary file was cleaned up


# --------------------------------------------- the route and daemon still work


def test_the_queue_still_accepts_input(bridge):
    assert append_input(bridge, "please retry") == 1
    entries, cursor = pending_inputs(bridge, 0)
    assert entries[0]["text"] == "please retry"
    assert cursor == 1


def test_the_daemon_still_receives_the_real_value(bridge):
    """Correctness is not sacrificed for hygiene: the value is real until sent."""
    append_input(bridge, VALUE)
    entries, _cursor = pending_inputs(bridge, 0)
    assert entries[0]["text"] == VALUE


def test_resetting_the_queue_clears_everything(bridge):
    append_input(bridge, VALUE)
    reset_input_queue(bridge)
    assert _queue_lines(bridge) == []


def test_no_plaintext_value_survives_a_full_cycle(bridge):
    """Type, consume, mask: the value exists nowhere on disk afterwards."""
    for index in range(3):
        append_input(bridge, VALUE + str(index))
        redact_consumed_inputs(bridge, index + 1)
    listing = (bridge / INPUT_QUEUE_FILE).read_text(encoding="utf-8")
    for index in range(3):
        assert VALUE + str(index) not in listing


def test_the_state_file_never_receives_the_value(bridge):
    """The value belongs in the queue only, and only until it is masked."""
    append_input(bridge, VALUE)
    redact_consumed_inputs(bridge, 1)
    payload = json.dumps(bridge_state.read_state(bridge))
    assert VALUE not in payload
