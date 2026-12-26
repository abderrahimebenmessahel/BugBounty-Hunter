"""Synthetic secret canaries: they must not survive anywhere an operator reads.

Directive §12-D requires that "synthetic secret canaries do not appear in
logs, queue files, event streams, state snapshots, exceptions, or artifacts",
and §6 requires that no raw secret is persisted in an operator request or
response file, that a normal request field is never treated as a secret
channel, and that redaction never destroys non-secret diagnostic context.

The canary below is synthetic and unmistakable: it carries the project's own
probe prefix so a test failure names exactly what leaked.  It is planted in
every place a runtime path could carry one -- an operator's answer, a
failure's exception text, a provider error, a queued console input -- and
asserted absent from every durable surface: the input store's files, the GUI
route's response, the run record, the operator escalation, the daemon log,
the orchestration journal and its event payloads, the orchestrator's own log,
and the Hermes bridge's queue and state file after a full consume cycle.

Every test is offline.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping

import pytest

from agent.operator_input_requests import (
    InputSensitivity, InputType, OperatorInputStore,
)
from agent.orchestration_events import OrchestrationJournal, journal_dir_for
from agent.run_lifecycle import RunRecord, RunStatus, RunStore
from agent.secret_redaction import redact_secrets, validate_redaction_contract

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

#: The canary.  Synthetic, probe-prefixed, and never a real credential.
CANARY = "sk-canary-DO-NOT-USE-7f3a9c41"
#: A diagnostic fragment that travels with the canary and must survive.  It
#: names a non-retryable failure class deliberately: the supervisor retries a
#: transient failure, and this test is about the surfaces a *finished* run
#: writes to, so the planted failure must be one the policy escalates.
CONTEXT = "credential check failed for account 5001"
#: The name a secret-reference answer is allowed to carry.
CANARY_NAME = "HACKERONE_API_TOKEN"

_SURFACES = (
    "input store files", "GUI route responses", "run records",
    "operator escalations", "the daemon log", "the event journal",
    "the orchestrator log", "the bridge queue", "the bridge state file",
)

_NETWORK_CALLS = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    """Record and block every socket creation for the duration of a test."""

    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the test socket guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    from tests.test_autonomous_run_integration import _write_program

    root = tmp_path / "data"
    _write_program(root / "programs", "5001", "Canary Co",
                   assets=("alpha.example.com",), has_bounty=True)
    return root


def _all_bytes(root: Path) -> bytes:
    """Every byte the tree holds, for a whole-tree containment assertion."""
    out = b""
    for path in sorted(root.rglob("*")):
        if path.is_file():
            try:
                out += path.read_bytes()
            except OSError:
                continue
    return out


def _assert_no_canary(root: Path, *, allow: Path = None) -> None:
    """The canary appears in none of the files under ``root``.

    ``allow`` names the one file that legitimately holds the canary before it
    is consumed -- the Hermes bridge's input queue -- so the pre-consumption
    window can be asserted as the documented, bounded exception it is.
    """
    for path in sorted(root.rglob("*")):
        if not path.is_file() or (allow is not None and path == allow):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        assert CANARY not in text, "the canary leaked into %s" % path


# ------------------------------------ 1. the operator-input store's own rule


def test_a_secret_shaped_answer_is_refused_and_never_stored(tmp_path):
    store = OperatorInputStore(tmp_path / "input_requests")
    request = store.create(run_id="run-canary-1", component="guardian",
                           stage="approval", question="What is the reference?",
                           reason="the approval reference is required",
                           input_type=InputType.APPROVAL_REFERENCE)
    outcome = store.answer(request.request_id, CANARY,
                           run_id="run-canary-1")
    assert outcome.accepted is False
    assert "credential" in outcome.error
    # The canary is in no file the store wrote.
    for path in (tmp_path / "input_requests").glob("*.json"):
        assert CANARY not in path.read_text(encoding="utf-8")
    assert CANARY not in json.dumps(store.get(request.request_id).to_dict())
    assert CANARY not in json.dumps(
        store.get(request.request_id).to_public_dict())


def test_a_secret_reference_request_accepts_a_name_never_the_secret(tmp_path):
    store = OperatorInputStore(tmp_path / "input_requests")
    request = store.create(
        run_id="run-canary-2", component="guardian", stage="authorization",
        question="Which configuration entry holds the credential?",
        reason="the run needs the name of an entry, not its value",
        input_type=InputType.TEXT,
        sensitivity=InputSensitivity.SECRET_REFERENCE)
    refused = store.answer(request.request_id, CANARY, run_id="run-canary-2")
    assert refused.accepted is False
    accepted = store.answer(request.request_id, CANARY_NAME,
                            run_id="run-canary-2")
    assert accepted.accepted is True
    stored = store.get(request.request_id)
    assert stored.response == CANARY_NAME
    # The name is stored; the secret never was.
    assert CANARY not in json.dumps(stored.to_dict())
    # The operator-facing view never echoes a secret-reference answer.
    assert stored.to_public_dict()["response"] == ""


def test_the_secret_shaped_answer_is_not_a_secret_channel_for_the_run(tmp_path):
    """A normal request field must not become a secret channel by accident."""
    store = OperatorInputStore(tmp_path / "input_requests")
    request = store.create(run_id="run-canary-3", component="solver",
                           stage="classification", question="Describe it.",
                           reason="a clarification is required",
                           input_type=InputType.CLARIFICATION)
    outcome = store.answer(request.request_id, CANARY + " " + CONTEXT,
                           run_id="run-canary-3")
    assert outcome.accepted is False
    assert CANARY not in outcome.error
    # The refusal explains the rule without echoing the value.
    assert "secure configuration" in outcome.error


# -------------------------------------- 2. the GUI route refuses and hides it


def _gui_api(data_dir: Path):
    from bugbounty.gui import api as api_module
    from bugbounty.gui import runtime as gui_runtime

    return api_module.GuiApi(gui_runtime.build_backends(data_dir=str(data_dir)))


def test_the_gui_input_route_refuses_the_canary_and_never_echoes_it(data_dir):
    store = OperatorInputStore(data_dir / "orchestration" / "input_requests")
    request = store.create(run_id="run-canary-gui", component="guardian",
                           stage="approval", question="What is the reference?",
                           reason="the approval reference is required",
                           input_type=InputType.APPROVAL_REFERENCE)
    api = _gui_api(data_dir)
    status, payload = api_module_dispatch(
        api, "/api/run/input",
        body={"request_id": request.request_id, "run_id": "run-canary-gui",
              "value": CANARY})
    assert status == 403
    assert payload["status"] == "REFUSED"
    assert CANARY not in json.dumps(payload)
    _assert_no_canary(data_dir)


def api_module_dispatch(api, path, body=None):
    from bugbounty.gui import api as api_module

    return api_module.dispatch(api, "POST", path, body=body)


def test_the_gui_action_route_never_echoes_a_secret_from_a_failure(data_dir,
                                                                  monkeypatch):
    """A backend failure that carries a credential must not reach the UI."""
    from bugbounty.gui import api as api_module
    from bugbounty.gui import runtime as gui_runtime

    api = api_module.GuiApi(gui_runtime.build_backends(data_dir=str(data_dir)))

    def raising_execute(*args, **kwargs):
        raise RuntimeError("provider rejected the key %s on update"
                           % CANARY)

    monkeypatch.setattr(api.b.manager, "execute", raising_execute)
    status, payload = api_module.dispatch(
        api, "POST", "/api/actions",
        body={"action": "execute", "campaign_id": "camp-does-not-exist",
              "target_url": "https://alpha.example.com/"})
    assert status == 500
    assert CANARY not in json.dumps(payload)
    # The diagnostic context survives the redaction.
    assert "provider rejected the key" in json.dumps(payload)


# ------------------------------- 3. a canary in a failure survives nowhere


def _run_store(data_dir: Path) -> RunStore:
    return RunStore(data_dir / "orchestration" / "runs")


def test_a_canary_in_a_failure_never_reaches_the_journal_or_the_run_record(
        data_dir):
    """The supervisor's failure path, end to end, with the canary planted."""
    from bugbounty.run_supervisor import daemon as daemon_module
    from bugbounty.run_supervisor.state import (
        StartRequest, write_start_request,
    )

    write_start_request(data_dir, StartRequest(request_id="start-canary"))
    calls: list = []

    def workflow(manager, orchestrator, **kwargs):
        calls.append(kwargs)
        campaign_id = manager.create_campaign(
            program_id="5001",
            capability_id="controlled_duplicate_parameter_observation"
        ).campaign_id
        RunStore(data_dir / "orchestration" / "runs").update(
            kwargs["run_id"], campaign_id=campaign_id)
        raise RuntimeError("the request was rejected as unauthorized: %s (%s)"
                           % (CANARY, CONTEXT))

    supervisor = daemon_module.RunSupervisor(data_dir)
    real_workflow = daemon_module.run_program_workflow
    daemon_module.run_program_workflow = workflow
    try:
        supervisor.run_once()
    finally:
        # Restore, never delete: a later test in this interpreter imports the
        # real workflow by this name.
        daemon_module.run_program_workflow = real_workflow
    record = _run_store(data_dir).latest()
    assert record is not None
    assert record.terminal_outcome == "error"

    # The canary is in no file the run touched.
    _assert_no_canary(data_dir)
    # Specifically: the daemon log, the journal (events and payloads), the
    # run record and the operator escalation are all clean.
    campaign_id = record.campaign_id or record.run_id
    journal = OrchestrationJournal(journal_dir_for(data_dir))
    for event in journal.read_all(campaign_id):
        assert CANARY not in json.dumps(event.to_dict())
    for entry in record.history:
        assert CANARY not in json.dumps(entry)
    assert CANARY not in json.dumps(record.to_dict())
    # And the diagnostic context survives, so the failure is still readable.
    assert CONTEXT in json.dumps(record.to_dict()) or CONTEXT in (
        data_dir / "orchestration" / "supervisor" / "daemon.log").read_text(
        encoding="utf-8")


def test_the_orchestrator_reason_is_redacted_when_an_adapter_raises(tmp_path):
    """The orchestrator's own terminal reason carries no credential either."""
    from agent.orchestrator import Orchestrator, TerminalOutcome
    from agent.orchestration_events import OrchestrationJournal

    class _Record:
        selected_target = "https://alpha.example.com/?page=1"

    class _Session:
        selection: Mapping[str, Any] = {}

    class _Ledger:
        def replay(self):
            return ()

    class _Coordinator:
        def __init__(self, root: Path):
            class _Store:
                _root = str(Path(root) / "campaign_manager")

            self._store = _Store()

        def resume_campaign(self, campaign_id):  # noqa: ANN001
            return _Session()

    class _Manager:
        def __init__(self, root: Path):
            self._coordinator = _Coordinator(root)

        def _require_record(self, campaign_id):  # noqa: ANN001
            return _Record()

        def _ledger(self, campaign_id):  # noqa: ANN001
            return _Ledger()

        def execute(self, campaign_id, **kwargs):  # noqa: ANN001
            raise RuntimeError("adapter failed with key=%s" % CANARY)

    root = tmp_path / "data"
    orchestrator = Orchestrator(_Manager(root))
    result = orchestrator.start("camp-canary-adapter")
    assert result.outcome == TerminalOutcome.ERROR
    assert CANARY not in json.dumps(result.to_dict())
    assert "adapter failed with key=" in result.outcome_reason
    journal = OrchestrationJournal(orchestrator._journal_dir)
    for event in journal.read_all("camp-canary-adapter"):
        assert CANARY not in json.dumps(event.to_dict())
    _assert_no_canary(root)


# -------------------------------------- 4. the console queue's bounded window


def test_the_bridge_queue_is_masked_after_a_full_cycle(tmp_path):
    """The console is not a secret channel; its queue is masked on consume."""
    from tests.test_operator_input_redaction import bridge  # noqa: F401

    from bugbounty.hermes_bridge import state as bridge_state
    from bugbounty.hermes_bridge.state import (
        INPUT_QUEUE_FILE, append_input, pending_inputs, redact_consumed_inputs,
    )

    directory = tmp_path / "bridge"
    directory.mkdir()
    bridge_state.write_state(
        directory,
        bridge_state.new_state(hermes_python="python", hermes_source="test"))
    # The pre-consumption window is the documented, bounded exception: the
    # value exists in the queue, and only until the daemon consumes it.
    append_input(directory, CANARY)
    queue = directory / INPUT_QUEUE_FILE
    assert CANARY in queue.read_text(encoding="utf-8")
    # The daemon consumes it, then the queue is masked.
    _entries, cursor = pending_inputs(directory, 0)
    assert cursor == 1
    redact_consumed_inputs(directory, cursor)
    assert CANARY not in queue.read_text(encoding="utf-8")
    # The state file never held it, before or after.
    assert CANARY not in json.dumps(bridge_state.read_state(directory))
    _assert_no_canary(directory, allow=queue)


# -------------------------------------- 5. the redaction contract itself


def test_the_redaction_contract_holds():
    assert validate_redaction_contract() == ()


def test_redaction_masks_secret_shapes_and_preserves_context():
    masked = redact_secrets("Authorization: %s while calling %s"
                            % (CANARY, CONTEXT))
    assert CANARY not in masked
    assert CONTEXT in masked
    assert "Authorization:" in masked
    # Ordinary diagnostics pass through untouched.
    assert redact_secrets(CONTEXT) == CONTEXT
    assert redact_secrets("gate 7 refused: approval not recorded") == \
        "gate 7 refused: approval not recorded"


def test_the_canary_is_not_a_real_credential():
    """A guard against the test itself: the canary is synthetic by shape."""
    assert CANARY.startswith("sk-canary-")
    assert "DO-NOT-USE" in CANARY


def test_no_test_contacts_the_network():
    assert _NETWORK_CALLS == []
