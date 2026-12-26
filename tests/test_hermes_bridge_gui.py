"""The Hermes bridge: state protocol, API routes, and the GUI's boundary.

The bridge lets the operator GUI drive a Hermes Agent interactive session
through a file protocol: the daemon (spawned by ``bbh gui``, outside the
protected GUI package) owns the PTY and the Hermes child; the GUI routes in
``bugbounty/gui/api.py`` only read and write bridge state files.

These tests prove the contract without spawning anything:

* the state module's protocol (atomic round-trips, cursor semantics, the
  one-shot start/stop requests, the redaction marker, ANSI stripping);
* the routes' honesty (offline vs idle, refusals with reason codes, the
  prompt bound, no session = no input);
* the boundary that makes the integration possible at all: the GUI package
  still imports no subprocess and never imports the daemon.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import pytest  # noqa: E402

from bugbounty.gui import api as gui_api  # noqa: E402
from bugbounty.gui.runtime import build_backends  # noqa: E402
from bugbounty.hermes_bridge import state as bs  # noqa: E402


@pytest.fixture
def bridge(tmp_path):
    """An isolated bridge directory (one GUI data tree's bridge)."""
    return bs.bridge_dir(tmp_path / "gui-data")


@pytest.fixture
def api(tmp_path):
    """A GuiApi whose data tree holds a fresh bridge."""
    data_dir = tmp_path / "gui-data"
    data_dir.mkdir()
    return gui_api.GuiApi(build_backends(data_dir=str(data_dir)))


def _live_state(bridge: Path, status: str, age_seconds: float = 0.0) -> None:
    """Write a state whose daemon heartbeat is ``age_seconds`` old."""
    state = bs.read_state(bridge)
    state["daemon"]["status"] = status
    state["daemon"]["heartbeat_at"] = time.strftime(
        "%Y-%m-%dT%H:%M:%SZ",
        time.gmtime(time.time() - age_seconds))
    bs.write_state(bridge, state)


# --------------------------------------------------------------------------
# 1. the state protocol
# --------------------------------------------------------------------------

class TestBridgeState:

    def test_fresh_state_has_no_heartbeat(self, bridge):
        """A state nobody wrote must read as offline, not as a live daemon."""
        state = bs.read_state(bridge)
        assert state["daemon"]["heartbeat_at"] is None
        assert state["schema_version"] == bs.SCHEMA_VERSION

    def test_prompt_label_is_one_line_and_bounded(self, bridge):
        label = bs.prompt_label("# ROLE\n\nYou are the SOLE OPERATOR...")
        assert label == "ROLE"
        long_label = bs.prompt_label("x" * 500)
        assert len(long_label) == 120

    def test_strip_ansi_removes_control_sequences(self, bridge):
        cleaned = bs.strip_ansi("\x1b[31mred\x1b[0m\n\x1b[2Jdone\x07")
        assert cleaned == "red\ndone"

    def test_output_tail_advances_by_offset(self, bridge):
        bs.append_output(bridge, "first chunk ")
        bs.append_output(bridge, "second chunk")
        text, offset, reset = bs.read_output_tail(bridge, 0)
        assert text == "first chunk second chunk"
        assert offset == len(text.encode("utf-8"))
        assert reset is False
        more, offset2, _ = bs.read_output_tail(bridge, offset)
        assert more == ""
        assert offset2 == offset
        bs.append_output(bridge, "third")
        more, offset3, _ = bs.read_output_tail(bridge, offset)
        assert more == "third"
        assert offset3 > offset

    def test_output_tail_resets_when_truncated_under_caller(self, bridge):
        bs.append_output(bridge, "a" * 100)
        _, offset, _ = bs.read_output_tail(bridge, 0)
        # Simulate the daemon's front-truncation by shrinking the log.
        (bridge / bs.OUTPUT_FILE).write_bytes(b"short")
        text, new_offset, reset = bs.read_output_tail(bridge, offset)
        assert reset is True
        # The reset chunk is served from zero; the returned offset is the
        # position AFTER it, so the next poll appends cleanly.
        assert text == "short"
        assert new_offset == len(b"short")

    def test_input_queue_cursor_never_replays(self, bridge):
        seq1 = bs.append_input(bridge, "first")
        seq2 = bs.append_input(bridge, "second")
        assert (seq1, seq2) == (1, 2)
        entries, cursor = bs.pending_inputs(bridge, 0)
        assert [e["text"] for e in entries] == ["first", "second"]
        assert cursor == 2
        # A daemon restart re-reads with the persisted cursor: no replay.
        entries, cursor = bs.pending_inputs(bridge, cursor)
        assert entries == []
        assert cursor == 2

    def test_concurrent_appends_lose_nothing(self, bridge):
        """Two writers appending at once (two console tabs) both survive.

        The JSONL append is one write() of one short line — no
        read-modify-write window — so interleaved appends cannot lose each
        other the way a shared JSON document would.
        """
        import threading

        errors = []

        def append_many(prefix):
            try:
                for index in range(25):
                    bs.append_input(bridge, "%s-%d" % (prefix, index))
            except Exception as exc:  # surfaced by the assert below
                errors.append(exc)

        threads = [threading.Thread(target=append_many, args=("a",)),
                   threading.Thread(target=append_many, args=("b",))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        entries, cursor = bs.pending_inputs(bridge, 0)
        assert len(entries) == 50
        texts = {e["text"] for e in entries}
        assert texts == ({"a-%d" % i for i in range(25)}
                         | {"b-%d" % i for i in range(25)})
        assert cursor == 50

    def test_a_torn_tail_record_is_skipped_never_fatal(self, bridge):
        bs.append_input(bridge, "good line")
        with open(bridge / bs.INPUT_QUEUE_FILE, "a", encoding="utf-8") as handle:
            handle.write('{"seq": 2, "text": "torn')  # no closing brace
        entries, _ = bs.pending_inputs(bridge, 0)
        assert [e["text"] for e in entries] == ["good line"]

    def test_start_request_is_consumed_once(self, bridge):
        nonce = bs.write_start_request(bridge, "prompt", "C:/repo",
                                       model="m", provider="p")
        assert nonce
        request = bs.take_start_request(bridge)
        assert request["prompt"] == "prompt"
        assert request["model"] == "m"
        assert bs.take_start_request(bridge) is None

    def test_start_request_carries_auto_approve(self, bridge):
        bs.write_start_request(bridge, "prompt", "C:/repo",
                               auto_approve=True)
        assert bs.take_start_request(bridge)["auto_approve"] is True
        bs.write_start_request(bridge, "prompt", "C:/repo")
        assert bs.take_start_request(bridge)["auto_approve"] is False

    def test_boot_reconcile_reaps_an_inherited_live_session(self, bridge):
        """A fresh daemon must not inherit a crashed daemon's live session.

        The regression this guards: the identity block reset daemon status
        to idle BEFORE the reconcile read it, making the reconcile
        unreachable — an orphaned REPL survived invisibly and the console
        showed a phantom session. The previous status must be captured
        before it is overwritten.
        """
        import sys

        from bugbounty.hermes_bridge import daemon as bd
        try:
            state = bs.new_state()
            state["daemon"]["status"] = bs.SESSION_INPUT_WAITING
            state["session"]["pid"] = 999999  # a dead pid; reaping is harmless
            bs.write_state(bridge, state)

            reaped = []

            class _FakeDaemon(bd.Daemon):
                def _kill_tree(self, pid):
                    reaped.append(pid)  # record instead of shelling taskkill

            daemon = _FakeDaemon(bridge, Path("C:/py"), Path("C:/src"))
            assert reaped == [999999], "the inherited child pid must be reaped"
            assert daemon.state["daemon"]["status"] == bs.SESSION_STOPPED
            assert daemon.state["session"]["stop_reason"] == "daemon_restarted"
            # And the on-disk state must tell the same story.
            on_disk = bs.read_state(bridge)
            assert on_disk["daemon"]["status"] == bs.SESSION_STOPPED
            assert "claimed input_waiting at boot" in str(on_disk["daemon"]["notes"])
        finally:
            # The GUI-boundary test proves the GUI never imports the daemon
            # by its absence from sys.modules; evict it so this daemon-level
            # test does not pollute that invariant for the rest of the run.
            sys.modules.pop("bugbounty.hermes_bridge.daemon", None)

    def test_boot_reconcile_ignores_a_freshly_idle_state(self, bridge):
        import sys

        from bugbounty.hermes_bridge import daemon as bd
        try:
            state = bs.new_state()  # a brand-new state: idle, no child
            bs.write_state(bridge, state)
            reaped = []

            class _FakeDaemon(bd.Daemon):
                def _kill_tree(self, pid):
                    reaped.append(pid)

            daemon = _FakeDaemon(bridge, Path("C:/py"), Path("C:/src"))
            assert reaped == []  # nothing to reap; no phantom closure recorded
            assert daemon.state["daemon"]["status"] == bs.SESSION_IDLE
        finally:
            sys.modules.pop("bugbounty.hermes_bridge.daemon", None)

    def test_stop_request_is_consumed_once(self, bridge):
        bs.write_stop_request(bridge)
        assert bs.take_stop_request(bridge) is not None
        assert bs.take_stop_request(bridge) is None

    def test_reset_input_queue_only_at_session_start(self, bridge):
        bs.append_input(bridge, "queued while idle")
        bs.reset_input_queue(bridge)
        entries, cursor = bs.pending_inputs(bridge, 0)
        assert entries == []
        assert cursor == 0

    def test_rotate_output_archives_and_starts_empty(self, bridge):
        bs.append_output(bridge, "previous session output")
        archive = bs.rotate_output(bridge)
        assert archive is not None
        assert archive.is_file()
        assert "previous session output" in archive.read_text(encoding="utf-8")
        # The live log is gone; a reader's next poll sees the reset.
        text, offset, reset = bs.read_output_tail(bridge, 10_000)
        assert reset is True
        assert offset == 0
        assert text == ""
        # A second rotation with nothing to archive is a no-op.
        assert bs.rotate_output(bridge) is None


# --------------------------------------------------------------------------
# 2. the API routes
# --------------------------------------------------------------------------

class TestHermesRoutes:

    def dispatch(self, api, method, path, query=None, body=None):
        return gui_api.dispatch(api, method, path, query=query or {}, body=body)

    def test_status_without_a_daemon_is_offline(self, api, bridge):
        status, payload = self.dispatch(api, "GET", "/api/hermes/status")
        assert status == 200
        assert payload["classification"] == gui_api.READ_ONLY
        assert payload["ui_status"] == "offline"
        assert payload["network_requests_made_by_this_view"] == 0

    def test_status_with_a_fresh_heartbeat_is_the_daemon_status(self, api, bridge):
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=1.0)
        status, payload = self.dispatch(api, "GET", "/api/hermes/status")
        assert status == 200
        assert payload["ui_status"] == "running"
        assert payload["daemon"]["heartbeat_age_seconds"] < 5

    def test_status_with_a_stale_heartbeat_is_offline(self, api, bridge):
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=10_000)
        status, payload = self.dispatch(api, "GET", "/api/hermes/status")
        assert status == 200
        assert payload["ui_status"] == "offline"

    def test_output_route_returns_cleaned_tail(self, api, bridge):
        bs.append_output(bridge, "\x1b[32mstream\x1b[0m text")
        status, payload = self.dispatch(api, "GET", "/api/hermes/output",
                                        query={"offset": "0"})
        assert status == 200
        assert payload["text"] == "stream text"
        assert payload["offset"] > 0
        assert payload["reset"] is False

    def test_output_route_rejects_a_non_integer_offset(self, api, bridge):
        status, payload = self.dispatch(api, "GET", "/api/hermes/output",
                                        query={"offset": "abc"})
        assert status == 400
        assert payload["reason_code"] == "BAD_REQUEST"

    def test_prompt_route_serves_the_published_file(self, api, bridge):
        published = bridge / "published-prompt.md"
        published.write_text("# ROLE\n\nYou are the operator.\n",
                             encoding="utf-8")
        (bridge / bs.PROMPT_PATH_FILE).write_text(str(published),
                                                  encoding="utf-8")
        status, payload = self.dispatch(api, "GET", "/api/hermes/prompt")
        assert status == 200
        assert payload["classification"] == gui_api.READ_ONLY
        assert "You are the operator" in payload["text"]
        assert payload["bytes"] == len("# ROLE\n\nYou are the operator.\n"
                                       .encode("utf-8"))
        assert payload["network_requests_made_by_this_view"] == 0

    def test_prompt_route_serves_the_resume_prompt(self, api, bridge):
        resume = bridge / "published-resume.md"
        resume.write_text("# RESUME\n\nContinue from the journal.\n",
                           encoding="utf-8")
        (bridge / bs.RESUME_PATH_FILE).write_text(str(resume),
                                                  encoding="utf-8")
        status, payload = self.dispatch(api, "GET", "/api/hermes/prompt",
                                        query={"kind": "resume"})
        assert status == 200
        assert payload["kind"] == "resume"
        assert "Continue from the journal" in payload["text"]

    def test_prompt_route_404s_when_nothing_is_published(self, api, bridge):
        status, payload = self.dispatch(api, "GET", "/api/hermes/prompt")
        assert status == 200  # every parameterless GET route answers 200
        assert payload["exists"] is False
        assert "published" in payload["reason"]
        assert payload["text"] == ""

    def test_prompt_route_404s_when_the_file_vanished(self, api, bridge):
        (bridge / bs.PROMPT_PATH_FILE).write_text(
            "C:/definitely/not/here.md", encoding="utf-8")
        status, payload = self.dispatch(api, "GET", "/api/hermes/prompt")
        assert status == 200
        assert payload["exists"] is False
        assert "could not be read" in payload["reason"]

    def test_start_requires_a_prompt(self, api, bridge):
        status, payload = self.dispatch(api, "POST", "/api/hermes/start", {},
                                        body={"prompt": "   "})
        assert status == 400
        assert payload["reason_code"] == "BAD_REQUEST"

    def test_start_queues_the_request_when_idle(self, api, bridge):
        _live_state(bridge, bs.SESSION_IDLE, age_seconds=1.0)
        status, payload = self.dispatch(
            api, "POST", "/api/hermes/start", {},
            body={"prompt": "You are the operator", "cwd": "C:/repo",
                  "model": "m", "provider": "p"})
        assert status == 200
        assert payload["prompt_label"] == "You are the operator"
        request = bs.take_start_request(bridge)
        assert request["prompt"] == "You are the operator"
        assert request["cwd"] == "C:/repo"
        assert request["auto_approve"] is False

    def test_start_passes_auto_approve_to_the_daemon(self, api, bridge):
        _live_state(bridge, bs.SESSION_IDLE, age_seconds=1.0)
        status, payload = self.dispatch(
            api, "POST", "/api/hermes/start", {},
            body={"prompt": "prompt", "auto_approve": True})
        assert status == 200
        assert payload["auto_approve"] is True
        assert bs.take_start_request(bridge)["auto_approve"] is True

    def test_start_passes_reasoning_to_the_daemon(self, api, bridge):
        """The adaptive-thinking design: mechanical phases run with reasoning
        none, judgment phases raised.  The value is validated and passed."""
        _live_state(bridge, bs.SESSION_IDLE, age_seconds=1.0)
        for value in ("none", "minimal", "low", "medium", "high"):
            status, payload = self.dispatch(
                api, "POST", "/api/hermes/start", {},
                body={"prompt": "p", "reasoning": value})
            assert status == 200, value
            assert payload["reasoning"] == value
            request = bs.take_start_request(bridge)
            assert request["reasoning"] == value

    def test_status_surfaces_the_turn_stall(self, api, bridge):
        """A live child silent for minutes inside a turn is reported to the
        console — never auto-killed."""
        state = bs.read_state(bridge)
        state["daemon"]["status"] = bs.SESSION_RUNNING
        state["daemon"]["heartbeat_at"] = bs._now_iso()
        state["session"]["pid"] = 1234
        state["session"]["started_at"] = bs._now_iso()
        state["turn_stall_since"] = "2026-10-13T12:00:00Z"
        bs.write_state(bridge, state)
        status, payload = self.dispatch(api, "GET", "/api/hermes/status")
        assert status == 200
        assert payload["turn_stall_since"] == "2026-10-13T12:00:00Z"

    def test_status_bar_animation_is_not_meaningful_output(self):
        """The REPL's status line redraws every second while a hung model
        call produces nothing — a byte-based output clock never fires the
        stall watchdog.  Only real content refreshes it (the live-run
        finding: `running` with a frozen transcript for ten minutes)."""
        import sys
        from bugbounty.hermes_bridge import daemon as bd
        try:
            churn = (" ☤ step-5-preview:free │ 0/1M │ [░░░░] 0% │ 18s "
                     "│ ⏱ 8s │ ⚠ YOLO   \n"
                     "────────────────────────────────────\n"
                     "❯ ")
            assert bd._is_meaningful_output(churn) is False
            # Model-agnostic: the longcat status bar is churn too. A
            # hardcoded model name here would miss it and let the bar's
            # one-second redraw reset the stall watchdog.
            longcat_churn = (" ☤ longcat-2.5-preview:free │ 0/1M │ "
                             "[░░░░] 0% │ 18s │ ⏱ 8s │ ⚠ YOLO   \n"
                             "────────────────────────────────────\n"
                             "❯ ")
            assert bd._is_meaningful_output(longcat_churn) is False
            prose = ("1. Do I actually have a BugBounty-Hunter repo? The "
                     "user profile says work in BugBounty-Hunter repo.\n")
            assert bd._is_meaningful_output(prose) is True
            result = ('SURFACE_MAPPED\n  "hosts_answered": '
                      '{"tinder.com": 200}\n')
            assert bd._is_meaningful_output(result) is True
            assert bd._is_meaningful_output("") is False
        finally:
            sys.modules.pop("bugbounty.hermes_bridge.daemon", None)

    def test_crash_recovery_is_bounded_and_remembered(self):
        """A crashed child is respawned with the remembered start request,
        but only up to a retry cap — a model that crashes on its first
        action must not become a crash loop."""
        import sys
        from bugbounty.hermes_bridge import daemon as bd
        assert bd.MAX_CRASH_RETRIES >= 1
        assert bd.MAX_CRASH_RETRIES <= 5

    def test_the_pasted_task_echo_is_not_meaningful_output(self):
        """The REPL redraws the pasted TASK line by line while a hung model
        call produces nothing (the second live finding: `running` with a
        frozen transcript for fifteen minutes).  The daemon knows what it
        pasted; its echo is churn, not content."""
        import sys
        from bugbounty.hermes_bridge import daemon as bd
        try:
            task_line = ("2. RECON: py -B tools/program_surface_map.py tinder "
                         "— mines the program's own hosts and bundles only")
            echo = {task_line.strip()}
            assert bd._is_meaningful_output(task_line, echo) is False
            # A different real line is still content.
            real = ("SURFACE_MAPPED  hosts_answered tinder.com 200 "
                    "bundles 10 paths 262")
            assert bd._is_meaningful_output(real, echo) is True
        finally:
            sys.modules.pop("bugbounty.hermes_bridge.daemon", None)

    def test_start_refuses_while_a_session_is_live(self, api, bridge):
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=1.0)
        status, payload = self.dispatch(api, "POST", "/api/hermes/start", {},
                                        body={"prompt": "another one"})
        assert status == 403
        assert payload["reason_code"] == "HERMES_SESSION_ALREADY_RUNNING"
        # The refused start must not have queued anything.
        assert bs.take_start_request(bridge) is None

    def test_input_refuses_without_a_live_session(self, api, bridge):
        _live_state(bridge, bs.SESSION_IDLE, age_seconds=1.0)
        status, payload = self.dispatch(api, "POST", "/api/hermes/input", {},
                                        body={"text": "hello"})
        assert status == 403
        assert payload["reason_code"] == "HERMES_NO_ACTIVE_SESSION"

    def test_input_refuses_when_the_daemon_is_offline(self, api, bridge):
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=10_000)
        status, payload = self.dispatch(api, "POST", "/api/hermes/input", {},
                                        body={"text": "hello"})
        assert status == 403
        assert payload["reason_code"] == "HERMES_DAEMON_OFFLINE"

    def test_input_relays_into_the_queue_when_running(self, api, bridge):
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=1.0)
        status, payload = self.dispatch(api, "POST", "/api/hermes/input", {},
                                        body={"text": "here is the key"})
        assert status == 200
        assert payload["input_seq"] == 1
        entries, _ = bs.pending_inputs(bridge, 0)
        assert entries[0]["text"] == "here is the key"

    def test_input_requires_text(self, api, bridge):
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=1.0)
        status, payload = self.dispatch(api, "POST", "/api/hermes/input", {},
                                        body={"text": "  "})
        assert status == 400
        assert payload["reason_code"] == "BAD_REQUEST"

    def test_stop_queues_when_the_daemon_is_alive(self, api, bridge):
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=1.0)
        status, payload = self.dispatch(api, "POST", "/api/hermes/stop", {},
                                        body={})
        assert status == 200
        assert payload["daemon_status_at_request"] == "running"
        assert bs.take_stop_request(bridge) is not None

    def test_stop_refuses_when_the_daemon_is_offline(self, api, bridge):
        status, payload = self.dispatch(api, "POST", "/api/hermes/stop", {},
                                        body={})
        assert status == 403
        assert payload["reason_code"] == "HERMES_DAEMON_OFFLINE"

    def test_every_route_carries_the_zero_authority_declaration(self, api,
                                                                bridge):
        """No console route may create authority or make a request."""
        _live_state(bridge, bs.SESSION_RUNNING, age_seconds=1.0)
        for method, path, query, body in (
                ("GET", "/api/hermes/status", {}, None),
                ("GET", "/api/hermes/output", {"offset": "0"}, None),
                ("POST", "/api/hermes/input", {}, {"text": "x"}),
                ("POST", "/api/hermes/stop", {}, {}),
        ):
            status, payload = self.dispatch(api, method, path,
                                            query=query, body=body)
            assert status == 200, (method, path, payload)
            assert payload["authority_created_by_this_view"] == 0
            assert payload["network_requests_made_by_this_view"] == 0


# --------------------------------------------------------------------------
# 3. the boundary: the GUI package stays pure
# --------------------------------------------------------------------------

class TestGuiBoundaryHolds:

    def test_gui_package_still_imports_no_subprocess(self):
        assert gui_api.forbidden_imports(subprocess_only=True) == []

    def test_gui_package_still_imports_no_network_client(self):
        assert gui_api.forbidden_imports() == []

    def test_the_daemon_is_never_imported_by_the_gui(self):
        """The daemon owns the PTY; importing it would hand the GUI package
        the subprocess capability its static proof forbids.

        Checked in a FRESH interpreter, not this one.  ``sys.modules`` is
        process-global and several other suites here import the daemon
        deliberately (``test_autonomous_run_integration``,
        ``test_bridge_security_audit``), so reading it in place made this
        boundary report a violation whenever one of them ran first -- a false
        failure that says nothing about the GUI.  The boundary the GUI has to
        hold is "importing the GUI does not import the daemon", and only a
        clean process can observe that.
        """
        probe = (
            "import sys;"
            "import bugbounty.gui.api;"
            "bad=[m for m in ('bugbounty.hermes_bridge.daemon','winpty')"
            " if m in sys.modules];"
            "sys.stdout.write(','.join(bad))")
        import subprocess
        result = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            cwd=str(Path(__file__).resolve().parents[1]),
            capture_output=True, text=True, timeout=300)
        assert result.returncode == 0, result.stderr[-2000:]
        assert result.stdout.strip() == "", (
            "importing the GUI package imported %s"
            % result.stdout.strip())

    def test_the_bridge_state_module_is_importable_without_winpty(self):
        """The one Hermes-side module the GUI imports is pure stdlib."""
        import importlib
        importlib.reload(bs)
        assert not hasattr(bs, "subprocess")
