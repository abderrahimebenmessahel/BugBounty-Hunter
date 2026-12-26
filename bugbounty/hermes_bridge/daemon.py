"""bugbounty.hermes_bridge.daemon — the Hermes operator session daemon.

One long-running process per ``bbh gui`` instance. It owns exactly one
capability the rest of the project deliberately lacks: it spawns a Hermes
Agent interactive session (``cli.py`` under a Windows ConPTY via winpty) and
relays between that PTY and the file-based bridge protocol:

    start/stop requests  ──▶ daemon ──▶ PTY ──▶ Hermes REPL
    PTY output           ◀── daemon ◀── (redacted) ──▶ output.log
    operator input       ◀── daemon ◀── input_queue.json

Everything the operator types is redacted out of ``output.log`` before it is
written (operator prompt §1.10): the daemon remembers the exact strings it
sent and replaces their PTY echo with ``⟨input redacted⟩``. The prompt text
itself is never persisted — only a one-line label.

Run by the CLI command (``bbh gui``), never by the GUI package::

    python -m bugbounty.hermes_bridge.daemon --data-dir <data_dir>

The daemon is the only writer of ``session_state.json`` and ``output.log``.
It never opens a socket. If it dies, the heartbeat goes stale and the GUI
reports the bridge as offline — an honest absence, never a silent failure.
"""

from __future__ import annotations

import argparse
import os
import json
import select
import signal
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from bugbounty.hermes_bridge import state as st

#: Loop cadence. Also the input-queue poll latency.
POLL_SECONDS = 0.5

#: Silence after which a live session is *inferred* to be waiting for input.
#: An inference, always labelled as one — the stream is the authority.
IDLE_SECONDS = 8.0

# A live child that has produced NO output for this many seconds is stalled
# INSIDE a turn — the free-model thinking-phase stall the chain test hit (20
# minutes, zero output).  The console reports it; nothing is auto-killed.
TURN_STALL_SECONDS = 300.0
# Crash auto-recovery: how many times a crashed child is respawned before
# the daemon gives up and reports the error. A model that crashes on its
# first action (e.g. an invalid tool call) exhausts this and stops — no
# crash loop.
MAX_CRASH_RETRIES = 3

#: How long to wait for the REPL's input prompt before sending the prompt
#: anyway (the REPL buffers nothing typed before it is ready).
READY_TIMEOUT_SECONDS = 30.0

#: Substrings that prove the REPL painted its input prompt (the banner art
#: appears first; the input box is the signal that typing is live — sending
#: during banner rendering loses the submit).
READY_MARKERS = ("Ask anything", "Welcome to Hermes Agent")

#: A floor under the ready wait even when a marker is seen early: the banner
#: renders top-down and the input box is the last thing painted.
MIN_READY_SECONDS = 8.0

#: Bracketed-paste framing, exactly like a terminal paste gesture.
PASTE_START = "\x1b[200~"
PASTE_END = "\x1b[201~"

#: Paste chunking: small enough that the ConPTY input buffer never blocks the
#: daemon loop, large enough that a 40 KB prompt pastes in ~5 chunks.
PASTE_CHUNK_CHARS = 8192
PASTE_CHUNK_GAP_SECONDS = 0.06

#: Terminal geometry for the child (wide, so the stream stays readable).
TERM_ROWS = 48
TERM_COLS = 160

#: How many recent input values to keep for echo redaction.
REDACTION_MEMORY = 50

#: Grace period for the child to exit after terminate() before kill().
TERMINATE_GRACE_SECONDS = 4.0


def _log(message: str) -> None:
    """Daemon logging — stderr only (the CLI redirects it to daemon.log).

    Never receives prompt text or operator input by construction.
    """
    sys.stderr.write("[hermes-bridge %s] %s\n"
                     % (time.strftime("%H:%M:%S"), message))
    sys.stderr.flush()


class _Pty:
    """A thin wrapper around winpty so the daemon imports it lazily.

    Importing winpty at module scope would make the whole bridge
    unimportable on an interpreter that lacks it; the daemon degrades to an
    honest error state instead of crashing.
    """

    def __init__(self, argv: List[str], cwd: str, env: Dict[str, str]) -> None:
        from winpty import PtyProcess  # imported here on purpose
        self._proc = PtyProcess.spawn(argv, cwd=cwd, env=env,
                                      dimensions=(TERM_ROWS, TERM_COLS))
        self._fd = self._proc.fileno()

    def read_ready(self, timeout: float) -> str:
        """Drain whatever is available within ``timeout``; '' when silent."""
        ready, _, _ = select.select([self._fd], [], [], timeout)
        if not ready:
            return ""
        try:
            return self._proc.read()
        except EOFError:
            raise
        except Exception as exc:  # a dead pty raises on read
            raise EOFError(str(exc)) from exc

    def write(self, text: str) -> None:
        self._proc.write(text)

    @property
    def pid(self) -> Optional[int]:
        """The child's own PID (the launcher of the venv shim chain)."""
        try:
            return int(self._proc.pid)
        except Exception:
            return None

    @property
    def alive(self) -> bool:
        try:
            return self._proc.isalive()
        except Exception:
            return False

    @property
    def exitstatus(self) -> Optional[int]:
        try:
            return self._proc.exitstatus
        except Exception:
            return None

    def terminate(self) -> None:
        try:
            self._proc.terminate()
        except Exception:
            pass

    def kill(self) -> None:
        try:
            self._proc.kill()
        except Exception:
            pass


def _is_meaningful_output(raw: str, echo_lines: Optional[set] = None) -> bool:
    """Whether a PTY chunk carries real content, not redraw churn.

    Three live findings shaped this:
      1. The status bar animates every second (timer, token counter) —
         bytes that look like output.
      2. The REPL redraws the pasted TASK line by line while a hung model
         call produces nothing — the echoed task lines look exactly like
         real output.
      3. Both defeat a byte-based output clock.

    A chunk is MEANINGFUL when it carries a line that is prose or a
    result: long enough to be content, not the status bar (which always
    names the model), not the frame, and not the echo of something this
    daemon pasted.  Conservative by design: anything ambiguous counts as
    meaningful, because a false "meaningful" only delays the watchdog,
    while a false "churn" could hide a live session.
    """
    # The status bar is model-agnostic: it is framed by box-drawing chars
    # (│ ─ ╭ ╰), carries the YOLO badge, and opens with the ☤ model glyph —
    # whichever model is running.  A hardcoded model name here would miss
    # the bar for any other model and let its one-second redraw reset the
    # stall watchdog (the live finding this guard exists for).
    status_markers = ("\u2624", "YOLO", "│", "─", "╭", "╰", "❯")
    echo = echo_lines or set()
    for line in raw.splitlines():
        stripped = line.strip()
        if len(stripped) < 25:
            continue
        if any(marker in stripped for marker in status_markers):
            continue
        if stripped in echo:
            continue  # the REPL redrawing a line we pasted
        # Mostly box-drawing/whitespace is the frame, not content.
        printable = [ch for ch in stripped if ch.isalnum() or ch in " .,:;!?-'\"()[]/#"]
        if len(printable) < len(stripped) * 0.6:
            continue
        return True
    return False


class Daemon:
    """The bridge daemon: one PTY session, one state file, no sockets."""

    def __init__(self, bridge: Path, hermes_python: Path,
                 hermes_source: Path, poll: float = POLL_SECONDS,
                 idle: float = IDLE_SECONDS) -> None:
        self.bridge = bridge
        self.hermes_python = hermes_python
        self.hermes_source = hermes_source
        self.poll = float(poll)
        self.idle = float(idle)
        self._stop = False
        self.state = st.read_state(bridge)
        # The previous status must be captured BEFORE the identity block
        # overwrites it: the boot reconcile needs to know whether the state
        # this daemon inherited still claimed a live session (which would
        # mean an orphaned child from a crashed daemon).
        previous_status = self.state.get("daemon", {}).get("status")
        self.state["daemon"].update({
            "pid": os.getpid(),
            "started_at": st._now_iso(),
            "heartbeat_at": st._now_iso(),
            "hermes_python": str(hermes_python),
            "hermes_source": str(hermes_source),
            "status": st.SESSION_IDLE,
            "error": None,
        })
        self._reconcile_on_boot(previous_status)
        self._pty: Optional[_Pty] = None
        self._prompt_sent = False
        self._prompt_started_at = 0.0
        self._last_output_at = 0.0
        self._pending_prompt = ""
        self._sent_values: List[str] = []  # recent operator inputs, for redaction
        #: Fragments of the injected provider key the child may display
        #: (its config screen prints ``key[:8]...key[-4:]``); redacted from
        #: the persisted log like any operator-typed value.
        self._secret_fragments: set = set()
        # The stripped lines of everything pasted (prompt + relayed
        # inputs): the REPL's echo of them is redraw churn, not content.
        self._echo_lines: set = set()
        # Crash auto-recovery: the last start request (so a crashed child
        # can be respawned with the same prompt) and the retry count.
        self._last_start_request: Dict[str, Any] = {}
        self._crash_retries = 0

    def _nous_api_key(self) -> str:
        """Read the nous agent key from the auth pool (never printed).

        The config's provider table is empty on this host, so
        ``switch_model`` rejects every model (invalid_params). Passing the
        key directly lets the REPL resolve the provider without the pool.

        The key reaches the child through ``--api-key`` (the REPL's own
        supported launch override; the installed agent seeds ``api_key``
        from no env var for nous, so argv is the only working channel).
        That puts the value in the child's command line, which another
        process of the SAME operator can read — a boundary the auth pool
        itself does not close (the same reader could open auth.json). It
        is never written to durable state, notes, or the log, and the
        daemon redacts the fragments the REPL's config screen prints
        (``_secret_fragments``).
        """
        try:
            auth_path = (Path(os.environ.get("LOCALAPPDATA", str(Path.home())))
                         / "hermes" / "auth.json")
            if not auth_path.is_file():
                return ""
            data = json.loads(auth_path.read_text(encoding="utf-8-sig"))
            return data.get("providers", {}).get("nous", {}).get("agent_key", "") or ""
        except Exception:
            return ""

    # -- lifecycle -----------------------------------------------------

    def request_stop(self, signum: int, frame: Any) -> None:
        self._stop = True
        _log("signal %s received; finishing current session" % signum)

    def _reconcile_on_boot(self, previous_status: Optional[str]) -> None:
        """A fresh daemon never inherits another daemon's live child.

        If the state this daemon inherited still claimed a running session,
        this process did not start it. The recorded child pid is reaped (a
        crashed daemon leaves no reaper, and on Windows an orphaned REPL
        keeps burning model tokens invisibly); the session is recorded as
        honestly closed. taskkill on an already-dead pid fails harmlessly,
        and pid reuse is guarded by only killing a pid this bridge itself
        recorded. ``previous_status`` is the status BEFORE this daemon's
        identity block reset it — reading it after the reset would make
        this check unreachable.
        """
        if previous_status in (st.SESSION_RUNNING, st.SESSION_STARTING,
                               st.SESSION_INPUT_WAITING):
            orphan_pid = self.state.get("session", {}).get("pid")
            reaped = False
            if orphan_pid:
                self._kill_tree(orphan_pid)
                reaped = True
            self.state["session"]["stop_reason"] = "daemon_restarted"
            self.state["session"]["stopped_at"] = st._now_iso()
            st.append_note(self.bridge, self.state,
                           "state claimed %s at boot; no live child here "
                           "(old pid %s %s)"
                           % (previous_status, orphan_pid,
                              "reaped" if reaped else "had no pid"))
            self.state["daemon"]["status"] = st.SESSION_STOPPED
            self.state["waiting_for_input"]["inferred"] = False
            st.write_state(self.bridge, self.state)

    # -- child management ----------------------------------------------

    def _spawn_child(self, request: Dict[str, Any]) -> None:
        prompt = str(request.get("prompt") or "")
        cwd = str(request.get("cwd") or str(self.hermes_source))
        model = str(request.get("model") or "")
        provider = str(request.get("provider") or "")
        auto_approve = bool(request.get("auto_approve"))
        # The operator's adaptive-thinking design: mechanical phases run
        # with reasoning OFF (the only setting a weak model can sustain —
        # the chain test stalled 20 minutes in the thinking phase on the
        # free tier), judgment phases with a higher effort.  An empty value
        # leaves the REPL's own default in force.
        reasoning = str(request.get("reasoning") or "")
        allowed_reasoning = {"", "none", "minimal", "low", "medium", "high",
                             "xhigh", "max", "ultra"}
        if reasoning.lower() not in allowed_reasoning:
            reasoning = ""
        # A new session's console starts empty: archive the previous log.
        # The GUI's offset reader sees the size shrink and clears its view
        # (the ``reset`` flag), instead of appending one session's stream
        # onto another's.
        archive = st.rotate_output(self.bridge)
        prompt_path = st.write_prompt_file(self.bridge, prompt)
        env = dict(os.environ)
        env["TERM"] = "xterm-256color"
        env.pop("MSYSTEM", None)
        # The child is its OWN session, not this shell's. The parent Hermes
        # session's identity must not leak into it: ``HERMES_SESSION_SOURCE``
        # in particular is read by ``session_source_for`` and sent as the
        # ``source`` of the child's ``session.create``, whose contract is the
        # closed set ``cli|tui|gui|acp|tool|oneshot``. A parent running as
        # ``desktop`` therefore made the gateway refuse the create with
        # ``4001 invalid_params (fields=['source'])`` and exit 2 — the REPL
        # never started. The bridge is a CLI surface, so pin it to ``cli``.
        for name in list(env):
            if name.startswith("HERMES_SESSION_"):
                env.pop(name)
        env["HERMES_SESSION_SOURCE"] = "cli"
        env["HERMES_SESSION_SOURCE_EXPLICIT"] = "1"
        # The operator prompt IS the authorization: with *** the
        # REPL's dangerous-command gate takes the deterministic path, so the
        # agent never stalls on a select prompt the console's answer box
        # cannot navigate (it wants arrow keys, not text). Frozen at import
        # in the child.
        if auto_approve:
            env["HERMES_YOLO_MODE"] = "1"
        else:
            env.pop("HERMES_YOLO_MODE", None)
        argv = [str(self.hermes_python),
                str(self.hermes_source / "cli.py")]
        if provider:
            argv += ["--provider", provider]
        # The config's provider table is empty on this host, so
        # ``switch_model`` rejects every model (invalid_params, exit 2,
        # 0 bytes). Passing the nous agent key directly lets the REPL
        # resolve the provider without the config pool.  The key travels on
        # argv (the REPL's documented launch override): the installed agent
        # seeds the nous key from its own auth pool, not from any env var,
        # so the previous HERMES_NOUS_* env injections had no consumer and
        # only spread the secret into every grandchild's environment.
        api_key = self._nous_api_key()
        if api_key:
            argv += ["--api-key", api_key]
            # The REPL's config screen displays the key as its first 8 and
            # last 4 characters; both fragments go through the PTY into
            # output.log, which the browser fetches.  Add them to the
            # redaction set so the persisted log never carries them.
            self._secret_fragments = {api_key[:8], api_key[-4:]} \
                if len(api_key) >= 12 else set()
        if model:
            argv += ["--model", model]
        if reasoning:
            argv += ["--reasoning", reasoning]
        # The REPL runs in the operator's directory (the project), not in the
        # Hermes source tree: the agent's tools must operate on the project.
        # PYTHONPATH is stripped from the child so a repo-level ``agent/`` or
        # ``tools/`` package can never shadow Hermes' own modules.
        env.pop("PYTHONPATH", None)
        self._pty = _Pty(argv, cwd=cwd, env=env)
        self._pending_prompt = prompt
        self.state["session"].update({
            # Recorded so a later daemon can reap an orphan if this one
            # dies mid-session (a crashed daemon leaves no reaper).
            "pid": self._pty.pid,
            "started_at": st._now_iso(),
            "stopped_at": None,
            "prompt_label": st.prompt_label(prompt),
            "prompt_bytes": len(prompt.encode("utf-8")),
            "cwd": cwd,
            "exit_code": None,
            "stop_reason": None,
        })
        self.state["session"]["model"] = model or None
        self.state["session"]["provider"] = provider or None
        self.state["session"]["auto_approve"] = auto_approve
        self.state["session"]["reasoning"] = reasoning or None
        self.state["daemon"]["status"] = st.SESSION_STARTING
        self.state["daemon"]["error"] = None
        self.state["waiting_for_input"]["inferred"] = False
        st.append_note(self.bridge, self.state,
                       "session started (prompt %d bytes, prompt file %s, "
                       "model=%s, auto_approve=%s, reasoning=%s%s)"
                       % (len(prompt.encode("utf-8")), prompt_path.name,
                          model or "default", auto_approve,
                          reasoning or "default",
                          ", previous log archived" if archive else ""))
        self._prompt_sent = False
        self._prompt_started_at = time.monotonic()
        self._last_output_at = time.monotonic()
        self._sent_values = []

    def _send_prompt(self, prompt: str) -> None:
        """Paste the prompt exactly like a manual paste (bracketed paste).

        The pasted lines are recorded so the stall watchdog can tell the
        REPL's INPUT ECHO apart from new content: the REPL redraws the
        pasted task line by line while a hung model call produces nothing,
        and those echoed task lines look exactly like real output (the
        third live finding: `running` with a frozen transcript for fifteen
        minutes).
        """
        text = PASTE_START + prompt + PASTE_END
        for index in range(0, len(text), PASTE_CHUNK_CHARS):
            self._pty.write(text[index:index + PASTE_CHUNK_CHARS])
            time.sleep(PASTE_CHUNK_GAP_SECONDS)
        time.sleep(0.3)
        self._pty.write("\r\n")
        time.sleep(0.2)
        self._prompt_sent = True
        self._remember_echo(prompt)
        _log("prompt pasted (%d bytes)" % len(prompt.encode("utf-8")))

    def _remember_echo(self, text: str) -> None:
        """Record the lines of pasted text so their echo is not content.

        Bounded: the newest lines win, and the set is small (a pasted
        prompt is at most a few hundred lines).
        """
        for line in str(text).splitlines():
            stripped = line.strip()
            if len(stripped) >= 20:
                self._echo_lines.add(stripped)
        # Keep the set bounded — the oldest pastes matter least.
        if len(self._echo_lines) > 400:
            self._echo_lines = set(list(self._echo_lines)[-400:])

    def _drain_output(self) -> None:
        """Relay PTY output to the log, redacting operator-typed input.

        The output clock only advances on MEANINGFUL output: the REPL's
        status bar animates itself every second (the turn timer, the token
        counter) while a hung model call produces nothing — and that
        animation is bytes, which defeated the first stall watchdog (a live
        session showed `running` with a frozen transcript for ten minutes).
        Only a chunk carrying a real line — prose, a command result, the
        agent's answer — refreshes ``_last_output_at``.
        """
        if self._pty is None:
            return
        try:
            raw = self._pty.read_ready(0.2)
        except EOFError:
            self._finalize_child("child exited")
            return
        if raw:
            if _is_meaningful_output(raw, self._echo_lines):
                self._last_output_at = time.monotonic()
            size = st.append_output(self.bridge, self._redact(raw))
            self.state["output"] = {"size_bytes": size,
                                    "updated_at": st._now_iso()}

    def _redact(self, raw: str) -> str:
        """Replace the echo of operator-typed values with a marker."""
        cleaned = raw
        for value in self._sent_values:
            if value and value in cleaned:
                cleaned = cleaned.replace(value, st.INPUT_REDACTION)
        for fragment in self._secret_fragments:
            if fragment and fragment in cleaned:
                cleaned = cleaned.replace(fragment, st.INPUT_REDACTION)
        return cleaned

    def _consume_inputs(self) -> None:
        if self._pty is None:
            return
        entries, cursor = st.pending_inputs(self.bridge,
                                            int(self.state.get("input_cursor") or 0))
        for entry in entries:
            text = str(entry.get("text") or "")
            if not text:
                continue
            # Paste-framed, exactly like the initial prompt: after the first
            # turn the REPL only honours bracketed-paste-framed input as a
            # submittable message (a raw keystroke sequence echoes and
            # clears but never starts a turn — proven by probe).  The gap
            # lets the end marker process before the Enter.
            try:
                self._pty.write(PASTE_START + text + PASTE_END)
                time.sleep(0.15)
                self._pty.write("\r")
            except Exception as exc:
                _log("input write failed: %s" % exc)
                self._finalize_child("input write failed")
                return
            self._sent_values.append(text)
            del self._sent_values[:-REDACTION_MEMORY]
            self._remember_echo(text)
            self._last_output_at = time.monotonic()
        if entries:
            self.state["input_cursor"] = cursor
            # Now that these values have been relayed, nothing on disk needs
            # to hold them in plaintext.  Redaction used to cover only the
            # output echo, leaving the queue -- the one file an operator's
            # secret actually reaches -- in the clear until the next session
            # start.  This closes that, immediately after consumption.
            masked = st.redact_consumed_inputs(self.bridge, cursor)
            if masked:
                _log("masked %d consumed operator input(s) at rest" % masked)
            _log("relayed %d operator input(s)" % len(entries))

    @staticmethod
    def _kill_tree(pid: int) -> None:
        """Kill a process and its descendants (Windows: ``taskkill /T``).

        The venv shim launches a worker beneath the interpreter, so the
        daemon's child is a chain; ``taskkill /T /F`` is the reap that covers
        all of it.  A failure here is logged, never raised: the PTY is
        already closed and the session record is written regardless.
        """
        import subprocess
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                capture_output=True, timeout=10)
        except Exception as exc:
            _log("tree kill of pid %s failed: %s" % (pid, exc))

    def _finalize_child(self, reason: str) -> None:
        if self._pty is None:
            return
        exit_code = self._pty.exitstatus
        child_pid = self._pty.pid
        try:
            self._pty.terminate()
            time.sleep(0.2)
            if self._pty.alive:
                time.sleep(TERMINATE_GRACE_SECONDS)
            if self._pty.alive:
                self._pty.kill()
        except Exception:
            pass
        # The venv shim spawns a launcher+worker chain: terminating the
        # launcher alone orphans the worker, which then keeps running (and
        # holding the session's terminal).  A tree kill is the only reap
        # that covers the whole chain on Windows.
        if child_pid:
            self._kill_tree(child_pid)
        self._pty = None
        self.state["session"]["stopped_at"] = st._now_iso()
        self.state["session"]["exit_code"] = exit_code
        self.state["session"]["stop_reason"] = reason
        self.state["daemon"]["status"] = st.SESSION_STOPPED
        self.state["waiting_for_input"] = {
            "inferred": False, "since": None, "silence_seconds": 0.0,
            "note": "inferred from output silence; the stream is authoritative",
        }
        st.append_note(self.bridge, self.state,
                       "session closed: %s (exit_code=%s)" % (reason, exit_code))
        _log("session closed: %s (exit_code=%s)" % (reason, exit_code))

    # -- main loop -------------------------------------------------------

    def run(self) -> int:
        _log("daemon up (hermes python=%s source=%s)"
             % (self.hermes_python, self.hermes_source))
        while not self._stop:
            # Heartbeat BEFORE the pass body: a pass can block for seconds
            # inside slow steps (a taskkill tree reap waits up to 10s, a PTY
            # spawn starts a Python interpreter, a 40 KB prompt paste takes
            # ~4s), and the console must not read a stale heartbeat as an
            # offline daemon while one of those is in flight.
            self.state["daemon"]["heartbeat_at"] = st._now_iso()
            st.write_state(self.bridge, self.state)
            try:
                self._pass()
            except Exception as exc:  # the daemon must never die silently
                self.state["daemon"]["status"] = st.SESSION_ERROR
                self.state["daemon"]["error"] = "%s: %s" % (type(exc).__name__, exc)
                _log("loop error: %s" % exc)
            self.state["daemon"]["heartbeat_at"] = st._now_iso()
            st.write_state(self.bridge, self.state)
            time.sleep(self.poll)
        if self._pty is not None:
            self._finalize_child("daemon shutting down")
        self.state["daemon"]["status"] = st.SESSION_STOPPED
        st.write_state(self.bridge, self.state)
        _log("daemon down")
        return 0

    def _pass(self) -> None:
        stop_request = st.take_stop_request(self.bridge)
        if stop_request is not None:
            if self._pty is not None:
                self._finalize_child("operator stop")
            else:
                self.state["daemon"]["status"] = st.SESSION_IDLE
            return

        start_request = st.take_start_request(self.bridge)
        if start_request is not None:
            # Remember it so a crashed child can be respawned with the same
            # prompt (crash auto-recovery below).
            self._last_start_request = dict(start_request)
            self._crash_retries = 0
            if self._pty is not None:
                self._finalize_child("replaced by a new start")
            # Declare the transition BEFORE the spawn: the PTY spawn (a
            # Python interpreter starting under ConPTY) can take seconds,
            # and until it returns the state file still carries the previous
            # session's status — a console polling in that window would read
            # a stale "idle" while a session is being born.
            self.state["daemon"]["status"] = st.SESSION_STARTING
            self.state["daemon"]["error"] = None
            try:
                st.reset_input_queue(self.bridge)
            except st.QueueLockUnavailable as exc:
                # Do not truncate the queue or spawn on top of an unverified
                # transport. The session start is an explicit error the
                # operator can retry once the competing writer finishes.
                self.state["daemon"]["status"] = st.SESSION_ERROR
                self.state["daemon"]["error"] = str(exc)
                st.append_note(self.bridge, self.state,
                               "session start deferred: %s" % exc)
                st.write_state(self.bridge, self.state)
                _log("session start deferred: %s" % exc)
                return
            self.state["input_cursor"] = 0
            st.write_state(self.bridge, self.state)
            try:
                self._spawn_child(start_request)
            except Exception as exc:
                self._pty = None
                self.state["daemon"]["status"] = st.SESSION_ERROR
                self.state["daemon"]["error"] = "spawn failed: %s" % exc
                st.append_note(self.bridge, self.state,
                               "spawn failed: %s" % exc)
                _log("spawn failed: %s" % exc)
            return

        if self._pty is None:
            if self.state["daemon"]["status"] != st.SESSION_IDLE and \
                    self.state["daemon"]["status"] != st.SESSION_STOPPED and \
                    self.state["daemon"]["status"] != st.SESSION_ERROR:
                self.state["daemon"]["status"] = st.SESSION_IDLE
            return

        self._drain_output()
        if self._pty is None:
            return
        self._consume_inputs()
        if self._pty is None:
            return

        if not self._prompt_sent:
            ready = self._ready_marker_seen()
            elapsed = time.monotonic() - self._prompt_started_at
            if (ready and elapsed >= MIN_READY_SECONDS) or \
                    elapsed > READY_TIMEOUT_SECONDS:
                if not ready:
                    st.append_note(self.bridge, self.state,
                                   "input prompt marker not seen after "
                                   "%.0fs; sending the prompt anyway"
                                   % elapsed)
                try:
                    self._send_prompt(self._pending_prompt)
                except Exception as exc:
                    _log("prompt paste failed: %s" % exc)
                    self._finalize_child("prompt paste failed")
                    return

        if not self._pty.alive:
            self._finalize_child("child exited")
            # Crash auto-recovery: a child that died on its own (not an
            # operator stop, not a clean exit) with a remembered start
            # request is respawned with the same prompt — up to a few
            # times, so a model that crashes on its first action does not
            # become a crash loop. The operator is told either way.
            exit_code = self.state["session"].get("exit_code")
            if (exit_code not in (0, None) and self._last_start_request
                    and self._crash_retries < MAX_CRASH_RETRIES):
                self._crash_retries += 1
                _log("crash recovery: respawning (attempt %d/%d, exit=%s)"
                     % (self._crash_retries, MAX_CRASH_RETRIES, exit_code))
                st.append_note(
                    self.bridge, self.state,
                    "session crashed (exit %s) — auto-recovering "
                    "(attempt %d/%d); the agent re-reads the journal to "
                    "continue" % (exit_code, self._crash_retries,
                                  MAX_CRASH_RETRIES))
                self.state["daemon"]["crash_retries"] = self._crash_retries
                self.state["daemon"]["max_crash_retries"] = MAX_CRASH_RETRIES
                st.write_state(self.bridge, self.state)
                try:
                    self._spawn_child(self._last_start_request)
                except Exception as exc:
                    _log("crash recovery failed: %s" % exc)
                    self.state["daemon"]["status"] = st.SESSION_ERROR
                    self.state["daemon"]["error"] = "recovery failed: %s" % exc
                    st.write_state(self.bridge, self.state)
            return

        silence = time.monotonic() - self._last_output_at
        if silence > self.idle:
            self.state["daemon"]["status"] = st.SESSION_INPUT_WAITING
            waiting = self.state["waiting_for_input"]
            waiting["inferred"] = True
            waiting["since"] = waiting.get("since") or st._now_iso()
            waiting["silence_seconds"] = round(silence, 1)
            # The turn-stall watchdog: a live child that has produced no
            # output for minutes is stalled INSIDE a turn (the chain test
            # sat 20 minutes in the free model's thinking phase with zero
            # output and the console showed nothing).  The console must say
            # so instead of looking busy; the operator then changes the
            # model, changes the reasoning effort, nudges, or stops.  A
            # stall is recorded, never auto-killed: killing a working turn
            # is worse than reporting it.
            if silence > TURN_STALL_SECONDS:
                if self.state.get("turn_stall_since") is None:
                    self.state["turn_stall_since"] = st._now_iso()
                    st.append_note(self.bridge, self.state,
                                   "turn stalled: no output for %.0fs while "
                                   "the child is alive — the model is likely "
                                   "stuck in its reasoning phase; lower the "
                                   "reasoning effort, change the model, or "
                                   "nudge" % silence)
            elif self.state.get("turn_stall_since") is not None:
                self.state["turn_stall_since"] = None
                st.append_note(self.bridge, self.state,
                               "turn resumed: output after a stall")
        else:
            self.state["daemon"]["status"] = st.SESSION_RUNNING
            self.state["waiting_for_input"]["inferred"] = False
            self.state["waiting_for_input"]["since"] = None
            self.state["waiting_for_input"]["silence_seconds"] = round(silence, 1)
            if self.state.get("turn_stall_since") is not None:
                self.state["turn_stall_since"] = None
                st.append_note(self.bridge, self.state,
                               "turn resumed: output after a stall")

    def _ready_marker_seen(self) -> bool:
        """Whether the REPL painted its input box (scans the log tail)."""
        try:
            with open(self.bridge / st.OUTPUT_FILE, "rb") as handle:
                handle.seek(max(0, handle.seek(0, 2) - 65536))
                tail = handle.read().decode("utf-8", errors="replace")
        except OSError:
            return False
        return any(marker in st.strip_ansi(tail) for marker in READY_MARKERS)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m bugbounty.hermes_bridge.daemon",
        description="Drive one Hermes Agent interactive session for the "
                    "BugBounty-Hunter operator GUI (file protocol only).")
    parser.add_argument("--data-dir", required=True,
                        help="the GUI's data directory; the bridge state "
                             "lives under <data-dir>/hermes_bridge")
    parser.add_argument("--hermes-python",
                        help="interpreter with winpty (default: auto-detect)")
    parser.add_argument("--hermes-source",
                        help="Hermes source tree holding cli.py")
    parser.add_argument("--poll-seconds", type=float, default=POLL_SECONDS)
    parser.add_argument("--idle-seconds", type=float, default=IDLE_SECONDS)
    args = parser.parse_args(argv)

    bridge = st.bridge_dir(args.data_dir)

    python_path: Optional[Path] = Path(args.hermes_python) if args.hermes_python else None
    source_path: Optional[Path] = Path(args.hermes_source) if args.hermes_source else None
    if python_path is None or source_path is None:
        from bugbounty.hermes_bridge.runtime import resolve_hermes_runtime
        resolved = resolve_hermes_runtime(
            explicit_python=args.hermes_python,
            extra_from_settings=None)
        if resolved is None:
            from bugbounty.hermes_bridge.runtime import resolution_hint
            state = st.read_state(bridge)
            state["daemon"]["status"] = st.SESSION_ERROR
            state["daemon"]["error"] = resolution_hint()
            st.write_state(bridge, state)
            _log("no Hermes runtime resolved; idling with an error state")
            return 2
        python_path = python_path or resolved.python
        source_path = source_path or resolved.source

    if not Path(python_path).is_file():
        state = st.read_state(bridge)
        state["daemon"]["status"] = st.SESSION_ERROR
        state["daemon"]["error"] = "hermes python not found: %s" % python_path
        st.write_state(bridge, state)
        return 2
    if not (Path(source_path) / "cli.py").is_file():
        state = st.read_state(bridge)
        state["daemon"]["status"] = st.SESSION_ERROR
        state["daemon"]["error"] = "no cli.py in hermes source: %s" % source_path
        st.write_state(bridge, state)
        return 2

    # Fail closed on the trust boundary.  The bridge is a *file protocol*: a
    # principal that can write ``start_request.json`` or
    # ``input_queue.jsonl`` can inject or replay commands into the operator's
    # session — the session is not a separate trust domain.  So refuse to run
    # when the directory is writable by anyone other than the operator, and
    # say exactly how to fix it.  The inspection is read-only: nothing here
    # changes a permission.
    #
    # "Fail closed" means an inspection that could not RUN is not a pass:
    # on Windows, an unreadable security descriptor is an unverified trust
    # boundary, and the old gate (`report.available and not scoped`) treated
    # exactly that case as clean and started anyway.  A non-Windows host has
    # no ACL model to inspect, so there the check is genuinely not
    # applicable and the daemon may run.
    from bugbounty.hermes_bridge import perms as bridge_perms

    report = bridge_perms.inspect_bridge_dir(bridge)
    # Two distinct refusals: a foreign writer the inspection SAW, and an
    # inspection that could not run at all (a Windows boundary nobody has
    # verified).  Both refuse; each says which one it is.
    foreign_seen = report.available and not report.operator_scoped
    unverified = not report.available and sys.platform == "win32"
    if foreign_seen or unverified:
        state = st.read_state(bridge)
        if foreign_seen:
            error = ("bridge trust boundary is not scoped to this "
                     "operator: %s" % "; ".join(report.reasons))
            note = ("refused to start: bridge directory ACL is writable "
                    "by a principal other than the operator")
            headline = ("the bridge directory is writable by a principal "
                        "other than this operator")
        else:
            error = ("bridge trust boundary could not be verified: %s"
                     % "; ".join(report.reasons
                                 or ("the ACL could not be inspected",)))
            note = ("refused to start: bridge directory ACL could not be "
                    "inspected on this host")
            headline = ("the bridge directory's trust boundary could not "
                        "be verified")
        state["daemon"]["status"] = st.SESSION_ERROR
        state["daemon"]["error"] = error
        st.append_note(bridge, state, note)
        st.write_state(bridge, state)
        _log("refusing to start: %s" % note)
        print("Refusing to start the Hermes bridge: %s." % headline)
        for reason in report.reasons:
            print("  - %s" % reason)
        print("A process that can write start_request.json or "
              "input_queue.jsonl can inject commands into the operator "
              "session; an inspection that cannot run is not a pass.")
        print("Remediation: %s" % report.remediation)
        return 3

    daemon = Daemon(bridge, Path(python_path), Path(source_path),
                    poll=args.poll_seconds, idle=args.idle_seconds)
    signal.signal(signal.SIGINT, daemon.request_stop)
    signal.signal(signal.SIGTERM, daemon.request_stop)
    return daemon.run()


if __name__ == "__main__":
    sys.exit(main())
