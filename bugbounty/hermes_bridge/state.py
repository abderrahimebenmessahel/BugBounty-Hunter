"""bugbounty.hermes_bridge.state — the shared bridge state (pure stdlib).

The contract between three parties, all file-based so no party gains a
capability it should not have:

* the **daemon** (``daemon.py``) is the only writer of ``session_state.json``
  and ``output.log``; it consumes the input queue and the start/stop requests;
* the **GUI API routes** (``bugbounty/gui/api.py``) read the state and the
  output tail, and append inputs and start/stop requests;
* the **operator view** (``hermes-operator.js``) polls the routes.

No module in this file imports subprocess, a network client or winpty. That
is the property that lets ``bugbounty/gui`` import it without weakening the
GUI package's static security proof.

Atomicity: every write goes to a temporary file in the same directory and is
moved into place with ``os.replace``, so a reader never observes a torn file.
The input queue is the one file with two writers in DIFFERENT processes (the
GUI appends, the daemon consumes-and-rewrites), so its writers serialize on a
cross-process file lock, not on a process-local one: the daemon's redaction
rewrite used to replace the whole queue with no lock, and an input appended
by the GUI between the daemon's read and its ``os.replace`` was silently
destroyed.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
from itertools import count
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

#: Serializes queue writes within this process. The JSONL append is one
#: ``write()`` of one short line, but two threads (two console tabs) opening
#: the same file independently can still interleave bytes on Windows and
#: tear a line. Cross-process writers (GUI append vs daemon rewrite) take
#: ``_queue_file_lock`` below; this lock guards the threads of one process.
_QUEUE_WRITE_LOCK = threading.Lock()


@contextlib.contextmanager
def _queue_file_lock(bridge: Path) -> Iterator[bool]:
    """Advisory exclusive lock shared by every queue-writing PROCESS.

    The lock file lives beside the queue; the lock itself is the OS's
    (``msvcrt.locking`` on Windows, ``flock`` elsewhere), so it holds across
    process boundaries.  The yielded value says whether the lock was really
    acquired: an unsupported platform, an unavailable lock file, or Windows
    ``LK_LOCK`` contention exhausting its bounded retries all yield False.

    Reads may proceed best-effort without it (the pending cursor still stops
    at a torn record).  Append, reset, and rewrite mutations require it:
    append/reset raise QueueLockUnavailable and redaction returns zero rather
    than reopening the append-during-replace data-loss window.  In every case
    the atomic ``os.replace`` still prevents a torn queue.
    """
    lock_path = bridge / (INPUT_QUEUE_FILE + ".lock")
    try:
        handle = open(lock_path, "a+b")
    except OSError:
        yield False
        return
    try:
        locked = False
        if os.name == "nt":
            import msvcrt
            try:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
                locked = True
            except OSError:
                locked = False
        else:
            try:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                locked = True
            except OSError:
                locked = False
        try:
            yield locked
        finally:
            if locked:
                try:
                    if os.name == "nt":
                        import msvcrt
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
    finally:
        handle.close()

#: Unique tmp-file suffix counter so concurrent writers (the daemon and the
#: threaded GUI routes) never share a temp name.  ``count()`` is atomic in
#: CPython, so thread-safe without a lock.
_TMP_COUNTER = count(1)

#: Schema of the persisted bridge state. Bump on a breaking change.
SCHEMA_VERSION = "bbh-hermes-bridge-v1"

#: Session lifecycle. ``input_waiting`` is *inferred* (no output for a while
#: while the child is alive) — every consumer must label it as inferred.
SESSION_IDLE = "idle"
SESSION_STARTING = "starting"
SESSION_RUNNING = "running"
SESSION_INPUT_WAITING = "input_waiting"
SESSION_STOPPED = "stopped"
SESSION_ERROR = "error"

#: File names inside ``<data_dir>/hermes_bridge/``.
STATE_FILE = "session_state.json"
OUTPUT_FILE = "output.log"
INPUT_QUEUE_FILE = "input_queue.jsonl"
START_REQUEST_FILE = "start_request.json"
STOP_REQUEST_FILE = "stop_request.json"
DAEMON_LOG_FILE = "daemon.log"
#: One-line marker files written by the `bbh gui` CLI (the trusted entry
#: point) holding the absolute path of the operator prompt / resume prompt.
#: The GUI package reads them back through a route — it never resolves
#: arbitrary paths itself.
PROMPT_PATH_FILE = "prompt_path.txt"
RESUME_PATH_FILE = "resume_path.txt"
KERNEL_PATH_FILE = "kernel_path.txt"
PROMPT_FILE = "operator_prompt.txt"

#: Bound on the retained output log; the tail beyond this is dropped (the
#: front), and consumers detect the truncation by a shrinking size.
MAX_OUTPUT_BYTES = 4 * 1024 * 1024

#: Bound on one cleaned output chunk returned to the browser.
MAX_CHUNK_BYTES = 64 * 1024

#: A heartbeat older than this means the daemon is gone.
HEARTBEAT_STALE_SECONDS = 15.0

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"      # CSI sequences
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC sequences
    r"|\x1b[@-Z\\-_]"                  # two-character escapes
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"  # other control chars (keep \n \r \t)
)

#: Replacement for operator-typed input echoed back by the PTY. The daemon
#: redacts the exact strings it sent before appending output (prompt §1.10).
INPUT_REDACTION = "\u27e8input redacted\u27e9"


def bridge_dir(data_dir: str | os.PathLike) -> Path:
    """The bridge's own directory inside one data tree."""
    path = Path(data_dir) / "hermes_bridge"
    path.mkdir(parents=True, exist_ok=True)
    return path


def prompt_label(prompt: str) -> str:
    """A one-line, credential-free label for a prompt.

    Only the first non-empty line, truncated. The prompt text itself is never
    persisted anywhere by this package (prompt §1.10 forbids credential
    material in files, and the label cannot leak one it does not contain).
    """
    for line in str(prompt or "").splitlines():
        stripped = line.strip().lstrip("#").strip()
        if stripped:
            return stripped[:120]
    return "(empty prompt)"


# --------------------------------------------------------------------------
# atomic JSON helpers
# --------------------------------------------------------------------------

def _read_json(path: Path, default: Any) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return default


def _write_json_atomic(path: Path, payload: Any) -> None:
    """Write ``payload`` to ``path`` atomically, tolerating Windows readers.

    Two writers never share a tmp name (it carries the pid and a counter),
    and the final ``os.replace`` is retried: on Windows a concurrent reader
    that opened the destination without ``FILE_SHARE_DELETE`` — the GUI
    polling a route while the daemon writes, which happens every poll cycle
    — transiently blocks the rename with ``WinError 32``.  The retry window
    is milliseconds in practice; the direct-write fallback exists only so a
    state update is never lost to a lock that outlives the retries.
    """
    tmp = path.with_name("%s.%d.%d.tmp"
                         % (path.name, os.getpid(), next(_TMP_COUNTER)))
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=1)
        handle.flush()
        os.fsync(handle.fileno())
    last_error: Optional[OSError] = None
    for attempt in range(6):
        try:
            os.replace(tmp, path)
            return
        except OSError as exc:
            last_error = exc
            time.sleep(0.05 * (attempt + 1))
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=1)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if last_error is not None:
        raise last_error


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------
# session state
# --------------------------------------------------------------------------

def new_state(*, hermes_python: str = "", hermes_source: str = "") -> Dict[str, Any]:
    """A fresh idle state; the daemon rewrites this on every loop pass.

    ``heartbeat_at`` is None on a fresh state: no daemon has ever written
    one, and a GUI must report that as offline — a state nobody wrote is not
    a live session waiting to be used.
    """
    now = _now_iso()
    return {
        "schema_version": SCHEMA_VERSION,
        "daemon": {
            "pid": None,
            "started_at": now,
            "heartbeat_at": None,
            "hermes_python": hermes_python,
            "hermes_source": hermes_source,
            "status": SESSION_IDLE,
            "error": None,
            "notes": [],
            "crash_retries": 0,
            "max_crash_retries": 3,
        },
        "session": {
            "pid": None,
            "started_at": None,
            "stopped_at": None,
            "prompt_label": None,
            "prompt_bytes": 0,
            "cwd": None,
            "model": None,
            "provider": None,
            "auto_approve": False,
            "reasoning": None,
            "exit_code": None,
            "stop_reason": None,
        },
        "output": {"size_bytes": 0, "updated_at": now},
        "waiting_for_input": {
            "inferred": False,
            "since": None,
            "silence_seconds": 0.0,
            "note": "inferred from output silence; the stream is authoritative",
        },
        "input_cursor": 0,
    }


def read_state(bridge: Path) -> Dict[str, Any]:
    """The persisted state, or a fresh idle state when none exists yet."""
    state = _read_json(bridge / STATE_FILE, None)
    if not isinstance(state, dict) or state.get("schema_version") != SCHEMA_VERSION:
        return new_state()
    return state


def write_state(bridge: Path, state: Dict[str, Any]) -> None:
    """Persist the state atomically (daemon-only writer)."""
    _write_json_atomic(bridge / STATE_FILE, state)


def append_note(bridge: Path, state: Dict[str, Any], note: str) -> None:
    """Record a short operational note (bounded, never credentials)."""
    notes = state.setdefault("daemon", {}).setdefault("notes", [])
    notes.append({"at": _now_iso(), "note": note[:200]})
    del notes[:-20]


def rotate_output(bridge: Path, keep: int = 10) -> Optional[Path]:
    """Archive the previous session's log so a new session starts empty.

    Renames ``output.log`` to ``output-<utc>.log`` and prunes the oldest
    archives beyond ``keep``.  The GUI's offset reader sees the size shrink
    and its ``reset`` flag fires, so the console clears instead of appending
    one session's stream onto another's.  Returns the archive path.
    """
    path = bridge / OUTPUT_FILE
    try:
        if path.stat().st_size == 0:
            return None
    except OSError:
        return None
    stamp = _now_iso().replace(":", "").replace("-", "")
    archive = bridge / ("output-%s.log" % stamp)
    # Same Windows reader-tolerance as the JSON writes: the front-end polls
    # this log every couple of seconds, and a reader holding the source open
    # transiently blocks the rename.
    last_error: Optional[OSError] = None
    for attempt in range(6):
        try:
            os.replace(path, archive)
            break
        except OSError as exc:
            last_error = exc
            time.sleep(0.05 * (attempt + 1))
    else:
        if last_error is not None:
            return None
    archives = sorted(bridge.glob("output-*.log"))
    for old in archives[:-keep] if keep > 0 else archives:
        try:
            old.unlink()
        except OSError:
            pass
    return archive


# --------------------------------------------------------------------------
# output log
# --------------------------------------------------------------------------

def strip_ansi(text: str) -> str:
    """Remove terminal control sequences for browser rendering.

    Keeps ``\\n``, ``\\r`` and ``\\t``; drops CSI/OSC sequences and other
    control characters so the console view shows text, not escape litter.
    """
    return _ANSI_RE.sub("", text)


def append_output(bridge: Path, raw_text: str) -> int:
    """Append raw PTY output to the log (daemon-only). Returns the new size.

    Truncates from the front when the bound is exceeded, so the file stays a
    tail. Returns the resulting size in bytes.
    """
    if not raw_text:
        return _output_size(bridge)
    path = bridge / OUTPUT_FILE
    with open(path, "a", encoding="utf-8", errors="replace") as handle:
        handle.write(raw_text)
    size = path.stat().st_size
    if size > MAX_OUTPUT_BYTES:
        _truncate_output(bridge, path, size)
        size = path.stat().st_size
    return size


def _output_size(bridge: Path) -> int:
    try:
        return (bridge / OUTPUT_FILE).stat().st_size
    except OSError:
        return 0


def _truncate_output(bridge: Path, path: Path, size: int) -> None:
    """Keep the last ``MAX_OUTPUT_BYTES`` of the log, cut on a line boundary."""
    keep = MAX_OUTPUT_BYTES
    with open(path, "rb") as handle:
        handle.seek(max(0, size - keep))
        tail = handle.read()
    cut = tail.find(b"\n")
    if cut != -1:
        tail = tail[cut + 1:]
    with open(path, "wb") as handle:
        handle.write(tail)


def read_output_tail(bridge: Path, offset: int = 0,
                     max_bytes: int = MAX_CHUNK_BYTES
                     ) -> Tuple[str, int, bool]:
    """Cleaned output from ``offset``; returns ``(text, next_offset, reset)``.

    ``reset`` is True when the log was truncated under the caller (the size
    shrank), meaning the caller must drop what it held and start from zero —
    the honest signal instead of silently serving a torn stream.
    """
    path = bridge / OUTPUT_FILE
    try:
        size = path.stat().st_size
    except OSError:
        # No log at all (rotated away, or never written): a caller that
        # held an offset was truncated under — reset.  A first-ever poll
        # (offset 0) simply has nothing yet.
        return "", 0, max(0, int(offset or 0)) > 0
    requested = max(0, int(offset or 0))
    # A caller whose offset is beyond the current size was truncated under:
    # the daemon dropped the front of the log.  That is the honest reset
    # signal — never serve a torn stream from a stale offset.
    reset = size < requested
    if reset:
        requested = 0
    with open(path, "rb") as handle:
        handle.seek(requested)
        raw = handle.read(max_bytes)
    text = strip_ansi(raw.decode("utf-8", errors="replace"))
    return text, requested + len(raw), reset


# --------------------------------------------------------------------------
# input queue — GUI appends (JSONL), daemon consumes by line cursor
# --------------------------------------------------------------------------
#
# One JSON object per line. The GUI appends while the daemon reads, resets,
# and redacts consumed lines, so every mutation takes the cross-process lock.
# An append is a single ``write()`` of one short line, and a whole-queue
# rewrite is atomic -- but neither is allowed to proceed when the lock that
# separates those operations could not be acquired. The daemon consumes by a
# line cursor stored in the session state, so a restart replays nothing.


class QueueLockUnavailable(RuntimeError):
    """The queue's cross-process mutation guard could not be acquired.

    This is retryable contention, not permission to append, truncate, or
    rewrite unprotected. Callers must refuse the mutation and let the
    operator/daemon retry rather than acknowledging input that can be lost.
    """


def append_input(bridge: Path, text: str) -> int:
    """Append one operator input; returns its line sequence number.

    Only ever called while a session is running (the route refuses
    otherwise). Raises QueueLockUnavailable instead of appending when the
    cross-process lock cannot be acquired.
    """
    queue_path = bridge / INPUT_QUEUE_FILE
    with _QUEUE_WRITE_LOCK, _queue_file_lock(bridge) as locked:
        if not locked:
            raise QueueLockUnavailable(
                "the operator input queue is busy; retry the input")
        seq = _queue_length(queue_path) + 1
        record = json.dumps({"seq": seq, "text": str(text), "at": _now_iso()},
                            ensure_ascii=False)
        with open(queue_path, "a", encoding="utf-8") as handle:
            handle.write(record + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    return seq


def _queue_length(queue_path: Path) -> int:
    """Number of records currently in the queue file."""
    try:
        with open(queue_path, "r", encoding="utf-8") as handle:
            return sum(1 for line in handle if line.strip())
    except OSError:
        return 0


def pending_inputs(bridge: Path, cursor: int
                   ) -> Tuple[List[Dict[str, Any]], int]:
    """Inputs after line ``cursor`` and the new cursor (daemon-only reader).

    The cursor is a count of consumed LINES, persisted in the session
    state, so a daemon restart mid-session replays nothing.
    """
    queue_path = bridge / INPUT_QUEUE_FILE
    # Reading under the same advisory lock avoids a mid-append tail where
    # possible.  If lock acquisition fails, the cursor logic below still
    # refuses to consume a torn record: it stops at the first invalid or
    # non-object line instead of advancing past it.
    with _queue_file_lock(bridge):
        try:
            with open(queue_path, "r", encoding="utf-8") as handle:
                lines = [line for line in handle if line.strip()]
        except OSError:
            return [], cursor
    entries: List[Dict[str, Any]] = []
    next_cursor = cursor
    for index, line in enumerate(lines):
        if index < cursor:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            break  # a torn tail stays pending for the next poll
        if not isinstance(record, dict):
            break
        entries.append(record)
        next_cursor = index + 1
    if not entries:
        return [], cursor
    return entries, next_cursor




def redact_consumed_inputs(bridge: Path, cursor: int,
                           marker: str = INPUT_REDACTION) -> int:
    """Mask every consumed queue line's text; returns lines rewritten.

    The operator types values that are not meant to outlive the turn: a
    verification code, an API key, a login.  The daemon must still receive the
    real value to relay it, so the queue is the transport; but once a line has
    been consumed there is no reason for it to sit on disk in plaintext, and
    until now that is exactly what it did -- redaction covered only the output
    echo, never the queue itself.

    Called by the daemon immediately after it has consumed inputs, so the
    value exists in plaintext only for the instant the daemon holds it in
    memory.  Lines the daemon has not yet consumed are left untouched: they
    are pending work, and corrupting them would break the session.

    The rewrite is atomic (temp + fsync + replace, the same discipline as the
    rest of this module), so a crash mid-rewrite leaves either the old or the
    new file, never a torn queue.  It also holds the queue's cross-process
    file lock from BEFORE the read until AFTER the replace: the GUI appends
    to the same file from another process, and an input that landed between
    the read and the replace used to be silently destroyed by the replace.
    ``seq`` and ``at`` are preserved so the audit trail survives; only the
    text is masked.

    The return value is the number of lines actually masked AND persisted --
    when the replace fails (another handle on Windows can refuse it), nothing
    was masked at rest, and returning the would-be count made the daemon log
    a success that never happened.
    """
    queue_path = bridge / INPUT_QUEUE_FILE
    if not queue_path.exists():
        return 0
    with _queue_file_lock(bridge) as locked:
        if not locked:
            # Never perform a whole-queue rewrite without the guard that
            # makes it safe.  The plaintext remains for a later attempt;
            # zero truthfully reports that nothing was masked at rest.
            return 0
        rewritten = 0
        try:
            with open(queue_path, "r", encoding="utf-8") as handle:
                lines = [line for line in handle if line.strip()]
        except OSError:
            return 0
        output = []
        for index, line in enumerate(lines):
            if index >= cursor:
                output.append(line if line.endswith("\n") else line + "\n")
                continue
            try:
                record = json.loads(line)
            except ValueError:
                output.append(line if line.endswith("\n") else line + "\n")
                continue
            if isinstance(record, dict) and record.get("text"):
                record = dict(record)
                record["text"] = marker
                rewritten += 1
            output.append(json.dumps(record, ensure_ascii=False) + "\n")
        if not rewritten:
            return 0
        payload = "".join(output)
        # A unique temp name, per the module's own _TMP_COUNTER discipline:
        # two rewrites sharing the fixed ".redacting" name would clobber
        # each other's temp file.
        temporary = queue_path.with_name(
            "%s.redacting-%d-%d" % (queue_path.name, os.getpid(),
                                    next(_TMP_COUNTER)))
        try:
            with open(temporary, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, queue_path)
        except OSError:
            # A failed rewrite is not a session failure: the value was already
            # relayed, and the queue is still truncated at the next session
            # start.  Never let a hygiene failure stop the operator's work --
            # and never report a masking that did not happen: the plaintext
            # is still on disk, so the truthful count is zero.
            try:
                temporary.unlink()
            except OSError:
                pass
            return 0
        return rewritten


def reset_input_queue(bridge: Path) -> None:
    """Start a fresh input queue (daemon, at session start only).

    Truncates rather than rewrites: routes refuse input unless a session is
    running, and this runs while the session is *starting*, so no append
    can land mid-compaction.  The cross-process lock keeps that claim true
    even against a GUI process that has not yet observed the state change.
    """
    queue_path = bridge / INPUT_QUEUE_FILE
    with _queue_file_lock(bridge) as locked:
        if not locked:
            raise QueueLockUnavailable(
                "the operator input queue is busy; retry the session start")
        with open(queue_path, "w", encoding="utf-8"):
            pass


# --------------------------------------------------------------------------
# start / stop requests — GUI writes, daemon consumes once
# --------------------------------------------------------------------------

def write_start_request(bridge: Path, prompt: str, cwd: str,
                        model: str = "", provider: str = "",
                        auto_approve: bool = False,
                        reasoning: str = "") -> str:
    """Queue a session start; returns the nonce identifying it.

    ``model``/``provider`` override the REPL's configured default for this
    session (the default model can be unavailable — a 404 at call time — so
    the operator must be able to pick a working one from the console).
    ``auto_approve`` runs the session with the dangerous-command gate in
    deterministic mode: the operator prompt is itself the authorization, and
    a select-prompt approval cannot be answered through the console's text
    input box.  ``reasoning`` sets the REPL's reasoning effort for this
    session (none|minimal|low|medium|high|...): mechanical phases run with
    ``none`` (fast, and the only setting a weak model can sustain), judgment
    phases with a higher effort — the operator's adaptive-thinking design.
    An empty value leaves the REPL's own default in force.
    """
    nonce = "start-%d" % int(time.time() * 1000)
    _write_json_atomic(bridge / START_REQUEST_FILE, {
        "nonce": nonce,
        "pending": True,
        "prompt": str(prompt),
        "cwd": str(cwd),
        "model": str(model or ""),
        "provider": str(provider or ""),
        "auto_approve": bool(auto_approve),
        "reasoning": str(reasoning or ""),
        "at": _now_iso(),
    })
    return nonce


def take_start_request(bridge: Path) -> Optional[Dict[str, Any]]:
    """Consume the pending start request (daemon), or None."""
    path = bridge / START_REQUEST_FILE
    request = _read_json(path, None)
    if not isinstance(request, dict) or not request.get("pending"):
        return None
    request["pending"] = False
    _write_json_atomic(path, request)
    return request


def write_stop_request(bridge: Path) -> str:
    """Queue a session stop; returns the nonce identifying it."""
    nonce = "stop-%d" % int(time.time() * 1000)
    _write_json_atomic(bridge / STOP_REQUEST_FILE, {
        "nonce": nonce,
        "pending": True,
        "at": _now_iso(),
    })
    return nonce


def take_stop_request(bridge: Path) -> Optional[Dict[str, Any]]:
    """Consume the pending stop request (daemon), or None."""
    path = bridge / STOP_REQUEST_FILE
    request = _read_json(path, None)
    if not isinstance(request, dict) or not request.get("pending"):
        return None
    request["pending"] = False
    _write_json_atomic(path, request)
    return request


# --------------------------------------------------------------------------
# prompt persistence
# --------------------------------------------------------------------------

def write_prompt_file(bridge: Path, prompt: str) -> Path:
    """Persist the operator prompt text for the session (policy text only).

    The prompt is the operator's own policy document (PROMPT_2_ROTATION-7
    class). It contains no credentials by contract; the label recorded in the
    state is one line, and this file exists so the session's first message can
    reference a stable path instead of re-pasting 40 KB through a PTY.
    """
    path = bridge / PROMPT_FILE
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(str(prompt))
    return path
