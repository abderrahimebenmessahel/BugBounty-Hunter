"""`bbh gui` — start the operator graphical interface.

One command starts the whole interface: a loopback HTTP front end that serves
the static SPA bundle and dispatches JSON API routes to the existing
deterministic backend.  No separate frontend server, no database, no broker.

The GUI is a presentation and operator layer.  It binds to ``127.0.0.1`` only,
imports no network client anywhere in ``bugbounty/gui``, and never issues an
authorization envelope.  See ``GUI_ARCHITECTURE.md``.

The same command also starts the **Hermes bridge daemon** (disable with
``--no-hermes``): a separate process that drives one Hermes Agent interactive
session — the same agent the operator prompt turns into the research operator
— behind the console's Hermes screen.  The daemon is spawned *here*, in the
CLI, and never inside ``bugbounty/gui``: the GUI package keeps its static
proof of no subprocess, and the daemon is the only process holding that
capability (the operator prompt grants the agent full execution authority).
See ``bugbounty/hermes_bridge/__init__.py`` for the layering.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import List

from bugbounty.cli.utils import load_settings

DEFAULT_PORT = 7431

BRIDGE_PACKAGE = "bugbounty.hermes_bridge.daemon"
SUPERVISOR_PACKAGE = "bugbounty.run_supervisor.daemon"


def build_gui_parser(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "gui",
        help="Start the operator GUI (loopback web interface)",
        description=(
            "Start the BugBounty-Hunter operator GUI. Serves a local web "
            "interface on 127.0.0.1 that renders the campaign manager, "
            "evidence, semantics and audit views, plus the Hermes operator "
            "console. Read-only by default; state-changing actions delegate "
            "to the existing deterministic APIs and fail closed."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  bbh gui                          # default port 7431, opens the browser
  bbh gui --port 8080
  bbh gui --no-browser
  bbh gui --config /path/to/settings.json
  bbh gui --no-hermes              # GUI only, no Hermes bridge daemon
  bbh gui --hermes-python C:\\path\\to\\python.exe
  bbh gui --env-file ~/.bbh.env    # credentials loaded once, seen by every
                                   # Hermes session (default: <repo>/.env)
  bbh gui --prompt-file ops.md     # the operator prompt the console pre-fills
  bbh gui --resume                 # pre-fill the short continuation prompt
                                   # instead of the full one

The server binds to loopback only. Pointing it at any other host is refused.

""",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT,
                        help="port to listen on (default: %d)" % DEFAULT_PORT)
    parser.add_argument("--host", default="127.0.0.1",
                        help="bind host (loopback only; default: 127.0.0.1)")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window")
    parser.add_argument("--config",
                        help="path to an alternate settings file")
    parser.add_argument("--data-dir",
                        help="override the persisted data directory")
    parser.add_argument("--check", action="store_true",
                        help="run the static security checks and exit without "
                             "serving")
    parser.add_argument("--no-hermes", action="store_true",
                        help="do not start the Hermes bridge daemon; the "
                             "console's Hermes screen reports offline")
    parser.add_argument("--no-supervisor", action="store_true",
                        help="do not start the run supervisor; the GUI then "
                             "cannot run an autonomous run, and the start "
                             "button reports the supervisor as offline")
    parser.add_argument("--hermes-python",
                        help="Python interpreter that can import winpty "
                             "(the Hermes virtualenv); default: auto-detect")
    parser.add_argument("--env-file",
                        help="credential file to load into the environment "
                             "before the bridge starts (KEY=VALUE lines; "
                             "the shell always wins). Default: <repo>/.env")
    parser.add_argument("--prompt-file",
                        help="the operator prompt the console pre-fills "
                             "(default: <repo>/operator_prompt.md). Set it "
                             "once and never paste the prompt again")
    parser.add_argument("--model",
                        help="the model the console pre-fills for every "
                             "session (the configured default 404s on this "
                             "host — set a working one here, once, and "
                             "change it here when you switch providers)")
    parser.add_argument("--provider",
                        help="the inference provider for --model (auto, "
                             "openrouter, nous, ...)")
    parser.add_argument("--reasoning",
                        help="the reasoning effort for every session "
                             "(none|minimal|low|medium|high). Default none "
                             "— mechanical phases need none; raise it for "
                             "the judgment phases")
    parser.add_argument("--resume", action="store_true",
                        help="pre-fill the short continuation prompt "
                             "(<repo>/operator_resume.md) instead of the "
                             "full one — resumes from the on-disk rotation "
                             "journal instead of restarting the rotation")
    parser.set_defaults(func=_run_gui)
    return None


def _settings(args: argparse.Namespace):
    return load_settings(getattr(args, "config", None))


def _data_dir(args: argparse.Namespace) -> str:
    if getattr(args, "data_dir", None):
        return str(Path(args.data_dir))
    return str(Path(_settings(args).data_dir))


def _repo_root() -> Path:
    """The repository root that owns the ``bugbounty`` package.

    Asserted, not assumed: a wrong ``parents[]`` index is the class of bug
    that writes artifacts one level above the repo while printing plausible
    paths.  This file is ``<repo>/bugbounty/cli/commands/gui.py``.
    """
    root = Path(__file__).resolve().parents[3]
    assert (root / "bugbounty").is_dir(), \
        "repo root resolution escaped the repository: %s" % root
    return root


def _load_env_file(path: Path) -> List[str]:
    """Load ``KEY=VALUE`` lines into ``os.environ``; the shell always wins.

    The project's own credential convention (``.env.example``: "Copy this
    file to .env and fill in your values") has no loader anywhere, so a
    token written into ``.env`` never reached the Hermes session.  The bridge
    daemon passes this process's environment to the REPL child verbatim, so
    loading the file HERE is what makes a token set once visible to every
    future session without asking the operator again.

    Credential discipline (operator prompt §1.10): only the NAMES of loaded
    variables are ever reported, never the values, and nothing is written
    back to disk.  A variable already present in the shell is never
    overwritten — the interactive shell is the authority.
    """
    if not path.is_file():
        return []
    loaded: List[str] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
    return loaded


def _publish_prompt_paths(args: argparse.Namespace, data_dir: str) -> List[str]:
    """Publish the operator prompt file paths for the console's routes.

    The console's start panel must never require the operator to paste a
    40 KB prompt: it pre-fills from ``<repo>/operator_prompt.md`` (or
    ``--prompt-file``) on every session, offers a Resume button driven by
    ``<repo>/operator_resume.md``, and a KERNEL mode driven by
    ``<repo>/prompts/kernel.md`` (the small initial paste; the agent reads
    phase modules from disk — the free-model design).  The GUI package
    itself must not read arbitrary paths, so this CLI — the trusted entry
    point — resolves them once at startup and writes the absolute paths
    into the bridge directory as one-line marker files the routes read
    back.  Returns the human-facing status lines.  A missing file is not an
    error: the console simply reports it and the operator can load a prompt
    manually.
    """
    from bugbounty.hermes_bridge import state as bridge_state

    bridge_dir = Path(bridge_state.bridge_dir(data_dir))
    repo_root = _repo_root()
    full = (Path(args.prompt_file) if getattr(args, "prompt_file", None)
            else repo_root / "operator_prompt.md")
    resume = repo_root / "operator_resume.md"
    kernel = repo_root / "prompts" / "kernel.md"
    status: List[str] = []
    for marker, path in ((bridge_state.PROMPT_PATH_FILE, full),
                         (bridge_state.RESUME_PATH_FILE, resume),
                         (bridge_state.KERNEL_PATH_FILE, kernel)):
        try:
            (bridge_dir / marker).write_text(str(path.resolve()),
                                             encoding="utf-8")
        except OSError:
            pass
        status.append("%s: %s%s" % (marker.replace("_", " "), path,
                                    "" if path.is_file() else "  (MISSING — "
                                    "the console will say so)"))
    # The console defaults: the model/provider/reasoning the console
    # pre-fills when the browser has no remembered value.  Set once here,
    # change here when switching providers — the operator never retypes.
    defaults = {
        "model": str(getattr(args, "model", "") or ""),
        "provider": str(getattr(args, "provider", "") or ""),
        "reasoning": str(getattr(args, "reasoning", "") or ""),
    }
    if any(defaults.values()):
        try:
            (bridge_dir / "console_defaults.json").write_text(
                json.dumps(defaults, indent=2), encoding="utf-8")
            status.append("console defaults: model=%s provider=%s reasoning=%s"
                          % (defaults["model"] or "(remembered)",
                             defaults["provider"] or "(remembered)",
                             defaults["reasoning"] or "(remembered)"))
        except OSError:
            pass
    return status


def _spawn_bridge_daemon(runtime, data_dir: str) -> subprocess.Popen:
    """Start the bridge daemon as a child of this GUI process.

    The daemon runs under the Hermes virtualenv's interpreter (the only one
    that can import ``winpty``), with the repo on ``PYTHONPATH`` so the
    ``bugbounty`` package resolves.  Its stderr lands in
    ``<data_dir>/hermes_bridge/daemon.log`` — never the operator's input.
    """
    from bugbounty.hermes_bridge import state as bridge_state

    bridge_dir = Path(bridge_state.bridge_dir(data_dir))
    log = open(bridge_dir / bridge_state.DAEMON_LOG_FILE, "a", encoding="utf-8")
    env = dict(os.environ)
    repo_root = str(_repo_root())
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
    argv = [str(runtime.python), "-m", BRIDGE_PACKAGE,
            "--data-dir", str(data_dir)]
    process = subprocess.Popen(argv, cwd=repo_root, env=env,
                               stdout=log, stderr=log)
    print("Hermes bridge daemon: pid %d (%s)"
          % (process.pid, runtime.python))
    return process


def _stop_bridge_daemon(process: subprocess.Popen) -> None:
    """Terminate the daemon (which terminates its PTY child) on GUI exit."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            pass


def _spawn_supervisor(data_dir: str) -> subprocess.Popen:
    """Start the run supervisor as a child of this GUI process.

    The supervisor is the only process that calls the orchestrator on the
    GUI's behalf.  It runs under this interpreter -- it needs no PTY and no
    special environment -- with the repo on ``PYTHONPATH`` so the
    ``bugbounty`` package resolves.  Its output lands in
    ``<data_dir>/orchestration/supervisor/daemon.log``.
    """
    from bugbounty.run_supervisor import state as supervisor_state

    log_path = supervisor_state.daemon_log_file(data_dir)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = open(log_path, "a", encoding="utf-8")
    env = dict(os.environ)
    repo_root = str(_repo_root())
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
    argv = [sys.executable, "-m", SUPERVISOR_PACKAGE,
            "--data-dir", str(data_dir), "--exit-with-parent"]
    process = subprocess.Popen(argv, cwd=repo_root, env=env,
                               stdout=log, stderr=log)
    print("Run supervisor: pid %d" % process.pid)
    return process


def _stop_supervisor(process: subprocess.Popen) -> None:
    """Terminate the run supervisor on GUI exit."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=4)
        except subprocess.TimeoutExpired:
            pass


def _run_gui(args: argparse.Namespace) -> int:
    from bugbounty.gui import api as gui_api
    from bugbounty.gui.server import run_gui

    violations = gui_api.forbidden_imports()
    subprocess_violations = gui_api.forbidden_imports(subprocess_only=True)
    if violations or subprocess_violations:
        print("Security check FAILED: forbidden imports in bugbounty/gui:")
        for line in violations + subprocess_violations:
            print("  " + line)
        return 1

    if getattr(args, "check", False):
        print("Security check OK: no network client or subprocess import in "
              "bugbounty/gui (0 violations).")
        return 0

    bridge_process = None
    if not getattr(args, "no_hermes", False):
        # Load the credential file BEFORE anything is spawned: the daemon
        # passes this environment to the REPL child verbatim, so a token set
        # once in .env reaches every future session without asking.
        env_file = getattr(args, "env_file", None)
        env_path = Path(env_file) if env_file else _repo_root() / ".env"
        loaded = _load_env_file(env_path)
        if loaded:
            print("Credentials: loaded %d variable(s) from %s (names only): %s"
                  % (len(loaded), env_path, ", ".join(loaded)))
        elif env_path.is_file():
            print("Credentials: %s held no new variables (the shell already "
                  "sets them)." % env_path)

        # Publish the prompt paths before the daemon exists: the console's
        # routes read them, so the operator never pastes the prompt again.
        for line in _publish_prompt_paths(args, _data_dir(args)):
            print("Prompt: %s" % line)

        from bugbounty.hermes_bridge.runtime import (
            resolution_hint,
            resolve_hermes_runtime,
        )

        extra = (_settings(args).extra or {}).get("hermes_python")
        runtime = resolve_hermes_runtime(
            explicit_python=getattr(args, "hermes_python", None),
            extra_from_settings=extra)
        if runtime is None:
            print("NOTE: %s" % resolution_hint())
            print("      the operator console runs without the Hermes "
                  "console (start with --hermes-python to enable it).")
        else:
            try:
                bridge_process = _spawn_bridge_daemon(runtime,
                                                      _data_dir(args))
            except Exception as exc:
                print("NOTE: the Hermes bridge daemon failed to start: %s"
                      % exc)

    supervisor_process = None
    if not getattr(args, "no_supervisor", False):
        try:
            supervisor_process = _spawn_supervisor(_data_dir(args))
        except Exception as exc:
            print("NOTE: the run supervisor failed to start: %s" % exc)

    try:
        return run_gui(port=args.port, host=args.host,
                       open_browser=not args.no_browser,
                       data_dir=_data_dir(args),
                       config_path=getattr(args, "config", None))
    finally:
        if bridge_process is not None:
            _stop_bridge_daemon(bridge_process)
            print("Hermes bridge daemon stopped.")
        if supervisor_process is not None:
            _stop_supervisor(supervisor_process)
            print("Run supervisor stopped.")
