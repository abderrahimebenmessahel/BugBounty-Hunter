"""Regression tests: the Hermes REPL startup blocker.

Root cause (pinned here so it cannot regress silently):

* ``cli.py`` is ``fire.Fire(main)`` and ``main()`` has **no** ``cli``
  parameter, so the daemon's old ``--cli`` argument was rejected outright.
* The daemon built the child env from ``os.environ``, so the *parent* Hermes
  session's identity leaked in. ``HERMES_SESSION_SOURCE`` is read by
  ``agent.session_source.session_source_for`` and sent as the ``source`` of the
  child's ``session.create``. That contract is the closed set
  ``cli|tui|gui|acp|tool|oneshot``; a parent running as ``desktop`` made the
  gateway refuse the create with ``4001 invalid_params`` and ``fields=['source']``
  — printed as ``Error: invalid_params`` with exit 2, before any model call.
* ``hermes-agent/venv/Scripts/python.exe`` can be blocked by an application
  control policy (``WinError 4551``), which killed the spawn. The managed
  ``installs/*/environments/*`` interpreters must be candidates, and a
  candidate that cannot actually run must be skipped.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from bugbounty.hermes_bridge import daemon as bridge_daemon
from bugbounty.hermes_bridge import runtime as bridge_runtime

pytestmark = pytest.mark.skipif(sys.platform != "win32",
                                reason="Windows session identity")


# --------------------------------------------------------------------------
# the child env must not inherit the parent session's identity
# --------------------------------------------------------------------------


def test_spawn_env_scrubs_parent_session_identity():
    """The REPL child is its own session; the parent's must not leak.

    ``HERMES_SESSION_SOURCE=desktop`` is what the gateway rejects.
    """
    captured = {}

    class Recorder:
        def __init__(self, argv, cwd, env):
            captured["argv"] = list(argv)
            captured["env"] = dict(env)
            raise RuntimeError("stop here")

    original = bridge_daemon._Pty
    bridge_daemon._Pty = Recorder
    try:
        daemon = bridge_daemon.Daemon.__new__(bridge_daemon.Daemon)
        daemon.bridge = Path("data/hermes_bridge")
        daemon.hermes_python = Path("python.exe")
        daemon.hermes_source = Path("hermes-agent")
        daemon.state = {"daemon": {}, "session": {}, "output": {},
                        "waiting_for_input": {}}
        daemon._pending_prompt = ""
        daemon._sent_values = []
        daemon._prompt_sent = False
        daemon._prompt_started_at = 0.0
        daemon._last_output_at = 0.0
        daemon._echo_lines = set()
        daemon._remember_echo = lambda text: None
        daemon._reconcile_on_boot = lambda previous: None

        import os
        os.environ["HERMES_SESSION_SOURCE"] = "desktop"
        os.environ["HERMES_SESSION_ID"] = "20260101_000000_deadbeef"
        try:
            with pytest.raises(RuntimeError):
                daemon._spawn_child({
                    "prompt": "x", "cwd": ".",
                    "model": "m", "provider": "nous",
                    "auto_approve": True, "reasoning": "none",
                })
        finally:
            os.environ.pop("HERMES_SESSION_SOURCE", None)
            os.environ.pop("HERMES_SESSION_ID", None)
    finally:
        bridge_daemon._Pty = original

    env = captured["env"]
    assert env.get("HERMES_SESSION_SOURCE") == "cli"
    assert "HERMES_SESSION_ID" not in env
    # no parent session var survives
    for name in env:
        if name.startswith("HERMES_SESSION_") and name not in (
                "HERMES_SESSION_SOURCE", "HERMES_SESSION_SOURCE_EXPLICIT"):
            raise AssertionError("leaked parent session var: %s" % name)


def test_spawn_drops_the_unsupported_cli_flag():
    """``cli.py`` is ``fire.Fire(main)`` with no ``cli`` parameter."""
    captured = {}

    class Recorder:
        def __init__(self, argv, cwd, env):
            captured["argv"] = list(argv)
            raise RuntimeError("stop here")

    original = bridge_daemon._Pty
    bridge_daemon._Pty = Recorder
    try:
        daemon = bridge_daemon.Daemon.__new__(bridge_daemon.Daemon)
        daemon.bridge = Path("data/hermes_bridge")
        daemon.hermes_python = Path("python.exe")
        daemon.hermes_source = Path("hermes-agent")
        daemon.state = {"daemon": {}, "session": {}, "output": {},
                        "waiting_for_input": {}}
        daemon._pending_prompt = ""
        daemon._sent_values = []
        daemon._prompt_sent = False
        daemon._prompt_started_at = 0.0
        daemon._last_output_at = 0.0
        daemon._echo_lines = set()
        daemon._remember_echo = lambda text: None
        daemon._reconcile_on_boot = lambda previous: None
        with pytest.raises(RuntimeError):
            daemon._spawn_child({"prompt": "x", "cwd": ".", "model": "",
                                 "provider": "", "auto_approve": False,
                                 "reasoning": ""})
    finally:
        bridge_daemon._Pty = original

    argv = captured["argv"]
    assert "--cli" not in argv, argv
    assert argv[1].endswith("cli.py")


# --------------------------------------------------------------------------
# the runtime resolver must skip an unusable interpreter
# --------------------------------------------------------------------------


def test_resolver_skips_an_interpreter_that_cannot_run(monkeypatch, tmp_path):
    """A policy-blocked interpreter must not be selected."""
    blocked = tmp_path / "blocked.exe"
    blocked.write_text("", encoding="utf-8")
    good = tmp_path / "good.exe"
    good.write_text("", encoding="utf-8")

    monkeypatch.setattr(bridge_runtime, "_candidate_pythons",
                        lambda explicit, extra: [blocked, good])
    monkeypatch.setattr(bridge_runtime, "_source_for",
                        lambda python: tmp_path)
    runs = []

    def fake_runs(python):
        runs.append(python)
        return python == good

    monkeypatch.setattr(bridge_runtime, "_interpreter_runs", fake_runs)

    resolved = bridge_runtime.resolve_hermes_runtime()
    assert resolved is not None
    assert resolved.python == good
    assert blocked in runs, "the blocked candidate must still be probed"


def test_source_for_accepts_a_workspace_sibling(tmp_path):
    """Managed installs keep the checkout in ``<env>/workspace``."""
    env_dir = tmp_path / "environments" / "abc"
    venv = env_dir / "venv" / "Scripts"
    venv.mkdir(parents=True)
    (env_dir / "workspace").mkdir()
    (env_dir / "workspace" / "cli.py").write_text("", encoding="utf-8")
    python = venv / "python.exe"
    python.write_text("", encoding="utf-8")

    source = bridge_runtime._source_for(python)
    assert source == env_dir / "workspace"


def test_source_for_still_accepts_the_classic_layout(tmp_path):
    source = tmp_path / "hermes-agent"
    venv = source / "venv" / "Scripts"
    venv.mkdir(parents=True)
    (source / "cli.py").write_text("", encoding="utf-8")
    python = venv / "python.exe"
    python.write_text("", encoding="utf-8")

    assert bridge_runtime._source_for(python) == source
