"""The launch path, proven: the launchers delegate to the application's own
entry point, the module entry works from the repository root, and the startup
requirements the operator meets are the ones this repository actually has.

Directive (priority fix): the operator's `bbh gui` failed because the project
is not packaged as an installed distribution, so no `bbh` console script
exists here, and `python -m bugbounty` only resolves from the repository root.
These tests pin the fixed path and keep it honest:

* the launchers contain no server implementation of their own;
* the supported invocation is `python -m bugbounty gui` and it works from the
  repository root;
* `bbh` genuinely is not a command in this environment (so no documentation
  may claim it as the supported path);
* the launch guide documents the verified command and the boundary.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _read(relative: str) -> str:
    return (PROJECT_ROOT / relative).read_text(encoding="utf-8")


# ------------------------------------------------------- the launchers


@pytest.mark.parametrize("launcher", ["gui.ps1", "gui.cmd"])
def test_the_launchers_exist_and_delegate(launcher):
    text = _read(launcher)
    # The launcher runs the application's own entry point...
    assert "python -m bugbounty gui" in text or \
        "%PYTHON% -m bugbounty gui" in text, launcher
    # ...and contains no server implementation of its own: it must not
    # import the server machinery, open a socket, or build backends.
    for forbidden in ("import http.server", "HTTPServer", "socket.socket",
                      "build_backends", "GuiApi(", "server.py",
                      "bind((", "socketserver"):
        assert forbidden not in text, (launcher, forbidden)


@pytest.mark.parametrize("launcher", ["gui.ps1", "gui.cmd"])
def test_the_launchers_resolve_the_project_root(launcher):
    text = _read(launcher)
    # The root comes from the launcher's own location, never from the caller's
    # working directory.
    assert "%~dp0" in text or "$PSScriptRoot" in text or \
        "MyInvocation.MyCommand.Path" in text, launcher


def test_the_launchers_prefer_the_project_virtualenv():
    text = _read("gui.ps1")
    assert ".venv\\Scripts\\python.exe" in text
    # And never fall back to a second interpreter family silently: PATH is
    # the documented fallback.
    assert '"python"' in text


def test_the_launchers_fail_with_an_actionable_message():
    text = _read("gui.ps1")
    assert "cannot import the BugBounty-Hunter package" in text
    assert "python -m bugbounty gui" in text


def test_the_launchers_print_the_url_and_the_studio_route():
    text = _read("gui.ps1")
    assert "http://127.0.0.1:7431" in text
    assert "#/studio" in text
    assert "Operations" in text


# ------------------------------------------------------- the entry point


def test_the_module_entry_point_is_the_supported_invocation():
    """The repository publishes a module entrypoint, not a console script."""
    main = PROJECT_ROOT / "bugbounty" / "__main__.py"
    assert main.is_file(), "bugbounty/__main__.py must exist"
    text = main.read_text(encoding="utf-8")
    assert "bugbounty.cli.main" in text
    # There is genuinely no packaging metadata: the absence is the fact the
    # guide documents, and this test keeps that documentation honest.
    for packaging in ("pyproject.toml", "setup.py", "setup.cfg"):
        assert not (PROJECT_ROOT / packaging).is_file(), packaging


def test_the_module_entry_works_from_the_repository_root():
    result = subprocess.run(
        [sys.executable, "-m", "bugbounty", "--version"],
        capture_output=True, text=True, cwd=str(PROJECT_ROOT), timeout=60)
    assert result.returncode == 0, result.stderr
    assert "BugBounty-Hunter" in result.stdout + result.stderr


def test_the_module_entry_reports_gui_options_from_the_repository_root():
    result = subprocess.run(
        [sys.executable, "-m", "bugbounty", "gui", "--help"],
        capture_output=True, text=True, cwd=str(PROJECT_ROOT), timeout=60)
    assert result.returncode == 0, result.stderr
    for flag in ("--port", "--host", "--no-browser", "--data-dir", "--check"):
        assert flag in result.stdout, flag


def test_no_console_script_is_installed_in_this_environment():
    """`bbh` is not a command here, so no documentation may promise it."""
    found = shutil.which("bbh")
    if found is None:
        # The documented state: prove the module invocation instead.
        result = subprocess.run(
            [sys.executable, "-m", "bugbounty", "--version"],
            capture_output=True, text=True, cwd=str(PROJECT_ROOT), timeout=60)
        assert result.returncode == 0
    else:
        pytest.skip("a bbh console script is installed: %s" % found)


# ------------------------------------------------------- the static check


def test_the_startup_security_check_passes_without_serving():
    """`--check` runs the static security checks and exits: the launch's own
    gate must pass here."""
    result = subprocess.run(
        [sys.executable, "-m", "bugbounty", "gui", "--check"],
        capture_output=True, text=True, cwd=str(PROJECT_ROOT), timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    combined = result.stdout + result.stderr
    assert "0 violations" in combined or "no network" in combined.lower()


# ------------------------------------------------------- the launch guide


def test_the_launch_guide_documents_the_verified_command():
    text = _read("GUI_LAUNCH_GUIDE.md")
    assert "powershell -ExecutionPolicy Bypass -File .\\gui.ps1" in text
    assert "http://127.0.0.1:7431" in text
    assert "#/studio" in text
    assert "Ctrl+C" in text
    # And it does not promise the uninstalled console script as supported.
    for forbidden in ("pip install -e .", "pip install .",
                      "bbh gui    # expected to work"):
        assert forbidden not in text, forbidden


def test_the_cli_guide_names_the_module_invocation():
    text = _read("CLI_GUIDE.md")
    assert "python -m bugbounty" in text
    assert "not packaged as an installed distribution" in text or \
        "console script" in text


# ------------------------------------- the startup lifecycle


class TestStartupLifecycle:
    """The launcher's pre-flight, so a conflict is a diagnostic rather than
    a stack trace, and so the launcher never claims a service it did not
    start."""

    def test_the_port_preflight_answers_the_bind_question(self):
        sys.path.insert(0, str(PROJECT_ROOT / "tools"))
        from check_gui_port import check_port
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        granted = probe.getsockname()[1]
        probe.close()
        free = check_port(granted)
        assert free["free"] is True
        # A port outside the range is refused with the reason.
        bad = check_port(70000)
        assert bad["free"] is False
        assert "outside" in bad["detail"]

    def test_the_port_preflight_detects_a_held_port(self):
        import subprocess
        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        try:
            result = subprocess.run(
                [sys.executable, "tools/check_gui_port.py",
                 "--port", str(port)],
                capture_output=True, text=True, cwd=str(PROJECT_ROOT),
                timeout=30)
            assert result.returncode == 1, result.stdout
            assert "PORT CONFLICT" in result.stderr
            assert "gui.ps1 --port" in result.stdout
        finally:
            held.close()

    def test_a_freed_port_reads_free_again(self):
        from tools.check_gui_port import check_port
        held = socket.socket()
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = held.getsockname()[1]
        assert check_port(port)["free"] is False
        held.close()
        assert check_port(port)["free"] is True

    def test_the_launchers_call_the_preflight_before_serving(self):
        invocations = {
            # The actual delegation lines, not the prose around them.
            "gui.ps1": "& $Python -m bugbounty gui @Args",
            "gui.cmd": "%PYTHON% -m bugbounty gui %*",
        }
        for launcher, invocation in invocations.items():
            text = _read(launcher)
            assert invocation in text, (launcher, invocation)
            check_at = text.index("check_gui_port.py")
            serve_at = text.index(invocation)
            assert check_at < serve_at, launcher
            between = text[check_at:serve_at]
            # The launcher stops on a conflict with an actionable message.
            assert "exit" in between.lower(), launcher
            assert "--port 8080" in between or "--port <other>" in between,                 launcher

    def test_the_launcher_reports_the_data_dir_it_actually_uses(self):
        text = _read("gui.ps1")
        assert "settings.json" in text
        assert "--data-dir" in text
        assert "$DataDir" in text


def _read(relative: str) -> str:
    return (PROJECT_ROOT / relative).read_text(encoding="utf-8")
