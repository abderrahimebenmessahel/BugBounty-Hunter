"""bugbounty.hermes_bridge.runtime — resolve the Hermes runtime to drive.

The daemon must run under a Python that can import ``winpty`` (the ConPTY
binding), which on every supported install is the Hermes virtualenv's own
interpreter — the same one the Hermes desktop app uses. Resolution order,
first hit wins:

1. an explicit ``--hermes-python`` argument (the CLI flag);
2. the ``HERMES_PYTHON`` environment variable;
3. ``extra.hermes_python`` in ``config/settings.json``;
4. well-known install locations (``%LOCALAPPDATA%``/``~/.hermes`` layouts).

A candidate is only accepted when the interpreter exists *and* the Hermes
source tree beside it holds ``cli.py`` — the file the daemon launches. When
nothing resolves, the GUI reports the bridge as offline with this exact
resolution list as the remediation, instead of failing silently.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

#: Relative layout of a Windows venv interpreter inside a Hermes install.
_WINDOWS_REL = ("hermes-agent", "venv", "Scripts", "python.exe")
#: Relative layout of a POSIX venv interpreter inside a Hermes install.
_POSIX_REL = ("hermes-agent", "venv", "bin", "python")


@dataclass(frozen=True)
class HermesRuntime:
    """A validated Hermes runtime: the interpreter and its source tree."""

    python: Path
    source: Path

    def to_dict(self) -> dict:
        return {"python": str(self.python), "source": str(self.source)}


def _candidate_pythons(explicit: Optional[str], extra: Optional[str]) -> List[Path]:
    candidates: List[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_python = os.environ.get("HERMES_PYTHON")
    if env_python:
        candidates.append(Path(env_python))
    if extra:
        candidates.append(Path(str(extra)))
    roots: List[Path] = []
    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        roots.append(Path(local_appdata) / "hermes")
    hermes_home = os.environ.get("HERMES_HOME")
    if hermes_home:
        roots.append(Path(hermes_home))
    roots.append(Path.home() / ".hermes")
    for root in roots:
        candidates.append(root.joinpath(*_WINDOWS_REL))
        candidates.append(root.joinpath(*_POSIX_REL))
        # Managed installs keep each environment under
        # ``<root>/installs/<install>/environments/<hash>/venv``. The venv's own
        # interpreter is what the daemon must run under (it is the one carrying
        # winpty); an older layout can be blocked by an application-control
        # policy, so every environment is a candidate.
        for env_dir in sorted(root.glob("installs/*/environments/*")):
            candidates.append(env_dir.joinpath(*_WINDOWS_REL))
            candidates.append(env_dir.joinpath(*_POSIX_REL))
    return candidates


def _interpreter_runs(python: Path) -> bool:
    """Whether this interpreter can actually be started *and* import ``winpty``.

    An existing file is not enough: an application-control policy
    (AppLocker/WDAC) can block an interpreter, and ``CreateProcess`` then fails
    with ``WinError 4551`` — the daemon's spawn dies and the console reports
    ``spawn failed``. Probing costs one short process per candidate, which is
    nothing next to a session that cannot start at all.
    """
    try:
        result = subprocess.run(
            [str(python), "-c", "import winpty"],
            capture_output=True, timeout=60)
    except Exception:
        return False
    return result.returncode == 0


def _source_for(python: Path) -> Optional[Path]:
    """The Hermes source tree that owns ``cli.py`` beside this interpreter.

    A venv interpreter sits at ``<source>/venv/Scripts/python.exe`` (Windows)
    or ``<source>/venv/bin/python`` (POSIX): the source is two parents up,
    past the ``venv`` and ``Scripts``/``bin`` segments. Both the literal and
    the symlink-resolved path are checked, because a venv launcher can be a
    link into a base interpreter.

    A managed install keeps the checkout in a sibling ``workspace/``
    (``<env>/venv`` + ``<env>/workspace``), which is where ``hermes --version``
    reports its "Install directory"; that layout is accepted too.
    """
    for candidate in (python, _safe_resolve(python)):
        parts = candidate.parts
        if len(parts) >= 3 and parts[-3].lower() == "venv" \
                and parts[-2].lower() in ("scripts", "bin"):
            env_dir = candidate.parents[2]
            for source in (env_dir, env_dir / "workspace"):
                if (source / "cli.py").is_file():
                    return source
        # A non-venv interpreter (``hermes-agent/bin/hermes`` style installs):
        # accept the interpreter's own directory when it holds cli.py.
        if (candidate.parent / "cli.py").is_file():
            return candidate.parent
    return None


def _safe_resolve(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path


def resolve_hermes_runtime(explicit_python: Optional[str] = None,
                           extra_from_settings: Optional[str] = None
                           ) -> Optional[HermesRuntime]:
    """First valid Hermes runtime, or None when none is installed."""
    seen = set()
    for candidate in _candidate_pythons(explicit_python, extra_from_settings):
        key = str(candidate).lower()
        if key in seen:
            continue
        seen.add(key)
        if not candidate.is_file():
            continue
        if not _interpreter_runs(candidate):
            continue
        source = _source_for(candidate)
        if source is not None:
            return HermesRuntime(python=candidate, source=source)
    return None


def resolution_hint() -> str:
    """The human-facing remediation for an unresolvable runtime."""
    return (
        "No Hermes runtime found. The operator console needs a Python that "
        "can import winpty (the Hermes virtualenv). Fix by one of: pass "
        "--hermes-python <path-to-python.exe> to `bbh gui`, set the "
        "HERMES_PYTHON environment variable, or set extra.hermes_python in "
        "config/settings.json."
    )
