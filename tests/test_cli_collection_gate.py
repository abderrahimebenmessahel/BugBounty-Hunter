"""CLI collection gate (campaign requirement, section 22).

The Master Activation phase found a pre-existing broken import in
``bugbounty/cli/commands/workflow.py`` (``merge_candidate_missions`` instead of
the exported ``merge_candidate_mission_lists``).  The whole
``bugbounty.cli.commands`` package failed to import, which silently removed six
test modules (164 tests) from every prior regression run: the suite stayed
green while an entire production CLI surface was dead.

This gate makes that failure mode loud.  It collects every test module in a
fresh interpreter and asserts that the set of files which produced items equals
the set of test files on disk.  A module that cannot be imported produces no
items, so the sets diverge and the gate fails.  It also asserts the CLI parser
builds, so a broken command wiring cannot hide again.

The check runs in a subprocess on purpose: an import-time failure inside one
module must not corrupt the process running the gate.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"


def _collect_only() -> subprocess.CompletedProcess:
    """Run pytest collection in a fresh interpreter; never execute tests."""
    return subprocess.run(
        [sys.executable, "-B", "-m", "pytest", str(TESTS_DIR),
         "--collect-only", "-q", "-p", "no:cacheprovider", "--no-header"],
        cwd=str(REPO_ROOT), capture_output=True, text=True,
    )


def _collected_files(stdout: str) -> set[str]:
    """Item lines look like ``tests/test_x.py::TestCls::test_name``."""
    found = set()
    for line in stdout.replace("\r", "\n").splitlines():
        if "::" not in line:
            continue
        path = line.split("::", 1)[0].strip()
        if path:
            found.add(path)
    return found


def _defines_a_test(path: Path) -> bool:
    """True if the module defines at least one test function or case class.

    Some ``test_*.py`` modules are shared infrastructure with no items of
    their own (e.g. ``test_helpers.py``); they must not trip this gate.  A
    module that *does* define tests but yields no items has been silently
    dropped, which is precisely the A6 failure mode.
    """
    import ast
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("test_"):
                return True
    return False


def test_every_test_module_is_collectable():
    """A module that cannot be imported is a silent test loss, not a pass.

    The A6 defect made ``bugbounty.cli.commands`` unimportable; six test
    modules then failed collection, and pytest exited non-zero -- but earlier
    regression runs had treated that exit code as environmental.  This gate
    makes the failure explicit and unignorable.
    """
    proc = _collect_only()
    assert proc.returncode == 0, (
        "pytest collection reported errors (a test module cannot be imported):\n"
        + (proc.stderr + proc.stdout)[-2000:]
    )
    collected = {p.replace("\\", "/") for p in _collected_files(proc.stdout)}
    expected = {str(p.relative_to(REPO_ROOT)).replace("\\", "/")
                for p in sorted(TESTS_DIR.glob("test_*.py")) if _defines_a_test(p)}
    missing = sorted(expected - collected)
    assert not missing, (
        "test modules that define tests but produce no collected items "
        "(they are silently dropped from the regression run): " + ", ".join(missing)
    )
    # Collection must also be non-empty; an empty suite would pass the set check.
    summary = [ln for ln in proc.stdout.replace("\r", "\n").splitlines()
               if "tests collected" in ln]
    assert summary, "pytest printed no collection summary: " + proc.stdout[-1000:]
    count = int(summary[-1].split("tests collected")[0].split()[-1])
    assert count > 0, "collection produced zero items"


def test_cli_command_package_imports_cleanly():
    """The A6 defect: a broken import killed the whole command package."""
    for module_name in ("bugbounty.cli.main", "bugbounty.cli.commands",
                        "bugbounty.cli.commands.workflow",
                        "bugbounty.cli.commands.ingest"):
        proc = subprocess.run(
            [sys.executable, "-B", "-c", "import " + module_name],
            cwd=str(REPO_ROOT), capture_output=True, text=True,
        )
        assert proc.returncode == 0, (
            f"cannot import {module_name}: {proc.stderr.strip()[-1000:]}"
        )


def test_cli_parser_builds_with_every_subcommand():
    """A broken command wiring must fail here, not at operator runtime."""
    from bugbounty.cli.main import build_parser
    parser = build_parser()
    for argv in (["--help"], ["workflow", "--help"], ["workflow", "hunt", "--help"],
                 ["workflow", "replan", "--help"], ["ingest", "--help"]):
        proc = subprocess.run(
            [sys.executable, "-B", "-c",
             "from bugbounty.cli.main import build_parser;"
             "build_parser().parse_args(" + repr(argv) + ")"],
            cwd=str(REPO_ROOT), capture_output=True, text=True,
        )
        # --help exits 0 after printing usage; parse errors exit 2.
        assert proc.returncode in (0, 2), (
            f"unexpected parser failure for {argv}: {proc.stderr.strip()[-800:]}"
        )
        assert "error" not in proc.stderr.lower(), (
            f"parser error for {argv}: {proc.stderr.strip()[-800:]}"
        )


@pytest.mark.parametrize("module_name", [
    "agent.research_loop_boundary",
    "agent.trusted_semantic_sources",
    "agent.semantic_evidence_binding",
    "agent.research_campaign_planning",
    "agent.research_intelligence_core",
])
def test_campaign_chain_modules_import_in_a_fresh_process(module_name):
    """The campaign's production entry points must stay importable."""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", "import " + module_name],
        cwd=str(REPO_ROOT), capture_output=True, text=True,
    )
    assert proc.returncode == 0, (
        f"cannot import {module_name}: {proc.stderr.strip()[-1000:]}"
    )
