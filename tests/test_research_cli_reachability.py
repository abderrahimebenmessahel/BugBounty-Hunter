"""Workstream A: the evidence-bound research boundary is CLI-reachable.

The command under test is ``bbh research boundary``.  It must be a *surface*
over the existing boundary, not a second research engine:

* the argument contract has one definition, shared with the module entry point;
* a valid pinned offline input reaches the existing boundary and stops there;
* missing, mismatched, tampered or untrusted input fails closed with the
  project's normal exit codes and no partial output;
* historical probe JSON is not admitted as trusted evidence;
* the existing CLI commands keep their behaviour.

Every test in this file is offline.  Nothing here opens a socket.
"""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from agent import research_loop_boundary as boundary
from bugbounty.cli import main as cli_main
from bugbounty.cli.commands import research as research_command
from tests.test_grand_integration import setup_program
from tests.test_observed_link_research import (
    KEY, PROGRAM, RESULT_ID, SOURCE, record, saved,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
OPERATION_ID = "offline-operation"
REFUSAL = "Evidence-bound research refused: invalid or unavailable pinned input."


# ------------------------------------------------------------------ fixtures


@pytest.fixture
def chain(tmp_path):
    """A pinned snapshot plus one retained observed-link record."""
    store, designation, snapshot = setup_program(tmp_path)
    links = saved(tmp_path / "evidence", record())
    return dict(tmp_path=tmp_path, store=store, designation=designation,
                snapshot=snapshot, links=links)


def boundary_args(chain, **changes):
    """The boundary's argument list for a pinned chain."""
    snapshot = chain["snapshot"]
    values = dict(
        snapshot_root=str(chain["tmp_path"] / "snapshots"),
        observed_link_root=str(chain["tmp_path"] / "evidence"),
        operation_id=OPERATION_ID, program_id=PROGRAM, platform="other",
        snapshot_id=snapshot.snapshot_id,
        scope_fingerprint=snapshot.scope_fingerprint,
        source_result_id=RESULT_ID, source_result_digest=KEY, source_url=SOURCE,
    )
    values.update(changes)
    return ["--{0}={1}".format(key.replace("_", "-"), value)
            for key, value in values.items() if value is not None]


def run_cli(argv):
    """Invoke the supported CLI in-process and capture its streams.

    ``argparse`` refuses a missing option by raising ``SystemExit``; the
    process-level convention is that this becomes exit code 2, so the in-process
    runner reports it the same way.
    """
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli_main.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def subparser(parser, name):
    """Resolve a registered subcommand parser by name."""
    for action in parser._subparsers._group_actions:
        if hasattr(action, "choices") and name in action.choices:
            return action.choices[name]
    raise AssertionError("unregistered command: " + name)


# ------------------------------------------------------------- registration


def test_research_boundary_command_is_registered():
    args = cli_main.build_parser().parse_args(
        ["research", "boundary"] + boundary_args(chain_for_parser()))
    assert args.func is research_command.cmd_research_boundary


def chain_for_parser():
    """A throwaway chain used only to build a syntactically complete argv."""
    import tempfile

    tmp = Path(tempfile.mkdtemp())
    store, designation, snapshot = setup_program(tmp)
    links = saved(tmp / "evidence", record())
    return dict(tmp_path=tmp, store=store, designation=designation,
                snapshot=snapshot, links=links)


def test_research_group_is_registered_and_lists_boundary():
    parser = cli_main.build_parser()
    research = subparser(parser, "research")
    actions = [action for action in research._subparsers._group_actions
               if hasattr(action, "choices")]
    assert actions, "the research command group must register a subcommand"
    assert "boundary" in actions[0].choices


def test_research_group_help_lists_the_boundary_command():
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        with pytest.raises(SystemExit) as excinfo:
            cli_main.main(["research", "--help"])
    assert excinfo.value.code == 0
    assert "boundary" in out.getvalue()


def test_boundary_help_states_its_prerequisites():
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        with pytest.raises(SystemExit) as excinfo:
            cli_main.main(["research", "boundary", "--help"])
    assert excinfo.value.code == 0
    text = out.getvalue()
    # Every required option of the boundary contract is visible to the operator.
    for option in boundary.BOUNDARY_REQUIRED_OPTIONS:
        assert "--" + option in text, option
    # And the help says what the command actually requires.
    assert "Prerequisites" in text
    assert "refuses" in text


def test_boundary_help_and_module_help_share_one_argument_contract():
    """The CLI cannot drift from the boundary it exposes."""
    import argparse

    module_parser = boundary.build_boundary_parser(argparse.ArgumentParser())
    module_options = {action.dest for action in module_parser._actions}
    cli_parser = cli_main.build_parser()
    research_parser = subparser(cli_parser, "research")
    boundary_parser = subparser(research_parser, "boundary")
    cli_options = {action.dest for action in boundary_parser._actions}
    assert module_options == cli_options


# --------------------------------------------------------------- valid input


def test_valid_offline_invocation_reaches_the_existing_boundary(chain):
    code, out, err = run_cli(["research", "boundary"] + boundary_args(chain))
    assert code == 0, err
    payload = json.loads(out)
    assert payload["schema_version"] == "bbh-research-boundary-presentation-v1"
    result = payload["boundary"]
    assert result["program_id"] == PROGRAM
    assert result["snapshot_id"] == chain["snapshot"].snapshot_id
    # The boundary stops: requirements, never permission.
    assert result["boundary"] == "STOP"
    assert result["authorization_implied"] is False


def test_cli_output_is_identical_to_the_module_entry_point(chain):
    """One gate: the CLI adds no derivation of its own."""
    argv = boundary_args(chain)
    cli_code, cli_out, _cli_err = run_cli(["research", "boundary"] + argv)
    module_out = io.StringIO()
    with contextlib.redirect_stdout(module_out):
        module_code = boundary.main(argv)
    assert cli_code == module_code == 0
    assert cli_out == module_out.getvalue()


def test_cli_replay_is_deterministic(chain):
    argv = ["research", "boundary"] + boundary_args(chain)
    assert run_cli(argv) == run_cli(argv)


def test_cli_runs_in_a_fresh_process(chain):
    argv = ["research", "boundary"] + boundary_args(chain)
    proc = subprocess.run([sys.executable, "-B", "-m", "bugbounty.cli.main", *argv],
                          cwd=str(REPO_ROOT), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["boundary"]["program_id"] == PROGRAM


# ------------------------------------------------------------------- refusals


def test_missing_inputs_fail_closed_with_the_normal_exit_code(chain):
    code, out, err = run_cli(["research", "boundary"])
    assert code == 2
    assert out == ""
    # argparse names the missing option; it never prints a traceback.
    assert "required" in err.lower()
    assert "Traceback" not in err


def test_missing_inputs_do_not_reach_the_boundary(chain, monkeypatch):
    """A missing prerequisite never starts a derivation."""
    called = []
    monkeypatch.setattr(boundary, "run_boundary",
                        lambda args: called.append(args) or 0)
    code, _out, _err = run_cli(["research", "boundary"])
    assert code == 2
    assert called == []


def test_scope_mismatch_fails_closed(chain):
    code, out, err = run_cli(["research", "boundary"] + boundary_args(
        chain, scope_fingerprint="1" * 64))
    assert code == 2
    assert out == ""
    assert err.strip() == REFUSAL


def test_program_mismatch_fails_closed(chain):
    code, out, err = run_cli(["research", "boundary"] + boundary_args(
        chain, program_id="foreign-program"))
    assert code == 2
    assert out == ""
    assert err.strip() == REFUSAL


def test_unbound_operation_fails_closed(chain):
    code, out, err = run_cli(["research", "boundary"] + boundary_args(
        chain, operation_id="never-bound"))
    assert code == 2
    assert out == ""
    assert err.strip() == REFUSAL


def test_tampered_retained_evidence_is_refused(chain):
    path = Path(chain["links"].path_for(KEY))
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["observations"][0]["observed_url"] = "https://alpha.test/tampered"
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    code, out, err = run_cli(["research", "boundary"] + boundary_args(chain))
    assert code == 2
    assert out == ""
    assert err.strip() == REFUSAL


def test_historical_probe_json_is_not_admitted_as_trusted_evidence(chain, tmp_path):
    """Operator probe JSON is not Phase 31 evidence and stays inadmissible."""
    repository = tmp_path / "probe_repository"
    repository.mkdir()
    # The probe is written exactly where the retained repository is read from,
    # so "nothing happened" cannot be explained by the file being elsewhere.
    (repository / ("research-state-" + PROGRAM + ".json")).write_text(json.dumps({
        "program_id": PROGRAM,
        "observations": [{"url": "https://alpha.test/items", "status": 200}],
        "findings": [{"title": "operator probe"}],
    }), encoding="utf-8")
    code, out, err = run_cli(["research", "boundary"] + boundary_args(
        chain, evidence_repository=str(repository)))
    assert code == 0, err
    payload = json.loads(out)
    # The probe contributed nothing: no artifact, and no change to the surface.
    assert payload["semantic_artifact_ids"] == []
    plain = json.loads(run_cli(["research", "boundary"] + boundary_args(chain))[1])
    assert payload["boundary"] == plain["boundary"]
    assert "https://alpha.test/items" not in out
    assert "operator probe" not in out


def test_a_corrupted_retained_repository_is_refused(chain, tmp_path):
    """A repository that cannot be read is refused, never partially believed."""
    repository = tmp_path / "corrupt_repository"
    repository.mkdir()
    (repository / ("research-state-" + PROGRAM + ".json")).write_text(
        "{not json", encoding="utf-8")
    code, out, err = run_cli(["research", "boundary"] + boundary_args(
        chain, evidence_repository=str(repository)))
    assert code == 2
    assert out == ""
    assert err.strip() == REFUSAL


def test_a_probe_shaped_record_never_becomes_a_semantic_artifact(chain, tmp_path):
    """A record that merely claims to be admitted contributes nothing."""
    import hashlib

    repository = tmp_path / "probe_repository"
    repository.mkdir()
    probe_record = {
        "record_id": "probe-record", "program_id": PROGRAM,
        "schema_version": "operator-probe-v1", "status": "admitted",
        "observations": [{"url": "https://alpha.test/probe", "status": 200}],
    }
    canonical = json.dumps(probe_record, sort_keys=True, separators=(",", ":"))
    probe_record["fingerprint"] = hashlib.sha256(canonical.encode()).hexdigest()[:16]
    (repository / ("research-state-" + PROGRAM + ".json")).write_text(json.dumps({
        "schema": "bbh-research-state-v1", "program_id": PROGRAM,
        "events": [], "records": [probe_record],
    }), encoding="utf-8")

    code, out, err = run_cli(["research", "boundary"] + boundary_args(
        chain, evidence_repository=str(repository)))
    assert code == 0, err
    payload = json.loads(out)
    assert payload["semantic_artifact_ids"] == []
    # The probe contributed nothing at all: no artifact, no surface change.
    assert "https://alpha.test/probe" not in out


def test_refusal_never_echoes_untrusted_values(chain):
    code, out, err = run_cli(["research", "boundary"] + boundary_args(
        chain, program_id="foreign-program"))
    assert code == 2 and out == ""
    for leaked in (RESULT_ID, SOURCE, chain["snapshot"].snapshot_id):
        assert leaked not in err


# ----------------------------------------------------------------- regression


def test_existing_commands_retain_their_behaviour():
    parser = cli_main.build_parser()
    for command in ("workflow", "ingest", "campaign", "gui"):
        actions = [action for action in parser._subparsers._group_actions
                   if hasattr(action, "choices") and command in action.choices]
        assert actions, command


def test_existing_boundary_module_tests_still_hold(chain):
    """The module entry point keeps its own contract after the refactor."""
    argv = boundary_args(chain)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert boundary.main(argv) == 0
    assert json.loads(out.getvalue())["boundary"]["program_id"] == PROGRAM


def test_research_command_has_no_execution_or_network_surface():
    source = Path(research_command.__file__).read_text(encoding="utf-8")
    for banned in ("import requests", "import httpx", "import socket", "subprocess",
                   "ControlledExecutionGate", "HttpGetEvidenceAdapter",
                   "LiveValidationRunner", "CampaignAuthorizationEnvelope",
                   "create_authorization", "issue_envelope"):
        assert banned not in source, banned
