"""Spec section 17: the CLI surface of a refused execution.

Section 14 made a refused execution carry a missing-authority record -- which
authority is missing and what would satisfy it.  That record is useless if the
operator surface drops it, and the ``bbh campaign execute`` path used to do
exactly that: it printed an internal gate name to stderr and exited before the
structured path could emit the outcome at all.

These tests prove both paths carry the record now:

* the human-readable path names the category and the remediation,
* ``--json`` keeps the whole outcome on stdout (exit code still 1),
* the record is absent only when nothing was refused.

Every test runs under a socket guard: a refused execution issues no request.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from bugbounty.cli.main import build_parser
from models.program import Program
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator

TARGET = "https://about.gitlab.com/"

_NETWORK_CALLS: list = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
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


def _program() -> Program:
    # The scope asset is the bare hostname; a URL asset would authorize only
    # its exact URL, not the host root discovery emits.
    scope = Scope(program_id="264", in_scope=tuple(
        ScopeAsset("about.gitlab.com", AssetType.URL) for _ in (1,)),
        out_of_scope=(), allowed_types=set(), restrictions=(),
        testing_limitations=(), notes="", source="test",
        last_validated="", semantics_version=1)
    return Program(program_id="264", name="GitLab", platform=None, status=None,
                   reward=None, url="https://about.gitlab.com/",
                   last_reviewed="", notes="", scope=scope, restrictions=())


def _settings_payload(data_dir: Path) -> dict:
    return {
        "project_name": "BugBounty-Hunter",
        "version": "5.14.0",
        "data_dir": str(data_dir),
        "log_dir": str(data_dir / "logs"),
        "report_dir": str(data_dir / "reports"),
        "log_level": "INFO",
        "providers": [],
        "default_provider": "",
        "extra": {},
    }


@pytest.fixture
def cli_data(tmp_path, monkeypatch):
    """A data directory holding one persisted program, on a settings file."""
    data_dir = tmp_path / "data"
    for name in ("programs", "campaign", "campaigns", "campaign_manager"):
        (data_dir / name).mkdir(parents=True, exist_ok=True)
    program = _program()
    (data_dir / "programs" / (program.program_id + ".json")).write_text(
        json.dumps({
            "program_id": program.program_id, "name": program.name,
            "platform": None, "status": None, "reward": None,
            "url": program.url, "last_reviewed": "", "notes": "",
            "scope": program.scope.to_dict(), "restrictions": [],
        }), encoding="utf-8")
    settings_path = data_dir / "settings.json"
    settings_path.write_text(json.dumps(_settings_payload(data_dir)),
                             encoding="utf-8")
    monkeypatch.setenv("BBH_CONFIG_PATH", str(settings_path))
    return data_dir


def _execute_args(cli_args: list):
    parser = build_parser()
    args = parser.parse_args(["campaign", "execute"] + cli_args)
    assert args.func.__name__ == "cmd_campaign_execute"
    return args


def _run(cli_args: list):
    args = _execute_args(cli_args)
    rc = args.func(args)
    return rc


def _manager(data_dir: Path):
    from agent.campaign_manager import CampaignManager
    return CampaignManager(
        programs_dir=str(data_dir / "programs"),
        observed_links_dir=str(data_dir / "campaign" / "observed_links"),
        campaigns_dir=str(data_dir / "campaigns"),
        registry_dir=str(data_dir / "campaign_manager"),
        scope_validator=ScopeValidator())


def _campaign_started(data_dir: Path) -> str:
    """A started campaign with no envelope, built through the manager.

    The CLI verbs only return exit codes, so the setup goes through the same
    manager the CLI constructs; the refusal under test is the CLI's own
    projection of that manager's outcome.
    """
    manager = _manager(data_dir)
    record = manager.create_campaign(
        program_id="264",
        capability_id="controlled_duplicate_parameter_observation",
        objective="duplicate_parameter_semantics", snapshot_id="")
    manager.start_campaign(record.campaign_id)
    manager.discover_targets(record.campaign_id)
    return record.campaign_id


def _authorized_and_paused(data_dir: Path) -> str:
    """An authorized campaign that is then paused.

    With an envelope, a selected target and a persisted Phase 31
    authorization record, the identity and route gates pass, so the stopping
    gate is the state gate -- a different missing-authority category than a
    campaign that never received an envelope.
    """
    from agent.campaign_authorization_envelope import (
        envelope_issuance_authority, issue_campaign_authorization_envelope)
    from agent.live_authorization import (
        CredentialPolicy, RedirectPolicy, validate_live_authorization)
    manager = _manager(data_dir)
    record = manager.create_campaign(
        program_id="264",
        capability_id="controlled_duplicate_parameter_observation",
        objective="duplicate_parameter_semantics", snapshot_id="")
    manager.start_campaign(record.campaign_id)
    manager.discover_targets(record.campaign_id)
    scope_fp = manager.inspect_campaign(record.campaign_id)["record"][
        "scope_fingerprint"]
    envelope = issue_campaign_authorization_envelope(
        authority=envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="appr-001", issued_by="operator"),
        program_id="264", scope_fingerprint=scope_fp, snapshot_id="",
        authorized_targets=(TARGET,),
        allowed_capabilities=("controlled_duplicate_parameter_observation",),
        max_total_requests=2, per_operation_max_requests=1,
        expiration_epoch=2_000_000_000, issued_epoch=1_000_000_000,
        safety_policy=("no_scope_expansion",))
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference="appr-001")
    manager.select_target(record.campaign_id)
    # A persisted Phase 31 record makes the CLI resolve a real runner, so the
    # route gate passes and the pause is what stops the attempt.  Built through
    # the validator so its auth_id is the real derived digest.
    auth = validate_live_authorization(
        program_id='264',
        test_case_id='tc-duplicate-parameter-about-gitlab-com',
        capability='controlled_duplicate_parameter_observation',
        hostname='about.gitlab.com',
        authorization_reference='USER-TEST-AUTH-001',
        allowed_paths=('/',), ports=frozenset({443}),
        permitted_methods=frozenset({'GET'}), max_requests=1,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        human_approval_recorded=True,
        expiration_epoch=2_000_000_000, current_epoch=0)
    (data_dir / "campaign" / "live_authorization.json").write_text(
        json.dumps(auth.to_dict()), encoding="utf-8")
    manager.pause(record.campaign_id, "operator hold")
    return record.campaign_id


class TestCliRefusalSurface:
    def test_the_text_path_names_the_remediation(self, cli_data, capsys):
        campaign_id = _campaign_started(cli_data)
        with pytest.raises(SystemExit) as exc_info:
            _run([campaign_id, "--target", TARGET])
        assert exc_info.value.code == 1
        err = capsys.readouterr().err
        assert "Execution refused" in err
        # The category and the remediation of the gate that stopped it, not
        # just an internal gate name.  A campaign with no envelope has no
        # selected target, so the stopping gate is the target identity gate.
        assert "missing authority (identity)" in err
        assert "deterministically selected" in err
        assert "no request was made and no authorization was created" in err

    def test_the_json_path_keeps_the_whole_outcome(self, cli_data, capsys):
        campaign_id = _campaign_started(cli_data)
        with pytest.raises(SystemExit) as exc_info:
            _run([campaign_id, "--target", TARGET, "--json"])
        assert exc_info.value.code == 1
        captured = capsys.readouterr()
        outcome = json.loads(captured.out)
        assert outcome["executed"] is False
        assert outcome["requests_made"] == 0
        record = outcome["missing_authority"]
        assert record is not None
        assert record["requests_made"] == 0
        assert record["authorization_created"] is False
        assert record["category"] == "identity"
        assert record["remediation"]
        # The structured refusal stays on stdout; stderr is for humans.
        assert "Error:" not in captured.out

    def test_a_refusal_uses_the_record_of_the_gate_that_stopped(
            self, cli_data, capsys):
        """A paused authorized campaign stops at the state gate."""
        campaign_id = _authorized_and_paused(cli_data)
        with pytest.raises(SystemExit) as exc_info:
            _run([campaign_id, "--json"])
        assert exc_info.value.code == 1
        outcome = json.loads(capsys.readouterr().out)
        assert outcome["stop_reason"].endswith("campaign_not_blocked")
        record = outcome["missing_authority"]
        assert record["gate_name"] == "campaign_not_blocked"
        assert record["category"] == "state"
        assert "paused" in record["remediation"]

    def test_no_request_is_issued_on_a_refusal(self, cli_data):
        campaign_id = _campaign_started(cli_data)
        with pytest.raises(SystemExit):
            _run([campaign_id, "--target", TARGET])
        assert _NETWORK_CALLS == []

    def test_the_message_degrades_honestly_without_a_record(self, capsys):
        """An outcome the manager did not label still names the gate."""
        from bugbounty.cli.commands.campaign import _refusal_message
        message = _refusal_message({
            "executed": False, "stop_reason": "gate_7_failed: capability_verified",
            "detail": "capability mismatch", "missing_authority": None,
        })
        assert "capability_verified" in message
        assert "no request was made" in message
        assert "missing authority (" not in message
