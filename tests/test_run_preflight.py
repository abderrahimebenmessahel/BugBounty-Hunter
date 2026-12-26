"""Pre-start preflight: what blocks a run from starting, said upfront.

The GUI's Start route used to record a durable request and report success even
when nothing could come of it.  These tests prove the preflight report names
each blocker precisely, refuses only what a start cannot overcome, and never
grants authority.

Every test is offline: no target, no provider call, no network.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent.run_preflight import (
    BlockerCode, PreflightBlocker, PreflightReport, RunPreflight,
    preflight_run_start,
)
from bugbounty.gui import runtime
from bugbounty.gui import api as gui_api


# ------------------------------------------------------------------ fixtures


@pytest.fixture
def api(tmp_path):
    return gui_api.GuiApi(runtime.build_backends(data_dir=str(tmp_path)))


def _empty_data(tmp_path):
    """A data directory with no programs folder at all."""
    data = tmp_path / "data"
    data.mkdir()
    return data


def _programs_only(tmp_path):
    """An empty but writable programs folder."""
    data = tmp_path / "data"
    (data / "programs").mkdir(parents=True)
    return data


# ------------------------------------------------------------ the report shape


def test_an_empty_data_directory_reports_storage_and_no_programs(tmp_path):
    report = preflight_run_start(_empty_data(tmp_path))
    codes = {blocker.code for blocker in report.blockers}
    assert BlockerCode.STORAGE_NOT_WRITABLE in codes
    assert BlockerCode.NO_PROGRAMS_INDEXED in codes
    assert report.may_start is False


def test_an_empty_but_writable_programs_folder_is_not_a_storage_blocker(tmp_path):
    report = preflight_run_start(_programs_only(tmp_path))
    codes = {blocker.code for blocker in report.blockers}
    assert BlockerCode.STORAGE_NOT_WRITABLE not in codes
    assert BlockerCode.NO_PROGRAMS_INDEXED in codes


def test_a_blocker_names_the_exact_reason_and_a_remediation(tmp_path):
    report = preflight_run_start(_empty_data(tmp_path))
    for blocker in report.blockers:
        assert blocker.summary, blocker
        assert blocker.remediation, blocker
        assert blocker.code.value


def test_every_blocker_code_is_a_known_enum_member(tmp_path):
    report = preflight_run_start(_empty_data(tmp_path))
    for blocker in report.blockers:
        assert isinstance(blocker.code, BlockerCode)


def test_the_report_round_trips(tmp_path):
    report = preflight_run_start(_empty_data(tmp_path))
    restored = PreflightReport.from_dict(json.loads(json.dumps(report.to_dict())))
    assert restored.to_dict() == report.to_dict()


def test_the_report_says_it_grants_no_authority(tmp_path):
    payload = preflight_run_start(_empty_data(tmp_path)).to_dict()
    assert payload["authorization_implied"] is False
    assert payload["boundary"] == "STOP"


def test_may_start_is_true_only_with_no_blockers(tmp_path):
    from types import SimpleNamespace

    data = _programs_only(tmp_path)
    with_blockers = RunPreflight(data, supervisor_status={}).check()
    assert with_blockers.may_start is False
    # A clean report can only be built by having no blockers; the policy below
    # makes that reachable for a directory whose checks all pass.
    clean = PreflightReport(data_dir=str(data))
    assert clean.may_start is True


# ------------------------------------------------- refusing vs advisory


def test_no_programs_blocks_a_start(tmp_path):
    report = preflight_run_start(_programs_only(tmp_path))
    assert BlockerCode.NO_PROGRAMS_INDEXED in {b.code for b in report.blockers}


def test_an_offline_supervisor_is_advisory_not_a_refusal(tmp_path):
    """The durable start request is the mechanism by which a run starts.

    The data dir also reports ``no_programs_indexed``, which *is* refusing;
    what is under test is that the supervisor being offline is not, so the
    operator's intent is not lost just because the daemon is down.
    """
    report = RunPreflight(_programs_only(tmp_path),
                          supervisor_status={"ui_status": "offline"}).check()
    codes = {blocker.code for blocker in report.blockers}
    assert BlockerCode.SUPERVISOR_OFFLINE in codes
    assert BlockerCode.SUPERVISOR_OFFLINE.value not in gui_api._REFUSING_PREFLIGHT_CODES


def test_no_approval_reference_is_advisory_not_a_refusal(tmp_path):
    """The approval stage requires one; the start does not pre-empt it."""
    report = RunPreflight(_programs_only(tmp_path),
                          supervisor_status={"ui_status": "online"}).check()
    codes = {blocker.code for blocker in report.blockers}
    assert BlockerCode.APPROVAL_REQUIRED_BEFORE_START in codes
    assert BlockerCode.APPROVAL_REQUIRED_BEFORE_START.value         not in gui_api._REFUSING_PREFLIGHT_CODES


def test_a_refusing_set_excludes_the_per_step_gate_codes():
    """Authorization, scope and budget are Phase 31 gates, not preflight."""
    forbidden = {"authorization_missing", "authorization_expired", "scope_violation",
                 "budget_exhausted", "envelope_missing", "approval_missing"}
    assert not (gui_api._REFUSING_PREFLIGHT_CODES & forbidden)


def test_the_refusing_set_is_exactly_the_start_impossibles():
    assert gui_api._REFUSING_PREFLIGHT_CODES == {
        "storage_not_writable", "no_programs_indexed",
        "no_eligible_candidate", "program_record_unreadable"}


# --------------------------------------------------- provider configuration


def test_no_declared_provider_is_reported(tmp_path):
    report = RunPreflight(_programs_only(tmp_path),
                          supervisor_status={"ui_status": "online"},
                          settings=None).check()
    codes = {blocker.code for blocker in report.blockers}
    assert BlockerCode.NO_PROVIDER_DECLARED in codes


def test_a_missing_provider_key_is_reported_without_its_value(tmp_path):
    from types import SimpleNamespace

    settings = SimpleNamespace(providers=(
        SimpleNamespace(name="one", api_key_env="BBH_TEST_KEY_ONE"),
    ))
    import os

    os.environ.pop("BBH_TEST_KEY_ONE", None)
    report = RunPreflight(_programs_only(tmp_path),
                          supervisor_status={"ui_status": "online"},
                          settings=settings).check()
    codes = {blocker.code for blocker in report.blockers}
    assert BlockerCode.PROVIDER_KEY_MISSING in codes
    # The report names the environment variable, never a secret value.
    assert "BBH_TEST_KEY_ONE" in str(report.to_dict())
    assert "sk-" not in str(report.to_dict())


def test_a_present_provider_key_is_not_reported(tmp_path):
    import os
    from types import SimpleNamespace

    name = "BBH_TEST_KEY_PRESENT"
    os.environ[name] = "present"
    try:
        settings = SimpleNamespace(providers=(
            SimpleNamespace(name="one", api_key_env=name),))
        report = RunPreflight(_programs_only(tmp_path),
                              supervisor_status={"ui_status": "online"},
                              settings=settings).check()
        codes = {blocker.code for blocker in report.blockers}
        assert BlockerCode.PROVIDER_KEY_MISSING not in codes
    finally:
        os.environ.pop(name, None)


def test_a_run_needing_no_provider_key_is_not_blocked(tmp_path):
    import os
    from types import SimpleNamespace

    os.environ.pop("BBH_TEST_KEY_ABSENT", None)
    settings = SimpleNamespace(providers=(
        SimpleNamespace(name="one", api_key_env="BBH_TEST_KEY_ABSENT"),))
    report = RunPreflight(_programs_only(tmp_path),
                          supervisor_status={"ui_status": "online"},
                          settings=settings).check(require_provider_key=False)
    codes = {blocker.code for blocker in report.blockers}
    assert BlockerCode.PROVIDER_KEY_MISSING not in codes


def test_the_provider_report_never_prints_the_secret(tmp_path):
    import os
    from types import SimpleNamespace

    os.environ["BBH_TEST_KEY_VALUE"] = "super-secret-value-not-for-logs"
    try:
        settings = SimpleNamespace(providers=(
            SimpleNamespace(name="one", api_key_env="BBH_TEST_KEY_VALUE"),))
        report = RunPreflight(_programs_only(tmp_path),
                              supervisor_status={"ui_status": "online"},
                              settings=settings).check()
        assert "super-secret-value-not-for-logs" not in str(report.to_dict())
    finally:
        os.environ.pop("BBH_TEST_KEY_VALUE", None)


# ------------------------------------------------------- the GUI route


def test_the_start_route_reports_a_preflight(api, tmp_path):
    """The route surfaces what the operator must know before it runs."""
    result = api.run_start({}, {"requested_by": "test"})
    assert "preflight" in result
    assert result["preflight_blocking"] in (True, False)
    payload = result["preflight"]
    assert payload["may_start"] is False
    # Every reported blocker names a remediation.
    for blocker in payload["blockers"]:
        assert blocker["remediation"]


def test_the_start_route_separates_blockers_from_advisories(api, tmp_path):
    result = api.run_start({}, {"requested_by": "test"})
    codes = {item["code"] for item in result["preflight_advisories"]}
    assert "supervisor_offline" in codes      # offline supervisor is advisory
    # Refusing codes never appear among the advisories.
    assert not codes & gui_api._REFUSING_PREFLIGHT_CODES


def test_the_start_route_grants_no_authority(api, tmp_path):
    result = api.run_start({}, {"requested_by": "test"})
    assert result["authority_created_by_this_view"] == 0
    assert result["preflight"]["authorization_implied"] is False


def test_the_start_route_never_prints_a_secret(api, tmp_path):
    import os

    os.environ["BBH_TEST_ROUTE_KEY"] = "secret-value-xyz"
    try:
        result = api.run_start({}, {"requested_by": "test"})
        assert "secret-value-xyz" not in str(result)
    finally:
        os.environ.pop("BBH_TEST_ROUTE_KEY", None)


def test_a_failed_preflight_check_never_blocks_the_start(api, monkeypatch, tmp_path):
    """A bug inside the check must not stop the operator's durable request.

    ``_run_preflight`` catches its own failure and reports it as a blocker;
    this proves the catch works by making the module it delegates to raise.
    """
    def broken(*args, **kwargs):
        raise RuntimeError("the preflight check itself is broken")

    import agent.run_preflight as module
    monkeypatch.setattr(module.RunPreflight, "check", broken)
    result = api.run_start({}, {"requested_by": "test"})
    assert result["requested"] is True
    codes = {item["code"] for item in result["preflight"]["blockers"]}
    assert "configuration_invalid" in codes


def test_the_route_reports_a_preflight_it_could_not_complete(api, monkeypatch, tmp_path):
    from agent.run_preflight import PreflightReport

    def broken(*args, **kwargs):
        raise RuntimeError("check exploded")

    monkeypatch.setattr(gui_api.GuiApi, "_settings", broken)
    result = api.run_start({}, {"requested_by": "test"})
    codes = {item["code"] for item in result["preflight"]["blockers"]}
    assert "configuration_invalid" in codes
    assert result["requested"] is True      # the durable request still stands


# ------------------------------------------------------------- no authority


def test_preflight_is_not_a_gate(api, tmp_path):
    """A clean report must not be readable as permission to execute."""
    from agent.run_preflight import PreflightReport

    clean = PreflightReport(data_dir=str(tmp_path))
    assert clean.may_start is True
    assert clean.to_dict()["authorization_implied"] is False
    assert clean.to_dict()["boundary"] == "STOP"


def test_preflight_makes_no_network_calls(monkeypatch):
    import socket

    def blocked(*args, **kwargs):
        raise AssertionError("NETWORK ATTEMPTED IN OFFLINE TEST")

    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    report = preflight_run_start(_programs_only_from_repo())
    assert report.to_dict()["schema_version"] == "bbh-run-preflight-v1"


def _programs_only_from_repo():
    return Path(__file__).resolve().parent.parent / "data"
