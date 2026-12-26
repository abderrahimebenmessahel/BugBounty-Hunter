"""Regression tests: bridge trust boundary, CSRF, and state semantics.

Three real defects are pinned here:

1. **CSRF on the loopback console.** The server accepted any state-changing
   POST with no same-origin check, and a JSON body sent with a non-preflighted
   content type was honoured — so a web page in the operator's browser could
   start a Hermes session, relay arbitrary input, stop it, or drive the action
   route. Verified before the fix: ``200 OK`` for a ``text/plain`` POST carrying
   a JSON body and ``Sec-Fetch-Site: cross-site``.
2. **The bridge ACL did not match the documented model.** In the real
   deployment the bridge directory granted Modify to principals other than the
   operator, so a foreign process could write ``start_request.json`` or
   ``input_queue.jsonl`` and inject commands into the operator's session. The
   daemon now fails closed (exit 3) instead of trusting the directory.
3. **State semantics.** ``completed`` must not be readable as "a vulnerability
   was confirmed", and a blocked campaign must never surface as a finding.
"""

from __future__ import annotations

import json
import shutil
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

import pytest

from bugbounty.gui.runtime import build_backends
from bugbounty.gui.server import GuiServer
from bugbounty.hermes_bridge import perms as bridge_perms
from bugbounty.hermes_bridge import state as bridge_state


# --------------------------------------------------------------------------
# 1. CSRF on the loopback console
# --------------------------------------------------------------------------


@pytest.fixture
def http(tmp_path: Path):
    data_dir = tmp_path / "gui-data"
    for name in ("programs", "campaigns", "campaign_manager"):
        (data_dir / name).mkdir(parents=True)
    server = GuiServer(build_backends(data_dir=str(data_dir)), port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.base_url
    finally:
        server.shutdown()
        server._http.server_close()


def _post(base: str, path: str, body: Mapping[str, Any],
          headers: Mapping[str, str]):
    request = urllib.request.Request(
        base + path, data=json.dumps(body).encode("utf-8"), method="POST",
        headers=dict(headers))
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw": raw}


def test_cross_site_post_is_refused(http):
    """A page in the operator's browser cannot drive the console."""
    for headers in (
            {"Content-Type": "text/plain", "Sec-Fetch-Site": "cross-site",
             "Origin": "https://evil.example"},
            {"Content-Type": "text/plain", "Origin": "http://127.0.0.1:9999"},
            {"Content-Type": "application/json", "Origin": "null"},
    ):
        status, body = _post(http, "/api/hermes/start",
                             {"prompt": "csrf", "cwd": "."}, headers)
        assert status == 403, (headers, status, body)
        assert body["reason_code"] == "CROSS_SITE_REQUEST"
        assert body["status"] == "REFUSED"


def test_a_refused_post_is_always_delivered_as_a_refusal(http):
    """The refusal must reach the client, not as a connection abort.

    A refusal that leaves the request body unread in the socket closes the
    connection with unread data pending, which the TCP stack turns into a
    reset; the client could then see a connection abort instead of the 403 it
    was sent, which made the assertion above intermittently fail under load.
    The server now drains the body before refusing, so the refusal is
    reliable. The security assertion itself is unchanged: the request is
    still refused, with the same reason code, every time.
    """
    headers = {"Content-Type": "text/plain", "Sec-Fetch-Site": "cross-site",
               "Origin": "https://evil.example"}
    for _ in range(60):
        status, body = _post(http, "/api/hermes/start",
                             {"prompt": "csrf", "cwd": "."}, headers)
        assert status == 403, (status, body)
        assert body["reason_code"] == "CROSS_SITE_REQUEST"
        assert body["status"] == "REFUSED"


def test_same_origin_and_non_browser_posts_are_still_accepted(http):
    """The CLI, curl and the real SPA must keep working."""
    status, body = _post(http, "/api/hermes/start",
                         {"prompt": "legit", "cwd": "."},
                         {"Content-Type": "application/json"})
    assert status == 200, (status, body)
    assert body["start_nonce"].startswith("start-")

    status, body = _post(http, "/api/hermes/start",
                         {"prompt": "legit", "cwd": "."},
                         {"Content-Type": "application/json",
                          "Origin": http, "Sec-Fetch-Site": "same-origin"})
    assert status == 200, (status, body)


def test_read_only_gets_are_not_blocked(http):
    """The check must not break static assets or GET routes."""
    with urllib.request.urlopen(http + "/api/orchestration/state",
                                timeout=10) as response:
        assert response.status == 200
    with urllib.request.urlopen(http + "/js/main.js", timeout=10) as response:
        assert response.status == 200


def test_cross_site_post_cannot_reach_the_target_facing_action_route(http):
    """The action route is state-changing too, so it is covered as well."""
    status, body = _post(http, "/api/actions",
                         {"action": "close"}, {
                             "Content-Type": "text/plain",
                             "Sec-Fetch-Site": "cross-site",
                         })
    assert status == 403
    assert body["reason_code"] == "CROSS_SITE_REQUEST"


# --------------------------------------------------------------------------
# 2. the bridge ACL inspector
# --------------------------------------------------------------------------


def test_bridge_directory_is_operator_scoped():
    """The bridge directory must be scoped to the operator.

    This pins the security property rather than a transient defect: the audit
    found inherited Modify ACEs for three foreign principals, they were
    removed, and this asserts they stay removed. If someone re-breaks the ACL,
    this fails.
    """
    bridge = Path("data/hermes_bridge")
    existed = bridge.is_dir()
    bridge.mkdir(parents=True, exist_ok=True)
    report = bridge_perms.inspect_bridge_dir(bridge)

    if sys.platform != "win32" or not report.available:
        pytest.skip("ACL inspection is Windows-only and needs icacls")
    if not existed or not any(bridge.iterdir()):
        pytest.skip(
            "fresh checkout: data/hermes_bridge is empty and was created with "
            "inherited ACLs; the operator must scope the live bridge directory "
            "(icacls /inheritance:r plus remove every foreign principal)")

    assert report.owner_sid, "the operator SID must be resolvable"
    assert report.operator_scoped, (
        "the bridge directory is writable by a foreign principal: %s"
        % report.to_dict())
    assert report.foreign_writers == (), report.to_dict()
    assert report.remediation == ""


def test_inspector_detects_a_foreign_writer_when_one_exists():
    """The finding path itself must still fire — unit-level, not a live ACL."""
    from bugbounty.hermes_bridge.perms import PermsReport

    assert PermsReport(
        path="x", available=True, owner_sid="S-1-5-21-1-2-3-4-1001",
        foreign_writers=(bridge_perms.Principal(
            sid="S-1-5-21-1-2-3-4-999", inherited=True, write=True),),
        operator_scoped=False, reasons=("a foreign principal can write",),
    ).operator_scoped is False

    report = bridge_perms.inspect_bridge_dir(Path("data/hermes_bridge"))
    if not report.available:
        pytest.skip("ACL inspection unavailable")
    for principal in report.principals:
        if principal.is_well_known or principal.sid == report.owner_sid:
            continue
        assert principal.sid in {p.sid for p in report.foreign_writers}, (
            "a non-operator writer must be reported as a foreign writer: %s"
            % principal.sid)


def test_well_known_principals_are_not_foreign_writers():
    """SYSTEM and Administrators may write; they are not other principals."""
    bridge = Path("data/hermes_bridge")
    bridge.mkdir(parents=True, exist_ok=True)
    report = bridge_perms.inspect_bridge_dir(bridge)
    if not report.available:
        pytest.skip("ACL inspection unavailable")

    foreign = {p.sid for p in report.foreign_writers}
    assert "SY" not in foreign and "BA" not in foreign
    assert "S-1-5-18" not in foreign and "S-1-5-32-544" not in foreign


def test_inspection_does_not_mutate_the_acl(tmp_path: Path):
    """A read-only check must leave the security descriptor untouched."""
    bridge = tmp_path / "bridge"
    bridge.mkdir(parents=True)

    def snapshot() -> str:
        save = tmp_path / "d.acl"
        import subprocess
        subprocess.run(["icacls", str(bridge), "/save", str(save)],
                       capture_output=True)
        return save.read_bytes().decode("utf-16", errors="replace") if save.is_file() else ""

    before = snapshot()
    bridge_perms.inspect_bridge_dir(bridge)
    assert snapshot() == before


def test_repair_is_dry_run_by_default(tmp_path: Path):
    """The repair must never run unless it is asked for."""
    bridge = tmp_path / "bridge"
    bridge.mkdir(parents=True)

    def snapshot() -> str:
        save = tmp_path / "d.acl"
        import subprocess
        subprocess.run(["icacls", str(bridge), "/save", str(save)],
                       capture_output=True)
        return save.read_bytes().decode("utf-16", errors="replace") if save.is_file() else ""

    before = snapshot()
    report = bridge_perms.restrict_bridge_dir(bridge)
    assert "DRY RUN" in report.remediation
    assert snapshot() == before


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ACLs only")
def test_repair_removes_a_foreign_writer(tmp_path: Path):
    """End to end: simulate the defect, repair it, verify the boundary holds.

    ``RemoveAccessRule`` cannot touch an inherited ACE, so the repair must
    disable inheritance first; this pins both halves of that behaviour.
    """
    import subprocess

    bridge = tmp_path / "bridge"
    bridge.mkdir(parents=True)
    (bridge / "session_state.json").write_text("{}", encoding="utf-8")

    # A foreign well-known group, granted explicitly via its SID.
    rc = subprocess.run(["icacls", str(bridge), "/grant",
                         "*S-1-1-0:(OI)(CI)M"], capture_output=True).returncode
    assert rc == 0, "could not plant the test ACE"

    before = bridge_perms.inspect_bridge_dir(bridge)
    assert not before.operator_scoped, before.to_dict()
    # icacls renders the Everyone SID with its well-known alias.
    assert any(p.sid in ("S-1-1-0", "WD") for p in before.foreign_writers), \
        before.to_dict()

    # dry run must not mutate
    save = tmp_path / "d.acl"
    subprocess.run(["icacls", str(bridge), "/save", str(save)], capture_output=True)
    snapshot = save.read_bytes()
    dry = bridge_perms.restrict_bridge_dir(bridge)
    assert "DRY RUN" in dry.remediation
    subprocess.run(["icacls", str(bridge), "/save", str(save)], capture_output=True)
    assert save.read_bytes() == snapshot

    applied = bridge_perms.restrict_bridge_dir(bridge, dry_run=False)
    assert applied.error == "", applied.to_dict()
    assert applied.operator_scoped, applied.to_dict()
    assert applied.foreign_writers == (), applied.to_dict()

    # the operator still has access
    probe = bridge / ".probe.tmp"
    probe.write_text("ok", encoding="utf-8")
    assert probe.read_text(encoding="utf-8") == "ok"
    probe.unlink()


# --------------------------------------------------------------------------
# 3. the daemon fails closed
# --------------------------------------------------------------------------


def test_daemon_refuses_to_start_on_an_unscoped_bridge(
        tmp_path: Path, monkeypatch):
    """A weak ACL is a refusal with a remediation, never a silent session."""
    from bugbounty.hermes_bridge import daemon as bridge_daemon

    source = tmp_path / "src"
    source.mkdir()
    (source / "cli.py").write_text("# stub", encoding="utf-8")
    data_dir = tmp_path / "data"
    data_dir.mkdir()

    real = bridge_perms.inspect_bridge_dir

    def scoped_to_foreign(bridge):
        report = real(bridge)
        return bridge_perms.PermsReport(
            path=report.path, available=True, owner_sid=report.owner_sid,
            principals=report.principals,
            foreign_writers=(bridge_perms.Principal(
                sid="S-1-5-21-1-2-3-4-999", inherited=True, write=True),),
            operator_scoped=False, reasons=("a foreign principal can write",))

    monkeypatch.setattr(bridge_perms, "inspect_bridge_dir", scoped_to_foreign)

    code = bridge_daemon.main([
        "--data-dir", str(data_dir),
        "--hermes-python", sys.executable,
        "--hermes-source", str(source),
    ])
    assert code == 3

    state = bridge_state.read_state(
        bridge_state.bridge_dir(str(data_dir)))
    assert state["daemon"]["status"] == bridge_state.SESSION_ERROR
    assert "not scoped" in state["daemon"]["error"]
    assert any("ACL" in n["note"] for n in state["daemon"]["notes"])


def test_daemon_start_is_allowed_when_the_bridge_is_scoped(
        tmp_path: Path, monkeypatch):
    """The refusal must not be the default: a scoped directory runs."""
    from bugbounty.hermes_bridge import daemon as bridge_daemon

    source = tmp_path / "src"
    source.mkdir()
    (source / "cli.py").write_text("# stub", encoding="utf-8")
    data_dir = tmp_path / "data"
    data_dir.mkdir()

    monkeypatch.setattr(bridge_perms, "inspect_bridge_dir",
                        lambda bridge: bridge_perms.PermsReport(
                            path=str(bridge), available=True,
                            owner_sid="S-1-5-21-1-2-3-4-1",
                            operator_scoped=True))
    # The daemon's run loop is not exercised here: main() must get past the
    # trust-boundary gate, which it proves by reaching the loop.
    monkeypatch.setattr(bridge_daemon.Daemon, "run",
                        lambda self: setattr(self, "_stop", True) or 0)

    code = bridge_daemon.main([
        "--data-dir", str(data_dir),
        "--hermes-python", sys.executable,
        "--hermes-source", str(source),
    ])
    assert code == 0


# --------------------------------------------------------------------------
# 4. bot state semantics
# --------------------------------------------------------------------------


def test_bot_state_semantics_are_distinct_and_documentable():
    from agent.orchestration_events import BotState

    assert BotState.COMPLETED.value != BotState.BLOCKED.value
    assert BotState.BLOCKED.value != BotState.FAILED.value
    assert BotState.FAILED.value != BotState.CANCELLED.value
    assert BotState.CANCELLED.value != BotState.PAUSED.value
    # ``completed`` is a stage outcome, not a finding verdict.
    assert BotState.COMPLETED.value == "completed"
    assert BotState.COMPLETED.value not in ("confirmed", "vulnerability_found")


def test_terminal_outcomes_are_distinct_verdicts():
    from agent.orchestrator import TerminalOutcome

    assert TerminalOutcome.BLOCKED.value == "blocked"
    assert TerminalOutcome.CONFIRMED_HIGH_CRITICAL.value == "confirmed_high_critical"
    assert TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE.value == \
        "no_finding_within_tested_coverage"
    # A blocked run is never a finding verdict.
    assert TerminalOutcome.BLOCKED.value not in (
        TerminalOutcome.CONFIRMED_HIGH_CRITICAL.value,
        TerminalOutcome.CANDIDATE_REQUIRES_VALIDATION.value,
        TerminalOutcome.OTHER_CONFIRMED_FINDING.value,
    )


def test_a_blocked_run_never_yields_a_finding_outcome():
    """The classification path must not promote a blocked execution."""
    from agent.orchestrator import Orchestrator, TerminalOutcome

    orch = Orchestrator.__new__(Orchestrator)
    blocked = orch._classify_outcome({"executed": False}, 0)
    assert blocked is TerminalOutcome.BLOCKED

    executed_no_evidence = orch._classify_outcome({"executed": True}, 0)
    assert executed_no_evidence is TerminalOutcome.NO_FINDING_WITHIN_TESTED_COVERAGE


def test_a_finding_requires_execution_and_evidence_and_severity():
    from agent.orchestrator import Orchestrator, TerminalOutcome

    orch = Orchestrator.__new__(Orchestrator)
    # Evidence with no execution is still blocked.
    assert orch._classify_outcome({"executed": False}, 5) is \
        TerminalOutcome.BLOCKED
    # Executed + evidence + low severity is NOT a high/critical confirmation.
    assert orch._classify_outcome(
        {"executed": True, "severity": "low"}, 3) is \
        TerminalOutcome.OTHER_CONFIRMED_FINDING
    # Only execution + evidence + high/critical severity confirms.
    assert orch._classify_outcome(
        {"executed": True, "severity": "critical"}, 3) is \
        TerminalOutcome.CONFIRMED_HIGH_CRITICAL


# --------------------------------------------------------------------------
# 5. the Hermes snapshot widget
# --------------------------------------------------------------------------


def test_widget_labels_itself_a_snapshot(tmp_path: Path):
    from bugbounty.gui.orchestration_widget import render_widget

    html = render_widget(tmp_path, None, [])
    assert "snapshot" in html.lower()
    # It must not claim to be live.
    assert "cannot poll" in html
    assert "live" not in html.lower().split("cannot poll")[0][-200:]


def test_widget_sends_only_the_established_cli_verbs(tmp_path: Path):
    from bugbounty.gui.orchestration_widget import render_widget

    html = render_widget(tmp_path, "camp-x", [
        {"campaign_id": "camp-x", "program_id": "13291"}])
    for verb in ("run", "pause", "resume", "close"):
        assert "bbh campaign %s " % verb in html
    # No invented control path, no direct state mutation.
    assert "orchestration_stop" not in html
    assert "state" not in html.split("const CONTROLS")[1].split("];")[0] \
        .replace("data-hermes-send", "")


def test_widget_does_not_embed_credentials_or_evidence_bodies(tmp_path: Path):
    from bugbounty.gui.orchestration_widget import render_widget

    html = render_widget(tmp_path, "camp-x", [
        {"campaign_id": "camp-x", "program_id": "13291"}])
    for secret in ("api_key", "password", "bearer", "authorization_envelope"):
        assert secret not in html
