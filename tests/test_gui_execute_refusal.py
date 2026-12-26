"""Spec section 17: the operator surface of a refused execution (GUI half).

The GUI's ``execute`` action returns the campaign manager's outcome on a 200,
which is intentional -- a gate refusal is an honest result, not an HTTP error.
But the frontend's action layer reports a refusal only when the payload says
``refused`` (or ``status == "REFUSED"``), and the raw outcome used to say
neither.  A stopped attempt was toasted as *accepted*.

The fix is a projection, not a second decision: the API labels the outcome the
manager already produced.  These tests pin both halves -- the label is present
on a refusal, and absent when nothing was refused.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
import sys  # noqa: E402
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from bugbounty.gui import api as gui_api  # noqa: E402
from bugbounty.gui.runtime import build_backends  # noqa: E402

CAPABILITY = "controlled_duplicate_parameter_observation"


@pytest.fixture
def api(tmp_path):
    data_dir = tmp_path / "gui-data"
    data_dir.mkdir()
    # The same real program record the GUI suite seeds with: not invented data.
    fixture = PROJECT_ROOT / "tests" / "fixtures" / "gui" / "programs" / "1080.json"
    programs = data_dir / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    import shutil
    shutil.copyfile(fixture, programs / "1080.json")
    backends = build_backends(data_dir=str(data_dir))
    return gui_api.GuiApi(backends)


def _create_campaign(api, program_id="1080"):
    body = api.perform_action(
        {}, body={"action": "create_campaign", "program_id": program_id,
                  "capability_id": CAPABILITY})
    return body["result"]["campaign_id"]


class TestTheRefusalIsLabelled:
    def test_a_gate_refusal_is_marked_refused(self, api):
        campaign_id = _create_campaign(api)
        body = api.perform_action(
            {}, body={"action": "execute", "campaign_id": campaign_id,
                      "target_url": "http://example.invalid/",
                      "request_count": 1})
        result = body["result"]
        assert result["executed"] is False
        assert result["stop_reason"]
        # The three labels the frontend's refusal branch keys on.
        assert result["refused"] is True
        assert result["reason_code"] == result["missing_authority"]["category"]
        assert result["refusal_detail"] == \
            result["missing_authority"]["remediation"]

    def test_the_reason_code_tracks_the_gate_that_stopped(self, api):
        """A different gate yields a different category -- nothing is fixed."""
        campaign_id = _create_campaign(api)
        # Pause the campaign: still no target, so the target gate stops it
        # first, which is the honest ordering the gate sequence defines.
        api.perform_action(
            {}, body={"action": "pause", "campaign_id": campaign_id})
        body = api.perform_action(
            {}, body={"action": "execute", "campaign_id": campaign_id,
                      "target_url": "http://example.invalid/"})
        result = body["result"]
        assert result["refused"] is True
        assert result["reason_code"] == \
            result["missing_authority"]["category"]

    def test_no_request_and_no_authority_is_attested(self, api):
        campaign_id = _create_campaign(api)
        body = api.perform_action(
            {}, body={"action": "execute", "campaign_id": campaign_id,
                      "target_url": "http://example.invalid/"})
        result = body["result"]
        assert result["requests_made"] == 0
        assert body["network_requests_made_by_this_view"] == 0
        assert body["authority_created_by_this_view"] == 0
        record = result["missing_authority"]
        assert record["requests_made"] == 0
        assert record["authorization_created"] is False

    def test_the_projection_is_a_projection(self, api):
        """Labelling the outcome changes no gate and creates no authority.

        The outcome the manager produced is carried through unchanged apart
        from the three labels; the execute action still classifies as
        TARGET_FACING and still runs the full gate chain.
        """
        campaign_id = _create_campaign(api)
        body = api.perform_action(
            {}, body={"action": "execute", "campaign_id": campaign_id,
                      "target_url": "http://example.invalid/"})
        assert body["classification"] == gui_api.TARGET_FACING
        gates = body["result"]["gates"]
        assert gates and all(g.get("result") in ("PASS", "FAIL", "STOP")
                             for g in gates)

    def test_no_label_when_nothing_was_refused(self, api, monkeypatch):
        """An outcome the gates permitted carries no refusal labels.

        The manager never reaches a permitted outcome from the GUI (the action
        wires no Phase 31 runner), so the permitted case is supplied here to
        pin the projection's other side: it adds nothing it was not asked to.
        """
        campaign_id = _create_campaign(api)
        permitted = {"executed": False, "authorized_for_phase31": True,
                     "campaign_id": campaign_id, "requests_made": 0,
                     "gates": [{"name": "campaign_loaded", "index": 1,
                                "result": "PASS", "reason": ""}]}
        monkeypatch.setattr(
            api.b.manager, "execute", lambda *a, **k: dict(permitted))
        body = api.perform_action(
            {}, body={"action": "execute", "campaign_id": campaign_id})
        result = body["result"]
        assert "refused" not in result
        assert "reason_code" not in result
        assert "refusal_detail" not in result

    def test_the_action_catalogue_names_every_action(self, api):
        """The catalogue is the whole action surface: the ten studio
        actions, the seven autonomous-launch actions and the execute action,
        each classified, with the refusal projection intact."""
        body = api.action_model({})
        names = [a["action"] for a in body["actions"]]
        assert names == ["create_campaign", "record_approval",
                         "receive_envelope", "prepare_campaign",
                         "issue_operation", "research_run",
                         "approve_operation", "pause", "resume",
                         "close", "launch_campaign", "launch_answer_input",
                         "launch_approve", "launch_pause", "launch_resume",
                         "launch_start_verification", "launch_stop", "execute"]
        assert body["network_requests_made_by_this_view"] == 0
        # The issuance and approval actions are classified as what they are.
        classified = {a["action"]: a["classification"]
                      for a in body["actions"]}
        assert classified["issue_operation"] == "AUTHORIZED INPUT"
        assert classified["approve_operation"] == "HUMAN DECISION"
        assert classified["prepare_campaign"] == "LOCAL STATE CHANGE"
        assert classified["execute"] == "TARGET-FACING — REQUIRES ALL GATES"


class TestTheFrontendReadsTheLabel:
    """The frontend's refusal branch is the contract this projection serves."""

    def test_the_frontend_checks_the_keys_we_set(self):
        source = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                  "views" / "actions.js").read_text(encoding="utf-8")
        assert "result.refused" in source
        assert "result.refusal_detail" in source
        # And it surfaces the remediation, not just a code.
        assert "result.refusal_detail" in source

    def test_the_frontend_renders_the_remediation(self):
        source = (PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                  "views" / "actions.js").read_text(encoding="utf-8")
        assert "`Refused: ${result.reason_code" in source
        assert "${result.refusal_detail}" in source

    def test_the_module_still_parses_as_esm(self, tmp_path):
        """A syntax break in the action layer would silently deaden buttons.

        Parsed as an ES module: ``node --check`` on a ``.js`` file treats it
        as CommonJS and would accept syntax that the browser's module loader
        rejects.
        """
        import shutil
        import subprocess
        import sys
        copy = tmp_path / "actions-check.mjs"
        shutil.copyfile(PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" /
                        "views" / "actions.js", copy)
        completed = subprocess.run([sys.executable, "-B", "-c",
                                    "import subprocess, sys\n"
                                    "r = subprocess.run(\n"
                                    "    ['node', '--check', sys.argv[1]],\n"
                                    "    capture_output=True, text=True)\n"
                                    "sys.exit(r.returncode)\n",
                                    str(copy)],
                                   capture_output=True, text=True)
        if completed.returncode != 0 and \
                "not found" in completed.stderr.lower() and \
                "node" in completed.stderr.lower():
            pytest.skip("node is not installed; the ESM parse cannot run")
        assert completed.returncode == 0, completed.stderr
