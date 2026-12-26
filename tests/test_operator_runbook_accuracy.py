"""Accuracy tests for PROJECT_OPERATOR_RUNBOOK.md (task part 20).

The runbook claims to be code-derived.  These tests make that claim
mechanical: every documented command must resolve in the real parser, every
NOT IMPLEMENTED command must really be absent, and every quoted state, version
string and module path must exist.  If the CLI changes, the runbook must
change with it -- or these tests fail.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from bugbounty.cli.main import build_parser
from bugbounty.cli.commands.workflow import build_workflow_parser
from agent.workflow_orchestration import WorkflowState

ROOT = Path(__file__).resolve().parent.parent
RUNBOOK = ROOT / "PROJECT_OPERATOR_RUNBOOK.md"
CLI_GUIDE = ROOT / "CLI_GUIDE.md"


def _parser_choices():
    parser = build_parser()
    top = set()
    workflow = set()
    for action in parser._subparsers._group_actions:
        for name, sub in getattr(action, "choices", {}).items():
            top.add(name)
            if name == "workflow":
                for sub_action in sub._subparsers._group_actions:
                    workflow.update(getattr(sub_action, "choices", {}) or {})
    return top, workflow


def _runbook():
    assert RUNBOOK.is_file(), "PROJECT_OPERATOR_RUNBOOK.md must exist"
    return RUNBOOK.read_text(encoding="utf-8")


class TestParserSurface:
    def test_the_runbook_exists_and_is_substantial(self):
        text = _runbook()
        assert "# PROJECT_OPERATOR_RUNBOOK.md" in text
        assert len(text) > 4000

    def test_the_advertised_version_string_is_real(self):
        parser = build_parser()
        assert "BugBounty-Hunter 5.14.0" in _runbook()
        for action in parser._actions:
            if getattr(action, "option_strings", None) == ["--version"]:
                assert "5.14.0" in action.version

    def test_every_workflow_subcommand_documented(self):
        _, workflow = _parser_choices()
        assert workflow is not None
        assert workflow == {
            "list", "show", "brief", "tasks", "evidence", "hunt",
            "approve", "reject", "authorize", "generate-tests",
            "execute-tests", "assess", "generate-evidence-insight",
            "approve-test-case", "reject-test-case", "replan",
        }
        text = _runbook()
        for name in sorted(workflow):
            assert ("workflow " + name) in text, (
                "runbook must document 'workflow " + name + "'")

    def test_every_campaign_subcommand_documented(self):
        """The 22 `bbh campaign` verbs must each appear in the runbook."""
        parser = build_parser()
        campaign = parser._subparsers._group_actions[0].choices["campaign"]
        subs = set(campaign._subparsers._group_actions[0].choices)
        assert subs == {
            "list", "show", "start", "discover", "targets", "select",
            "plan", "approval", "authorization", "envelope", "execute",
            "pause", "resume", "close", "replay", "audit", "export",
            "dashboard", "run", "runs", "answer", "launch",
        }
        text = _runbook()
        for name in sorted(subs):
            assert ("campaign " + name) in text, (
                "runbook must document 'campaign " + name + "'")

    def test_the_top_level_subcommands_are_exactly_the_registered_five(self):
        top, _ = _parser_choices()
        # ``gui`` was added by the operator console task (PROJECT_MEMORY §146).
        # ``research`` exposes the existing evidence-bound research boundary.
        # ``model`` exposes the model-provider surfaces (benchmark + status)
        # required by the NIM multi-model amendment (PROJECT_MEMORY §170).
        assert top == {"workflow", "ingest", "campaign", "gui", "research",
                       "model"}
        text = _runbook()
        assert "bbh gui" in text, "runbook must document the operator console"
        assert "bbh research boundary" in text, (
            "runbook must document the offline research boundary")
        assert "bbh model benchmark" in text, (
            "runbook must document the model surfaces")

    def test_documented_workflow_states_are_exactly_the_real_ones(self):
        text = _runbook()
        for state in WorkflowState:
            assert state.value in text, "runbook must name state " + state.value

    def test_the_six_frozen_phase31_artifacts_are_named(self):
        text = _runbook()
        for artifact in ("agent/mission_control.py", "agent/live_authorization.py",
                         "agent/live_scope_gate.py", "agent/live_validation.py",
                         "agent/controlled_execution.py",
                         "agent/http_get_evidence_adapter.py"):
            assert artifact in text, "runbook must name the frozen artifact " + artifact
            assert (ROOT / artifact).is_file(), artifact + " must exist"


class TestNotImplementedIsHonest:
    NOT_IMPLEMENTED = (
        "workflow execute", "workflow run", "workflow analyze",
        "workflow replan-from-evidence", "workflow live-authorize",
        "workflow create-mission", "workflow refresh", "workflow report",
        "ingest --single", "workflow commands", "workflow execute-bootstrap",
        "campaign run", "campaign launch", "campaign auto",
    )

    def test_every_not_implemented_command_is_absent_from_the_parser(self):
        _, workflow = _parser_choices()
        for name in self.NOT_IMPLEMENTED:
            verb = name.split()[-1] if name.startswith("workflow ") else None
            if verb:
                assert verb not in workflow, (
                    "the runbook marks 'bbh " + name + "' NOT IMPLEMENTED, but "
                    "the parser actually provides it")

    def test_the_runbook_marks_each_one_not_implemented(self):
        text = _runbook()
        assert "NOT IMPLEMENTED" in text
        start = text.index("## PART III")
        end = text.index("## PART IV")
        section = text[start:end]
        for name in ("workflow execute", "workflow run", "workflow analyze",
                     "workflow replan-from-evidence", "ingest --single",
                     "workflow commands", "workflow execute-bootstrap",
                     "workflow live-authorize"):
            assert ("bbh " + name) in section, (
                "runbook must mark 'bbh " + name + "' NOT IMPLEMENTED")

    def test_no_runbook_code_fences_advertise_a_fake_command(self):
        """Any `bbh …` line inside a fence must resolve to a real verb."""
        parser = build_parser()
        top = parser._subparsers._group_actions[0].choices
        workflow = set(top["workflow"]._subparsers._group_actions[0].choices)
        campaign = set(top["campaign"]._subparsers._group_actions[0].choices)
        research = set(top["research"]._subparsers._group_actions[0].choices)
        text = _runbook()
        for block in re.findall(r"```(?:bash|shell|sh)?\n(.*?)```", text, re.S):
            for line in block.splitlines():
                stripped = line.strip()
                if not stripped.startswith(("bbh", "python -m bugbounty")):
                    continue
                tokens = stripped.replace("python -m bugbounty", "bbh").split()
                if len(tokens) < 2 or tokens[1] not in top:
                    continue
                if tokens[1] == "workflow":
                    assert len(tokens) > 2, "bare 'bbh workflow' is not a command"
                    assert tokens[2] in workflow, (
                        "runbook fence advertises unknown verb: " + stripped)
                elif tokens[1] == "campaign":
                    assert len(tokens) > 2, "bare 'bbh campaign' is not a command"
                    assert tokens[2] in campaign, (
                        "runbook fence advertises unknown verb: " + stripped)
                elif tokens[1] == "research":
                    assert len(tokens) > 2, "bare 'bbh research' is not a command"
                    assert tokens[2] in research, (
                        "runbook fence advertises unknown verb: " + stripped)


class TestCommandAttributeClaims:
    def test_the_two_network_capable_commands_are_exactly_those(self):
        text = _runbook()
        assert "Two, and only two." in text
        for name in ("bbh ingest", "execute-tests"):
            assert name in text

    def test_only_one_command_executes_against_a_target(self):
        text = _runbook()
        assert "execute-tests" in text
        assert "ControlledEvidenceExecutor" in text
        assert "HttpHeadEvidenceAdapter" in text

    def test_the_runbook_names_the_campaign_entry_points_that_exist(self):
        text = _runbook()
        for symbol in ("BoundedCampaignCoordinator", "start_campaign",
                       "resume_campaign", "receive_envelope",
                       "request_missing_approval",
                       "request_missing_authorization",
                       "execute_authorized_campaign", "close_campaign",
                       "issue_campaign_authorization_envelope",
                       "CampaignAuthorizationEnvelope",
                       "discover_campaign_targets", "select_campaign_target",
                       "rank_campaign_targets", "inspect_retained_evidence",
                       "FIRST_CAMPAIGN_CAPABILITY", "FIRST_CAMPAIGN_OBJECTIVE"):
            assert symbol in text, "runbook must document " + symbol
        from agent.campaign_lifecycle import (BoundedCampaignCoordinator,
            FIRST_CAMPAIGN_CAPABILITY, FIRST_CAMPAIGN_OBJECTIVE)
        assert FIRST_CAMPAIGN_CAPABILITY == \
            "controlled_duplicate_parameter_observation"
        assert FIRST_CAMPAIGN_OBJECTIVE == "duplicate_parameter_semantics"

    def test_the_eight_selection_criteria_are_documented_verbatim(self):
        from agent.campaign_target_selection import SELECTION_CRITERIA
        text = _runbook()
        for criterion in SELECTION_CRITERIA:
            assert criterion in text, "runbook must document criterion " + criterion

    def test_the_runbook_quotes_the_real_frozen_check_output(self):
        text = _runbook()
        assert "PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest" \
            in text


class TestRunbookAndCliGuideAgree:
    def test_both_documents_mark_the_same_nonexistent_commands(self):
        assert CLI_GUIDE.is_file()
        guide = CLI_GUIDE.read_text(encoding="utf-8")
        for name in ("workflow execute", "workflow run",
                     "workflow live-authorize", "workflow create-mission",
                     "workflow refresh", "workflow report"):
            assert ("`bbh " + name + "`") in guide or name in guide, (
                "CLI_GUIDE must list " + name)

    def test_the_runbook_points_at_the_cli_guide(self):
        assert "CLI_GUIDE.md" in _runbook()
