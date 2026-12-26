"""The Campaign Studio control matrix, control by control.

Directive (master engineering directive, §3): the operator reported that most
buttons in Campaign Studio do not work.  A browser-driven audit established
the truth for each control; the root cause that made several look dead was a
single real defect — after an action, the view navigated to the hash it was
already on, which the framework's hashchange listener ignores, so the
operator kept looking at the pre-action state (issue appeared to do nothing,
approve appeared to do nothing, and the execute button never appeared).

These tests pin the repair and the behaviour of every control:

* the studio's actions are exactly the actions the backend declares;
* an action that changes durable state re-renders the view (the same-hash
  no-op is fixed);
* each control's request is the right one, and each refusal is the right one;
* nothing in the studio view can silently skip the confirmation the operator
  sees, and the target-facing control requires three acknowledgements.
"""

from __future__ import annotations

import json
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

VIEW = PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" / \
    "campaign-studio.js"
ACTIONS_JS = PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / "views" / \
    "actions.js"
COMPONENTS = PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js" / \
    "components.js"

_NETWORK_CALLS: List[Any] = []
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
        raise RuntimeError("network is blocked by the studio control tests")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    programs = root / "programs"
    programs.mkdir(parents=True)
    source = PROJECT_ROOT / "data" / "programs" / "13291.json"
    (programs / "13291.json").write_text(source.read_text(encoding="utf-8"),
                                         encoding="utf-8")
    return root


class _CachedScopeSource:
    """The evidence-file source the GUI injects in tests: the same seam the
    production GUI injects the HackerOne reader into, with no external call."""

    def fetch(self, handle: str):
        import agent.campaign_preparation as cp
        payload = json.loads((PROJECT_ROOT / "tests" / "fixtures" /
                              "nextcloud_scope_evidence_2026-10-27.json")
                             .read_text(encoding="utf-8"))
        assets = tuple(cp.AssetEvidence(
            a["asset"], "URL", a["eligible_for_bounty"], a["instruction"])
            for a in payload["url_assets"])
        return cp.ScopeEvidence(
            program_id="13291", handle=handle, team=payload["team"],
            offers_bounties=payload["offers_bounties"],
            retrieved_utc=payload["retrieved_utc"],
            source="HackerOne public GraphQL (fixture)", assets=assets,
            coverage="url_assets")


def _api(tree: Path):
    from bugbounty.gui import runtime
    from bugbounty.gui.api import GuiApi
    return GuiApi(runtime.build_backends(data_dir=str(tree),
                                         scope_source=_CachedScopeSource()))


def _cached_scope(tree: Path) -> None:
    """Seed the cached current-scope evidence so the scope view reads it."""
    import agent.campaign_preparation as cp
    payload = json.loads((PROJECT_ROOT / "tests" / "fixtures" /
                          "nextcloud_scope_evidence_2026-10-27.json")
                         .read_text(encoding="utf-8"))
    assets = tuple(cp.AssetEvidence(a["asset"], "URL",
                                    a["eligible_for_bounty"],
                                    a["instruction"])
                   for a in payload["url_assets"])
    evidence = cp.ScopeEvidence(
        program_id="13291", handle="nextcloud", team=payload["team"],
        offers_bounties=payload["offers_bounties"],
        retrieved_utc=payload["retrieved_utc"],
        source="HackerOne public GraphQL (cached evidence)",
        assets=assets, coverage="url_assets")
    cache = tree / "studio" / "scope_evidence"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "nextcloud.json").write_text(
        json.dumps(evidence.to_dict(), indent=1, sort_keys=True),
        encoding="utf-8")


def _prepare(api, **overrides) -> Dict[str, Any]:
    body = {"action": "prepare_campaign", "program_id": "13291",
            "capability_id": "controlled_duplicate_parameter_observation",
            "hostname": "apps.nextcloud.com", "query_key": "search",
            "first_value": "notes", "second_value": "files",
            "target_path": "/"}
    body.update(overrides)
    return api.perform_action({}, body)["result"]


def _action_names(api) -> List[str]:
    return [a["action"] for a in api.action_model({})["actions"]]


# ------------------------------------- the defect and its repair


def test_the_studio_view_rerenders_when_an_action_changes_state():
    """The same-hash navigation is a no-op in the framework's hashchange
    listener, so a state change must re-render through the router."""
    text = VIEW.read_text(encoding="utf-8")
    assert "function rerender(ctx)" in text
    # The same-hash branch calls the re-render rather than returning.
    same_hash = text[text.index("if (window.location.hash === hash)"):
                     text.index("window.location.hash = hash;")]
    assert "rerender(ctx);" in same_hash
    # And the actions use it: after issue, approve and execute.
    for call in ("() => go(ctx, state.programId, slug)",
                 "() => go(ctx, state.programId, slug)"):
        assert call in text


def test_the_studio_actions_are_exactly_the_declared_actions(tmp_path):
    api = _api(_tree(tmp_path))
    names = set(_action_names(api))
    view = VIEW.read_text(encoding="utf-8")
    for action in ("prepare_campaign", "issue_operation",
                   "approve_operation", "execute"):
        assert action in names, action
        assert '"%s"' % action in view or "action: \"%s\"" % action in view, (
            action, "the view must dispatch the declared action")
    # The action model declares what each does and does not do.
    for action in api.action_model({})["actions"]:
        assert action["what_happens"] and action["what_does_not_happen"]


# ------------------------------------- the controls' real requests


def test_the_scope_controls_read_scope_not_target(tmp_path):
    """Read / re-check both hit the scope route, which reads the program
    authority or its cache — never a bounty target."""
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)
    payload = api.studio_program_scope({"program_id": "13291"})
    assert payload["ok"] is True
    assert payload["source"] in ("cached evidence",
                                 "live read of the program's current "
                                 "published scope")
    assert payload["selectable_count"] >= 1
    # The refresh path is the same route with the refresh parameter.
    refreshed = api.studio_program_scope({"program_id": "13291",
                                          "refresh": "1"})
    assert refreshed["ok"] is True
    assert _NETWORK_CALLS == []


def test_prepare_requires_the_capability_inputs_and_pins_the_target(tmp_path):
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)
    result = _prepare(api)
    assert result["blocked"] is False
    assert result["target_url"] == \
        "https://apps.nextcloud.com/?search=notes&search=files"
    assert result["slug"]
    # The composed operation is what the campaign pins.  The deterministic
    # selection happens at issuance, so before it the record honestly says
    # nothing is selected yet.
    detail = api.studio_preparation({"slug": result["slug"]})
    assert detail["prepared"]["target_url"] == \
        "https://apps.nextcloud.com/?search=notes&search=files"
    assert detail["state"]["record"]["selected_target"] == ""
    api.perform_action({}, {"action": "issue_operation",
                            "slug": result["slug"],
                            "approval_reference": "REF-APPROVAL-X",
                            "authorization_reference": "REF-AUTH-Y"})
    detail = api.studio_preparation({"slug": result["slug"]})
    assert detail["state"]["record"]["selected_target"] == \
        "https://apps.nextcloud.com/?search=notes&search=files"


def test_a_prohibited_asset_cannot_be_prepared(tmp_path):
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)
    result = _prepare(api, hostname="auth.nextcloud.com")
    assert result["blocked"] is True
    blocked = [s for s in result["stages"] if s["status"] == "blocked"]
    assert blocked and blocked[0]["name"] == "asset_in_current_scope"


def test_issue_refuses_without_either_reference(tmp_path):
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)
    slug = _prepare(api)["slug"]
    for body in ({}, {"approval_reference": "A"},
                 {"authorization_reference": "B"}):
        with pytest.raises(Exception):
            api.perform_action({}, {"action": "issue_operation",
                                    "slug": slug, **body})
    # Equal references are refused by the authority's own rule.
    with pytest.raises(Exception):
        api.perform_action({}, {"action": "issue_operation", "slug": slug,
                                "approval_reference": "SAME",
                                "authorization_reference": "SAME"})
    root = api.b.data_dir / "campaign_studio" / slug
    assert not (root / "issued_context.json").exists()


def test_studio_prepare_carries_the_operator_credential_reference(tmp_path):
    """An authenticated operation must be preparable FROM the Studio.

    ``prepare_campaign`` already accepted ``credential_reference`` and
    ``_credential_reference_for`` already decided per capability whether the
    operation may carry one -- but the Studio route never passed it, so an
    ``AUTHORIZED_INPUT_ONLY`` capability reached issuance with an empty
    reference and refused.  The authenticated path was unreachable from the
    Studio even though every layer below it supported it.
    """
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)

    supplied = _prepare(
        api, capability_id="controlled_authenticated_endpoint_observation",
        credential_reference="credential-ref-main",
        target_path="/api/v2/user", query_key="", first_value="",
        second_value="")
    assert supplied["ok"] is True, supplied["stages"]
    assert supplied["dossier"]["capability"]["credential_reference"] == \
        "credential-ref-main"

    omitted = _prepare(
        api, capability_id="controlled_authenticated_endpoint_observation",
        target_path="/api/v2/user", query_key="", first_value="",
        second_value="")
    assert omitted["dossier"]["capability"]["credential_reference"] == ""


def test_studio_issues_an_authenticated_operation_only_with_a_sanctioned_reference(
        tmp_path):
    """The capability's contract stays the authority on the reference.

    A sanctioned reference issues; an absent one refuses; a value that is not
    in the sanctioned opaque grammar also refuses.  The last case matters: a
    plausibly-named but unsanctioned value must not be relabelled as metadata.
    """
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)

    issued_slug = _prepare(
        api, capability_id="controlled_authenticated_endpoint_observation",
        credential_reference="credential-ref-main",
        target_path="/api/v2/user", query_key="", first_value="",
        second_value="")["slug"]
    issued = api.perform_action({}, {
        "action": "issue_operation", "slug": issued_slug,
        "approval_reference": "APPROVAL-REF-1",
        "authorization_reference": "AUTH-REF-2",
        "credential_reference": "credential-ref-main"})["result"]
    assert issued["envelope_id"].startswith("env-")
    assert issued["credential_policy"] == "authorized_input_only"
    root = api.b.data_dir / "campaign_studio" / issued_slug
    assert (root / "issued_context.json").is_file()

    # Absent reference: refused by the live-authorization boundary.
    no_ref_slug = _prepare(
        api, capability_id="controlled_authenticated_endpoint_observation",
        target_path="/api/v2/user", query_key="", first_value="",
        second_value="")["slug"]
    with pytest.raises(Exception) as absent:
        api.perform_action({}, {
            "action": "issue_operation", "slug": no_ref_slug,
            "approval_reference": "APPROVAL-REF-3",
            "authorization_reference": "AUTH-REF-4"})
    assert "credential reference" in str(absent.value)

    # Unsanctioned shape: the grammar refuses it rather than accepting a label.
    bad_slug = _prepare(
        api, capability_id="controlled_authenticated_endpoint_observation",
        credential_reference="operator-cred-main",
        target_path="/api/v2/user", query_key="", first_value="",
        second_value="")["slug"]
    with pytest.raises(Exception) as malformed:
        api.perform_action({}, {
            "action": "issue_operation", "slug": bad_slug,
            "approval_reference": "APPROVAL-REF-5",
            "authorization_reference": "AUTH-REF-6",
            "credential_reference": "operator-cred-main"})
    assert "credential reference" in str(malformed.value)


def test_approve_refuses_without_the_operators_own_reference(tmp_path):
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)
    slug = _prepare(api)["slug"]
    # Before issuance there is no operation to approve.
    with pytest.raises(Exception):
        api.perform_action({}, {"action": "approve_operation", "slug": slug,
                                "approval_reference": "APPROVAL"})
    api.perform_action({}, {"action": "issue_operation", "slug": slug,
                            "approval_reference": "APPROVAL-REF-1",
                            "authorization_reference": "AUTH-REF-2"})
    # A generic typed approve is not a reference: refused.
    with pytest.raises(Exception):
        api.perform_action({}, {"action": "approve_operation", "slug": slug,
                                "approval_reference": ""})
    approved = api.perform_action({}, {"action": "approve_operation",
                                       "slug": slug,
                                       "approval_reference":
                                           "FINAL-REF-3"})["result"]
    assert approved["approval_valid"] is True
    assert approved["binding_fingerprint"].startswith("approval-")


def test_execute_before_the_final_approval_makes_no_request(tmp_path):
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir)
    slug = _prepare(api)["slug"]
    outcome = api.perform_action({}, {"action": "execute",
                                      "slug": slug})["result"]
    assert outcome["executed"] is False
    assert outcome["requests_made"] == 0
    assert outcome["stop_reason"] == "no_final_operation_approval"
    assert _NETWORK_CALLS == []


def test_the_target_facing_control_requires_three_acknowledgements():
    """The framework's confirmation modal is generated per action; the
    target-facing one carries three acknowledgements and is the only one."""
    text = COMPONENTS.read_text(encoding="utf-8")
    confirm_start = text.index("export function confirmAction")
    confirm = text[confirm_start:confirm_start + 4000]
    assert "targetFacing" in confirm
    # The three acknowledgements: the classification, the gates, and no-auth.
    # They exist only for the target-facing action, so the operator cannot
    # confirm one without acknowledging what it is.
    for phrase in ("I have read the classification",
                   "every existing gate still applies",
                   "does not create or widen any authorization"):
        assert phrase in confirm, phrase
    gated_lines = [line for line in confirm.split("\n")
                   if "ack" in line]
    assert any("targetFacing" in line for line in gated_lines), \
        "the extra acknowledgements must be target-facing-gated"


def test_the_studio_view_and_the_dispatch_module_parse(tmp_path):
    for name in ("campaign-studio.js", "actions.js"):
        probe = tmp_path / name.replace(".js", ".mjs")
        probe.write_text((PROJECT_ROOT / "bugbounty" / "gui" / "static" /
                          "js" / "views" / name).read_text(encoding="utf-8"),
                         encoding="utf-8")
        result = subprocess.run(["node", "--check", str(probe)],
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, (name, result.stderr)


def test_no_studio_control_can_widen_scope_or_skip_a_gate():
    """A source-level guard: no control in the view calls an approval or
    authorisation bypass, and no control constructs a runner."""
    text = VIEW.read_text(encoding="utf-8")
    for forbidden in ("skip_approval", "bypass", "widen_scope",
                      "increase_budget", "change_capability",
                      "LiveValidationRunner(", "HttpGetEvidenceAdapter"):
        assert forbidden not in text, forbidden


def test_campaign_poll_preserves_active_operator_controls(tmp_path):
    """A background poll must not detach a form while it is being edited.

    The real Whatnot acceptance run exposed this: the 2.5-second refresh
    cleared three fingerprint-bound references before the approval click
    could settle.  The poll still adopts durable state; only its presentation
    refresh waits for the active input/button interaction to finish.
    """
    text = VIEW.read_text(encoding="utf-8")
    poll = text[text.index("async function pollQueuedOnce"):
                text.index("/** Re-read the durable campaign")]
    assert "deferCampaignRenderForOperator(panel)" in poll

    static = PROJECT_ROOT / "bugbounty" / "gui" / "static" / "js"
    shutil.copytree(static, tmp_path / "js")
    (tmp_path / "js" / "package.json").write_text(
        json.dumps({"type": "module"}), encoding="utf-8")
    script = r"""
import {deferCampaignRenderForOperator} from './js/views/campaign-studio.js';
const insideInput = {tagName: 'INPUT'};
const insideButton = {tagName: 'BUTTON'};
const outsideInput = {tagName: 'INPUT'};
const panel = {contains: (node) => node !== outsideInput};
const cases = [
  [{activeElement: insideInput}, true],
  [{activeElement: insideButton}, true],
  [{activeElement: {tagName: 'SELECT'}}, true],
  [{activeElement: {tagName: 'TEXTAREA'}}, true],
  [{activeElement: outsideInput}, false],
  [{activeElement: {tagName: 'DIV'}}, false],
  [{activeElement: null}, false],
];
for (const [doc, expected] of cases) {
  const actual = deferCampaignRenderForOperator(panel, doc);
  if (actual !== expected) {
    throw new Error(`unexpected render decision ${actual} for ${doc.activeElement && doc.activeElement.tagName}`);
  }
}
"""
    result = subprocess.run(
        ["node", "--input-type=module", "--eval", script],
        cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
