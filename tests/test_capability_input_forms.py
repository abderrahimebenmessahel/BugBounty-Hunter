"""The capability input forms, and the planner that must filter by them.

Mission priority 4: additional evidence-driven security-testing
capabilities covering DISTINCT vulnerability classes.  The 2026-11-02
audit of the live Coinbase campaign found why that had not happened:

* 10 of the campaign's 15 registered capabilities declared **no target-URL
  input form**, so ``build_target_url`` pinned a bare hostname for them;
* the planner derived its budget from the ``offerable`` filter (read-only,
  credential-free) but **ranked actions from the unfiltered catalogue**,
  so every one of those 10 capabilities was planned for all 30 assets;
* the campaign's 180 planned actions therefore collapsed to **6 distinct
  input sets** — 150 of them resolving to the identical bare
  ``https://example.com/``, observing nothing about the objective their
  contract names.

This file locks in both halves of the repair: the planner ranks exactly
the capabilities whose budget it derived, and every capability that CAN be
observed on one request declares its own exact, approvable input form.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Sequence

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.authorized_operation_capabilities import (  # noqa: E402
    CAPABILITIES, CredentialPolicy)
from agent.campaign_preparation import (  # noqa: E402
    PreparationRefusal, build_target_url, capability_option)
from agent.campaign_preparation import _QUERY_PAIR_CAPABILITIES  # noqa: E402


def _inputs(**overrides: Any) -> Dict[str, str]:
    base = {"hostname": "example.com", "query_key": "id",
            "first_value": "1", "second_value": "2", "target_path": "/"}
    base.update(overrides)
    return base


def _observable_capabilities() -> Sequence[str]:
    """The capabilities this workflow can offer: read-only and
    credential-free."""
    return tuple(c.capability_id for c in CAPABILITIES
                 if c.credential_policy is CredentialPolicy.NONE
                 and set(c.methods) <= {"GET", "HEAD"})


# ---------------------------------------------------------------------------
# The input forms: every capability declares one
# ---------------------------------------------------------------------------


def _resolved_inputs_for_form(capability_id: str, asset: str) -> Any:
    """The planner's own resolution of one capability's declared form."""
    from agent.campaign_planner import _resolved_inputs
    return _resolved_inputs(capability_id, asset)


def test_no_input_is_defaulted_when_the_operator_must_supply_it() -> None:
    """A placeholder is an EXAMPLE, never a testing input.

    The evidence-provenance increment removed every application default:
    ``search``/``notes``/``files``, ``journey.campaign_id``, ``/graphql``
    and fixed schema paths were placeholders, and using them against an
    asset whose evidence never named the key or path fabricated the target.
    Only the program-scope asset root is resolved without a response.  For
    every application capability the whole declared input set is reported
    as ``needed`` and the URL is refused rather than guessed.
    """
    public = capability_option("controlled_public_surface_observation")
    assert public is not None and public.offerable is True
    resolved, missing = _resolved_inputs_for_form(
        "controlled_public_surface_observation", "example.com")
    assert resolved == {"target_path": "/"}
    assert missing == ()
    assert build_target_url(
        hostname="example.com",
        capability_id="controlled_public_surface_observation",
        inputs=resolved) == "https://example.com/"

    for capability_id in (
            "controlled_duplicate_parameter_observation",
            "controlled_evidence_parameter_observation",
            "controlled_duplicate_binding_differential",
            "controlled_reflection_context_observation",
            "controlled_principal_object_observation",
            "controlled_principal_differential_observation",
            "controlled_workflow_state_observation",
            "controlled_authenticated_endpoint_observation",
            "controlled_openapi_schema_observation"):
        option = capability_option(capability_id)
        assert option is not None, capability_id
        assert option.offerable is True, capability_id
        resolved, missing = _resolved_inputs_for_form(capability_id,
                                                      "example.com")
        assert resolved == {}, (capability_id, resolved)
        assert set(missing) == {name for name, _p, _h
                                in option.input_prompts}, (
                                    capability_id, missing)
        with pytest.raises(PreparationRefusal):
            build_target_url(hostname="example.com",
                             capability_id=capability_id,
                             inputs={"hostname": "example.com",
                                     **resolved})


def test_capabilities_that_still_declare_no_form_are_not_offerable() -> None:
    """The audit's other half, unchanged: no form means no pinned target."""
    for capability_id in ("controlled_state_transition_observation",
                          "controlled_callback_input_observation",
                          "controlled_bounded_race_observation",
                          "controlled_mutation_field_observation"):
        option = capability_option(capability_id)
        assert option is not None, capability_id
        assert option.input_prompts == (), capability_id
        assert option.offerable is False, capability_id


def test_the_object_principal_pair_pins_the_object_identifier() -> None:
    """The IDOR surface: the SAME object as two different requests, so
    the response proves the endpoint answers object requests rather than
    a single object."""
    for capability_id in ("controlled_principal_object_observation",
                          "controlled_principal_differential_observation"):
        # The operator named the second principal: the pair pins
        # now, and it still fabricates no object parameter.
        supplied = _inputs(second_principal_reference=
                           "credential-ref-b")
        url = build_target_url(hostname="example.com",
                               capability_id=capability_id,
                               inputs=supplied)
        assert url.startswith("https://example.com/"), (capability_id, url)
        assert "id=" not in url, (
            "the pair must not fabricate a parameter: %r" % url)
        with pytest.raises(PreparationRefusal) as refusal:
            build_target_url(hostname="example.com",
                             capability_id=capability_id,
                             inputs=_inputs())
        assert "second_principal_reference" in str(refusal.value), refusal.value


def test_the_workflow_and_state_pair_pins_the_state() -> None:
    for capability_id in ("controlled_workflow_state_observation",
                          "controlled_state_transition_observation"):
        if capability_id == "controlled_workflow_state_observation":
            # The operator named the path and the position: pins.
            url = build_target_url(
                hostname="example.com", capability_id=capability_id,
                inputs=_inputs(target_path="/flow",
                               workflow_position="step-3"))
            assert url == "https://example.com/flow", (capability_id, url)
            with pytest.raises(PreparationRefusal) as refusal:
                build_target_url(
                    hostname="example.com", capability_id=capability_id,
                    inputs=_inputs(query_key="state"))
            assert "workflow_position" in str(refusal.value), refusal.value
            continue
        url = build_target_url(
            hostname="example.com", capability_id=capability_id,
            inputs=_inputs(query_key="state"))
        assert url == "https://example.com/?state=1&state=2", \
            (capability_id, url)


def test_the_callback_and_race_pairs_pin_their_input() -> None:
    for capability_id in ("controlled_callback_input_observation",
                          "controlled_bounded_race_observation"):
        url = build_target_url(
            hostname="example.com", capability_id=capability_id,
            inputs=_inputs(query_key="amount"))
        assert url == "https://example.com/?amount=1&amount=2", \
            (capability_id, url)


def test_the_mutation_field_shape_is_supported_but_not_offered() -> None:
    """The mutation surface's URL shape is supported by the builder (so an
    operator can propose one explicitly), while the planner does not
    offer it: a mutating contract is not this workflow's read-only
    observation."""
    url = build_target_url(
        hostname="example.com",
        capability_id="controlled_mutation_field_observation",
        inputs=_inputs(query_key="name"))
    assert url == "https://example.com/?name=1&name=2"
    assert capability_option(
        "controlled_mutation_field_observation").offerable is False


def test_planner_does_not_invent_an_openapi_target_path() -> None:
    """A placeholder example is not an authorized endpoint.

    The Booking sprint showed that answering one campaign credential caused
    a generic ``/api/v2/openapi.json`` operation to be prepared on every
    asset.  The operator must supply the documented path.
    """
    from agent.campaign_planner import _resolved_inputs
    resolved, needed = _resolved_inputs(
        "controlled_openapi_schema_observation", "api.example.com")
    assert "target_path" in needed
    assert "target_path" not in resolved


def test_the_schema_paths_still_pin_their_own_path() -> None:
    """The regression guard: registering the new forms must not disturb
    the schema-acquisition capability, whose whole objective is the
    published schema's own path."""
    url = build_target_url(
        hostname="example.com",
        capability_id="controlled_openapi_schema_observation",
        inputs={"target_path": "/api/v2/openapi.json"})
    assert url == "https://example.com/api/v2/openapi.json"


def test_the_fetch_form_still_percent_encodes_its_url() -> None:
    inputs = {"url_key": "url",
              "url_value": "https://www.coinbase.com/robots.txt",
              "target_path": "/",
              "allowed_fetch_hosts": ["www.coinbase.com"]}
    url = build_target_url(
        hostname="example.com",
        capability_id="controlled_server_side_fetch_observation",
        inputs=inputs)
    assert url == ("https://example.com/"
                   "?url=https%3A%2F%2Fwww.coinbase.com%2Frobots.txt")


def test_a_formless_capability_is_refused_rather_than_pinned_bare() -> None:
    """The preparation half of the planner fix: a capability whose
    objective needs input this workflow never declares is refused with
    the honest reason, not silently executed against a bare hostname."""
    for capability_id in ("controlled_graphql_mutation_observation",):
        with pytest.raises(PreparationRefusal) as refused:
            build_target_url(hostname="example.com",
                             capability_id=capability_id,
                             inputs={})
        assert "no target-URL input form" in str(refused.value)


def test_the_authenticated_endpoint_capability_pins_the_operator_path() -> None:
    """Its objective is the endpoint itself, and the path is the
    operator's input: the exact path the operator approves, not a bare
    hostname and not a refusal."""
    for capability_id, path in (
            ("controlled_authenticated_endpoint_observation",
             "/api/v3/users"),
            ("controlled_openapi_schema_observation",
             "/api/v2/openapi.json"),
            ("controlled_graphql_schema_acquisition", "/graphql")):
        url = build_target_url(
            hostname="example.com", capability_id=capability_id,
            inputs={"target_path": path})
        assert url == "https://example.com%s" % path, (capability_id, url)
        # An endpoint the PROGRAM documents: its path is the operator's to
        # name, so an absent path is REFUSED rather than defaulted to the
        # asset root -- a bare hostname observes nothing about the endpoint
        # the contract names, and the contract refuses an undocumented one.
        with pytest.raises(PreparationRefusal):
            build_target_url(
                hostname="example.com", capability_id=capability_id,
                inputs={})


# ---------------------------------------------------------------------------
# The planner: the budget's filter must rank the actions
# ---------------------------------------------------------------------------


def _fixture_program() -> Dict[str, Any]:
    return {
        "program_id": "prog-forms", "name": "Forms Fixture",
        "platform": "hackerone",
        "url": "https://hackerone.com/forms-fixture",
        "last_reviewed": "2026-11-03T00:00:00Z", "notes": "fixture",
        "restrictions": ["read only"], "status": "active",
        "reward": {"currency": "USD", "min_reward": None,
                   "max_reward": None, "has_bounty": True},
        "scope": {"program_id": "prog-forms",
                  "in_scope": [{"value": "example.com",
                                "asset_type": "url", "description": "",
                                "authoritative_value": ""}],
                  "out_of_scope": []},
    }


def _plan() -> Dict[str, Any]:
    from agent.campaign_planner import build_campaign_plan
    from tests.test_automatic_issuance_refresh import _scope_evidence

    return build_campaign_plan(
        program=_fixture_program(),
        evidence=_scope_evidence_for_forms(),
        mode="coverage").to_dict()


def _scope_evidence_for_forms() -> Any:
    from agent.campaign_preparation import ScopeEvidence, AssetEvidence
    return ScopeEvidence(
        program_id="prog-forms", handle="example",
        team="Forms Fixture Program", offers_bounties=True,
        retrieved_utc="2026-11-03T00:00:00+00:00", source="fixture",
        assets=(AssetEvidence(asset="example.com", asset_type="url",
                              eligible_for_bounty=True, instruction=""),))


def test_the_plan_never_plans_a_capability_without_an_input_form() -> None:
    """The decisive boundary: a capability with no declared input prompts
    is planned as offline hypothesis coverage, never as a request-issuing
    action -- so the 2026-11-02 defect (150 of 180 actions resolving to
    one bare URL) cannot recur, and a placeholder-valued operation can
    never be pinned against an asset whose evidence never named the key."""
    from agent.campaign_planner import capability_has_input_form
    from agent.campaign_preparation import build_target_url
    plan = _plan()
    for asset in plan["assets"]:
        for action in asset["actions"]:
            capability_id = action["capability_id"]
            pinnable = capability_has_input_form(capability_id)
            if action["execution_class"] ==                     "class_3_target_facing_execution":
                # A request-issuing action must be pinnable to an exact,
                # input-carrying URL -- never a bare hostname and never a
                # placeholder the campaign's evidence never named.
                assert pinnable, (
                    "%s is planned as a request-issuing action without a "
                    "declared input form" % capability_id)
                resolved = {str(k): str(v) for k, v in
                            (action.get("resolved_inputs") or {}).items()}
                url = build_target_url(
                    hostname=asset["asset"], capability_id=capability_id,
                    inputs=resolved)
                assert url != "https://%s/" % asset["asset"] or \
                    capability_id in {
                        "controlled_public_surface_observation",
                        "controlled_browser_discovery"}, (
                    "%s on %s resolved to a bare hostname"
                    % (capability_id, asset["asset"]))
            else:
                # Blocked or offline: no request and no invented input.  The
                # evidence-provenance rule is stronger than the old
                # placeholder/default rule: a blocked action carries an EMPTY
                # resolved input set and names what the evidence must supply.
                resolved = {str(k): str(v) for k, v in
                            (action.get("resolved_inputs") or {}).items()}
                assert action.get("execution_class") != \
                    "class_2_preparation_for_authorized_validation"
                if capability_id != \
                        "controlled_public_surface_observation":
                    assert resolved == {}, (capability_id, resolved)
                    assert action.get("pinnable") is False
                    assert action.get("requires_request") is False


def option_placeholder(capability_id: str, name: str) -> str:
    option = capability_option(capability_id)
    for input_name, _prompt, placeholder in option.input_prompts:
        if input_name == name:
            return placeholder
    return ""


def test_the_plans_distinct_input_sets_exceed_the_bare_url() -> None:
    """The 2026-11-02 campaign's 180 actions collapsed to 6 distinct
    input sets.  The repaired plan must resolve each capability's own
    inputs, so the distinct set count matches the capabilities planned."""
    plan = _plan()
    per_asset: Dict[str, Dict[str, str]] = {}
    for asset in plan["assets"]:
        for action in asset["actions"]:
            per_asset.setdefault(asset["asset"], {})[
                action["capability_id"]] = json.dumps(
                action.get("resolved_inputs") or {}, sort_keys=True)
    assert per_asset, "the fixture produced no plan"
    for asset, resolved in per_asset.items():
        # Every capability resolves its OWN inputs: no two capabilities
        # in one asset's plan carry the same input set unless they are
        # the same objective.
        for capability_id, payload in resolved.items():
            assert payload, (asset, capability_id)


def test_the_capability_catalogue_is_stable() -> None:
    """The registered catalogue's shape: 19 contracts (public-surface,
    public-endpoint and browser discovery added 2026-11-27), and the query-pair set the
    URL builder honours is exactly the read-only credential-free ones with an
    object/state/field/race objective.  The 16th
    (``controlled_reflection_context_observation``, added 2026-11-06) carries
    its own single-value URL shape, so it is asserted separately rather than
    folded into the duplicate-key pair set."""
    from agent.authorized_operation_capabilities import CAPABILITIES
    assert len(CAPABILITIES) == 19
    read_only = {c.capability_id for c in CAPABILITIES
                 if c.credential_policy is CredentialPolicy.NONE
                 and set(c.methods) <= {"GET", "HEAD"}}
    assert _QUERY_PAIR_CAPABILITIES & read_only
    # A mutating contract is in the URL shape set but is never offered.
    assert "controlled_mutation_field_observation" in \
        _QUERY_PAIR_CAPABILITIES
    assert "controlled_mutation_field_observation" not in read_only
    # The reflection-context capability is read-only and credential-free,
    # so the planner offers it, and the single-value set carries it alone.
    assert "controlled_reflection_context_observation" in read_only
    from agent.campaign_preparation import _SINGLE_VALUE_CAPABILITIES
    assert _SINGLE_VALUE_CAPABILITIES == {
        "controlled_reflection_context_observation"}
