"""The planner half of the operator's credential flow.

The operator's 2026-11-06 requirement: when a campaign needs a credential,
it ASKS through the GUI and the operator fills the field.  The ask itself
lives in ``agent/campaign_scheduler`` (see
``tests/test_credential_reference_request_flow.py``); this file locks in the
planner's half, which is the part that decides whether the ask is reachable
at all.

The 2026-11-06 trace on the live Box BB chain_discovery campaign proved the
flow works up to the reference -- the campaign raised
``ireq-0851af1de9638930``, the operator filled the GUI field, no authority
was created and no request was spent -- and then stopped at the execution
half: preparation refuses a credentialed contract ("not offerable by this
workflow"), ``execute_authorized_operation`` hard-codes
``credential_reference=None``, the runner is called without
``authenticated_execution=``, and no credential-reference store reader
exists to carry the value into the process that issues the request.  All
four points are recorded in ``credential_execution_consumable``.

What this locks in:

* the planner's exclusion of gated capabilities is ONE named predicate, not
  a scattered comment, so the state of the feature is answerable by
  inspection;
* the predicate is currently False, so a campaign does not plan work it
  cannot execute (the live Box BB campaign spent all 8 assets on the
  preparation refusal before this was pinned down);
* when the predicate is turned on, a credential-gated read-only capability
  IS planned, ranks below every credential-free one, and carries its
  credential prerequisite in the plan record;
* the derived budget is UNCHANGED either way: ``offerable`` still bounds
  the budget from the credential-free capabilities, so planning a gated
  action widens no authorization boundary.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.campaign_planner as planner  # noqa: E402
from agent.authorized_operation_capabilities import (  # noqa: E402
    CAPABILITIES, CAPABILITY_INDEX, CredentialPolicy)
from agent.campaign_preparation import CandidateRow  # noqa: E402

OPENAPI = "controlled_openapi_schema_observation"
AUTHENTICATED = "controlled_authenticated_endpoint_observation"
GRAPHQL_SCHEMA = "controlled_graphql_schema_acquisition"

#: The planner's own credential-free GET/HEAD set -- the set that derives
#: the budget, and the set a gated capability must never outrank.
OFFERABLE = [c for c in CAPABILITIES
             if c.credential_policy is CredentialPolicy.NONE
             and set(c.methods) <= {"GET", "HEAD"}]


def _row(asset: str = "api.example.com") -> CandidateRow:
    return CandidateRow(
        asset=asset, asset_type="url", in_stored=True, in_current=True,
        eligible_for_bounty=True, restriction="", restriction_instruction="",
        selectable=True, reason="in the current published scope")


def _ranked() -> List[Dict[str, Any]]:
    rows = planner.rank_capabilities_for_asset(
        row=_row(), capabilities=CAPABILITIES, known={},
        per_action_requests=1)
    return [{"capability_id": contract.capability_id,
             "total": total,
             "factors": dict(factors),
             "explanation": explanation}
            for total, contract, factors, explanation in rows]


def test_the_predicate_is_backed_by_the_four_points_it_claims() -> None:
    """The feature's state is answerable by inspection, not by archaeology.

    The predicate is a CLAIM about the execution path, and each claim is a
    checkable fact in the code it names.  If any half of the wiring is
    reverted while the predicate stays True, this test fails and says which
    one -- a campaign would otherwise plan a credential-gated operation it
    cannot execute, which is exactly the Box BB failure mode.
    """
    import inspect
    from agent import campaign_preparation as preparation
    assert planner.credential_execution_consumable() is True
    # 1. offerable no longer excludes a credentialed contract.
    option = preparation.capability_option(OPENAPI)
    assert option is not None and option.offerable is True, (
        "capability_options() still refuses the credential-gated contract")
    # 2. execute_authorized_operation takes a credential reference and binds it.
    signature = inspect.signature(preparation.execute_authorized_operation)
    assert "credential_reference" in signature.parameters, (
        "execute_authorized_operation no longer accepts the operator's "
        "credential reference")
    source = inspect.getsource(preparation.execute_authorized_operation)
    assert "credential_reference=None" not in source, (
        "the LiveAuthorization is built with a hard-coded None again")
    # 3. the runner call passes the authenticated execution lease.
    assert "authenticated_execution=" in source, (
        "the LiveValidationRunner.run call lost authenticated_execution=")
    # 4. a credential reference store reader exists and is used.
    from agent import credential_reference_store as store
    assert hasattr(store, "CredentialReferenceStore")
    lease_source = inspect.getsource(preparation._authenticated_lease_for)
    assert "CredentialReferenceStore" in lease_source, (
        "the lease is not built from the operator's credential store")


def test_a_gated_capability_is_planned_and_ranks_last() -> None:
    """The live-Box-BB failure mode, inverted: the flow is now reachable.

    Planning a gated capability when the campaign CAN execute one is the
    whole point of the operator's GUI credential flow -- and the ranking
    still puts it behind every credential-free capability, so the campaign
    does the free work first and only then asks.
    """
    included = {r["capability_id"] for r in _ranked()}
    assert OPENAPI in included, (
        "the credential-gated schema observation is not planned, so no "
        "campaign can ever ask for the operator's credential")
    assert AUTHENTICATED in included
    gated = next(r for r in _ranked() if r["capability_id"] == OPENAPI)
    assert gated["factors"]["factors"]["prerequisite_satisfaction"] == 0.0, (
        "the credential prerequisite must stay UNSATISFIED in the plan: the "
        "campaign does not invent the operator's credential reference")
    free_totals = [r["total"] for r in _ranked()
                   if r["capability_id"] in
                   {c.capability_id for c in OFFERABLE}]
    assert free_totals and gated["total"] < min(free_totals), (
        "a credential-gated capability outranks a free one; the campaign "
        "would ask for the credential before doing the work it can do now "
        "(%s vs %s)" % (gated["total"], min(free_totals)))
    assert "credential" in gated["explanation"].lower()


def test_mutating_and_post_capabilities_stay_excluded() -> None:
    """The credential work never widens the transport."""
    included = {r["capability_id"] for r in _ranked()}
    assert GRAPHQL_SCHEMA not in included, (
        "a POST capability was ranked by the read-only ranking")
    for capability_id in included:
        contract = CAPABILITY_INDEX[capability_id]
        assert set(contract.methods) <= {"GET", "HEAD"}


def test_the_derived_budget_is_unchanged_either_way() -> None:
    """Planning a gated action widens no authorization boundary.

    ``build_automatic_plan`` derives the campaign budget from the
    credential-free ``offerable`` set whether or not the gated capabilities
    are ranked, so the budget a campaign may spend is identical.
    """
    with_free_only = planner.derive_policy_budget(
        program={}, capabilities=[
            {"max_requests": c.max_requests} for c in OFFERABLE],
        eligible_asset_count=1)
    with_gated_too = planner.derive_policy_budget(
        program={}, capabilities=[
            {"max_requests": c.max_requests}
            for c in CAPABILITIES if set(c.methods) <= {"GET", "HEAD"}],
        eligible_asset_count=1)
    assert with_free_only.per_action_requests == \
        with_gated_too.per_action_requests
    assert with_free_only.campaign_total_requests == \
        with_gated_too.campaign_total_requests
