"""The differential-binding follow-up derivation.

The contract ``controlled_duplicate_binding_differential`` declares TWO
requests on the same canonical target with the two query occurrences
swapped.  The campaign's first pass already made the baseline request
(the duplicate-parameter observation that completed with a retained
derived response observation).  This module derives the SWAPPED second
request for every anchor asset, which completes the contract's pair and
gives the differential pass its comparable second observation.

The derived action flows through the normal prepare, approve, issue and
execute path.  The comparison itself is performed by the differential
pass in the scheduler, which is the honest contract:

* a positional binding yields SAME (the two responses are identical in
  every derived fact);
* a value-dependent binding yields a DELTA on a derived fact;
* both are observations; neither is a claimed finding.

This module derives and records.  It never executes, never widens scope,
and never raises the contract's request ceiling.
"""

from __future__ import annotations

from typing import Any, Dict, List

__all__ = ["derive_differential_follow_up"]


def derive_differential_follow_up(state: Any, *, capability_id: str,
                                  ceiling: int, spec_capability: str
                                  ) -> Dict[str, Any]:
    """Derive the swapped second request for every eligible anchor asset.

    ``capability_id`` is the derived (differential) capability;
    ``spec_capability`` is the first-pass capability whose declared
    inputs give the baseline ordering; ``ceiling`` is the derived
    capability's contract ceiling.

    Returns ``{derived, blocked_ceiling, no_anchor}``.
    """
    from agent.campaign_scheduler import CoverageState

    plan_assets = state.plan.get("assets") or ()
    actions_added: List[Dict[str, Any]] = []
    blocked_ceiling = 0
    no_anchor = 0
    for plan_asset in plan_assets:
        asset = str(plan_asset.get("asset", ""))
        actions = plan_asset.setdefault("actions", [])
        # The baseline ordering comes from the campaign's own first-pass
        # action on this asset with the spec capability.
        base = None
        for candidate in actions:
            if candidate.get("capability_id") != spec_capability:
                continue
            if not candidate.get("pinnable"):
                continue
            if candidate.get("stage"):
                continue
            base = candidate
            break
        if base is None:
            continue
        base_inputs = dict(base.get("resolved_inputs") or {})
        first_value = str(base_inputs.get("first_value", ""))
        second_value = str(base_inputs.get("second_value", ""))
        if not first_value or not second_value:
            continue
        # The anchor: a completed first-pass request on the SAME key and
        # path that retained a derived response observation.  The pair
        # compares the same endpoint behaviour, whatever capability
        # carried the baseline request.
        anchor_found = False
        anchor_observation_id = ""
        for observation in state.observations:
            if observation.asset != asset:
                continue
            if observation.kind != "observation":
                continue
            detail = observation.detail or {}
            if detail.get("execution_class") != \
                    "class_3_target_facing_execution":
                continue
            if int(observation.request_cost or 0) <= 0:
                continue
            # The key and path may come from the observation's own
            # recorded inputs, or from the plan's declared first-pass
            # action for the same (asset, capability) -- which is the
            # very operation this observation records.  Either way the
            # pair compares this asset's own baseline ordering.
            candidate_inputs = detail.get("resolved_inputs") or \
                dict(base_inputs)
            if str(candidate_inputs.get("query_key", "")) != \
                    str(base_inputs.get("query_key", "")):
                continue
            if str(candidate_inputs.get("target_path", "")) != \
                    str(base_inputs.get("target_path", "")):
                continue
            anchor_found = True
            anchor_observation_id = str(observation.observation_id)
            break
        if not anchor_found:
            no_anchor += 1
            state.unresolved_transitions = state.unresolved_transitions + \
                _entry(asset, "the differential binding pair's baseline "
                             "request has not completed with retained "
                             "evidence for %s; the second request is not "
                             "derived until it has a comparison baseline"
                             % asset)
            continue
        cap_key = "%s|%s" % (asset, capability_id)
        cap_spent = int((state.capability_requests or {}).get(cap_key, 0)
                        or 0)
        if cap_spent >= ceiling:
            blocked_ceiling += 1
            state.unresolved_transitions = state.unresolved_transitions + \
                _entry(asset, "the capability contract's ceiling (%d "
                             "request(s)) is already consumed for %s; the "
                             "differential pair is complete and its "
                             "comparison is recorded" % (ceiling, asset))
            continue
        swapped = {
            "query_key": str(base_inputs.get("query_key", "")),
            "first_value": second_value,
            "second_value": first_value,
            "target_path": str(base_inputs.get("target_path", "/")),
        }
        already = None
        for candidate in actions:
            if candidate.get("stage") != "validation":
                continue
            if candidate.get("capability_id") != capability_id:
                continue
            if dict(candidate.get("resolved_inputs") or {}) == swapped:
                already = candidate
                break
        if already is not None:
            continue
        unified = str(state.plan.get("research_protocol", "")) == \
            "multi-class-v1"
        validation_action = {
            "capability_id": capability_id,
            "objective": (
                "complete the differential binding pair for %s: the "
                "second request with the two query occurrences swapped"
                % asset),
            "execution_class": "class_3_target_facing_execution",
            "priority": len(actions),
            "expected_information_gain": 0.8,
            "expected_cost_requests": 1,
            "risk": "read-only observation",
            "prerequisites": (),
            "why_selected": (
                "the first pass's request for this asset completed with a "
                "retained derived response observation; the swapped "
                "second request completes the contract two-request pair "
                "and the differential comparison asserts whether the "
                "binding is positional or value-dependent"),
            "resolved_inputs": swapped,
            "inputs_needed": [],
            "evidence_for": [],
            "selection_factors": {
                "differential_pair": {
                    "baseline_inputs": base_inputs,
                    "swapped_inputs": swapped,
                    "ceiling": ceiling,
                    "spent_before_derivation": cap_spent,
                }},
            "requires_request": True,
            "pinnable": True,
            "stage": "validation",
            "dependencies": ((anchor_observation_id,) if unified else ()),
            "research_stage": "stage_a" if unified else "",
            "vulnerability_families": ["parameter_pollution"] if unified else [],
            "applicability": {
                "applicable": True, "mode": "authorized_observation",
                "reason": "the executed baseline justifies the swapped binding observation",
            } if unified else {},
        }
        actions.append(validation_action)
        actions_added.append(validation_action)
        for coverage in state.coverage:
            if coverage.asset != asset:
                continue
            coverage.state = CoverageState.PARTIALLY_ASSESSED.value
            coverage.note = (
                "the differential binding pair's swapped second request "
                "was derived from the first request's retained response "
                "observation")
    return {"derived": len(actions_added),
            "blocked_ceiling": blocked_ceiling,
            "no_anchor": no_anchor}


def _entry(asset: str, reason: str) -> tuple:
    return ({"edge_id": "", "asset": asset, "reason": reason},)
