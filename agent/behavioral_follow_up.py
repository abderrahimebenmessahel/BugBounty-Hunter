"""The behavioral follow-up derivation: a distinct vulnerability class.

The 2026-11-02 mission's priorities 3 and 4 ask for input discovery
beyond parameter-order permutations, and for security-testing
capabilities that cover DISTINCT vulnerability classes rather than merely
response differences.

This module derives the second request for a behavior the retained
derived evidence already named -- a redirect whose destination came from
a client-supplied URL, a CSRF form's token binding, an access decision's
identity binding, an error payload's disclosure.  The capability it
targets is the campaign's own ``controlled_evidence_parameter_observ-
ation`` (``max_requests=1``, GET, credential-free), which observes
whether the same key on the same path behaves differently for a
different value -- the honest form of the test.

It derives from the campaign's durable response observations, so:

* a candidate names the observation that revealed the behavior, and the
  second request is derived only for an anchor whose baseline completed
  with retained evidence;
* a value is never invented: the second value is the baseline's own
  value with a distinguishing suffix, which is the input under test and
  is recorded in resolved_inputs for the operator's exact approval;
* the capability's 1-request ceiling binds, the campaign's budget binds,
  and the derivation costs no request itself.

The derived action flows through the normal prepare → approve → issue →
execute path with every gate.  What it establishes is an observation,
never a claimed finding: the second response either distinguishes the
behavior or it does not, and both are recorded.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional

__all__ = ["derive_behavioral_follow_up"]

#: The behavior class → the capability the second observation runs as,
#: and the distinguishing value suffix.  Every class maps to the
#: campaign's evidence-parameter observation, which is the registered,
#: read-only, credential-free way to observe whether the same key on
#: the same path behaves differently for a different value.
_BEHAVIOR_TO_CAPABILITY: Dict[str, str] = {
    "open_redirect": "controlled_evidence_parameter_observation",
    "reflection": "controlled_evidence_parameter_observation",
    "parameter_binding": "controlled_evidence_parameter_observation",
    "csrf_binding": "controlled_evidence_parameter_observation",
    "authorization_binding": "controlled_evidence_parameter_observation",
    "error_disclosure": "controlled_evidence_parameter_observation",
}

#: The distinguishing value appended to the baseline.  It is deliberately
#: inert and self-describing: it changes the input under test without
#: introducing a marker that could be confused with an attack string,
#: and the differential comparison can name it exactly.
_VALUE_SUFFIX = "-bbh-distinct"


def _distinct_value(baseline_value: str) -> str:
    """The second request's value: the baseline's own value, distinguished.

    A value the observation itself passed is evidence; an invented one is
    not.  A baseline with no value (a bare key) gets the suffix alone,
    so the second request still carries a distinguishable value.
    """
    return (baseline_value or "") + _VALUE_SUFFIX


def derive_behavioral_follow_up(state: Any, *, data_dir: Any,
                                capability_id: str,
                                ceiling: int) -> Dict[str, Any]:
    """Derive a second observation for every behavior the evidence named.

    ``data_dir`` is the campaign tree the retained response observations
    live under; ``capability_id`` is the capability the derived
    observation runs as; ``ceiling`` is that capability's contract
    request ceiling.

    Returns ``{derived, blocked_ceiling, no_behavior}``.
    """
    from agent.behavioral_input_discovery import discover_behavioral_inputs
    from agent.campaign_scheduler import CoverageState

    assets = [str(c.asset) for c in state.coverage] or \
        [str(a.get("asset", "")) for a in (state.plan.get("assets") or ())]
    try:
        discovered = discover_behavioral_inputs(
            data_dir=data_dir, program_id=str(state.program_id),
            assets=assets)
    except Exception:  # noqa: BLE001 - the derivation never fails a pass
        return {"derived": 0, "blocked_ceiling": 0, "no_behavior": 0,
                "reason": "the behavioral discovery read nothing usable"}

    # Only THIS campaign's observations may justify a follow-up.  The durable
    # studio tree can hold response observations from earlier campaigns on the
    # same program; one carried a generic ``search``/``files`` query and
    # derived a follow-up for a clean campaign whose own response named no
    # parameter at all.  A candidate whose source digest is not in the current
    # state's observations is historical evidence, not this campaign's input.
    current_digests = set()
    current_pairs = set()
    for observation in state.observations:
        detail = observation.detail or {}
        response = detail.get(
            "response_observation") or {}
        if isinstance(response, Mapping):
            for key in ("observation_digest", "request_id"):
                value = str(response.get(key, "") or "")
                if value:
                    current_digests.add(value)
        if observation.observation_id:
            current_digests.add(str(observation.observation_id))
        resolved = detail.get("resolved_inputs") or {}
        if isinstance(resolved, Mapping):
            path = str(resolved.get("target_path", "") or "")
            key = str(resolved.get("query_key", "") or "")
            if path and key:
                current_pairs.add((path, key))
        target_url = str(detail.get("target_url", "") or "")
        if target_url:
            from urllib.parse import parse_qs, urlsplit
            try:
                parts = urlsplit(target_url)
                path = parts.path or "/"
                for key in parse_qs(parts.query,
                                    keep_blank_values=True):
                    if key:
                        current_pairs.add((path, key))
            except ValueError:
                pass
    for asset in list(discovered):
        filtered = []
        for candidate in discovered[asset]:
            if isinstance(candidate, Mapping):
                observation_id = candidate.get("observation_id", "")
                source_digest = candidate.get("source_digest", "")
                target_path = str(candidate.get("target_path", "") or "")
                query_key = str(candidate.get("query_key", "") or "")
            else:
                observation_id = getattr(candidate, "observation_id", "")
                source_digest = getattr(candidate, "source_digest", "")
                target_path = str(getattr(candidate, "target_path", "") or "")
                query_key = str(getattr(candidate, "query_key", "") or "")
            if str(observation_id) in current_digests or \
                    str(source_digest) in current_digests or \
                    (target_path, query_key) in current_pairs:
                filtered.append(candidate)
        discovered[asset] = filtered

    plan_assets = {str(pa.get("asset", "")): pa
                   for pa in (state.plan.get("assets") or ())}
    derived: List[Dict[str, Any]] = []
    blocked_ceiling = 0
    no_behavior = 0
    for asset in sorted(discovered):
        candidates = discovered.get(asset) or []
        if not candidates:
            no_behavior += 1
            state.unresolved_transitions = state.unresolved_transitions + \
                _entry(asset, "no completed first-pass observation retained "
                              "derived evidence for %s; a behavioral "
                              "follow-up has no baseline to compare "
                              "against" % asset)
            continue
        plan_asset = plan_assets.get(asset)
        if plan_asset is None:
            continue
        actions = plan_asset.setdefault("actions", [])
        # The anchor: a completed first-pass request on this asset that
        # retained derived evidence.  Without one there is no baseline to
        # compare a different value against.
        #
        # The anchor is the DURABLE fact, not the step's classification.
        # A redirect whose destination is observed is retained evidence
        # like any other -- but the execution path classified every 3xx as
        # ``inconclusive`` (the transport refused to follow it), so a
        # ``kind == "observation"`` filter excluded exactly the responses
        # that carry the open-redirect behaviour.  The live Insightly
        # campaign had a 302 with a captured ``Location`` and a derived
        # ``redirect_target`` marker and could still not derive an
        # open_redirect follow-up for it.  So the anchor reads what the
        # asset's own prepared root actually retained.
        anchor = None
        for observation in state.observations:
            if observation.asset != asset:
                continue
            detail = observation.detail or {}
            if detail.get("execution_class") != \
                    "class_3_target_facing_execution":
                continue
            if int(observation.request_cost or 0) <= 0:
                continue
            if observation.kind == "observation":
                anchor = observation
                break
            # An inconclusive step can still have retained a durable
            # derived observation: check the root's own record.
            root = _approved_root(state, asset)
            if root is not None and _root_retained_observation(root):
                anchor = observation
                break
        if anchor is None:
            no_behavior += 1
            state.unresolved_transitions = state.unresolved_transitions + \
                _entry(asset, "no completed first-pass observation retained "
                              "derived evidence for %s; a behavioral "
                              "follow-up has no baseline to compare "
                              "against" % asset)
            continue
        # One derived observation per asset: the capability's ceiling is
        # one request, so the most specific behavior class the evidence
        # named is the one the request tests.  The ordering is the
        # behavior vocabulary's own severity of specificity, so the same
        # evidence always derives the same action.
        chosen = _most_specific(candidates)
        target_capability = _BEHAVIOR_TO_CAPABILITY.get(
            chosen.get("behavior_class", ""), capability_id)
        cap_key = "%s|%s" % (asset, target_capability)
        cap_spent = int((state.capability_requests or {}).get(cap_key, 0)
                        or 0)
        if cap_spent >= ceiling:
            blocked_ceiling += 1
            continue
        baseline_value = str(chosen.get("baseline_value", ""))
        swapped = {
            "query_key": str(chosen.get("query_key", "")),
            "first_value": _distinct_value(baseline_value),
            "second_value": baseline_value or _distinct_value(""),
            "target_path": str(chosen.get("target_path", "/")),
        }
        already = None
        for candidate in actions:
            if candidate.get("stage") != "validation":
                continue
            if candidate.get("capability_id") != target_capability:
                continue
            if candidate.get("behavior_class") != \
                    chosen.get("behavior_class"):
                continue
            if dict(candidate.get("resolved_inputs") or {}) == swapped:
                already = candidate
                break
        if already is not None:
            continue
        unified = str(state.plan.get("research_protocol", "")) == \
            "multi-class-v1"
        parent_ids = ()
        families = []
        if unified:
            from agent.multi_class_research import (
                BEHAVIOR_FAMILIES, resolve_evidence_parent_ids)
            families = ["parameter_pollution"]
            behavior_family = BEHAVIOR_FAMILIES.get(
                str(chosen.get("behavior_class", "")))
            if behavior_family and behavior_family not in families:
                families.append(behavior_family)
            parent_ids = resolve_evidence_parent_ids(
                state.observations, asset=asset,
                evidence_id=str(chosen.get("observation_id", "")),
                source_digest=str(chosen.get("source_digest", "")))
        validation_action = {
            "capability_id": target_capability,
            "objective": ("observe the %s behavior the retained evidence "
                          "named on %s: the same %s key on %s with a "
                          "distinguishing value"
                          % (chosen.get("behavior_class", ""), asset,
                             swapped["query_key"], swapped["target_path"])),
            "execution_class": "class_3_target_facing_execution",
            "priority": len(actions),
            "expected_information_gain": 0.85,
            "expected_cost_requests": 1,
            "risk": "read-only observation",
            "prerequisites": (),
            "why_selected": (
                "the retained response observation for this asset names "
                "the %s behavior (%s) with a retained derived record; "
                "this request observes whether the behavior depends on "
                "the query value, which is what distinguishes a real "
                "vulnerability class from a response difference"
                % (chosen.get("behavior_class", ""),
                   chosen.get("behavior", ""))),
            "resolved_inputs": swapped,
            "inputs_needed": [],
            "evidence_for": [],
            "selection_factors": {
                "behavioral_follow_up": {
                    "behavior": chosen.get("behavior", ""),
                    "behavior_class": chosen.get("behavior_class", ""),
                    "what_it_tests":
                        chosen.get("what_the_second_observation_tests",
                                   ""),
                    "anchor_observation": chosen.get("observation_id",
                                                      ""),
                    "source_digest": chosen.get("source_digest", ""),
                    "baseline_status_code":
                        chosen.get("status_code", 0),
                    "ceiling": ceiling,
                    "spent_before_derivation": cap_spent,
                },
                "application_provenance": {
                    "source_evidence": str(
                        chosen.get("observation_id", "")
                        or chosen.get("source_digest", "")),
                    "extraction_method": "retained_response_behavior",
                    "confidence": 0.75,
                    "eligibility_reason": (
                        "the retained response named this behavior on the "
                        "same application path and query key; the follow-up "
                        "uses that exact evidence"),
                }},
            "requires_request": True,
            "pinnable": True,
            "stage": "validation",
            "behavior_class": chosen.get("behavior_class", ""),
            "dependencies": parent_ids,
            "research_stage": "stage_a" if unified else "",
            "vulnerability_families": families,
            "applicability": {
                "applicable": True, "mode": "authorized_observation",
                "reason": "the retained response named this exact behavior and input",
            } if unified else {},
        }
        actions.append(validation_action)
        derived.append(validation_action)
        for coverage in state.coverage:
            if coverage.asset != asset:
                continue
            coverage.state = CoverageState.PARTIALLY_ASSESSED.value
            coverage.note = ("a behavioral follow-up was derived from the "
                             "retained response observation's named %s "
                             "behavior" % chosen.get("behavior_class", ""))
    return {"derived": len(derived),
            "blocked_ceiling": blocked_ceiling,
            "no_behavior": no_behavior}


#: The behavior classes in the order the derivation prefers: the two
#: classes that name an input-dependent behavior (a destination derived
#: from the request, a value reflected into the response) are more
#: specific than a generic document or error, which any endpoint
#: produces.
_CLASS_ORDER = ("open_redirect", "csrf_binding", "authorization_binding",
                "parameter_binding", "reflection", "error_disclosure")


def _approved_root(state: Any, asset: str) -> Optional[str]:
    """The prepared root one of this asset's approved operations named."""
    for approval in getattr(state, "approvals", ()) or ():
        if str(approval.get("asset", "")) != asset:
            continue
        root = str((approval.get("operation") or {}).get("root", "") or "")
        if root:
            return root
    return None


def _root_retained_observation(root: str) -> bool:
    """Did this prepared root retain at least one derived observation?

    The execution path persists the derived facts under the root whether
    or not the campaign's own step classification read them, so this is
    the durable answer to "did the request retain evidence".
    """
    from pathlib import Path as _Path

    directory = _Path(str(root or "")) / "response_observations"
    if not directory.is_dir():
        return False
    return any(directory.glob("*.json"))


def _most_specific(candidates: List[Mapping[str, Any]]
                   ) -> Dict[str, Any]:
    """The one candidate the request tests: the most specific behavior.

    The candidate set is the campaign's own evidence, and the ordering is
    fixed, so the same evidence always derives the same action.  A
    behavior class the derivation does not map to a capability is left to
    the caller's honest unresolved recording rather than forced.
    """
    for wanted in _CLASS_ORDER:
        for candidate in candidates:
            if str(candidate.get("behavior_class", "")) == wanted:
                return dict(candidate)
    return dict(candidates[0])


def _entry(asset: str, reason: str) -> tuple:
    return ({"edge_id": "", "asset": asset, "reason": reason},)
