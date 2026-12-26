"""The reflection-context follow-up derivation.

The 2026-11-06 Reddit finding this module exists for: on
``developers.reddit.com``, two authorized requests differing only in a
query value produced ``content_length`` 358379 vs 358392 -- a difference of
exactly 13 bytes, which is exactly the length difference between the two
values (``notes`` = 5 characters, ``notes-bbh-distinct`` = 18).  The value
is therefore reflected VERBATIM into the response.

That establishes reflection.  It does not establish the reflection's
CONTEXT, and the context is what decides whether a reflected input is a
vulnerability: a value rendered into an HTML attribute or a script block
unquoted is an injection point, and the same value reflected into a
canonical link or an escaped text node is not.  This module derives the
one bounded request that can distinguish them.

What it derives, and the honest boundary it keeps:

* the derived capability is ``controlled_reflection_context_observation``
  (GET, ``max_requests=2``, credential-free) whose forbidden list includes
  "must not send a payload that executes on retrieval" -- the marker is a
  benign self-describing string, never an exploit;
* the baseline it is compared against is the campaign's OWN value
  differential (an executed, retained request), so the add costs one
  request, not two;
* the derivation is anchored on a length-MATCHING delta: only when the
  observed length change equals the input's own length difference does the
  campaign have evidence the value is echoed verbatim.  Without that, a
  marker observes a value the endpoint may simply ignore.

The derived action flows through the normal prepare → approve → issue →
execute path with every gate.  What it establishes is an observation, never
a claimed vulnerability: the response either renders the marker into a
structurally distinguishable position or it does not, and both are
recorded.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping

__all__ = ["derive_reflection_context_follow_up"]

#: The benign self-describing marker.  It is deliberately inert: a string
#: no execution context interprets, whose presence and length are the
#: facts the derived observation compares.  It is never a payload that
#: executes on retrieval -- the capability's own forbidden list says so.
MARKER_VALUE = "bbhrefmarker"


def _length_delta_matches(baseline: Mapping[str, Any],
                          probe: Mapping[str, Any]) -> bool:
    """Did the response's length change by exactly the input's difference?

    Two requests differing only in a query value, whose derived
    ``content_length`` differ by exactly the number of characters the
    values differ by, is evidence the value is echoed verbatim.  Anything
    else means the length changed for a reason the value does not explain
    (a different result count, a template branch), and a marker observes
    nothing the campaign has evidence for.
    """
    base_length = baseline.get("content_length")
    probe_length = probe.get("content_length")
    if not isinstance(base_length, int) or not isinstance(probe_length, int):
        return False
    observed = probe_length - base_length
    base_url = str(baseline.get("target_url", ""))
    probe_url = str(probe.get("target_url", ""))
    if base_url == probe_url:
        return False
    from urllib.parse import parse_qs, urlsplit

    try:
        base_query = parse_qs(urlsplit(base_url).query,
                              keep_blank_values=True)
        probe_query = parse_qs(urlsplit(probe_url).query,
                               keep_blank_values=True)
    except ValueError:
        return False
    # Compare the value occurrences, not the whole-query total.  A behavioral
    # duplicate-key follow-up changes the first occurrence and restores the
    # second to the baseline's first value; the reflected first occurrence can
    # explain the response delta even when the second occurrence's length also
    # changed.  Requiring the TOTAL input delta hid that real reflection.
    # Zero remains excluded: swapped or same-length substitutions establish no
    # reflection signal.
    for key in sorted(set(base_query) & set(probe_query)):
        base_values = base_query[key]
        probe_values = probe_query[key]
        if len(base_values) != len(probe_values):
            continue
        for base_value, probe_value in zip(base_values, probe_values):
            input_difference = len(probe_value) - len(base_value)
            if input_difference and observed == input_difference:
                return True
    return False


def derive_reflection_context_follow_up(state: Any, *, capability_id: str,
                                        ceiling: int) -> Dict[str, Any]:
    """Derive the marker request for every verbatim-reflecting endpoint.

    ``capability_id`` is the derived (reflection-context) capability;
    ``ceiling`` is that capability's contract request ceiling.

    Returns ``{derived, blocked_ceiling, no_delta}``.
    """
    from agent.campaign_scheduler import CoverageState

    reflected: List[Dict[str, Any]] = []
    for result in getattr(state, "differential_results", ()) or ():
        if str(result.get("kind", "")) != "value_differential":
            continue
        baseline = result.get("baseline") or {}
        probe = result.get("probe") or {}
        if not _length_delta_matches(baseline, probe):
            continue
        asset = str(result.get("asset", ""))
        if not asset:
            continue
        reflected.append({"asset": asset, "baseline": dict(baseline),
                          "probe": dict(probe)})

    plan_assets = {str(pa.get("asset", "")): pa
                   for pa in (state.plan.get("assets") or ())}
    derived: List[Dict[str, Any]] = []
    blocked_ceiling = 0
    remaining_by_asset: Dict[str, int] = {}
    for item in reflected:
        asset = item["asset"]
        plan_asset = plan_assets.get(asset)
        if plan_asset is None:
            continue
        actions = plan_asset.setdefault("actions", [])
        cap_key = "%s|%s" % (asset, capability_id)
        cap_spent = int((state.capability_requests or {}).get(cap_key, 0)
                        or 0)
        if asset not in remaining_by_asset:
            existing = [candidate for candidate in actions
                        if candidate.get("capability_id") == capability_id]
            remaining_by_asset[asset] = max(
                0, ceiling - cap_spent - len(existing))
        remaining = remaining_by_asset[asset]
        if cap_spent >= ceiling or remaining <= 0:
            blocked_ceiling += 1
            state.unresolved_transitions = state.unresolved_transitions + ({
                "edge_id": "", "asset": asset,
                "reason": ("the reflection-context contract ceiling (%d) is "
                           "already allocated to planned or executed operations; "
                           "excess evidence remains uncorrelated but no request "
                           "is derived" % ceiling),
                "capability_id": capability_id,
                "blocked_by": "capability_ceiling",
            },)
            continue
        from urllib.parse import parse_qs, urlsplit

        probe_url = str(item["probe"].get("target_url", ""))
        try:
            parts = urlsplit(probe_url)
            keys = [str(k) for k in
                    parse_qs(parts.query, keep_blank_values=True)]
        except ValueError:
            continue
        if not keys:
            continue
        query_key = keys[0]
        marker_inputs = {
            "query_key": query_key,
            "marker_value": MARKER_VALUE,
            "target_path": parts.path or "/",
        }
        already = None
        for candidate in actions:
            if candidate.get("capability_id") != capability_id:
                continue
            if candidate.get("stage") != "validation":
                continue
            if dict(candidate.get("resolved_inputs") or {}) == \
                    marker_inputs:
                already = candidate
                break
        if already is not None:
            continue
        unified = str(state.plan.get("research_protocol", "")) == \
            "multi-class-v1"
        parent_ids: List[str] = []
        if unified:
            from agent.multi_class_research import resolve_evidence_parent_ids
            for response in (item["baseline"], item["probe"]):
                for parent in resolve_evidence_parent_ids(
                        state.observations, asset=asset,
                        evidence_id=str(response.get("observation_digest", "")),
                        target_url=str(response.get("target_url", ""))):
                    if parent not in parent_ids:
                        parent_ids.append(parent)
        action = {
            "capability_id": capability_id,
            "objective": ("observe the rendering context of the value the "
                          "endpoint reflects on %s: one bounded benign "
                          "marker on the %s key" % (asset, query_key)),
            "execution_class": "class_3_target_facing_execution",
            "priority": len(actions),
            "expected_information_gain": 0.9,
            "expected_cost_requests": 1,
            "risk": "read-only observation",
            "prerequisites": (),
            "why_selected": (
                "the campaign's own value differential on this asset "
                "changed the response's content_length by exactly the "
                "input's own length difference, which is evidence the "
                "value is reflected verbatim; this request observes "
                "whether the endpoint renders it into a structurally "
                "distinguishable position, which is what decides whether "
                "a reflected input is an injection point"),
            "resolved_inputs": marker_inputs,
            "inputs_needed": [],
            "evidence_for": [],
            "selection_factors": {
                "reflection_context": {
                    "baseline_url": item["baseline"].get("target_url", ""),
                    "probe_url": probe_url,
                    "observed_length_delta": (
                        (item["probe"].get("content_length") or 0) -
                        (item["baseline"].get("content_length") or 0)),
                    "marker_value": MARKER_VALUE,
                    "ceiling": ceiling,
                    "spent_before_derivation": cap_spent,
                },
                "application_provenance": {
                    "source_evidence": str(
                        item["probe"].get("observation_digest", "")
                        or item["probe"].get("target_url", "")),
                    "extraction_method": "observed_value_differential",
                    "confidence": 0.8,
                    "eligibility_reason": (
                        "the campaign's own retained differential observed a "
                        "content-length change equal to the input length on "
                        "this exact path and query key"),
                }},
            "requires_request": True,
            "pinnable": True,
            "stage": "validation",
            "dependencies": tuple(parent_ids),
            "research_stage": "stage_a" if unified else "",
            "vulnerability_families": ["xss_reflection"] if unified else [],
            "applicability": {
                "applicable": True, "mode": "authorized_observation",
                "reason": "the length-matching value differential justifies one benign context marker",
            } if unified else {},
        }
        actions.append(action)
        derived.append(action)
        remaining_by_asset[asset] = remaining - 1
        for coverage in state.coverage:
            if coverage.asset != asset:
                continue
            coverage.state = CoverageState.PARTIALLY_ASSESSED.value
            coverage.note = ("a reflection-context observation was derived "
                             "from the verbatim value reflection the "
                             "campaign's own differential observed")
    # Every over-cap item was recorded in blocked_ceiling with its own sized
    # reason as it was encountered.  A second, post-loop overflow summary used
    # the last loop iteration's local state -- and crashed when the loop was
    # empty, which is the normal "no differential" result.
    return {"derived": len(derived),
            "blocked_ceiling": blocked_ceiling,
            "no_delta": 0 if reflected else 1}
