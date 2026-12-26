"""Turn a demonstrated chain into a CANDIDATE finding with a reproduction recipe.

A demonstrated chain is the strongest thing the campaign's own evidence can
support: every hop is backed by a retained, cost-bearing observation.  What it
is NOT is a verified vulnerability.  The operator's standing rule is that a
vulnerability is not claimed without independent, reproducible evidence -- so
this module produces the thing that makes independent reproduction possible,
and refuses to produce the claim.

A candidate finding states:

* **what the campaign's own evidence establishes**, in the campaign's terms and
  nothing more.  The wording names the observation, not a vulnerability class;
* **the evidence** -- the observation ids, the authorization ids and the
  response digests that back it, so a reviewer can read the bytes rather than
  the conclusion;
* **the exact reproduction recipe** -- every operation an independent party
  would re-run: asset, capability, target URL, method, the credential reference
  NAME (never a value), and the two outcomes to compare;
* **what would refute it** -- the establishing capability contract's own
  fail-closed conditions, so a reviewer knows what an attempt to disprove it
  would show.

``independently_validated`` is ALWAYS False here.  Independent validation is a
separate pass that re-runs the recipe and records its own outcome; nothing in
this code sets the flag, because a campaign validating its own finding in the
same breath is not independent validation.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

#: The status vocabulary a candidate finding can carry.  ``confirmed`` is in
#: the list because a REPRODUCTION pass sets it -- never this derivation.
STATUS_CANDIDATE = "candidate"
STATUS_CONFIRMED = "confirmed"
STATUS_REFUTED = "refuted"


def derive_candidate_finding(*, chain: Mapping[str, Any],
                             observations: Sequence[Mapping[str, Any]],
                             authorizations: Sequence[Mapping[str, Any]],
                             campaign_id: str = "",
                             program_id: str = "",
                             ) -> Optional[Dict[str, Any]]:
    """One demonstrated chain as a candidate finding, or None.

    Returns None when the chain is not fully demonstrated: a chain with an
    undemonstrated hop is a hypothesis, and promoting it to a candidate would
    report a suspicion as a lead.
    """
    transitions = [dict(t) for t in (chain.get("transitions") or ())]
    if not transitions or not chain.get("status") == "demonstrated":
        return None
    if not all(t.get("demonstrated") for t in transitions):
        return None

    # The evidence: the observations the chain's evidence refs name.
    by_id = {str(o.get("observation_id", "")): o for o in observations}
    refs: List[str] = []
    for transition in transitions:
        for ref in transition.get("evidence_refs") or ():
            if str(ref) in by_id and str(ref) not in refs:
                refs.append(str(ref))
    if not refs:
        return None

    supporting = [dict(by_id[ref]) for ref in refs]
    # Defense in depth: a malformed chain or a producer that omitted its
    # evidence facts must not create a non-reproducible candidate.  Every
    # cited record is an executed, cost-bearing observation with the facts an
    # independent party needs.  Credential references are required only for
    # capabilities whose own contract is AUTHORIZED_INPUT_ONLY; credential-free
    # observations must not invent one.
    for observation in supporting:
        if str(observation.get("kind", "")) != "observation":
            return None
        try:
            if int(observation.get("request_cost", 0) or 0) <= 0:
                return None
        except (TypeError, ValueError):
            return None
        required = ("authorization_id", "target_url", "method",
                    "body_digest")
        if any(not str(observation.get(field, "") or "").strip()
               for field in required):
            return None
        status = str(observation.get("response_status", "") or "").strip()
        if not status or status == "0":
            return None
        try:
            status_code = int(status)
        except (TypeError, ValueError):
            return None
        if status_code < 100 or status_code >= 400:
            # A transport, rate-limit or HTTP error response is retained
            # evidence but not comparable application behaviour.  The
            # independent-reproduction comparator applies this same boundary;
            # deriving a candidate first would present a 404 as an actionable
            # lead that the later pass must immediately refuse.
            return None
        reference = str(observation.get("credential_reference", "")
                        or "").strip()
        if reference:
            # Presence is not opacity: Bearer/Cookie/token= material must
            # never be serialized as a reference, for either a credentialed
            # or credential-free capability.  The validator's error does not
            # echo the rejected value, and we do not log it here either.
            from agent.credential_boundary import (
                CredentialBoundaryError, validate_opaque_credential_reference)
            try:
                validate_opaque_credential_reference(reference)
            except CredentialBoundaryError:
                return None
        contract = _contract_of(str(observation.get("capability_id", "")))
        policy = getattr(contract, "credential_policy", None)
        if str(getattr(policy, "value", policy) or "") == \
                "authorized_input_only" and not reference:
            return None

    # A candidate is a security-relevant difference.  Two preconditions are
    # now structural:
    #   * every cited observation must name the application provenance of its
    #     own request (which authorized response named the path and input),
    #     so a placeholder probe can never become a finding; and
    #   * the normalized response content must actually differ.  Raw length or
    #     digest deltas alone (a nonce, a timestamp, a marketing bundle) are
    #     not a difference, and a single observation is a baseline rather than
    #     a comparison.
    if len(supporting) < 2:
        return None
    normalized: List[str] = []
    for observation in supporting:
        provenance = observation.get("application_provenance")
        if not isinstance(provenance, Mapping) or \
                not str(provenance.get("source_evidence", "")).strip():
            return None
        value = str(observation.get("normalized_body_digest", "") or "")
        if not value.strip():
            return None
        normalized.append(value)
    if len(set(normalized)) < 2:
        return None

    # The observation's authorization must be one of the approved operation
    # authorizations, not a foreign id that merely appears in evidence.
    auth_ids = {str(a.get("auth_id", "") or "").strip()
                for a in authorizations
                if str(a.get("auth_id", "") or "").strip()}
    if not auth_ids or any(str(o.get("authorization_id", "") or "").strip()
                           not in auth_ids for o in supporting):
        return None
    used_authorizations = sorted(
        str(o.get("authorization_id", "")) for o in supporting
        if str(o.get("authorization_id", "")) in auth_ids)

    comparison = _comparison_for(supporting)
    if any(str(t.get("edge_type", "")) == "principal_differential"
           for t in transitions) and \
            comparison.get("type") != "principal_differential_v1":
        # Two executed observations can establish a RELATIONSHIP without
        # establishing a differential.  If their normalized evidence is
        # indistinguishable (or incomplete), there is no deterministic
        # reproduction question and therefore no actionable candidate.
        return None

    # The claim is what the evidence establishes, named as an observation.
    claim = _claim_for(chain, supporting)

    # The recipe: every operation an independent party re-runs.
    recipe = _recipe_for(transitions, supporting)

    return {
        "schema_version": "bbh-candidate-finding-v1",
        "finding_id": "finding-" + _digest(
            "|".join([program_id, campaign_id, claim]
                     + [str(r) for r in refs])),
        "campaign_id": campaign_id, "program_id": program_id,
        "chain_id": str(chain.get("chain_id", "")),
        "status": STATUS_CANDIDATE,
        "independently_validated": False,
        "claim": claim,
        "impact": str(chain.get("impact", "")),
        "title": str(chain.get("title", "")),
        "hops": len(transitions),
        "evidence": [{
            "observation_id": ref,
            "asset": str(by_id[ref].get("asset", "")),
            "capability_id": str(by_id[ref].get("capability_id", "")),
            "authorization_id": str(by_id[ref].get("authorization_id", "")),
            "response_status": str(by_id[ref].get("response_status", "")),
            "body_digest": str(by_id[ref].get("body_digest", "")),
            "normalized_body_digest": str(
                by_id[ref].get("normalized_body_digest", "")),
            "body_length": int(by_id[ref].get("body_length", 0) or 0),
            "target_url": str(by_id[ref].get("target_url", "")),
            "target_inputs": dict(by_id[ref].get("target_inputs") or {}),
            "application_provenance": dict(
                by_id[ref].get("application_provenance") or {}),
            "method": str(by_id[ref].get("method", "GET")),
        } for ref in refs],
        "authorizations_used": used_authorizations,
        "comparison": comparison,
        "verification_eligibility": ({
            "eligible": bool(comparison.get(
                "eligible_for_reproduction")),
            "status": ("awaiting_second_context"
                       if comparison.get("eligible_for_reproduction")
                       else "verification_blocked"),
            "reason": str(comparison.get("eligibility_reason", "")
                          or comparison.get("reason", "")
                          or "no deterministic independent-reproduction "
                             "comparator is registered for this evidence "
                             "chain"),
        }),
        "reproduction": recipe,
        "what_would_refute": _refutations_for(chain, supporting),
        "provenance": "the campaign's own retained evidence",
        "verified_by": [],          # empty until an independent pass runs
        "notes": ("a candidate finding is a reproduction recipe and the "
                  "evidence it came from; it is NOT a verified vulnerability"),
    }


def candidate_evidence_is_comparable(candidate: Mapping[str, Any]) -> bool:
    """Every cited response must be comparable application evidence."""
    evidence = candidate.get("evidence") or ()
    if not isinstance(evidence, Sequence) or not evidence:
        return False
    for item in evidence:
        if not isinstance(item, Mapping):
            return False
        try:
            status = int(str(item.get("response_status", "")).strip())
        except (TypeError, ValueError):
            return False
        if status < 100 or status >= 400:
            return False
    return True


def reconcile_candidate_findings(
        existing: Sequence[Mapping[str, Any]],
        supported_ids: Sequence[str]) -> tuple[Dict[str, Any], ...]:
    """Keep current, comparable candidates plus independently evaluated history.

    A candidate that the current chain analysis no longer derives is stale
    when it was never evaluated.  A candidate with a verification outcome is
    historical evidence and cannot be erased by a later derivation change.
    Unverified candidates also fail reconciliation if their own saved evidence
    contains a transport, rate-limit or HTTP error response.
    """
    supported = {str(item) for item in supported_ids}
    kept: List[Dict[str, Any]] = []
    for item in existing:
        candidate = dict(item)
        finding_id = str(candidate.get("finding_id", ""))
        evaluated = bool(candidate.get("independently_validated")) or bool(
            candidate.get("verified_by")) or bool(
            candidate.get("latest_verification_outcome_id")) or bool(
            candidate.get("verification_review_required"))
        if evaluated or (finding_id in supported and
                         candidate_evidence_is_comparable(candidate)):
            kept.append(candidate)
    return tuple(kept)


def _comparison_for(supporting: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Delegate to the unified comparator registry.

    A pair is comparable only when the registry has a comparator for its
    capability, both observations carry application provenance, and the
    normalized application content differs.  Raw length/digest, nonce and
    redirect-only changes remain SAME or INVALID, never a candidate.
    """
    if len(supporting) < 2:
        return {"type": "", "reason": "fewer than two observations"}
    from agent.comparison_registry import compare_observations
    result = compare_observations(supporting[0], supporting[1])
    payload = result.to_dict()
    payload["capability_id"] = str(
        supporting[0].get("capability_id", "") or "")
    payload["target_url"] = str(supporting[0].get("target_url", "") or "")
    if result.verdict != "DELTA":
        payload["type"] = ""
    return payload


def _claim_for(chain: Mapping[str, Any],
               supporting: Sequence[Mapping[str, Any]]) -> str:
    """What the evidence establishes, named as an observation.

    Never a vulnerability class, never a severity, never the word
    "vulnerable": the campaign names the observation and leaves the
    classification to the reviewer who reproduces it.
    """
    assets = sorted({str(o.get("asset", "")) for o in supporting if o.get("asset")})
    capabilities = sorted({str(o.get("capability_id", ""))
                           for o in supporting})
    statuses = sorted({str(o.get("response_status", ""))
                       for o in supporting})
    return (
        "on %s, the campaign's retained observations under %s "
        "established the sequence %s (capabilities: %s; statuses: %s), and "
        "every hop of the chain is backed by one of them"
        % (", ".join(assets) or "the authorized asset",
           ", ".join(used_auth_names(supporting)) or "one authorization",
           str(chain.get("title", "an unnamed relationship path")),
           ", ".join(capabilities) or "none named",
           ", ".join(statuses) or "none recorded"))


def used_auth_names(supporting: Sequence[Mapping[str, Any]]) -> List[str]:
    # Authorization IDENTIFIERS, never material: an independent reproducer
    # supplies their own.
    return sorted({str(o.get("authorization_id", "")) for o in supporting
                   if o.get("authorization_id")})


def _recipe_for(transitions: Sequence[Mapping[str, Any]],
                supporting: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """The exact operations an independent party re-runs, in order."""
    by_asset: Dict[str, List[Dict[str, Any]]] = {}
    for observation in supporting:
        by_asset.setdefault(str(observation.get("asset", "")), []).append({
            "capability_id": str(observation.get("capability_id", "")),
            "target_url": str(observation.get("target_url", "")),
            "target_inputs": dict(observation.get("target_inputs") or {}),
            "method": str(observation.get("method", "GET")),
            "credential_reference": str(
                observation.get("credential_reference", "")),
            "authorization_id": str(observation.get("authorization_id", "")),
        })
    return {
        "description": ("re-run each operation below against the same asset "
                        "under your OWN authorization, and compare the "
                        "retained responses the way the campaign did"),
        "steps": [{"asset": asset, "requests": requests}
                  for asset, requests in sorted(by_asset.items())],
        "comparison": ("the campaign's comparison of the retained responses; "
                       "a reproduction that reaches the same outcomes "
                       "establishes the same observation, and a reproduction "
                       "that does not REFUTES this candidate"),
        "no_credential_values": ("only reference NAMES appear here; the "
                                 "credential material is the reproducer's "
                                 "own and never leaves their configuration"),
    }


def _refutations_for(chain: Mapping[str, Any],
                     supporting: Sequence[Mapping[str, Any]]) -> List[str]:
    """What an independent attempt to disprove this candidate would show.

    Read from the establishing capability contracts' own fail-closed
    conditions, so the campaign does not invent a falsification test.
    """
    out: List[str] = []
    seen: set = set()
    for observation in supporting:
        contract = _contract_of(str(observation.get("capability_id", "")))
        if contract is None:
            continue
        for condition in getattr(contract, "fail_closed_conditions", ()) or ():
            text = str(condition)
            if text not in seen:
                seen.add(text)
                out.append(text)
    return out or ["the retained responses cannot be reproduced"]


def _contract_of(capability_id: str) -> Any:
    if not capability_id:
        return None
    try:
        from agent.authorized_operation_capabilities import CAPABILITY_INDEX
        return CAPABILITY_INDEX.get(capability_id)
    except Exception:                                        # pragma: no cover
        return None


def _digest(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
