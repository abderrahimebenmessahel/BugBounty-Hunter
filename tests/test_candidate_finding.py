"""A demonstrated chain is a CANDIDATE with a recipe, never a verified finding.

The operator's standing rule: a vulnerability is not claimed without
independent, reproducible evidence.  So the campaign's job at the end of a
demonstrated chain is to produce the thing that MAKES independent reproduction
possible -- the observation, the evidence behind it, the exact recipe to re-run,
and what would refute it -- and then stop.

``agent/candidate_finding.derive_candidate_finding`` does exactly that, and this
file locks in what it must not do.

What this file locks in:

* an UNDEMONSTRATED chain produces no candidate: promoting a suspicion to a
  lead is the failure mode this prevents;
* the claim names the OBSERVATION and never a vulnerability class, a severity,
  or the word "vulnerable";
* ``independently_validated`` is always False from this derivation, and
  ``verified_by`` is empty until a separate reproduction pass writes them;
* the recipe carries operation facts (asset, capability, target URL, method)
  and credential reference NAMES only -- no credential material ever appears;
* what would refute it comes from the establishing capability contract's own
  fail-closed conditions, not an invented falsification test;
* the evidence cites the campaign's retained observations so a reviewer reads
  the bytes rather than the conclusion.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.candidate_finding import (  # noqa: E402
    STATUS_CANDIDATE, derive_candidate_finding, reconcile_candidate_findings)


def _chain(status: str = "demonstrated",
           demonstrated: bool = True) -> Dict[str, Any]:
    return {"chain_id": "chain-abc123", "campaign_id": "camp-finding",
            "title": "authorization_context -> object_identifier",
            "impact": "object_identifier (established by "
                      "controlled_principal_object_observation)",
            "status": status,
            "transitions": [
                {"source": "asset-alpha", "target": "obs-1",
                 "edge_type": "reaches", "precondition": "p1",
                 "evidence_refs": ["obs-1"], "demonstrated": demonstrated},
                {"source": "obs-1", "target": "obs-2",
                 "edge_type": "enables", "precondition": "p2",
                 "evidence_refs": ["obs-2"], "demonstrated": demonstrated}]}


def _observation(observation_id: str, asset: str) -> Dict[str, Any]:
    import hashlib
    return {"observation_id": observation_id, "asset": asset,
            "capability_id": "controlled_principal_object_observation",
            "kind": "observation", "request_cost": 1,
            "authorization_id": "lauth-abc123", "response_status": "200",
            "body_digest": "d" * 64, "body_length": 120,
            "normalized_body_digest": hashlib.sha256(
                observation_id.encode("utf-8")).hexdigest(),
            "target_url": "https://%s/" % asset, "method": "GET",
            "application_provenance": {
                "source_evidence": "req-%s" % observation_id,
                "extraction_method": "authorized_operation",
                "confidence": 1.0,
                "eligibility_reason": "the authorized evidence named this "
                                      "operation's input"},
            "credential_reference": "credential-ref-alpha"}


def _derive(chain=None, observations=None, authorizations=None):
    return derive_candidate_finding(
        chain=chain if chain is not None else _chain(),
        observations=observations if observations is not None else [
            _observation("obs-1", "alpha.test"),
            _observation("obs-2", "alpha.test")],
        authorizations=authorizations if authorizations is not None else [
            {"auth_id": "lauth-abc123", "program_id": "800"}],
        campaign_id="camp-finding", program_id="800")


# -- 1. only a fully demonstrated chain yields a candidate ------------------- #

def test_a_demonstrated_chain_yields_a_candidate() -> None:
    finding = _derive()
    assert finding is not None
    assert finding["status"] == STATUS_CANDIDATE
    assert finding["chain_id"] == "chain-abc123"
    assert finding["hops"] == 2


def test_an_undemonstrated_chain_yields_nothing() -> None:
    assert _derive(chain=_chain(status="hypothesis")) is None
    assert _derive(chain=_chain(demonstrated=False)) is None
    assert _derive(chain=_chain()) is not None


def test_a_demonstrated_chain_with_half_demonstrated_hops_yields_nothing() -> None:
    chain = _chain()
    chain["transitions"][1]["demonstrated"] = False
    assert _derive(chain=chain) is None


def test_a_chain_with_no_evidence_refs_yields_nothing() -> None:
    chain = _chain()
    for transition in chain["transitions"]:
        transition["evidence_refs"] = []
    assert _derive(chain=chain) is None


def test_unexecuted_or_incomplete_evidence_yields_nothing() -> None:
    """A demonstrated-looking chain cannot waive the evidence schema."""
    variants = [
        ("kind", "hypothesis"),
        ("request_cost", 0),
        ("authorization_id", ""),
        ("target_url", ""),
        ("method", ""),
        ("response_status", "0"),
        ("body_digest", ""),
        # This capability is AUTHORIZED_INPUT_ONLY, so an opaque reference
        # NAME is part of a reproducible recipe (never a secret value).
        ("credential_reference", ""),
    ]
    for field, value in variants:
        bad = _observation("obs-1", "alpha.test")
        bad[field] = value
        finding = _derive(observations=[bad, _observation(
            "obs-2", "alpha.test")])
        assert finding is None, (field, finding)


def test_secret_shaped_or_malformed_references_are_rejected() -> None:
    """Reference opacity is enforced, not inferred from a nonempty string."""
    for reference in (
            "Bearer example-material", "token=example-material",
            "Basic ZXhhbXBsZQ==", "not-an-opaque-reference"):
        bad = _observation("obs-1", "alpha.test")
        bad["credential_reference"] = reference
        assert _derive(observations=[
            bad, _observation("obs-2", "alpha.test")]) is None

    # The same refusal applies even when the capability is credential-free:
    # no secret-shaped value may be laundered into a reproduction recipe.
    bad = _observation("obs-1", "alpha.test")
    bad["capability_id"] = "controlled_duplicate_parameter_observation"
    bad["credential_reference"] = "token=example-material"
    assert _derive(observations=[
        bad, _observation("obs-2", "alpha.test")]) is None


def test_an_unapproved_authorization_is_rejected() -> None:
    """An observation's authorization must belong to the approved set."""
    assert _derive(authorizations=[{"auth_id": "lauth-foreign"}]) is None


def test_http_error_evidence_cannot_become_a_candidate() -> None:
    """A 404 is retained evidence, not comparable application behaviour.

    The real Whatnot acceptance run produced two candidate chains from four
    identical 404 responses.  Independent reproduction already refuses such
    responses as inconclusive, so candidate derivation must not promote them
    to an actionable lead first.
    """
    observations = [_observation("obs-1", "alpha.test"),
                    _observation("obs-2", "alpha.test")]
    for observation in observations:
        observation["response_status"] = "404"
        observation["body_digest"] = "4" * 64
        observation["normalized_body_digest"] = "4" * 64
    assert _derive(observations=observations) is None


def test_reconciliation_removes_only_unsupported_unverified_candidates() -> None:
    """A tightening rule must not leave stale leads in durable state.

    Independently evaluated history is retained even if the current chain
    analysis no longer derives it; an unverified candidate that is no longer
    supported is not silently presented as a current lead.
    """
    evidence = [{"response_status": "200"}]
    stale = {"finding_id": "finding-stale", "status": "candidate",
             "independently_validated": False, "verified_by": [],
             "evidence": evidence}
    supported = {"finding_id": "finding-current", "status": "candidate",
                 "independently_validated": False, "verified_by": [],
                 "evidence": evidence}
    error_backed = {"finding_id": "finding-error", "status": "candidate",
                    "independently_validated": False, "verified_by": [],
                    "evidence": [{"response_status": "404"}]}
    evaluated = {"finding_id": "finding-evaluated", "status": "refuted",
                 "independently_validated": True,
                 "verified_by": [{"outcome_id": "outcome-1"}],
                 "evidence": evidence}
    kept = reconcile_candidate_findings(
        [stale, supported, error_backed, evaluated],
        {"finding-current", "finding-error"})
    assert [item["finding_id"] for item in kept] == [
        "finding-current", "finding-evaluated"]


def test_principal_pair_requires_a_real_normalized_differential() -> None:
    """Distinct raw nonces are not an access-control differential.

    This is the live Booking.com shape: status and bounded length match, raw
    digests differ, and CSP-nonce normalization makes the digests identical.
    The pair remains evidence, not an actionable candidate.
    """
    chain = _chain()
    chain["transitions"] = [{
        "source": "obs-1", "target": "obs-2",
        "edge_type": "principal_differential", "precondition": "two principals",
        "evidence_refs": ["obs-1", "obs-2"], "demonstrated": True}]
    observations = [_observation("obs-1", "alpha.test"),
                    _observation("obs-2", "alpha.test")]
    for index, observation in enumerate(observations):
        observation["capability_id"] = (
            "controlled_principal_differential_observation")
        observation["authorization_id"] = "lauth-%d" % index
        observation["credential_reference"] = "credential-ref-%d" % index
        observation["body_digest"] = str(index + 1) * 64
        observation["normalized_body_digest"] = "n" * 64
    authorizations = [{"auth_id": "lauth-0"}, {"auth_id": "lauth-1"}]
    assert _derive(chain=chain, observations=observations,
                   authorizations=authorizations) is None

    observations[1]["normalized_body_digest"] = "m" * 64
    finding = _derive(chain=chain, observations=observations,
                      authorizations=authorizations)
    assert finding is not None
    assert finding["comparison"]["type"] == "principal_differential_v1"
    assert finding["comparison"]["fields"] == ["normalized_body_digest"]


# -- 2. the claim is an observation, never a classification ------------------ #

def test_the_claim_never_calls_it_a_vulnerability() -> None:
    finding = _derive()
    lowered = finding["claim"].lower()
    for banned in ("vulnerability", "vulnerable", "critical", "high",
                   "exploitable", "confirmed", "proven"):
        assert banned not in lowered, (banned, finding["claim"])


def test_the_claim_names_the_evidence_it_came_from() -> None:
    claim = _derive()["claim"]
    assert "authorization_context -> object_identifier" in claim, claim
    assert "alpha.test" in claim, claim


def test_the_status_is_candidate_and_the_flag_is_false() -> None:
    finding = _derive()
    assert finding["status"] == STATUS_CANDIDATE
    assert finding["independently_validated"] is False
    assert finding["verified_by"] == []
    assert "NOT a verified vulnerability" in finding["notes"], finding["notes"]


# -- 3. the recipe is reproducible and carries no secrets -------------------- #

def test_the_recipe_names_every_operation_to_rerun() -> None:
    recipe = _derive()["reproduction"]
    assert recipe["steps"], recipe
    for step in recipe["steps"]:
        assert step["asset"], step
        for request in step["requests"]:
            for field in ("capability_id", "target_url", "method",
                          "credential_reference", "authorization_id"):
                assert field in request, (field, request)


def test_the_recipe_carries_reference_names_never_material() -> None:
    serialised = str(_derive()["reproduction"])
    for secret in ("password", "secret", "bearer ", "cookie"):
        assert secret not in serialised.lower(), secret
    assert "credential-ref-alpha" in serialised
    assert "no_credential_values" in _derive()["reproduction"]


def test_the_recipe_says_what_a_reproduction_that_fails_means() -> None:
    """A reproduction that does not reach the same outcomes REFUTES."""
    comparison = _derive()["reproduction"]["comparison"]
    assert "REFUTES" in comparison, comparison


# -- 4. refutation comes from the contract, not from the campaign ------------ #

def test_the_refutations_are_the_contracts_own_conditions() -> None:
    finding = _derive()
    refutations = finding["what_would_refute"]
    assert refutations, finding
    from agent.authorized_operation_capabilities import CAPABILITY_INDEX
    contract = CAPABILITY_INDEX[
        "controlled_principal_object_observation"]
    declared = [str(c) for c in contract.fail_closed_conditions]
    for reason in refutations:
        assert reason in declared, (reason, declared)


def test_the_evidence_cites_the_retained_observations() -> None:
    finding = _derive()
    ids = [e["observation_id"] for e in finding["evidence"]]
    assert ids == ["obs-1", "obs-2"], ids
    for entry in finding["evidence"]:
        for field in ("asset", "capability_id", "authorization_id",
                      "response_status", "body_digest", "target_url"):
            assert field in entry, (field, entry)


def test_a_normalized_identical_pair_is_not_a_candidate() -> None:
    """A raw length/digest delta is not a security difference."""
    first = _observation("obs-1", "alpha.test")
    second = _observation("obs-2", "alpha.test")
    second["normalized_body_digest"] = first["normalized_body_digest"]
    second["body_digest"] = "e" * 64
    second["body_length"] = first["body_length"] + 1
    assert _derive(observations=[first, second]) is None


def test_an_observation_without_application_provenance_is_not_a_candidate() -> None:
    first = _observation("obs-1", "alpha.test")
    second = _observation("obs-2", "alpha.test")
    first.pop("application_provenance", None)
    assert _derive(observations=[first, second]) is None


def test_a_single_observation_is_not_a_candidate() -> None:
    assert _derive(observations=[_observation("obs-1", "alpha.test")]) is None


def test_only_the_campaigns_own_authorizations_are_cited() -> None:
    """An observation citing an authorization the campaign never held is not
    evidence for this candidate.  The old assertion let that observation
    remain in the recipe and merely filtered authorizations_used; the reviewed
    fail-closed contract refuses the candidate instead."""
    observations = [_observation("obs-1", "alpha.test"),
                    _observation("obs-2", "alpha.test")]
    observations[1]["authorization_id"] = "lauth-someone-else"
    finding = _derive(observations=observations,
                      authorizations=[{"auth_id": "lauth-abc123"}])
    assert finding is None


# -- 5. the identity is the content ----------------------------------------- #

def test_the_finding_id_is_stable_for_the_same_content() -> None:
    first = _derive()
    second = _derive()
    assert first["finding_id"] == second["finding_id"]


def test_a_different_claim_yields_a_different_finding_id() -> None:
    first = _derive()
    other = _derive(observations=[
        _observation("obs-1", "beta.test"),
        _observation("obs-2", "beta.test")])
    assert first["finding_id"] != other["finding_id"]
