"""Automatic campaign planning: one program in, a ranked plan out.

This is the layer that removes manual campaign configuration from the normal
operator workflow.  The operator selects a program and a campaign mode; this
module does the research-planning work the platform owns:

* enumerate the eligible assets from the **authoritative current scope**
  (the same fail-closed evaluation the campaign studio uses -- an asset that
  is not in the current published scope, is restricted, is a wildcard rule,
  or is not a URL asset is never planned);
* select, per asset, the relevant **registered** capabilities and rank them
  with explainable factors (prerequisite satisfaction, expected information
  gain, validation cost, risk, duplicate avoidance);
* resolve each selected capability's declared inputs from program/asset
  metadata and documented defaults, and ask for an operator input only when
  a value is genuinely missing (nothing is invented);
* derive a **policy-derived request budget** from the strictest applicable
  sources -- the capability contract, the transport's rate policy, the
  operator's configured limits and the program's own rules -- recording what
  was unknown and what conservative assumption was taken;
* carry the selected campaign mode so the scheduler can stop, cover or hunt
  chains as the operator chose.

What this module is not:

* it issues no request and constructs no network client (its only scope
  input is a ``ScopeEvidence`` record, already read by the caller);
* it creates no authorization, envelope or approval: it plans work that the
  existing gates must still permit;
* it is not a second engine: it produces a *plan* the existing campaign
  manager, the existing research runtime and the existing Phase 31 boundary
  consume.

Every estimate here is explainable and deterministic: the published weights
and factor values travel inside the plan itself, so a reader can see why one
capability was ranked above another for one asset.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.authorized_operation_capabilities import (
    CAPABILITIES, CAPABILITY_INDEX, CredentialPolicy, OperationClass)
from agent.principal_differential import (
    SECOND_PRINCIPAL_INPUT, needs_distinct_principals)
from agent.campaign_preparation import (
    CandidateRow, ScopeEvidence, evaluate_assets)

#: What each observation kind would count as, stated once so both halves of a
#: split capability say the same thing.
_EVIDENCE_FOR = (
    {"kind": "success",
     "would_count": "the response distinguishes the observed semantic the "
                    "capability establishes"},
    {"kind": "failure",
     "would_count": "the operation is refused, blocked or errors, which is "
                    "recorded as a negative result and proves nothing about "
                    "the absence of a vulnerability"},
    {"kind": "inconclusive",
     "would_count": "the response cannot distinguish the semantic, which is "
                    "recorded as inconclusive and spends no further request"},
)

PLANNER_SCHEMA_VERSION = "bbh-campaign-planner-v1"


# ---------------------------------------------------------------------------
# Campaign modes
# ---------------------------------------------------------------------------


class CampaignMode(str):
    """The campaign modes the directive asks for, as values, not classes.

    They are plain strings so a plan persists and a GUI can round-trip them
    without an object registry.
    """

    DISCOVERY = "discovery"
    COVERAGE = "coverage"
    CHAIN_DISCOVERY = "chain_discovery"
    COMPREHENSIVE = "comprehensive"
    # The evidence-provenance mode: the same authorization boundary and
    # coverage policy, but a distinct campaign identity for a clean plan that
    # only derives target operations from the application's own evidence.
    EVIDENCE_DISCOVERY = "evidence_discovery"
    BROWSER_DISCOVERY = "browser_discovery"


CAMPAIGN_MODES: Tuple[str, ...] = (
    CampaignMode.DISCOVERY, CampaignMode.COVERAGE,
    CampaignMode.CHAIN_DISCOVERY, CampaignMode.COMPREHENSIVE,
    CampaignMode.EVIDENCE_DISCOVERY, CampaignMode.BROWSER_DISCOVERY,
)


@dataclasses.dataclass(frozen=True)
class ModePolicy:
    """What a mode changes about scheduling.  Nothing about authorization."""

    mode: str
    stop_after_first_confirmed_finding: bool
    continue_across_all_assets: bool
    prioritize_chain_discovery: bool
    description: str

    def to_dict(self) -> Dict[str, Any]:
        return {"mode": self.mode,
                "stop_after_first_confirmed_finding":
                    self.stop_after_first_confirmed_finding,
                "continue_across_all_assets": self.continue_across_all_assets,
                "prioritize_chain_discovery": self.prioritize_chain_discovery,
                "description": self.description}


MODE_POLICIES: Dict[str, ModePolicy] = {
    CampaignMode.DISCOVERY: ModePolicy(
        mode=CampaignMode.DISCOVERY,
        stop_after_first_confirmed_finding=True,
        continue_across_all_assets=False,
        prioritize_chain_discovery=False,
        description="prioritize early verified findings; stop the campaign "
                    "when the first finding meeting the verification "
                    "threshold is confirmed"),
    CampaignMode.COVERAGE: ModePolicy(
        mode=CampaignMode.COVERAGE,
        stop_after_first_confirmed_finding=False,
        continue_across_all_assets=True,
        prioritize_chain_discovery=False,
        description="assess every eligible asset and its relevant "
                    "capabilities within policy and budgets"),
    CampaignMode.CHAIN_DISCOVERY: ModePolicy(
        mode=CampaignMode.CHAIN_DISCOVERY,
        stop_after_first_confirmed_finding=False,
        continue_across_all_assets=True,
        prioritize_chain_discovery=True,
        description="preserve useful observations and prioritize "
                    "cross-finding relationships over per-asset exhaustiveness"),
    CampaignMode.COMPREHENSIVE: ModePolicy(
        mode=CampaignMode.COMPREHENSIVE,
        stop_after_first_confirmed_finding=False,
        continue_across_all_assets=True,
        prioritize_chain_discovery=True,
        description="combine coverage and chain discovery within explicit "
                    "budgets"),
    CampaignMode.EVIDENCE_DISCOVERY: ModePolicy(
        mode=CampaignMode.EVIDENCE_DISCOVERY,
        stop_after_first_confirmed_finding=False,
        continue_across_all_assets=True,
        prioritize_chain_discovery=False,
        description="coverage driven only by the application's own retained "
                    "evidence: a bounded public-surface read, then only the "
                    "endpoints and parameters that evidence names"),
    CampaignMode.BROWSER_DISCOVERY: ModePolicy(
        mode=CampaignMode.BROWSER_DISCOVERY,
        stop_after_first_confirmed_finding=False,
        continue_across_all_assets=True,
        prioritize_chain_discovery=False,
        description="one isolated browser journey per selected asset, "
                    "executing application JavaScript within an exact "
                    "same-origin GET/HEAD network bound and deriving only "
                    "the endpoints and parameters the application issues"),
}


def mode_policy(mode: str) -> ModePolicy:
    """The policy for one mode; an unknown mode is refused, not defaulted."""
    policy = MODE_POLICIES.get(str(mode or "").strip())
    if policy is None:
        raise ValueError("unknown campaign mode %r (one of: %s)"
                         % (mode, ", ".join(CAMPAIGN_MODES)))
    return policy


# ---------------------------------------------------------------------------
# Budget derivation (the strictest applicable source wins)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PolicyBudget:
    """The effective request constraints, with their sources made explicit.

    ``unknown_limits`` records every source that did not state a limit and
    the conservative value this plan assumed instead.  An unspecified limit
    is never read as unlimited authorization.
    """

    per_asset_requests: int
    per_action_requests: int
    campaign_total_requests: int
    requests_per_window: int
    window_seconds: float
    conservative: bool
    sources: Tuple[str, ...]
    unknown_limits: Tuple[Mapping[str, Any], ...]

    def to_dict(self) -> Dict[str, Any]:
        return {"per_asset_requests": self.per_asset_requests,
                "per_action_requests": self.per_action_requests,
                "campaign_total_requests": self.campaign_total_requests,
                "requests_per_window": self.requests_per_window,
                "window_seconds": self.window_seconds,
                "conservative": self.conservative,
                "sources": list(self.sources),
                "unknown_limits": [dict(u) for u in self.unknown_limits]}


#: The operator-configurable policy an autonomous plan honours.  Every field
#: is a *ceiling*: a plan may allocate fewer, never more.
DEFAULT_OPERATOR_POLICY: Mapping[str, Any] = {
    # requests one asset may consume across all of its planned capabilities
    "per_asset_requests": 2,
    # requests one (asset, capability) action may consume
    "per_action_requests": 1,
    # requests the whole campaign may consume before it must stop
    "campaign_total_requests": 8,
    # the planner assumes no program-stated limit unless the record has one
    "requests_per_window": 4,
    "window_seconds": 60.0,
}


def derive_policy_budget(*, program: Mapping[str, Any],
                         capabilities: Sequence[Mapping[str, Any]],
                         eligible_asset_count: int,
                         operator_policy: Optional[Mapping[str, Any]] = None,
                         transport_rate: Optional[Mapping[str, Any]] = None
                         ) -> PolicyBudget:
    """The strictest applicable bound from every source that states one.

    Sources, and what each contributes:

    * the **capability contracts** -- each registered capability declares
      ``max_requests``; the strictest planned capability bounds an action;
    * the **transport's rate policy** -- the GET evidence adapter's own
      ``RateLimitPolicy`` (4 requests / 60 s per domain by default), read
      from the frozen adapter rather than restated here;
    * the **operator's configured limits** -- passed in by the caller (the
      GUI/CLI read them from settings); absent fields fall back to the
      conservative defaults above and are recorded as unknown;
    * the **program record** -- a documented ``request_limit`` if the
      program states one; its absence is recorded, never assumed zero.
    """
    policy: Dict[str, Any] = dict(DEFAULT_OPERATOR_POLICY)
    unknown: List[Mapping[str, Any]] = []
    sources: List[str] = ["capability contracts", "transport rate policy"]

    if operator_policy:
        for key, default in DEFAULT_OPERATOR_POLICY.items():
            value = operator_policy.get(key)
            if value is None:
                unknown.append({"source": "operator policy",
                                "field": key,
                                "assumption": default,
                                "reason": "the operator's configuration did "
                                          "not state one"})
            else:
                policy[key] = value
    else:
        unknown.append({"source": "operator policy", "field": "all",
                        "assumption": dict(DEFAULT_OPERATOR_POLICY),
                        "reason": "no operator policy was supplied"})
    sources.append("operator-configured limits")

    # The transport's own rate policy, read from the frozen adapter module.
    rate = dict(transport_rate or {})
    if not rate:
        try:
            from agent.http_get_evidence_adapter import RateLimitPolicy
            rate = {"requests_per_window": RateLimitPolicy().requests_per_window,
                    "window_seconds": RateLimitPolicy().window_seconds}
        except Exception:                                  # pragma: no cover
            rate = {}
    if rate:
        policy["requests_per_window"] = min(
            int(policy["requests_per_window"]),
            int(rate.get("requests_per_window", policy["requests_per_window"])))
        policy["window_seconds"] = float(
            rate.get("window_seconds", policy["window_seconds"]))
        sources.append("transport rate policy (%d request(s) per %g s)"
                       % (rate.get("requests_per_window", 0),
                          rate.get("window_seconds", 0.0)))

    # The program's own documented request limit, when the record has one.
    program_limit = None
    for key in ("request_limit", "requests_per_second", "rate_limit"):
        value = program.get(key)
        if isinstance(value, (int, float)) and value > 0:
            program_limit = (key, float(value))
            break
    if program_limit is None:
        unknown.append({"source": "program record",
                        "field": "request_limit",
                        "assumption": "the operator policy's ceiling applies",
                        "reason": "the persisted program record states no "
                                  "request limit; the strictest stated source "
                                  "bounds the plan"})
    else:
        sources.append("program record (%s=%g)" % program_limit)
        if program_limit[0] in ("requests_per_second", "rate_limit"):
            per_window = max(1, int(policy["requests_per_window"]
                                    / program_limit[1]))
            policy["requests_per_window"] = min(
                policy["requests_per_window"], per_window)

    # The capability contracts bound one action.
    per_action = int(policy["per_action_requests"])
    capability_ceiling = min((int(c.get("max_requests", per_action))
                              for c in capabilities), default=per_action)
    if capability_ceiling < per_action:
        per_action = capability_ceiling

    per_asset = max(per_action, min(int(policy["per_asset_requests"]),
                                    per_action * max(1, len(capabilities))))
    total = min(int(policy["campaign_total_requests"]),
                per_asset * max(1, eligible_asset_count))

    return PolicyBudget(
        per_asset_requests=per_asset,
        per_action_requests=per_action,
        campaign_total_requests=total,
        requests_per_window=int(policy["requests_per_window"]),
        window_seconds=float(policy["window_seconds"]),
        conservative=bool(unknown),
        sources=tuple(sources),
        unknown_limits=tuple(unknown))


# ---------------------------------------------------------------------------
# Capability selection
# ---------------------------------------------------------------------------


#: Published selection weights.  A total is a ranking aid; it authorizes
#: nothing and is never the sole basis for a decision.
SELECTION_WEIGHTS: Mapping[str, float] = {
    "prerequisite_satisfaction": 4.0,
    "expected_information_gain": 3.0,
    "cost_efficiency": 1.0,
    "risk": -1.5,
    "duplicate_avoidance": 2.0,
    "asset_class_match": 1.0,
}

#: The declared information-gain estimate per registered capability, each
#: with the rationale that justifies it.  These are research-planning
#: estimates about what an observation would establish -- not claims about
#: any target, and not probabilities of a vulnerability existing.
_EXPECTED_GAIN: Mapping[str, Tuple[float, str]] = {
    "controlled_openapi_schema_observation": (
        0.8, "the application's own published schema enumerates its "
             "endpoints and parameters, which plans every later step for "
             "that asset"),
    "controlled_duplicate_parameter_observation": (
        0.6, "a duplicate-parameter observation establishes how one "
             "parameter representation is parsed, which carries into every "
             "request built for that asset"),
}

_DEFAULT_GAIN = (0.4, "the capability's contract is registered but its "
                      "information yield was not separately estimated; a "
                      "conservative estimate is recorded")


def canonical_inputs(inputs: Mapping[str, Any]) -> Dict[str, str]:
    """A validated input profile: the same values, one canonical form.

    The keys are ordered and each value is stripped of surrounding
    whitespace, so two operations whose inputs differ only by declaration
    order or incidental whitespace canonicalize identically.  The values
    themselves are kept exactly: ``notes`` and ``files`` are different
    research values and must remain different operations.
    """
    return {str(key): str(value).strip()
            for key, value in sorted((str(k), v)
                                     for k, v in dict(inputs).items())}


def operation_identity(*, campaign_id: str, asset: str,
                       capability_id: str,
                       resolved_inputs: Mapping[str, Any],
                       objective: str = "",
                       stage: str = "initial",
                       dependencies: Sequence[str] = (),
                       identity_context: str = "",
                       contract_fingerprint: str = "") -> str:
    """The deduplication identity of one scheduled operation.

    The identity covers the properties that make an operation *this*
    operation, and nothing else:

    * the program's campaign identity and the canonical asset identity;
    * the capability id **and** its contract fingerprint (a changed
      contract is a different operation);
    * the validated input profile -- canonical, never secret-bearing;
    * the research objective, the validation stage and the declared
      evidence or hypothesis dependencies;
    * the identity or privilege context the operation requires.

    Equivalent operations collapse to the same identity even when their
    inputs are declared in a different order or serialization.  A genuinely
    different objective, stage, dependency set, input profile or context
    produces a different identity, so an evidence-backed follow-up is
    scheduled while an equivalent repeat is not.
    """
    material = "|".join(str(part) for part in (
        "bbh-operation-identity-v2",
        campaign_id,
        str(asset).strip().lower().rstrip("."),
        capability_id,
        contract_fingerprint,
        str(objective).strip(),
        json.dumps(canonical_inputs(resolved_inputs), sort_keys=True),
        str(stage).strip(),
        ",".join(sorted(str(d) for d in dependencies)),
        str(identity_context).strip(),
    ))
    return "opid-" + hashlib.sha256(
        material.encode("utf-8")).hexdigest()[:20]


def capability_request_ceiling(capability_id: str) -> int:
    """The capability contract's own hard request ceiling.

    A campaign never schedules more requests of one capability on one
    asset than the contract declares: this is a contract limit, not a
    budget the planner may trade away.
    """
    contract = CAPABILITY_INDEX.get(capability_id)
    if contract is None:
        return 1
    return max(1, int(getattr(contract, "max_requests", 1)))


def ready_to_run(pinnable: bool, needed: Tuple[str, ...]) -> bool:
    """True when an action can run as soon as it is scheduled.

    ``needed`` names operator-supplied research inputs the planner could
    not derive; a non-empty tuple means the action waits for an operator
    input request before it prepares.
    """
    return pinnable and not needed


@dataclasses.dataclass(frozen=True)
class PlannedAction:
    """One planned (asset, capability) research action."""

    capability_id: str
    objective: str
    execution_class: str
    priority: int
    expected_information_gain: float
    expected_cost_requests: int
    risk: str
    prerequisites: Tuple[str, ...]
    why_selected: str
    resolved_inputs: Mapping[str, str]
    inputs_needed: Tuple[str, ...]
    evidence_for: Tuple[Mapping[str, Any], ...]
    selection_factors: Mapping[str, Any]
    #: Whether executing this action issues a request.  True for every
    #: registered observation contract; the offline hypothesis coverage
    #: below is what plans *without* requests.
    requires_request: bool = True
    #: Whether the existing preparation workflow can pin this capability to
    #: an exact target URL from its declared input form.  A capability that
    #: cannot be pinned is planned as offline coverage only.
    pinnable: bool = True
    #: Multi-class metadata is empty for legacy plans.  Comprehensive plans
    #: use it to expose applicability and preserve evidence dependencies;
    #: it never relaxes the capability's own gates.
    vulnerability_families: Tuple[str, ...] = ()
    research_stage: str = ""
    dependencies: Tuple[str, ...] = ()
    applicability: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"capability_id": self.capability_id,
                "objective": self.objective,
                "execution_class": self.execution_class,
                "priority": self.priority,
                "expected_information_gain": self.expected_information_gain,
                "expected_cost_requests": self.expected_cost_requests,
                "risk": self.risk,
                "prerequisites": list(self.prerequisites),
                "why_selected": self.why_selected,
                "resolved_inputs": dict(self.resolved_inputs),
                "inputs_needed": list(self.inputs_needed),
                "evidence_for": [dict(e) for e in self.evidence_for],
                "selection_factors": dict(self.selection_factors),
                "requires_request": self.requires_request,
                "pinnable": self.pinnable,
                "vulnerability_families": list(self.vulnerability_families),
                "research_stage": self.research_stage,
                "dependencies": list(self.dependencies),
                "applicability": dict(self.applicability)}


@dataclasses.dataclass(frozen=True)
class AssetPlan:
    """One eligible asset and its ranked actions."""

    asset: str
    asset_type: str
    eligible_for_bounty: Optional[bool]
    restriction: str
    actions: Tuple[PlannedAction, ...]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {"asset": self.asset,
                "asset_type": self.asset_type,
                "eligible_for_bounty": self.eligible_for_bounty,
                "restriction": self.restriction,
                "actions": [a.to_dict() for a in self.actions],
                "reason": self.reason}


def _resolved_inputs(capability_id: str,
                     asset: str) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Resolve a capability's declared inputs from authorized evidence.

    A capability form's placeholder is an EXAMPLE, never a testing input.
    The only inputs returned here are the ones the program's scope record or
    a retained authorized response actually names.  When the evidence names
    nothing, every declared input is reported in ``inputs_needed`` and the
    caller must keep the capability blocked -- it must not issue a placeholder
    request and must not ask the operator to invent an application value the
    evidence does not contain.
    """
    from agent.application_surface import resolve_capability_inputs

    resolution = resolve_capability_inputs(capability_id, asset)
    return dict(resolution.inputs), tuple(resolution.needed)


def _resolution_for_action(capability_id: str, asset: str, *,
                           discovery_available: bool = True) -> Any:
    """The full input resolution (inputs, needed, durable provenance)."""
    from agent.application_surface import resolve_capability_inputs
    from agent.campaign_preparation import capability_option
    if capability_id in {
            "controlled_public_surface_observation",
            "controlled_browser_discovery"} and not discovery_available:
        # The bound discovery pilot covers only its selected assets; other
        # assets stay blocked rather than generating an approval fan-out.
        resolution = resolve_capability_inputs(capability_id, asset)
        option = capability_option(capability_id)
        return dataclasses.replace(
            resolution, inputs={},
            needed=tuple(name for name, _p, _h in
                         getattr(option, "input_prompts", ())))
    return resolve_capability_inputs(capability_id, asset)


def _score_action(*, row: CandidateRow, capability_id: str,
                  contract: Any, known: Mapping[str, Any],
                  per_action_requests: int) -> Tuple[float, Dict[str, Any], str]:
    """Explainable capability-selection scoring for one (asset, capability)."""

    gain, gain_rationale = _EXPECTED_GAIN.get(capability_id, _DEFAULT_GAIN)
    cost = max(1, min(int(getattr(contract, "max_requests", 1)),
                      per_action_requests))
    risk = "read-only observation" if set(contract.methods) <= {"GET", "HEAD"} \
        else "the contract declares a mutating method"
    prerequisites: List[str] = []
    satisfied = 1.0
    if contract.credential_policy is not CredentialPolicy.NONE:
        prerequisites.append(
            "credential policy %s needs a secret reference the operator "
            "supplies" % contract.credential_policy.value)
        satisfied = 0.0
    if contract.operation_class is OperationClass.SCHEMA_ACQUISITION:
        prerequisites.append(
            "the asset must publish the schema the contract observes")
    duplicate_penalty = 0.0
    already = set(known.get("attempted") or ())
    if (row.asset, capability_id) in already:
        duplicate_penalty = 1.0
    class_match = 1.0 if row.asset_type in ("url", "URL") else 0.0

    factors = {
        "prerequisite_satisfaction": satisfied,
        "expected_information_gain": gain,
        "cost_efficiency": 1.0 / cost,
        "risk": 1.0 if "mutating" in risk else 0.0,
        "duplicate_avoidance": 1.0 - duplicate_penalty,
        "asset_class_match": class_match,
    }
    total = sum(factors[name] * SELECTION_WEIGHTS[name] for name in factors)
    explanation = (
        "prerequisites %s, expected information gain %.2f (%s), cost %d "
        "request(s), risk %s, duplicate work avoided%s, asset class %s"
        % ("satisfied" if satisfied else "unsatisfied: "
           + "; ".join(prerequisites), gain, gain_rationale, cost, risk,
           "" if not duplicate_penalty else " (a prior attempt exists)",
           "matched" if class_match else "not a URL asset"))
    return total, {"factors": dict(factors),
                   "weights": dict(SELECTION_WEIGHTS),
                   "total": round(total, 3),
                   "explanation": explanation}, explanation


def credential_execution_consumable() -> bool:
    """Can a campaign actually EXECUTE a credential-gated observation?

    The operator's credential flow has three halves, and this predicate is
    the honest description of where the third one stands -- traced on the
    live Box BB chain_discovery campaign, 2026-11-06:

    1. the PLANNER can rank a credential-gated capability: repaired, see
       ``rank_capabilities_for_asset``;
    2. the SCHEDULER can ask the operator for the credential reference and
       record the answer without creating authority: repaired and proven
       live -- Box BB raised ``ireq-0851af1de9638930``, the operator filled
       the GUI field, ``authority_created_by_this_view`` stayed 0 and no
       request was spent;
    3. the EXECUTION path can consume it: NOT YET, and this is why the
       predicate is False.  Traced precisely:

       * ``agent/campaign_preparation.py`` ``capability_options()`` computes
         ``offerable`` with ``credential_policy is CredentialPolicy.NONE``,
         so preparation refuses a credentialed contract with "capability X
         is not offerable by this workflow";
       * ``agent/campaign_preparation.py`` ``execute_authorized_operation``
         hard-codes ``credential_reference=None`` when it builds the
         ``LiveAuthorization``;
       * the same function's ``LiveValidationRunner.run(...)`` call never
         passes ``authenticated_execution=`` -- the frozen
         ``agent/live_validation.py`` already accepts the parameter, so the
         caller side is the only thing missing;
       * the credential VALUE has no reader: the operator answers the
         question in the GUI process, but the request is issued by the
         supervisor process, and a process-local one-take source cannot
         cross that boundary.  ``HumanSuppliedCredentialSource`` exists for
         exactly this, but nothing builds its bindings from the operator's
         credential reference store.

    All four points are wired (2026-11-06, at the operator's explicit
    authorization):

    * ``capability_options()`` in ``agent/campaign_preparation.py`` no longer
      excludes a credentialed contract from ``offerable`` -- "offerable"
      answers whether the workflow can pin the capability to an exact
      approved target, NOT whether it needs a credential;
    * ``execute_authorized_operation`` binds the operator's reference to the
      ``LiveAuthorization`` instead of hard-coding ``None``, and the prepared
      root's dossier records the same reference as a non-secret fact;
    * the ``LiveValidationRunner.run(...)`` call passes
      ``authenticated_execution=``, built by ``_authenticated_lease_for`` and
      bound to this mission, authorization, request, method and exact URL
      digest;
    * ``agent/credential_reference_store.py`` reads the operator's secure
      configuration in the process that ISSUES the request and hands the value
      to the one-take ``HumanSuppliedCredentialSource``.  The reference name
      travels through the campaign; the value never does -- it is resolved
      once, burned after one resolution, and is never written to campaign
      state.  The lease is deliberately non-serializable, so a process
      restart loses it and fails closed.

    The design decision this rests on, and the reason it is safe: the store
    record DECLARES its transport scheme (or its shape determines it -- a
    username and a password is HTTP Basic, a token is Bearer), and the engine
    never guesses.  Those are the two construction rules
    ``build_transport_material`` implements, so no third scheme can be
    invented here.  An undeclarable record fails closed before any request.
    """
    return True


def rank_capabilities_for_asset(*, row: CandidateRow,
                                capabilities: Sequence[Any],
                                known: Mapping[str, Any],
                                per_action_requests: int = 1
                                ) -> List[Tuple[float, Any, Dict[str, Any], str]]:
    """Every read-only capability for one asset, best first.

    The list includes capabilities the preparation workflow cannot pin to an
    exact target URL; ``capability_has_input_form`` tells the two apart so
    the caller plans them as offline hypothesis coverage rather than as
    request-issuing actions.

    A capability gated on the operator's credential is INCLUDED as soon as
    ``credential_execution_consumable()`` says the campaign can actually run
    one -- see that function for the three-halves trace and the four-point
    checklist.  It scores zero on ``prerequisite_satisfaction`` (the heaviest
    weight), so it ranks below every credential-free capability for the same
    asset and is reached only after the free work is done.  When the
    campaign reaches it, the scheduler parks it and ASKS the operator for
    the credential reference through the GUI's input-request field -- the
    operator fills the field, the campaign resumes.  Until the execution
    half is wired, the exclusion stays: the operator's flow was proven
    end-to-end up to the reference, and the remaining gap is a documented,
    precisely-located checklist rather than a silent one.
    """
    scored: List[Tuple[float, Any, Dict[str, Any], str]] = []
    from agent.semantic_vocabulary_contract import SCHEDULER_CONSUMED_TYPES
    for contract in capabilities:
        if contract.credential_policy is not CredentialPolicy.NONE and \
                not credential_execution_consumable():
            continue
        if not set(contract.methods) <= {"GET", "HEAD"}:
            continue
        if contract.capability_id not in {
                "controlled_public_surface_observation",
                "controlled_browser_discovery"} and \
                set(getattr(contract, "establishes", ()) or ()) & \
                SCHEDULER_CONSUMED_TYPES:
            # A scheduler-consumed semantic (its consumer is the evidence-
            # driven derivation, not a research pattern): the capability's
            # inputs only exist after the campaign has retained evidence,
            # so there is no legitimate first-pass operation for it.  The
            # derivation derives it when the evidence names an input;
            # planning it now would mean inventing the very evidence the
            # contract requires.
            continue
        total, factor_map, explanation = _score_action(
            row=row, capability_id=contract.capability_id, contract=contract,
            known=known, per_action_requests=per_action_requests)
        if not capability_has_input_form(contract.capability_id):
            explanation += (
                "; no declared target-URL input form, so it is planned as "
                "offline hypothesis coverage -- an exact operation for it "
                "would require discovery this campaign has not done")
        scored.append((total, contract, factor_map, explanation))
    scored.sort(key=lambda item: (-item[0], item[1].capability_id))
    return scored


def capability_has_input_form(capability_id: str) -> bool:
    """Can the existing preparation workflow pin this capability's target?

    The studio's declared input form (``campaign_preparation``) is the
    project's own record of which capabilities can be pinned to an exact
    operator-approved URL.  A capability with no form there is real and
    registered, but pinning one would mean inventing parameters -- which
    this planner refuses to do.
    """
    from agent.campaign_preparation import capability_option

    option = capability_option(capability_id)
    return bool(option is not None and option.input_prompts)


# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CampaignPlan:
    """The automatic research plan for one program."""

    program_id: str
    program_name: str
    mode: str
    created_utc: str
    scope_fingerprint: str
    scope_complete: bool
    scope_source: str
    assets: Tuple[AssetPlan, ...]
    excluded_assets: Tuple[Mapping[str, Any], ...]
    budget: PolicyBudget
    model_assist: bool
    blockers: Tuple[str, ...]
    notes: Tuple[str, ...]
    research_protocol: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": PLANNER_SCHEMA_VERSION,
            "research_protocol": self.research_protocol,
            "program_id": self.program_id,
            "program_name": self.program_name,
            "mode": self.mode,
            "mode_policy": mode_policy(self.mode).to_dict(),
            "created_utc": self.created_utc,
            "scope_fingerprint": self.scope_fingerprint,
            "scope_complete": self.scope_complete,
            "scope_source": self.scope_source,
            "assets": [a.to_dict() for a in self.assets],
            "excluded_assets": [dict(e) for e in self.excluded_assets],
            "budget": self.budget.to_dict(),
            "model_assist": self.model_assist,
            "blockers": list(self.blockers),
            "notes": list(self.notes),
        }

    @property
    def summary(self) -> Dict[str, Any]:
        """The concise launch-screen summary the operator sees."""
        return {
            "program_id": self.program_id,
            "program_name": self.program_name,
            "mode": self.mode,
            "research_protocol": self.research_protocol,
            "scope_validated": self.scope_complete,
            "eligible_asset_count": len(self.assets),
            "excluded_asset_count": len(self.excluded_assets),
            "planned_capability_coverage": sorted({
                action.capability_id
                for asset in self.assets for action in asset.actions}),
            "planned_action_count": sum(len(a.actions) for a in self.assets),
            "campaign_total_requests": self.budget.campaign_total_requests,
            "per_asset_requests": self.budget.per_asset_requests,
            "rate": {"requests_per_window": self.budget.requests_per_window,
                     "window_seconds": self.budget.window_seconds},
            "model_assist": self.model_assist,
            "blockers": list(self.blockers),
        }


def build_campaign_plan(*, program: Mapping[str, Any],
                        evidence: ScopeEvidence,
                        mode: str = CampaignMode.COVERAGE,
                        known: Optional[Mapping[str, Any]] = None,
                        operator_policy: Optional[Mapping[str, Any]] = None,
                        model_assist: bool = False,
                        scope_fingerprint: str = "",
                        credentials_available: Sequence[str] = (),
                        ) -> CampaignPlan:
    """Build the automatic plan for one program.

    ``evidence`` is the program's **current** published scope, already read by
    the caller.  When it is incomplete or unreadable the plan fails closed:
    no asset is eligible, and the plan records the blocker instead of
    planning target-facing work from a stale snapshot.
    """
    mode_policy(mode)                     # an unknown mode is refused here
    known = dict(known or {})
    _ = tuple(credentials_available)      # recorded for the future; nothing
                                         # here plans work that needs one
    blockers: List[str] = []
    rows = evaluate_assets(program, evidence)
    if not evidence.complete or evidence.error:
        blockers.append(evidence.error or
                        "the current published scope could not be read")

    eligible = [r for r in rows if r.selectable]
    excluded = [{"asset": r.asset, "asset_type": r.asset_type,
                 "reason": r.reason, "restriction": r.restriction,
                 "in_current": r.in_current}
                for r in rows if not r.selectable]

    # Budgets are derived before the actions so the per-action cost is the
    # budget's own bound, not the capability's maximum restated.
    offerable = [c for c in CAPABILITIES
                 if c.credential_policy is CredentialPolicy.NONE
                 and set(c.methods) <= {"GET", "HEAD"}]
    budget = derive_policy_budget(
        program=program,
        capabilities=[{"max_requests": c.max_requests} for c in offerable],
        eligible_asset_count=max(1, len(eligible)),
        operator_policy=operator_policy)

    assets: List[AssetPlan] = []
    # A bounded discovery pilot.  Each public-surface operation is a real
    # request/approval; planning one for every in-scope asset would fan out
    # approvals the operator never chose.  The pilot selects a deterministic
    # prefix of the eligible assets and leaves the rest blocked until new
    # evidence or an explicit operator policy widens it.
    try:
        requested_limit = int((operator_policy or {}).get(
            "max_discovery_assets", 5) or 5)
    except (TypeError, ValueError):
        requested_limit = 5
    explicit = [str(a).strip().lower()
                for a in ((operator_policy or {}).get(
                    "discovery_assets") or ())
                if str(a).strip()]
    if explicit:
        allowed = {r.asset.lower() for r in eligible}
        discovery_assets = {r.asset for r in eligible
                            if r.asset.lower() in set(explicit) & allowed}
    elif requested_limit <= 0:
        discovery_assets = {r.asset for r in eligible}
    else:
        discovery_assets = {
            r.asset for r in sorted(eligible,
                                    key=lambda item: item.asset.lower())
            [:requested_limit]}
    for row in eligible:
        # The SAME filter that derived the budget must rank the actions:
        # a capability with no declared target-URL input form cannot be
        # prepared (``build_target_url`` would pin a bare hostname with no
        # input, so the operation observes nothing), and a credential-needing
        # or mutating contract is not this workflow's observation.  Ranking
        # the unfiltered catalogue is what planned 180 actions across 30
        # assets that all resolved to the identical bare URL -- the
        # 2026-11-02 Coinbase campaign spent its budget on them.
        ranked = rank_capabilities_for_asset(
            row=row, capabilities=CAPABILITIES, known=known,
            per_action_requests=budget.per_action_requests)
        actions: List[PlannedAction] = []
        discovery_available = row.asset in discovery_assets
        for priority, (total, contract, factor_map, explanation) in \
                enumerate(ranked):
            pinnable = capability_has_input_form(contract.capability_id)
            resolution = _resolution_for_action(
                contract.capability_id, row.asset,
                discovery_available=discovery_available)
            resolved = dict(resolution.inputs)
            needed = tuple(resolution.needed)
            provenance = {}
            if resolution.resolved:
                from agent.application_surface import (
                    resolution_to_selection_factor)
                provenance = resolution_to_selection_factor(resolution)
            factor_map = dict(factor_map)
            if provenance:
                factor_map["application_provenance"] = provenance
            establishes = list(getattr(contract, "establishes", ()) or ())
            prerequisites: List[str] = []
            if contract.credential_policy is not CredentialPolicy.NONE and \
                    credential_execution_consumable():
                prerequisites.append(
                    "credential policy %s: the campaign asks the operator "
                    "for the credential reference and the credential stays "
                    "in the operator's secure configuration"
                    % contract.credential_policy.value)
            if not pinnable:
                prerequisites.append(
                    "no declared target-URL input form: this plan covers it "
                    "offline only")
            objective = establishes[0] if establishes else contract.purpose
            if not pinnable or needed or not resolved:
                # A capability whose inputs the authorized evidence does not
                # name is BLOCKED, not asked as a placeholder.  The offline
                # hypothesis still records the family coverage; no target
                # request and no operator question is created.
                if needed and pinnable:
                    prerequisites.append(
                        "blocked: the authorized evidence names no input for "
                        + ", ".join(needed))
                actions.append(PlannedAction(
                    capability_id=contract.capability_id,
                    objective="%s (blocked: no application evidence)"
                              % objective,
                    execution_class="class_1_offline_research",
                    priority=priority,
                    expected_information_gain=float(
                        _EXPECTED_GAIN.get(contract.capability_id,
                                           _DEFAULT_GAIN)[0]),
                    expected_cost_requests=0,
                    risk="offline research: no request is issued",
                    prerequisites=tuple(prerequisites),
                    why_selected=explanation,
                    resolved_inputs={},
                    inputs_needed=needed,
                    evidence_for=_EVIDENCE_FOR,
                    selection_factors=factor_map,
                    requires_request=False,
                    pinnable=False))
                continue
            actions.append(PlannedAction(
                capability_id=contract.capability_id,
                objective=objective,
                execution_class="class_3_target_facing_execution",
                priority=priority,
                expected_information_gain=float(
                    _EXPECTED_GAIN.get(contract.capability_id,
                                       _DEFAULT_GAIN)[0]),
                expected_cost_requests=(
                    max(1, min(int(resolved.get(
                        "max_network_requests", 1) or 1),
                        int(budget.campaign_total_requests or 1)))
                    if contract.capability_id ==
                    "controlled_browser_discovery"
                    else max(1, min(int(contract.max_requests),
                                    budget.per_action_requests))),
                risk="read-only observation"
                if set(contract.methods) <= {"GET", "HEAD"}
                else "mutating method declared",
                prerequisites=tuple(prerequisites),
                why_selected=explanation,
                resolved_inputs=resolved,
                inputs_needed=(),
                evidence_for=(
                    {"kind": "success",
                     "would_count": "the response distinguishes the observed "
                                    "semantic the capability establishes"},
                    {"kind": "failure",
                     "would_count": "the operation is refused, blocked or "
                                    "errors, which is recorded as a negative "
                                    "result and proves nothing about the "
                                    "absence of a vulnerability"},
                    {"kind": "inconclusive",
                     "would_count": "the response cannot distinguish the "
                                    "semantic, which is recorded as "
                                    "inconclusive and spends no further "
                                    "request"},),
                selection_factors=factor_map,
                requires_request=True,
                pinnable=True))
        if mode == CampaignMode.COMPREHENSIVE:
            from agent.multi_class_research import (
                applicability_for_action, families_for_action)
            actions = [dataclasses.replace(
                action,
                vulnerability_families=families_for_action(action.to_dict()),
                research_stage="stage_a",
                applicability=applicability_for_action(action.to_dict()))
                for action in actions]
        assets.append(AssetPlan(
            asset=row.asset, asset_type=row.asset_type,
            eligible_for_bounty=row.eligible_for_bounty,
            restriction=row.restriction, actions=tuple(actions),
            reason=row.reason))

    notes: List[str] = []
    if not eligible:
        notes.append("no eligible asset was found in the current published "
                     "scope; the campaign has nothing to plan")
    if budget.unknown_limits:
        notes.append("the plan budgets conservatively: %d limit(s) were "
                     "unknown and are recorded in the budget's "
                     "unknown_limits" % len(budget.unknown_limits))
    if model_assist:
        notes.append("model assist is enabled: readings are advisory, "
                     "validated against durable evidence, and cannot "
                     "authorize anything")

    return CampaignPlan(
        program_id=str(program.get("program_id", "")),
        program_name=str(program.get("name", "")),
        mode=mode, created_utc=datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        scope_fingerprint=scope_fingerprint,
        scope_complete=bool(evidence.complete) and not bool(evidence.error),
        scope_source=evidence.source,
        assets=tuple(assets), excluded_assets=tuple(excluded),
        budget=budget, model_assist=bool(model_assist),
        blockers=tuple(blockers), notes=tuple(notes),
        research_protocol=("multi-class-v1"
                           if mode == CampaignMode.COMPREHENSIVE else ""))


def load_campaign_plan(path: Path) -> Optional[Mapping[str, Any]]:
    """Read a persisted plan back; ``None`` when it is absent."""
    path = Path(path)
    if not path.is_file():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("schema_version") != PLANNER_SCHEMA_VERSION:
        raise ValueError("not a campaign plan record")
    return payload
