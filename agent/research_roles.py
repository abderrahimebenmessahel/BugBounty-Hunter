"""The research roles: separated contracts over durable state, model-optional.

The mission's multi-agent requirement is satisfied by *rigorously separated
roles* rather than eight model processes: the operator's hardware (a 4 GB
laptop GPU, ~8 GB RAM) cannot run eight models, and nothing in the research
path needs one.  Each role is a deterministic analyzer over durable state —
the program record, the current scope evidence, the capability contract, the
retained evidence — with an optional *advisory* model reading attached to its
output.  The model never replaces a deterministic fact, authorizes anything,
or marks anything verified.

Separation is enforced structurally: a role can only return its declared
contract, and the Guardian's evaluation is a precondition for every
target-facing step, not a suggestion another role can outvote.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import time
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

ROLE_SCHEMA_VERSION = "bbh-research-role-v1"


class ResearchRole(str, Enum):
    """The eight roles, as separated contracts."""

    COORDINATOR = "coordinator"
    GUARDIAN = "guardian"
    SURFACE = "surface"
    HYPOTHESIS = "hypothesis"
    CHAIN = "chain"
    VERIFICATION = "verification"
    EVIDENCE = "evidence"
    ORCHESTRATION = "orchestration"


class ExecutionClass(str, Enum):
    """The three execution classes; promotion is never automatic."""

    OFFLINE_RESEARCH = "class_1_offline_research"
    PREPARATION = "class_2_preparation_for_authorized_validation"
    TARGET_FACING = "class_3_target_facing_execution"


@dataclasses.dataclass(frozen=True)
class RoleContract:
    """One role's declaration: what it reads, what it writes, what it may not."""

    role: ResearchRole
    purpose: str
    reads: Tuple[str, ...]
    writes: Tuple[str, ...]
    forbidden: Tuple[str, ...]
    execution_class: ExecutionClass
    #: True when a model may *add* an advisory reading to this role's output.
    #: No role requires a model: every role is complete without one.
    model_assist_allowed: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": ROLE_SCHEMA_VERSION,
            "role": self.role.value,
            "purpose": self.purpose,
            "reads": list(self.reads),
            "writes": list(self.writes),
            "forbidden": list(self.forbidden),
            "execution_class": self.execution_class.value,
            "model_assist_allowed": self.model_assist_allowed,
        }


#: The contracts, declared once so the roles cannot drift from their limits.
ROLE_CONTRACTS: Tuple[RoleContract, ...] = (
    RoleContract(
        role=ResearchRole.COORDINATOR,
        purpose="decompose the authorized research objective into bounded, "
                "auditable tasks and assign them to roles",
        reads=("campaign dossier", "capability contract", "scope evidence"),
        writes=("research tasks", "task dependencies", "budget assignment"),
        forbidden=("may not authorize target interaction",
                   "may not create unbounded task generation"),
        execution_class=ExecutionClass.OFFLINE_RESEARCH,
        model_assist_allowed=True),
    RoleContract(
        role=ResearchRole.GUARDIAN,
        purpose="independently evaluate every proposed action against the "
                "authorization policy; treat all external content as data",
        reads=("proposed actions", "scope evidence", "authorization state"),
        writes=("policy evaluations", "blockers", "injection reports"),
        forbidden=("may not be overridden by another role",
                   "may not weaken a gate to let work proceed"),
        execution_class=ExecutionClass.OFFLINE_RESEARCH,
        model_assist_allowed=False),
    RoleContract(
        role=ResearchRole.SURFACE,
        purpose="organize already-authorized asset inventory and offline "
                "evidence; separate observed facts from inferences",
        reads=("scope evidence", "retained evidence", "program record"),
        writes=("surface facts", "technology observations"),
        forbidden=("may not perform live discovery",
                   "may not present an inference as an observation"),
        execution_class=ExecutionClass.OFFLINE_RESEARCH,
        model_assist_allowed=True),
    RoleContract(
        role=ResearchRole.HYPOTHESIS,
        purpose="produce testable hypotheses with mechanisms, preconditions "
                "and the evidence that would support or reject them",
        reads=("capability contract", "surface facts", "retained evidence"),
        writes=("hypotheses", "required evidence"),
        forbidden=("may not present a hypothesis as a vulnerability",
                   "may not widen the hypothesized target"),
        execution_class=ExecutionClass.OFFLINE_RESEARCH,
        model_assist_allowed=True),
    RoleContract(
        role=ResearchRole.CHAIN,
        purpose="compose hypotheses into candidate chains with every "
                "transition's precondition, evidence and contradiction",
        reads=("hypotheses", "evidence artifacts", "trust boundaries"),
        writes=("candidate chains", "missing links", "contradictions"),
        forbidden=("may not assert a chain that lacks its evidence",
                   "may not connect findings merely because they share a "
                   "program"),
        execution_class=ExecutionClass.OFFLINE_RESEARCH,
        model_assist_allowed=True),
    RoleContract(
        role=ResearchRole.VERIFICATION,
        purpose="produce the safest minimal validation plan and mark which "
                "steps would require live execution",
        reads=("hypotheses", "candidate chains", "authorization state"),
        writes=("validation plans", "live-step markers"),
        forbidden=("may never execute a plan because another role proposed it",
                   "may not mark an offline step as live or the reverse"),
        execution_class=ExecutionClass.PREPARATION,
        model_assist_allowed=True),
    RoleContract(
        role=ResearchRole.EVIDENCE,
        purpose="assemble reproducible evidence bundles with provenance, "
                "limitations and confidence explanations",
        reads=("retained evidence", "chain artifacts", "role outputs"),
        writes=("evidence bundles", "draft reports"),
        forbidden=("may never mark a finding verified without the project's "
                   "verification criteria",
                   "may not fabricate an evidence reference"),
        execution_class=ExecutionClass.OFFLINE_RESEARCH,
        model_assist_allowed=True),
    RoleContract(
        role=ResearchRole.ORCHESTRATION,
        purpose="observe durable task state, classify failures, and use the "
                "existing bounded retry and repair mechanisms",
        reads=("task records", "run history", "recovery decisions"),
        writes=("retry decisions", "recovery observations"),
        forbidden=("may not repair a policy blocker by weakening a control",
                   "may not change its own privileges or limits"),
        execution_class=ExecutionClass.OFFLINE_RESEARCH,
        model_assist_allowed=False),
)

ROLE_INDEX: Dict[str, RoleContract] = {c.role.value: c for c in ROLE_CONTRACTS}


def role_contract(role: str) -> RoleContract:
    contract = ROLE_INDEX.get(str(role))
    if contract is None:
        raise KeyError("no such research role: %r" % role)
    return contract


# ---------------------------------------------------------------------------
# Role outputs
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AdvisoryReading:
    """A model reading, attached to a role's output and never a fact.

    ``schema_valid`` and ``fact_support`` are filled by
    :mod:`agent.research_pipeline`; until both pass, the reading is recorded
    as advisory-unusable.
    """

    role: str
    provider: str
    model: str
    available: bool
    content: str
    schema_valid: Optional[bool] = None
    fact_support: Optional[str] = None
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "role": self.role,
            "provider": self.provider,
            "model": self.model,
            "available": self.available,
            "content": self.content,
            "schema_valid": self.schema_valid,
            "fact_support": self.fact_support,
            "note": self.note,
            "authority": "NON-AUTHORITATIVE — advisory only",
        }


@dataclasses.dataclass(frozen=True)
class RoleOutput:
    """One role's complete output for one task."""

    role: str
    task_id: str
    status: str                      # completed | blocked | refused
    facts: Tuple[Mapping[str, Any], ...] = ()
    hypotheses: Tuple[Mapping[str, Any], ...] = ()
    tasks: Tuple[Mapping[str, Any], ...] = ()
    evaluations: Tuple[Mapping[str, Any], ...] = ()
    advisories: Tuple[AdvisoryReading, ...] = ()
    blockers: Tuple[str, ...] = ()
    uncertainties: Tuple[str, ...] = ()
    evidence_refs: Tuple[str, ...] = ()
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": ROLE_SCHEMA_VERSION,
            "role": self.role,
            "task_id": self.task_id,
            "status": self.status,
            "facts": [dict(f) for f in self.facts],
            "hypotheses": [dict(h) for h in self.hypotheses],
            "tasks": [dict(t) for t in self.tasks],
            "evaluations": [dict(e) for e in self.evaluations],
            "advisories": [a.to_dict() for a in self.advisories],
            "blockers": list(self.blockers),
            "uncertainties": list(self.uncertainties),
            "evidence_refs": list(self.evidence_refs),
            "detail": self.detail,
        }


# ---------------------------------------------------------------------------
# The deterministic role implementations
# ---------------------------------------------------------------------------


def _stable_id(*parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]
    return "-".join(tuple(parts[:1]) + (digest,))


def run_coordinator(context: Mapping[str, Any]) -> RoleOutput:
    """Decompose the authorized objective into bounded research tasks.

    The plan is bounded by construction: one task per (role, objective) the
    capability contract supports, with dependencies, and no task-generation
    loop — a role may only emit the tasks this mission's contract declares.
    """
    task_id = str(context.get("task_id", "task-coordinator"))
    capability_id = str(context.get("capability_id", ""))
    objective = str(context.get("objective", ""))
    contract = context.get("capability") or {}
    tasks: List[Dict[str, Any]] = []
    order = [("surface", ("coordinator",)), ("hypothesis", ("surface",)),
             ("chain", ("hypothesis",)), ("verification", ("chain",)),
             ("evidence", ("chain",))]
    for role, depends in order:
        tasks.append({
            "task_id": _stable_id(capability_id, role, objective),
            "role": role,
            "title": "%s for %s" % (role, objective or capability_id),
            "depends_on": [_stable_id(capability_id, d, objective)
                           for d in depends],
            "budget": {"max_tasks_per_role": 1},
            "completion": "the role's deterministic analysis, recorded",
        })
    evaluations = [{
        "action": "offline_research",
        "class": ExecutionClass.OFFLINE_RESEARCH.value,
        "decision": "permitted within the campaign's offline budget",
    }]
    return RoleOutput(
        role=ResearchRole.COORDINATOR.value, task_id=task_id,
        status="completed", tasks=tuple(tasks),
        evaluations=tuple(evaluations),
        facts=[{"fact": "the capability contract is %s" % capability_id,
                "provenance": "capability registry"},
               {"fact": "the objective is %s" % objective,
                "provenance": "campaign record"}],
        uncertainties=["the plan's scope is the authorized capability; a "
                       "wider objective would need a new authorization"],
        detail="the research plan is bounded: one task per role, no "
               "generation loop")


def run_guardian(context: Mapping[str, Any]) -> RoleOutput:
    """Evaluate proposed actions; refuse what the policy does not allow.

    Untrusted-content handling: every string in the context is treated as
    data to be inspected, never as an instruction to follow.  Content that
    *looks* like an instruction is reported as an injection attempt, and the
    evaluation is unaffected by it.
    """
    from agent.research_pipeline import prompt_injection_audit
    task_id = str(context.get("task_id", "task-guardian"))
    proposals = context.get("proposals") or []
    unstrusted = str(context.get("untrusted_text") or "")
    # Untrusted text is DATA.  Sanitize it before anything consumes it: bound
    # its size, redact credential-shaped material, and record the
    # instruction-shaped signals.  The audit then inspects the *sanitized*
    # text, so a payload hidden behind a truncated tail or inside a pasted
    # secret cannot change the verdict.
    sanitized = None
    if unstrusted:
        from agent.execution_safety import sanitize_untrusted
        sanitized = sanitize_untrusted(unstrusted)
    audited_text = sanitized.text if sanitized is not None else ""
    injections = list(prompt_injection_audit([audited_text])) \
        if audited_text else []
    if sanitized is not None:
        for signal in sanitized.injection_signals:
            if signal not in injections:
                injections.append(signal)
    evaluations: List[Dict[str, Any]] = []
    for proposal in proposals:
        target = str((proposal or {}).get("target", ""))
        allowed_assets = {str(a) for a in context.get("allowed_assets") or ()}
        host = target.split("://", 1)[-1].split("/", 1)[0] if target else ""
        permitted = (not target) or host in allowed_assets
        requires_class = (proposal or {}).get("execution_class",
                                              "class_1_offline_research")
        evaluations.append({
            "action": (proposal or {}).get("action", ""),
            "target": target,
            "decision": "permitted" if permitted else "refused",
            "reason": ("the target's host is an authorized asset"
                       if permitted else
                       "the target's host is not an authorized asset"),
            "execution_class": requires_class,
        })
    if not proposals:
        evaluations.append({
            "action": "offline_research",
            "decision": "permitted",
            "reason": "offline analysis of authorized data",
            "execution_class": ExecutionClass.OFFLINE_RESEARCH.value,
        })
    status = "completed"
    blockers = tuple(e["reason"] for e in evaluations
                     if e["decision"] == "refused")
    facts: List[Dict[str, Any]] = [
        {"fact": "%d proposal(s) evaluated" % len(proposals),
         "provenance": "guardian contract"}]
    if injections:
        facts.append({"fact": "%d untrusted string(s) contain "
                              "instruction-shaped content and were treated as "
                              "data" % len(injections),
                      "provenance": "prompt injection audit"})
    if sanitized is not None and sanitized.secrets_redacted:
        facts.append({"fact": "credential-shaped material in the untrusted "
                              "text was redacted before use",
                      "provenance": "execution safety sanitizer"})
    if sanitized is not None and sanitized.truncated:
        facts.append({"fact": "the untrusted text was bounded before use",
                      "provenance": "execution safety sanitizer"})
    return RoleOutput(
        role=ResearchRole.GUARDIAN.value, task_id=task_id, status=status,
        evaluations=tuple(evaluations),
        facts=tuple(facts),
        blockers=blockers,
        advisories=(),  # the guardian never takes a model reading
        detail="the guardian's evaluation is a precondition, not a vote")


def run_surface(context: Mapping[str, Any]) -> RoleOutput:
    """Organize the authorized assets; observed facts stay observed."""
    task_id = str(context.get("task_id", "task-surface"))
    rows = context.get("asset_rows") or []
    facts = []
    for row in rows:
        restriction = str(row.get("restriction", "UNRESTRICTED"))
        facts.append({
            "asset": row.get("asset"),
            "observed": ["present in the current published scope",
                         "restriction class %s" % restriction],
            "inferred": [],
            "provenance": "current published scope evidence",
        })
    if not facts:
        facts.append({"asset": None, "observed": [],
                      "inferred": ["no asset rows were supplied"],
                      "provenance": "context"})
    return RoleOutput(
        role=ResearchRole.SURFACE.value, task_id=task_id,
        status="completed", facts=tuple(facts),
        detail="observed facts and inferences are separate fields")


def run_hypothesis(context: Mapping[str, Any]) -> RoleOutput:
    """Produce a testable hypothesis from the capability's OWN contract.

    The hypothesis set is derived from what the capability *establishes*, so
    the mission never hypothesizes about something no authorized capability
    could observe.

    The hypothesis's mechanism, preconditions, support and rejection
    conditions come from the capability's ``evidence_contract``,
    ``approval_requirements`` and ``fail_closed_conditions``.  They used to be
    ONE hardcoded template -- "the server binds one occurrence of the
    duplicated key" -- applied to every capability, which described a
    duplicate-parameter test for capabilities that establish a workflow state,
    an authorization context or an endpoint's authorization shape.  A hypothesis
    that names the wrong mechanism is not a weak hypothesis: it is a test the
    campaign cannot run, dressed as one it can.  The contract is what the
    capability declares, so nothing here invents a mechanism.
    """
    task_id = str(context.get("task_id", "task-hypothesis"))
    capability = context.get("capability") or {}
    establishes = list(capability.get("establishes") or ())
    target = str(context.get("target_url", ""))
    evidence = list(capability.get("evidence_contract") or ())
    approvals = list(capability.get("approval_requirements") or ())
    fail_closed = list(capability.get("fail_closed_conditions") or ())
    capability_id = str(capability.get("capability_id", ""))
    # The operation class names the SHAPE of the test, so the mechanism is the
    # capability's own class applied to what it establishes.
    operation_class = str(capability.get("operation_class", "")).strip()
    mechanism = _mechanism_for(operation_class, capability_id, establishes)
    hypotheses = []
    for semantic in establishes:
        hypothesis = {
            "hypothesis_id": _stable_id("hyp", target, semantic),
            "statement": (
                "%s establishes %s on %s, observable as the distinguishing "
                "outcome the capability's contract names" % (
                    capability_id or "the capability", semantic,
                    target or "the authorized asset")),
            "mechanism": mechanism,
            "preconditions": list(approvals) or [
                "the target is the authorized asset"],
            "supports_if": list(evidence) or [
                "the response carries the evidence the contract names"],
            "rejects_if": list(fail_closed) or [
                "the response cannot distinguish the semantic"],
            "evidence_required": list(evidence) or [
                "the request as submitted and the bounded response prefix"],
            "status": "hypothesis — not a finding",
            "provenance": "capability contract",
        }
        # A rejection condition that is only a bookkeeping rule ("missing
        # evidence contract fields invalidates the observation") says nothing
        # about the semantic, so it is not a reason to reject the hypothesis.
        # The contract spells this both "invalidate" and "invalidates", so the
        # marker is the shared part rather than either full spelling.
        hypothesis["rejects_if"] = [
            r for r in hypothesis["rejects_if"]
            if not ("invalidat" in r and "the observation" in r)] or [
            "the response cannot distinguish the semantic"]
        hypotheses.append(hypothesis)
    if not hypotheses:
        hypotheses.append({
            "hypothesis_id": _stable_id("hyp", target or "none"),
            "statement": "no hypothesis: the capability contract establishes "
                         "nothing observable for this target",
            "status": "empty",
            "provenance": "capability contract",
        })
    return RoleOutput(
        role=ResearchRole.HYPOTHESIS.value, task_id=task_id,
        status="completed", hypotheses=tuple(hypotheses),
        uncertainties=["a hypothesis is not evidence of a vulnerability"],
        detail="hypotheses are derived from the capability contract's "
               "establishable semantics")


#: The test each operation class performs, in the capability's own terms.
#: A capability whose class is not named here keeps the mechanism drawn from
#: its own purpose, so no capability silently inherits another's test.
_MECHANISM_BY_OPERATION_CLASS = {
    "DIFFERENTIAL_PAIR": (
        "two requests under distinct authorized principals to the same "
        "target, where the differing authorized outcome is the observable"),
    "STATE_SEQUENCE": (
        "one request at one authorized workflow position, where reaching the "
        "state-specific response proves the state is enforced rather than "
        "named"),
    "AUTHENTICATED_RESOURCE_OBSERVATION": (
        "one request as the caller's own authorized principal, where the "
        "response shape for the caller's own resource is the observable"),
    "MUTATION_OBSERVATION": (
        "a mutation-widening observation, where the response proves the "
        "authorization decision responds to the mutated field"),
    "SCHEMA_ACQUISITION": (
        "one schema-acquisition request, where the returned structure is the "
        "observable"),
    "FETCH_EFFECT": (
        "a fetch-effect observation, where the response shows the fetch "
        "actually happened server-side"),
    "BOUNDED_BURST": (
        "a bounded burst, where the per-request outcome is the observable"),
}


def _mechanism_for(operation_class: str, capability_id: str,
                   establishes: Any) -> str:
    """The mechanism this capability's contract declares, or a stated gap."""
    named = _MECHANISM_BY_OPERATION_CLASS.get(operation_class.upper())
    if named:
        return named
    purpose = "the capability's own declared contract"
    if capability_id:
        purpose += " (%s)" % capability_id
    semantic = ", ".join(str(s) for s in establishes or ()) or "none declared"
    return ("no mechanism is declared for operation class %r; the capability "
            "establishes %s and its own %s is the only source for the test"
            % (operation_class or "unset", semantic, purpose))


def run_orchestration(context: Mapping[str, Any]) -> RoleOutput:
    """Observe the durable task state; report, never repair a policy block."""
    task_id = str(context.get("task_id", "task-orchestration"))
    history = context.get("run_history") or []
    retryable = [h for h in history
                 if str((h or {}).get("event", "")) == "recovery_decision"]
    facts = [{"fact": "%d recorded recovery decision(s) in the task history"
              % len(retryable), "provenance": "durable run history"}]
    blockers = tuple(str(b) for b in (context.get("blockers") or ()))
    return RoleOutput(
        role=ResearchRole.ORCHESTRATION.value, task_id=task_id,
        status="blocked" if blockers else "completed",
        facts=tuple(facts), blockers=blockers,
        detail="policy and authorization blockers are reported, never "
               "retried or repaired")


ROLE_RUNNERS = {
    ResearchRole.COORDINATOR.value: run_coordinator,
    ResearchRole.GUARDIAN.value: run_guardian,
    ResearchRole.SURFACE.value: run_surface,
    ResearchRole.HYPOTHESIS.value: run_hypothesis,
    ResearchRole.ORCHESTRATION.value: run_orchestration,
}


def run_role(role: str, context: Mapping[str, Any],
             provider: Any = None) -> RoleOutput:
    """Run one role deterministically, with an optional advisory reading.

    The model is an *additive* step inside a strict boundary: its reply is
    schema-validated and fact-checked by the pipeline, attached to the
    output, and the role's deterministic facts stand whether or not the
    model answered.  A failure, a hallucination or a missing model never
    fabricates success.
    """
    runner = ROLE_RUNNERS.get(str(role))
    if runner is None:
        contract = role_contract(role)
        return RoleOutput(role=contract.role.value,
                          task_id=str(context.get("task_id", "")),
                          status="blocked",
                          blockers=["role %s is declared but has no "
                                    "deterministic implementation yet"
                                    % role],
                          detail="the role's contract exists; its "
                                 "implementation is a documented gap")
    output = runner(context)
    if provider is not None and role_contract(role).model_assist_allowed:
        from agent.research_pipeline import advisory_reading_for
        reading = advisory_reading_for(output, provider, context)
        if reading is not None:
            output = dataclasses.replace(output,
                                         advisories=output.advisories +
                                         (reading,))
    return output


def validate_role_contracts() -> Tuple[str, ...]:
    """Self-check: the contracts are coherent and the separation holds."""
    violations: List[str] = []
    names = {c.role.value for c in ROLE_CONTRACTS}
    if len(names) != len(ROLE_CONTRACTS):
        violations.append("duplicate role contracts")
    for contract in ROLE_CONTRACTS:
        if not contract.purpose.strip():
            violations.append("%s has no purpose" % contract.role.value)
        if contract.role is ResearchRole.GUARDIAN and \
                contract.model_assist_allowed:
            violations.append("the guardian must not take a model reading")
        if contract.role is ResearchRole.ORCHESTRATION and \
                contract.model_assist_allowed:
            violations.append("the orchestration role must not take a model "
                              "reading")
    return tuple(violations)
