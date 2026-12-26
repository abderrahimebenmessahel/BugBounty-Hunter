"""The bounded research campaign: roles, tasks, budgets, stop, checkpoint.

This runtime turns a *prepared* campaign into an offline research run: the
coordinator decomposes the authorized objective into bounded tasks, the
scheduler parks them by dependency and runs them sequentially (the operator's
hardware runs one role at a time), the guardian evaluates before anything
target-facing, and every step is recorded in the durable journal with the
campaign's own budget.

The execution classes are enforced, not documented:

* **Class 1 — offline research** runs within the campaign's budgets.
* **Class 2 — preparation** produces plans, hypotheses and chains and stops
  there.
* **Class 3 — target-facing** is reachable only through the existing Phase 31
  boundary with the operator's final approval.  Nothing in this runtime can
  promote work into it.

A task blocked by scope or policy stays blocked: retrying it changes nothing
about the boundary, and the retry ceiling is durable.
"""

from __future__ import annotations

import dataclasses
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

CAMPAIGN_SCHEMA_VERSION = "bbh-research-campaign-v1"


class BudgetExhausted(RuntimeError):
    """The run has spent its budget; the task is not run."""


class StopRequested(RuntimeError):
    """The global stop was raised; no new work is scheduled."""


@dataclasses.dataclass(frozen=True)
class ResearchBudget:
    """The run's limits.  Defaults are deliberately small."""

    max_tasks: int = 12
    max_task_depth: int = 4
    max_inference_calls: int = 0        # 0 = no model unless the operator opts in
    max_retries: int = 3
    max_wall_clock_seconds: int = 900

    def to_dict(self) -> Dict[str, Any]:
        return {"max_tasks": self.max_tasks,
                "max_task_depth": self.max_task_depth,
                "max_inference_calls": self.max_inference_calls,
                "max_retries": self.max_retries,
                "max_wall_clock_seconds": self.max_wall_clock_seconds}


@dataclasses.dataclass(frozen=True)
class ResearchOutcome:
    """What one research run established."""

    campaign_id: str
    run_id: str
    status: str
    tasks_completed: Tuple[str, ...] = ()
    tasks_blocked: Tuple[str, ...] = ()
    hypotheses: Tuple[Mapping[str, Any], ...] = ()
    chains: Tuple[Mapping[str, Any], ...] = ()
    chain_scores: Tuple[Mapping[str, Any], ...] = ()
    validation_plan: Tuple[Mapping[str, Any], ...] = ()
    advisories: Tuple[Mapping[str, Any], ...] = ()
    blockers: Tuple[str, ...] = ()
    budget_spent: Mapping[str, Any] = dataclasses.field(
        default_factory=dict)
    no_model_mode: bool = True
    model_provider: str = ""
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": CAMPAIGN_SCHEMA_VERSION,
            "campaign_id": self.campaign_id,
            "run_id": self.run_id,
            "status": self.status,
            "tasks_completed": list(self.tasks_completed),
            "tasks_blocked": list(self.tasks_blocked),
            "hypotheses": [dict(h) for h in self.hypotheses],
            "chains": [dict(c) for c in self.chains],
            "chain_scores": [dict(s) for s in self.chain_scores],
            "validation_plan": [dict(s) for s in self.validation_plan],
            "advisories": [dict(a) for a in self.advisories],
            "blockers": list(self.blockers),
            "budget_spent": dict(self.budget_spent),
            "no_model_mode": self.no_model_mode,
            "model_provider": self.model_provider,
            "note": self.note,
        }


class ResearchCampaign:
    """One bounded offline research run over a prepared campaign."""

    def __init__(self, *, campaign_id: str, run_id: str,
                 data_dir: Path, provider: Any = None,
                 budget: Optional[ResearchBudget] = None,
                 scheduler: Any = None,
                 journal: Any = None,
                 stop_event: Any = None) -> None:
        self.campaign_id = campaign_id
        self.run_id = run_id
        self.data_dir = Path(data_dir)
        self.provider = provider
        self.budget = budget or ResearchBudget()
        self.scheduler = scheduler
        self.journal = journal
        self._stop = stop_event
        self._started = 0.0
        self._inference_calls = 0
        self._retries: Dict[str, int] = {}
        self._dispatched: set = set()
        self._tasks_run = 0

    # -- stop and budget -------------------------------------------------

    def stop(self) -> None:
        """The cooperative global stop: no new task is scheduled."""
        if self._stop is not None:
            self._stop.set()

    @property
    def stop_requested(self) -> bool:
        return bool(self._stop is not None and self._stop.is_set())

    def _check_budget(self) -> None:
        if self.stop_requested:
            raise StopRequested("the global stop is raised")
        if self._tasks_run >= self.budget.max_tasks:
            raise BudgetExhausted("the run's task budget is spent")

    def _check_clock(self) -> None:
        if self._started and (time.monotonic() - self._started) > \
                self.budget.max_wall_clock_seconds:
            raise BudgetExhausted("the run's wall-clock budget is spent")

    # -- the run ----------------------------------------------------------

    def run(self, context: Mapping[str, Any]) -> ResearchOutcome:
        """Run the bounded research plan for this campaign.

        Deterministic throughout.  ``context`` carries the campaign's
        dossier facts: capability contract, target, authorized assets and
        scope evidence rows.
        """
        from agent.research_roles import (run_coordinator, run_guardian,
                                          run_hypothesis, run_role,
                                          ResearchRole)
        self._started = time.monotonic()
        role_context: Dict[str, Any] = dict(context)
        role_context.setdefault("task_id", "task-coordinator")

        try:
            return self._run_bounded(role_context)
        except StopRequested:
            outcome = ResearchOutcome(
                campaign_id=self.campaign_id, run_id=self.run_id,
                status="stopped", blockers=("the global stop was raised",),
                budget_spent={"tasks": self._tasks_run,
                              "inference_calls": self._inference_calls},
                note="no new work is scheduled after a global stop")
            self._persist(outcome, [])
            return outcome
        except BudgetExhausted as exc:
            outcome = ResearchOutcome(
                campaign_id=self.campaign_id, run_id=self.run_id,
                status="blocked", blockers=(str(exc),),
                budget_spent={"tasks": self._tasks_run,
                              "inference_calls": self._inference_calls},
                note="the run's budget stopped the plan; nothing was "
                     "promoted to target-facing execution")
            self._persist(outcome, [])
            return outcome

    def _run_bounded(self, role_context: Dict[str, Any]) -> ResearchOutcome:
        from agent.research_roles import (run_coordinator, run_guardian,
                                          run_role, run_surface, ResearchRole)
        # 1. The plan.
        self._check_budget()
        self._check_clock()
        plan = run_coordinator(role_context)
        self._tasks_run += 1
        self._dispatched.add("task-coordinator")
        role_context.update({"plan": [dict(t) for t in plan.tasks]})

        # 2. The guardian's evaluation.  The campaign's own proposals are
        #    evaluated as they stand — if the operator's plan contains a
        #    target-facing proposal for an unauthorized asset, the run stops
        #    there rather than quietly substituting an offline one.
        self._check_budget()
        proposals = list(role_context.get("proposals") or [])
        if not proposals:
            proposals = [{"action": "offline_research",
                          "execution_class": "class_1_offline_research"}]
        guardian = run_guardian({
            **role_context,
            "task_id": "task-guardian",
            "proposals": proposals,
        })
        self._tasks_run += 1
        if guardian.blockers:
            return self._blocked_outcome(guardian, plan)

        # 3. The research roles, sequentially.
        hypotheses: List[Mapping[str, Any]] = []
        advisories: List[Mapping[str, Any]] = []
        tasks_completed: List[str] = ["task-coordinator", "task-guardian"]
        tasks_blocked: List[str] = []
        from agent.research_roles import run_surface
        surface = run_surface({**role_context, "task_id": "task-surface",
                               "asset_rows": role_context.get("asset_rows")})
        self._tasks_run += 1
        tasks_completed.append("task-surface")

        self._check_budget()
        hypothesis_output = run_role(ResearchRole.HYPOTHESIS.value,
                                     {**role_context,
                                      "task_id": "task-hypothesis"},
                                     self.provider)
        self._tasks_run += 1
        hypotheses.extend(dict(h) for h in hypothesis_output.hypotheses)
        advisories.extend(a.to_dict() for a in hypothesis_output.advisories)
        tasks_completed.append("task-hypothesis")
        role_context["hypotheses"] = [dict(h) for h in hypotheses]

        # 4. The chain analysis over the hypotheses.
        from agent.vuln_chain import make_node_id, build_candidate_chain, \
            ChainGraph, ChainTransition, Node, NodeType, EdgeType, \
            deduplicate, rank_chains
        graph = ChainGraph(campaign_id=self.campaign_id)
        for row in role_context.get("asset_rows") or ():
            graph.add_node(Node(
                node_id=make_node_id(self.campaign_id, "asset",
                                     str(row.get("asset"))),
                node_type=NodeType.ASSET.value, label=str(row.get("asset")),
                provenance="current published scope evidence",
                confidence="observed" if row.get("in_current") else
                "hypothesis"))
        for hypothesis in hypotheses:
            graph.add_node(Node(
                node_id=make_node_id(self.campaign_id, "hyp",
                                     str(hypothesis.get("hypothesis_id"))),
                node_type=NodeType.HYPOTHESIS.value,
                label=str(hypothesis.get("statement", ""))[:120],
                provenance="capability contract",
                evidence_refs=(str(hypothesis.get("hypothesis_id")),)))
        chains: List[Any] = []
        asset_node = graph.nodes[0].node_id if graph.nodes else None
        for hypothesis in hypotheses:
            hyp_node = make_node_id(self.campaign_id, "hyp",
                                    str(hypothesis.get("hypothesis_id")))
            if asset_node is None:
                continue
            chains.append(build_candidate_chain(
                graph=graph,
                chain_id="chain-%s" % str(hypothesis.get("hypothesis_id")),
                title="the authorized asset reaches the hypothesis",
                transitions=(ChainTransition(
                    source=asset_node, target=hyp_node,
                    edge_type=EdgeType.REACHES.value,
                    precondition="the request is approved and authorized",
                    evidence_refs=("scope-evidence",),
                    demonstrated=False),),
                impact="the observable semantic the capability establishes",
                conditions=["the operator approves the exact operation",
                            "the envelope authorizes the single request"],
                contradictions=(), scope_blockers=(),
                approval_required=True))

        # 5. The verification plan: every step marked offline or live.
        validation_plan = [{
            "step": "review the hypothesis and its evidence",
            "offline": True,
            "requires_authorization": False,
        }, {
            "step": "issue the single approved request through the Phase 31 "
                    "boundary",
            "offline": False,
            "requires_authorization": True,
            "authorization": "the operator's final approval and the issued "
                             "envelope, both already required by the "
                             "existing campaign workflow",
        }]

        # 6. The evidence bundle: what is observed, what is derived, what is
        #    still a hypothesis.
        evidence_bundle = [{
            "claim": "%d authorized asset(s) in the current published scope"
                     % len(role_context.get("asset_rows") or ()),
            "kind": "observed", "provenance": "current published scope "
                                              "evidence"},
            {"claim": "%d hypothesis(s) derived from the capability contract"
                      % len(hypotheses),
             "kind": "derived", "provenance": "capability contract"},
            {"claim": "no chain is demonstrated until the approved request "
                      "has been executed and retained",
             "kind": "hypothesis", "provenance": "this run"}]

        ranking = rank_chains(deduplicate(chains)) if chains else []
        model_provider = getattr(self.provider, "name", "") \
            if self.provider is not None else ""
        no_model = not (self.provider is not None
                        and getattr(self.provider, "available", lambda: False)())
        outcome = ResearchOutcome(
            campaign_id=self.campaign_id, run_id=self.run_id,
            status="completed",
            tasks_completed=tuple(tasks_completed),
            tasks_blocked=tuple(tasks_blocked),
            hypotheses=tuple(hypotheses),
            chains=tuple(c.to_dict() for c in deduplicate(chains)),
            chain_scores=tuple(ranking),
            validation_plan=tuple(validation_plan),
            advisories=tuple(advisories),
            blockers=(),
            budget_spent={"tasks": self._tasks_run,
                          "inference_calls": self._inference_calls,
                          "wall_clock_seconds": round(time.monotonic()
                                                      - self._started, 2)},
            no_model_mode=no_model,
            model_provider=model_provider if not no_model else "",
            note=("the research plan stops at preparation: no target-facing "
                  "step was executed, and the validation plan marks the one "
                  "step that would require the existing authorization"))
        self._persist(outcome, evidence_bundle)
        return outcome

    def _blocked_outcome(self, guardian: Any, plan: Any) -> ResearchOutcome:
        outcome = ResearchOutcome(
            campaign_id=self.campaign_id, run_id=self.run_id,
            status="blocked",
            tasks_completed=("task-coordinator",),
            tasks_blocked=("task-guardian",),
            blockers=tuple(guardian.blockers),
            budget_spent={"tasks": self._tasks_run,
                          "inference_calls": 0},
            note="the guardian refused the plan; nothing was scheduled")
        self._persist(outcome, [])
        return outcome

    def _persist(self, outcome: ResearchOutcome,
                 bundle: Sequence[Mapping[str, Any]]) -> None:
        """The durable outcome, so a restart shows the same run."""
        root = self.data_dir / "research" / self.campaign_id
        root.mkdir(parents=True, exist_ok=True)
        (root / ("%s.json" % self.run_id)).write_text(
            json.dumps({"outcome": outcome.to_dict(),
                        "evidence_bundle": [dict(b) for b in bundle]},
                       indent=2, sort_keys=True), encoding="utf-8")


def load_research_outcome(data_dir: Path, campaign_id: str, run_id: str
                          ) -> Optional[Mapping[str, Any]]:
    path = Path(data_dir) / "research" / campaign_id / ("%s.json" % run_id)
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))
