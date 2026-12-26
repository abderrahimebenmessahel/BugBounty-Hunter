"""The one supported way to run a program.

Both entry points -- the CLI's ``bbh campaign run`` and the operator GUI's
one-click action -- come through this module.  That is deliberate: there is
exactly one execution path, one orchestration engine, one campaign manager
and one set of safety gates.  A second path that only the button could use
would be a second engine, and a second engine is a second set of gates.

The module is also where the *construction* of the engine lives, so the CLI
and the supervisor build the same objects over the same data tree.  The
supervisor (the process the GUI talks to) and the CLI therefore cannot drift
apart in how they build a campaign, select a target or validate an envelope.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from agent.campaign_manager import CampaignManager
from agent.campaign_authorization_envelope import CampaignAuthorizationEnvelope
from agent.operator_input_requests import OperatorInputStore
from agent.orchestrator import Orchestrator, OrchestratorResult, TerminalOutcome
from agent.program_candidate_selection import (
    candidate_selection_report, scan_stored_programs,
)
from agent.run_lifecycle import RunStore

#: The default capability a new campaign uses.  It is the project's own
#: registered capability; nothing here mints a new one.
DEFAULT_CAPABILITY = "controlled_duplicate_parameter_observation"


def build_manager(data_dir: str | Path,
                  *, current_epoch: Optional[Callable[[], int]] = None
                  ) -> CampaignManager:
    """Build the campaign manager over a data tree.

    The layout is the project's own: ``programs``, ``campaign/observed_links``,
    ``campaigns`` and ``campaign_manager`` under one data directory.
    """
    from scope_validator import ScopeValidator

    root = Path(data_dir)
    return CampaignManager(
        programs_dir=str(root / "programs"),
        observed_links_dir=str(root / "campaign" / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=current_epoch,
    )


def orchestration_dir(data_dir: str | Path) -> Path:
    """The canonical orchestration directory inside a data tree."""
    return Path(data_dir) / "orchestration"


def data_dir_for(manager: CampaignManager) -> Path:
    """The data tree a manager operates on.

    Derived from the manager's own directories rather than from the
    configuration, so a caller that built the manager over an isolated tree
    gets an isolated run store too.  A run record must never land in the
    operator's real data because a caller resolved the path differently.
    """
    for owner_name in ("_coordinator",):
        owner = getattr(manager, owner_name, None)
        store = getattr(owner, "_store", None)
        root = getattr(store, "_root", None)
        if root is not None:
            return Path(root).parent
    registry = getattr(manager, "_registry", None)
    root = getattr(registry, "_root", None)
    if root is not None:
        return Path(root).parent
    return Path(".")


def build_orchestrator(manager: CampaignManager, *,
                       data_dir: Optional[str | Path] = None,
                       current_epoch: Optional[Callable[[], int]] = None,
                       run_id: str = "",
                       model_adapters: Optional[Mapping[str, Any]] = None,
                       scheduler: Optional[Any] = None) -> Orchestrator:
    """Build the orchestrator with the durable stores the run needs.

    The input store and the run store are what turn a single pass into a
    recoverable run: the first holds the operator's answers, the second holds
    the run's own identity and progress.
    """
    root = Path(data_dir) if data_dir is not None else data_dir_for(manager)
    base = root / "orchestration"
    input_store = OperatorInputStore(base / "input_requests",
                                     current_epoch=current_epoch)
    run_store = RunStore(base / "runs", current_epoch=current_epoch)
    # Resolved through the module so that a caller (or a test) that
    # substitutes the orchestrator class is actually substituted.
    from agent import orchestrator as orchestrator_module
    return orchestrator_module.Orchestrator(campaign_manager=manager,
                                            current_epoch=current_epoch,
                                            input_store=input_store,
                                            run_store=run_store,
                                            run_id=run_id,
                                            model_adapters=model_adapters,
                                            scheduler=scheduler)


def select_run_candidate(data_dir: str | Path, *,
                         history: Sequence[Mapping[str, Any]] = ()
                         ) -> Dict[str, Any]:
    """Rank the stored programs and choose the one the next run should use.

    The report is the explainable record of the choice: which programs were
    considered, which hard criterion each one failed, and what the winner
    scored.  When no program is eligible the report says so instead of
    returning a program anyway, and it names the next legitimate step.

    A stored record that cannot be read is reported rather than allowed to
    hide every other candidate.
    """
    from scope_validator import ScopeValidator

    programs, unreadable = scan_stored_programs(Path(data_dir) / "programs")
    return candidate_selection_report(programs,
                                      scope_validator=ScopeValidator(),
                                      history=history,
                                      source="programs_dir",
                                      unreadable=unreadable)


def run_program_workflow(manager: CampaignManager,
                         orchestrator: Orchestrator, *,
                         program_id: str,
                         capability_id: str = DEFAULT_CAPABILITY,
                         approval_reference: str = "",
                         envelope: Optional[CampaignAuthorizationEnvelope] = None,
                         live_runner: Any = None,
                         campaign_id: str = "",
                         run_id: str = "",
                         completed_stages: Sequence[str] = (),
                         selected_candidate: Optional[Mapping[str, Any]] = None,
                         ) -> OrchestratorResult:
    """Run one program through the canonical lifecycle.

    This is a thin, honest wrapper: it adds no gate, no decision and no
    shortcut of its own.  Everything it does is already in the orchestrator.
    """
    return orchestrator.run_program(
        program_id=program_id,
        capability_id=capability_id or DEFAULT_CAPABILITY,
        approval_reference=approval_reference,
        envelope=envelope,
        live_runner=live_runner,
        campaign_id=campaign_id,
        run_id=run_id,
        completed_stages=completed_stages,
        selected_candidate=selected_candidate,
    )


def run_outcome_status(outcome: TerminalOutcome) -> str:
    """Map a terminal outcome onto the run's own status vocabulary.

    The mapping lives with the orchestrator, which is where the outcome is
    classified; this is a thin re-export so a caller does not have to reach
    into the orchestrator's internals.
    """
    from agent.orchestrator import run_status_for
    return run_status_for(outcome)
