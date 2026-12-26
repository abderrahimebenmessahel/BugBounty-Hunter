"""bugbounty.gui.runtime — lazy, read-only backend assembly for the GUI.

This module builds the *existing* deterministic services from ``Settings`` and
hands them to the API layer.  It adds no behaviour of its own.

Nothing assembled here can issue an authorization envelope, record an approval,
widen a scope or send a request toward a target: those capabilities are simply
absent from the objects this module constructs.  The mutation entry points the
GUI exposes (recording an approval reference, receiving or issuing an envelope
from the operator's own references, the final operation approval) are methods
on :class:`CampaignManager` and
:mod:`agent.campaign_preparation`, which enforce their own isolation,
refusal and authority rules before anything is persisted.

The module itself performs no network I/O and spawns no subprocess.  The one
seam that reaches outward is the ``scope_source`` a caller injects: the GUI
process passes the HackerOne public-scope reader (the program authority, never
a bug-bounty target), and tests pass an evidence-file source.  An injected
source can be replaced, which is why it is a constructor argument and not a
module-level client.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional, Sequence, Tuple

from agent.campaign_manager import CampaignManager
from agent.operator_dashboard import OperatorDashboard

from bugbounty.cli.utils import load_settings

#: Candidate observed-link roots, in priority order.  Only roots that actually
#: exist on disk are exposed, and each row carries its root so an operator can
#: never mistake one evidence lineage for another.
OBSERVED_LINK_ROOTS: Tuple[str, ...] = (
    "campaign/observed_links",
    "spec4/observed_links",
    "experiment-ui2/observed_links",
    "experiment-ui/observed_links",
)

#: Roots that hold content-addressed passive research summaries.
SUMMARY_ROOTS: Tuple[str, ...] = (
    "spec4/summaries",
)

#: Root holding the provenance-aware evidence admission records.
ADMISSION_ROOTS: Tuple[str, ...] = (
    "admission",
)


@dataclass(frozen=True)
class Backends:
    """The assembled read-only backend surface for one GUI process.

    ``data_dir`` is the only path authority: every store below resolves
    against it, so a GUI process pointed at a fixture directory can never
    reach the operator's real persisted state.

    ``scope_source`` reads a program's *current published scope* from the
    program authority (HackerOne's public scope API) -- never a bug-bounty
    target.  The GUI process injects the real reader; tests inject an
    evidence-file source, which is how the whole preparation workflow is
    proven offline.
    """

    data_dir: Path
    manager: CampaignManager
    dashboard: OperatorDashboard
    scope_source: Any = None
    # -- derived paths ---------------------------------------------------

    @property
    def programs_dir(self) -> Path:
        return self.data_dir / "programs"

    @property
    def workflows_dir(self) -> Path:
        return self.data_dir / "workflows"

    @property
    def campaigns_dir(self) -> Path:
        return self.data_dir / "campaigns"

    @property
    def registry_dir(self) -> Path:
        return self.data_dir / "campaign_manager"

    @property
    def missions_dir(self) -> Path:
        return self.data_dir / "missions"

    @property
    def campaign_tree_dir(self) -> Path:
        return self.data_dir / "campaign"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / ".." / "reports"

    def observed_link_roots(self) -> List[Tuple[str, Path]]:
        """Existing observed-link roots as ``(label, path)`` pairs."""
        out: List[Tuple[str, Path]] = []
        for rel in OBSERVED_LINK_ROOTS:
            path = self.data_dir / rel
            if path.is_dir():
                out.append((rel.replace("/", "."), path))
        return out

    def summary_roots(self) -> List[Tuple[str, Path]]:
        out: List[Tuple[str, Path]] = []
        for rel in SUMMARY_ROOTS:
            path = self.data_dir / rel
            if path.is_dir():
                out.append((rel.replace("/", "."), path))
        return out


def build_backends(data_dir: Optional[str] = None,
                   config_path: Optional[str] = None,
                   scope_source: Any = None) -> Backends:
    """Assemble the backend surface.

    ``data_dir`` overrides the settings value; tests use it to point the GUI
    at an isolated fixture tree.  ``config_path`` mirrors ``bbh --config``.
    ``scope_source`` overrides the program-authority scope reader; tests use
    it to prove the workflow offline and the GUI process omits it to get the
    real reader.
    """
    from scope_validator import ScopeValidator

    settings = load_settings(config_path)
    root = Path(data_dir) if data_dir else Path(settings.data_dir)
    root = root.resolve()
    manager = CampaignManager(
        programs_dir=str(root / "programs"),
        observed_links_dir=str(root / "campaign" / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=ScopeValidator(),
    )
    dashboard = OperatorDashboard(manager)
    if scope_source is None:
        from agent.campaign_preparation import HackerOnePublicScopeSource
        scope_source = HackerOnePublicScopeSource()
    return Backends(data_dir=root, manager=manager, dashboard=dashboard,
                    scope_source=scope_source)


def program_repository(backends: Backends):
    """The persisted program store (read-only usage)."""
    from state.program_repository import ProgramRepository
    return ProgramRepository(backends.programs_dir)


def workflow_repository(backends: Backends):
    """The persisted research-workflow store (read-only usage)."""
    from state.workflow_repository import WorkflowRepository
    return WorkflowRepository(backends.workflows_dir)


def campaign_session_store(backends: Backends):
    """The bounded-autonomy session store (read-only usage)."""
    from agent.campaign_lifecycle import CampaignSessionStore
    return CampaignSessionStore(backends.campaigns_dir)


def snapshot_store(backends: Backends, tree: str = "campaign"):
    """The pinned program-scope snapshot store for a campaign tree."""
    from agent.offline_snapshots import SnapshotStore
    return SnapshotStore(backends.data_dir / tree)


def observed_link_store(root: Path):
    """One observed-link store bound to a specific evidence root."""
    from agent.observed_links import ObservedLinkStore
    return ObservedLinkStore(str(root))


def research_state_repository(backends: Backends, program_id: str):
    """The admitted-evidence repository for one program (read-only usage)."""
    from agent.research_state_kernel import ResearchStateRepository
    return ResearchStateRepository(backends.data_dir / "spec4"
                                   / "evidence_repository", program_id)


def list_json_files(directory: Path) -> Sequence[Path]:
    """Deterministic listing of ``*.json`` files in one directory."""
    if not directory.is_dir():
        return ()
    return tuple(sorted(p for p in directory.iterdir() if p.suffix == ".json"))


def load_json_file(path: Path) -> Any:
    """Read one JSON file; raises so a corrupt record is never hidden."""
    import json
    return json.loads(path.read_text(encoding="utf-8"))
