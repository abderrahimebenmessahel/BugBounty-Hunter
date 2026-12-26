"""ReconBot: reconciliation agent for the orchestrator.

Retrieves program info, discovers and ranks assets, and preserves
source/timestamp/scope information. Never infers authorization from discovery.

This wraps the existing CampaignManager and campaign_target_selection —
it does NOT create a parallel discovery or authorization engine.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

from agent.campaign_manager import CampaignManager
from agent.campaign_target_selection import (
    TargetDiscovery, TargetSelectionDecision,
    discover_campaign_targets, rank_campaign_targets,
)


RECON_SCHEMA_VERSION = "bbh-recon-bot-v1"


@dataclass(frozen=True)
class AssetInfo:
    """One discovered asset with its provenance."""

    target_url: str
    asset_type: str
    source: str
    discovered_epoch: int
    scope_fingerprint: str
    rank: int = 0
    evidence_count: int = 0
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "target_url": self.target_url,
            "asset_type": self.asset_type,
            "source": self.source,
            "discovered_epoch": self.discovered_epoch,
            "scope_fingerprint": self.scope_fingerprint,
            "rank": self.rank,
            "evidence_count": self.evidence_count,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class ReconResult:
    """The result of a reconciliation run."""

    program_id: str
    program_name: str
    scope_fingerprint: str
    snapshot_id: str
    assets: Tuple[AssetInfo, ...]
    total_discovered: int
    total_in_scope: int
    total_out_of_scope: int
    source: str
    timestamp_epoch: int
    has_authorization: bool = False
    timestamp: int = 0

    def to_dict(self) -> dict:
        return {
            "schema_version": RECON_SCHEMA_VERSION,
            "program_id": self.program_id,
            "program_name": self.program_name,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "assets": [a.to_dict() for a in self.assets],
            "total_discovered": self.total_discovered,
            "total_in_scope": self.total_in_scope,
            "total_out_of_scope": self.total_out_of_scope,
            "source": self.source,
            "timestamp_epoch": self.timestamp_epoch,
            "has_authorization": self.has_authorization,
            "timestamp": self.timestamp,
        }


class ReconBot:
    """Reconciliation agent that discovers and ranks assets.

    Wraps the existing CampaignManager and campaign_target_selection.
    Never infers authorization from discovery.
    """

    def __init__(self, campaign_manager: CampaignManager | None = None,
                 current_epoch: Any = None) -> None:
        self._manager = campaign_manager
        self._now = current_epoch or _default_epoch

    def reconcile_program(self, program_id: str) -> ReconResult:
        """Discover and rank all assets for a program.

        This is a read-only operation. It does NOT authorize anything.
        """
        # Load program info through the existing manager
        program = self._manager._coordinator.load_program(program_id)
        discovery = self._manager._coordinator.discover_campaign_targets(program_id)

        assets: List[AssetInfo] = []
        for idx, target in enumerate(discovery.targets):
            asset = AssetInfo(
                target_url=target.target_url,
                asset_type=target.asset_type.value if hasattr(target.asset_type, 'value') else str(target.asset_type),
                source="campaign_target_discovery",
                discovered_epoch=int(self._now()),
                scope_fingerprint=discovery.scope_fingerprint,
                rank=idx + 1,
                evidence_count=0,
                metadata={
                    "discovery_id": discovery.discovery_id,
                    "rejected_count": len(discovery.rejected),
                },
            )
            assets.append(asset)

        return ReconResult(
            program_id=program_id,
            program_name=program.name,
            scope_fingerprint=discovery.scope_fingerprint,
            snapshot_id=self._snapshot_id_for(program_id),
            assets=tuple(assets),
            total_discovered=len(discovery.targets),
            total_in_scope=len(discovery.targets),
            total_out_of_scope=len(discovery.rejected),
            source="campaign_target_discovery",
            timestamp_epoch=int(self._now()),
        )

    def _snapshot_id_for(self, program_id: str) -> str:
        """The scope snapshot the campaign coordinator would use.

        A campaign's snapshot id is minted by the coordinator when a campaign
        is started, not by target discovery, so there is no snapshot id on a
        discovery result.  Reconciliation therefore reports the snapshot the
        *existing* campaigns for this program use, and an empty string when
        the program has no campaign yet.  It never invents one.
        """
        coordinator = getattr(self._manager, "_coordinator", None)
        if coordinator is None:
            return ""
        try:
            campaigns = self._manager.list_campaigns()
        except Exception:
            return ""
        for row in campaigns or ():
            if str(row.get("program_id") or "") != str(program_id):
                continue
            try:
                session = coordinator.resume_campaign(str(row.get("campaign_id")))
            except Exception:
                continue
            snapshot_id = str(getattr(session, "snapshot_id", "") or "")
            if snapshot_id:
                return snapshot_id
        return ""

    def rank_assets(self, program_id: str,
                    capability_id: str = "") -> TargetSelectionDecision:
        """Rank assets for a program.

        This is a read-only operation. It does NOT authorize anything.
        """
        return self._manager._coordinator.select_campaign_target(
            program_id=program_id,
            capability_id=capability_id or "controlled_duplicate_parameter_observation",
        )

    def get_program_info(self, program_id: str) -> Mapping[str, Any]:
        """Get program info (read-only)."""
        program = self._manager._coordinator.load_program(program_id)
        return {
            "program_id": program.program_id,
            "name": program.name,
            "platform": program.platform.value if program.platform else None,
            "status": program.status.value if program.status else None,
            "reward": program.reward,
            "url": program.url,
            "last_reviewed": program.last_reviewed,
            "notes": program.notes,
            "has_scope": program.scope is not None,
            "in_scope_count": len(program.scope.in_scope) if program.scope else 0,
            "out_of_scope_count": len(program.scope.out_of_scope) if program.scope else 0,
        }

    def discover_assets(self, program_id: str, *,
                        scope_fingerprint: str = "") -> ReconResult:
        """Discover and rank all assets for a program.

        This is a read-only operation. It does NOT authorize anything.
        Alias for reconcile_program.
        """
        if self._manager is None:
            # Return empty result when no manager is available
            return ReconResult(
                program_id=program_id,
                program_name="",
                scope_fingerprint=scope_fingerprint,
                snapshot_id="",
                assets=(),
                total_discovered=0,
                total_in_scope=0,
                total_out_of_scope=0,
                source="recon_bot",
                timestamp_epoch=int(self._now()),
            )
        return self.reconcile_program(program_id)


def _default_epoch() -> int:
    import time
    return int(time.time())
