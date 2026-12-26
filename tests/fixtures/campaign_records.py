"""Valid signed-ledger registry records for offline recovery fixtures."""

from __future__ import annotations

from pathlib import Path

from agent.campaign_manager import CampaignRecord, CampaignRegistry


def ensure_campaign_record(root: Path, campaign_id: str,
                           fingerprint: str = "fixture-campaign") -> str:
    """Create or reuse a valid registry record and return its fingerprint."""
    registry = CampaignRegistry(Path(root) / "campaign_manager")
    existing = registry.load(campaign_id)
    if existing is not None:
        return existing.campaign_fingerprint
    record = CampaignRecord(
        campaign_id=campaign_id,
        program_id="fixture-program",
        capability_id="controlled_duplicate_parameter_observation",
        objective="fixture recovery operation",
        scope_fingerprint="",
        snapshot_id="",
        campaign_fingerprint=fingerprint,
        created_epoch=1,
        updated_epoch=1,
    )
    registry.save(record)
    return fingerprint
