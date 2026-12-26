"""HackerOne Program Adapter - Maps HackerOne program records to internal Program model.

This module provides parsing functions to convert flattened HackerOne program
records (from HttpHackerOneProgramTransport) into dictionaries suitable for
creating Program objects.
"""

from __future__ import annotations

from typing import Dict, Any, Optional, List
from models.program import Program, ProgramStatus, RewardInfo, Platform


def parse_hackerone_program_record(raw_record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parse a flattened HackerOne program record into a dictionary for Program creation.

    Args:
        raw_record: A dictionary from HttpHackerOneProgramTransport._flatten_program_resource().

    Returns:
        A dictionary with keys matching the Program model's expected fields.

    Note:
        This function does not perform network requests. It is purely a data mapping layer.
        The 'scope' field will be None initially - it should be populated by the
        HackerOne scope adapter if scope data is available.
    """
    # Initialize with default values matching Program model
    parsed: Dict[str, Any] = {
        "program_id": None,
        "name": "",
        "platform": Platform.HACKERONE.value,
        "status": ProgramStatus.UNKNOWN.value,
        "reward": {
            "currency": "USD",
            "min_reward": None,
            "max_reward": None,
            "has_bounty": False,
        },
        "url": "",
        "last_reviewed": None,
        "notes": "",
        "scope": None,
        "restrictions": [],
    }

    # Program identity - HackerOne uses numeric IDs
    if "program_id" in raw_record and raw_record["program_id"]:
        parsed["program_id"] = str(raw_record["program_id"])

    # Name
    name = raw_record.get("name")
    if isinstance(name, str):
        parsed["name"] = name

    # Status
    status = raw_record.get("status")
    if isinstance(status, str):
        status_mapping = {
            "active": ProgramStatus.ACTIVE,
            "paused": ProgramStatus.PAUSED,
            "closed": ProgramStatus.CLOSED,
            "unknown": ProgramStatus.UNKNOWN,
        }
        status_lower = status.lower()
        if status_lower in status_mapping:
            parsed["status"] = status_mapping[status_lower].value

    # URL
    url = raw_record.get("url")
    if isinstance(url, str):
        parsed["url"] = url

    # Notes: description from HackerOne
    notes = raw_record.get("notes")
    if isinstance(notes, str):
        parsed["notes"] = notes

    # Reward/bounty information
    reward_info = parsed["reward"]
    reward_raw = raw_record.get("reward")
    if isinstance(reward_raw, dict):
        # has_bounty
        if "has_bounty" in reward_raw and isinstance(reward_raw["has_bounty"], bool):
            reward_info["has_bounty"] = reward_raw["has_bounty"]
        # currency
        if "currency" in reward_raw and isinstance(reward_raw["currency"], str):
            reward_info["currency"] = reward_raw["currency"]
        # min_reward and max_reward
        for field in ("min_reward", "max_reward"):
            if field in reward_raw and reward_raw[field] is not None:
                try:
                    reward_info[field] = float(reward_raw[field])
                except (ValueError, TypeError):
                    pass  # Leave as None if conversion fails

    # Handle - HackerOne specific field for scope endpoint
    handle = raw_record.get("handle")
    if isinstance(handle, str):
        parsed["handle"] = handle

    # Structured scopes URL (for reference)
    scopes_url = raw_record.get("structured_scopes_url")
    if isinstance(scopes_url, str):
        parsed["structured_scopes_url"] = scopes_url

    # Scope exclusions URL (for reference)
    exclusions_url = raw_record.get("scope_exclusions_url")
    if isinstance(exclusions_url, str):
        parsed["scope_exclusions_url"] = exclusions_url

    # Scope field - may already be populated by adapter merge
    if "scope" in raw_record and raw_record["scope"] is not None:
        parsed["scope"] = raw_record["scope"]

    # Restrictions (program-level)
    restrictions = raw_record.get("restrictions")
    if isinstance(restrictions, list):
        parsed["restrictions"] = [
            str(r) for r in restrictions if isinstance(r, (str, int, float))
        ]

    return parsed