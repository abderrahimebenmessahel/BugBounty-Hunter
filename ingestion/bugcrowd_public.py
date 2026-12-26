from __future__ import annotations

from typing import Dict, Any, Optional, List
from models.program import Program, ProgramStatus, RewardInfo, Platform
from models.scope import Scope, ScopeAsset, AssetType, ScopeRestriction
import json


def parse_public_program_record(raw_record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Parse a Bugcrowd public program record into a dictionary suitable for creating a Program object.

    Args:
        raw_record: A dictionary representing a public program record from Bugcrowd's public program discovery.
                    Can be either a flat dictionary (legacy format) or a JSON:API resource object.

    Returns:
        A dictionary with keys matching the Program model's expected fields.

    Note:
        This function does not perform network requests. It is purely a data mapping layer.
        Unknown or unsupported fields in the raw record are ignored.
        Missing information is left as default values (None, empty strings, empty lists) rather than guessed.
    """
    # Initialize with default values
    parsed: Dict[str, Any] = {
        "program_id": None,
        "name": "",
        "platform": Platform.BUGCROWD.value,  # We know it's from Bugcrowd public program discovery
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
        "restrictions": [],  # Program-level restrictions (list of strings)
    }

    # Determine if the record is in JSON:API format
    is_jsonapi = (
        isinstance(raw_record, dict)
        and "attributes" in raw_record and isinstance(raw_record["attributes"], dict)
        and "relationships" in raw_record and isinstance(raw_record["relationships"], dict)
    )

    # Helper to get a value from either JSON:API attributes or flat record
    def get_attr(key: str, default=None):
        if is_jsonapi:
            return raw_record["attributes"].get(key, default)
        else:
            return raw_record.get(key, default)

    # Helper to get a relationship data (may be embedded resource object or just identifier)
    def get_rel_data(rel_name: str):
        if not is_jsonapi:
            return None
        rel = raw_record["relationships"].get(rel_name)
        if rel is None:
            return None
        # If the relationship data is a resource object (has attributes), return it
        if isinstance(rel, dict) and "data" in rel:
            data = rel["data"]
            # If data is a list, we handle elsewhere (for target_groups)
            if isinstance(data, dict) and ("attributes" in data or "id" in data):
                return data
            # If data is a list of resource objects, we return the list
            if isinstance(data, list):
                # Check if each item is a resource object
                if data and isinstance(data[0], dict) and ("attributes" in data[0] or "id" in data[0]):
                    return data
        # If the relationship data is just an identifier (or empty), return None for now
        return None

    # Program identity
    if is_jsonapi:
        if "id" in raw_record and isinstance(raw_record["id"], str):
            parsed["program_id"] = raw_record["id"]
    else:
        # Fallback to flat record
        if "id" in raw_record and isinstance(raw_record["id"], str):
            parsed["program_id"] = raw_record["id"]
        elif "program_id" in raw_record and isinstance(raw_record["program_id"], str):
            parsed["program_id"] = raw_record["program_id"]

    # Name
    name = get_attr("name")
    if isinstance(name, str):
        parsed["name"] = name

    # Status mapping
    status = get_attr("status")
    if isinstance(status, str):
        status_mapping = {
            "active": ProgramStatus.ACTIVE,
            "paused": ProgramStatus.PAUSED,
            "closed": ProgramStatus.CLOSED,
        }
        status_lower = status.lower()
        if status_lower in status_mapping:
            parsed["status"] = status_mapping[status_lower].value

    # URL
    url = get_attr("url")
    if isinstance(url, str):
        parsed["url"] = url

    # Notes: we can use for miscellaneous information
    notes_parts = []
    description = get_attr("description")
    if isinstance(description, str):
        notes_parts.append(description)
    notes = get_attr("notes")
    if isinstance(notes, str):
        notes_parts.append(notes)
    if notes_parts:
        parsed["notes"] = " ".join(notes_parts)

    # Reward/bounty information
    reward_info = parsed["reward"]
    # has_bounty
    bounty = get_attr("bounty")
    if isinstance(bounty, bool):
        reward_info["has_bounty"] = bounty
    # currency
    currency = get_attr("currency")
    if isinstance(currency, str):
        reward_info["currency"] = currency
    # min_reward and max_reward
    for field in ("min_bounty", "max_bounty", "min_reward", "max_reward"):
        val = get_attr(field)
        if val is not None:
            try:
                value = float(val)
                if field.startswith("min"):
                    reward_info["min_reward"] = value
                else:
                    reward_info["max_reward"] = value
            except (ValueError, TypeError):
                pass  # Leave as None if conversion fails

    # Scope: we expect a field like 'scope' that might be a dictionary (flat) or a relationship to a scope resource
    scope_data = None
    if is_jsonapi:
        # Try to get scope from relationships (if it's a relationship to a scope resource)
        scope_rel_data = get_rel_data("scope")
        if scope_rel_data is not None and isinstance(scope_rel_data, dict):
            # Extract attributes from the scope resource
            scope_attrs = scope_rel_data.get("attributes", {})
            if isinstance(scope_attrs, dict):
                scope_data = scope_attrs
        # If not found in relationships, fall back to attributes (if the scope is embedded in attributes)
        if scope_data is None:
            maybe_scope = get_attr("scope")
            if isinstance(maybe_scope, dict):
                scope_data = maybe_scope
    else:
        # Flat record: scope might be directly in the record
        if "scope" in raw_record and isinstance(raw_record["scope"], dict):
            scope_data = raw_record["scope"]

    if scope_data:
        # Parse the scope data into our Scope model
        scope_dict = {
            "program_id": parsed["program_id"] or "",  # default, may be overridden below
            "in_scope": [],
            "out_of_scope": [],
            "allowed_types": [],
            "restrictions": [],
            "testing_limitations": [],
            "notes": "",
            "source": "Bugcrowd",
            "last_validated": None,
        }
        # in_scope assets
        if "in_scope" in scope_data and isinstance(scope_data["in_scope"], list):
            for asset in scope_data["in_scope"]:
                if isinstance(asset, dict) and "value" in asset and "asset_type" in asset:
                    try:
                        asset_type_value = asset["asset_type"]
                        if isinstance(asset_type_value, str):
                            asset_type_value = asset_type_value.lower()
                        # Build a dict that ScopeAsset.from_dict can understand
                        asset_dict = {
                            "value": asset["value"],
                            "asset_type": asset_type_value,
                            "description": asset.get("description", ""),
                        }
                        scope_dict["in_scope"].append(asset_dict)
                    except (ValueError, KeyError):
                        # Skip invalid asset
                        pass
                elif isinstance(asset, str):
                    # If it's just a string, treat as DOMAIN? We'll skip for safety.
                    pass
        # out_of_scope assets
        if "out_of_scope" in scope_data and isinstance(scope_data["out_of_scope"], list):
            for asset in scope_data["out_of_scope"]:
                if isinstance(asset, dict) and "value" in asset and "asset_type" in asset:
                    try:
                        asset_type_value = asset["asset_type"]
                        if isinstance(asset_type_value, str):
                            asset_type_value = asset_type_value.lower()
                        asset_dict = {
                            "value": asset["value"],
                            "asset_type": asset_type_value,
                            "description": asset.get("description", ""),
                        }
                        scope_dict["out_of_scope"].append(asset_dict)
                    except (ValueError, KeyError):
                        pass
                elif isinstance(asset, str):
                    pass
        # allowed_types
        if "allowed_types" in scope_data and isinstance(scope_data["allowed_types"], list):
            for t in scope_data["allowed_types"]:
                try:
                    if isinstance(t, str):
                        t = t.lower()
                    scope_dict["allowed_types"].append(AssetType(t))
                except ValueError:
                    pass
        # restrictions (scope-level)
        if "restrictions" in scope_data and isinstance(scope_data["restrictions"], list):
            for r in scope_data["restrictions"]:
                try:
                    if isinstance(r, str):
                        r = r.lower()
                    scope_dict["restrictions"].append(ScopeRestriction(r))
                except ValueError:
                    pass
        # testing_limitations
        if "testing_limitations" in scope_data and isinstance(scope_data["testing_limitations"], list):
            scope_dict["testing_limitations"] = scope_data["testing_limitations"]
        # notes
        if "notes" in scope_data and isinstance(scope_data["notes"], str):
            scope_dict["notes"] = scope_data["notes"]
        # source
        if "source" in scope_data and isinstance(scope_data["source"], str):
            scope_dict["source"] = scope_data["source"]
        # last_validated
        if "last_validated" in scope_data and isinstance(scope_data["last_validated"], str):
            scope_dict["last_validated"] = scope_data["last_validated"]

        # Override program_id in scope with the top-level program_id (fail-closed)
        if parsed["program_id"]:
            scope_dict["program_id"] = parsed["program_id"]
        parsed["scope"] = scope_dict

    # Program-level restrictions (list of strings)
    if is_jsonapi:
        restrictions = get_attr("restrictions")
    else:
        restrictions = raw_record.get("restrictions")
    if isinstance(restrictions, list):
        parsed["restrictions"] = [
            str(r) for r in restrictions if isinstance(r, (str, int, float))
        ]

    # Safe harbor information: we don't have a field in Program, so we might put in notes?
    if is_jsonapi:
        safe_harbor = get_attr("safe_harbor")
    else:
        safe_harbor = raw_record.get("safe_harbor")
    if isinstance(safe_harbor, bool) and safe_harbor and parsed["notes"]:
        parsed["notes"] = (parsed["notes"] + " Safe harbor: true").strip()

    # Dates: we don't have a field in Program for dates other than last_reviewed.
    # We might map 'created_at' or 'updated_at' to last_reviewed? We'll skip for now.

    # Remove None program_id? We'll leave it as None and let the ProgramNormalizer/ProgramValidator handle it.
    return parsed