"""HackerOne Scope Adapter - Maps HackerOne structured scope records to internal Scope model.

This module provides parsing functions to convert flattened HackerOne structured
scope records (from HttpHackerOneScopeTransport) into dictionaries suitable for
creating Scope objects.
"""

from __future__ import annotations

from typing import Dict, Any, List, Optional
from datetime import datetime, UTC
from urllib.parse import urlsplit
from models.scope import (Scope, ScopeAsset, AssetType, ScopeRestriction,
                          SCOPE_SEMANTICS_WILDCARD_V2)


def normalize_hackerone_scope_asset(asset_identifier: str, asset_type: Any) -> tuple[str, str]:
    """Normalize only an authoritative HTTP(S) root URL to its hostname.

    The second item preserves the original representation for durable scope
    provenance.  URL assets with a path, port, query, or fragment remain
    unchanged, because reducing them to a host would broaden their scope.
    """
    type_value = asset_type.value if isinstance(asset_type, AssetType) else asset_type
    if type_value != AssetType.URL.value or not isinstance(asset_identifier, str):
        return asset_identifier, ""
    candidate = asset_identifier.strip()
    if not candidate.startswith(("http://", "https://")):
        return asset_identifier, ""
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise ValueError("HackerOne URL scope asset is malformed") from exc
    if (parts.scheme not in ("http", "https") or not parts.hostname
            or parts.username or parts.password or parts.port is not None
            or parts.path not in ("", "/") or parts.query or parts.fragment
            or "*" in parts.hostname):
        if "*" in candidate or not parts.hostname:
            raise ValueError("HackerOne URL scope asset is malformed")
        return asset_identifier, ""
    return parts.hostname.lower(), asset_identifier


def parse_hackerone_scope_record(raw_record: Dict[str, Any], program_id: str) -> Dict[str, Any]:
    """
    Parse a flattened HackerOne structured scope record into a dictionary for Scope asset creation.

    Args:
        raw_record: A dictionary from HttpHackerOneScopeTransport._flatten_scope_resource().
        program_id: The program ID this scope belongs to (for cross-program isolation).

    Returns:
        A dictionary with keys matching the ScopeAsset model's expected fields.
    """
    parsed: Dict[str, Any] = {
        "asset_identifier": "",
        "asset_type": AssetType.OTHER,
        "description": "",
    }

    # Asset identifier (required)
    asset_identifier = raw_record.get("asset_identifier")
    if isinstance(asset_identifier, str):
        parsed["asset_identifier"] = asset_identifier

    # Asset type mapping
    asset_type_raw = raw_record.get("asset_type")
    if isinstance(asset_type_raw, str):
        try:
            # asset_type is already mapped to our enum values by the transport
            parsed["asset_type"] = AssetType(asset_type_raw)
        except ValueError:
            parsed["asset_type"] = AssetType.OTHER

    try:
        normalized, authoritative_value = normalize_hackerone_scope_asset(
            parsed["asset_identifier"], parsed["asset_type"])
    except ValueError:
        # A URL-shaped asset that cannot be reduced to a hostname without
        # broadening it (e.g. "https://*.example.com/") is dropped rather
        # than rewritten.  The declared string is preserved verbatim in the
        # scope notes so nothing is silently lost, and no broadened
        # approximation of it ever enters the authorization surface.
        parsed["asset_identifier"] = ""
        parsed["dropped_malformed_asset"] = asset_identifier
        return parsed

    parsed["asset_identifier"] = normalized
    if authoritative_value:
        parsed["authoritative_value"] = authoritative_value

    # Description from instruction
    instruction = raw_record.get("instruction")
    if isinstance(instruction, str):
        parsed["description"] = instruction

    return parsed


def build_scope_from_hackerone_records(
    scope_records: List[Dict[str, Any]], 
    program_id: str,
    handle: str,
    *,
    semantics_version: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Build a complete Scope dictionary from multiple HackerOne scope records.

    Args:
        scope_records: List of flattened scope records from scope transport.
        program_id: The program ID this scope belongs to.
        handle: The HackerOne program handle (for reference).

    Returns:
        A dictionary matching the internal Scope model structure.
    """
    in_scope: List[Dict[str, Any]] = []
    out_of_scope: List[Dict[str, Any]] = []
    allowed_types: List[str] = []
    dropped_assets: List[str] = []

    for scope_rec in scope_records:
        # Parse the individual scope record
        parsed_asset = parse_hackerone_scope_record(scope_rec, program_id)

        asset_identifier = parsed_asset.get("asset_identifier", "")
        asset_type = parsed_asset.get("asset_type", AssetType.OTHER)
        description = parsed_asset.get("description", "")

        if not asset_identifier:
            if parsed_asset.get("dropped_malformed_asset"):
                dropped_assets.append(parsed_asset["dropped_malformed_asset"])
            continue

        # Build asset dict for Scope model
        asset_dict = {
            "value": asset_identifier,
            "asset_type": asset_type.value if isinstance(asset_type, AssetType) else asset_type,
            "description": description,
        }
        if parsed_asset.get("authoritative_value"):
            asset_dict["authoritative_value"] = parsed_asset["authoritative_value"]

        # Track allowed types
        if asset_type not in allowed_types:
            allowed_types.append(asset_type.value if isinstance(asset_type, AssetType) else asset_type)

        # Determine in_scope vs out_of_scope based on eligible_for_submission
        eligible_for_submission = scope_rec.get("eligible_for_submission", True)
        if eligible_for_submission:
            in_scope.append(asset_dict)
        else:
            out_of_scope.append(asset_dict)

    # Build scope dictionary matching internal Scope model
    notes = f"HackerOne program handle: {handle}"
    if dropped_assets:
        notes += ("; un-normalizable URL scope assets dropped (preserved verbatim, "
                  "never broadened): " + ", ".join(dropped_assets))

    scope_dict = {
        "program_id": program_id,
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "allowed_types": allowed_types,
        "restrictions": [],
        "testing_limitations": [],
        "notes": notes,
        "source": "HackerOne",
        "last_validated": datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
    }
    if semantics_version is not None:
        if semantics_version != SCOPE_SEMANTICS_WILDCARD_V2:
            raise ValueError("unsupported HackerOne scope semantics version")
        scope_dict["semantics_version"] = semantics_version

    return scope_dict


def merge_scope_into_program(
    program_record: Dict[str, Any],
    scope_records: List[Dict[str, Any]],
    *,
    semantics_version: Optional[int] = None
) -> Dict[str, Any]:
    """
    Merge HackerOne scope records into a program record.

    This is used by the HackerOneIngestionAdapter to attach scope data
    to program records before yielding them.

    Args:
        program_record: The program record (from parse_hackerone_program_record).
        scope_records: List of flattened scope records from scope transport.

    ``semantics_version`` selects how the published scope is READ.  Version 1
    (the default) keeps the historical text matching, in which a published
    wildcard such as ``*.booking.com`` matches nothing -- so a program that
    publishes its scope as a wildcard authorizes nothing at all.  Version 2
    honours the published wildcard grammar.  The caller states which the
    program's scope was READ under; the merge does not guess, because guessing
    a semantics version changes what is authorized.

    Returns:
        Program record with scope field populated.
    """
    program_id = program_record.get("program_id") or ""
    handle = program_record.get("handle", "")
    
    scope_dict = build_scope_from_hackerone_records(
        scope_records, program_id, handle, semantics_version=semantics_version)
    program_record["scope"] = scope_dict
    
    return program_record
