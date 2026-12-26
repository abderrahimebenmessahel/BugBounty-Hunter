"""Windows-safe campaign identity and direct-child path containment."""

from __future__ import annotations

import os
from pathlib import Path

_RESERVED_BASENAMES = frozenset({
    "CON", "PRN", "AUX", "NUL", "CLOCK$",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
})


def validate_campaign_id(campaign_id: str) -> str:
    """Return a safe single path segment, or raise ``ValueError``.

    Rejects traversal, drive-qualified forms, trailing dot/space aliases,
    control/non-ASCII characters and Windows reserved device names.
    """
    if not isinstance(campaign_id, str) or not campaign_id or \
            len(campaign_id) > 128 or campaign_id != campaign_id.strip():
        raise ValueError("malformed campaign id")
    if not campaign_id.isascii() or any(ord(char) < 32 for char in campaign_id):
        raise ValueError("malformed campaign id")
    if campaign_id in (".", "..") or campaign_id.endswith((".", " ")):
        raise ValueError("malformed campaign id")
    if ":" in campaign_id or "/" in campaign_id or "\\" in campaign_id:
        raise ValueError("malformed campaign id")
    if not campaign_id[0].isalnum() or any(
            not (char.isalnum() or char in "-._") for char in campaign_id):
        raise ValueError("malformed campaign id")
    if campaign_id.split(".", 1)[0].upper() in _RESERVED_BASENAMES:
        raise ValueError("malformed campaign id")
    return campaign_id


def campaign_child_path(root: Path, campaign_id: str, *parts: str) -> Path:
    """Resolve one direct campaign child, refusing aliases/containment drift."""
    validate_campaign_id(campaign_id)
    base = Path(root).resolve()
    raw_candidate = base / campaign_id
    if raw_candidate.is_symlink() or os.path.isjunction(raw_candidate):
        raise ValueError("campaign path aliases another campaign")
    candidate = raw_candidate.resolve()
    if candidate.parent != base:
        raise ValueError("campaign path escapes its designated root")
    if any(part in ("", ".", "..") or "/" in part or "\\" in part
           for part in parts):
        raise ValueError("malformed campaign artifact path")
    raw_artifact = candidate.joinpath(*parts)
    if raw_artifact.is_symlink() or os.path.isjunction(raw_artifact):
        raise ValueError("campaign artifact aliases another campaign")
    artifact = raw_artifact.resolve()
    if os.path.commonpath((str(base), str(artifact))) != str(base) or \
            (parts and artifact.parent != candidate) or \
            (not parts and artifact != candidate):
        raise ValueError("campaign artifact escapes its designated campaign")
    return artifact
