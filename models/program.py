from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from .scope import Scope


class Platform(str, Enum):
    BUGCROWD = "bugcrowd"
    HACKERONE = "hackerone"
    OTHER = "other"


class ProgramStatus(str, Enum):
    ACTIVE = "active"
    PAUSED = "paused"
    CLOSED = "closed"
    UNKNOWN = "unknown"


@dataclass
class RewardInfo:
    currency: str = "USD"
    min_reward: Optional[float] = None
    max_reward: Optional[float] = None
    has_bounty: bool = False


@dataclass
class Program:
    program_id: str
    name: str
    platform: Platform = Platform.OTHER
    status: ProgramStatus = ProgramStatus.UNKNOWN
    reward: RewardInfo = field(default_factory=RewardInfo)
    url: str = ""
    last_reviewed: Optional[str] = None
    notes: str = ""
    scope: Optional[Scope] = None
    restrictions: list[str] = field(default_factory=list)

    def __post_init__(self):
        if isinstance(self.platform, str):
            self.platform = Platform(self.platform)
        if isinstance(self.status, str):
            self.status = ProgramStatus(self.status)
        if isinstance(self.scope, dict):
            self.scope = Scope.from_dict(self.scope)

    def touch_reviewed(self) -> None:
        self.last_reviewed = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "name": self.name,
            "platform": self.platform.value,
            "status": self.status.value,
            "reward": asdict(self.reward),
            "url": self.url,
            "last_reviewed": self.last_reviewed,
            "notes": self.notes,
            "scope": self.scope.to_dict() if self.scope else None,
            "restrictions": list(self.restrictions),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> Program:
        data = dict(data)
        if "reward" in data and isinstance(data["reward"], dict):
            data["reward"] = RewardInfo(**data["reward"])
        elif isinstance(data.get("reward"), bool):
            # The legacy HackerOne serialization stored the reward as a bare
            # boolean.  Reading it as what it is keeps the record usable
            # instead of making it unreadable to the whole system.
            data["reward"] = RewardInfo(currency="USD", has_bounty=data["reward"])
        scope_data = data.get("scope")
        if scope_data is None and data.get("in_scope") is not None:
            # The legacy serialization kept the scope at the top level and
            # named each asset "asset" rather than "value".  It is mapped
            # explicitly here; nothing is guessed and nothing is widened.
            scope_data = {
                "program_id": str(data.get("program_id") or ""),
                "in_scope": [_legacy_asset(a) for a in (data.get("in_scope") or [])],
                "out_of_scope": [_legacy_asset(a)
                                 for a in (data.get("out_of_scope") or [])],
            }
            data.pop("in_scope", None)
            data.pop("out_of_scope", None)
        if isinstance(scope_data, dict):
            data["scope"] = Scope.from_dict(scope_data)
        return cls(**data)

    @classmethod
    def from_json(cls, json_str: str) -> Program:
        return cls.from_dict(json.loads(json_str))


def _legacy_asset(entry: object) -> dict:
    """Map one legacy scope asset onto the canonical asset shape.

    The legacy form was ``{"asset": "<value>", "asset_type": "<type>"}``.
    The canonical form is ``{"value": ..., "asset_type": ...}``.  Only the
    key is renamed: the value, the type and the absence of a description are
    carried across unchanged, so the mapped record authorizes exactly what
    the stored one did.
    """
    if isinstance(entry, dict):
        mapped = dict(entry)
        if "value" not in mapped and "asset" in mapped:
            mapped["value"] = mapped.pop("asset")
        return mapped
    return {"value": str(entry)}
