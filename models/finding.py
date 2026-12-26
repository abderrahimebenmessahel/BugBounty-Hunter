from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    # The severity of a record that does not state one.  "info" would be an
    # assertion that the issue is merely informational; a record that carries
    # no severity claim must say so instead of guessing one.
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    CERTAIN = "certain"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    # The confidence of a record whose source expressed none.
    UNKNOWN = "unknown"


class FindingStatus(str, Enum):
    DRAFT = "draft"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    SUBMITTED = "submitted"
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"


@dataclass
class Finding:
    """The canonical finding record.

    One record serves every analytical engine.  The first block is the
    original report-lifecycle shape; the second block adds what a finding
    *chain* is made of -- the entry precondition, the trust boundary, the
    attacker capability, the assumed security controls, the dependencies and
    the explicit uncertainty.  Those fields are empty or unknown unless a
    source actually established them; an empty list means "not established",
    never "there are none".

    The third block is the normalization provenance: which record this came
    from, which references it carries, and which epistemic class the policy
    assigned to it.  The epistemic class is recorded rather than self-declared
    -- ``agent.finding_class_policy`` re-checks it against the ceiling its
    source type is allowed to reach, so a hand-built record cannot promote
    itself by writing a class into a field.
    """

    # -- report-lifecycle shape ------------------------------------------------
    finding_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    program_id: str = ""
    asset: str = ""
    vuln_category: str = ""
    title: str = ""
    severity: Severity = Severity.UNKNOWN
    confidence: Confidence = Confidence.UNKNOWN
    evidence_refs: list[str] = field(default_factory=list)
    status: FindingStatus = FindingStatus.DRAFT
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    analyst_notes: str = ""

    # -- chain-relevant fields -------------------------------------------------
    preconditions: list[str] = field(default_factory=list)
    trust_boundary: str = ""
    attacker_capability: str = ""
    security_control_assumptions: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    uncertainty: str = ""

    # -- normalization provenance ---------------------------------------------
    source_type: str = ""
    source_id: str = ""
    source_references: list[str] = field(default_factory=list)
    supporting_evidence: list[str] = field(default_factory=list)
    provenance_notes: str = ""
    epistemic_class: str = ""
    epistemic_basis: str = ""

    def __post_init__(self):
        if isinstance(self.severity, str):
            self.severity = Severity(self.severity)
        if isinstance(self.confidence, str):
            self.confidence = Confidence(self.confidence)
        if isinstance(self.status, str):
            self.status = FindingStatus(self.status)

    def touch(self) -> None:
        self.updated_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["status"] = self.status.value
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        return cls(**data)

    @classmethod
    def from_json(cls, json_str: str) -> Finding:
        return cls.from_dict(json.loads(json_str))
