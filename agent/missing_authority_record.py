"""Spec section 14: a refused execution becomes a missing-authority record.

Real-evidence execution runs sixteen named gates
(:meth:`CampaignManager._run_gates`).  The invariant the spec states is that
when any of the sixteen is absent, the system does not request authority, does
not create an authorization, and does not send a request -- instead it records
*which authority is missing and what would satisfy it*.

The gate sequence already stops at the first FAIL with ``requests_made == 0``
and creates no authorization; the ledger keeps a ``gate_failed`` event.  This
module names that refusal as a first-class record so an operator reads a
remediation instruction rather than an internal gate name.  It is a pure
projection over an execution outcome: it creates no authority, issues no
request, and never repairs anything.

The sixteen conditions, grouped by the authority they concern:

* campaign       -- the campaign record and session exist (1)
* integrity      -- replay token and ledger chain verify (2, 14)
* identity       -- program, scope, snapshot and target belong to this
                    campaign (3-6)
* capability     -- the capability is registered and is this campaign's (7)
* approval       -- the operator's approval reference is recorded and matches (8)
* authorization  -- an envelope exists and binds this exact operation, target,
                    method, budget and expiry (9-12)
* safety         -- the envelope's safety policy is non-empty and coherent (13)
* route          -- the runner is the real Phase 31 route (15)
* state          -- the campaign is not paused or terminal (16)
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
from typing import Any, Mapping, Optional, Tuple

RECORD_SCHEMA_VERSION = "bbh-missing-authority-record-v1"


class MissingAuthorityCategory(str, Enum):
    """The kind of authority a refused execution lacks."""

    CAMPAIGN = "campaign"
    INTEGRITY = "integrity"
    IDENTITY = "identity"
    CAPABILITY = "capability"
    APPROVAL = "approval"
    AUTHORIZATION = "authorization"
    BUDGET = "budget"
    SAFETY = "safety"
    ROUTE = "route"
    STATE = "state"


# gate name -> (category, what would satisfy the condition).  Kept alongside
# the gate sequence it describes; a gate absent from this table is a gate whose
# refusal cannot be explained, which the record itself refuses to hide.
_GATE_AUTHORITY: Tuple[Tuple[str, MissingAuthorityCategory, str], ...] = (
    ("campaign_loaded", MissingAuthorityCategory.CAMPAIGN,
     "create or resume the campaign so a record and session exist"),
    ("integrity_verified", MissingAuthorityCategory.INTEGRITY,
     "reload the session from its persisted state so the replay token and "
     "ledger chain verify"),
    ("program_verified", MissingAuthorityCategory.IDENTITY,
     "the session's program must equal the campaign record's program"),
    ("scope_verified", MissingAuthorityCategory.IDENTITY,
     "the session's scope fingerprint must match the campaign record's scope"),
    ("snapshot_verified", MissingAuthorityCategory.IDENTITY,
     "the session's snapshot must match the campaign record's snapshot"),
    ("target_verified", MissingAuthorityCategory.IDENTITY,
     "execute against the target the campaign deterministically selected"),
    ("capability_verified", MissingAuthorityCategory.CAPABILITY,
     "the capability must be registered and be this campaign's own capability"),
    ("approval_verified", MissingAuthorityCategory.APPROVAL,
     "the operator's approval reference must be recorded and must cover this "
     "exact target"),
    ("authorization_envelope_verified", MissingAuthorityCategory.AUTHORIZATION,
     "an authorization envelope issued by the program's authority must be "
     "received by the campaign"),
    ("envelope_binding_verified", MissingAuthorityCategory.AUTHORIZATION,
     "the envelope must bind this exact target, program, capability and method"),
    ("expiration_verified", MissingAuthorityCategory.AUTHORIZATION,
     "the envelope must not be expired at execution time"),
    ("budget_verified", MissingAuthorityCategory.BUDGET,
     "the envelope's remaining budget and per-operation bound must cover the "
     "requested request count"),
    ("safety_policy_verified", MissingAuthorityCategory.SAFETY,
     "the envelope must carry a non-empty safety policy that does not forbid "
     "the whole operation"),
    ("replay_token_verified", MissingAuthorityCategory.INTEGRITY,
     "the session material must still match its stored replay token"),
    ("execution_route_verified", MissingAuthorityCategory.ROUTE,
     "the runner must be the real Phase 31 LiveValidationRunner"),
    ("campaign_not_blocked", MissingAuthorityCategory.STATE,
     "resume the campaign; it must not be paused or in a terminal state"),
)

GATE_NAMES: Tuple[str, ...] = tuple(item[0] for item in _GATE_AUTHORITY)
GATE_COUNT = len(_GATE_AUTHORITY)

# Spec section 14 states sixteen conditions.  A table that drifts from sixteen
# would silently change what a refusal means, so the count is structural here.
assert GATE_COUNT == 16, "the sixteen execution gates must number sixteen"
assert len(set(GATE_NAMES)) == 16, "each of the sixteen gates is named once"


@dataclass(frozen=True)
class MissingAuthorityRecord:
    """A refused execution, the condition it failed, and what would satisfy it.

    Carries the zero-request attestation so a reader can confirm that the
    refusal created neither a request nor an authorization.
    """

    record_id: str
    campaign_id: str
    gate_index: int
    gate_name: str
    category: MissingAuthorityCategory
    detail: str
    remediation: str
    requests_made: int
    authorization_created: bool
    schema_version: str = RECORD_SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "record_id": self.record_id,
            "campaign_id": self.campaign_id,
            "gate_index": self.gate_index,
            "gate_name": self.gate_name,
            "category": self.category.value,
            "detail": self.detail,
            "remediation": self.remediation,
            "requests_made": self.requests_made,
            "authorization_created": self.authorization_created,
        }


def _record_id(campaign_id: str, gate_index: int, gate_name: str) -> str:
    return "mar-" + sha256("|".join(
        (RECORD_SCHEMA_VERSION, campaign_id, str(gate_index), gate_name)
    ).encode("utf-8")).hexdigest()[:16]


def _gate_table() -> dict:
    return {name: (category, remediation) for name, category, remediation
            in _GATE_AUTHORITY}


def missing_authority_from_outcome(outcome: Mapping[str, Any]) -> Optional[MissingAuthorityRecord]:
    """Project a refused execution outcome onto its missing-authority record.

    Returns ``None`` when the outcome was not a gate refusal -- a passing
    outcome produces no missing-authority record because no authority is
    missing.  Raises ValueError for an outcome whose failing gate is not one of
    the sixteen: an unexplained refusal is a defect, not a record.
    """
    if outcome.get("executed") is not False:
        return None
    stop_reason = outcome.get("stop_reason") or ""
    if "failed" not in stop_reason:
        return None
    gates = outcome.get("gates") or ()
    failed = [g for g in gates if g.get("result") == "FAIL"]
    if not failed:
        return None
    first = failed[0]
    gate_name = first.get("name", "")
    table = _gate_table()
    if gate_name not in table:
        raise ValueError("a failing gate is not one of the sixteen: " + str(gate_name))
    category, remediation = table[gate_name]
    return MissingAuthorityRecord(
        record_id=_record_id(outcome.get("campaign_id", ""),
                             int(first.get("index", 0)), gate_name),
        campaign_id=outcome.get("campaign_id", ""),
        gate_index=int(first.get("index", 0)),
        gate_name=gate_name,
        category=category,
        detail=first.get("reason", ""),
        remediation=remediation,
        requests_made=int(outcome.get("requests_made", 0)),
        authorization_created=False,
    )


def every_gate_is_explained(gates: Tuple[dict, ...]) -> bool:
    """Every failing gate name must have a category and remediation.

    A gate sequence whose failures escape the table cannot be explained to an
    operator, so this is the structural check that the record stays honest as
    gates evolve.
    """
    table = _gate_table()
    return all(g.get("name") in table for g in gates)
