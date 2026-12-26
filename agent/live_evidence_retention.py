"""Phase 83 — production evidence retention wiring (closes GAP-3).

The first real end-to-end experiment (EXPERIMENT_REPORT_UI_2026-09-18) exposed a
genuine production gap: the Phase 31 ``LiveValidationRunner`` acquired real
evidence through ``ControlledEvidenceExecutor.collect_evidence()``, but nothing
in the production path ever invoked the trusted-evidence retention stage.  The
bounded 16 KiB response carrier therefore died with the process, and the passive
research boundary (``agent/research_loop_boundary.py``) had no admissible
retained source — it refused with ``retained evidence record is missing``.

This module closes that gap with *wiring only*.  It creates no transport, no
authorization engine, no scope engine, no evidence store, no provenance system,
and no second retention implementation.  It consumes three pre-existing
production abstractions exactly as written:

    EvidenceResult.discovery_input        (bounded carrier, agent/controlled_evidence.py)
        -> ControlledEvidenceExecutor.retain_bounded_input()   [unchanged]
        -> StructuredBodyObservations
        -> build_observed_link_set()      [unchanged, agent/observed_links.py]
        -> ObservedLinkSet
        -> ObservedLinkStore.save()       [unchanged, agent/observed_links.py]

Retention is invoked by ``ControlledEvidenceExecutor.collect_evidence()`` — the
production object the Phase 31 runner calls — in-process, while the bounded
carrier is still valid, and before session disposal.  No experiment script may
perform the retention step; it may only *supply* this object as a dependency,
exactly as it already supplies the ``ScopeValidator`` to the HTTP adapter.

Failure behaviour (fail closed, no retry, no second request):
a retention failure records a deterministic ``RetentionOutcome`` and leaves the
store empty.  The downstream boundary then refuses on its own existing contract
(``retained evidence record is missing``) — no new guard is added and none is
weakened.  A live request is never re-issued to compensate.

No raw body, cookie, Authorization header, Bearer token, password, API token or
any other credential material is persisted by this path: the carrier is
decomposed into structural observations by ``retain_bounded_input()`` and only
those observations are stored, exactly as in the pre-existing design.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Optional

from agent.observed_links import (
    ObservedLinkSet, ObservedLinkStore, build_observed_link_set,
)

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids a runtime cycle
    from agent.controlled_evidence import (
        ControlledEvidenceExecutor, ControlledResearchRequest, EvidenceResult,
        EvidenceResultStatus,
    )

__all__ = [
    "RETENTION_SCHEMA_VERSION",
    "RetentionStatus",
    "RetentionOutcome",
    "LiveEvidenceRetention",
    "RetentionError",
]

RETENTION_SCHEMA_VERSION = "bbh-live-evidence-retention-v1"


class RetentionError(ValueError):
    """Fail-closed rejection of a malformed retention configuration."""


class RetentionStatus(str, Enum):
    """The three states the experiment must distinguish (spec section 5).

    A live-request success, an evidence-retention success, and a research-
    pipeline success are separate states; conflating them is prohibited.
    """
    RETAINED = "retained"             # carrier consumed; ObservedLinkSet persisted
    NOT_APPLICABLE = "not_applicable" # result cannot be retained (no carrier / not GET evidence)
    FAILED = "failed"                 # retention failed; recorded, never retried


@dataclass(frozen=True)
class RetentionOutcome:
    """Deterministic retention outcome (no secrets; no raw body)."""
    schema_version: str
    status: RetentionStatus
    rationale: str
    program_id: str
    mission_id: str
    authorization_id: str
    source_result_id: str
    source_result_digest: str
    scope_fingerprint: str
    observation_count: int
    persisted_path: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "status": self.status.value,
            "rationale": self.rationale,
            "program_id": self.program_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            "source_result_id": self.source_result_id,
            "source_result_digest": self.source_result_digest,
            "scope_fingerprint": self.scope_fingerprint,
            "observation_count": self.observation_count,
            "persisted_path": self.persisted_path,
        }


@dataclass(frozen=True)
class LiveEvidenceRetention:
    """Dependency-injected retention context for one live mission.

    Every field is supplied explicitly by the production caller; nothing is
    discovered.  The store is the existing ``ObservedLinkStore``; the scope
    fingerprint is the pinned snapshot fingerprint the operation is bound to.
    """
    observed_link_store: ObservedLinkStore
    program_id: str
    scope_fingerprint: str
    mission_id: str
    authorization_id: str

    def __post_init__(self) -> None:
        if type(self.observed_link_store) is not ObservedLinkStore:
            raise RetentionError("canonical ObservedLinkStore required")
        for name in ("program_id", "scope_fingerprint", "mission_id",
                     "authorization_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise RetentionError(f"retention {name} is required")
        if len(self.scope_fingerprint) != 64 or any(
                char not in "0123456789abcdefABCDEF"
                for char in self.scope_fingerprint):
            raise RetentionError("scope_fingerprint must be a sha256 hex digest")

    def retain(self, executor: "ControlledEvidenceExecutor",
               result: "EvidenceResult",
               request: "ControlledResearchRequest") -> RetentionOutcome:
        """Retain one already-acquired live evidence result in-process.

        Consumes the bounded carrier, builds the canonical ``ObservedLinkSet``
        and persists it.  Never re-issues a request; never retries on failure.
        """
        from agent.controlled_evidence import (
            ControlledOperationCategory, EvidenceResultStatus,
        )
        if result is None or request is None:
            raise RetentionError("evidence result and request are required")
        if result.program_id != request.program_id:
            raise RetentionError("retention program identity mismatch")
        if result.program_id != self.program_id:
            raise RetentionError(
                "retention program identity does not match the pinned "
                "retention context; cross-program evidence is refused")
        if result.controlled_request_id != request.request_id:
            raise RetentionError("retention request identity mismatch")

        base = RetentionOutcome(
            schema_version=RETENTION_SCHEMA_VERSION,
            status=RetentionStatus.NOT_APPLICABLE,
            rationale="",
            program_id=result.program_id,
            mission_id=self.mission_id,
            authorization_id=self.authorization_id,
            source_result_id=result.result_id,
            source_result_digest=_digest(result.result_id),
            scope_fingerprint=self.scope_fingerprint,
            observation_count=0,
        )

        # Only a completed HTTP GET evidence check carries a bounded carrier.
        if (result.operation_category
                is not ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK):
            return _replace(base, RetentionStatus.NOT_APPLICABLE,
                            "retention applies only to HTTP GET evidence checks")
        if result.status is not EvidenceResultStatus.COMPLETED:
            return _replace(base, RetentionStatus.NOT_APPLICABLE,
                            f"retention skipped: result status "
                            f"{result.status.value} carries no bounded carrier")
        if getattr(result, "discovery_input", None) is None:
            # A COMPLETED result can still carry no bounded carrier: the
            # adapter's transport-error branch (4xx/5xx other than 429)
            # completes the observation but returns no carrier, because a
            # challenge/error page carries no discoverable surface.  Falling
            # through to retain_bounded_input would raise a ValueError that
            # is recorded as FAILED -- which misstates a deliberate "nothing
            # to retain" as a pipeline failure.  NOT_APPLICABLE is the
            # documented state for "no carrier".
            return _replace(base, RetentionStatus.NOT_APPLICABLE,
                            "retention skipped: completed result carries no "
                            "bounded carrier (transport error / empty body); "
                            "evidence lines remain on the result")

        try:
            structured = executor.retain_bounded_input(
                result, request,
                mission_id=self.mission_id,
                authorization_id=self.authorization_id)
            if structured.program_id != result.program_id:
                raise RetentionError(
                    "structured observation program identity mismatch")
            if structured.mission_id != self.mission_id:
                raise RetentionError(
                    "structured observation mission identity mismatch")
            if structured.authorization_id != self.authorization_id:
                raise RetentionError(
                    "structured observation authorization identity mismatch")

            # Expose the shapes-only observations as an in-process audit handle
            # so a caller can record what the program documents (for a schema
            # resource: its endpoint and response-field shapes) without issuing
            # a second request.  Raw body bytes never leave retain_bounded_input.
            executor.last_structured_observations = structured

            link_set = build_observed_link_set(
                structured,
                source_result_digest=base.source_result_digest,
                scope_fingerprint=self.scope_fingerprint,
            )
            if link_set.program_id != result.program_id:
                raise RetentionError(
                    "observed link set program identity mismatch")
            path = self.observed_link_store.save(link_set)
        except Exception as exc:  # noqa: BLE001 - fail closed, record, never retry
            # The exception message is diagnostic, not evidence: it names the
            # decomposer stage that refused the carrier so the operator can
            # repair the pipeline instead of re-running the observation.  A
            # FAILED outcome still refuses to retry and never issues a second
            # request, and no response body is carried into the rationale.
            detail = str(exc)
            if not detail:
                detail = type(exc).__name__
            return _replace(
                base, RetentionStatus.FAILED,
                f"retention failed at {type(exc).__name__}: {detail}; recorded "
                f"deterministically; no retry and no second request")

        return _replace(
            base, RetentionStatus.RETAINED,
            "bounded carrier consumed in-process; ObservedLinkSet persisted",
            observation_count=len(link_set.observations),
            persisted_path=path)


def _digest(value: str) -> str:
    """Canonical source-result ledger identity (hash of the result id)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _replace(outcome: RetentionOutcome, status: RetentionStatus,
             rationale: str, **kwargs) -> RetentionOutcome:
    fields = {"status": status, "rationale": rationale, **kwargs}
    return RetentionOutcome(
        schema_version=outcome.schema_version,
        program_id=outcome.program_id,
        mission_id=outcome.mission_id,
        authorization_id=outcome.authorization_id,
        source_result_id=outcome.source_result_id,
        source_result_digest=outcome.source_result_digest,
        scope_fingerprint=outcome.scope_fingerprint,
        observation_count=fields.pop("observation_count",
                                      outcome.observation_count),
        persisted_path=fields.pop("persisted_path", outcome.persisted_path),
        **fields,
    )
