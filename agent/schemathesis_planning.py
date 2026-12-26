"""Schemathesis evaluation and the sanctioned read-only case generator.

The question
------------

Should this project adopt Schemathesis as its schema-driven workflow and
reproducer generator?

The evaluation below answers it from the code that would have to host it, not
from Schemathesis' feature list.  The verdict is recorded as data
(``evaluate_schemathesis()``) so the answer is inspectable and does not depend
on prose in a report.

The constraint that decides it
------------------------------

Every request in this project passes exactly one interception boundary before
transport (the browser's ``Fetch.requestPaused`` handler, or the GET evidence
adapter), and Guardian must clear an operation *before* a budget is debited and
before any runner is invoked.  Schemathesis is a stateful network fuzzer: its
case generator and its runner are the same package, its default strategies
include write methods, and its outputs embed concrete generated values.  Wiring
it in as a dispatcher would put a second HTTP client on the far side of both
boundaries.  Adopting only its *offline* case generation would add a heavy
dependency to reproduce a bounded walk this repository already performs in
``agent.openapi_acquisition``.

So: **not adopted as a dispatcher; its safe idea is implemented as
``generate_read_only_cases``**, which produces value-free ``PlannedRequest``
objects from an already-parsed document, filtered to read methods, and gated by
the real ``Guardian.check_authorization`` in ``guardian_gate``.

This module never sends a request.  ``guardian_gate`` accepts a real Guardian
instance; the cleared plans are still not executable — the canonical driver
owns execution and its exact approval.
"""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

from agent.acquisition_contracts import (
    AcquisitionBundle, AcquisitionError, BlockerCode, ExecutionContract,
    READ_EXECUTION_CLASSES)

__all__ = [
    "SCHEMATHESIS_EVALUATION_VERSION",
    "GuardianGate",
    "PlannedRequest",
    "SchemathesisEvaluation",
    "evaluate_schemathesis",
    "generate_read_only_cases",
    "guardian_gate",
    "probe_schemathesis",
]

SCHEMATHESIS_EVALUATION_VERSION = "bbh-schemathesis-evaluation-v1"

_READ_METHODS = frozenset({"GET", "HEAD"})


def probe_schemathesis() -> Dict[str, Any]:
    """Report whether the package is importable on this host."""
    try:
        import schemathesis  # type: ignore
    except Exception as exc:  # noqa: BLE001 - absence is a normal result
        return {"available": False, "version": "",
                "error": type(exc).__name__}
    version = str(getattr(schemathesis, "__version__", "") or "")
    return {"available": True, "version": version, "error": ""}


@dataclasses.dataclass(frozen=True)
class SchemathesisEvaluation:
    """A recorded, inspectable adoption decision."""

    available: bool
    version: str
    adopted: bool
    verdict: str
    reasons: Tuple[str, ...]
    safe_scope: Tuple[str, ...]
    unsupported_scope: Tuple[str, ...]
    substitute: str
    schema_version: str = SCHEMATHESIS_EVALUATION_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "available": bool(self.available),
            "version": self.version,
            "adopted": bool(self.adopted),
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "safe_scope": list(self.safe_scope),
            "unsupported_scope": list(self.unsupported_scope),
            "substitute": self.substitute,
            "requests_made": 0,
        }


def evaluate_schemathesis() -> SchemathesisEvaluation:
    """Evaluate adoption against this project's execution boundary."""
    probe = probe_schemathesis()
    reasons: List[str] = []
    if not probe["available"]:
        reasons.append(
            "dependency_unavailable: schemathesis is not installed; a "
            "verdict must not depend on an absent package, so the design "
            "reasons below are decisive on their own")
    reasons.extend([
        "single_boundary_conflict: every request must pass one interception "
        "point before transport and be cleared by Guardian before a budget is "
        "debited; schemathesis' runner owns its own HTTP client, which would "
        "put a second dispatcher beyond both controls",
        "write_by_default: schemathesis generates cases for every advertised "
        "method, including POST/PUT/PATCH/DELETE; this project refuses writes "
        "unless an operator approves the exact action fingerprint, and a "
        "generator cannot hold that approval in advance",
        "values_are_not_provenance: schemathesis cases embed concrete "
        "generated values, while durable artifacts here must carry parameter "
        "names and provenance only; its reproducers would have to be rewritten "
        "before they could be retained",
        "no_incremental_value: its offline case generation reproduces a "
        "bounded schema walk this repository already performs in "
        "agent.openapi_acquisition; adding the dependency would not add a "
        "control or a fact",
    ])
    return SchemathesisEvaluation(
        available=bool(probe["available"]), version=str(probe["version"]),
        adopted=False,
        verdict="NOT_ADOPTED_AS_DISPATCHER",
        reasons=tuple(reasons),
        safe_scope=(
            "an offline, value-free case description for GET/HEAD operations "
            "of an already-parsed document",
            "one case per operation, parameters named but never valued",
            "every case routed through guardian_gate before any transport",
        ),
        unsupported_scope=(
            "schema-driven network fuzzing",
            "stateful write sequences",
            "generated payload values",
            "any case whose method is not GET/HEAD",
        ),
        substitute="generate_read_only_cases",
    )


@dataclasses.dataclass(frozen=True)
class PlannedRequest:
    """One value-free, read-only request description.

    ``executable`` is always False: a plan is a description, and execution
    belongs to the canonical driver under its own exact approval.
    """

    request_id: str
    method: str
    target: str
    route_template: str
    parameter_names: Tuple[str, ...]
    candidate_id: str
    provenance_digest: str
    contract: ExecutionContract

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMATHESIS_EVALUATION_VERSION,
            "request_id": self.request_id,
            "method": self.method,
            "target": self.target[:512],
            "route_template": self.route_template,
            "parameter_names": list(self.parameter_names),
            "values": "<not-generated>",
            "candidate_id": self.candidate_id,
            "provenance_digest": self.provenance_digest,
            "contract": self.contract.to_dict(),
            "executable": False,
            "execution_requires": "canonical_driver_and_exact_approval",
        }


def _request_id(method: str, route_template: str,
                parameter_names: Sequence[str]) -> str:
    return "plan-" + hashlib.sha256("|".join((
        method.upper(), route_template, ",".join(sorted(parameter_names))
    )).encode("utf-8")).hexdigest()[:24]


def generate_read_only_cases(
        bundle: AcquisitionBundle, *, max_cases: int = 32,
        capability_id: str = "",
) -> Tuple[PlannedRequest, ...]:
    """One value-free read case per planner-ready read endpoint.

    Write operations are not silently skipped: they are absent from the result
    and their refusal is already recorded in ``bundle.blocked``.  A case's
    contract is re-derived here, so a candidate that was planner-ready for a
    different reason cannot smuggle a write class through.
    """
    if max_cases < 1:
        raise AcquisitionError("max_cases must be positive")
    parameter_names: Dict[str, List[str]] = {}
    for candidate in bundle.candidates:
        if candidate.kind != "parameter":
            continue
        if candidate.location not in ("query", "path"):
            continue
        parameter_names.setdefault(
            candidate.route_template, []).append(candidate.name)
    plans: List[PlannedRequest] = []
    for candidate in bundle.planner_candidates():
        if candidate.kind != "endpoint":
            continue
        method = candidate.method.upper()
        if method not in _READ_METHODS:
            continue
        if candidate.execution.execution_class.value not in                 READ_EXECUTION_CLASSES:
            # A read-method candidate with a write-shaped contract cannot
            # become a case; the defect is visible, not silently repaired.
            continue
        names = tuple(sorted(set(
            parameter_names.get(candidate.route_template, ()))))
        contract = candidate.execution
        plans.append(PlannedRequest(
            request_id=_request_id(method, candidate.route_template, names),
            method=method, target=candidate.execution.target,
            route_template=candidate.route_template,
            parameter_names=names,
            candidate_id=candidate.candidate_id,
            provenance_digest=str(
                candidate.provenance.get("provenance_digest", ""))[:64],
            contract=contract))
        if len(plans) >= max_cases:
            break
    return tuple(plans)


@dataclasses.dataclass(frozen=True)
class GuardianGate:
    """Which planned requests Guardian cleared, and which it refused."""

    cleared: Tuple[PlannedRequest, ...] = ()
    refused: Tuple[Mapping[str, Any], ...] = ()
    guardian_available: bool = False
    schema_version: str = SCHEMATHESIS_EVALUATION_VERSION

    @property
    def any_cleared(self) -> bool:
        return bool(self.cleared)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "guardian_available": bool(self.guardian_available),
            "cleared_count": len(self.cleared),
            "refused_count": len(self.refused),
            "cleared": [plan.to_dict() for plan in self.cleared],
            "refused": [dict(item) for item in self.refused],
            "execution_performed": False,
        }


def _verdict_allows(verdict: Any) -> bool:
    if verdict is True:
        return True
    if verdict is False or verdict is None:
        return False
    raw = getattr(verdict, "verdict", None)
    if raw is None:
        return False
    name = getattr(raw, "name", "")
    value = getattr(raw, "value", "")
    return str(name).upper() == "ALLOW" or str(value).lower() == "allow"


def guardian_gate(
        plans: Iterable[PlannedRequest], *,
        guardian: Any = None, capability_id: str = "",
) -> GuardianGate:
    """Route every plan through the real Guardian before any transport.

    With no Guardian the gate refuses everything: an absent control is a
    refusal, never a default allow.  A cleared plan is still only a plan.
    """
    plans = tuple(plans)
    if guardian is None or not hasattr(guardian, "check_authorization"):
        return GuardianGate(
            cleared=(), guardian_available=False,
            refused=tuple({
                "request_id": plan.request_id,
                "code": BlockerCode.GUARDIAN_UNAVAILABLE,
                "detail": ("no Guardian was supplied; a plan without an "
                           "independent authorization check is refused"),
            } for plan in plans))
    cleared: List[PlannedRequest] = []
    refused: List[Mapping[str, Any]] = []
    for plan in plans:
        try:
            verdict = guardian.check_authorization(
                target_url=plan.target, method=plan.method,
                capability_id=capability_id, request_count=1)
        except Exception as exc:  # noqa: BLE001 - refusal, never a crash
            refused.append({
                "request_id": plan.request_id,
                "code": BlockerCode.GUARDIAN_REFUSED,
                "detail": "Guardian raised %s; the plan is refused"
                          % type(exc).__name__,
            })
            continue
        if _verdict_allows(verdict):
            cleared.append(plan)
        else:
            reason = getattr(verdict, "reason", "")
            refused.append({
                "request_id": plan.request_id,
                "code": BlockerCode.GUARDIAN_REFUSED,
                "detail": ("Guardian refused the operation (%s)"
                           % (getattr(reason, "value", reason) or "denied")),
            })
    return GuardianGate(cleared=tuple(cleared), refused=tuple(refused),
                        guardian_available=True)
