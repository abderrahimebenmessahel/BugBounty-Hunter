"""Semantic runtime integration — the W2 contracts at the canonical seams.

What this module is
-------------------
A thin **integration** layer.  It does not implement a contract, a gate, a
fingerprint, a serializer or an engine.  Every function delegates to the owning
implementation and adds only the binding the canonical runtime needs:

| Concern | Owner (delegated to) |
|---|---|
| C1 principal/session reference | `agent.semantic_contracts.PrincipalSessionReference` |
| C2 resource ↔ operation bridge | `agent.semantic_contracts.bridge_resource_to_operation` |
| C3 evidence provenance | `agent.semantic_contracts.provenance_from_*` |
| C6 test-state readiness | `agent.test_state_readiness.evaluate_test_state` (Model 1, **execution authority** per amendment A-1) |

Rules this module enforces structurally
---------------------------------------
1. **No second C1.**  Principals are only ever built by
   ``PrincipalSessionReference.from_principal_ref``; nothing here invents a
   parallel principal type or a second authority check.
2. **No second gate.**  Resource/operation bridging delegates to W2's bridge;
   the envelope still owns methods/capabilities/budget.
3. **Readiness uses Model 1's module.**  Per `SEMANTIC_CONTRACTS_READY.md` §5,
   the two `bbh-test-state-v1` implementations must not be cross-loaded.  This
   module consumes Model 1's evaluator and never loads its records into W2's
   serializer.
4. **`verified_live` ≠ `completed`.**  `assert_live_evidence_claim` refuses a
   live claim that the provenance class does not support.  A `RECORDED`
   observation can never be upgraded by declaration.
5. **Public projection only.**  `public_*` helpers return `to_public_dict()`
   forms, which omit `credential_reference`, `session_handle` and
   `source_reference`.  Nothing here serializes a reference of that class.

Offline, deterministic, stdlib only.  No transport, no I/O, no vault access.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Tuple

SEMANTIC_RUNTIME_SCHEMA_VERSION = "bbh-semantic-runtime-v1"

#: A claim about how strong a piece of evidence is.  Only the first may be
#: asserted from a controlled execution record; the rest are weaker and must
#: not be reported as live observation.
LIVE_CLAIM = "verified_live"
RECORDED_CLAIM = "recorded"
INFERRED_CLAIM = "inferred"
_LIVE_CLAIMS = (LIVE_CLAIM, RECORDED_CLAIM, INFERRED_CLAIM)


class SemanticRuntimeError(ValueError):
    """An integration precondition is not met.

    Every raise site states which rule refused, because a caller that cannot
    see *why* will guess -- and a guessed principal or readiness is exactly
    what the semantic contracts exist to prevent.
    """

    __test__ = False  # a domain name, not a pytest test case


# ---------------------------------------------------------------------------
# C1 — principals
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PrincipalPair:
    """A validated baseline/variant pair.  Public projection only in reports."""

    baseline: Any
    variant: Any

    def public(self) -> dict:
        return {"schema_version": SEMANTIC_RUNTIME_SCHEMA_VERSION,
                "baseline": self.baseline.to_public_dict(),
                "variant": self.variant.to_public_dict()}

    def refs(self) -> Tuple[str, str]:
        return (self.baseline.principal_ref, self.variant.principal_ref)


def principal_for_operation(
    *,
    principal_ref: str,
    auth_state: str,
    session_handle: str,
    credential_reference: str,
    program_id: str,
    role: str,
    now_epoch: int,
    ttl_seconds: int,
    pair_id: str = "",
    tenant_handle: str = "",
) -> Any:
    """Build one `PrincipalSessionReference` through W2's only constructor.

    ``auth_state`` and ``role`` are the contract's own enum values
    (``"authenticated"``/``"unauthenticated"``, ``"baseline"``/``"variant"``/
    ``"single"``).  An unauthenticated side carries the reserved
    ``"unauthenticated"`` principal and no session/credential/epochs, which the
    contract enforces itself.
    """
    from agent.semantic_contracts import (
        AuthState, PrincipalRole, PrincipalSessionReference)

    try:
        state = AuthState(str(auth_state))
    except ValueError:
        raise SemanticRuntimeError(
            "unknown auth_state %r; expected one of %r"
            % (auth_state, [e.value for e in AuthState])) from None
    try:
        principal_role = PrincipalRole(str(role))
    except ValueError:
        raise SemanticRuntimeError(
            "unknown principal role %r; expected one of %r"
            % (role, [e.value for e in PrincipalRole])) from None
    if int(ttl_seconds) <= 0:
        raise SemanticRuntimeError("ttl_seconds must be positive")

    # The contract's constructor validates the reference shape, the
    # secret-shape refusal and the unauthenticated reservations.  A thin view
    # object is the only thing supplied here: ``principal_ref`` and
    # ``auth_state`` are all ``from_principal_ref`` reads.
    class _View:
        __slots__ = ("principal_ref", "auth_state")

        def __init__(self, ref: str, state: AuthState) -> None:
            self.principal_ref = ref
            self.auth_state = state

    try:
        return PrincipalSessionReference.from_principal_ref(
            _View(str(principal_ref), state),
            session_handle=str(session_handle),
            credential_reference=str(credential_reference),
            program_id=str(program_id),
            role=principal_role,
            pair_id=str(pair_id),
            issued_epoch=int(now_epoch),
            expires_epoch=int(now_epoch) + int(ttl_seconds),
            tenant_handle=str(tenant_handle))
    except ValueError as exc:
        raise SemanticRuntimeError(
            "the principal reference was refused: %s" % exc) from exc


def principal_pair(
    *,
    baseline: Mapping[str, Any],
    variant: Mapping[str, Any],
    program_id: str,
    pair_id: str,
    now_epoch: int,
    ttl_seconds: int,
) -> PrincipalPair:
    """Build and validate a two-principal pair.

    `validate_principal_pair` refuses two references that are not genuinely
    distinct authorities, which is the whole point of a differential: two
    "principals" with one authority prove nothing.
    """
    from agent.semantic_contracts import validate_principal_pair

    if not str(pair_id or "").strip():
        raise SemanticRuntimeError(
            "a differential pair needs a non-empty pair_id")

    def _build(spec: Mapping[str, Any], role: str) -> Any:
        return principal_for_operation(
            principal_ref=str(spec.get("principal_ref", "")),
            auth_state=str(spec.get("auth_state", "")),
            session_handle=str(spec.get("session_handle", "")),
            credential_reference=str(spec.get("credential_reference", "")),
            program_id=str(program_id),
            role=role,
            now_epoch=int(now_epoch),
            ttl_seconds=int(ttl_seconds),
            pair_id=str(pair_id),
            tenant_handle=str(spec.get("tenant_handle", "") or ""))

    built = PrincipalPair(baseline=_build(baseline, "baseline"),
                          variant=_build(variant, "variant"))
    try:
        validate_principal_pair(built.baseline, built.variant)
    except ValueError as exc:
        raise SemanticRuntimeError(
            "the principal pair was refused: %s" % exc) from exc
    return built


# ---------------------------------------------------------------------------
# C2 — resource ↔ operation
# ---------------------------------------------------------------------------


def operation_resource_binding(
    *,
    resource: Any,
    operation: Any,
    operation_fingerprint: str,
    resource_type: str,
    ownership: str,
    populated_state: str,
    principal_ref: str,
    evidence_id: str,
):
    """Delegate to W2's bridge.  Methods/capabilities stay the envelope's job."""
    from agent.semantic_contracts import (
        ResourceOwnership, ResourceState, bridge_resource_to_operation)

    try:
        ownership_value = ResourceOwnership(str(ownership))
    except ValueError:
        raise SemanticRuntimeError(
            "unknown resource ownership %r" % (ownership,)) from None
    try:
        state_value = ResourceState(str(populated_state))
    except ValueError:
        raise SemanticRuntimeError(
            "unknown resource state %r" % (populated_state,)) from None
    try:
        return bridge_resource_to_operation(
            resource=resource, operation=operation,
            operation_fingerprint=str(operation_fingerprint),
            resource_type=str(resource_type), ownership=ownership_value,
            populated_state=state_value, principal_ref=str(principal_ref),
            evidence_id=str(evidence_id))
    except ValueError as exc:
        raise SemanticRuntimeError(
            "the resource/operation bridge refused: %s" % exc) from exc


# ---------------------------------------------------------------------------
# C3 — provenance, and the verified_live boundary
# ---------------------------------------------------------------------------


def provenance_for_observation(
    record: Any,
    *,
    principal_ref: str,
    capability_id: str,
    authorization_reference: str,
    approval_reference: str,
    operation_fingerprint: str,
    observed_epoch: int,
    expected_program_id: str,
    tenant_handle: str = "",
    suppressed: bool = False,
):
    """Adapt a response observation, bound to this program and operation.

    ``expected_program_id`` is always passed: a record admitted for another
    program is quarantined rather than re-homed into this one.
    """
    from agent.semantic_contracts import (
        AcquisitionContext, AcquisitionMode,
        provenance_from_response_observation)

    acquisition = AcquisitionContext(
        acquisition_mode=AcquisitionMode.CONTROLLED_OPERATION,
        capability_id=str(capability_id),
        authorization_reference=str(authorization_reference),
        approval_reference=str(approval_reference),
        operation_fingerprint=str(operation_fingerprint),
        observed_epoch=int(observed_epoch))
    return provenance_from_response_observation(
        record, principal_ref=str(principal_ref), acquisition=acquisition,
        operation_fingerprint=str(operation_fingerprint),
        tenant_handle=str(tenant_handle), suppressed=bool(suppressed),
        expected_program_id=str(expected_program_id))


def assert_live_evidence_claim(provenance: Any, *, claimed: str) -> None:
    """Refuse a live claim that the provenance class does not support.

    This is the operational form of "verified_live != completed": a recorded
    observation -- including one whose result status is ``completed`` -- is not
    a live observation, and no declaration may upgrade it.
    """
    claim = str(claimed or "")
    if claim not in _LIVE_CLAIMS:
        raise SemanticRuntimeError(
            "unknown evidence claim %r; expected one of %r"
            % (claim, list(_LIVE_CLAIMS)))
    if claim != LIVE_CLAIM:
        return
    if not bool(getattr(provenance, "is_execution_evidence", False)):
        raise SemanticRuntimeError(
            "a record whose provenance class is %r cannot be claimed as "
            "verified_live; only an admitted external execution record is "
            "verified live (a completed operation is not a live observation)"
            % (getattr(getattr(provenance, "provenance_class", None),
                       "value", "unknown"),))


def public_provenance(provenance: Any) -> dict:
    """The only form permitted in a report, journal or model context."""
    return dict(provenance.to_public_dict())


# ---------------------------------------------------------------------------
# C6 — readiness (Model 1's module is the execution authority)
# ---------------------------------------------------------------------------


def readiness_for_operation(
    *,
    operation_fingerprint: str,
    principal_ref: str,
    preconditions: Iterable[Mapping[str, Any]],
    now_epoch: int,
    ttl_seconds: int = 900,
):
    """Evaluate readiness through the execution-path authority.

    ``preconditions`` is a sequence of
    ``{"name": str, "satisfied": True|False|None, "evidence_id": str,
    "detail": str}``.  An undeclared precondition is not supplied here; adding
    one with ``satisfied=None`` is how a caller says "not established", and it
    blocks.
    """
    from agent.test_state_readiness import (
        PreconditionResult, evaluate_test_state, readiness_summary)

    rows = tuple(
        PreconditionResult(
            name=str(row.get("name", "")),
            satisfied=row.get("satisfied"),
            evidence_id=str(row.get("evidence_id", "") or ""),
            detail=str(row.get("detail", "") or ""))
        for row in preconditions)
    readiness = evaluate_test_state(
        operation_fingerprint=str(operation_fingerprint),
        principal_ref=str(principal_ref),
        preconditions=rows,
        evaluated_epoch=int(now_epoch),
        ttl_seconds=int(ttl_seconds))
    return readiness, readiness_summary(readiness)


def public_readiness(readiness: Any) -> dict:
    """Public projection: the verdict, never the evidence text.

    Deliberately NOT a cross-serializer load: this reads the owning module's
    own record through its own ``to_dict`` and strips the precondition detail
    list, which is not a public field.
    """
    from agent.test_state_readiness import readiness_summary

    return readiness_summary(readiness)


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------


def validate_semantic_runtime() -> Tuple[str, ...]:
    """Verify the integration's own invariants hold in this interpreter."""
    violations = []
    from agent.semantic_contracts import PrincipalSessionReference
    from agent.test_state_readiness import TEST_STATE_SCHEMA_VERSION

    for name in ("from_principal_ref", "to_public_dict"):
        if not hasattr(PrincipalSessionReference, name):
            violations.append("PrincipalSessionReference lacks %s" % name)
    if TEST_STATE_SCHEMA_VERSION != "bbh-test-state-v1":
        violations.append("unexpected readiness schema %r"
                          % (TEST_STATE_SCHEMA_VERSION,))
    if not _LIVE_CLAIMS or _LIVE_CLAIMS[0] != LIVE_CLAIM:
        violations.append("the live claim must be the strictest")
    return tuple(violations)
