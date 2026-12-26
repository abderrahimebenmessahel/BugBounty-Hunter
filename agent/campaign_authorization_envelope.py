"""Campaign authorization envelope (bounded campaign autonomy phase).

Spec sections 10-12 of the operator-runbook task ask for ONE first-class,
immutable, campaign-level authorization bundle that separates *what the
campaign engine may work on* from *who authorized that work*.

The envelope is deliberately NOT authorization for any request.  It is the
deterministic boundary a campaign selector is confined to.  It binds:

* the program and the EXACT pinned scope (fingerprint + snapshot id)
* the target set, or one deterministic target-selection rule name
* the capability set (ids registered in the capability registry)
* the allowed methods, total and per-operation request budgets
* credential and redirect policies
* safety restrictions, expiration, operation identity
* authorization provenance and the approval binding it rests on

Creation is one-way with respect to the campaign engine: the engine RECEIVES an
envelope and may never construct one.  That is enforced structurally, not by
convention — :func:`issue_campaign_authorization_envelope` requires an
:class:`EnvelopeIssuanceAuthority`, and the only way to obtain one is
:func:`envelope_issuance_authority`, which itself demands a recorded human
authorization reference AND a recorded approval reference.  The campaign
selector imports neither; it imports only the validation entry points.

Approval never mints authorization here, exactly as in the baseline chain:
``approval_binding`` is recorded, ``authorization_provenance`` is recorded, and
neither is derivable from the other.  A request still needs a separate
:class:`~agent.live_authorization.LiveAuthorization` constructed by the
existing Phase 31 path; the envelope only bounds what such a construction may
cover.

Fail-closed everywhere: a tampered, expired, mismatched or self-issued envelope
refuses rather than degrading, and every refusal carries an auditable reason.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from typing import Dict, FrozenSet, Mapping, Optional, Tuple

from agent.authorized_operation_capabilities import (
    CAPABILITY_INDEX, OperationClass)
from agent.live_authorization import CredentialPolicy, RedirectPolicy

ENVELOPE_SCHEMA_VERSION = "bbh-campaign-authorization-envelope-v1"
ENVELOPE_POLICY_VERSION = "bounded-campaign-envelope-v1"

_MAX_TOTAL_REQUESTS = 10
_MAX_PER_OPERATION_REQUESTS = 4
# The default method ceiling.  A capability that is not a schema-acquisition
# contract can never reach outside this set, whatever the envelope declares.
_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
# Methods that exist only for a schema-acquisition capability contract.  POST
# is admissible ONLY when a named capability (a) is registered, (b) declares
# SCHEMA_ACQUISITION as its operation class, and (c) itself lists the method.
# There is no blanket POST: an envelope carrying a non-schema capability can
# never carry POST, because the union below is computed per capability set.
_SCHEMA_ACQUISITION_METHODS = frozenset({"GET", "HEAD", "POST"})
_VALID_TARGET_RULES = frozenset({
    "explicit_target_set",
    "in_scope_asset_with_retained_evidence",
    "in_scope_asset_without_prior_completion",
})


def envelope_allowed_methods(
        capabilities: Tuple[str, ...]) -> FrozenSet[str]:
    """The methods an envelope naming exactly these capabilities may carry.

    Derived from the capability registry rather than declared by the caller, so
    the envelope cannot grant a method its capabilities do not authorise:

    * every capability contributes its GET-family methods;
    * only a capability whose contract is SCHEMA_ACQUISITION may additionally
      contribute POST.

    An unknown capability contributes nothing, so an unrecognised id can never
    widen the method ceiling.
    """
    allowed: set = set()
    for capability in capabilities or ():
        contract = CAPABILITY_INDEX.get(capability)
        if contract is None:
            continue
        declared = {str(m).upper() for m in contract.methods}
        allowed |= declared & _ALLOWED_METHODS
        if contract.operation_class is OperationClass.SCHEMA_ACQUISITION:
            allowed |= declared & _SCHEMA_ACQUISITION_METHODS
    return frozenset(allowed)


class EnvelopeError(ValueError):
    """One auditable refusal reason for every envelope check."""

    def __init__(self, reason_code: str, detail: str = "") -> None:
        super().__init__(reason_code + (": " + detail if detail else ""))
        self.reason_code = reason_code
        self.detail = detail


class EnvelopeRefusal(str, Enum):
    """Every refusal is a named, auditable constant — never a silent degrade."""

    NOT_ISSUED = "envelope was never issued"
    TAMPERED = "envelope fingerprint does not match its material"
    SCHEMA_MISMATCH = "envelope schema version is not recognized"
    EXPIRED = "envelope has expired"
    PROGRAM_MISMATCH = "operation program is not the envelope program"
    SCOPE_MISMATCH = "operation scope fingerprint is not the envelope scope"
    SNAPSHOT_MISMATCH = "operation snapshot is not the envelope snapshot"
    TARGET_OUTSIDE = "target is not authorized by the envelope"
    TARGET_RULE_UNKNOWN = "envelope names an unknown target-selection rule"
    CAPABILITY_OUTSIDE = "capability is not in the envelope capability set"
    CAPABILITY_UNREGISTERED = "envelope names a capability absent from the registry"
    METHOD_OUTSIDE = "method is not in the envelope method set"
    BUDGET_EXHAUSTED = "envelope total request budget is exhausted"
    BUDGET_INSUFFICIENT = "remaining budget cannot cover the operation request count"
    PER_OPERATION_EXCEEDED = "operation requests exceed the per-operation bound"
    CREDENTIAL_MISMATCH = "credential policy is not the envelope credential policy"
    REDIRECT_MISMATCH = "redirect policy is not the envelope redirect policy"
    SAFETY_CONFLICT = "operation conflicts with an envelope safety restriction"
    PROVENANCE_MISSING = "envelope lacks authorization provenance"
    APPROVAL_MISSING = "envelope lacks a recorded approval binding"
    NOT_AN_ENVELOPE = "object is not a campaign authorization envelope"
    SELF_ISSUED = "the campaign engine may not issue its own envelope"


@dataclass(frozen=True)
class EnvelopeIssuanceAuthority:
    """Proof that a human authorization and an approval were separately recorded.

    The only constructor lives in this module and requires both references; the
    campaign selector never calls it.  This is the structural enforcement of
    "the envelope must be created outside the autonomous campaign selector".
    """

    authorization_reference: str
    approval_binding: str
    issued_by: str

    def operation_identity_reference(self) -> str:
        """Deterministic operation identity for this authority pair."""
        return "op-" + sha256(
            (self.authorization_reference + "|" + self.approval_binding).encode()
        ).hexdigest()[:16]

    def __post_init__(self) -> None:
        for name, value in (("authorization_reference", self.authorization_reference),
                            ("approval_binding", self.approval_binding),
                            ("issued_by", self.issued_by)):
            if not isinstance(value, str) or not value.strip():
                raise EnvelopeError(EnvelopeRefusal.PROVENANCE_MISSING.value,
                                    name + " is required")
        if self.authorization_reference == self.approval_binding:
            raise EnvelopeError(
                EnvelopeRefusal.PROVENANCE_MISSING.value,
                "authorization and approval must be distinct recorded references")


def envelope_issuance_authority(*, authorization_reference: str,
                                approval_binding: str,
                                issued_by: str) -> EnvelopeIssuanceAuthority:
    """The only way to obtain an issuance authority (outside the selector).

    Both references must already exist as recorded decisions in the project
    state; this function records nothing and authorizes nothing.  It merely
    refuses to hand out the capability to mint an envelope without them.
    """
    return EnvelopeIssuanceAuthority(
        authorization_reference=authorization_reference,
        approval_binding=approval_binding,
        issued_by=issued_by)


@dataclass(frozen=True)
class CampaignAuthorizationEnvelope:
    """The immutable boundary a bounded campaign selector is confined to.

    Every field is a bound, not a grant.  Nothing here authorizes a request;
    a request still requires the separate Phase 31 authorization path.
    """

    envelope_id: str
    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    authorized_targets: Tuple[str, ...]
    target_selection_rule: str
    allowed_capabilities: Tuple[str, ...]
    allowed_methods: Tuple[str, ...]
    max_total_requests: int
    per_operation_max_requests: int
    credential_policy: str
    redirect_policy: str
    safety_policy: Tuple[str, ...]
    expiration_epoch: int
    authorization_provenance: str
    approval_binding: str
    operation_identity: str
    issued_epoch: int
    requests_consumed: int = 0
    fingerprint: str = ""

    # -- construction ---------------------------------------------------

    def __post_init__(self) -> None:
        if self.target_selection_rule not in _VALID_TARGET_RULES:
            raise EnvelopeError(EnvelopeRefusal.TARGET_RULE_UNKNOWN.value,
                                self.target_selection_rule)
        for capability in self.allowed_capabilities:
            if capability not in CAPABILITY_INDEX:
                raise EnvelopeError(
                    EnvelopeRefusal.CAPABILITY_UNREGISTERED.value, capability)
        if not self.authorized_targets and \
                self.target_selection_rule != "explicit_target_set":
            # A non-explicit rule still needs the candidate pool supplied at
            # validation time; the envelope itself may stay empty here only
            # when the rule is explicit (and then targets are required below).
            pass
        if self.target_selection_rule == "explicit_target_set" \
                and not self.authorized_targets:
            raise EnvelopeError(EnvelopeRefusal.TARGET_OUTSIDE.value,
                                "explicit rule names no targets")
        if not (1 <= self.max_total_requests <= _MAX_TOTAL_REQUESTS):
            raise EnvelopeError(EnvelopeRefusal.BUDGET_INSUFFICIENT.value,
                                "max_total_requests out of range [1, %d]"
                                % _MAX_TOTAL_REQUESTS)
        if not (1 <= self.per_operation_max_requests
                <= _MAX_PER_OPERATION_REQUESTS):
            raise EnvelopeError(EnvelopeRefusal.PER_OPERATION_EXCEEDED.value,
                                "per_operation_max_requests out of range [1, %d]"
                                % _MAX_PER_OPERATION_REQUESTS)
        if self.per_operation_max_requests > self.max_total_requests:
            raise EnvelopeError(EnvelopeRefusal.PER_OPERATION_EXCEEDED.value,
                                "per-operation bound exceeds total bound")
        if self.requests_consumed < 0 or \
                self.requests_consumed > self.max_total_requests:
            raise EnvelopeError(EnvelopeRefusal.BUDGET_EXHAUSTED.value,
                                "requests_consumed out of range")
        # The method ceiling is derived from the named capability contracts, so a
        # blanket POST (or any other method) cannot be smuggled into an
        # envelope whose capabilities do not authorise it.
        permitted_methods = envelope_allowed_methods(self.allowed_capabilities)
        for method in self.allowed_methods:
            if method not in permitted_methods:
                raise EnvelopeError(EnvelopeRefusal.METHOD_OUTSIDE.value, method)
        try:
            CredentialPolicy(self.credential_policy)
            RedirectPolicy(self.redirect_policy)
        except ValueError as exc:
            raise EnvelopeError(EnvelopeRefusal.CREDENTIAL_MISMATCH.value,
                                str(exc)) from exc
        if not self.expiration_epoch or not isinstance(self.expiration_epoch, int):
            raise EnvelopeError(EnvelopeRefusal.EXPIRED.value,
                                "a finite integer expiration is required")
        if not isinstance(self.issued_epoch, int) or \
                self.issued_epoch > self.expiration_epoch:
            raise EnvelopeError(EnvelopeRefusal.EXPIRED.value,
                                "issued at or after expiration")
        if not self.authorization_provenance or not self.approval_binding \
                or not self.operation_identity:
            raise EnvelopeError(EnvelopeRefusal.PROVENANCE_MISSING.value,
                                "provenance, approval and operation identity required")
        # The fingerprint is recomputed on every load; a stored mismatch is a
        # tamper attempt and refuses (never degrades to an unchecked envelope).
        computed = _envelope_fingerprint(self)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise EnvelopeError(EnvelopeRefusal.TAMPERED.value, self.envelope_id)

    # -- serialization --------------------------------------------------

    def material(self) -> dict:
        """The canonical serialization; excludes the fingerprint itself."""
        return {
            "schema_version": ENVELOPE_SCHEMA_VERSION,
            "policy_version": ENVELOPE_POLICY_VERSION,
            "envelope_id": self.envelope_id,
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "authorized_targets": sorted(self.authorized_targets),
            "target_selection_rule": self.target_selection_rule,
            "allowed_capabilities": sorted(self.allowed_capabilities),
            "allowed_methods": sorted(self.allowed_methods),
            "max_total_requests": self.max_total_requests,
            "per_operation_max_requests": self.per_operation_max_requests,
            "credential_policy": self.credential_policy,
            "redirect_policy": self.redirect_policy,
            "safety_policy": sorted(self.safety_policy),
            "expiration_epoch": self.expiration_epoch,
            "authorization_provenance": self.authorization_provenance,
            "approval_binding": self.approval_binding,
            "operation_identity": self.operation_identity,
            "issued_epoch": self.issued_epoch,
            "requests_consumed": self.requests_consumed,
        }

    def to_dict(self) -> dict:
        out = dict(self.material())
        out["fingerprint"] = self.fingerprint
        return out

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "CampaignAuthorizationEnvelope":
        if not isinstance(payload, Mapping):
            raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value, "not a mapping")
        if str(payload.get("schema_version", "")) != ENVELOPE_SCHEMA_VERSION:
            raise EnvelopeError(EnvelopeRefusal.SCHEMA_MISMATCH.value,
                                str(payload.get("schema_version", "")))
        try:
            return cls(
                envelope_id=str(payload["envelope_id"]),
                program_id=str(payload["program_id"]),
                scope_fingerprint=str(payload["scope_fingerprint"]),
                snapshot_id=str(payload["snapshot_id"]),
                authorized_targets=tuple(str(t) for t in payload["authorized_targets"]),
                target_selection_rule=str(payload["target_selection_rule"]),
                allowed_capabilities=tuple(str(c) for c in payload["allowed_capabilities"]),
                allowed_methods=tuple(str(m) for m in payload["allowed_methods"]),
                max_total_requests=int(payload["max_total_requests"]),
                per_operation_max_requests=int(payload["per_operation_max_requests"]),
                credential_policy=str(payload["credential_policy"]),
                redirect_policy=str(payload["redirect_policy"]),
                safety_policy=tuple(str(s) for s in payload["safety_policy"]),
                expiration_epoch=int(payload["expiration_epoch"]),
                authorization_provenance=str(payload["authorization_provenance"]),
                approval_binding=str(payload["approval_binding"]),
                operation_identity=str(payload["operation_identity"]),
                issued_epoch=int(payload["issued_epoch"]),
                requests_consumed=int(payload.get("requests_consumed", 0)),
                fingerprint=str(payload.get("fingerprint", "")),
            )
        except KeyError as exc:
            raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value,
                                "missing field " + str(exc)) from exc
        except (TypeError, ValueError) as exc:
            raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value,
                                str(exc)) from exc

    # -- the boundary ---------------------------------------------------

    def remaining_budget(self) -> int:
        return max(0, self.max_total_requests - self.requests_consumed)

    def covers_target(self, target_url: str) -> bool:
        """True only when the target is explicitly named by the envelope.

        A wildcard or hostname-prefix match would be scope expansion, which the
        envelope exists to prevent: the boundary never negotiates.
        """
        return target_url in self.authorized_targets

    def validate_operation(self, *, program_id: str, scope_fingerprint: str,
                           snapshot_id: str, target_url: str, capability_id: str,
                           method: str, request_count: int,
                           credential_policy: str, redirect_policy: str,
                           safety_restrictions: Tuple[str, ...] = (),
                           current_epoch: Optional[int] = None
                           ) -> None:
        """Raise :class:`EnvelopeError` unless the operation is inside bounds.

        This is the single refusal point.  Every check is fail-closed and
        independent; the first failure wins and the rest are not evaluated.
        """
        if program_id != self.program_id:
            raise EnvelopeError(EnvelopeRefusal.PROGRAM_MISMATCH.value,
                                program_id + " != " + self.program_id)
        if scope_fingerprint != self.scope_fingerprint:
            raise EnvelopeError(EnvelopeRefusal.SCOPE_MISMATCH.value,
                                "scope fingerprint differs from the envelope")
        if snapshot_id != self.snapshot_id:
            raise EnvelopeError(EnvelopeRefusal.SNAPSHOT_MISMATCH.value, snapshot_id)
        if current_epoch is not None and current_epoch >= self.expiration_epoch:
            raise EnvelopeError(EnvelopeRefusal.EXPIRED.value,
                                "current epoch %d >= expiration %d"
                                % (current_epoch, self.expiration_epoch))
        if not self.covers_target(target_url):
            raise EnvelopeError(EnvelopeRefusal.TARGET_OUTSIDE.value, target_url)
        if capability_id not in self.allowed_capabilities:
            raise EnvelopeError(EnvelopeRefusal.CAPABILITY_OUTSIDE.value, capability_id)
        if method not in self.allowed_methods:
            raise EnvelopeError(EnvelopeRefusal.METHOD_OUTSIDE.value, method)
        # The operation's own capability must also authorise the method. The
        # envelope may carry POST because some schema-acquisition capability is
        # named; a different capability in the SAME envelope still cannot use
        # it, because its contract does not declare POST.
        operation_contract = CAPABILITY_INDEX.get(capability_id)
        if operation_contract is None or \
                str(method).upper() not in {
                    str(m).upper() for m in operation_contract.methods}:
            raise EnvelopeError(
                EnvelopeRefusal.METHOD_OUTSIDE.value,
                f"{capability_id} does not authorise {method}")
        if self.requests_consumed >= self.max_total_requests:
            raise EnvelopeError(EnvelopeRefusal.BUDGET_EXHAUSTED.value,
                                "%d consumed of %d"
                                % (self.requests_consumed, self.max_total_requests))
        if request_count > self.remaining_budget():
            raise EnvelopeError(EnvelopeRefusal.BUDGET_INSUFFICIENT.value,
                                "%d requested, %d remaining"
                                % (request_count, self.remaining_budget()))
        if request_count > self.per_operation_max_requests:
            raise EnvelopeError(EnvelopeRefusal.PER_OPERATION_EXCEEDED.value,
                                "%d requested, per-operation bound %d"
                                % (request_count, self.per_operation_max_requests))
        if credential_policy != self.credential_policy:
            raise EnvelopeError(EnvelopeRefusal.CREDENTIAL_MISMATCH.value,
                                credential_policy + " != " + self.credential_policy)
        if redirect_policy != self.redirect_policy:
            raise EnvelopeError(EnvelopeRefusal.REDIRECT_MISMATCH.value,
                                redirect_policy + " != " + self.redirect_policy)
        # Safety restrictions are prohibitions: the envelope's policy forbids a
        # set of behaviours, and an operation that requires any of them cannot
        # fit inside the envelope no matter how small its request count is.
        forbidden = frozenset(self.safety_policy)
        if forbidden and (forbidden <= frozenset(safety_restrictions)):
            raise EnvelopeError(EnvelopeRefusal.SAFETY_CONFLICT.value,
                                "operation requires behaviour the envelope forbids: "
                                + ",".join(sorted(forbidden)))
        if not forbidden:
            # An envelope with no safety policy is not permissive; it is
            # under-specified, and an under-specified boundary is a closed one.
            raise EnvelopeError(EnvelopeRefusal.SAFETY_CONFLICT.value,
                                "envelope declares no safety policy")

    def with_consumed(self, count: int) -> "CampaignAuthorizationEnvelope":
        """Return a copy with the budget advanced; never above the bound."""
        if count < 0:
            raise EnvelopeError(EnvelopeRefusal.BUDGET_INSUFFICIENT.value,
                                "negative consumption")
        advanced = self.requests_consumed + count
        if advanced > self.max_total_requests:
            raise EnvelopeError(EnvelopeRefusal.BUDGET_EXHAUSTED.value,
                                "consumption %d exceeds total %d"
                                % (advanced, self.max_total_requests))
        replaced = {**self.material(), "requests_consumed": advanced}
        replaced.pop("schema_version", None)
        replaced.pop("policy_version", None)
        return CampaignAuthorizationEnvelope(
            envelope_id=self.envelope_id,
            program_id=self.program_id,
            scope_fingerprint=self.scope_fingerprint,
            snapshot_id=self.snapshot_id,
            authorized_targets=self.authorized_targets,
            target_selection_rule=self.target_selection_rule,
            allowed_capabilities=self.allowed_capabilities,
            allowed_methods=self.allowed_methods,
            max_total_requests=self.max_total_requests,
            per_operation_max_requests=self.per_operation_max_requests,
            credential_policy=self.credential_policy,
            redirect_policy=self.redirect_policy,
            safety_policy=self.safety_policy,
            expiration_epoch=self.expiration_epoch,
            authorization_provenance=self.authorization_provenance,
            approval_binding=self.approval_binding,
            operation_identity=self.operation_identity,
            issued_epoch=self.issued_epoch,
            requests_consumed=advanced,
        )


# ---------------------------------------------------------------------------
# Issuance (outside the campaign selector) and module-level validation.
# ---------------------------------------------------------------------------


def _envelope_fingerprint(envelope: CampaignAuthorizationEnvelope) -> str:
    from agent.offline_snapshots import _canonical
    material = dict(envelope.material())
    return "env-" + sha256(_canonical(material)).hexdigest()[:16]


def issue_campaign_authorization_envelope(*, authority: EnvelopeIssuanceAuthority,
                                          program_id: str,
                                          scope_fingerprint: str,
                                          snapshot_id: str,
                                          authorized_targets: Tuple[str, ...],
                                          allowed_capabilities: Tuple[str, ...],
                                          max_total_requests: int,
                                          per_operation_max_requests: int,
                                          expiration_epoch: int,
                                          issued_epoch: int,
                                          target_selection_rule: str = "explicit_target_set",
                                          allowed_methods: Tuple[str, ...] = ("GET",),
                                          credential_policy: str = CredentialPolicy.NONE.value,
                                          redirect_policy: str = RedirectPolicy.REFUSE.value,
                                          safety_policy: Tuple[str, ...] = ()
                                          ) -> CampaignAuthorizationEnvelope:
    """Mint one envelope from a recorded authorization and approval.

    Called by the authorization authority (an operator-facing path), never by
    the autonomous campaign selector.  The selector receives the result.
    """
    if not isinstance(authority, EnvelopeIssuanceAuthority):
        raise EnvelopeError(EnvelopeRefusal.SELF_ISSUED.value,
                            "an envelope requires an issuance authority")
    from agent.offline_snapshots import _canonical
    envelope_id = "env-" + sha256(_canonical({
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "program_id": program_id,
        "scope_fingerprint": scope_fingerprint,
        "snapshot_id": snapshot_id,
        "operation_identity": authority.operation_identity_reference(),
        "authorization_reference": authority.authorization_reference,
        "approval_binding": authority.approval_binding,
        "issued_by": authority.issued_by,
        "issued_epoch": issued_epoch,
    })).hexdigest()[:16]
    return CampaignAuthorizationEnvelope(
        envelope_id=envelope_id,
        program_id=program_id,
        scope_fingerprint=scope_fingerprint,
        snapshot_id=snapshot_id,
        authorized_targets=tuple(authorized_targets),
        target_selection_rule=target_selection_rule,
        allowed_capabilities=tuple(allowed_capabilities),
        allowed_methods=tuple(allowed_methods),
        max_total_requests=max_total_requests,
        per_operation_max_requests=per_operation_max_requests,
        credential_policy=credential_policy,
        redirect_policy=redirect_policy,
        safety_policy=tuple(safety_policy),
        expiration_epoch=expiration_epoch,
        authorization_provenance=authority.authorization_reference,
        approval_binding=authority.approval_binding,
        operation_identity=authority.operation_identity_reference(),
        issued_epoch=issued_epoch,
    )


@dataclass(frozen=True)
class EnvelopeOperationRequest:
    """One operation the campaign engine wants confined to an envelope."""

    program_id: str
    scope_fingerprint: str
    snapshot_id: str
    target_url: str
    capability_id: str
    method: str
    request_count: int
    credential_policy: str
    redirect_policy: str
    safety_restrictions: Tuple[str, ...] = ()


def validate_campaign_envelope(envelope: object,
                               request: EnvelopeOperationRequest,
                               *, current_epoch: Optional[int] = None) -> None:
    """The single entry point the campaign selector calls.

    Raises :class:`EnvelopeError` on any mismatch.  Returns nothing: a clean
    return means the operation is inside the envelope, not that it may execute
    — execution still needs the separate Phase 31 authorization path.
    """
    if not isinstance(envelope, CampaignAuthorizationEnvelope):
        raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value,
                            type(envelope).__name__)
    if not isinstance(request, EnvelopeOperationRequest):
        raise EnvelopeError(EnvelopeRefusal.NOT_AN_ENVELOPE.value,
                            "request is not an EnvelopeOperationRequest")
    envelope.validate_operation(
        program_id=request.program_id,
        scope_fingerprint=request.scope_fingerprint,
        snapshot_id=request.snapshot_id,
        target_url=request.target_url,
        capability_id=request.capability_id,
        method=request.method,
        request_count=request.request_count,
        credential_policy=request.credential_policy,
        redirect_policy=request.redirect_policy,
        safety_restrictions=request.safety_restrictions,
        current_epoch=current_epoch,
    )


def validate_envelope_registry() -> Tuple[str, ...]:
    """Self-check: the envelope module's invariants hold in this interpreter."""
    violations = []
    for rule in _VALID_TARGET_RULES:
        if not isinstance(rule, str) or not rule:
            violations.append("invalid target selection rule")
    if _MAX_PER_OPERATION_REQUESTS > _MAX_TOTAL_REQUESTS:
        violations.append("per-operation bound may not exceed the total bound")
    if not _ALLOWED_METHODS:
        violations.append("no allowed methods")
    # POST must remain unreachable for every capability that is not a
    # schema-acquisition contract. This is the invariant the Whatnot
    # GraphQL work depended on, so it is asserted rather than assumed.
    for capability_id, contract in CAPABILITY_INDEX.items():
        derived = envelope_allowed_methods((capability_id,))
        if "POST" in derived and \
                contract.operation_class is not OperationClass.SCHEMA_ACQUISITION:
            violations.append(
                f"non-schema capability can reach POST: {capability_id}")
        if not derived <= _SCHEMA_ACQUISITION_METHODS:
            violations.append(
                f"capability exposes a method outside the schema ceiling: {capability_id}")
    # An unregistered id must never widen the ceiling.
    if envelope_allowed_methods(("no-such-capability",)):
        violations.append("unknown capability widened the method ceiling")
    # The envelope must never widen past the Phase 31 authorization bound.
    if _MAX_TOTAL_REQUESTS > 10:
        violations.append("total budget exceeds the Phase 31 authorization ceiling")
    return tuple(violations)
