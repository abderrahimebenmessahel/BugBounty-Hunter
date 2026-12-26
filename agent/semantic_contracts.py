"""Versioned semantic contracts for authenticated research (W2 / Model 2).

This module is the *contract foundation* the other workstreams consume.  It
adds no capability, performs no request, and never invents a principal,
resource, observation or finding.  Every model here is:

* **versioned** -- each contract carries its own schema token in the style the
  project already uses (``bbh-guardian-v1``, ``dfp-v1``);
* **deterministic** -- identity and fingerprints are content-derived through
  canonical JSON; no timestamps are read, no randomness, no memory addresses;
* **self-verifying** -- a stored fingerprint is recomputed on load and a
  mismatch refuses rather than degrading;
* **secret-free** -- opaque handles only, no credential value, no session
  value, no cookie, no token, no private response body, no query value.

Contract areas (``docs/program/INTERFACE_CONTRACTS.md`` v1):

===========  =====================================================
C1           ``PrincipalSessionReference`` -- versioned view over
             the existing ``agent.auth_differential.PrincipalRef``
             (the original type is adopted, not replaced)
C2           ``ResourceReference`` + ``ResourceOperationBinding`` --
             the bridge between ``ResourceRef`` and
             ``EnvelopeOperationRequest`` (envelope semantics are
             adopted by reference; this module never re-implements a
             gate)
C3           ``EvidenceProvenanceReference`` + ``AcquisitionContext``
             -- a view over the existing versioned retention /
             admission records, with the ``verified_live != completed``
             rule enforced
C4           ``SemanticAttestation`` -- a projection over
             ``TrustedSemanticArtifact`` and the existing vocabulary
             contract; the operator/producer distinction and the
             no-silent-upgrade rule are enforced here
C5           ``HypothesisReference`` / ``ComparisonReference`` /
             ``CandidateReference`` -- references only; Model 3 owns
             the implementations
C6           ``TestStateReadiness`` -- the ``bbh-test-state-v1``
             contract plus a pure evaluator.  The execution-path module
             ``agent/test_state_readiness.py`` is Model 1's (ownership
             amendment A-1); this module publishes the contract it must
             satisfy and never claims the gate itself.
===========  =====================================================

The public semantic layer (:func:`classify_public_response` and
:func:`classify_comparison`) answers the questions a reviewer actually asks --
generic negative, owner-specific, public, denied, populated, empty, meaningful
versus superficial -- from sanitized facts and attestations only.  It never
promotes a structural observation into a security semantic, and
``authorization_refuted`` is always ``False``: a negative, empty or generic
response is *inconclusive*, never a refutation.

No network, no DNS, no sockets, no credentials, no AI providers, no execution.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

from agent.secret_redaction import looks_like_secret, redact_secrets

__all__ = [
    "CONTRACT_SCHEMA_VERSION", "PRINCIPAL_SCHEMA_VERSION",
    "RESOURCE_SCHEMA_VERSION", "RESOURCE_BINDING_SCHEMA_VERSION",
    "ROUTE_SCHEMA_VERSION", "OPERATION_REF_SCHEMA_VERSION",
    "WORKFLOW_SCHEMA_VERSION", "PROVENANCE_SCHEMA_VERSION",
    "ATTESTATION_SCHEMA_VERSION", "HYPOTHESIS_SCHEMA_VERSION",
    "COMPARISON_SCHEMA_VERSION", "CANDIDATE_SCHEMA_VERSION",
    "SEMANTIC_CLAIM_SCHEMA_VERSION",
    "TEST_STATE_SCHEMA_VERSION", "ATTESTATION_VOCABULARY_ID",
    "ATTESTATION_VOCABULARY_VERSION", "SemanticContractError",
    "PrincipalRole", "AuthState", "PrincipalSessionReference",
    "validate_principal_pair", "ResourceOwnership", "ResourceState",
    "ResourceProvisioning", "ResourceReference", "derive_resource_id",
    "ResourceProvenanceKind", "ResourceOperationBinding",
    "bridge_resource_to_operation", "ApplicationRouteReference",
    "OperationReference", "WorkflowPositionReference",
    "canonical_route", "ProvenanceClass", "RetentionStatus",
    "RedactionClass", "AcquisitionMode", "AcquisitionContext",
    "EvidenceProvenanceReference", "AttestationProducer",
    "AttestationConfidence", "SemanticAttestation",
    "attestation_from_trusted_artifact", "ClaimDimension", "ClaimAssertion",
    "SemanticClaim", "claims_from_public_classification",
    "state_transition_claim", "HypothesisStatus",
    "HypothesisReference", "ComparisonOutcome", "ComparisonReference",
    "CandidateStatus", "CandidateReference", "PublicContentClass",
    "PublicSemanticClassification", "classify_public_response",
    "ComparisonClass", "ComparisonClassification", "classify_comparison",
    "SemanticEvidenceRecord", "AdapterStatus", "AdapterOutcome",
    "provenance_from_response_observation",
    "provenance_from_external_record",
    "provenance_from_retention_outcome", "provenance_from_evidence_result",
    "provenance_from_human_acquisition", "SurfaceAdapterOutcome",
    "adapt_application_surface", "PreconditionName", "PreconditionResult",
    "ReadinessOutcome", "TestStateReadiness", "TestStateRequirements",
    "PrincipalTestState", "evaluate_test_state_readiness",
    "empty_review_readiness", "blocked_by_test_state",
    "effectiveness_from_principal_validation",
]

CONTRACT_SCHEMA_VERSION = "bbh-semantic-contracts-v1"
PRINCIPAL_SCHEMA_VERSION = "bbh-principal-ref-v1"
RESOURCE_SCHEMA_VERSION = "bbh-resource-ref-v1"
RESOURCE_BINDING_SCHEMA_VERSION = "bbh-resource-binding-v1"
ROUTE_SCHEMA_VERSION = "bbh-app-route-ref-v1"
OPERATION_REF_SCHEMA_VERSION = "bbh-operation-ref-v1"
WORKFLOW_SCHEMA_VERSION = "bbh-workflow-position-ref-v1"
PROVENANCE_SCHEMA_VERSION = "bbh-evidence-prov-v1"
ATTESTATION_SCHEMA_VERSION = "bbh-semantic-att-v1"
HYPOTHESIS_SCHEMA_VERSION = "bbh-hypothesis-ref-v1"
COMPARISON_SCHEMA_VERSION = "bbh-comparison-ref-v1"
CANDIDATE_SCHEMA_VERSION = "bbh-candidate-ref-v1"
SEMANTIC_CLAIM_SCHEMA_VERSION = "bbh-semantic-claim-v1"
TEST_STATE_SCHEMA_VERSION = "bbh-test-state-v1"
ATTESTATION_VOCABULARY_ID = "bbh-semantic-attestation-vocabulary"
ATTESTATION_VOCABULARY_VERSION = "1"

#: The only principal reference reserved for an unauthenticated side.  It is
#: the same sentinel ``agent.auth_differential`` already uses.
UNAUTHENTICATED_PRINCIPAL_REF = "unauthenticated"

#: Vocabulary types that a deterministic producer may NOT emit.  The existing
#: vocabulary classifies both D_HUMAN_DECLARED; the integration must respect
#: that fact rather than work around it.
HUMAN_DECLARED_TYPES = frozenset({"principal_pair", "resource_relationship"})


class SemanticContractError(ValueError):
    """Fail-closed refusal of a malformed or dishonest semantic contract."""


# ---------------------------------------------------------------------------
# Deterministic primitives
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
_OPAQUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_ASSET_RE = re.compile(r"^[A-Za-z0-9*][A-Za-z0-9*._:-]{0,254}$")
_TOKEN_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_VERSION_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_OPFP_RE = re.compile(r"^opfp-[0-9a-f]{16}$")
_SCOPE_RE = re.compile(r"^[0-9a-f]{16}(?:[0-9a-f]{48})?$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}$")
_SECRET_KEY_RE = re.compile(
    r"(?i)^(?:csrf|xsrf|token|secret|password|passwd|session|sid|"
    r"authorization|auth|api[_-]?key|apikey|access[_-]?token|"
    r"id[_-]?token|refresh[_-]?token|code|state)$")
_FORBIDDEN_AUTHORITY_RE = re.compile(
    r"(?i)\b(?:ai|llm|model|gpt|claude|openai|anthropic)\b")


def _canonical(value: Any) -> bytes:
    """Stable canonical encoding for identity and fingerprints."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _fingerprint(domain: str, material: Mapping[str, Any]) -> str:
    """Full sha256 over a domain tag and the canonical contract material."""
    return hashlib.sha256(
        domain.encode("utf-8") + b"|" + _canonical(dict(material))).hexdigest()


def _short_id(prefix: str, domain: str, material: Mapping[str, Any]) -> str:
    return prefix + _fingerprint(domain, material)[:16]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise SemanticContractError(message)


def _has_secret_shape(text: str) -> bool:
    """True when a value is, or contains, recognisable credential material.

    The project already owns the secret-shape vocabulary in
    ``agent.secret_redaction``; this module reuses it instead of inventing a
    second one.  An email address is additionally refused because a principal
    reference is opaque by contract.
    """
    if not isinstance(text, str):
        return True
    if looks_like_secret(text):
        return True
    try:
        if redact_secrets(text) != text:
            return True
    except (TypeError, ValueError):
        return True
    if _EMAIL_RE.search(text):
        return True
    if any(char in text for char in ("\x00", "\r", "\n", "\t")):
        return True
    return False


def _text(value: Any, name: str, *, max_len: int, allow_empty: bool = False,
          pattern: Optional[re.Pattern[str]] = None) -> str:
    _require(isinstance(value, str), name + " must be a string")
    text = value.strip()
    if not allow_empty:
        _require(bool(text), name + " is required")
    _require(len(text) <= max_len, name + " exceeds its bound")
    _require(not _has_secret_shape(text), name + " carries secret material")
    if pattern is not None and text:
        _require(bool(pattern.match(text)), name + " is not canonical")
    return text


def _opaque(value: Any, name: str, *, allow_empty: bool = False) -> str:
    return _text(value, name, max_len=128, allow_empty=allow_empty,
                 pattern=_OPAQUE_RE)


def _epoch(value: Any, name: str, *, allow_zero: bool = False) -> int:
    _require(type(value) is int, name + " must be an integer epoch")
    if allow_zero:
        _require(value >= 0, name + " must not be negative")
    else:
        _require(value > 0, name + " must be a positive epoch")
    return value


def _tuple_of_opaque(values: Iterable[Any], name: str, *,
                     allow_empty: bool = True) -> Tuple[str, ...]:
    items = tuple(values) if values is not None else ()
    _require(allow_empty or bool(items), name + " is required")
    out = []
    for item in items:
        ref = _opaque(item, name, allow_empty=False)
        if ref not in out:
            out.append(ref)
    return tuple(out)


def _get(obj: Any, name: str, default: Any = None) -> Any:
    """Read a field from a mapping or an object without assuming a type."""
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _enum_value(value: Any) -> Any:
    return value.value if isinstance(value, Enum) else value


def _canonical_keys(query: str) -> Tuple[str, ...]:
    keys = []
    for part in str(query or "").split("&"):
        if not part:
            continue
        name = unquote(part.split("=", 1)[0].strip())
        if not name or len(name) > 64 or not _FIELD_NAME_RE.match(name):
            continue
        if _SECRET_KEY_RE.match(name) or _has_secret_shape(name):
            continue
        if name not in keys:
            keys.append(name)
    return tuple(sorted(keys))


def canonical_route(url: str) -> str:
    """A same-contract route with every query VALUE removed.

    Query values never enter a semantic contract.  Credential-shaped query
    keys are dropped as well; the surviving key names are sorted so that two
    permutations of the same request produce one identity.
    """
    _require(isinstance(url, str) and url.strip(), "route URL is required")
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        raise SemanticContractError("route URL is not parseable") from None
    _require(parts.scheme in ("http", "https"), "route scheme must be http(s)")
    _require(bool(parts.hostname), "route host is required")
    _require(parts.username is None and parts.password is None,
             "route userinfo is refused")
    _require("\\" not in url, "route backslash is refused")
    path = parts.path or "/"
    _require(not _has_secret_shape(path), "route path carries secret material")
    host = parts.hostname.lower()
    if parts.port is not None:
        host = "%s:%d" % (host, parts.port)
    keys = _canonical_keys(parts.query)
    route = "%s://%s%s" % (parts.scheme.lower(), host, path)
    if keys:
        route += "?" + "&".join(keys)
    return route


# ---------------------------------------------------------------------------
# C1 -- principal / session / tenant reference
# ---------------------------------------------------------------------------

class AuthState(str, Enum):
    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"


class PrincipalRole(str, Enum):
    BASELINE = "baseline"
    VARIANT = "variant"
    SINGLE = "single"


@dataclass(frozen=True)
class PrincipalSessionReference:
    """Opaque principal + session + tenant reference (``bbh-principal-ref-v1``).

    The field names are the delta on the existing ``PrincipalRef`` published in
    ``INTERFACE_CONTRACTS.md`` §C1.  The original type is adopted through
    :meth:`from_principal_ref`; this module does not edit it.
    """

    principal_ref: str
    auth_state: AuthState
    session_handle: str
    credential_reference: str
    program_id: str
    role: PrincipalRole
    pair_id: str = ""
    issued_epoch: int = 0
    expires_epoch: int = 0
    tenant_handle: str = ""
    schema_version: str = PRINCIPAL_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == PRINCIPAL_SCHEMA_VERSION,
                 "principal schema version mismatch")
        _require(isinstance(self.auth_state, AuthState),
                 "auth_state must be an AuthState")
        _require(isinstance(self.role, PrincipalRole),
                 "role must be a PrincipalRole")
        principal = _opaque(self.principal_ref, "principal_ref")
        if self.auth_state is AuthState.UNAUTHENTICATED:
            _require(principal == UNAUTHENTICATED_PRINCIPAL_REF,
                     "an unauthenticated reference must use the reserved "
                     "unauthenticated principal")
            _require(self.session_handle == "" and
                     self.credential_reference == "",
                     "an unauthenticated reference carries no session or "
                     "credential reference")
            _require(self.issued_epoch == 0 and self.expires_epoch == 0,
                     "an unauthenticated reference carries no session epochs")
        else:
            _require(principal != UNAUTHENTICATED_PRINCIPAL_REF,
                     "an authenticated reference must not use the "
                     "unauthenticated principal")
            _opaque(self.session_handle, "session_handle")
            _opaque(self.credential_reference, "credential_reference")
            _epoch(self.issued_epoch, "issued_epoch")
            _epoch(self.expires_epoch, "expires_epoch")
            _require(self.issued_epoch <= self.expires_epoch,
                     "issued_epoch must not exceed expires_epoch")
        _opaque(self.program_id, "program_id")
        _opaque(self.tenant_handle, "tenant_handle", allow_empty=True)
        _opaque(self.pair_id, "pair_id", allow_empty=True)
        if self.role is PrincipalRole.SINGLE:
            _require(self.pair_id == "",
                     "a single principal carries no differential pair")
        else:
            _require(bool(self.pair_id),
                     "a differential side requires a non-empty pair_id")
        object.__setattr__(self, "principal_ref", principal)
        material = self.material()
        computed = _fingerprint(PRINCIPAL_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "principal reference fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "principal_ref": self.principal_ref,
            "auth_state": self.auth_state.value,
            "session_handle": self.session_handle,
            "credential_reference": self.credential_reference,
            "program_id": self.program_id,
            "role": self.role.value,
            "pair_id": self.pair_id,
            "issued_epoch": self.issued_epoch,
            "expires_epoch": self.expires_epoch,
            "tenant_handle": self.tenant_handle,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        """The projection safe for logs, reports and model context.

        The session handle and the credential reference are deliberately
        absent: neither is secret, but neither is needed to say *which*
        principal was observed.
        """
        data = self.to_dict()
        data.pop("session_handle", None)
        data.pop("credential_reference", None)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PrincipalSessionReference":
        _require(isinstance(data, Mapping), "principal record must be a mapping")
        return cls(
            principal_ref=data.get("principal_ref", ""),
            auth_state=AuthState(data.get("auth_state", "")),
            session_handle=data.get("session_handle", ""),
            credential_reference=data.get("credential_reference", ""),
            program_id=data.get("program_id", ""),
            role=PrincipalRole(data.get("role", "")),
            pair_id=data.get("pair_id", ""),
            issued_epoch=data.get("issued_epoch", 0),
            expires_epoch=data.get("expires_epoch", 0),
            tenant_handle=data.get("tenant_handle", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""),
        )

    @classmethod
    def from_principal_ref(cls, reference: Any, *,
                           session_handle: str,
                           credential_reference: str,
                           program_id: str,
                           role: PrincipalRole,
                           pair_id: str = "",
                           issued_epoch: int,
                           expires_epoch: int,
                           tenant_handle: str = ""
                           ) -> "PrincipalSessionReference":
        """Adopt the existing ``PrincipalRef`` without importing or editing it.

        The two existing fields are read structurally; a caller that has a
        real ``PrincipalRef`` passes it directly.  The extra fields are the
        v1 delta published in the interface contract.
        """
        principal = _get(reference, "principal_ref")
        auth_state = _enum_value(_get(reference, "auth_state"))
        return cls(principal_ref=principal, auth_state=AuthState(auth_state),
                   session_handle=session_handle,
                   credential_reference=credential_reference,
                   program_id=program_id, role=role, pair_id=pair_id,
                   issued_epoch=issued_epoch, expires_epoch=expires_epoch,
                   tenant_handle=tenant_handle)

    def is_expired(self, now: int) -> bool:
        if self.auth_state is AuthState.UNAUTHENTICATED:
            return False
        return now >= self.expires_epoch


def validate_principal_pair(baseline: PrincipalSessionReference,
                            variant: PrincipalSessionReference) -> None:
    """A differential requires two distinct, isolated authorities.

    Both references must belong to one program and one pair, carry opposite
    differential roles, name different principals and different credential
    references.  An unauthenticated pair proves nothing and is refused.
    """
    for name, value in (("baseline", baseline), ("variant", variant)):
        _require(isinstance(value, PrincipalSessionReference),
                 name + " must be a PrincipalSessionReference")
    _require(baseline.program_id == variant.program_id,
             "a differential pair must share one program")
    _require(baseline.role is PrincipalRole.BASELINE and
             variant.role is PrincipalRole.VARIANT,
             "a differential pair requires baseline and variant roles")
    _require(bool(baseline.pair_id) and baseline.pair_id == variant.pair_id,
             "a differential pair requires one shared non-empty pair_id")
    _require(baseline.principal_ref != variant.principal_ref,
             "a differential cannot collapse two sides into one principal")
    _require(baseline.auth_state is AuthState.AUTHENTICATED and
             variant.auth_state is AuthState.AUTHENTICATED,
             "a differential pair requires two effective authenticated "
             "principals")
    _require(baseline.credential_reference != variant.credential_reference,
             "a differential pair requires two distinct authorities")
    # Same-tenant is the ordinary case; a cross-tenant pair is also distinct,
    # so no refusal.  The pair_id and principal identity remain the isolation
    # keys and both are covered by the fingerprint.


# ---------------------------------------------------------------------------
# C2 -- resource, ownership and the envelope bridge
# ---------------------------------------------------------------------------

class ResourceOwnership(str, Enum):
    OWNER_SPECIFIC = "owner_specific"
    GENERIC = "generic"
    PUBLIC = "public"
    UNKNOWN = "unknown"


class ResourceState(str, Enum):
    POPULATED = "populated"
    EMPTY = "empty"
    UNKNOWN = "unknown"


class ResourceProvisioning(str, Enum):
    OPERATOR_OWNED_EXISTING = "operator_owned_existing"
    OBSERVED_EXISTING = "observed_existing"
    AUTHORIZED_CREATION_APPROVED = "authorized_creation_approved"
    UNKNOWN = "unknown"


class ResourceProvenanceKind(str, Enum):
    OBSERVED_SOURCE_EVIDENCE = "observed_source_evidence"
    DISCOVERED_PARAMETER = "discovered_parameter"
    HUMAN_BASELINE_DECLARATION = "human_baseline_declaration"


def derive_resource_id(program_id: str, resource_type: str,
                       source_reference: str, principal_ref: str = "") -> str:
    material = {
        "program_id": program_id,
        "resource_type": resource_type,
        "source_reference": source_reference,
        "principal_ref": principal_ref,
    }
    return _short_id("res-", RESOURCE_SCHEMA_VERSION, material)


@dataclass(frozen=True)
class ResourceReference:
    """Semantic resource identity, ownership and populated state.

    Identity is an opaque reference -- never a raw URL, an object value or a
    database key.  Ownership and populated state are *claims*; each requires
    the evidence reference that established it.  ``UNKNOWN`` is the honest
    default and is never treated as ``GENERIC`` or ``EMPTY``.
    """

    resource_id: str
    resource_type: str
    ownership: ResourceOwnership
    populated_state: ResourceState
    program_id: str
    principal_ref: str = ""
    tenant_handle: str = ""
    source_reference: str = ""
    provisioning: ResourceProvisioning = ResourceProvisioning.UNKNOWN
    provisioning_reference: str = ""
    schema_version: str = RESOURCE_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == RESOURCE_SCHEMA_VERSION,
                 "resource schema version mismatch")
        _require(isinstance(self.ownership, ResourceOwnership),
                 "ownership must be a ResourceOwnership")
        _require(isinstance(self.populated_state, ResourceState),
                 "populated_state must be a ResourceState")
        _require(isinstance(self.provisioning, ResourceProvisioning),
                 "provisioning must be a ResourceProvisioning")
        _opaque(self.resource_id, "resource_id")
        _text(self.resource_type, "resource_type", max_len=64,
              pattern=_TOKEN_RE)
        _opaque(self.program_id, "program_id")
        principal = _opaque(self.principal_ref, "principal_ref",
                            allow_empty=True)
        _opaque(self.tenant_handle, "tenant_handle", allow_empty=True)
        source = _opaque(self.source_reference, "source_reference",
                         allow_empty=True)
        approval = _opaque(self.provisioning_reference,
                           "provisioning_reference", allow_empty=True)
        if self.ownership is ResourceOwnership.OWNER_SPECIFIC:
            _require(bool(principal),
                     "an owner-specific resource requires its principal")
        if self.ownership is not ResourceOwnership.UNKNOWN:
            _require(bool(source),
                     "an ownership claim requires its evidence reference")
        if self.populated_state is not ResourceState.UNKNOWN:
            _require(bool(source),
                     "a populated-state claim requires its evidence "
                     "reference")
        if self.provisioning is ResourceProvisioning.AUTHORIZED_CREATION_APPROVED:
            _require(bool(approval),
                     "an approved test-resource creation requires its "
                     "approval reference")
        material = self.material()
        computed = _fingerprint(RESOURCE_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "resource reference fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "ownership": self.ownership.value,
            "populated_state": self.populated_state.value,
            "program_id": self.program_id,
            "principal_ref": self.principal_ref,
            "tenant_handle": self.tenant_handle,
            "source_reference": self.source_reference,
            "provisioning": self.provisioning.value,
            "provisioning_reference": self.provisioning_reference,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        data = self.to_dict()
        data.pop("source_reference", None)
        data.pop("provisioning_reference", None)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ResourceReference":
        _require(isinstance(data, Mapping), "resource record must be a mapping")
        return cls(
            resource_id=data.get("resource_id", ""),
            resource_type=data.get("resource_type", ""),
            ownership=ResourceOwnership(data.get("ownership", "")),
            populated_state=ResourceState(data.get("populated_state", "")),
            program_id=data.get("program_id", ""),
            principal_ref=data.get("principal_ref", ""),
            tenant_handle=data.get("tenant_handle", ""),
            source_reference=data.get("source_reference", ""),
            provisioning=ResourceProvisioning(
                data.get("provisioning", "unknown")),
            provisioning_reference=data.get("provisioning_reference", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""),
        )


@dataclass(frozen=True)
class ResourceOperationBinding:
    """The bridge between a resource claim and the operation that may test it.

    The envelope's own gates are *not* re-implemented here.  This type only
    proves that the resource being asserted about is the exact program/scope
    asset the prepared operation names, and that the resource's provenance is
    one of the three authorized kinds.
    """

    binding_id: str
    program_id: str
    resource_id: str
    resource_type: str
    resource_provenance_kind: ResourceProvenanceKind
    resource_provenance_ref: str
    scope_fingerprint: str
    snapshot_id: str
    target_canonical: str
    capability_id: str
    method: str
    operation_fingerprint: str
    ownership: ResourceOwnership
    populated_state: ResourceState
    principal_ref: str
    evidence_id: str
    schema_version: str = RESOURCE_BINDING_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == RESOURCE_BINDING_SCHEMA_VERSION,
                 "resource binding schema version mismatch")
        _require(isinstance(self.resource_provenance_kind,
                            ResourceProvenanceKind),
                 "resource provenance kind is not authorized")
        _require(isinstance(self.ownership, ResourceOwnership),
                 "ownership must be a ResourceOwnership")
        _require(isinstance(self.populated_state, ResourceState),
                 "populated_state must be a ResourceState")
        _require(bool(_OPFP_RE.match(str(self.operation_fingerprint or ""))),
                 "operation_fingerprint is not a canonical bbh fingerprint")
        _require(bool(_SCOPE_RE.match(str(self.scope_fingerprint or ""))),
                 "scope_fingerprint is not a canonical digest")
        _opaque(self.binding_id, "binding_id")
        _opaque(self.program_id, "program_id")
        _opaque(self.resource_id, "resource_id")
        _text(self.resource_type, "resource_type", max_len=64,
              pattern=_TOKEN_RE)
        _opaque(self.resource_provenance_ref, "resource_provenance_ref")
        _opaque(self.snapshot_id, "snapshot_id")
        _opaque(self.capability_id, "capability_id")
        _opaque(self.method, "method")
        _opaque(self.evidence_id, "evidence_id")
        _opaque(self.principal_ref, "principal_ref", allow_empty=True)
        _require(self.target_canonical == canonical_route(self.target_canonical),
                 "target_canonical is not query-value-free")
        if self.ownership is ResourceOwnership.OWNER_SPECIFIC:
            _require(bool(self.principal_ref),
                     "an owner-specific binding requires its principal")
        if self.populated_state is not ResourceState.UNKNOWN:
            _require(bool(self.evidence_id),
                     "a populated-state binding requires its evidence")
        material = self.material()
        computed = _fingerprint(RESOURCE_BINDING_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "resource binding fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "binding_id": self.binding_id,
            "program_id": self.program_id,
            "resource_id": self.resource_id,
            "resource_type": self.resource_type,
            "resource_provenance_kind": self.resource_provenance_kind.value,
            "resource_provenance_ref": self.resource_provenance_ref,
            "scope_fingerprint": self.scope_fingerprint,
            "snapshot_id": self.snapshot_id,
            "target_canonical": self.target_canonical,
            "capability_id": self.capability_id,
            "method": self.method,
            "operation_fingerprint": self.operation_fingerprint,
            "ownership": self.ownership.value,
            "populated_state": self.populated_state.value,
            "principal_ref": self.principal_ref,
            "evidence_id": self.evidence_id,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ResourceOperationBinding":
        return cls(
            binding_id=data.get("binding_id", ""),
            program_id=data.get("program_id", ""),
            resource_id=data.get("resource_id", ""),
            resource_type=data.get("resource_type", ""),
            resource_provenance_kind=ResourceProvenanceKind(
                data.get("resource_provenance_kind", "")),
            resource_provenance_ref=data.get("resource_provenance_ref", ""),
            scope_fingerprint=data.get("scope_fingerprint", ""),
            snapshot_id=data.get("snapshot_id", ""),
            target_canonical=data.get("target_canonical", ""),
            capability_id=data.get("capability_id", ""),
            method=data.get("method", ""),
            operation_fingerprint=data.get("operation_fingerprint", ""),
            ownership=ResourceOwnership(data.get("ownership", "")),
            populated_state=ResourceState(data.get("populated_state", "")),
            principal_ref=data.get("principal_ref", ""),
            evidence_id=data.get("evidence_id", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


def _route_stem(route: str) -> str:
    """scheme://host/path, without the query key list."""
    return route.split("?", 1)[0]


def bridge_resource_to_operation(*, resource: Any, operation: Any,
                                 operation_fingerprint: str,
                                 resource_type: str,
                                 ownership: ResourceOwnership,
                                 populated_state: ResourceState,
                                 principal_ref: str,
                                 evidence_id: str,
                                 resource_id: str = "",
                                 resource_provenance_ref: str = ""
                                 ) -> ResourceOperationBinding:
    """Bind a ``ResourceRef``-shaped claim to an ``EnvelopeOperationRequest``.

    Both inputs are read structurally (mapping or object), so this module never
    imports the canonical scheduler or the authorization envelope -- the
    envelope remains the single authority on what may execute.  The bridge
    proves identity only:

    * one program;
    * the resource's route and the operation's route share scheme, host and
      path, and every resource query key is present on the operation;
    * the resource's provenance kind is one of the three authorized kinds and
      its provenance reference is present;
    * the operation fingerprint is a canonical ``opfp-`` token.
    """
    program = _opaque(_get(resource, "program_id"), "resource.program_id")
    operation_program = _opaque(_get(operation, "program_id"),
                                "operation.program_id")
    _require(program == operation_program,
             "resource and operation belong to different programs")
    kind_raw = _enum_value(_get(resource, "provenance_kind"))
    try:
        kind = ResourceProvenanceKind(kind_raw)
    except ValueError:
        raise SemanticContractError(
            "resource provenance kind is not authorized") from None
    provenance_ref = _opaque(
        resource_provenance_ref or _get(resource, "provenance_ref"),
        "resource.provenance_ref")
    resource_route = canonical_route(_get(resource, "url"))
    operation_route = canonical_route(_get(operation, "target_url"))
    _require(_route_stem(resource_route) == _route_stem(operation_route),
             "resource and operation name different routes")
    resource_keys = set(resource_route.split("?", 1)[1].split("&")) \
        if "?" in resource_route else set()
    operation_keys = set(operation_route.split("?", 1)[1].split("&")) \
        if "?" in operation_route else set()
    _require(resource_keys <= operation_keys,
             "resource query keys are not all present on the operation")
    scope = _opaque(_get(operation, "scope_fingerprint"),
                    "operation.scope_fingerprint")
    snapshot = _opaque(_get(operation, "snapshot_id"), "operation.snapshot_id")
    capability = _opaque(_get(operation, "capability_id"),
                         "operation.capability_id")
    method = _opaque(str(_get(operation, "method", "")).upper(),
                     "operation.method")
    identifier = resource_id or derive_resource_id(
        program, resource_type, provenance_ref, principal_ref)
    material = {
        "schema_version": RESOURCE_BINDING_SCHEMA_VERSION,
        "program_id": program,
        "resource_id": identifier,
        "resource_type": resource_type,
        "resource_provenance_kind": kind.value,
        "resource_provenance_ref": provenance_ref,
        "scope_fingerprint": scope,
        "snapshot_id": snapshot,
        "target_canonical": operation_route,
        "capability_id": capability,
        "method": method,
        "operation_fingerprint": operation_fingerprint,
        "ownership": ownership.value,
        "populated_state": populated_state.value,
        "principal_ref": principal_ref,
        "evidence_id": evidence_id,
    }
    return ResourceOperationBinding(
        binding_id=_short_id("rbind-", RESOURCE_BINDING_SCHEMA_VERSION,
                             material),
        program_id=program, resource_id=identifier,
        resource_type=resource_type, resource_provenance_kind=kind,
        resource_provenance_ref=provenance_ref, scope_fingerprint=scope,
        snapshot_id=snapshot, target_canonical=operation_route,
        capability_id=capability, method=method,
        operation_fingerprint=operation_fingerprint, ownership=ownership,
        populated_state=populated_state, principal_ref=principal_ref,
        evidence_id=evidence_id)


# ---------------------------------------------------------------------------
# Application route / operation / workflow position
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ApplicationRouteReference:
    """A query-value-free route derived from evidence, never invented."""

    route_id: str
    program_id: str
    asset: str
    method: str
    canonical_route: str
    path: str
    query_keys: Tuple[str, ...]
    resource_type: str
    source_evidence_id: str
    endpoint_kind: str = ""
    operation_fingerprint: str = ""
    schema_version: str = ROUTE_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == ROUTE_SCHEMA_VERSION,
                 "route schema version mismatch")
        _opaque(self.route_id, "route_id")
        _opaque(self.program_id, "program_id")
        _text(self.asset, "asset", max_len=255, pattern=_ASSET_RE)
        _text(self.method, "method", max_len=16, pattern=_OPAQUE_RE)
        _text(self.resource_type, "resource_type", max_len=64,
              pattern=_TOKEN_RE)
        _opaque(self.source_evidence_id, "source_evidence_id")
        _text(self.endpoint_kind, "endpoint_kind", max_len=48,
              allow_empty=True, pattern=_TOKEN_RE)
        _require(self.canonical_route == canonical_route(self.canonical_route),
                 "route is not query-value-free")
        _require(self.path == (urlsplit(self.canonical_route).path or "/"),
                 "route path does not match the canonical route")
        keys = tuple(self.query_keys)
        _require(tuple(sorted(set(keys))) == keys,
                 "route query keys must be sorted and unique")
        for key in keys:
            _require(bool(_FIELD_NAME_RE.match(key)),
                     "route query key is not canonical")
            _require(not _SECRET_KEY_RE.match(key),
                     "a credential-shaped query key is refused")
            _require(not _has_secret_shape(key),
                     "a route query key carries secret material")
        object.__setattr__(self, "query_keys", keys)
        if self.operation_fingerprint:
            _require(bool(_OPFP_RE.match(self.operation_fingerprint)),
                     "route operation fingerprint is not canonical")
        material = self.material()
        computed = _fingerprint(ROUTE_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "route fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "route_id": self.route_id,
            "program_id": self.program_id,
            "asset": self.asset,
            "method": self.method,
            "canonical_route": self.canonical_route,
            "path": self.path,
            "query_keys": list(self.query_keys),
            "resource_type": self.resource_type,
            "source_evidence_id": self.source_evidence_id,
            "endpoint_kind": self.endpoint_kind,
            "operation_fingerprint": self.operation_fingerprint,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        data = self.to_dict()
        data.pop("source_evidence_id", None)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ApplicationRouteReference":
        return cls(
            route_id=data.get("route_id", ""),
            program_id=data.get("program_id", ""),
            asset=data.get("asset", ""),
            method=data.get("method", ""),
            canonical_route=data.get("canonical_route", ""),
            path=data.get("path", ""),
            query_keys=tuple(data.get("query_keys", ())),
            resource_type=data.get("resource_type", ""),
            source_evidence_id=data.get("source_evidence_id", ""),
            endpoint_kind=data.get("endpoint_kind", ""),
            operation_fingerprint=data.get("operation_fingerprint", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""),
        )


def _route_reference(*, program_id: str, asset: str, method: str, url: str,
                     resource_type: str, source_evidence_id: str,
                     endpoint_kind: str = "",
                     operation_fingerprint: str = ""
                     ) -> Optional[ApplicationRouteReference]:
    route = canonical_route(url)
    host = (urlsplit(route).hostname or "").lower()
    if host != asset.lower():
        return None
    path = urlsplit(route).path or "/"
    keys = tuple(route.split("?", 1)[1].split("&")) if "?" in route else ()
    material = {
        "schema_version": ROUTE_SCHEMA_VERSION,
        "program_id": program_id,
        "asset": asset,
        "method": method,
        "canonical_route": route,
        "path": path,
        "query_keys": list(keys),
        "resource_type": resource_type,
        "source_evidence_id": source_evidence_id,
        "endpoint_kind": endpoint_kind,
        "operation_fingerprint": operation_fingerprint,
    }
    return ApplicationRouteReference(
        route_id=_short_id("route-", ROUTE_SCHEMA_VERSION, material),
        program_id=program_id,
        asset=asset, method=method, canonical_route=route, path=path,
        query_keys=keys, resource_type=resource_type,
        source_evidence_id=source_evidence_id,
        endpoint_kind=endpoint_kind,
        operation_fingerprint=operation_fingerprint)


@dataclass(frozen=True)
class OperationReference:
    """The exact operation a semantic claim refers to."""

    operation_ref_id: str
    program_id: str
    capability_id: str
    method: str
    target_canonical: str
    operation_fingerprint: str
    approval_reference: str = ""
    schema_version: str = OPERATION_REF_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == OPERATION_REF_SCHEMA_VERSION,
                 "operation reference schema version mismatch")
        _opaque(self.operation_ref_id, "operation_ref_id")
        _opaque(self.program_id, "program_id")
        _opaque(self.capability_id, "capability_id")
        _opaque(self.method, "method")
        _opaque(self.approval_reference, "approval_reference",
                allow_empty=True)
        _require(bool(_OPFP_RE.match(self.operation_fingerprint)),
                 "operation fingerprint is not canonical")
        _require(self.target_canonical == canonical_route(
            self.target_canonical), "operation target is not query-free")
        material = self.material()
        computed = _fingerprint(OPERATION_REF_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "operation reference fingerprint mismatch")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "operation_ref_id": self.operation_ref_id,
            "program_id": self.program_id,
            "capability_id": self.capability_id,
            "method": self.method,
            "target_canonical": self.target_canonical,
            "operation_fingerprint": self.operation_fingerprint,
            "approval_reference": self.approval_reference,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "OperationReference":
        return cls(
            operation_ref_id=data.get("operation_ref_id", ""),
            program_id=data.get("program_id", ""),
            capability_id=data.get("capability_id", ""),
            method=data.get("method", ""),
            target_canonical=data.get("target_canonical", ""),
            operation_fingerprint=data.get("operation_fingerprint", ""),
            approval_reference=data.get("approval_reference", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


@dataclass(frozen=True)
class WorkflowPositionReference:
    """One observed position in an application workflow.

    A position is evidence-derived (a form action and its field names, or a
    recorded journey step).  It does not imply the workflow can be advanced,
    that a state transition is authorized, or that a later step exists.
    """

    workflow_id: str
    program_id: str
    position: str
    action_path: str
    method: str
    field_names: Tuple[str, ...]
    source_evidence_id: str
    predecessor_position: str = ""
    schema_version: str = WORKFLOW_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == WORKFLOW_SCHEMA_VERSION,
                 "workflow schema version mismatch")
        _opaque(self.workflow_id, "workflow_id")
        _opaque(self.program_id, "program_id")
        _opaque(self.position, "position")
        _opaque(self.predecessor_position, "predecessor_position",
                allow_empty=True)
        _opaque(self.method, "method")
        _opaque(self.source_evidence_id, "source_evidence_id")
        _require(isinstance(self.action_path, str) and
                 self.action_path.startswith("/"),
                 "action_path must be an absolute path")
        _require("?" not in self.action_path and "#" not in self.action_path,
                 "action_path must not carry a query or fragment")
        _require(not _has_secret_shape(self.action_path),
                 "action_path carries secret material")
        names = []
        for name in self.field_names:
            token = _text(name, "field_name", max_len=64,
                          pattern=_FIELD_NAME_RE)
            _require(not _SECRET_KEY_RE.match(token),
                     "a credential-shaped field name is refused")
            if token not in names:
                names.append(token)
        object.__setattr__(self, "field_names", tuple(sorted(names)))
        material = self.material()
        computed = _fingerprint(WORKFLOW_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "workflow position fingerprint mismatch")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "workflow_id": self.workflow_id,
            "program_id": self.program_id,
            "position": self.position,
            "action_path": self.action_path,
            "method": self.method,
            "field_names": list(self.field_names),
            "source_evidence_id": self.source_evidence_id,
            "predecessor_position": self.predecessor_position,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        data = self.to_dict()
        data.pop("source_evidence_id", None)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "WorkflowPositionReference":
        return cls(
            workflow_id=data.get("workflow_id", ""),
            program_id=data.get("program_id", ""),
            position=data.get("position", ""),
            action_path=data.get("action_path", ""),
            method=data.get("method", ""),
            field_names=tuple(data.get("field_names", ())),
            source_evidence_id=data.get("source_evidence_id", ""),
            predecessor_position=data.get("predecessor_position", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


# ---------------------------------------------------------------------------
# C3 -- evidence provenance and acquisition context
# ---------------------------------------------------------------------------

class ProvenanceClass(str, Enum):
    EXECUTION_AUTHORIZED = "execution_authorized"
    VALIDATION_ONLY = "validation_only"
    ARCHITECTURE_ONLY = "architecture_only"
    UNKNOWN = "unknown"


class RetentionStatus(str, Enum):
    """The retention taxonomy of ``bbh-evidence-prov-v1``.

    ``VERIFIED_LIVE`` is reserved for an already-admitted Phase 31 controlled
    external record.  A derived response observation is ``RECORDED`` even when
    its payload digest verifies: verified bytes are not the same fact as a
    verified live execution.  ``RETAINED`` records a live-retention outcome.
    """

    VERIFIED_LIVE = "verified_live"
    RETAINED = "retained"
    RECORDED = "recorded"
    LEGACY_UNSIGNED = "legacy_unsigned"
    NOT_RETAINED = "not_retained"


class RedactionClass(str, Enum):
    SUPPRESSED = "suppressed"
    FULL = "full"
    UNAUTHENTICATED = "unauthenticated"


class AcquisitionMode(str, Enum):
    CONTROLLED_OPERATION = "controlled_operation"
    HUMAN_ACQUISITION = "human_acquisition"
    RETAINED_OBSERVATION = "retained_observation"
    PASSIVE_LINK_INVENTORY = "passive_link_inventory"
    OPERATOR_DECLARATION = "operator_declaration"


@dataclass(frozen=True)
class AcquisitionContext:
    """How an observation came to exist, without carrying its content."""

    acquisition_mode: AcquisitionMode
    capability_id: str = ""
    authorization_reference: str = ""
    approval_reference: str = ""
    operation_fingerprint: str = ""
    observed_epoch: int = 0
    schema_version: str = PROVENANCE_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == PROVENANCE_SCHEMA_VERSION,
                 "acquisition schema version mismatch")
        _require(isinstance(self.acquisition_mode, AcquisitionMode),
                 "acquisition_mode must be an AcquisitionMode")
        _opaque(self.capability_id, "capability_id", allow_empty=True)
        _opaque(self.authorization_reference, "authorization_reference",
                allow_empty=True)
        _opaque(self.approval_reference, "approval_reference",
                allow_empty=True)
        _epoch(self.observed_epoch, "observed_epoch")
        if self.operation_fingerprint:
            _require(bool(_OPFP_RE.match(self.operation_fingerprint)),
                     "acquisition operation fingerprint is not canonical")
        if self.acquisition_mode is AcquisitionMode.CONTROLLED_OPERATION:
            _require(bool(self.operation_fingerprint),
                     "a controlled operation requires its fingerprint")
            _require(bool(self.authorization_reference),
                     "a controlled operation requires its authorization "
                     "reference")
            _require(bool(self.capability_id),
                     "a controlled operation requires its capability")
        material = self.material()
        computed = _fingerprint(PROVENANCE_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "acquisition context fingerprint mismatch")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "acquisition_mode": self.acquisition_mode.value,
            "capability_id": self.capability_id,
            "authorization_reference": self.authorization_reference,
            "approval_reference": self.approval_reference,
            "operation_fingerprint": self.operation_fingerprint,
            "observed_epoch": self.observed_epoch,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        data = self.to_dict()
        data.pop("authorization_reference", None)
        data.pop("approval_reference", None)
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AcquisitionContext":
        return cls(
            acquisition_mode=AcquisitionMode(data.get("acquisition_mode", "")),
            capability_id=data.get("capability_id", ""),
            authorization_reference=data.get("authorization_reference", ""),
            approval_reference=data.get("approval_reference", ""),
            operation_fingerprint=data.get("operation_fingerprint", ""),
            observed_epoch=data.get("observed_epoch", 0),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""),
        )


@dataclass(frozen=True)
class EvidenceProvenanceReference:
    """The C3 view over a versioned retention/admission record."""

    evidence_id: str
    program_id: str
    operation_fingerprint: str
    principal_ref: str
    observed_epoch: int
    transport: str
    provenance_class: ProvenanceClass
    retention_schema: str
    retention_status: RetentionStatus
    redaction: RedactionClass
    source_reference: str
    acquisition: AcquisitionContext
    tenant_handle: str = ""
    schema_version: str = PROVENANCE_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == PROVENANCE_SCHEMA_VERSION,
                 "provenance schema version mismatch")
        _require(isinstance(self.provenance_class, ProvenanceClass),
                 "provenance_class must be a ProvenanceClass")
        _require(isinstance(self.retention_status, RetentionStatus),
                 "retention_status must be a RetentionStatus")
        _require(isinstance(self.redaction, RedactionClass),
                 "redaction must be a RedactionClass")
        _require(isinstance(self.acquisition, AcquisitionContext),
                 "acquisition must be an AcquisitionContext")
        _opaque(self.evidence_id, "evidence_id")
        _opaque(self.program_id, "program_id")
        _opaque(self.principal_ref, "principal_ref")
        _opaque(self.tenant_handle, "tenant_handle", allow_empty=True)
        _opaque(self.source_reference, "source_reference")
        _text(self.transport, "transport", max_len=64, pattern=_TOKEN_RE)
        _require(bool(self.retention_schema),
                 "retention_schema is required")
        _text(self.retention_schema, "retention_schema", max_len=128)
        _epoch(self.observed_epoch, "observed_epoch")
        if self.operation_fingerprint:
            _require(bool(_OPFP_RE.match(self.operation_fingerprint)),
                     "provenance operation fingerprint is not canonical")
        _require(self.acquisition.observed_epoch == self.observed_epoch,
                 "acquisition and provenance epochs disagree")
        if self.acquisition.operation_fingerprint:
            _require(
                self.acquisition.operation_fingerprint ==
                self.operation_fingerprint,
                "acquisition and provenance operations disagree")
        if self.retention_status is RetentionStatus.VERIFIED_LIVE:
            _require(self.provenance_class is
                     ProvenanceClass.EXECUTION_AUTHORIZED,
                     "verified-live evidence requires execution-authorized "
                     "provenance")
            _require(bool(self.operation_fingerprint),
                     "verified-live evidence requires its operation")
            _require(bool(self.acquisition.authorization_reference),
                     "verified-live evidence requires its authorization")
        if self.retention_status is RetentionStatus.RETAINED:
            _require(bool(self.operation_fingerprint),
                     "retained evidence requires its operation")
        if self.redaction is RedactionClass.UNAUTHENTICATED:
            _require(self.principal_ref == UNAUTHENTICATED_PRINCIPAL_REF,
                     "unauthenticated redaction requires the unauthenticated "
                     "principal")
        if self.principal_ref == UNAUTHENTICATED_PRINCIPAL_REF:
            _require(self.redaction is RedactionClass.UNAUTHENTICATED,
                     "the unauthenticated principal requires unauthenticated "
                     "redaction")
        material = self.material()
        computed = _fingerprint(PROVENANCE_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "provenance fingerprint mismatch (tampered record)")

    @property
    def is_execution_evidence(self) -> bool:
        """Only a retained live observation is execution evidence.

        This is the mechanical form of the project's known defect class:
        ``verified_live != COMPLETED``.  A recorded or legacy record is
        readable, and is never credited as a live execution observation.
        """
        return (self.retention_status in
                (RetentionStatus.VERIFIED_LIVE, RetentionStatus.RETAINED)
                and bool(self.operation_fingerprint))

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "evidence_id": self.evidence_id,
            "program_id": self.program_id,
            "operation_fingerprint": self.operation_fingerprint,
            "principal_ref": self.principal_ref,
            "tenant_handle": self.tenant_handle,
            "observed_epoch": self.observed_epoch,
            "transport": self.transport,
            "provenance_class": self.provenance_class.value,
            "retention_schema": self.retention_schema,
            "retention_status": self.retention_status.value,
            "redaction": self.redaction.value,
            "source_reference": self.source_reference,
            "acquisition": self.acquisition.to_dict(),
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        """No source reference, no authorization or approval reference."""
        data = self.to_dict()
        data.pop("source_reference", None)
        data["acquisition"] = self.acquisition.to_public_dict()
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EvidenceProvenanceReference":
        return cls(
            evidence_id=data.get("evidence_id", ""),
            program_id=data.get("program_id", ""),
            operation_fingerprint=data.get("operation_fingerprint", ""),
            principal_ref=data.get("principal_ref", ""),
            observed_epoch=data.get("observed_epoch", 0),
            transport=data.get("transport", ""),
            provenance_class=ProvenanceClass(
                data.get("provenance_class", "")),
            retention_schema=data.get("retention_schema", ""),
            retention_status=RetentionStatus(
                data.get("retention_status", "")),
            redaction=RedactionClass(data.get("redaction", "")),
            source_reference=data.get("source_reference", ""),
            acquisition=AcquisitionContext.from_dict(
                data.get("acquisition", {})),
            tenant_handle=data.get("tenant_handle", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""),
        )


# ---------------------------------------------------------------------------
# C4 -- semantic attestation
# ---------------------------------------------------------------------------

class AttestationProducer(str, Enum):
    TRUSTED_PRODUCER = "trusted_producer"
    OPERATOR_DECLARATION = "operator_declaration"


class AttestationConfidence(str, Enum):
    OBSERVED = "observed"
    DERIVED = "derived"
    INFERRED = "inferred"


_CONFIDENCE_ORDER = {
    AttestationConfidence.OBSERVED: 3,
    AttestationConfidence.DERIVED: 2,
    AttestationConfidence.INFERRED: 1,
}


def _vocabulary_contract(vocabulary_type: str) -> Any:
    """The existing vocabulary entry, or a fail-closed refusal."""
    try:
        from agent.semantic_vocabulary_contract import VOCABULARY_INDEX
    except ImportError as exc:  # pragma: no cover - import failure is fatal
        raise SemanticContractError(
            "the semantic vocabulary contract is unavailable") from exc
    contract = VOCABULARY_INDEX.get(vocabulary_type)
    if contract is None:
        raise SemanticContractError(
            "vocabulary type is not in the controlled vocabulary")
    return contract


@dataclass(frozen=True)
class SemanticAttestation:
    """The C4 projection over a ``TrustedSemanticArtifact``.

    Only the operator/producer distinction and confidence are added.  The
    source artifact already requires recorded evidence, an admitted source, a
    pinned scope and a non-invalid status; those invariants are adopted rather
    than re-implemented.
    """

    artifact_id: str
    evidence_ids: Tuple[str, ...]
    vocabulary_type: str
    derivation_rule_version: str
    producer: AttestationProducer
    producer_authority: str
    confidence: AttestationConfidence
    program_id: str
    schema_version: str = ATTESTATION_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == ATTESTATION_SCHEMA_VERSION,
                 "attestation schema version mismatch")
        _require(isinstance(self.producer, AttestationProducer),
                 "producer must be an AttestationProducer")
        _require(isinstance(self.confidence, AttestationConfidence),
                 "confidence must be an AttestationConfidence")
        _opaque(self.artifact_id, "artifact_id")
        _opaque(self.program_id, "program_id")
        _require(bool(self.evidence_ids),
                 "an attestation requires its evidence references")
        evidence_ids = _tuple_of_opaque(self.evidence_ids, "evidence_ids",
                                        allow_empty=False)
        _text(self.vocabulary_type, "vocabulary_type", max_len=64,
              pattern=_TOKEN_RE)
        _text(self.derivation_rule_version, "derivation_rule_version",
              max_len=64, pattern=_VERSION_RE)
        authority = _text(self.producer_authority, "producer_authority",
                          max_len=256)
        _require(not _FORBIDDEN_AUTHORITY_RE.search(authority),
                 "a model/AI statement can never be a producer authority")
        _require(not authority.lower().startswith(("untrusted", "ai_", "llm")),
                 "an untrusted producer authority is refused")
        contract = _vocabulary_contract(self.vocabulary_type)
        _require(self.derivation_rule_version ==
                 contract.derivation_rule_version,
                 "attestation derivation rule does not match the vocabulary "
                 "contract")
        if self.vocabulary_type in HUMAN_DECLARED_TYPES:
            _require(self.producer is
                     AttestationProducer.OPERATOR_DECLARATION,
                     "this vocabulary type is human-declared and cannot be "
                     "emitted by a deterministic producer")
        object.__setattr__(self, "evidence_ids", evidence_ids)
        material = self.material()
        computed = _fingerprint(ATTESTATION_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "attestation fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "artifact_id": self.artifact_id,
            "evidence_ids": list(self.evidence_ids),
            "vocabulary_type": self.vocabulary_type,
            "derivation_rule_version": self.derivation_rule_version,
            "producer": self.producer.value,
            "producer_authority": self.producer_authority,
            "confidence": self.confidence.value,
            "program_id": self.program_id,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SemanticAttestation":
        return cls(
            artifact_id=data.get("artifact_id", ""),
            evidence_ids=tuple(data.get("evidence_ids", ())),
            vocabulary_type=data.get("vocabulary_type", ""),
            derivation_rule_version=data.get("derivation_rule_version", ""),
            producer=AttestationProducer(data.get("producer", "")),
            producer_authority=data.get("producer_authority", ""),
            confidence=AttestationConfidence(data.get("confidence", "")),
            program_id=data.get("program_id", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""),
        )


def _confidence_for_source(source: str,
                           vocabulary_type: str) -> AttestationConfidence:
    if vocabulary_type in HUMAN_DECLARED_TYPES:
        # A declaration is not an observation of behaviour, whatever record
        # admitted it.  It can never be reported as ``observed``.
        return AttestationConfidence.DERIVED
    if source == "recorded_evidence":
        return AttestationConfidence.OBSERVED
    if source == "trusted_test_fixture":
        return AttestationConfidence.INFERRED
    raise SemanticContractError("semantic source is not admitted")


def attestation_from_trusted_artifact(
        artifact: Any, *,
        confidence: Optional[AttestationConfidence] = None
) -> SemanticAttestation:
    """Project an existing ``TrustedSemanticArtifact`` into an attestation.

    Accepts the object or its mapping form.  The source is checked against the
    two admitted values, the semantic type against the controlled vocabulary,
    and the confidence is *derived* from the source.  A caller may restate the
    derived confidence but may never upgrade it.
    """
    artifact_id = _opaque(_get(artifact, "artifact_id"), "artifact_id")
    program_id = _opaque(_get(artifact, "program_id"), "program_id")
    status = _enum_value(_get(artifact, "status"))
    if status != "recorded":
        raise SemanticContractError("an invalid semantic artifact is refused")
    semantic_type = _enum_value(_get(artifact, "semantic_type"))
    evidence_ids = tuple(_get(artifact, "source_evidence_ids") or ())
    source = _enum_value(_get(artifact, "source"))
    vocabulary_type = str(semantic_type)
    derived_confidence = _confidence_for_source(source, vocabulary_type)
    if confidence is not None:
        _require(isinstance(confidence, AttestationConfidence),
                 "confidence must be an AttestationConfidence")
        _require(_CONFIDENCE_ORDER[confidence] <=
                 _CONFIDENCE_ORDER[derived_confidence],
                 "confidence may never be upgraded above its source")
    contract = _vocabulary_contract(vocabulary_type)
    if vocabulary_type in HUMAN_DECLARED_TYPES:
        producer = AttestationProducer.OPERATOR_DECLARATION
        authority = "operator_declaration"
    else:
        producer = AttestationProducer.TRUSTED_PRODUCER
        authority = "trusted_semantic_source:" + source
    return SemanticAttestation(
        artifact_id=artifact_id,
        evidence_ids=evidence_ids,
        vocabulary_type=vocabulary_type,
        derivation_rule_version=contract.derivation_rule_version,
        producer=producer,
        producer_authority=authority,
        confidence=confidence or derived_confidence,
        program_id=program_id)


# ---------------------------------------------------------------------------
# Controlled attestation claims -- the five semantic distinctions
# ---------------------------------------------------------------------------

class ClaimDimension(str, Enum):
    """The five distinctions a semantic attestation must be able to state."""

    POPULATED_EMPTY = "populated_empty"
    VISIBILITY = "visibility"
    OWNERSHIP_SPECIFICITY = "ownership_specificity"
    ACCESS_DECISION = "access_decision"
    STATE_TRANSITION = "state_transition"


class ClaimAssertion(str, Enum):
    POPULATED = "populated"
    EMPTY = "empty"
    PUBLIC = "public"
    PRIVATE = "private"
    OWNER_SPECIFIC = "owner_specific"
    GENERIC = "generic"
    ALLOWED = "allowed"
    DENIED = "denied"
    TRANSITION_OBSERVED = "transition_observed"


#: Exactly which assertion belongs to which distinction.  Anything outside
#: this table is refused; a claim cannot invent a new pairing.
_CLAIM_ASSERTIONS = {
    ClaimDimension.POPULATED_EMPTY: frozenset({
        ClaimAssertion.POPULATED, ClaimAssertion.EMPTY}),
    ClaimDimension.VISIBILITY: frozenset({
        ClaimAssertion.PUBLIC, ClaimAssertion.PRIVATE}),
    ClaimDimension.OWNERSHIP_SPECIFICITY: frozenset({
        ClaimAssertion.OWNER_SPECIFIC, ClaimAssertion.GENERIC}),
    ClaimDimension.ACCESS_DECISION: frozenset({
        ClaimAssertion.ALLOWED, ClaimAssertion.DENIED}),
    ClaimDimension.STATE_TRANSITION: frozenset({
        ClaimAssertion.TRANSITION_OBSERVED}),
}

#: A 2xx response is not proof that access was allowed, and the absence of a
#: public declaration is not proof that content is private.  These two
#: assertions therefore require an operator declaration; a structural
#: classifier may not emit them.
_OPERATOR_ONLY_ASSERTIONS = frozenset({
    ClaimAssertion.ALLOWED, ClaimAssertion.PRIVATE})


@dataclass(frozen=True)
class SemanticClaim:
    """One controlled assertion about one distinction (``bbh-semantic-claim-v1``).

    This is the explicit vocabulary behind ``classify_public_response``: the
    distinction is an enum, the assertion is an enum, and the pair is fixed.
    A claim names its evidence and the producer that may assert it; a structural
    claim is ``derived``, never silently ``observed``.
    """

    claim_id: str
    evidence_id: str
    program_id: str
    dimension: ClaimDimension
    assertion: ClaimAssertion
    producer: AttestationProducer
    producer_authority: str
    confidence: AttestationConfidence
    from_position: str = ""
    to_position: str = ""
    schema_version: str = SEMANTIC_CLAIM_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == SEMANTIC_CLAIM_SCHEMA_VERSION,
                 "claim schema version mismatch")
        _require(isinstance(self.dimension, ClaimDimension),
                 "claim dimension is invalid")
        _require(isinstance(self.assertion, ClaimAssertion),
                 "claim assertion is invalid")
        _require(isinstance(self.producer, AttestationProducer),
                 "claim producer is invalid")
        _require(isinstance(self.confidence, AttestationConfidence),
                 "claim confidence is invalid")
        _opaque(self.claim_id, "claim_id")
        _opaque(self.evidence_id, "claim.evidence_id")
        _opaque(self.program_id, "claim.program_id")
        authority = _text(self.producer_authority, "claim.producer_authority",
                          max_len=256)
        _require(not _FORBIDDEN_AUTHORITY_RE.search(authority),
                 "a model/AI statement can never be a claim authority")
        _require(self.assertion in _CLAIM_ASSERTIONS[self.dimension],
                 "the assertion does not belong to the stated distinction")
        if self.assertion in _OPERATOR_ONLY_ASSERTIONS:
            _require(self.producer is
                     AttestationProducer.OPERATOR_DECLARATION,
                     "this assertion requires an operator declaration")
        if self.producer is AttestationProducer.OPERATOR_DECLARATION:
            _require(self.confidence is not AttestationConfidence.OBSERVED,
                     "an operator declaration is derived, never observed")
        _opaque(self.from_position, "claim.from_position", allow_empty=True)
        _opaque(self.to_position, "claim.to_position", allow_empty=True)
        if self.dimension is ClaimDimension.STATE_TRANSITION:
            _require(bool(self.from_position) and bool(self.to_position),
                     "an observed transition requires its from and to "
                     "positions")
            _require(self.from_position != self.to_position,
                     "a transition requires two distinct positions")
        else:
            _require(not self.from_position and not self.to_position,
                     "only a state-transition claim carries positions")
        material = self.material()
        computed = _fingerprint(SEMANTIC_CLAIM_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "claim fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "claim_id": self.claim_id,
            "evidence_id": self.evidence_id,
            "program_id": self.program_id,
            "dimension": self.dimension.value,
            "assertion": self.assertion.value,
            "producer": self.producer.value,
            "producer_authority": self.producer_authority,
            "confidence": self.confidence.value,
            "from_position": self.from_position,
            "to_position": self.to_position,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SemanticClaim":
        return cls(
            claim_id=data.get("claim_id", ""),
            evidence_id=data.get("evidence_id", ""),
            program_id=data.get("program_id", ""),
            dimension=ClaimDimension(data.get("dimension", "")),
            assertion=ClaimAssertion(data.get("assertion", "")),
            producer=AttestationProducer(data.get("producer", "")),
            producer_authority=data.get("producer_authority", ""),
            confidence=AttestationConfidence(data.get("confidence", "")),
            from_position=data.get("from_position", ""),
            to_position=data.get("to_position", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


def _build_claim(*, evidence_id: str, program_id: str,
                 dimension: ClaimDimension, assertion: ClaimAssertion,
                 producer: AttestationProducer,
                 producer_authority: str,
                 confidence: AttestationConfidence,
                 from_position: str = "", to_position: str = "") -> SemanticClaim:
    material = {
        "schema_version": SEMANTIC_CLAIM_SCHEMA_VERSION,
        "evidence_id": evidence_id,
        "program_id": program_id,
        "dimension": dimension.value,
        "assertion": assertion.value,
        "producer": producer.value,
        "producer_authority": producer_authority,
        "confidence": confidence.value,
        "from_position": from_position,
        "to_position": to_position,
    }
    return SemanticClaim(
        claim_id=_short_id("clm-", SEMANTIC_CLAIM_SCHEMA_VERSION, material),
        evidence_id=evidence_id, program_id=program_id,
        dimension=dimension, assertion=assertion, producer=producer,
        producer_authority=producer_authority, confidence=confidence,
        from_position=from_position, to_position=to_position)


def claims_from_public_classification(
        classification: PublicSemanticClassification, *,
        evidence_id: str, program_id: str,
        producer_authority: str = "structural_response_classifier"
) -> Tuple[SemanticClaim, ...]:
    """The claims the public classifier is allowed to make, and no others.

    * ``populated_owner_specific`` -> ``owner_specific`` + ``populated``;
    * ``populated_generic``        -> ``generic``;
    * ``public_content``           -> ``public``;
    * ``access_denied``            -> ``denied``;
    * ``empty``                    -> ``empty``;
    * ``generic_negative`` / ``inconclusive`` -> **no claim**.

    It never claims ``allowed`` or ``private``: a 2xx is not proof of
    authorization, and the absence of a public declaration is not proof of
    privacy.  Those require an operator declaration.
    """
    _require(isinstance(classification, PublicSemanticClassification),
             "a public classification is required")
    _opaque(evidence_id, "claim.evidence_id")
    _opaque(program_id, "claim.program_id")
    authority = _text(producer_authority, "producer_authority",
                      max_len=256)
    _require(not _FORBIDDEN_AUTHORITY_RE.search(authority),
             "a model/AI statement can never be a claim authority")
    kind = classification.classification
    pairs = ()
    if kind is PublicContentClass.POPULATED_OWNER_SPECIFIC:
        pairs = ((ClaimDimension.OWNERSHIP_SPECIFICITY,
                  ClaimAssertion.OWNER_SPECIFIC),
                 (ClaimDimension.POPULATED_EMPTY,
                  ClaimAssertion.POPULATED))
    elif kind is PublicContentClass.POPULATED_GENERIC:
        pairs = ((ClaimDimension.OWNERSHIP_SPECIFICITY,
                  ClaimAssertion.GENERIC),)
    elif kind is PublicContentClass.PUBLIC_CONTENT:
        pairs = ((ClaimDimension.VISIBILITY, ClaimAssertion.PUBLIC),)
    elif kind is PublicContentClass.ACCESS_DENIED:
        pairs = ((ClaimDimension.ACCESS_DECISION, ClaimAssertion.DENIED),)
    elif kind is PublicContentClass.EMPTY:
        pairs = ((ClaimDimension.POPULATED_EMPTY, ClaimAssertion.EMPTY),)
    return tuple(
        _build_claim(evidence_id=evidence_id, program_id=program_id,
                     dimension=dimension, assertion=assertion,
                     producer=AttestationProducer.TRUSTED_PRODUCER,
                     producer_authority=authority,
                     confidence=AttestationConfidence.DERIVED)
        for dimension, assertion in pairs)


def state_transition_claim(
        *, evidence_id: str, program_id: str,
        from_position: str, to_position: str,
        producer_authority: str = "recorded_workflow_transition"
) -> SemanticClaim:
    """One observed workflow transition, derived from recorded evidence."""
    return _build_claim(
        evidence_id=evidence_id, program_id=program_id,
        dimension=ClaimDimension.STATE_TRANSITION,
        assertion=ClaimAssertion.TRANSITION_OBSERVED,
        producer=AttestationProducer.TRUSTED_PRODUCER,
        producer_authority=producer_authority,
        confidence=AttestationConfidence.DERIVED,
        from_position=from_position, to_position=to_position)


# ---------------------------------------------------------------------------
# C5 -- hypothesis / comparison / candidate references
# ---------------------------------------------------------------------------

class HypothesisStatus(str, Enum):
    HYPOTHESIS = "hypothesis"
    SUPPORTED = "supported"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


class ComparisonOutcome(str, Enum):
    SAME = "same"
    DIFFERENT = "different"
    INCONCLUSIVE = "inconclusive"


class CandidateStatus(str, Enum):
    CANDIDATE = "candidate"
    REFUTED = "refuted"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class HypothesisReference:
    hypothesis_id: str
    claim: str
    capability_id: str
    supporting_evidence: Tuple[str, ...]
    attestation_ids: Tuple[str, ...]
    status: HypothesisStatus
    schema_version: str = HYPOTHESIS_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == HYPOTHESIS_SCHEMA_VERSION,
                 "hypothesis schema version mismatch")
        _require(isinstance(self.status, HypothesisStatus),
                 "hypothesis status is invalid")
        _opaque(self.hypothesis_id, "hypothesis_id")
        _opaque(self.capability_id, "capability_id")
        claim = _text(self.claim, "claim", max_len=512)
        _require(not claim.lower().startswith(("confirmed", "verified:")),
                 "a claim is not a finding and cannot be self-promoted")
        evidence = _tuple_of_opaque(self.supporting_evidence,
                                    "supporting_evidence")
        attestations = _tuple_of_opaque(self.attestation_ids,
                                        "attestation_ids")
        if self.status in (HypothesisStatus.SUPPORTED,
                           HypothesisStatus.REFUTED):
            _require(bool(evidence),
                     "a supported or refuted hypothesis requires evidence")
            _require(bool(attestations),
                     "a supported or refuted hypothesis requires "
                     "attestations")
        object.__setattr__(self, "claim", claim)
        object.__setattr__(self, "supporting_evidence", evidence)
        object.__setattr__(self, "attestation_ids", attestations)
        material = self.material()
        computed = _fingerprint(HYPOTHESIS_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "hypothesis fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "hypothesis_id": self.hypothesis_id,
            "claim": self.claim,
            "capability_id": self.capability_id,
            "supporting_evidence": list(self.supporting_evidence),
            "attestation_ids": list(self.attestation_ids),
            "status": self.status.value,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "HypothesisReference":
        return cls(
            hypothesis_id=data.get("hypothesis_id", ""),
            claim=data.get("claim", ""),
            capability_id=data.get("capability_id", ""),
            supporting_evidence=tuple(
                data.get("supporting_evidence", ())),
            attestation_ids=tuple(data.get("attestation_ids", ())),
            status=HypothesisStatus(data.get("status", "")),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


@dataclass(frozen=True)
class ComparisonReference:
    comparison_id: str
    left_evidence_id: str
    right_evidence_id: str
    comparator: str
    fields: Tuple[str, ...]
    outcome: ComparisonOutcome
    confounds: Tuple[str, ...] = ()
    schema_version: str = COMPARISON_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == COMPARISON_SCHEMA_VERSION,
                 "comparison schema version mismatch")
        _require(isinstance(self.outcome, ComparisonOutcome),
                 "comparison outcome is invalid")
        _opaque(self.comparison_id, "comparison_id")
        _opaque(self.left_evidence_id, "left_evidence_id")
        _opaque(self.right_evidence_id, "right_evidence_id")
        _text(self.comparator, "comparator", max_len=64, pattern=_TOKEN_RE)
        _require(self.left_evidence_id != self.right_evidence_id,
                 "a comparison requires two distinct observations")
        changed = []
        for name in self.fields:
            token = _text(name, "changed_field", max_len=64,
                          pattern=_OPAQUE_RE)
            if token not in changed:
                changed.append(token)
        confounds = _tuple_of_opaque(self.confounds, "confounds")
        if self.outcome is ComparisonOutcome.DIFFERENT:
            _require(bool(changed),
                     "a 'different' outcome must name the changed fields")
        object.__setattr__(self, "fields", tuple(sorted(changed)))
        object.__setattr__(self, "confounds", tuple(sorted(confounds)))
        material = self.material()
        computed = _fingerprint(COMPARISON_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "comparison fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "comparison_id": self.comparison_id,
            "left_evidence_id": self.left_evidence_id,
            "right_evidence_id": self.right_evidence_id,
            "comparator": self.comparator,
            "fields": list(self.fields),
            "outcome": self.outcome.value,
            "confounds": list(self.confounds),
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ComparisonReference":
        return cls(
            comparison_id=data.get("comparison_id", ""),
            left_evidence_id=data.get("left_evidence_id", ""),
            right_evidence_id=data.get("right_evidence_id", ""),
            comparator=data.get("comparator", ""),
            fields=tuple(data.get("fields", ())),
            outcome=ComparisonOutcome(data.get("outcome", "")),
            confounds=tuple(data.get("confounds", ())),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


@dataclass(frozen=True)
class CandidateReference:
    """A candidate is never promoted to confirmed by constructing a reference."""

    candidate_id: str
    hypothesis_id: str
    comparison_ids: Tuple[str, ...]
    evidence_ids: Tuple[str, ...]
    status: CandidateStatus
    independently_validated: bool = False
    verification_reference: str = ""
    schema_version: str = CANDIDATE_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == CANDIDATE_SCHEMA_VERSION,
                 "candidate schema version mismatch")
        _require(isinstance(self.status, CandidateStatus),
                 "candidate status is invalid")
        _opaque(self.candidate_id, "candidate_id")
        _opaque(self.hypothesis_id, "hypothesis_id")
        comparisons = _tuple_of_opaque(self.comparison_ids, "comparison_ids")
        evidence = _tuple_of_opaque(self.evidence_ids, "evidence_ids")
        verification = _opaque(self.verification_reference,
                               "verification_reference", allow_empty=True)
        _require(bool(evidence), "a candidate requires its evidence")
        if self.independently_validated:
            _require(bool(verification),
                     "independent validation requires its verification "
                     "reference from a distinct authority")
        object.__setattr__(self, "comparison_ids", comparisons)
        object.__setattr__(self, "evidence_ids", evidence)
        object.__setattr__(self, "verification_reference", verification)
        material = self.material()
        computed = _fingerprint(CANDIDATE_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "candidate fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "candidate_id": self.candidate_id,
            "hypothesis_id": self.hypothesis_id,
            "comparison_ids": list(self.comparison_ids),
            "evidence_ids": list(self.evidence_ids),
            "status": self.status.value,
            "independently_validated": bool(self.independently_validated),
            "verification_reference": self.verification_reference,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CandidateReference":
        return cls(
            candidate_id=data.get("candidate_id", ""),
            hypothesis_id=data.get("hypothesis_id", ""),
            comparison_ids=tuple(data.get("comparison_ids", ())),
            evidence_ids=tuple(data.get("evidence_ids", ())),
            status=CandidateStatus(data.get("status", "")),
            independently_validated=bool(
                data.get("independently_validated", False)),
            verification_reference=data.get("verification_reference", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))


# ---------------------------------------------------------------------------
# Public semantic layer -- description vs security meaning
# ---------------------------------------------------------------------------

class PublicContentClass(str, Enum):
    POPULATED_OWNER_SPECIFIC = "populated_owner_specific"
    POPULATED_GENERIC = "populated_generic"
    PUBLIC_CONTENT = "public_content"
    ACCESS_DENIED = "access_denied"
    EMPTY = "empty"
    GENERIC_NEGATIVE = "generic_negative"
    INCONCLUSIVE = "inconclusive"


_SECURITY_MEANINGFUL = frozenset({
    PublicContentClass.POPULATED_OWNER_SPECIFIC,
})

_GENERIC_NEGATIVE_MARKERS = frozenset({
    "error_envelope", "not_found", "invalid", "no results", "no_results",
    "unknown_error", "generic_error",
})


@dataclass(frozen=True)
class PublicSemanticClassification:
    """What the *public* facts license a reviewer to say.  Nothing more.

    ``authorization_refuted`` is always ``False``.  An empty, generic or denied
    response is an inconclusive observation, not proof that an authorization
    control holds -- and certainly not proof that it is broken.
    """

    classification: PublicContentClass
    meaningful: bool
    reason: str
    status_code: int = 0
    body_length: int = 0
    structural_markers: Tuple[str, ...] = ()
    schema_version: str = "bbh-public-semantic-classification-v1"
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(isinstance(self.classification, PublicContentClass),
                 "classification is invalid")
        _require(type(self.meaningful) is bool,
                 "meaningful must be a bool")
        _require(self.classification in _SECURITY_MEANINGFUL
                 if self.meaningful else True,
                 "only a populated owner-specific observation is "
                 "security-meaningful here")
        _text(self.reason, "reason", max_len=256)
        _epoch(self.status_code, "status_code", allow_zero=True)
        _epoch(self.body_length, "body_length", allow_zero=True)
        markers = tuple(sorted({str(marker).lower() for marker in
                                self.structural_markers}))
        object.__setattr__(self, "structural_markers", markers)
        # A hand-built classification may not contradict its own facts.
        kind = self.classification
        if kind is PublicContentClass.ACCESS_DENIED:
            _require(self.status_code in (401, 403) or
                     "access_denied" in markers,
                     "an access-denied classification requires a denial fact")
        if kind is PublicContentClass.EMPTY:
            _require(self.status_code == 204 or self.body_length == 0,
                     "an empty classification requires an empty response")
        if kind in (PublicContentClass.POPULATED_OWNER_SPECIFIC,
                    PublicContentClass.POPULATED_GENERIC,
                    PublicContentClass.PUBLIC_CONTENT):
            _require(200 <= self.status_code < 300 and self.body_length > 0,
                     "a populated classification requires a 2xx with content")
        if kind is PublicContentClass.GENERIC_NEGATIVE:
            _require(self.status_code >= 400 or
                     (0 < self.body_length <= 512 and
                      bool(set(markers) & _GENERIC_NEGATIVE_MARKERS)),
                     "a generic-negative classification requires a negative "
                     "fact")
        material = self.material()
        computed = _fingerprint(self.schema_version, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "classification fingerprint mismatch (tampered record)")

    @property
    def authorization_refuted(self) -> bool:
        return False

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "classification": self.classification.value,
            "meaningful": bool(self.meaningful),
            "reason": self.reason,
            "status_code": self.status_code,
            "body_length": self.body_length,
            "structural_markers": list(self.structural_markers),
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PublicSemanticClassification":
        return cls(
            classification=PublicContentClass(data.get("classification", "")),
            meaningful=bool(data.get("meaningful", False)),
            reason=data.get("reason", ""),
            status_code=int(data.get("status_code", 0)),
            body_length=int(data.get("body_length", 0)),
            structural_markers=tuple(data.get("structural_markers", ())),
            schema_version=data.get("schema_version",
                                    "bbh-public-semantic-classification-v1"),
            fingerprint=data.get("fingerprint", ""),
        )


def classify_public_response(*, status_code: int, body_length: int,
                             structural_markers: Sequence[str] = (),
                             resource: Optional[ResourceReference] = None,
                             principal_ref: str = "",
                             access_decision: str = "unknown"
                             ) -> PublicSemanticClassification:
    """Classify a sanitized response into the seven public states.

    The inputs are exactly what the retained public projection carries: a
    status, a length, marker names, an optional resource claim and an explicit
    access decision.  No body, header value, URL value or secret is read.

    Deliberately, an empty body or a generic negative page is *not* a
    security-meaningful observation, and no classification ever refutes an
    authorization control.
    """
    markers = {str(marker).lower() for marker in structural_markers}
    status = int(status_code or 0)
    length = int(body_length or 0)
    decision = str(access_decision or "unknown").lower()
    _require(decision in ("allowed", "denied", "unknown"),
             "access_decision must be allowed, denied or unknown")

    if decision == "denied" or status in (401, 403) or \
            "access_denied" in markers:
        return PublicSemanticClassification(
            classification=PublicContentClass.ACCESS_DENIED, meaningful=False,
            reason="the response is an access-denied state; that is neither "
                   "a vulnerability nor a refutation",
            status_code=status, body_length=length,
            structural_markers=tuple(sorted(markers)))
    if status == 204 or length == 0:
        return PublicSemanticClassification(
            classification=PublicContentClass.EMPTY, meaningful=False,
            reason="an empty response cannot establish any application "
                   "behaviour",
            status_code=status, body_length=length,
            structural_markers=tuple(sorted(markers)))
    if status >= 400:
        return PublicSemanticClassification(
            classification=PublicContentClass.GENERIC_NEGATIVE,
            meaningful=False,
            reason="a generic negative response carries no owner-specific "
                   "content",
            status_code=status, body_length=length,
            structural_markers=tuple(sorted(markers)))
    if resource is not None:
        if resource.ownership is ResourceOwnership.OWNER_SPECIFIC and \
                resource.populated_state is ResourceState.POPULATED:
            return PublicSemanticClassification(
                classification=PublicContentClass.POPULATED_OWNER_SPECIFIC,
                meaningful=True,
                reason="a populated resource owned by this principal was "
                       "observed",
                status_code=status, body_length=length,
                structural_markers=tuple(sorted(markers)))
        if resource.ownership is ResourceOwnership.PUBLIC and \
                resource.populated_state is ResourceState.POPULATED:
            return PublicSemanticClassification(
                classification=PublicContentClass.PUBLIC_CONTENT,
                meaningful=False,
                reason="public content is expected to be readable; it does "
                       "not establish an access-control observation",
                status_code=status, body_length=length,
                structural_markers=tuple(sorted(markers)))
        if resource.ownership is ResourceOwnership.GENERIC:
            return PublicSemanticClassification(
                classification=PublicContentClass.POPULATED_GENERIC,
                meaningful=False,
                reason="generic content is not tied to an owning principal",
                status_code=status, body_length=length,
                structural_markers=tuple(sorted(markers)))
    if 0 < length <= 512 and markers & _GENERIC_NEGATIVE_MARKERS:
        return PublicSemanticClassification(
            classification=PublicContentClass.GENERIC_NEGATIVE,
            meaningful=False,
            reason="a bounded negative marker set is generic, not "
                   "owner-specific content",
            status_code=status, body_length=length,
            structural_markers=tuple(sorted(markers)))
    return PublicSemanticClassification(
        classification=PublicContentClass.INCONCLUSIVE, meaningful=False,
        reason="the sanitized facts do not distinguish populated "
               "owner-specific content from generic content",
        status_code=status, body_length=length,
        structural_markers=tuple(sorted(markers)))


class ComparisonClass(str, Enum):
    MEANINGFUL_DIFFERENCE = "meaningful_difference"
    SUPERFICIAL_DELTA = "superficial_delta"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class ComparisonClassification:
    classification: ComparisonClass
    reason: str
    changed_semantic_dimensions: Tuple[str, ...] = ()
    schema_version: str = "bbh-comparison-classification-v1"
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(isinstance(self.classification, ComparisonClass),
                 "comparison classification is invalid")
        _text(self.reason, "reason", max_len=256)
        dims = _tuple_of_opaque(self.changed_semantic_dimensions,
                                "changed_semantic_dimensions")
        object.__setattr__(self, "changed_semantic_dimensions", dims)
        material = self.material()
        computed = _fingerprint(self.schema_version, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "comparison classification fingerprint mismatch")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "classification": self.classification.value,
            "reason": self.reason,
            "changed_semantic_dimensions":
                list(self.changed_semantic_dimensions),
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data


def classify_comparison(*,
                        left: PublicSemanticClassification,
                        right: PublicSemanticClassification,
                        normalized_content_equal: Optional[bool],
                        changed_semantic_dimensions: Sequence[str] = (),
                        changed_fields: Sequence[str] = ()
                        ) -> ComparisonClassification:
    """Tell a semantic difference from a byte-level delta.

    A changed raw digest with identical normalized content is *superficial*.
    A difference is *meaningful* only when a named semantic dimension changed
    (for example ``public_content`` to ``populated_owner_specific``, or
    ``access_denied`` to ``populated_owner_specific``).  Everything else is
    inconclusive -- raw difference alone never earns a meaningful verdict.
    """
    _require(isinstance(left, PublicSemanticClassification),
             "left classification is required")
    _require(isinstance(right, PublicSemanticClassification),
             "right classification is required")
    dims = tuple(sorted({str(name) for name in
                         changed_semantic_dimensions if str(name)}))
    fields = tuple(sorted({str(name) for name in changed_fields if str(name)}))
    for name in dims + fields:
        _require(bool(_OPAQUE_RE.match(name)),
                 "a changed dimension/field must be a canonical token")

    inconclusive_states = {
        PublicContentClass.EMPTY,
        PublicContentClass.GENERIC_NEGATIVE,
        PublicContentClass.INCONCLUSIVE,
        PublicContentClass.ACCESS_DENIED,
    }
    if left.classification in inconclusive_states and \
            right.classification in inconclusive_states:
        return ComparisonClassification(
            classification=ComparisonClass.INCONCLUSIVE,
            reason="both observations are empty, generic, denied or "
                   "inconclusive; no semantic difference can be established",
            changed_semantic_dimensions=dims)
    if dims:
        return ComparisonClassification(
            classification=ComparisonClass.MEANINGFUL_DIFFERENCE,
            reason="a named semantic dimension changed between the "
                   "observations",
            changed_semantic_dimensions=dims)
    if normalized_content_equal is True:
        return ComparisonClassification(
            classification=ComparisonClass.SUPERFICIAL_DELTA,
            reason="normalized content is identical; any raw difference is "
                   "superficial",
            changed_semantic_dimensions=dims)
    if normalized_content_equal is False:
        return ComparisonClassification(
            classification=ComparisonClass.INCONCLUSIVE,
            reason="content differs but no semantic dimension did; a raw "
                   "delta is not a meaningful difference",
            changed_semantic_dimensions=dims)
    return ComparisonClassification(
        classification=ComparisonClass.INCONCLUSIVE,
        reason="normalized content equality was not established",
        changed_semantic_dimensions=dims)


# ---------------------------------------------------------------------------
# Semantic evidence record -- provenance + attestations + classification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SemanticEvidenceRecord:
    """One public record binding provenance, attestations and a classification."""

    provenance: EvidenceProvenanceReference
    attestations: Tuple[SemanticAttestation, ...] = ()
    claims: Tuple[SemanticClaim, ...] = ()
    resource: Optional[ResourceReference] = None
    route: Optional[ApplicationRouteReference] = None
    workflow: Optional[WorkflowPositionReference] = None
    classification: Optional[PublicSemanticClassification] = None
    schema_version: str = CONTRACT_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == CONTRACT_SCHEMA_VERSION,
                 "evidence record schema version mismatch")
        _require(isinstance(self.provenance, EvidenceProvenanceReference),
                 "provenance is required")
        attestations = tuple(self.attestations)
        for attestation in attestations:
            _require(isinstance(attestation, SemanticAttestation),
                     "attestations must be SemanticAttestation records")
            _require(attestation.program_id == self.provenance.program_id,
                     "attestation belongs to a different program")
            _require(self.provenance.evidence_id in attestation.evidence_ids,
                     "an attestation must name the record's evidence")
        claims = tuple(self.claims)
        for claim in claims:
            _require(isinstance(claim, SemanticClaim),
                     "claims must be SemanticClaim records")
            _require(claim.program_id == self.provenance.program_id,
                     "claim belongs to a different program")
            _require(claim.evidence_id == self.provenance.evidence_id,
                     "a claim must name the record's evidence")
        if self.resource is not None:
            _require(isinstance(self.resource, ResourceReference),
                     "resource must be a ResourceReference")
            _require(self.resource.program_id == self.provenance.program_id,
                     "resource belongs to a different program")
        for name, expected in (
                ("route", ApplicationRouteReference),
                ("workflow", WorkflowPositionReference),
                ("classification", PublicSemanticClassification)):
            value = getattr(self, name)
            if value is not None:
                _require(isinstance(value, expected),
                         name + " must be a %s" % expected.__name__)
        if self.route is not None:
            _require(self.route.program_id == self.provenance.program_id,
                     "route belongs to a different program")
        if self.workflow is not None:
            _require(self.workflow.program_id == self.provenance.program_id,
                     "workflow belongs to a different program")
        object.__setattr__(self, "attestations", attestations)
        object.__setattr__(self, "claims", claims)
        material = self.material()
        computed = _fingerprint(CONTRACT_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "evidence record fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "provenance": self.provenance.to_dict(),
            "attestations": [item.to_dict() for item in self.attestations],
            "claims": [item.to_dict() for item in self.claims],
            "resource": self.resource.to_dict() if self.resource else None,
            "route": self.route.to_dict() if self.route else None,
            "workflow": self.workflow.to_dict() if self.workflow else None,
            "classification": (self.classification.to_dict()
                               if self.classification else None),
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["fingerprint"] = self.fingerprint
        return data

    def to_public_dict(self) -> Dict[str, Any]:
        """The only projection a report, log or model context may carry."""
        return {
            "schema_version": self.schema_version,
            "provenance": self.provenance.to_public_dict(),
            "attestations": [item.to_public_dict()
                             for item in self.attestations],
            "claims": [item.to_public_dict() for item in self.claims],
            "resource": (self.resource.to_public_dict()
                         if self.resource else None),
            "route": self.route.to_public_dict() if self.route else None,
            "workflow": (self.workflow.to_public_dict()
                         if self.workflow else None),
            "classification": (self.classification.to_dict()
                               if self.classification else None),
            "fingerprint": self.fingerprint,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SemanticEvidenceRecord":
        provenance = data.get("provenance")
        _require(isinstance(provenance, Mapping),
                 "evidence record requires its provenance")
        classification = data.get("classification")
        return cls(
            provenance=EvidenceProvenanceReference.from_dict(provenance),
            attestations=tuple(SemanticAttestation.from_dict(item)
                               for item in data.get("attestations", ())),
            claims=tuple(SemanticClaim.from_dict(item)
                         for item in data.get("claims", ())),
            resource=(ResourceReference.from_dict(data["resource"])
                      if data.get("resource") else None),
            route=(ApplicationRouteReference.from_dict(data["route"])
                   if data.get("route") else None),
            workflow=(WorkflowPositionReference.from_dict(data["workflow"])
                      if data.get("workflow") else None),
            classification=(PublicSemanticClassification.from_dict(
                classification) if classification else None),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""),
        )


# ---------------------------------------------------------------------------
# Backward-compatible adapters (historical records readable or quarantined)
# ---------------------------------------------------------------------------

class AdapterStatus(str, Enum):
    CONVERTED = "converted"
    QUARANTINED = "quarantined"


@dataclass(frozen=True)
class AdapterOutcome:
    status: AdapterStatus
    schema_seen: str = ""
    provenance: Optional[EvidenceProvenanceReference] = None
    quarantine_reason: str = ""
    legacy_view: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require(isinstance(self.status, AdapterStatus),
                 "adapter status is invalid")
        if self.status is AdapterStatus.CONVERTED:
            _require(isinstance(self.provenance,
                                EvidenceProvenanceReference),
                     "a converted outcome requires its provenance")
            _require(not self.quarantine_reason,
                     "a converted outcome is not quarantined")
        else:
            _require(bool(self.quarantine_reason),
                     "a quarantined outcome states its reason")
            _require(self.provenance is None,
                     "a quarantined outcome carries no provenance")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "schema_seen": self.schema_seen,
            "provenance": (self.provenance.to_dict()
                           if self.provenance else None),
            "quarantine_reason": self.quarantine_reason,
            "legacy_view": dict(self.legacy_view),
        }


_MODERN_OBSERVATION_SCHEMA = "bbh-response-observation-v1"
_EXTERNAL_SCHEMA = "bbh-external-controlled-evidence-v1"
_RETENTION_SCHEMA = "bbh-live-evidence-retention-v1"
_HUMAN_SCHEMA = "bbh-trusted-evidence-ingestion-v1"
_SURFACE_SCHEMA = "bbh-application-surface-v1"

_LEGACY_VIEW_KEYS = (
    "schema_version", "status_code", "content_length", "body_length",
    "body_digest", "normalized_body_digest", "observation_digest",
    "response_classification", "content_type", "server",
)


def _legacy_view(record: Mapping[str, Any]) -> Dict[str, Any]:
    view: Dict[str, Any] = {}
    for key in _LEGACY_VIEW_KEYS:
        value = record.get(key)
        if value is None:
            continue
        if isinstance(value, str):
            view[key] = redact_secrets(value)[:256]
        else:
            view[key] = value
    view["structural_markers"] = sorted({
        str(marker) for marker in record.get("structural_markers", ())})
    return view


def _redaction_for(principal_ref: str, *, suppressed: bool = False
                   ) -> RedactionClass:
    if principal_ref == UNAUTHENTICATED_PRINCIPAL_REF:
        return RedactionClass.UNAUTHENTICATED
    return RedactionClass.SUPPRESSED if suppressed else RedactionClass.FULL


def _provenance_class_for(acquisition: AcquisitionContext) -> ProvenanceClass:
    if acquisition.acquisition_mode is AcquisitionMode.CONTROLLED_OPERATION \
            and acquisition.authorization_reference:
        return ProvenanceClass.EXECUTION_AUTHORIZED
    return ProvenanceClass.ARCHITECTURE_ONLY


def provenance_from_response_observation(
        record: Any, *,
        principal_ref: str,
        acquisition: AcquisitionContext,
        operation_fingerprint: str = "",
        tenant_handle: str = "",
        suppressed: bool = False,
        expected_program_id: str = "") -> AdapterOutcome:
    """Adapt a durable ``bbh-response-observation-v1`` record to C3.

    A signed record converts as ``RECORDED``.  A pre-digest legacy record, a
    record without a schema token, or an unsupported schema is *quarantined*
    with a reason and a sanitized read-only view -- readable for diagnosis,
    never creditable as execution evidence.

    ``expected_program_id`` is the caller's program binding.  When supplied, a
    record from any other program is quarantined; the adapter never silently
    re-homes an observation.
    """
    if not isinstance(record, Mapping):
        serialize = getattr(record, "to_dict", None)
        if not callable(serialize):
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen="",
                quarantine_reason="unsupported_observation_shape")
        record = serialize()
    schema = str(record.get("schema_version", "") or "")
    if schema != _MODERN_OBSERVATION_SCHEMA:
        if not schema and record.get("observation_digest"):
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen="",
                quarantine_reason="legacy_unsigned_observation",
                legacy_view=_legacy_view(record))
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="unsupported_observation_schema",
            legacy_view=_legacy_view(record))
    payload_digest = str(record.get("response_payload_digest", "") or "")
    integrity = str(record.get("response_payload_integrity", "") or "")
    if integrity == "legacy_unsigned" or not re.fullmatch(
            r"[0-9a-f]{64}", payload_digest):
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="legacy_unsigned_observation",
            legacy_view=_legacy_view(record))
    observed = record.get("observed_epoch")
    if type(observed) is not int or observed <= 0:
        observed = acquisition.observed_epoch
    observation_id = str(record.get("observation_digest", "") or "")
    if not observation_id:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="observation_identity_missing",
            legacy_view=_legacy_view(record))
    record_program = _opaque(record.get("program_id"),
                             "observation.program_id")
    if expected_program_id:
        expected = _opaque(expected_program_id, "expected_program_id")
        if record_program != expected:
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen=schema,
                quarantine_reason="observation_program_mismatch",
                legacy_view=_legacy_view(record))
    try:
        provenance = EvidenceProvenanceReference(
            evidence_id="response-observation:" + observation_id,
            program_id=record_program,
            operation_fingerprint=operation_fingerprint,
            principal_ref=principal_ref,
            observed_epoch=observed,
            transport="http",
            provenance_class=_provenance_class_for(acquisition),
            retention_schema=schema,
            retention_status=RetentionStatus.RECORDED,
            redaction=_redaction_for(principal_ref, suppressed=suppressed),
            source_reference="response-observation:" + observation_id,
            acquisition=acquisition,
            tenant_handle=tenant_handle)
    except SemanticContractError as exc:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="provenance_invalid:" + str(exc)[:120],
            legacy_view=_legacy_view(record))
    return AdapterOutcome(status=AdapterStatus.CONVERTED, schema_seen=schema,
                          provenance=provenance)


def _external_record_fingerprint(record: Mapping[str, Any]) -> str:
    material = dict(record)
    material.pop("fingerprint", None)
    return hashlib.sha256(_canonical(material)).hexdigest()[:16]


def provenance_from_external_record(
        record: Mapping[str, Any], *,
        principal_ref: str,
        acquisition: AcquisitionContext,
        tenant_handle: str = "",
        expected_program_id: str = "",
        expected_scope_fingerprint: str = "") -> AdapterOutcome:
    """Adapt an admitted Phase 31 record; only then is ``VERIFIED_LIVE`` used.

    The optional expected program/scope bind the admission to the caller's
    pinned context.  A record admitted for another program or scope is
    quarantined; the adapter never transfers an admission across contexts.
    """
    if not isinstance(record, Mapping):
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen="",
            quarantine_reason="unsupported_external_record_shape")
    schema = str(record.get("schema_version", "") or "")
    if schema != _EXTERNAL_SCHEMA:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="unsupported_external_schema")
    if record.get("status") != "admitted":
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="external_record_not_admitted")
    if record.get("provenance_classification") != "execution_authorized":
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="external_record_not_execution_authorized")
    if record.get("fingerprint") != _external_record_fingerprint(record):
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="external_record_fingerprint_invalid")
    if str(record.get("method", "")).upper() != "GET":
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="external_record_method_not_adaptable")
    record_program = _opaque(record.get("program_id"),
                             "external.program_id")
    if expected_program_id:
        expected = _opaque(expected_program_id, "expected_program_id")
        if record_program != expected:
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen=schema,
                quarantine_reason="external_record_program_mismatch")
    if expected_scope_fingerprint:
        pinned = _opaque(expected_scope_fingerprint,
                         "expected_scope_fingerprint")
        record_scope = str(record.get("scope_fingerprint", "") or "")
        if not record_scope or not pinned.startswith(record_scope):
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen=schema,
                quarantine_reason="external_record_scope_mismatch")
    if not _OPFP_RE.match(acquisition.operation_fingerprint):
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="external_record_requires_its_operation")
    try:
        provenance = EvidenceProvenanceReference(
            evidence_id=_opaque(record.get("record_id"),
                                "external.record_id"),
            program_id=record_program,
            operation_fingerprint=acquisition.operation_fingerprint,
            principal_ref=principal_ref,
            observed_epoch=_epoch(record.get("execution_epoch"),
                                  "external.execution_epoch"),
            transport="http",
            provenance_class=ProvenanceClass.EXECUTION_AUTHORIZED,
            retention_schema=schema,
            retention_status=RetentionStatus.VERIFIED_LIVE,
            redaction=_redaction_for(principal_ref),
            source_reference="external-evidence:" +
                             str(record.get("fingerprint", "")),
            acquisition=acquisition,
            tenant_handle=tenant_handle)
    except SemanticContractError as exc:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="provenance_invalid:" + str(exc)[:120])
    return AdapterOutcome(status=AdapterStatus.CONVERTED, schema_seen=schema,
                          provenance=provenance)


def provenance_from_retention_outcome(
        outcome: Any, *,
        principal_ref: str,
        acquisition: AcquisitionContext,
        tenant_handle: str = "",
        expected_program_id: str = "") -> AdapterOutcome:
    """Adapt a ``RetentionOutcome``; a failed retention is ``NOT_RETAINED``."""
    if isinstance(outcome, Mapping):
        data = dict(outcome)
    else:
        serialize = getattr(outcome, "to_dict", None)
        if not callable(serialize):
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen="",
                quarantine_reason="unsupported_retention_shape")
        data = serialize()
    schema = str(data.get("schema_version", "") or "")
    if schema != _RETENTION_SCHEMA:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="unsupported_retention_schema")
    status = str(data.get("status", "") or "")
    if status == "retained":
        retention = RetentionStatus.RETAINED
    elif status in ("failed", "not_applicable"):
        retention = RetentionStatus.NOT_RETAINED
    else:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="unsupported_retention_status")
    source_result = str(data.get("source_result_id", "") or "")
    digest = str(data.get("source_result_digest", "") or "")
    record_program = _opaque(data.get("program_id"),
                             "retention.program_id")
    if expected_program_id:
        expected = _opaque(expected_program_id, "expected_program_id")
        if record_program != expected:
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen=schema,
                quarantine_reason="retention_program_mismatch")
    try:
        provenance = EvidenceProvenanceReference(
            evidence_id=_opaque(source_result, "retention.source_result_id"),
            program_id=record_program,
            operation_fingerprint=acquisition.operation_fingerprint,
            principal_ref=principal_ref,
            observed_epoch=acquisition.observed_epoch,
            transport="http",
            provenance_class=_provenance_class_for(acquisition),
            retention_schema=schema,
            retention_status=retention,
            redaction=_redaction_for(principal_ref),
            source_reference="retention:" + (digest or source_result),
            acquisition=acquisition,
            tenant_handle=tenant_handle)
    except SemanticContractError as exc:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="provenance_invalid:" + str(exc)[:120])
    return AdapterOutcome(status=AdapterStatus.CONVERTED, schema_seen=schema,
                          provenance=provenance)


def provenance_from_evidence_result(
        result: Any, *,
        principal_ref: str,
        acquisition: AcquisitionContext,
        tenant_handle: str = "",
        expected_program_id: str = "") -> AdapterOutcome:
    """Adapt the unversioned ``EvidenceResult`` as a *recorded* view.

    This closes the "no schema" gap without ever lending it live status: the
    result converts as ``RECORDED`` with ``retention_schema='unversioned'``
    and ``is_execution_evidence`` remains ``False``.
    """
    result_id = _get(result, "result_id")
    if not result_id:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen="",
            quarantine_reason="evidence_result_identity_missing")
    result_program = _opaque(_get(result, "program_id"),
                             "result.program_id")
    if expected_program_id:
        expected = _opaque(expected_program_id, "expected_program_id")
        if result_program != expected:
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen="",
                quarantine_reason="evidence_result_program_mismatch")
    try:
        provenance = EvidenceProvenanceReference(
            evidence_id=_opaque(result_id, "result.result_id"),
            program_id=result_program,
            operation_fingerprint=acquisition.operation_fingerprint,
            principal_ref=principal_ref,
            observed_epoch=acquisition.observed_epoch,
            transport="http",
            provenance_class=_provenance_class_for(acquisition),
            retention_schema="unversioned",
            retention_status=RetentionStatus.RECORDED,
            redaction=_redaction_for(principal_ref),
            source_reference="evidence-result:" + str(result_id),
            acquisition=acquisition,
            tenant_handle=tenant_handle)
    except SemanticContractError as exc:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED,
            quarantine_reason="provenance_invalid:" + str(exc)[:120])
    return AdapterOutcome(status=AdapterStatus.CONVERTED,
                          provenance=provenance)


def provenance_from_human_acquisition(
        result: Any, *,
        principal_ref: str,
        acquisition: AcquisitionContext,
        tenant_handle: str = "",
        expected_program_id: str = "") -> AdapterOutcome:
    """Adapt a Phase 44 human acquisition as an architecture-only record."""
    if isinstance(result, Mapping):
        data = dict(result)
    else:
        serialize = getattr(result, "to_dict", None)
        if not callable(serialize):
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen="",
                quarantine_reason="unsupported_human_acquisition_shape")
        data = serialize()
    schema = str(data.get("schema_version", "") or "")
    if schema != _HUMAN_SCHEMA:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="unsupported_human_acquisition_schema")
    digest = str(data.get("content_digest", "") or "")
    record_program = _opaque(data.get("program_id"), "human.program_id")
    if expected_program_id:
        expected = _opaque(expected_program_id, "expected_program_id")
        if record_program != expected:
            return AdapterOutcome(
                status=AdapterStatus.QUARANTINED, schema_seen=schema,
                quarantine_reason="human_acquisition_program_mismatch")
    try:
        provenance = EvidenceProvenanceReference(
            evidence_id="human-acquisition:" + (digest or "unknown"),
            program_id=record_program,
            operation_fingerprint=acquisition.operation_fingerprint,
            principal_ref=principal_ref,
            observed_epoch=acquisition.observed_epoch,
            transport="human",
            provenance_class=ProvenanceClass.ARCHITECTURE_ONLY,
            retention_schema=schema,
            retention_status=RetentionStatus.RECORDED,
            redaction=_redaction_for(principal_ref),
            source_reference="human-acquisition:" + (digest or "unknown"),
            acquisition=acquisition,
            tenant_handle=tenant_handle)
    except SemanticContractError as exc:
        return AdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="provenance_invalid:" + str(exc)[:120])
    return AdapterOutcome(status=AdapterStatus.CONVERTED, schema_seen=schema,
                          provenance=provenance)


# ---------------------------------------------------------------------------
# Application surface adapter (existing bbh-application-surface-v1)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SurfaceAdapterOutcome:
    status: AdapterStatus
    schema_seen: str = ""
    routes: Tuple[ApplicationRouteReference, ...] = ()
    workflows: Tuple[WorkflowPositionReference, ...] = ()
    resources: Tuple[ResourceReference, ...] = ()
    quarantine_reason: str = ""


def adapt_application_surface(
        surface: Any, *,
        evidence_id: str,
        operation_fingerprint: str = "",
        program_id: str = "") -> SurfaceAdapterOutcome:
    """Adapt an existing ``ApplicationSurface`` without inventing anything.

    Endpoints become query-value-free routes.  Forms become workflow
    positions.  The surface's bare resource paths become ``UNKNOWN``
    ownership/state resource references -- the surface never establishes who
    owns them or whether they are populated, so the adapter must not claim it.
    """
    if isinstance(surface, Mapping):
        data = dict(surface)
    else:
        serialize = getattr(surface, "to_dict", None)
        if not callable(serialize):
            return SurfaceAdapterOutcome(
                status=AdapterStatus.QUARANTINED,
                quarantine_reason="unsupported_surface_shape")
        data = serialize()
    schema = str(data.get("schema_version", "") or "")
    if schema != _SURFACE_SCHEMA:
        return SurfaceAdapterOutcome(
            status=AdapterStatus.QUARANTINED, schema_seen=schema,
            quarantine_reason="unsupported_surface_schema")
    asset = _text(data.get("asset"), "surface.asset", max_len=255,
                  pattern=_OPAQUE_RE)
    program = program_id or str(data.get("program_id", "") or "")
    _require(bool(program), "surface program identity is required")
    routes = []
    for endpoint in data.get("endpoints", ()) or ():
        if not isinstance(endpoint, Mapping):
            continue
        url = str(endpoint.get("endpoint", "") or "")
        method = str(endpoint.get("method", "GET") or "GET").upper()
        if not url or not method:
            continue
        try:
            route = _route_reference(
                program_id=program, asset=asset, method=method, url=url,
                resource_type="application_endpoint",
                source_evidence_id=evidence_id,
                endpoint_kind=str(endpoint.get("kind", "") or ""),
                operation_fingerprint=operation_fingerprint)
        except SemanticContractError:
            continue
        if route is not None:
            routes.append(route)
    workflows = []
    for workflow in data.get("workflows", ()) or ():
        if not isinstance(workflow, Mapping):
            continue
        action = str(workflow.get("action_path", "") or "")
        if not action.startswith("/") or "?" in action or "#" in action:
            continue
        method = str(workflow.get("method", "GET") or "GET").upper()
        names = tuple(str(name) for name in
                      (workflow.get("field_names") or ()))
        material = {
            "program_id": program, "asset": asset, "action_path": action,
            "method": method, "field_names": sorted(names),
            "evidence_id": evidence_id,
        }
        position = _short_id("wfpos-", WORKFLOW_SCHEMA_VERSION, material)
        workflow_id = _short_id("wf-", WORKFLOW_SCHEMA_VERSION,
                                {"program_id": program, "asset": asset})
        try:
            workflows.append(WorkflowPositionReference(
                workflow_id=workflow_id, program_id=program,
                position=position, action_path=action, method=method,
                field_names=names, source_evidence_id=evidence_id))
        except SemanticContractError:
            continue
    resources = []
    for path in data.get("resources", ()) or ():
        if not isinstance(path, str) or not path.startswith("/"):
            continue
        if "?" in path or "#" in path or _has_secret_shape(path):
            continue
        try:
            resources.append(ResourceReference(
                resource_id=derive_resource_id(
                    program, "application_path", evidence_id + ":" + path),
                resource_type="application_path",
                ownership=ResourceOwnership.UNKNOWN,
                populated_state=ResourceState.UNKNOWN,
                program_id=program,
                source_reference=evidence_id))
        except SemanticContractError:
            continue
    return SurfaceAdapterOutcome(
        status=AdapterStatus.CONVERTED, schema_seen=schema,
        routes=tuple(routes), workflows=tuple(workflows),
        resources=tuple(resources))


# ---------------------------------------------------------------------------
# C6 -- test-state readiness contract (bbh-test-state-v1)
# ---------------------------------------------------------------------------

class PreconditionName(str, Enum):
    PRINCIPAL_EFFECTIVE = "principal_effective"
    PRINCIPAL_PAIR_DISTINCT = "principal_pair_distinct"
    POPULATED_OWNER_RESOURCE = "populated_owner_resource"
    KNOWN_READ_PATH = "known_read_path"
    DISTINGUISHABLE_BASELINE = "distinguishable_baseline"
    RESOURCE_STATE_CLASSIFIED = "resource_state_classified"


class ReadinessOutcome(str, Enum):
    READY = "ready"
    BLOCKED_BY_TEST_STATE = "blocked_by_test_state"
    INCONCLUSIVE = "inconclusive"
    EXPIRED = "expired"
    STALE = "stale"


@dataclass(frozen=True)
class PreconditionResult:
    name: PreconditionName
    satisfied: Optional[bool]
    evidence_id: str = ""
    detail: str = ""

    def __post_init__(self) -> None:
        _require(isinstance(self.name, PreconditionName),
                 "precondition name is invalid")
        _require(self.satisfied is None or type(self.satisfied) is bool,
                 "satisfied must be True, False or None (UNKNOWN)")
        evidence = _opaque(self.evidence_id, "precondition.evidence_id",
                           allow_empty=True)
        detail = _text(self.detail, "precondition.detail", max_len=256,
                       allow_empty=True)
        if self.satisfied is True:
            _require(bool(evidence),
                     "a satisfied precondition requires its evidence")
        object.__setattr__(self, "evidence_id", evidence)
        object.__setattr__(self, "detail", detail)


@dataclass(frozen=True)
class TestStateReadiness:
    """Per-operation readiness; ``ready`` is computed, never asserted."""

    operation_fingerprint: str
    principal_ref: str
    preconditions: Tuple[PreconditionResult, ...]
    evaluated_epoch: int
    expires_epoch: int
    additional_principals: Tuple[str, ...] = ()
    ready: Optional[bool] = None
    blocking_reasons: Tuple[str, ...] = ()
    readiness_id: str = ""
    schema_version: str = TEST_STATE_SCHEMA_VERSION
    fingerprint: str = ""

    def __post_init__(self) -> None:
        _require(self.schema_version == TEST_STATE_SCHEMA_VERSION,
                 "test-state schema version mismatch")
        _require(bool(_OPFP_RE.match(str(self.operation_fingerprint or ""))),
                 "readiness is bound to a canonical operation fingerprint")
        principal = _opaque(self.principal_ref, "principal_ref")
        _epoch(self.evaluated_epoch, "evaluated_epoch")
        _epoch(self.expires_epoch, "expires_epoch")
        _require(self.evaluated_epoch < self.expires_epoch,
                 "readiness must expire after it is evaluated")
        preconditions = tuple(self.preconditions)
        _require(bool(preconditions), "readiness requires its preconditions")
        names = []
        for precondition in preconditions:
            _require(isinstance(precondition, PreconditionResult),
                     "preconditions must be PreconditionResult records")
            _require(precondition.name.value not in names,
                     "a precondition may appear at most once")
            names.append(precondition.name.value)
        additional = _tuple_of_opaque(self.additional_principals,
                                      "additional_principals")
        _require(principal not in additional,
                 "the primary principal may not be repeated")
        computed_ready = all(item.satisfied is True for item in preconditions)
        if self.ready is None:
            object.__setattr__(self, "ready", computed_ready)
        else:
            _require(self.ready is computed_ready,
                     "readiness is evaluated, never asserted by the caller")
        computed_reasons = tuple(sorted(
            "%s:%s" % (item.name.value,
                       "unknown" if item.satisfied is None else
                       "not_satisfied")
            for item in preconditions if item.satisfied is not True))
        if self.blocking_reasons:
            _require(tuple(sorted(self.blocking_reasons)) == computed_reasons,
                     "blocking reasons are derived from the preconditions")
        else:
            object.__setattr__(self, "blocking_reasons", computed_reasons)
        _require((not computed_ready) == bool(computed_reasons),
                 "blocking reasons exist exactly when the result is not ready")
        material = self.material()
        expected_id = _short_id("tsr-", TEST_STATE_SCHEMA_VERSION, material)
        if not self.readiness_id:
            object.__setattr__(self, "readiness_id", expected_id)
        else:
            _require(self.readiness_id == expected_id,
                     "readiness identity does not match its inputs")
        computed = _fingerprint(TEST_STATE_SCHEMA_VERSION, material)
        if not self.fingerprint:
            object.__setattr__(self, "fingerprint", computed)
        elif self.fingerprint != computed:
            raise SemanticContractError(
                "readiness fingerprint mismatch (tampered record)")

    def material(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "operation_fingerprint": self.operation_fingerprint,
            "principal_ref": self.principal_ref,
            "additional_principals": list(self.additional_principals),
            "preconditions": [
                {"name": item.name.value,
                 "satisfied": item.satisfied,
                 "evidence_id": item.evidence_id,
                 "detail": item.detail}
                for item in self.preconditions],
            "ready": bool(self.ready),
            "blocking_reasons": list(self.blocking_reasons),
            "evaluated_epoch": self.evaluated_epoch,
            "expires_epoch": self.expires_epoch,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.material()
        data["readiness_id"] = self.readiness_id
        data["fingerprint"] = self.fingerprint
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TestStateReadiness":
        return cls(
            operation_fingerprint=data.get("operation_fingerprint", ""),
            principal_ref=data.get("principal_ref", ""),
            preconditions=tuple(
                PreconditionResult(
                    name=PreconditionName(item.get("name", "")),
                    satisfied=item.get("satisfied"),
                    evidence_id=item.get("evidence_id", ""),
                    detail=item.get("detail", ""))
                for item in data.get("preconditions", ())),
            evaluated_epoch=data.get("evaluated_epoch", 0),
            expires_epoch=data.get("expires_epoch", 0),
            additional_principals=tuple(
                data.get("additional_principals", ())),
            ready=data.get("ready"),
            blocking_reasons=tuple(data.get("blocking_reasons", ())),
            readiness_id=data.get("readiness_id", ""),
            schema_version=data.get("schema_version", ""),
            fingerprint=data.get("fingerprint", ""))

    @property
    def authorization_refuted(self) -> bool:
        """A test-state result never refutes an authorization control."""
        return False

    def is_expired(self, now: int) -> bool:
        return now >= self.expires_epoch

    def is_stale(self, operation_fingerprint: str) -> bool:
        return operation_fingerprint != self.operation_fingerprint

    def outcome(self, *, now: int,
                operation_fingerprint: Optional[str] = None) -> ReadinessOutcome:
        if operation_fingerprint is not None and \
                self.is_stale(operation_fingerprint):
            return ReadinessOutcome.STALE
        if self.is_expired(now):
            return ReadinessOutcome.EXPIRED
        if self.ready:
            return ReadinessOutcome.READY
        if all(item.satisfied is None for item in self.preconditions):
            return ReadinessOutcome.INCONCLUSIVE
        return ReadinessOutcome.BLOCKED_BY_TEST_STATE

    def require_ready(self, *, now: int,
                      operation_fingerprint: Optional[str] = None) -> None:
        outcome = self.outcome(now=now,
                               operation_fingerprint=operation_fingerprint)
        if outcome is not ReadinessOutcome.READY:
            raise SemanticContractError(
                "test state is not ready: %s (%s)" % (
                    outcome.value, ", ".join(self.blocking_reasons) or
                    "expired or stale"))


@dataclass(frozen=True)
class TestStateRequirements:
    required_roles: Tuple[PrincipalRole, ...] = (
        PrincipalRole.BASELINE, PrincipalRole.VARIANT)
    min_populated_owner_resources_per_principal: int = 1
    require_known_read_path: bool = True
    require_distinguishable_baseline: bool = True

    def __post_init__(self) -> None:
        roles = tuple(self.required_roles)
        _require(bool(roles), "at least one required role is needed")
        for role in roles:
            _require(isinstance(role, PrincipalRole),
                     "required_roles must be PrincipalRoles")
        _require(len(set(roles)) == len(roles),
                 "required roles must be unique")
        _require(type(self.min_populated_owner_resources_per_principal) is int
                 and self.min_populated_owner_resources_per_principal >= 1,
                 "at least one populated owner resource is required")
        object.__setattr__(self, "required_roles", roles)


_ALLOWED_PROVISIONING = frozenset({
    ResourceProvisioning.OPERATOR_OWNED_EXISTING,
    ResourceProvisioning.OBSERVED_EXISTING,
    ResourceProvisioning.AUTHORIZED_CREATION_APPROVED,
})


@dataclass(frozen=True)
class PrincipalTestState:
    """Everything known about one required principal's test state."""

    principal: PrincipalSessionReference
    effective: Optional[bool]
    effectiveness_evidence_id: str = ""
    resources: Tuple[ResourceReference, ...] = ()
    routes: Tuple[ApplicationRouteReference, ...] = ()
    baseline: Optional[PublicSemanticClassification] = None
    baseline_evidence_id: str = ""

    def __post_init__(self) -> None:
        _require(isinstance(self.principal, PrincipalSessionReference),
                 "principal test state requires a principal reference")
        _require(self.effective is None or type(self.effective) is bool,
                 "effective must be True, False or None")
        _opaque(self.effectiveness_evidence_id,
                "effectiveness_evidence_id", allow_empty=True)
        _opaque(self.baseline_evidence_id, "baseline_evidence_id",
                allow_empty=True)
        if self.effective is True:
            _require(bool(self.effectiveness_evidence_id),
                     "an effective principal requires its evidence")
        resources = tuple(self.resources)
        routes = tuple(self.routes)
        for resource in resources:
            _require(isinstance(resource, ResourceReference),
                     "resources must be ResourceReference records")
            _require(resource.program_id == self.principal.program_id,
                     "a resource belongs to a different program")
        for route in routes:
            _require(isinstance(route, ApplicationRouteReference),
                     "routes must be ApplicationRouteReference records")
            _require(route.program_id == self.principal.program_id,
                     "a route belongs to a different program")
        if self.baseline is not None:
            _require(isinstance(self.baseline,
                                PublicSemanticClassification),
                     "baseline must be a public classification")
            if self.baseline.meaningful:
                _require(bool(self.baseline_evidence_id),
                         "a meaningful baseline requires its evidence")
        object.__setattr__(self, "resources", resources)
        object.__setattr__(self, "routes", routes)


def _aggregate_precondition(
        name: PreconditionName,
        values: Sequence[Tuple[Optional[bool], str, str]]) -> PreconditionResult:
    """Aggregate per-principal results: False > None > True."""
    falses = [item for item in values if item[0] is False]
    if falses:
        _state, evidence, detail = falses[0]
        return PreconditionResult(name=name, satisfied=False,
                                  evidence_id=evidence, detail=detail)
    unknown = [item for item in values if item[0] is None]
    if unknown:
        _state, evidence, detail = unknown[0]
        return PreconditionResult(name=name, satisfied=None,
                                  evidence_id=evidence, detail=detail)
    evidence = sorted({item[1] for item in values if item[1]})
    return PreconditionResult(
        name=name, satisfied=True, evidence_id=evidence[0],
        detail="satisfied for %d principal(s)" % len(values))


_PRINCIPAL_VALIDATION_EFFECTIVE = "authenticated_effective"
_PRINCIPAL_VALIDATION_INEFFECTIVE = frozenset({
    "invalid_or_expired_session", "public_response", "canonical_redirect",
    "no_credential_reference",
})


def effectiveness_from_principal_validation(
        validation: Any, *, evidence_id: str) -> Tuple[Optional[bool], str]:
    """Map the existing ``PrincipalValidation`` to a readiness effectiveness fact.

    The existing type already answers "did this credential yield an effective
    principal" (``PrincipalValidation.effective`` / its ``outcome``).  This
    adapter adopts that answer without importing or editing the module:

    * ``True``  -- the outcome is ``authenticated_effective`` (or the record's
      own bool ``effective`` is ``True``) and an evidence reference is supplied;
    * ``False`` -- a recognised ineffective outcome (public page, expired
      session, canonical redirect, no credential);
    * ``None``  -- anything unrecognised is UNKNOWN, never ``False``.

    A ``True`` without an evidence reference is refused: a satisfied
    precondition must name what proved it.
    """
    reference = _opaque(evidence_id, "effectiveness_evidence_id",
                        allow_empty=True)
    if validation is None:
        return None, reference
    effective = _get(validation, "effective")
    if type(effective) is bool:
        if effective:
            _require(bool(reference),
                     "an effective principal requires its evidence")
        return effective, reference
    outcome = _enum_value(_get(validation, "outcome"))
    if outcome == _PRINCIPAL_VALIDATION_EFFECTIVE:
        _require(bool(reference),
                 "an effective principal requires its evidence")
        return True, reference
    if outcome in _PRINCIPAL_VALIDATION_INEFFECTIVE:
        return False, reference
    return None, reference


def _owner_resources(state: PrincipalTestState) -> Tuple[ResourceReference, ...]:
    return tuple(
        resource for resource in state.resources
        if resource.ownership is ResourceOwnership.OWNER_SPECIFIC
        and resource.populated_state is ResourceState.POPULATED
        and resource.provisioning in _ALLOWED_PROVISIONING
        and resource.principal_ref == state.principal.principal_ref)


def _read_paths(state: PrincipalTestState) -> Tuple[ApplicationRouteReference, ...]:
    return tuple(route for route in state.routes
                 if route.method.upper() in ("GET", "HEAD"))


def _owner_resource_precondition(
        state: PrincipalTestState, minimum: int) -> Tuple[Optional[bool], str, str]:
    owner_resources = _owner_resources(state)
    if len(owner_resources) >= minimum:
        return True, owner_resources[0].source_reference, ""
    if not state.resources:
        return (False, "",
                "test_state_no_resource_for_principal:%s" %
                state.principal.principal_ref)
    if any(resource.populated_state is ResourceState.UNKNOWN
           for resource in state.resources):
        return (None, "", "test_state_resource_state_unknown")
    if any(resource.ownership is ResourceOwnership.UNKNOWN
           for resource in state.resources):
        return (None, "", "test_state_resource_ownership_unknown")
    approved = [resource for resource in state.resources
                if resource.provisioning is
                ResourceProvisioning.AUTHORIZED_CREATION_APPROVED]
    if approved:
        return (None, approved[0].provisioning_reference,
                "test_state_approved_creation_not_yet_created")
    if any(resource.ownership is ResourceOwnership.GENERIC
           for resource in state.resources):
        return (False, "",
                "test_state_only_generic_resources")
    return (False, "", "test_state_no_populated_owner_resource")


def _baseline_precondition(
        state: PrincipalTestState) -> Tuple[Optional[bool], str, str]:
    if state.baseline is None:
        return None, "", "test_state_baseline_not_acquired"
    if state.baseline.meaningful:
        return True, state.baseline_evidence_id, ""
    if state.baseline.classification in (PublicContentClass.EMPTY,
                                         PublicContentClass.GENERIC_NEGATIVE,
                                         PublicContentClass.ACCESS_DENIED):
        return (False, state.baseline_evidence_id,
                "test_state_baseline_is_%s" %
                state.baseline.classification.value)
    return (None, state.baseline_evidence_id,
            "test_state_baseline_inconclusive")


def _state_classified_precondition(
        state: PrincipalTestState) -> Tuple[Optional[bool], str, str]:
    if not state.resources:
        return False, "", "test_state_no_resources_to_classify"
    if any(resource.populated_state is ResourceState.UNKNOWN
           for resource in state.resources):
        return None, "", "test_state_resource_state_unknown"
    return True, state.resources[0].source_reference, ""


def _build_readiness(*, operation_fingerprint: str, principal_ref: str,
                     additional_principals: Sequence[str],
                     preconditions: Sequence[PreconditionResult],
                     evaluated_epoch: int, ttl_seconds: int
                     ) -> TestStateReadiness:
    _require(type(ttl_seconds) is int and ttl_seconds > 0,
             "readiness ttl must be a positive integer")
    return TestStateReadiness(
        operation_fingerprint=operation_fingerprint,
        principal_ref=principal_ref,
        preconditions=tuple(preconditions),
        evaluated_epoch=evaluated_epoch,
        expires_epoch=evaluated_epoch + ttl_seconds,
        additional_principals=tuple(additional_principals))


def empty_review_readiness(*, operation_fingerprint: str, now: int,
                           ttl_seconds: int = 900) -> TestStateReadiness:
    """The honest result when no principal or resource has been reviewed.

    Every precondition is UNKNOWN, the outcome is ``INCONCLUSIVE``, and
    ``authorization_refuted`` is ``False``: an empty review state is never a
    statement about an authorization control.
    """
    preconditions = (
        PreconditionResult(PreconditionName.PRINCIPAL_EFFECTIVE, None,
                           detail="no principal review has been performed"),
        PreconditionResult(PreconditionName.POPULATED_OWNER_RESOURCE, None,
                           detail="no resource inventory has been reviewed"),
        PreconditionResult(PreconditionName.KNOWN_READ_PATH, None,
                           detail="no application surface has been reviewed"),
        PreconditionResult(PreconditionName.DISTINGUISHABLE_BASELINE, None,
                           detail="no baseline observation exists"),
        PreconditionResult(PreconditionName.RESOURCE_STATE_CLASSIFIED, None,
                           detail="no resource state has been classified"),
    )
    return _build_readiness(
        operation_fingerprint=operation_fingerprint,
        principal_ref=UNAUTHENTICATED_PRINCIPAL_REF,
        additional_principals=(),
        preconditions=preconditions,
        evaluated_epoch=now, ttl_seconds=ttl_seconds)


def blocked_by_test_state(*, operation_fingerprint: str,
                          principal_ref: str, now: int,
                          reason: str,
                          ttl_seconds: int = 900) -> TestStateReadiness:
    """An explicit test-state block with a truthful, named reason."""
    _opaque(principal_ref, "principal_ref")
    reason = _text(reason, "reason", max_len=256)
    return _build_readiness(
        operation_fingerprint=operation_fingerprint,
        principal_ref=principal_ref,
        additional_principals=(),
        preconditions=(
            PreconditionResult(PreconditionName.POPULATED_OWNER_RESOURCE,
                               False, detail=reason),
        ),
        evaluated_epoch=now, ttl_seconds=ttl_seconds)


def evaluate_test_state_readiness(
        *,
        operation_fingerprint: str,
        principals: Sequence[PrincipalTestState],
        now: int,
        ttl_seconds: int = 900,
        requirements: TestStateRequirements = TestStateRequirements(),
) -> TestStateReadiness:
    """Evaluate readiness from evidence, never from a caller's assertion.

    The evaluator is pure and deterministic.  A single ``None`` (UNKNOWN)
    precondition makes the result not-ready; empty or generic observations
    become ``False`` and are named in ``blocking_reasons``.  An empty review
    is handled by :func:`empty_review_readiness`, never as a refutation.
    """
    states = tuple(principals)
    _require(bool(states),
             "an empty review must use empty_review_readiness()")
    _require(isinstance(requirements, TestStateRequirements),
             "requirements must be a TestStateRequirements")
    by_role: Dict[PrincipalRole, list] = {}
    for state in states:
        _require(isinstance(state, PrincipalTestState),
                 "principals must be PrincipalTestState records")
        by_role.setdefault(state.principal.role, []).append(state)
    for role in requirements.required_roles:
        _require(role in by_role,
                 "the required role %s is missing" % role.value)
    if PrincipalRole.VARIANT in requirements.required_roles:
        baseline_states = by_role.get(PrincipalRole.BASELINE, [])
        variant_states = by_role.get(PrincipalRole.VARIANT, [])
        _require(len(baseline_states) == 1 and len(variant_states) == 1,
                 "a differential requires exactly one baseline and one "
                 "variant principal")
        try:
            validate_principal_pair(baseline_states[0].principal,
                                    variant_states[0].principal)
            pair_ok, pair_detail = True, ""
        except SemanticContractError as exc:
            pair_ok, pair_detail = False, str(exc)[:200]
    else:
        pair_ok, pair_detail = True, ""

    primary_state = states[0]
    additional = tuple(sorted({
        state.principal.principal_ref for state in states[1:]}
        - {primary_state.principal.principal_ref}))
    preconditions = []
    preconditions.append(_aggregate_precondition(
        PreconditionName.PRINCIPAL_EFFECTIVE,
        [(state.effective, state.effectiveness_evidence_id,
          "principal is not effective") for state in states]))
    if PrincipalRole.VARIANT in requirements.required_roles:
        preconditions.append(PreconditionResult(
            PreconditionName.PRINCIPAL_PAIR_DISTINCT,
            pair_ok,
            evidence_id=(baseline_states[0].principal.fingerprint
                         if pair_ok else ""),
            detail=pair_detail or "two distinct isolated principals"))
    preconditions.append(_aggregate_precondition(
        PreconditionName.POPULATED_OWNER_RESOURCE,
        [_owner_resource_precondition(
            state,
            requirements.min_populated_owner_resources_per_principal)
         for state in states]))
    if requirements.require_known_read_path:
        read_values = []
        for state in states:
            paths = _read_paths(state)
            if paths:
                read_values.append((True, paths[0].source_evidence_id, ""))
            elif state.routes:
                read_values.append(
                    (False, "", "test_state_no_read_path"))
            else:
                read_values.append(
                    (False, "", "test_state_no_application_surface"))
        preconditions.append(_aggregate_precondition(
            PreconditionName.KNOWN_READ_PATH, read_values))
    if requirements.require_distinguishable_baseline:
        preconditions.append(_aggregate_precondition(
            PreconditionName.DISTINGUISHABLE_BASELINE,
            [_baseline_precondition(state) for state in states]))
    preconditions.append(_aggregate_precondition(
        PreconditionName.RESOURCE_STATE_CLASSIFIED,
        [_state_classified_precondition(state) for state in states]))
    return _build_readiness(
        operation_fingerprint=operation_fingerprint,
        principal_ref=primary_state.principal.principal_ref,
        additional_principals=additional,
        preconditions=preconditions,
        evaluated_epoch=now, ttl_seconds=ttl_seconds)
