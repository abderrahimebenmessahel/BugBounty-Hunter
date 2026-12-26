"""Offline Authorization Differential Model (Authenticated vs Unauthenticated) — Phase 18.1A.

Deterministic, immutable, OFFLINE-ONLY data model representing an
AUTHENTICATION / AUTHORIZATION DIFFERENTIAL:

    BASELINE:  AUTHENTICATED
    VARIANT:   UNAUTHENTICATED

with every other dimension (program, operation, profile, method, URL,
parameters, resource) held identical.

HARD SCOPE BOUNDARY (Phase 18.1A):
- This module performs NO execution, NO HTTP, NO sockets, NO authentication.
- It stores NO credentials and NO secret material. ``credential_ref`` is an
  opaque metadata-only reference; nothing else may carry auth material.
- Its results are MODEL-LEVEL ONLY and are explicitly NOT consumable by
  VulnerabilityAssessmentEngine as CONFIRMED vulnerability evidence. An
  unauthenticated-ALLOW observation is a differential observation, never an
  IDOR/BOLA confirmation (no ownership proof exists in 18.1A).
- Principal identity is conceptual/opaque: "authentication state is
  authenticated" is distinct from "the project has proved which real principal
  is authenticated" — the latter does NOT exist yet (Phase 18.2+).
- Resource references require provenance (observed evidence / discovered
  parameter / human baseline declaration). AI- or guessed-only identifiers are
  not constructible as valid ResourceRefs.
- No enumeration behavior exists anywhere in this module: it validates only
  already-supplied baseline/variant definitions.
- Execution provenance is NOT created here; no ProvenanceTokens are minted and
  EXECUTION_AUTHORIZED is never claimed. The model stores at most references to
  future human approval.

The trusted execution/provenance stack (TrustedTransportRegistry,
ProvenanceTokenFactory, ControlledExecutionGate, AuthorizationGate,
ScopeValidator) is untouched by and unrelated to this model.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional, Tuple


class AuthorizationDifferentialError(ValueError):
    """Raised when an offline differential object is constructed invalidly (fail-closed)."""


class SecretMaterialRejectedError(AuthorizationDifferentialError):
    """Raised when secret/credential material reaches the model.

    The message is ALWAYS the fixed safe constant 'SECRET_MATERIAL_REJECTED' —
    the offending value is never echoed (Phase 18.1A error-safety rule).
    """

    def __init__(self, detail: str = ""):
        # detail must itself never contain the offending value; callers pass
        # only a channel name such as "parameter_binding" or "credential_ref".
        super().__init__("SECRET_MATERIAL_REJECTED")
        self.channel = detail or "unspecified"


class AuthenticationState(str, Enum):
    """Explicit authentication dimension of a differential side."""

    UNAUTHENTICATED = "unauthenticated"
    AUTHENTICATED = "authenticated"


class DifferentialRole(str, Enum):
    """Deterministic role of each side of a differential pair."""

    BASELINE = "baseline"
    VARIANT = "variant"


class AuthorizationOutcome(str, Enum):
    """Conceptual authorization outcome — deliberately decoupled from HTTP status.

    No assumption is made that 200 == ALLOW or 401/403 == DENY; mapping observed
    transport responses to outcomes is future-phase (18.3/18.4) deterministic work.
    """

    ALLOW = "allow"
    DENY = "deny"
    UNKNOWN = "unknown"


class ContentEvidenceClass(str, Enum):
    """Offline placeholder for future content classification (18.4/18.5 concern).

    Present as a model-level placeholder only; nothing in 18.1A inspects
    response bodies or classifies sensitive content.

    Phase 19.4 addition: RESOURCE_EXPOSURE_MARKER_MATCH is a DETERMINISTIC
    content-evidence assertion — it is emitted ONLY when the human-declared
    exposure marker (19.1 contract) was exact-match validated at the
    sanitized evidence boundary against trusted-operation evidence for the
    variant side. It carries NO body text, NO headers, NO credentials; it is
    a statement that the marker matched, nothing more.
    """

    NO_CONTENT_EVIDENCE = "no_content_evidence"
    PROTECTED_CONTENT_OBSERVED = "protected_content_observed"
    GENERIC_CONTENT_OBSERVED = "generic_content_observed"
    UNKNOWN = "unknown"
    RESOURCE_EXPOSURE_MARKER_MATCH = "resource_exposure_marker_match"


class DifferentialValidationStatus(str, Enum):
    """Deterministic validation statuses for a differential pair (fail-closed)."""

    VALID = "valid"
    INVALID_MISSING_BASELINE = "invalid_missing_baseline"
    INVALID_MISSING_VARIANT = "invalid_missing_variant"
    INVALID_DUPLICATE_ROLES = "invalid_duplicate_roles"
    INVALID_AMBIGUOUS_ROLE = "invalid_ambiguous_role"
    INVALID_SAME_AUTH_STATE = "invalid_same_auth_state"
    INVALID_FORBIDDEN_DIMENSION_CHANGED = "invalid_forbidden_dimension_changed"
    INVALID_UNAUTHORIZED_REVERSE_DIRECTION = "invalid_unauthorized_reverse_direction"
    INVALID_PRINCIPAL_MISMATCH = "invalid_principal_mismatch"
    INVALID_CREDENTIAL_REF_WITHOUT_TRANSITION = "invalid_credential_ref_without_transition"
    INVALID_CROSS_PROGRAM_RESOURCE = "invalid_cross_program_resource"
    INVALID_PROVENANCE = "invalid_provenance"
    SECRET_MATERIAL_REJECTED = "secret_material_rejected"


class ResourceProvenanceKind(str, Enum):
    """Authorized conceptual sources for a resource reference (Phase 18.0 §9).

    AI-generated arbitrary identifiers are NOT a valid kind and cannot be
    smuggled in: construction requires an explicit kind + non-empty provenance
    reference, and ``kind`` is an enum (no 'ai_invented' member exists).
    """

    OBSERVED_SOURCE_EVIDENCE = "observed_source_evidence"
    DISCOVERED_PARAMETER = "discovered_parameter"
    HUMAN_BASELINE_DECLARATION = "human_baseline_declaration"


# Canonical unauthenticated principal reference (the only valid principal_ref
# for an UNAUTHENTICATED side).
UNAUTHENTICATED_PRINCIPAL_REF = "unauthenticated"

# Secret-channel parameter names that must never appear inside the model.
# Superset of SecurityTestCaseValidator's forbidden keys and auth_names
# blocklists (source: agent/security_test_case.py L306/L390/L520/L1053).
SECRET_PARAM_KEYS = frozenset({
    "headers", "header", "cookies", "cookie", "credentials", "credential",
    "auth", "authorization", "password", "passwd", "token", "session",
    "api_key", "apikey", "secret", "bearer", "set_cookie", "x-api-key",
})

# Patterns that identify raw secret material inside a credential_ref channel.
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)authorization\s*:"),
    re.compile(r"(?i)cookie\s*:"),
    re.compile(r"(?i)bearer\s+"),
    re.compile(r"(?i)basic\s+[a-z0-9+/=]{8,}"),
    re.compile(r"(?i)\b(?:api_key|apikey|session|token|password|secret)\s*=[^\s]+"),
)


def _reject_secret_or_raise(channel: str, value: str) -> None:
    """Fail closed with the fixed safe message if secret material is detected."""
    if not isinstance(value, str):
        return
    lowered = value.lower()
    if lowered in SECRET_PARAM_KEYS or lowered.startswith("authorization ") \
            or lowered.startswith("cookie "):
        raise SecretMaterialRejectedError(channel)
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.search(value):
            raise SecretMaterialRejectedError(channel)


# Identity-ref channels (principal_ref) additionally reject credential-key
# material even when compounded into longer strings ("password123",
# "token-a", "session_1", "api-key-2" are credential material, not identity).
_SECRET_REF_TOKEN_PATTERN = re.compile(
    r"(?i)^(?:[_\-0-9]*(?:" + "|".join(sorted(SECRET_PARAM_KEYS)) + r")[_\-0-9]*)+$")


def _reject_secret_identity_ref_or_raise(channel: str, value: str) -> None:
    """Stricter scan for identity references: reject refs whose entire content
    is (possibly hyphen/underscore/number-joined) credential-key material."""
    if not isinstance(value, str):
        return
    _reject_secret_or_raise(channel, value)
    if _SECRET_REF_TOKEN_PATTERN.match(value.strip()):
        raise SecretMaterialRejectedError(channel)


@dataclass(frozen=True)
class PrincipalRef:
    """Opaque, conceptual authorization subject.

    18.1A semantics: ``principal_ref`` is an opaque non-secret identifier. An
    UNAUTHENTICATED side MUST use UNAUTHENTICATED_PRINCIPAL_REF; an
    AUTHENTICATED side uses an opaque reference whose real-world identity is
    NOT proven by this model (Phase 18.2+ concern).

    No password, token, cookie, Authorization header, or secret may be stored
    here — the field set is closed (frozen dataclass) and secret-shaped values
    are rejected.
    """

    principal_ref: str
    auth_state: AuthenticationState

    def __post_init__(self):
        if not isinstance(self.auth_state, AuthenticationState):
            raise AuthorizationDifferentialError(
                "auth_state must be an AuthenticationState")
        if not isinstance(self.principal_ref, str) or not self.principal_ref.strip():
            raise AuthorizationDifferentialError(
                "principal_ref must be a non-empty string")
        ref = self.principal_ref.strip()
        # Store the stripped form (deterministic, no normalization of semantics)
        object.__setattr__(self, "principal_ref", ref)
        if self.auth_state == AuthenticationState.UNAUTHENTICATED:
            if ref != UNAUTHENTICATED_PRINCIPAL_REF:
                raise AuthorizationDifferentialError(
                    "UNAUTHENTICATED principal_ref must be "
                    f"{UNAUTHENTICATED_PRINCIPAL_REF!r}")
        else:  # AUTHENTICATED
            if ref == UNAUTHENTICATED_PRINCIPAL_REF:
                raise AuthorizationDifferentialError(
                    "AUTHENTICATED principal_ref must be an opaque non-unauthenticated reference")
        _reject_secret_or_raise("principal_ref", ref)
        if self.auth_state == AuthenticationState.AUTHENTICATED:
            # Identity references must never be credential material
            _reject_secret_identity_ref_or_raise("principal_ref", ref)


@dataclass(frozen=True)
class ResourceRef:
    """Observed/declared resource reference with required provenance.

    Provenance rules (Phase 18.0 §9 / 18.1A §9):
    - ``provenance_kind`` must be one of the authorized sources; there is no
      AI-invented kind.
    - ``provenance_ref`` is the evidence id / discovered parameter_id / human
      baseline declaration id backing this resource. Construction fails
      without it — a bare string can never form a valid ResourceRef.
    - ``program_id`` binds the resource to exactly one program; cross-program
      use is rejected at pair validation time.
    """

    program_id: str
    url: str
    provenance_kind: ResourceProvenanceKind
    provenance_ref: str

    def __post_init__(self):
        if not isinstance(self.program_id, str) or not self.program_id.strip():
            raise AuthorizationDifferentialError("program_id must be a non-empty string")
        if not isinstance(self.url, str) or not self.url.strip():
            raise AuthorizationDifferentialError("url must be a non-empty string")
        if not isinstance(self.provenance_kind, ResourceProvenanceKind):
            raise AuthorizationDifferentialError(
                "provenance_kind must be a ResourceProvenanceKind "
                "(observed evidence / discovered parameter / human declaration)")
        if not isinstance(self.provenance_ref, str) or not self.provenance_ref.strip():
            raise AuthorizationDifferentialError(
                "provenance_ref is required: a resource must be backed by "
                "observed evidence, a discovered parameter, or a human "
                "baseline declaration")
        _reject_secret_or_raise("resource url", self.url)


@dataclass(frozen=True)
class DifferentialDimensions:
    """The dimensions that MUST remain identical across a differential pair.

    Stored immutably (tuple-of-pairs for the binding; exact equality at
    validation — no silent normalization/repair of mismatches).
    """

    program_id: str
    operation_category: str
    test_profile: str
    method: str
    url: str
    parameter_binding: Tuple[Tuple[str, str], ...] = ()
    resource_ref: ResourceRef = None  # type: ignore[assignment]

    def __post_init__(self):
        if not self.program_id or not self.operation_category or not self.url:
            raise AuthorizationDifferentialError(
                "program_id, operation_category and url are required dimensions")
        if not isinstance(self.resource_ref, ResourceRef):
            raise AuthorizationDifferentialError(
                "resource_ref must be a ResourceRef with valid provenance")
        if self.resource_ref.program_id != self.program_id:
            raise AuthorizationDifferentialError(
                "ResourceRef program_id must match the differential program_id")
        object.__setattr__(self, "method", self.method.upper())

    @classmethod
    def from_binding_dict(cls, program_id: str, operation_category: str,
                          test_profile: str, method: str, url: str,
                          parameter_binding: Optional[Mapping[str, str]] = None,
                          resource_ref: ResourceRef = None) -> "DifferentialDimensions":
        binding = dict(parameter_binding or {})
        # Secret channels inside the binding are rejected outright (fail-closed,
        # fixed safe message; the offending key/value is never echoed).
        for key in binding:
            if str(key).lower() in SECRET_PARAM_KEYS:
                raise SecretMaterialRejectedError("parameter_binding")
        items = tuple(sorted((str(k), str(v)) for k, v in binding.items()))
        return cls(program_id=program_id, operation_category=operation_category,
                   test_profile=test_profile, method=method, url=url,
                   parameter_binding=items, resource_ref=resource_ref)


@dataclass(frozen=True)
class DifferentialSide:
    """One side (BASELINE or VARIANT) of a differential pair.

    ``credential_ref`` is METADATA-ONLY and optional. In 18.1A no credential
    architecture exists, so it is normally None; an explicit ``None``-friendly
    extension point is preserved for Phase 18.2. It may change between sides
    ONLY as a consequence of the authentication-state transition.

    ``observed_outcome``/``observed_content`` are offline placeholders: in 18.1A
    they remain UNKNOWN/NO_CONTENT_EVIDENCE unless an offline fixture supplies
    conceptual values. They are NOT transport status codes and NOT vulnerability
    evidence.
    """

    role: DifferentialRole
    auth_state: AuthenticationState
    principal_ref: str
    credential_ref: Optional[str] = None
    observed_outcome: AuthorizationOutcome = AuthorizationOutcome.UNKNOWN
    observed_content: ContentEvidenceClass = ContentEvidenceClass.NO_CONTENT_EVIDENCE

    def __post_init__(self):
        if not isinstance(self.role, DifferentialRole):
            raise AuthorizationDifferentialError("role must be a DifferentialRole")
        if not isinstance(self.auth_state, AuthenticationState):
            raise AuthorizationDifferentialError(
                "auth_state must be an AuthenticationState")
        # Validate principal semantics by constructing the immutable ref
        PrincipalRef(principal_ref=self.principal_ref, auth_state=self.auth_state)
        if self.credential_ref is not None:
            if not isinstance(self.credential_ref, str) or not self.credential_ref.strip():
                raise AuthorizationDifferentialError(
                    "credential_ref, when present, must be a non-empty opaque reference")
            _reject_secret_or_raise("credential_ref", self.credential_ref)


@dataclass(frozen=True)
class AuthorizationDifferentialSpec:
    """Immutable offline differential specification.

    Correlation model (supplements, never replaces, the Phase 16.2 chain):

        parent_test_case_id -> differential_pair_id -> BASELINE / VARIANT roles

    ``differential_pair_id`` is deterministic from the parent test case and the
    identical dimensions. ``expected_outcomes`` is the human-declared expectation
    (e.g. AUTHENTICATED -> ALLOW, UNAUTHENTICATED -> DENY) and is distinct from
    any observation.

    No execution provenance is created or claimed here.
    """

    parent_test_case_id: str
    dimensions: DifferentialDimensions
    baseline: DifferentialSide
    variant: DifferentialSide
    expected_outcomes: Mapping[AuthenticationState, AuthorizationOutcome] = field(
        default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.parent_test_case_id, str) or not self.parent_test_case_id.strip():
            raise AuthorizationDifferentialError("parent_test_case_id is required")
        if self.baseline.role != DifferentialRole.BASELINE:
            raise AuthorizationDifferentialError(
                "baseline side must carry role BASELINE")
        if self.variant.role != DifferentialRole.VARIANT:
            raise AuthorizationDifferentialError(
                "variant side must carry role VARIANT")
        for state, outcome in dict(self.expected_outcomes or {}).items():
            if not isinstance(state, AuthenticationState) or not isinstance(outcome, AuthorizationOutcome):
                raise AuthorizationDifferentialError(
                    "expected_outcomes must map AuthenticationState -> AuthorizationOutcome")

    @property
    def differential_pair_id(self) -> str:
        d = self.dimensions
        payload = "|".join([
            self.parent_test_case_id, d.program_id, d.operation_category,
            d.test_profile, d.method, d.url,
            repr(d.parameter_binding), d.resource_ref.url,
            d.resource_ref.provenance_kind.value, d.resource_ref.provenance_ref,
        ])
        return hashlib.md5(payload.encode("utf-8", errors="replace")).hexdigest()[:32]


def validate_differential_pair(
    spec: AuthorizationDifferentialSpec,
    allow_reverse: bool = False,
) -> Tuple[DifferentialValidationStatus, str]:
    """Deterministically validate a differential pair. Fail-closed, no repair.

    Rule enforced: the two sides share the SAME DifferentialDimensions object
    (so program/operation/profile/method/url/parameters/resource are identical
    by construction) and differ ONLY in the authorization dimension —
    authentication_state (and, only as its internal consequence, the opaque
    principal representation and credential_ref). Any forbidden change, any
    same-state pair, any missing/ambiguous role, any cross-program resource, or
    any secret material is rejected without execution.

    Args:
        spec: the differential specification.
        allow_reverse: permit VARIANT=AUTHENTICATED / BASELINE=UNAUTHENTICATED
            for generic model validation. The production 18.1A workflow keeps
            this False: the authorized direction is AUTHENTICATED baseline ->
            UNAUTHENTICATED variant.

    Returns:
        (DifferentialValidationStatus, deterministic reason string). A reason
        never contains secret material (construction already rejects it).
    """
    baseline, variant = spec.baseline, spec.variant

    if baseline.auth_state == variant.auth_state:
        return (DifferentialValidationStatus.INVALID_SAME_AUTH_STATE,
                f"baseline and variant share auth_state {baseline.auth_state.value}; "
                "no authentication differential exists")

    direction = (baseline.auth_state, variant.auth_state)
    if direction != (AuthenticationState.AUTHENTICATED, AuthenticationState.UNAUTHENTICATED):
        if not allow_reverse:
            return (DifferentialValidationStatus.INVALID_UNAUTHORIZED_REVERSE_DIRECTION,
                    "production 18.1A direction is AUTHENTICATED baseline -> "
                    "UNAUTHENTICATED variant; reverse requires allow_reverse=True")

    # Principal semantics must follow the auth-state transition exactly.
    if baseline.auth_state == AuthenticationState.UNAUTHENTICATED:
        if baseline.principal_ref != UNAUTHENTICATED_PRINCIPAL_REF:
            return (DifferentialValidationStatus.INVALID_PRINCIPAL_MISMATCH,
                    "UNAUTHENTICATED baseline must use the unauthenticated principal ref")
    if variant.auth_state == AuthenticationState.UNAUTHENTICATED:
        if variant.principal_ref != UNAUTHENTICATED_PRINCIPAL_REF:
            return (DifferentialValidationStatus.INVALID_PRINCIPAL_MISMATCH,
                    "UNAUTHENTICATED variant must use the unauthenticated principal ref")
    # An AUTHENTICATED side must not silently reuse the unauthenticated ref
    if baseline.auth_state == AuthenticationState.AUTHENTICATED \
            and baseline.principal_ref == UNAUTHENTICATED_PRINCIPAL_REF:
        return (DifferentialValidationStatus.INVALID_PRINCIPAL_MISMATCH,
                "AUTHENTICATED baseline cannot use the unauthenticated principal ref")
    if variant.auth_state == AuthenticationState.AUTHENTICATED \
            and variant.principal_ref == UNAUTHENTICATED_PRINCIPAL_REF:
        return (DifferentialValidationStatus.INVALID_PRINCIPAL_MISMATCH,
                "AUTHENTICATED variant cannot use the unauthenticated principal ref")

    # credential_ref may change ONLY as a consequence of the auth-state change:
    # identical credential refs across different auth states means the
    # authentication transition is not actually represented -> reject.
    if baseline.credential_ref is not None and variant.credential_ref is not None:
        if baseline.credential_ref == variant.credential_ref:
            return (DifferentialValidationStatus.INVALID_CREDENTIAL_REF_WITHOUT_TRANSITION,
                    "baseline and variant share the same credential_ref despite an "
                    "authentication-state transition")
    # A UNAUTHENTICATED side carrying a credential_ref is a semantic violation.
    if baseline.auth_state == AuthenticationState.UNAUTHENTICATED and baseline.credential_ref:
        return (DifferentialValidationStatus.INVALID_CREDENTIAL_REF_WITHOUT_TRANSITION,
                "UNAUTHENTICATED baseline must not carry a credential_ref")
    if variant.auth_state == AuthenticationState.UNAUTHENTICATED and variant.credential_ref:
        return (DifferentialValidationStatus.INVALID_CREDENTIAL_REF_WITHOUT_TRANSITION,
                "UNAUTHENTICATED variant must not carry a credential_ref")

    # Cross-program resource (belt-and-braces: the constructor already enforces
    # this at dimensions level; re-verify without repair).
    if spec.dimensions.resource_ref.program_id != spec.dimensions.program_id:
        return (DifferentialValidationStatus.INVALID_CROSS_PROGRAM_RESOURCE,
                "resource_ref belongs to a different program than the differential")

    # Provenance presence (construction enforces kinds; re-verify non-emptily).
    if not spec.dimensions.resource_ref.provenance_ref:
        return (DifferentialValidationStatus.INVALID_PROVENANCE,
                "resource_ref has no provenance reference")

    return (DifferentialValidationStatus.VALID,
            "single-dimension authentication differential: "
            f"{baseline.auth_state.value} -> {variant.auth_state.value}")


# =============================================================================
# Offline observation result — MODEL-LEVEL ONLY
# =============================================================================

class DifferentialObservationClass(str, Enum):
    """Model-level classification of an offline differential observation.

    EXPLICITLY NOT a vulnerability status. These values are not consumable by
    VulnerabilityAssessmentEngine as CONFIRMED evidence, and none of them maps
    to a VulnerabilityCategory. IDOR/BOLA confirmation remains out of scope
    until a future deterministic proof architecture exists (Phase 18.4+).
    """

    AUTHENTICATION_ENFORCEMENT_OBSERVED = "authentication_enforcement_observed"
    MISSING_AUTHENTICATION_ENFORCEMENT_OBSERVED = "missing_authentication_enforcement_observed"
    DIFFERENTIAL_INCONCLUSIVE = "differential_inconclusive"


@dataclass(frozen=True)
class DifferentialObservation:
    """Offline model-level result of a conceptual differential comparison.

    Constructed ONLY from supplied conceptual outcomes (no HTTP, no transport
    status interpretation). ``classification()`` never yields a vulnerability
    verdict; ownership proof does not exist in 18.1A.
    """

    differential_pair_id: str
    baseline: DifferentialSide
    variant: DifferentialSide

    def classification(self) -> DifferentialObservationClass:
        # Unauthenticated-ALLOW is an observation, not a confirmation.
        if self.variant.observed_outcome == AuthorizationOutcome.ALLOW \
                and self.baseline.observed_outcome == AuthorizationOutcome.ALLOW:
            return DifferentialObservationClass.MISSING_AUTHENTICATION_ENFORCEMENT_OBSERVED
        if self.variant.observed_outcome == AuthorizationOutcome.DENY \
                and self.baseline.observed_outcome == AuthorizationOutcome.ALLOW:
            return DifferentialObservationClass.AUTHENTICATION_ENFORCEMENT_OBSERVED
        return DifferentialObservationClass.DIFFERENTIAL_INCONCLUSIVE


# =============================================================================
# Phase 18.1B: offline CROSS-PRINCIPAL authorization differential model
# =============================================================================

class RelationshipSource(str, Enum):
    """Authorized sources for an authorization relationship declaration.

    There is deliberately NO AI source: ownership/authorization relationships
    are DECLARED (by a human or an offline fixture), never inferred and never
    AI-generated (Phase 18.1B §2/§20).
    """

    HUMAN_DECLARED = "human_declared"
    OFFLINE_FIXTURE = "offline_fixture"


class AccessBasis(str, Enum):
    """Declared basis of an authorization relationship (18.1B §7).

    Ownership and authorization are NOT collapsed: owner == authorized is NOT
    assumed. These bases let false-positive shapes (public/shared/role-based/
    admin/delegated) be represented explicitly instead of silently violating
    the four-state ownership matrix.
    """

    OWNER = "owner"
    SHARED = "shared"
    ROLE_BASED = "role_based"
    PUBLIC = "public"
    ADMINISTRATIVE = "administrative"
    DELEGATED = "delegated"
    UNKNOWN = "unknown"


class CrossPrincipalValidationStatus(str, Enum):
    """Deterministic statuses for cross-principal differential validation."""

    VALID = "valid"
    INVALID_MISSING_BASELINE = "invalid_missing_baseline"
    INVALID_MISSING_VARIANT = "invalid_missing_variant"
    INVALID_DUPLICATE_ROLES = "invalid_duplicate_roles"
    INVALID_AMBIGUOUS_ROLE = "invalid_ambiguous_role"
    INVALID_SAME_PRINCIPAL = "invalid_same_principal"
    INVALID_RESOURCE_CHANGED = "invalid_resource_changed"
    INVALID_SAME_PRINCIPAL_AND_RESOURCE_CHANGED = "invalid_same_principal_and_resource_changed"
    INVALID_FORBIDDEN_DIMENSION_CHANGED = "invalid_forbidden_dimension_changed"
    INVALID_PRINCIPAL_MISMATCH = "invalid_principal_mismatch"
    INVALID_CROSS_PROGRAM_RELATIONSHIP = "invalid_cross_program_relationship"
    INVALID_PROVENANCE = "invalid_provenance"
    SECRET_MATERIAL_REJECTED = "secret_material_rejected"


@dataclass(frozen=True)
class AuthorizationRelationship:
    """DECLARED (never inferred) authorization expectation for Principal → Resource.

    This is an offline EXPECTATION record, not proof: a HumanDeclaredAuthorization
    Expectation means "a human explicitly declares P is expected to be authorized
    for R", never "the application has independently proved it".

    ``access_basis`` keeps ownership separate from authorization (owner ==
    only-authorized is NOT assumed): PUBLIC/SHARED/ROLE_BASED/ADMINISTRATIVE/
    DELEGATED resources are representable without violating an ownership matrix.
    """

    principal_ref: str
    resource_ref: ResourceRef
    expected_outcome: AuthorizationOutcome
    relationship_source: RelationshipSource
    access_basis: AccessBasis = AccessBasis.UNKNOWN

    def __post_init__(self):
        if not isinstance(self.principal_ref, str) or not self.principal_ref.strip():
            raise AuthorizationDifferentialError(
                "principal_ref must be a non-empty string")
        if not isinstance(self.resource_ref, ResourceRef):
            raise AuthorizationDifferentialError(
                "resource_ref must be a ResourceRef with valid provenance")
        if not isinstance(self.expected_outcome, AuthorizationOutcome):
            raise AuthorizationDifferentialError(
                "expected_outcome must be an AuthorizationOutcome")
        if not isinstance(self.relationship_source, RelationshipSource):
            raise AuthorizationDifferentialError(
                "relationship_source must be a RelationshipSource "
                "(HUMAN_DECLARED or OFFLINE_FIXTURE) — AI-declared relationships "
                "do not exist")
        if not isinstance(self.access_basis, AccessBasis):
            raise AuthorizationDifferentialError(
                "access_basis must be an AccessBasis")
        _reject_secret_or_raise("relationship principal_ref", self.principal_ref)
        if self.principal_ref != UNAUTHENTICATED_PRINCIPAL_REF:
            _reject_secret_identity_ref_or_raise("relationship principal_ref",
                                                 self.principal_ref)

    @property
    def program_id(self) -> str:
        return self.resource_ref.program_id

    @property
    def key(self) -> Tuple[str, str]:
        """Deterministic (principal_ref, resource identity) key for the matrix."""
        return (self.principal_ref, self.resource_ref.url)


@dataclass(frozen=True)
class HumanDeclaredAuthorizationExpectation:
    """Offline representation of a HUMAN-declared authorization expectation.

    This is the Phase 18.1B answer to 'BASELINE AUTHORIZATION PROOF IS
    CURRENTLY MISSING' (Phase 18.0 §7): it represents the declaration, NOT a
    proof. It deliberately carries no verification field.
    """

    declaration_id: str
    relationship: AuthorizationRelationship

    def __post_init__(self):
        if not isinstance(self.declaration_id, str) or not self.declaration_id.strip():
            raise AuthorizationDifferentialError(
                "declaration_id must be a non-empty deterministic identifier")
        if self.relationship.relationship_source != RelationshipSource.HUMAN_DECLARED:
            raise AuthorizationDifferentialError(
                "HumanDeclaredAuthorizationExpectation requires a HUMAN_DECLARED "
                "relationship")


@dataclass(frozen=True)
class CrossPrincipalMatrix:
    """Immutable offline four-state baseline matrix (declared, not proven).

    Represents exactly the controlled ownership-sensitive fixture:

        Principal A -> Resource A = ALLOW
        Principal B -> Resource B = ALLOW
        Principal A -> Resource B = DENY
        Principal B -> Resource A = DENY

    All four relationships are REQUIRED (an incomplete matrix is rejected);
    duplicates and conflicting expectations for the same (principal, resource)
    are rejected; cross-program relationships are rejected. Future
    public/shared/role-based/delegated cases must be declared explicitly via
    AccessBasis rather than silently weakening this matrix.
    """

    program_id: str
    principal_a_ref: str
    principal_b_ref: str
    resource_a: ResourceRef
    resource_b: ResourceRef
    a_to_a: AuthorizationRelationship
    b_to_b: AuthorizationRelationship
    a_to_b: AuthorizationRelationship
    b_to_a: AuthorizationRelationship

    def __post_init__(self):
        if not isinstance(self.principal_a_ref, str) or not self.principal_a_ref.strip():
            raise AuthorizationDifferentialError("principal_a_ref is required")
        if not isinstance(self.principal_b_ref, str) or not self.principal_b_ref.strip():
            raise AuthorizationDifferentialError("principal_b_ref is required")
        if self.principal_a_ref == self.principal_b_ref:
            raise AuthorizationDifferentialError(
                "Principal A and Principal B must be distinct opaque references")
        for name, resource in (("resource_a", self.resource_a), ("resource_b", self.resource_b)):
            if not isinstance(resource, ResourceRef):
                raise AuthorizationDifferentialError(f"{name} must be a ResourceRef")
            if resource.program_id != self.program_id:
                raise AuthorizationDifferentialError(
                    f"{name} belongs to program {resource.program_id!r}, matrix "
                    f"program is {self.program_id!r} (cross-program relationships "
                    "are rejected)")
        expected_slots = (
            ("a_to_a", self.a_to_a, self.principal_a_ref, self.resource_a),
            ("b_to_b", self.b_to_b, self.principal_b_ref, self.resource_b),
            ("a_to_b", self.a_to_b, self.principal_a_ref, self.resource_b),
            ("b_to_a", self.b_to_a, self.principal_b_ref, self.resource_a),
        )
        seen: dict = {}
        for name, rel, want_principal, want_resource in expected_slots:
            if not isinstance(rel, AuthorizationRelationship):
                raise AuthorizationDifferentialError(
                    f"{name} must be an AuthorizationRelationship (missing "
                    "four-state entries are rejected)")
            if rel.principal_ref != want_principal:
                raise AuthorizationDifferentialError(
                    f"{name} principal mismatch: expected {want_principal!r}, "
                    f"got {rel.principal_ref!r}")
            if rel.resource_ref != want_resource:
                raise AuthorizationDifferentialError(
                    f"{name} resource mismatch: matrix slot binds a different "
                    "resource than declared")
            if rel.resource_ref.program_id != self.program_id:
                raise AuthorizationDifferentialError(
                    f"{name} crosses programs (rejected)")
            k = rel.key
            if k in seen:
                raise AuthorizationDifferentialError(
                    f"duplicate/conflicting relationship for {k[0]!r} -> "
                    f"{k[1]!r}: {seen[k]} vs {rel.expected_outcome.value}")
            seen[k] = rel.expected_outcome.value

    def relationship_for(self, principal_ref: str, resource: ResourceRef) -> Optional[AuthorizationRelationship]:
        """Deterministic lookup of the declared relationship for P -> R."""
        for rel in (self.a_to_a, self.b_to_b, self.a_to_b, self.b_to_a):
            if rel.principal_ref == principal_ref and rel.resource_ref == resource:
                return rel
        return None


def validate_cross_principal_differential(
    dimensions: DifferentialDimensions,
    baseline: DifferentialSide,
    variant: DifferentialSide,
    matrix: Optional[CrossPrincipalMatrix] = None,
) -> Tuple[CrossPrincipalValidationStatus, str]:
    """Deterministically validate a CROSS-PRINCIPAL differential pair.

    Invariant (18.1B §11/§12): baseline and variant MUST share EXACTLY THE SAME
    resource and all identical dimensions; ONLY principal_ref (and its opaque
    credential_ref consequence) may differ. A pair where BOTH principal AND
    resource changed (A->R_A vs B->R_B) is explicitly INVALID — it is not a
    differential.

    Fail-closed, no normalization, no repair.
    """
    # Role integrity (reuse 18.1A conventions)
    if baseline.role != DifferentialRole.BASELINE:
        return (CrossPrincipalValidationStatus.INVALID_MISSING_BASELINE,
                "baseline side does not carry role BASELINE")
    if variant.role != DifferentialRole.VARIANT:
        return (CrossPrincipalValidationStatus.INVALID_MISSING_VARIANT,
                "variant side does not carry role VARIANT")
    if baseline.auth_state != AuthenticationState.AUTHENTICATED \
            or variant.auth_state != AuthenticationState.AUTHENTICATED:
        # Cross-principal mode tests authenticated principals A vs B
        return (CrossPrincipalValidationStatus.INVALID_AMBIGUOUS_ROLE,
                "cross-principal differential requires AUTHENTICATED sides "
                "(authentication-state differentials use validate_differential_pair)")

    # Same principal on both sides = no cross-principal differential
    if baseline.principal_ref == variant.principal_ref:
        return (CrossPrincipalValidationStatus.INVALID_SAME_PRINCIPAL,
                f"baseline and variant share principal {baseline.principal_ref!r}")

    # THE CRITICAL ANTI-CROSS-RESOURCE RULE: in cross-principal mode the sides
    # cannot carry different resources at all — a pair is built over ONE shared
    # DifferentialDimensions whose resource_ref is identical for both sides.
    # The historic mistake (A->R_A vs B->R_B) therefore cannot be represented
    # as a pair; it is two unrelated dimensions objects. Detect and name it:
    # if a caller attempted two different resources, they are not part of this
    # spec, so the only representable mistake is a matrix whose resource differs
    # from the pair's resource.
    if matrix is not None:
        resource = dimensions.resource_ref
        rel_b = matrix.relationship_for(baseline.principal_ref, resource)
        rel_v = matrix.relationship_for(variant.principal_ref, resource)
        if rel_b is None and rel_v is None:
            return (CrossPrincipalValidationStatus.INVALID_RESOURCE_CHANGED,
                    "neither side's principal has a declared relationship to the "
                    "pair's resource (the classic A->R_A vs B->R_B mistake is "
                    "not a differential; both principal AND resource would differ)")
        if rel_b is None or rel_v is None:
            return (CrossPrincipalValidationStatus.INVALID_RESOURCE_CHANGED,
                    "one side's principal has no declared relationship to the "
                    "pair's shared resource (resource must remain identical)")

    # credential_ref semantics: opaque metadata only; may differ ONLY because
    # the principal differs; UNAUTHENTICATED-style canonical refs are invalid here.
    if baseline.principal_ref == UNAUTHENTICATED_PRINCIPAL_REF or \
            variant.principal_ref == UNAUTHENTICATED_PRINCIPAL_REF:
        return (CrossPrincipalValidationStatus.INVALID_PRINCIPAL_MISMATCH,
                "cross-principal differential requires distinct authenticated "
                "principal references")
    if baseline.credential_ref and variant.credential_ref \
            and baseline.credential_ref == variant.credential_ref:
        return (CrossPrincipalValidationStatus.INVALID_PRINCIPAL_MISMATCH,
                "distinct principals cannot share the same credential_ref")

    return (CrossPrincipalValidationStatus.VALID,
            "single-dimension cross-principal differential: "
            f"{baseline.principal_ref} -> {variant.principal_ref} on identical resource")


@dataclass(frozen=True)
class CrossPrincipalObservation:
    """Offline model-level cross-principal observation (18.1B §15).

    Records which principal, which resource, which role, and the observed
    conceptual outcome. NEVER a vulnerability confirmation: an observed
    A -> R_B = ALLOW with a DENY expectation is an 'authorization differential
    observation' and nothing more (no ownership proof, no content evidence
    requirement met, no assessment integration in 18.1B).
    """

    differential_pair_id: str
    differential_role: DifferentialRole
    principal_ref: str
    resource_ref: ResourceRef
    expected_outcome: AuthorizationOutcome
    observed_outcome: AuthorizationOutcome
    observed_content: ContentEvidenceClass = ContentEvidenceClass.NO_CONTENT_EVIDENCE

    @property
    def expectation_violated(self) -> bool:
        """True when observed contradicts the DECLARED expectation.

        This is a model-level flag for future phases; in 18.1B it is not
        connected to any assessment engine and must never be read as
        CONFIRMED/IDOR/BOLA.
        """
        return (self.expected_outcome != AuthorizationOutcome.UNKNOWN
                and self.observed_outcome != AuthorizationOutcome.UNKNOWN
                and self.expected_outcome != self.observed_outcome)
