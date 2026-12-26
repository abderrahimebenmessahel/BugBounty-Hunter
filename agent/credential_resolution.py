"""Phase 18.7: Credential-Resolution Architecture — offline boundary layer.

Design (Phase 18.7 §4-§12), implemented ONLY where provably safe offline:

    BIND (18.2) -> WAIT -> GATES (attested: approval, scope, differential,
    expectation, execution trust, pair budget, credential binding)
    -> RESOLVE (LAST) -> BUILD REQUEST (constrained transport representation)
    -> [FUTURE: DISPATCH] -> SUPPRESS RESPONSE (18.4 policy)
    -> DESTROY/CONSUME (18.2 forward lifecycle)

Components:

- ExecutionCredentialContext: immutable, serializable-safe context binding
  (program_id, test_case_id, principal_ref, credential_ref,
  operation_category, resource_url, differential_pair_id, role). Contains NO
  raw credential material, ever.
- CredentialSource / CredentialMaterialHandle: the value carrier. The handle
  is the NARROWEST possible execution-context object: process-local,
  non-serializable (to_dict/to_json/JSON dump refused), repr/str SAFE
  (redacted placeholder), explicitly disposable, short-lived. Python cannot
  guarantee physical memory erasure — this layer claims EXPOSURE MINIMIZATION
  only.
- CredentialResolver: accepts ONLY (context, source). Verifies the full 18.2
  triple binding (program/test_case/principal) + lifecycle (ACTIVE only)
  through the CredentialCapabilityStore, requires the context to be
  gate-certified (attestation set by the caller AFTER all gates), then
  invokes the source exactly once. Unknown/wrong-binding/non-ACTIVE refs and
  uncertified contexts FAIL CLOSED. The resolver NEVER performs/authorizes
  requests, never mints provenance, never produces EXECUTION_AUTHORIZED.
- CredentialTransportMaterial: the constrained request-representation
  (BEARER_TOKEN only in 18.7 — minimum viable type; other 18.2 types exist
  as enum members but have NO construction rule and fail closed). Fixed
  construction rule per type; no free-form header/cookie names; AI-selected
  header names are structurally impossible (the name is derived from the
  type). Non-serializable, redacted repr/str, disposable.
- GateCertification: the ordering mechanism (§4/§21-§23). A context carries
  NO certification at construction; certify_gates() stamps the six gate
  attestations immutably; resolve() refuses uncertified contexts. This makes
  "resolver called before approval/scope/differential/trust/budget" a
  structural impossibility in tests 44-48.

Deliberately absent (future phases): HTTP dispatch, real credential sources,
secret-store adapters. The synthetic source in tests supplies sentinel values
only (SYNTHETIC_SECRET_ONLY_FOR_TESTING); production source 'HUMAN_SUPPLIED'
is declared but has NO implementation here.

Exception/logging posture (§16-§17, audit-verified): the adapter embeds
str(e) into status_rationale (http_get_evidence_adapter.py L413/431/518) and
logging_._redact is regex-only (covers api_key/token/password/secret/bearer
patterns but NOT 'Authorization: ...' / 'Cookie: ...' shapes). Therefore
credential-bearing execution MUST use fixed-format reporting:
`safe_execution_error()` emits category + exception class name only;
`safe_log_record()` emits only ref/ids/role/outcome. Both are implemented
here and tested; production adapter wiring remains future work (B1 stays
wiring-blocked exactly as 18.6 documented).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Dict, Optional, Tuple

from agent.credential_boundary import (
    CredentialBoundaryError,
    CredentialCapabilityStore,
    CredentialStatus,
    CredentialType,
)
from agent.differential_execution_readiness import (
    EvidenceMode,
    filter_response_evidence,
    policy_for_request,
    suppressed_exception_text,
)


class CredentialResolutionError(ValueError):
    """Fail-closed credential-resolution violation.

    Messages NEVER contain secret material; where a caller-supplied value
    could be secret-shaped, the message is the fixed constant
    SECRET_MATERIAL_REJECTED.
    """

    SECRET_MATERIAL_REJECTED = "SECRET_MATERIAL_REJECTED"


# =============================================================================
# Credential source model (§5)
# =============================================================================

class CredentialSourceKind(str, Enum):
    """Allowed conceptual credential sources.

    HUMAN_SUPPLIED is declared as the production source kind but has NO
    implementation in 18.7 (no constructor that obtains real secrets).
    EXTERNAL_SECRET_STORE is a future-capability marker only.
    There is NO AI/guessed/discovered/scraped member — those sources are
    structurally unrepresentable.
    """

    HUMAN_SUPPLIED = "human_supplied"                  # future implementation
    EXTERNAL_SECRET_STORE = "external_secret_store"    # future capability only
    SYNTHETIC_TEST = "synthetic_test"                  # offline tests ONLY


class CredentialTransportType(str, Enum):
    """Constrained transport representations (§11).

    Only BEARER_TOKEN has a construction rule in 18.7 (minimum viable type
    for the first controlled differential). The other members mirror the 18.2
    metadata enum but have NO construction rule: build_transport_material
    fails closed for them.
    """

    BEARER_TOKEN = "bearer_token"
    COOKIE_SESSION = "cookie_session"        # no construction rule yet
    API_KEY = "api_key"                      # no construction rule yet
    BASIC_AUTH = "basic_auth"                # no construction rule yet
    OTHER_SESSION_CAPABILITY = "other"       # no construction rule yet


# =============================================================================
# Execution credential context (§9)
# =============================================================================

@dataclass(frozen=True)
class GateCertification:
    """Immutable record of the six pre-resolution gate attestations (§4).

    Attestations are supplied by the CALLER after each gate passes — the
    resolver never self-certifies. A missing/False attestation makes the
    context uncertified and resolution impossible.
    """

    human_approval: bool
    scope_validation: bool
    differential_validation: bool
    authorization_expectation: bool
    execution_trust: bool
    pair_budget_slot: bool
    credential_binding: bool

    @property
    def complete(self) -> bool:
        return all((
            self.human_approval, self.scope_validation,
            self.differential_validation, self.authorization_expectation,
            self.execution_trust, self.pair_budget_slot,
            self.credential_binding,
        ))

    def to_safe_dict(self) -> dict:
        return {
            "human_approval": self.human_approval,
            "scope_validation": self.scope_validation,
            "differential_validation": self.differential_validation,
            "authorization_expectation": self.authorization_expectation,
            "execution_trust": self.execution_trust,
            "pair_budget_slot": self.pair_budget_slot,
            "credential_binding": self.credential_binding,
        }


@dataclass(frozen=True)
class ExecutionCredentialContext:
    """Minimum execution context (§9): identifiers only, NEVER a value.

    Immutable; safe to serialize (to_safe_dict), safe to repr, contains no
    secret channel. Carries no certification until certify_gates() returns a
    certified copy.
    """

    program_id: str
    test_case_id: str
    principal_ref: str
    credential_ref: Optional[str]
    operation_category: str
    resource_url: str
    differential_pair_id: str
    role: str  # "baseline" | "variant"
    _certification: Optional[GateCertification] = field(default=None, repr=False)

    def __post_init__(self):
        for f in ("program_id", "test_case_id", "principal_ref",
                  "operation_category", "resource_url",
                  "differential_pair_id", "role"):
            v = getattr(self, f)
            if not isinstance(v, str) or not v.strip():
                raise CredentialResolutionError(
                    f"{f} must be a non-empty string")
        if self.role not in ("baseline", "variant"):
            raise CredentialResolutionError("role must be baseline|variant")
        if self.credential_ref is not None and (
                not isinstance(self.credential_ref, str)
                or not self.credential_ref.strip()):
            raise CredentialResolutionError(
                "credential_ref, when present, must be a non-empty opaque reference")
        if self._certification is not None and not isinstance(
                self._certification, GateCertification):
            raise CredentialResolutionError(
                "_certification must be a GateCertification")

    @property
    def certification(self) -> Optional[GateCertification]:
        return self._certification

    @property
    def injects_credential(self) -> bool:
        return self.credential_ref is not None

    def certify_gates(self, certification: GateCertification) -> "ExecutionCredentialContext":
        """Return a certified copy (immutable; the original is untouched).

        Certification is a REPLACEMENT operation, not a mutation, so ordering
        is auditable: a context either carries a complete certification or it
        cannot reach resolution.
        """
        if not isinstance(certification, GateCertification):
            raise CredentialResolutionError("certification must be a GateCertification")
        return replace(self, _certification=certification)

    def to_safe_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "test_case_id": self.test_case_id,
            "principal_ref": self.principal_ref,
            "credential_ref": self.credential_ref,
            "operation_category": self.operation_category,
            "resource_url": self.resource_url,
            "differential_pair_id": self.differential_pair_id,
            "role": self.role,
            "certified": bool(self._certification and self._certification.complete),
        }

    def __repr__(self) -> str:  # redaction-safe by construction (ids only)
        return (f"ExecutionCredentialContext(program={self.program_id!r}, "
                f"test_case={self.test_case_id!r}, principal={self.principal_ref!r}, "
                f"credential_ref={self.credential_ref!r}, op={self.operation_category!r}, "
                f"role={self.role!r}, certified={bool(self._certification and self._certification.complete)})")

    __str__ = __repr__


# =============================================================================
# Ephemeral credential material handle (§7)
# =============================================================================

class CredentialMaterialHandle:
    """Narrowest value carrier: process-local, short-lived, disposable.

    Guarantees (exposure minimization — Python cannot erase memory):
    - repr/str NEVER reveal the value (fixed placeholder);
    - serialization is REFUSED (to_dict/json dumps via default= raise;
      iterating its __iter__ yields no value);
    - equality/comparison ignore the value;
    - the value is readable exactly once via take(); afterwards the handle is
      BURNED and every later take() fails closed;
    - dispose() burns immediately; burn() is idempotent.

    The handle is NOT a container for collections of secrets: it holds one
    value (the resolved material string).
    """

    _REDACTED = "[CREDENTIAL_MATERIAL_REDACTED]"

    def __init__(self, *, value: str, source_kind: CredentialSourceKind,
                 transport_type: CredentialTransportType):
        if not isinstance(value, str) or not value:
            raise CredentialResolutionError(
                CredentialResolutionError.SECRET_MATERIAL_REJECTED)
        self._value: Optional[str] = value
        self._source_kind = source_kind
        self._transport_type = transport_type
        self._burned = False

    @property
    def source_kind(self) -> CredentialSourceKind:
        return self._source_kind

    @property
    def transport_type(self) -> CredentialTransportType:
        return self._transport_type

    @property
    def burned(self) -> bool:
        return self._burned

    def take(self) -> str:
        """Single-read access; burns the handle. Later takes fail closed."""
        if self._burned or self._value is None:
            raise CredentialResolutionError(
                "credential material already burned (single-read handle)")
        value = self._value
        self._value = None
        self._burned = True
        return value

    def dispose(self) -> None:
        """Explicit disposal (idempotent)."""
        self._value = None
        self._burned = True

    burn = dispose  # §4 lifecycle naming

    def __repr__(self) -> str:
        return (f"CredentialMaterialHandle(source={self._source_kind.value!r}, "
                f"transport={self._transport_type.value!r}, burned={self._burned}, "
                f"value={self._REDACTED})")

    __str__ = __repr__

    # serialization refusal ---------------------------------------------------
    def to_dict(self):  # noqa: D102 - method exists to be refused
        raise CredentialResolutionError(
            "credential material is non-serializable")

    to_json = to_dict

    def __iter__(self):
        # iterating must not leak the value into json.dumps(default=...) paths
        return iter(())

    def __deepcopy__(self, memo):  # non-copyable where practical
        raise CredentialResolutionError(
            "credential material is non-copyable")

    def __copy__(self, memo=None):
        raise CredentialResolutionError(
            "credential material is non-copyable")


# =============================================================================
# Credential resolver (§8)
# =============================================================================

class CredentialResolver:
    """Gate-ordered resolver: context certification + 18.2 binding check +
    single source invocation. NOTHING else.

    The resolver:
    - accepts ONLY (context, source);
    - refuses uncertified contexts (gate order is structural, §21);
    - verifies the 18.2 triple binding and ACTIVE lifecycle through the store
      (unknown/wrong program/test_case/principal, REVOKED/EXPIRED/CONSUMED/
      INVALID all fail closed), WITHOUT consuming (resolve-only mode here:
      consumption/revocation is the caller's post-evidence lifecycle step;
      the resolver's own consumption policy is expose_minimal — it does not
      mutate the store);
    - unauthenticated contexts (credential_ref None) NEVER resolve;
    - returns a CredentialMaterialHandle (single-read, disposable) — never a
      bare string, never a dict, never anything serializable;
    - performs NO requests, opens NO sockets, mints NO provenance, produces
      NO EXECUTION_AUTHORIZED, and grants NO authorization.
    """

    def __init__(self, store: CredentialCapabilityStore):
        self._store = store

    def resolve(self, context: ExecutionCredentialContext,
                source) -> CredentialMaterialHandle:
        """Resolve the context's credential via `source` (any callable
        (context) -> str). Fail-closed on every mismatch; single invocation
        per successful resolve."""
        if not isinstance(context, ExecutionCredentialContext):
            raise CredentialResolutionError("context must be an ExecutionCredentialContext")
        cert = context.certification
        if cert is None or not cert.complete:
            raise CredentialResolutionError(
                "context is not gate-certified: resolution is the LAST step "
                "after approval, scope, differential, expectation, execution "
                "trust, pair-budget and credential-binding gates")
        if context.credential_ref is None:
            raise CredentialResolutionError(
                "unauthenticated context (credential_ref None) never resolves "
                "credential material")
        # UNAUTHENTICATED principal can never hold a credential (18.1A rule).
        if context.principal_ref == "unauthenticated":
            raise CredentialResolutionError(
                "unauthenticated principal never resolves credential material")
        # 18.2 binding + lifecycle verification (metadata-only read path; the
        # store's one-shot resolve_for_execution would CONSUME, which is a
        # post-evidence lifecycle action — the resolver reads instead).
        cap = self._store.capability_of(context.credential_ref)
        if cap is None:
            raise CredentialResolutionError(
                "unknown credential_ref (no fallback credential exists)")
        if cap.program_id != context.program_id:
            raise CredentialResolutionError(
                "credential bound to a different program (cross-program use rejected)")
        if cap.test_case_id != context.test_case_id:
            raise CredentialResolutionError(
                "credential bound to a different test case (cross-test use rejected)")
        if cap.principal_ref != context.principal_ref:
            raise CredentialResolutionError(
                "credential bound to a different principal (cross-principal confusion rejected)")
        status = self._store.status_of(context.credential_ref)
        if status is not CredentialStatus.ACTIVE:
            raise CredentialResolutionError(
                f"credential_ref is {status.value if status else 'unknown'} "
                "(only ACTIVE credentials resolve)")
        # Source invocation (exactly once per successful resolve).
        try:
            value = source(context)
        except CredentialResolutionError:
            raise
        except Exception as exc:  # source failure: fixed-format, no text echo
            raise CredentialResolutionError(
                f"credential source failed ({type(exc).__name__})")
        if not isinstance(value, str) or not value:
            raise CredentialResolutionError(
                "credential source returned no usable material")
        return CredentialMaterialHandle(
            value=value, source_kind=source.source_kind,  # type: ignore[attr-defined]
            transport_type=_transport_for_capability(cap.credential_type))


def _transport_for_capability(cred_type: CredentialType) -> CredentialTransportType:
    """Deterministic 18.2-metadata -> transport mapping (known members only)."""
    mapping = {
        CredentialType.BEARER_TOKEN: CredentialTransportType.BEARER_TOKEN,
        CredentialType.COOKIE_SESSION: CredentialTransportType.COOKIE_SESSION,
        CredentialType.API_KEY: CredentialTransportType.API_KEY,
        CredentialType.BASIC_AUTH: CredentialTransportType.BASIC_AUTH,
        CredentialType.OTHER_SESSION_CAPABILITY:
            CredentialTransportType.OTHER_SESSION_CAPABILITY,
    }
    return mapping[cred_type]


# =============================================================================
# Constrained transport representation (§10-§11)
# =============================================================================

@dataclass(frozen=True)
class CredentialTransportMaterial:
    """Deterministic request-representation for ONE credential type.

    18.7 implemented BEARER_TOKEN only (minimum viable).  BASIC_AUTH is added
    for server-to-server APIs whose documented scheme is HTTP Basic with a
    known username:password pair (Privy: app id as username, app secret as
    password).  Both rules keep the 18.7 invariant: the header name is a
    fixed module constant ('Authorization'), the value scheme is fixed
    ('Bearer ' / 'Basic '), so neither AI nor caller selects a header name.
    Building material for any other transport type STILL FAILS CLOSED (no
    speculative implementations). Contains the raw value — therefore
    non-serializable, redacted repr/str, single-take, disposable (same
    discipline as the handle).
    """

    transport_type: CredentialTransportType
    header_name: str
    header_value: str
    _consumed: bool = field(default=False, repr=False)

    def __post_init__(self):
        if self.transport_type is CredentialTransportType.BEARER_TOKEN:
            if self.header_name != "Authorization" or not self.header_value.startswith("Bearer "):
                raise CredentialResolutionError(
                    "transport material violates the fixed BEARER construction rule")
        elif self.transport_type is CredentialTransportType.BASIC_AUTH:
            # The BASIC rule: 'Authorization: Basic <base64>', where the
            # payload is a caller-supplied 'username:password' string the
            # credential path already resolved through the same one-take
            # source as the Bearer value.  The header name and scheme prefix
            # remain fixed; only the encoded payload varies, so no caller or
            # AI ever selects a header name.
            if self.header_name != "Authorization" or not self.header_value.startswith("Basic "):
                raise CredentialResolutionError(
                    "transport material violates the fixed BASIC construction rule")
        elif self.transport_type is CredentialTransportType.COOKIE_SESSION:
            # The COOKIE rule: 'Cookie: <value>' with the whole value sent
            # verbatim.  The header name is a fixed module constant, so no
            # caller or AI selects it; the value is a session credential
            # whose shape is neither a username:password pair nor a bearer
            # token, which is exactly what a browser sends.
            if self.header_name != "Cookie" or not self.header_value:
                raise CredentialResolutionError(
                    "transport material violates the fixed COOKIE construction rule")
        else:
            # ``!r`` not ``.value``: an unrecognised transport type is not
            # guaranteed to be an enum member, and reaching for ``.value``
            # there raised AttributeError inside the message -- an ugly crash
            # instead of the fixed-format refusal this layer promises.
            raise CredentialResolutionError(
                f"no construction rule for transport type "
                f"{self.transport_type!r} (fail-closed; no speculative "
                "implementations)")
    def take(self) -> Tuple[str, str]:
        """Single-read (header_name, header_value); burns the material."""
        if self._consumed:
            raise CredentialResolutionError(
                "transport material already consumed (single-read)")
        object.__setattr__(self, "_consumed", True)
        return self.header_name, self.header_value

    @property
    def consumed(self) -> bool:
        return self._consumed

    def dispose(self) -> None:
        object.__setattr__(self, "_consumed", True)
        object.__setattr__(self, "header_value", "")

    def __repr__(self) -> str:
        return (f"CredentialTransportMaterial(type={self.transport_type.value!r}, "
                f"header={self.header_name!r}, value=[CREDENTIAL_MATERIAL_REDACTED], "
                f"consumed={self._consumed})")

    __str__ = __repr__

    def to_dict(self):
        raise CredentialResolutionError("transport material is non-serializable")

    to_json = to_dict

    def __iter__(self):
        return iter(())


def build_transport_material(handle: CredentialMaterialHandle) -> CredentialTransportMaterial:
    """Deterministic handle -> transport material (consumes the handle).

    Fixed rules, one per implemented transport type — no free-form header
    names exist in this layer:

    BEARER_TOKEN   value -> 'Bearer ' + value
    BASIC_AUTH     value ('username:password') -> 'Basic ' + base64(value)

    Every other transport type fails closed (no speculative implementations).
    """
    raw = handle.take()  # single-read: handle is burned afterwards
    if handle.transport_type is CredentialTransportType.BEARER_TOKEN:
        return CredentialTransportMaterial(
            transport_type=handle.transport_type,
            header_name="Authorization",
            header_value="Bearer " + raw,
        )
    if handle.transport_type is CredentialTransportType.BASIC_AUTH:
        # For HTTP Basic the credential path resolves the full
        # 'username:password' payload through the same one-take source as the
        # Bearer value; this layer only fixes the header name and scheme and
        # encodes it.  Treating the whole payload as secret is fail-safe: an
        # over-redacted preview costs nothing, a leaked one does.
        import base64
        encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        return CredentialTransportMaterial(
            transport_type=handle.transport_type,
            header_name="Authorization",
            header_value="Basic " + encoded,
        )
    if handle.transport_type is CredentialTransportType.COOKIE_SESSION:
        # A session cookie travels as ``Cookie: <value>``, exactly as the
        # browser sends it.  The whole value is the secret (it carries the
        # session identity), so the same over-redaction applies as Basic:
        # an over-redacted preview costs nothing, a leaked one does.
        return CredentialTransportMaterial(
            transport_type=handle.transport_type,
            header_name="Cookie",
            header_value=raw)
    # raw is already taken and burned; nothing further to clean up here
    raise CredentialResolutionError(
        f"no construction rule for transport type "
        f"{handle.transport_type.value!r} (fail-closed)")


# =============================================================================
# Safe reporting (§16-§17) — fixed-format, never str(exception)
# =============================================================================

_SAFE_ERROR_CATEGORIES = frozenset({
    "timeout", "connection", "transport", "resolution", "validation", "unknown",
})


def safe_execution_error(category: str, exc: Optional[BaseException] = None) -> str:
    """Fixed-format credential-path error representation.

    Never embeds str(exception); category must be one of the known fixed
    categories; the exception contributes ONLY its class name.
    """
    if category not in _SAFE_ERROR_CATEGORIES:
        category = "unknown"
    exc_name = type(exc).__name__ if exc is not None else ""
    return f"EXECUTION_ERROR[{category}]" + (f" ({exc_name})" if exc_name else "")


def safe_log_record(*, program_id: str, test_case_id: str, principal_ref: str,
                    credential_ref: Optional[str], differential_pair_id: str,
                    role: str, outcome: str) -> dict:
    """Credential-bearing execution log record: identifiers + outcome only.

    Exactly the fields §17 permits (credential_ref is the opaque reference,
    not a value); no message, headers, cookies, exception text, URLs, or
    bodies.
    """
    return {
        "program_id": program_id,
        "test_case_id": test_case_id,
        "principal_ref": principal_ref,
        "credential_ref": credential_ref,
        "differential_pair_id": differential_pair_id,
        "role": role,
        "outcome": outcome,
    }


# Re-export the 18.4 suppression helpers under this module's vocabulary so the
# future authenticated executor has ONE import point for the response path.
apply_response_suppression = filter_response_evidence
select_evidence_mode = policy_for_request
safe_exception_text = suppressed_exception_text
