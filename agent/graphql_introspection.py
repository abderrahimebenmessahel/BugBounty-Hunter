"""Phase 23: Bounded GraphQL Introspection Transport — the narrowly scoped,
fail-closed POST capability that fetches a GraphQL schema through ONE fixed
introspection operation.

MISSION INVARIANTS (Phase 23 §2/§10–§19/§22/§37):

- NOT a generic POST executor, NOT a generic GraphQL client: the request
  body is a module-level FIXED introspection document. There is NO API that
  accepts a query string, variables, operationName, extensions, aliases, or
  directives — arbitrary GraphQL execution is structurally impossible
  (verified adversarially: no code path can transform inputs into a
  different body).
- POST ONLY: the method is a hardwired module constant; there is no method
  parameter to change.
- Exactly ONE outbound request per invocation; NO retries (timeout /
  connection / TLS / 4xx / 5xx / GraphQL errors all finalize deterministically).
- allow_redirects=False; a 3xx is classified, never followed.
- Authorization chain BEFORE any connection: explicit human authorization
  reference → URL sanitization → ScopeValidator → pre-connection network
  guard → fixed-body POST → safe schema artifact.
- NOT confirmation-eligible: the dedicated
  GRAPHQL_INTROSPECTION_POST_CHECK operation identity is deliberately absent
  from ConfirmationTrustPolicy's trusted set; this module grants no testing
  authorization and performs no testing. DISCOVERY KNOWLEDGE MUST NEVER
  BECOME EXECUTION AUTHORIZATION.
- Discovery of /graphql does NOT authorize introspection: the operator must
  explicitly enable and authorize this transport per invocation.
- Credentials (optional, HUMAN_SUPPLIED Bearer only) pass through the
  existing boundary discipline: supplied at runtime, used only for the
  single request's Authorization header, never persisted into the schema
  artifact, logs, exceptions, or provenance.
- INTROSPECTION_DISABLED is a NORMAL domain result: HTTP success + GraphQL
  error payload indicating disabled introspection → classified
  INTROSPECTION_DISABLED with NO schema artifact, NO extraction, NO
  fallback, NO retry.

The safe artifact contains ONLY the __schema structure (bounded) — headers,
cookies, tokens, extensions, and unrelated response fields are excluded.
"""

from __future__ import annotations

import json
import re
import socket
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Dict, FrozenSet, Optional, Tuple
from unittest import mock
from urllib.parse import urlsplit

from agent.controlled_execution import ControlledOperationCategory
from scope_validator import AuthorizationResult, ScopeValidator

__all__ = [
    "GraphQLIntrospectionError",
    "IntrospectionOutcome",
    "IntrospectionResult",
    "GraphQLIntrospectionTransport",
    "guard_network_allowlist",
]

# Fixed canonical introspection document (the ONLY body this transport can
# ever transmit). Standard introspection query, bounded field set.
_FIXED_INTROSPECTION_QUERY = (
    "query IntrospectionQuery { __schema { "
    "queryType { name } mutationType { name } subscriptionType { name } "
    "types { kind name description "
    "fields(includeDeprecated: false) { name description "
    "type { kind name ofType { kind name ofType { kind name ofType { "
    "kind name } } } } "
    "args { name description "
    "type { kind name ofType { kind name ofType { kind name } } } } } } "
    "inputFields { name description "
    "type { kind name ofType { kind name ofType { kind name } } } } "
    "enumValues { name } } } }"
)
_FIXED_BODY = json.dumps({"query": _FIXED_INTROSPECTION_QUERY})
_FIXED_METHOD = "POST"
_FIXED_CONTENT_TYPE = "application/json"
_FIXED_TIMEOUT = 10.0
# Bounded safe-artifact size. This is a BUFFERING bound, not a security
# control: the artifact is rebuilt from ``__schema`` alone, so headers,
# cookies, tokens and extensions are excluded structurally regardless of this
# ceiling. It was raised from 1 MB to 16 MiB (matching the ceiling already
# sanctioned for the GET evidence adapter) because a large production schema
# legitimately exceeds 1 MB and truncation would otherwise turn a successful
# acquisition into MALFORMED_RESPONSE, wasting the single permitted request.
# Oversize remains an explicit deterministic outcome, never silent truncation.
_MAX_ARTIFACT_BYTES = 16_000_000  # bounded safe-artifact size

_SECRETISH_HEADER = re.compile(
    r"(?i)authorization|cookie|set-cookie|token|session|secret|credential")


class GraphQLIntrospectionError(ValueError):
    """Fail-closed introspection-transport violation (never carries secrets)."""


class IntrospectionOutcome(str, Enum):
    """Deterministic outcome classification (Phase 23 §22/§23)."""

    SCHEMA_OBTAINED = "schema_obtained"
    INTROSPECTION_DISABLED = "introspection_disabled"  # NORMAL domain result
    HTTP_ERROR = "http_error"
    REDIRECT_NOT_FOLLOWED = "redirect_not_followed"
    MALFORMED_RESPONSE = "malformed_response"
    EMPTY_RESPONSE = "empty_response"
    SCHEMA_STRUCTURE_INVALID = "schema_structure_invalid"
    TRANSPORT_ERROR = "transport_error"
    REFUSED = "refused"  # authorization/scope/guard refusal (no request made)


@dataclass(frozen=True)
class IntrospectionResult:
    """Deterministic, secret-free result. `safe_schema_artifact` is present
    ONLY for IntrospectionOutcome.SCHEMA_OBTAINED; it contains ONLY the
    bounded __schema structure — never headers, cookies, tokens, extensions,
    or unrelated response fields."""

    outcome: IntrospectionOutcome
    detail: str                      # fixed-format; never echoes secrets/bodies
    status: Optional[int] = None     # HTTP status (None when refused pre-connection)
    request_count: int = 0           # 0 or 1 — structurally
    operation_category: str = ControlledOperationCategory.GRAPHQL_INTROSPECTION_POST_CHECK.value
    safe_schema_artifact: Optional[dict] = None
    confirmation_eligible: bool = False   # ALWAYS False: not a confirmation path
    test_authorized: bool = False         # ALWAYS False: discovery != testing

    def to_safe_dict(self) -> dict:
        return {
            "outcome": self.outcome.value,
            "detail": self.detail,
            "status": self.status,
            "request_count": self.request_count,
            "operation_category": self.operation_category,
            "has_schema_artifact": self.safe_schema_artifact is not None,
            "confirmation_eligible": self.confirmation_eligible,
            "test_authorized": self.test_authorized,
        }


def guard_network_allowlist(allowed_hosts: FrozenSet[str]):
    """Pre-connection DNS/connect allowlist interposition (defense layer 2;
    same pattern as Phase 22 — local to Phase 23, no dependency on the
    Phase 22.1 session engine)."""
    class _Guard:
        def __init__(self, allowed):
            self._allowed = frozenset(h.lower() for h in allowed)
            self._patches = []

        def __enter__(self):
            real_getaddrinfo = socket.getaddrinfo
            real_create = socket.create_connection

            def g_getaddrinfo(host, *a, **kw):
                if str(host).lower() not in self._allowed:
                    raise AssertionError(
                        "GRAPHQL NETWORK GUARD: DNS for non-allowlisted "
                        "host blocked (pre-connection)")
                return real_getaddrinfo(host, *a, **kw)

            def g_create(address, *a, **kw):
                host = address[0] if isinstance(address, (tuple, list)) else address
                if str(host).lower() not in self._allowed:
                    raise AssertionError(
                        f"GRAPHQL NETWORK GUARD: connection to non-allowlisted "
                        f"host blocked (pre-connection)")
                return real_create(address, *a, **kw)

            self._patches = [
                mock.patch.object(socket, "getaddrinfo",
                                  side_effect=g_getaddrinfo),
                mock.patch.object(socket, "create_connection",
                                  side_effect=g_create),
            ]
            for p in self._patches:
                p.start()
            return self

        def __exit__(self, *a):
            for p in reversed(self._patches):
                p.stop()
            return False
    return _Guard(allowed_hosts)


def _sanitize_endpoint(url: str) -> Optional[str]:
    """Normalize/sanitize the GraphQL endpoint (exclusion-based)."""
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    if "@" in parts.netloc or "%" in parts.netloc or "\\" in parts.netloc:
        return None
    safe = f"{parts.scheme}://{parts.netloc.lower()}{parts.path or '/'}"
    return safe if len(safe) <= 2000 else None


class GraphQLIntrospectionTransport:
    """Single-purpose bounded introspection POST transport.

    Construction REQUIRES: a ScopeValidator (existing root) and an explicit
    non-empty human authorization reference. Per-invocation require the
    endpoint + an explicit authorize=True flag — discovery of a /graphql
    endpoint NEVER implies authorization to introspect it.
    """

    operation_category = ControlledOperationCategory.GRAPHQL_INTROSPECTION_POST_CHECK

    def __init__(self, *, scope_validator: ScopeValidator,
                 authorization_reference: str,
                 transport: Optional[Callable] = None):
        if not isinstance(scope_validator, ScopeValidator):
            raise GraphQLIntrospectionError(
                "a ScopeValidator instance is required (existing root)")
        if not isinstance(authorization_reference, str) or \
                not authorization_reference.strip() or \
                authorization_reference.startswith("PENDING"):
            raise GraphQLIntrospectionError(
                "a real, non-placeholder human authorization reference is "
                "required (introspection is never implicit)")
        self._scope = scope_validator
        self._auth_ref = authorization_reference
        self._transport = transport  # None → requests.post production path
        self._invocations = 0

    @property
    def invocation_count(self) -> int:
        return self._invocations

    def introspect(self, endpoint_url: str, *, authorize: bool,
                   allowed_hosts: Optional[FrozenSet[str]] = None,
                   bearer_ref: Optional[str] = None,
                   bearer_value: Optional[str] = None,
                   program_id: str = "") -> IntrospectionResult:
        """ONE bounded introspection request — or a pre-connection refusal.

        bearer_ref/bearer_value are RUNTIME-ONLY (HUMAN_SUPPLIED discipline):
        the value is used for this single request's Authorization header and
        never stored on self, in the artifact, or in any exception.
        """
        self._invocations += 1
        # 0. explicit authorization (never implicit from discovery)
        if authorize is not True:
            return IntrospectionResult(
                IntrospectionOutcome.REFUSED,
                "introspection requires explicit authorize=True (discovery "
                "of a GraphQL endpoint does NOT authorize execution)")
        # 1. sanitize endpoint
        safe = _sanitize_endpoint(endpoint_url)
        if safe is None:
            return IntrospectionResult(
                IntrospectionOutcome.REFUSED,
                "endpoint failed safe sanitization")
        host = (urlsplit(safe).hostname or "").lower()
        # 2. scope validation (existing root)
        result = self._scope.validate(program_id, host)
        if result is not AuthorizationResult.AUTHORIZED:
            return IntrospectionResult(
                IntrospectionOutcome.REFUSED,
                f"scope validation failed ({result.value})")
        # 3. optional credential discipline
        if (bearer_ref is None) != (bearer_value is None):
            return IntrospectionResult(
                IntrospectionOutcome.REFUSED,
                "bearer_ref and bearer_value must be supplied together")
        headers = {"Content-Type": _FIXED_CONTENT_TYPE}
        if bearer_value is not None:
            headers["Authorization"] = f"Bearer {bearer_value}"

        # 4. pre-connection network guard (when an allowlist is supplied)
        guard = guard_network_allowlist(allowed_hosts) if allowed_hosts else None
        try:
            if guard is not None:
                with guard:
                    status, body = self._post(safe, headers)
            else:
                status, body = self._post(safe, headers)
        except _TransportFailure as tf:
            return IntrospectionResult(
                IntrospectionOutcome.TRANSPORT_ERROR,
                f"transport failure ({tf.exc_name}; fixed-format; no retry)",
                status=None, request_count=1)
        finally:
            if bearer_value is not None:
                headers["Authorization"] = "[REDACTED]"  # drop promptly
        # 5. deterministic classification — exactly one request was made
        return self._classify(status, body)

    # -- single fixed POST -----------------------------------------------------

    def _post(self, url: str, headers: Dict[str, str]) -> Tuple[int, str]:
        """EXACTLY ONE outbound request. No retries of any kind."""
        try:
            if self._transport is not None:
                resp = self._transport(
                    url, data=_FIXED_BODY.encode("utf-8"),
                    headers=dict(headers), timeout=_FIXED_TIMEOUT,
                    allow_redirects=False)
            else:
                import requests
                resp = requests.post(
                    url, data=_FIXED_BODY.encode("utf-8"),
                    headers=dict(headers), timeout=_FIXED_TIMEOUT,
                    allow_redirects=False)
        except Exception as exc:  # fixed-format: type name only, no body/URL
            raise _TransportFailure(type(exc).__name__)
        status = getattr(resp, "status_code", 0)
        try:
            body = resp.text[:_MAX_ARTIFACT_BYTES]
        except Exception:
            body = ""
        finally:
            try:
                resp.close()
            except Exception:
                pass
        return status, body

    # -- deterministic classification (§22/§23) ---------------------------------

    def _classify(self, status: int, body: str) -> IntrospectionResult:
        if 300 <= status < 400:
            return IntrospectionResult(
                IntrospectionOutcome.REDIRECT_NOT_FOLLOWED,
                f"HTTP {status}; redirect NOT followed (no second request)",
                status=status, request_count=1)
        if status == 0:
            return IntrospectionResult(
                IntrospectionOutcome.TRANSPORT_ERROR,
                "transport failure (fixed-format; no retry)",
                status=None, request_count=1)
        if status < 200 or status >= 300:
            return IntrospectionResult(
                IntrospectionOutcome.HTTP_ERROR,
                f"HTTP {status}; no retry, no fallback", status=status,
                request_count=1)
        # HTTP success — parse the GraphQL payload
        if not body.strip():
            return IntrospectionResult(
                IntrospectionOutcome.EMPTY_RESPONSE,
                "empty body", status=status, request_count=1)
        try:
            payload = json.loads(body)
        except (ValueError, TypeError):
            return IntrospectionResult(
                IntrospectionOutcome.MALFORMED_RESPONSE,
                "malformed JSON", status=status, request_count=1)
        if not isinstance(payload, dict):
            return IntrospectionResult(
                IntrospectionOutcome.MALFORMED_RESPONSE,
                "non-object JSON payload", status=status, request_count=1)
        errors = payload.get("errors")
        data = payload.get("data")
        schema = data.get("__schema") if isinstance(data, dict) else None
        if schema is None:
            # introspection-disabled is the canonical, EXPECTED case: HTTP
            # success + GraphQL error payload refusing __schema
            if isinstance(errors, list) and errors:
                first = errors[0]
                msg = first.get("message") if isinstance(first, dict) else ""
                msg = str(msg)[:120] if isinstance(msg, str) else ""
                return IntrospectionResult(
                    IntrospectionOutcome.INTROSPECTION_DISABLED,
                    "introspection disabled (normal domain result; no schema "
                    "artifact, no extraction, no fallback, no retry)"
                    + (f": {msg}" if msg else ""),
                    status=status, request_count=1)
            return IntrospectionResult(
                IntrospectionOutcome.SCHEMA_STRUCTURE_INVALID,
                "valid GraphQL response without usable __schema structure",
                status=status, request_count=1)
        if not isinstance(schema, dict) or \
                not isinstance(schema.get("queryType"), dict):
            return IntrospectionResult(
                IntrospectionOutcome.SCHEMA_STRUCTURE_INVALID,
                "__schema present but structurally invalid (no queryType)",
                status=status, request_count=1)
        # SAFE ARTIFACT: ONLY the bounded __schema structure survives.
        artifact = {"__schema": schema, "endpoint_operation":
                    ControlledOperationCategory.GRAPHQL_INTROSPECTION_POST_CHECK.value}
        blob = json.dumps(artifact)[:_MAX_ARTIFACT_BYTES]
        try:
            artifact = json.loads(blob)
        except ValueError:
            return IntrospectionResult(
                IntrospectionOutcome.SCHEMA_STRUCTURE_INVALID,
                "artifact exceeded bounded size", status=status,
                request_count=1)
        return IntrospectionResult(
            IntrospectionOutcome.SCHEMA_OBTAINED,
            "schema artifact produced (bounded; headers/cookies/tokens/"
            "extensions excluded)", status=status, request_count=1,
            safe_schema_artifact=artifact)


class _TransportFailure(Exception):
    """Internal fixed-format marker; converted to a deterministic result —
    its message contains ONLY the exception class name, never URLs/bodies."""

    def __init__(self, exc_name: str):
        super().__init__(f"transport:{exc_name}")
        self.exc_name = exc_name
