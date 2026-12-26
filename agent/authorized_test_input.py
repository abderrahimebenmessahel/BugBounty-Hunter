"""Phase 25.0A: Authorized Test-Input Boundary — the deterministic,
fail-closed authorization layer for category-specific test values.

MISSION (Phase 25.0 corrected audit, items C-1/C-2):

UNTRUSTED VALUE ≠ AUTHORIZED TEST INPUT
AI-GENERATED VALUE ≠ HUMAN-AUTHORIZED TEST INPUT

A value becomes executable as a category-specific test input only after:
1. deterministic construction (this module),
2. explicit human authorization (authorized_by + authorization_reference),
3. immutable representation (frozen dataclass),
4. deterministic validation (category-specific grammar),
5. test-case validation (verify_test_parameters),
6. controlled execution validation (existing gates).

This module does NOT implement any vulnerability category, execution path,
network transport, or assessment rule. It ONLY establishes the authorization
boundary that future Phase 25.1–25.3 categories will consume.

Design decision: OPTION A — one `AuthorizedTestInput` frozen dataclass with
category-specific validation. All three proposed categories (SSRF, Path
Traversal, CORS) share the same authorization semantics: a human authorizes
a specific value for a specific category on a specific parameter. The
category-specific part is the VALUE-GRAMMAR validation, which is a
deterministic function of (category, value).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from enum import Enum
from typing import Dict, FrozenSet, Optional, Tuple
from urllib.parse import urlsplit

__all__ = [
    "AuthorizedTestInputError",
    "TestInputCategory",
    "AuthorizedTestInput",
    "AuthorizedTestInputRegistry",
]


class AuthorizedTestInputError(ValueError):
    """Fail-closed authorized-test-input violation (never echoes values)."""


class TestInputCategory(str, Enum):
    """Category-specific test-input types (Phase 25.0A scope: these four only)."""

    SSRF = "ssrf"
    PATH_TRAVERSAL = "path_traversal"
    CORS_MISCONFIGURATION = "cors_misconfiguration"
    # A mutation-field test input authorizes ONE human-chosen value for ONE
    # named parameter inside a bounded mutation body (the paid-bug channel:
    # mass assignment, IDOR-on-write, stored-XSS carriers).  It authorizes
    # exactly that (parameter, value) pair on that program — never a body,
    # never a method, never a second field.  The agent can ask for one; it
    # cannot mint one.
    MUTATION_FIELD = "mutation_field"


# ============================================================================
# Category-specific value-grammar validation (deterministic, fail-closed)
# ============================================================================

# SSRF: only http/https schemes are authorized probe destinations.
_SSRF_ALLOWED_SCHEMES = frozenset({"http", "https"})
_SSRF_FORBIDDEN_SCHEMES = frozenset({
    "file", "gopher", "ftp", "dict", "tftp", "ldap", "jar", "netdoc",
    "data", "blob", "view-source", "ws", "wss",
})

# Path Traversal: payload must be a string with no null bytes.
_TRAVERSAL_MAX_LEN = 500
_TRAVERSAL_NULL_BYTE = "\x00"

# CORS: origin must be scheme://host[:port] with no path/query/fragment/userinfo.
_ORIGIN_RE = re.compile(
    r"^(https?)://([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*|\d{1,3}(?:\.\d{1,3}){3})(:\d{1,5})?$"
)

_MAX_VALUE_LEN = 2000


def _validate_value(category: TestInputCategory, value: str) -> None:
    """Category-specific value-grammar validation. Raises on violation."""
    if not isinstance(value, str) or not value.strip():
        raise AuthorizedTestInputError("test value must be a non-empty string")
    if len(value) > _MAX_VALUE_LEN:
        raise AuthorizedTestInputError("test value exceeds maximum length")

    if category is TestInputCategory.SSRF:
        try:
            parts = urlsplit(value.strip())
        except ValueError:
            raise AuthorizedTestInputError(
                "SSRF indicator failed URL parsing (fail-closed)")
        scheme = parts.scheme.lower()
        if scheme in _SSRF_FORBIDDEN_SCHEMES:
            raise AuthorizedTestInputError(
                f"SSRF indicator scheme {scheme!r} is forbidden")
        if scheme not in _SSRF_ALLOWED_SCHEMES:
            raise AuthorizedTestInputError(
                f"SSRF indicator scheme must be http or https; got {scheme!r}")
        if "@" in parts.netloc:
            raise AuthorizedTestInputError(
                "SSRF indicator contains userinfo (fail-closed)")
        if not parts.hostname:
            raise AuthorizedTestInputError(
                "SSRF indicator has no resolvable host")

    elif category is TestInputCategory.PATH_TRAVERSAL:
        if _TRAVERSAL_NULL_BYTE in value:
            raise AuthorizedTestInputError(
                "traversal payload contains null byte (fail-closed)")
        # Additional check: must look like a traversal attempt (contain /../ or \..\ or absolute path)
        if not any(p in value for p in ("../", "..\\", "%2e%2e%2f", "%2e%2e/", "..%2f", "..%5c")):
            raise AuthorizedTestInputError(
                "traversal payload must contain a traversal sequence "
                "(../, ..\\, or encoded variant)")

    elif category is TestInputCategory.CORS_MISCONFIGURATION:
        if not _ORIGIN_RE.match(value.strip()):
            raise AuthorizedTestInputError(
                "CORS origin must be a valid origin (scheme://host[:port])")

    elif category is TestInputCategory.MUTATION_FIELD:
        # The value will be embedded inside a JSON mutation body, so it must
        # be a plain scalar string: no null bytes (JSON control character),
        # and no newlines that would let one authorized value masquerade as
        # two body fields.  Everything else about the body is bounded and
        # re-validated by the mutation adapter at request time.
        if "\x00" in value:
            raise AuthorizedTestInputError(
                "mutation field value contains a null byte (fail-closed)")
        if "\n" in value or "\r" in value:
            raise AuthorizedTestInputError(
                "mutation field value must be a single line (fail-closed)")


# ============================================================================
# AuthorizedTestInput (frozen, immutable, deterministic)
# ============================================================================


@dataclass(frozen=True)
class AuthorizedTestInput:
    """Immutable, human-authorized category-specific test value.

    This is the ONLY object that authorizes a category-specific test value
    for controlled execution. It is constructed explicitly by the human
    operator (never by AI) and cannot be mutated after creation.

    Trust-domain separation:
    - Does NOT grant target scope (ScopeValidator governs that)
    - Does NOT grant credential access (HumanSuppliedCredentialSource governs that)
    - Does NOT grant execution authorization (ControlledExecutionGate governs that)
    - Does NOT grant confirmation authority (ConfirmationTrustPolicy governs that)
    - ONLY authorizes this specific value for this specific category on this
      specific parameter within this specific program
    """

    input_id: str                    # deterministic hash of the authorization
    category: TestInputCategory
    parameter_name: str              # which parameter this value is for
    authorized_value: str            # the human-authorized test value
    program_id: str                  # scoped to program
    authorized_by: str               # human operator identity (non-personal)
    authorization_reference: str     # audit trail reference

    def __post_init__(self):
        if not isinstance(self.category, TestInputCategory):
            raise AuthorizedTestInputError(
                "category must be a TestInputCategory")
        for f in ("parameter_name", "authorized_value", "program_id",
                  "authorized_by", "authorization_reference"):
            v = getattr(self, f)
            if not isinstance(v, str) or not v.strip():
                raise AuthorizedTestInputError(f"{f} must be a non-empty string")
        _validate_value(self.category, self.authorized_value)

    @classmethod
    def create(cls, *, category: TestInputCategory, parameter_name: str,
               authorized_value: str, program_id: str,
               authorized_by: str, authorization_reference: str
               ) -> "AuthorizedTestInput":
        """Deterministic factory: generates input_id from the authorization."""
        payload = "|".join([
            category.value, parameter_name, authorized_value,
            program_id, authorized_by, authorization_reference,
        ])
        input_id = hashlib.sha256(
            payload.encode("utf-8", errors="replace")).hexdigest()[:32]
        return cls(
            input_id=input_id, category=category,
            parameter_name=parameter_name, authorized_value=authorized_value,
            program_id=program_id, authorized_by=authorized_by,
            authorization_reference=authorization_reference)

    def verify(self, *, category: TestInputCategory, parameter_name: str,
               value: str, program_id: str) -> bool:
        """Deterministic verification: does this test value match this
        authorization? Returns False (never raises) for any mismatch."""
        return (self.category is category
                and self.parameter_name == parameter_name
                and self.authorized_value == value
                and self.program_id == program_id)

    def to_safe_dict(self) -> dict:
        return {
            "input_id": self.input_id,
            "category": self.category.value,
            "parameter_name": self.parameter_name,
            "program_id": self.program_id,
            "authorized_by": self.authorized_by,
            "authorization_reference": self.authorization_reference,
            # authorized_value is NOT included (it's the sensitive test value;
            # its presence is proven by input_id)
        }

    def __repr__(self) -> str:
        return (f"AuthorizedTestInput(id={self.input_id!r}, "
                f"category={self.category.value!r}, "
                f"param={self.parameter_name!r}, "
                f"program={self.program_id!r})")

    __str__ = __repr__


# ============================================================================
# Registry (holds multiple authorizations; verifies test cases against them)
# ============================================================================


class AuthorizedTestInputRegistry:
    """Immutable registry of authorized test inputs for one program.

    The registry is the interface between the human authorization step and
    the test-case validation step. It does NOT perform network activity,
    does NOT grant scope, does NOT grant credentials, and does NOT mint
    provenance.
    """

    def __init__(self, program_id: str):
        if not program_id or not program_id.strip():
            raise AuthorizedTestInputError("program_id must be non-empty")
        self._program_id = program_id
        self._inputs: Dict[str, AuthorizedTestInput] = {}

    @property
    def program_id(self) -> str:
        return self._program_id

    def register(self, input_obj: AuthorizedTestInput) -> None:
        """Register an authorized test input. Duplicate input_ids are rejected."""
        if input_obj.program_id != self._program_id:
            raise AuthorizedTestInputError(
                f"cross-program registration rejected: input belongs to "
                f"{input_obj.program_id!r}, registry is for "
                f"{self._program_id!r}")
        if input_obj.input_id in self._inputs:
            raise AuthorizedTestInputError(
                f"duplicate input_id {input_obj.input_id!r}")
        self._inputs[input_obj.input_id] = input_obj

    def verify_test_parameters(
        self,
        category: TestInputCategory,
        parameter_name: str,
        value: str,
    ) -> Tuple[bool, str]:
        """Verify that a test_parameters value matches a registered
        authorized input. Returns (authorized, reason). Fail-closed: any
        mismatch or missing authorization returns False."""
        for input_obj in self._inputs.values():
            if input_obj.verify(
                    category=category, parameter_name=parameter_name,
                    value=value, program_id=self._program_id):
                return True, f"authorized by {input_obj.input_id}"
        return False, (
            f"no authorized test input matches category={category.value} "
            f"parameter={parameter_name!r} for program {self._program_id!r}")

    @property
    def registered_count(self) -> int:
        return len(self._inputs)

    def snapshot(self) -> Tuple[dict, ...]:
        return tuple(inp.to_safe_dict() for inp in
                     sorted(self._inputs.values(), key=lambda x: x.input_id))
