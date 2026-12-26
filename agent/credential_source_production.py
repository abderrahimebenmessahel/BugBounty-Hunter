"""Phase 20 (B1): Production HUMAN_SUPPLIED credential source — the narrow
credential-value boundary for a future explicitly authorized controlled
real-target differential validation.

Phase 18.7 declared ``CredentialSourceKind.HUMAN_SUPPLIED`` with NO
implementation; the only wired source was the 18.8 test fixture
(``SYNTHETIC_TEST``). This module implements the SMALLEST safe production
boundary — a source the human operator constructs in-process with explicitly
supplied ephemeral values. It is deliberately NOT a credential-management
subsystem:

What it is:
- A single class, ``HumanSuppliedCredentialSource``, constructed from an
  explicit in-process ``{credential_ref: value}`` mapping supplied by the
  human operator at construction time. The process obtains values only from
  what the operator explicitly passes in; there is NO file, environment,
  browser, network, keyring, or AI retrieval path (by construction — the
  class has no such code).
- ``source_kind`` is ``CredentialSourceKind.HUMAN_SUPPLIED`` so the existing
  18.7 ``CredentialResolver`` records the provenance of the material.
- Each binding is SINGLE-USE: a successful supply removes the entry, so a
  second resolution of the same ref fails closed (deterministic reuse
  rejection at the source level, layered on top of the resolver's checks).
- The source is non-serializable (``to_dict``/``to_json`` refused), has a
  redacted ``repr``/``str``, and refuses to echo values in exceptions.

What it is NOT:
- No storage, no persistence, no logging, no serialization.
- No arbitrary headers/cookies: the value is only ever handed to the 18.7
  resolver, which converts it into the fixed BEARER transport material.
- No AI-generated, guessed, discovered, or scraped credentials: there is no
  code path that could produce a value the human did not explicitly supply.
- Not a trust root: it authorizes nothing; the resolver + gate certification
  remain the only admission path to a value.

All errors are fixed-format (never echo the value). Python cannot guarantee
physical memory erasure — exposure minimization only, as in 18.7.
"""

from __future__ import annotations

from typing import Dict, Optional

from agent.credential_resolution import (
    CredentialResolutionError,
    CredentialSourceKind,
)
from agent.credential_boundary import validate_opaque_credential_reference

__all__ = ["HumanSuppliedCredentialSource"]


class HumanSuppliedCredentialSource:
    """Production credential source for explicitly human-supplied values.

    Contract:
    - Construct with ``bindings={credential_ref: value}`` — the operator's
      explicit, in-process, ephemeral supply (the human had to pass each value
      through running code; nothing is discovered or inferred).
    - ``__call__(context) -> str`` is invoked by the 18.7
      ``CredentialResolver`` EXACTLY ONCE per successful resolve, after the
      resolver verified gate certification + the 18.2 triple binding +
      ACTIVE lifecycle. The source re-verifies the credential_ref binding
      (defense in depth) and supplies the value exactly once.
    - Unknown ref, exhausted ref, or non-matching ref → fixed-format refusal.
    """

    source_kind = CredentialSourceKind.HUMAN_SUPPLIED  # type: ignore[attr-defined]

    _REDACTED = "[CREDENTIAL_MATERIAL_REDACTED]"

    def __init__(self, bindings: Optional[Dict[str, str]] = None):
        if bindings is None:
            raise CredentialResolutionError(
                "HumanSuppliedCredentialSource requires explicit human-supplied "
                "bindings (no implicit/empty/ambient supply exists)")
        if not isinstance(bindings, dict) or not bindings:
            raise CredentialResolutionError(
                "human-supplied bindings must be a non-empty "
                "{credential_ref: value} dict (no implicit or ambient supply)")
        cleaned: Dict[str, str] = {}
        for ref, value in bindings.items():
            try:
                validate_opaque_credential_reference(ref)
            except Exception:
                raise CredentialResolutionError(
                    "credential_ref must be a bounded opaque non-secret string")
            if not isinstance(value, str) or not value:
                raise CredentialResolutionError(
                    CredentialResolutionError.SECRET_MATERIAL_REJECTED)
            cleaned[ref] = value
        self._bindings: Dict[str, str] = cleaned
        self._supplied: int = 0

    # -- resolver-facing supply (exactly once per ref) --------------------------

    def __call__(self, context) -> str:
        ref = getattr(context, "credential_ref", None)
        if not isinstance(ref, str) or not ref:
            raise CredentialResolutionError(
                "execution context carries no credential_ref "
                "(source supplies nothing for unauthenticated contexts)")
        if ref not in self._bindings:
            raise CredentialResolutionError(
                "no human-supplied material for this credential_ref "
                "(unknown or already-supplied ref; reuse rejected)")
        value = self._bindings.pop(ref)
        self._supplied += 1
        return value

    # -- lifecycle introspection (no values) ------------------------------------

    @property
    def exhausted(self) -> bool:
        """True when every binding has been supplied exactly once."""
        return not self._bindings

    @property
    def remaining_refs(self) -> int:
        return len(self._bindings)

    @property
    def supplied_count(self) -> int:
        return self._supplied

    # -- safety surface ----------------------------------------------------------

    def __repr__(self) -> str:
        return (f"HumanSuppliedCredentialSource("
                f"remaining_refs={self.remaining_refs}, "
                f"supplied_count={self._supplied}, "
                f"values={self._REDACTED})")

    __str__ = __repr__

    def to_dict(self):  # noqa: D102 - exists to be refused
        raise CredentialResolutionError(
            "human-supplied credential material is non-serializable")

    to_json = to_dict

    def __iter__(self):
        # never leak values into json.dumps(default=...) style paths
        return iter(())

    def __deepcopy__(self, memo):
        raise CredentialResolutionError(
            "human-supplied credential material is non-copyable")

    def __copy__(self, memo=None):
        raise CredentialResolutionError(
            "human-supplied credential material is non-copyable")
