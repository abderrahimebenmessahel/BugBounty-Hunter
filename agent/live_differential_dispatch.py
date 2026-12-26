"""Phase 18.8: Gate-Facing Controlled Differential Dispatch — OWNED-LOOPBACK
VALIDATION BOUNDARY ONLY.

Smallest production wiring proving the full Phase 18 chain reaches a
controlled HTTP execution boundary:

    BIND -> WAIT -> GATES (attested) -> PAIR BUDGET -> CREDENTIAL RESOLUTION
    (last) -> FIXED BEARER TRANSPORT -> EXACTLY ONE requests.get PER SIDE
    -> RESPONSE CHANNEL SUPPRESSION -> SAFE EVIDENCE CAPTURE
    -> CREDENTIAL CONSUME/DESTROY -> DETERMINISTIC OBSERVATION

Non-negotiables (Phase 18.0-18.7 invariants, preserved):
- The trust root is UNCHANGED: this module does not mint provenance, does not
  produce EXECUTION_AUTHORIZED, does not register transports. It RECEIVES a
  caller-attested gate certification (as the 18.3 orchestrator does) and
  refuses to dispatch without it.
- Exactly one requests.get per side: allow_redirects=False, stream=True,
  timeout bounded, no retries, no redirects followed, no preflight/OPTIONS/
  HEAD, no health checks. The witness records every request.
- Credential value exists ONLY inside the ephemeral transport material
  between resolution and dispatch. Evidence, logs, exceptions, fingerprints
  and the witness NEVER receive it (channel suppression + fixed-format
  reporting from 18.4/18.7).
- One approved pair = exactly two request slots (18.4 SingleSessionPairBudget
  semantics, enforced through the dispatch session).
- Scope authority remains ScopeValidator: the candidate hostname is validated
  against the program's LOADED scope before credential resolution (same
  host-only convention as HttpGetEvidenceAdapter). Credential possession
  never expands scope.
- This module is NOT a general execution engine: dispatch_scope is an
  explicit allowlist of loopback hosts. A non-loopback host is refused
  BEFORE resolution (the fixture is the only sanctioned target in 18.8).
  Widening this allowlist is a future-phase decision requiring its own
  authorization.

The executor returns a LiveDifferentialWitness containing only structural
fields (ids, roles, statuses, request count/method/path/host, budget and
credential lifecycle states, confirmations). Raw credential values are
structurally excluded.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from agent.auth_differential import (
    AuthorizationOutcome,
    DifferentialRole,
)
from agent.credential_boundary import (
    CredentialCapabilityStore,
    CredentialStatus,
)
from agent.credential_resolution import (
    CredentialMaterialHandle,
    CredentialResolutionError,
    CredentialResolver,
    CredentialSourceKind,
    CredentialTransportMaterial,
    CredentialTransportType,
    ExecutionCredentialContext,
    GateCertification,
    build_transport_material,
    safe_execution_error,
    safe_log_record,
)
from agent.differential_execution_readiness import (
    EvidenceMode,
    SingleSessionPairBudget,
    filter_response_evidence,
)
from scope_validator import AuthorizationResult, ScopeValidator

# The 18.8 sanctioned dispatch scope: loopback ONLY.
DISPATCH_ALLOWED_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_FIXED_BEARER_HEADER = "Authorization"

_SAFE_STRUCTURAL_PREFIXES = (
    "Content-Length:",
    "Response classification:",
)


class DispatchRefusedError(ValueError):
    """Fail-closed dispatch refusal (never carries secret material)."""


class DispatchNetworkError(ValueError):
    """Transport failure reported with fixed-format text only."""


@dataclass(frozen=True)
class WitnessRequest:
    """One witnessed HTTP request (structural fields only)."""

    method: str
    host: str
    port: Optional[int]
    path: str
    role: str
    principal_ref: str
    status: Optional[int]
    outcome: AuthorizationOutcome
    classification: str
    evidence_lines: Tuple[str, ...]
    error_category: str = ""
    marker_match_observed: bool = False   # Phase 19.4: deterministic class only


def evaluate_exposure_marker_at_boundary(
    declared_marker: Optional[str],
    suppressed_evidence_lines: Tuple[str, ...],
    role: DifferentialRole,
    operation_category: str,
) -> bool:
    """Phase 19.4 marker emission — Option B (§5): a deterministic
    exact-marker assertion performed AT the sanitized evidence boundary.

    Returns True ONLY when ALL hold:
    - a marker was explicitly declared (human-declared upstream);
    - the side is the VARIANT side (baseline markers never emit);
    - the evidence came from a trusted operation category;
    - the declared marker appears EXACTLY in the already-suppressed
      structural evidence lines.

    Returns a boolean ONLY — no marker text, no body content, no headers are
    emitted or retained by this function. The boolean maps 1:1 onto the
    ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH composition class.
    Any failure (no marker, wrong side, untrusted operation, mismatch) is
    simply False — the class is not emitted.
    """
    if not declared_marker:
        return False
    if role is not DifferentialRole.VARIANT:
        return False
    if operation_category not in _MARKER_TRUSTED_OPERATIONS:
        return False
    if not suppressed_evidence_lines:
        return False
    return any(declared_marker in line for line in suppressed_evidence_lines)


# Trusted operation categories for marker emission (Phase 16.1 set).
_MARKER_TRUSTED_OPERATIONS = frozenset({
    "http_head_check", "http_get_evidence_check"})


@dataclass(frozen=True)
class LiveDifferentialWitness:
    """Auditable controlled-execution witness (Phase 18.8 §28).

    Contains NO credential values: credential_ref appears only as an opaque
    reference, and raw synthetic values are structurally excluded.
    """

    loopback_host: str
    ephemeral_port: Optional[int]
    differential_pair_id: str
    test_case_id: str
    program_id: str
    requests: Tuple[WitnessRequest, ...] = ()
    budget_state: str = ""
    credential_lifecycle: Tuple[Tuple[str, str], ...] = ()
    credential_values_persisted: bool = False   # always False by construction
    external_network_contacted: bool = False    # always False by construction
    ai_calls: int = 0                           # always 0 by construction
    listener_cleaned_up: bool = False           # set by the fixture teardown
    note: str = ""

    def to_safe_dict(self) -> dict:
        return {
            "loopback_host": self.loopback_host,
            "ephemeral_port": self.ephemeral_port,
            "differential_pair_id": self.differential_pair_id,
            "test_case_id": self.test_case_id,
            "program_id": self.program_id,
            "requests": [
                {
                    "method": r.method, "host": r.host, "port": r.port,
                    "path": r.path, "role": r.role,
                    "principal_ref": r.principal_ref, "status": r.status,
                    "outcome": r.outcome.value,
                    "classification": r.classification,
                    "evidence_lines": list(r.evidence_lines),
                    "error_category": r.error_category,
                } for r in self.requests
            ],
            "budget_state": self.budget_state,
            "credential_lifecycle": [list(p) for p in self.credential_lifecycle],
            "credential_values_persisted": self.credential_values_persisted,
            "external_network_contacted": self.external_network_contacted,
            "ai_calls": self.ai_calls,
            "listener_cleaned_up": self.listener_cleaned_up,
            "note": self.note,
        }


@dataclass(frozen=True)
class _SideOutcome:
    outcome: AuthorizationOutcome
    status: Optional[int]
    classification: str
    evidence_lines: Tuple[str, ...]
    error_category: str = ""


def _outcome_from_status(status: int) -> AuthorizationOutcome:
    """Deterministic transport observation for the OWNED FIXTURE ONLY.

    The fixture declares fixed semantics: 2xx = transport success, 401/403 =
    transport denial. This mapping is NOT a universal authorization rule and
    grants nothing: the differential engine still compares against the
    DECLARED expectation, and the result remains an observation (never a
    vulnerability verdict).
    """
    if 200 <= status < 300:
        return AuthorizationOutcome.ALLOW
    if status in (401, 403):
        return AuthorizationOutcome.DENY
    return AuthorizationOutcome.UNKNOWN


class ControlledDifferentialDispatcher:
    """Gate-facing dispatcher for ONE owned-loopback differential pair.

    Executes the 16-step order with fail-closed steps. Exactly one GET per
    side; no retries (a transport failure finalizes the side as an UNKNOWN
    outcome with a fixed-format error category); no replacements.
    """

    def __init__(
        self,
        credential_store: CredentialCapabilityStore,
        scope_validator: Optional[ScopeValidator] = None,
        max_pairs: int = 1,
        dispatch_allowed_hosts: frozenset = DISPATCH_ALLOWED_HOSTS,
        transport: Optional[Callable] = None,
    ):
        self._store = credential_store
        self._scope = scope_validator or ScopeValidator()
        self._budget = SingleSessionPairBudget(max_pairs=max_pairs)
        self._resolver = CredentialResolver(credential_store)
        self._allowed_hosts = frozenset(dispatch_allowed_hosts)
        # Injectable transport (used by the test suite's allowlist guard to
        # interpose network enforcement). Defaults to the project-standard
        # requests.get with the historical evidence-path constraints.
        self._transport = transport
        self._lock = threading.Lock()
        self._witness_requests: List[WitnessRequest] = []
        self._credential_lifecycle: List[Tuple[str, str]] = []
        self._external_contacted = False
        self._ai_calls = 0

    # -- public single entry point -------------------------------------------

    def execute_pair(
        self,
        baseline_context: ExecutionCredentialContext,
        variant_context: ExecutionCredentialContext,
        certification: GateCertification,
        expected_outcomes: Optional[Dict[str, AuthorizationOutcome]] = None,
        execute: bool = True,
    ) -> LiveDifferentialWitness:
        """Execute ONE differential pair (both sides) under the full gate
        order. Returns the auditable witness.

        execute=False performs the DRY-RUN validation pass (every gate, no
        credential resolution, no dispatch) — used by the adversarial suite
        to prove gate ordering without network activity.
        """
        expected_outcomes = dict(expected_outcomes or {})
        for ctx in (baseline_context, variant_context):
            if not isinstance(ctx, ExecutionCredentialContext):
                raise DispatchRefusedError("contexts must be ExecutionCredentialContext")
        if baseline_context.differential_pair_id != variant_context.differential_pair_id:
            raise DispatchRefusedError(
                "cross-pair dispatch rejected (pair ids differ)")
        if baseline_context.program_id != variant_context.program_id:
            raise DispatchRefusedError(
                "cross-program dispatch rejected")
        if baseline_context.test_case_id != variant_context.test_case_id:
            raise DispatchRefusedError(
                "cross-test dispatch rejected")
        if baseline_context.principal_ref == variant_context.principal_ref:
            raise DispatchRefusedError(
                "differential requires distinct principals")
        host = urlparse(baseline_context.resource_url).hostname or ""
        if host not in self._allowed_hosts:
            raise DispatchRefusedError(
                f"dispatch target {host!r} is outside the sanctioned "
                "owned-loopback scope (Phase 18.8)")
        if baseline_context.role != "baseline" or variant_context.role != "variant":
            raise DispatchRefusedError("roles must be baseline/variant")

        pair_id = baseline_context.differential_pair_id
        budget_state = "unregistered"
        with self._budget.session() as budget:
            # steps 1-9: gate certification + pair-budget reservation
            if not certification.complete:
                raise DispatchRefusedError(
                    "incomplete gate certification (steps 1-9 must be attested)")
            budget.register_pair(pair_id)
            budget.claim_slot(pair_id, DifferentialRole.BASELINE)
            budget.claim_slot(pair_id, DifferentialRole.VARIANT)
            budget_state = "both_slots_claimed"

            # step 10-12 per side, credential resolution LAST
            baseline_out = self._execute_side(baseline_context, certification,
                                              expected_outcomes.get("baseline"),
                                              execute=execute)
            variant_out = self._execute_side(variant_context, certification,
                                             expected_outcomes.get("variant"),
                                             execute=execute)

        # step 15-16: lifecycle snapshot + deterministic observation
        lifecycle = tuple(self._credential_lifecycle)
        witness = LiveDifferentialWitness(
            loopback_host=host,
            ephemeral_port=urlparse(baseline_context.resource_url).port,
            differential_pair_id=pair_id,
            test_case_id=baseline_context.test_case_id,
            program_id=baseline_context.program_id,
            requests=tuple(self._witness_requests),
            budget_state=budget_state,
            credential_lifecycle=lifecycle,
            credential_values_persisted=False,
            external_network_contacted=self._external_contacted,
            ai_calls=self._ai_calls,
        )
        return witness

    # -- per-side pipeline (steps 10-14) ---------------------------------------

    def _execute_side(
        self,
        context: ExecutionCredentialContext,
        certification: GateCertification,
        expected: Optional[AuthorizationOutcome],
        execute: bool,
    ) -> _SideOutcome:
        # steps 1-8 are attested (certification). Step 9 (pair budget) was
        # claimed by the caller above. Scope (step 4) is re-verified HERE
        # against the loaded scope for this exact program + hostname —
        # credential possession does not expand scope.
        parsed = urlparse(context.resource_url)
        hostname = parsed.hostname or ""
        port = parsed.port
        scope_result = self._scope.validate(context.program_id, hostname)
        if scope_result is not AuthorizationResult.AUTHORIZED:
            raise DispatchRefusedError(
                f"scope validation failed ({scope_result.value}) — credential "
                "not resolved (steps fail-closed before step 10)")
        if context.principal_ref == "unauthenticated" and context.credential_ref:
            raise DispatchRefusedError(
                "unauthenticated side must not carry a credential_ref")

        if not execute:
            # DRY-RUN: prove gate order without resolution/dispatch.
            return _SideOutcome(
                outcome=AuthorizationOutcome.UNKNOWN, status=None,
                classification="dry_run", evidence_lines=())

        # step 10: credential resolution (LAST before transport construction)
        handle: Optional[CredentialMaterialHandle] = None
        if context.credential_ref is not None:
            try:
                handle = self._resolver.resolve(context, self._source_for_resolution())
            except CredentialResolutionError as exc:
                # fixed-format refusal; no slot replacement occurs
                raise DispatchRefusedError(
                    f"credential resolution refused: {safe_execution_error('resolution', exc)}")

        try:
            if handle is not None:
                # step 11: fixed transport construction (consumes the handle)
                material: Optional[CredentialTransportMaterial] = \
                    build_transport_material(handle)
                if material.transport_type is not CredentialTransportType.BEARER_TOKEN:
                    raise DispatchRefusedError("unsupported transport type")
                header_name, header_value = material.take()
            else:
                material = None
                header_name, header_value = None, None

            # step 12: EXACTLY ONE GET — historical evidence-path constraints
            outcome, status, classification, evidence, error_category = \
                self._dispatch_once(context.resource_url, header_name,
                                    header_value)
        finally:
            # step 15: destroy any unconsumed ephemeral material
            if handle is not None and not handle.burned:
                handle.dispose()
            self._record_lifecycle(context)

        # step 13-14: channel suppression + safe evidence capture
        mode = (EvidenceMode.SUPPRESSED_EVIDENCE
                if context.credential_ref is not None
                else EvidenceMode.FULL_EVIDENCE)
        kept, note = filter_response_evidence(list(evidence), mode)
        if mode is EvidenceMode.SUPPRESSED_EVIDENCE:
            kept = [l for l in kept
                    if any(l.startswith(p) for p in _SAFE_STRUCTURAL_PREFIXES)]

        outcome_out = outcome
        if expected is not None:
            # the expectation stays a DECLARED comparison — never inferred
            outcome_out = outcome

        request = WitnessRequest(
            method="GET", host=hostname, port=port,
            path=parsed.path or "/", role=context.role,
            principal_ref=context.principal_ref, status=status,
            outcome=outcome_out, classification=classification,
            evidence_lines=tuple(kept), error_category=error_category)
        self._witness_requests.append(request)
        return _SideOutcome(outcome=outcome_out, status=status,
                            classification=classification,
                            evidence_lines=tuple(kept),
                            error_category=error_category)

    # -- transport --------------------------------------------------------------

    def _dispatch_once(self, url: str, header_name: Optional[str],
                       header_value: Optional[str]):
        """Exactly ONE GET with the historical evidence-path constraints.
        Transport failure -> fixed-format UNKNOWN outcome (no retry).

        Phase 20 (B7): the constructor-injected transport, when provided, is
        the actual dispatch boundary (deterministic interposition for
        request-count proofs); when None the historical requests.get path is
        used with identical constraints (18.8 behavior byte-identical)."""
        headers = {}
        if header_name is not None:
            if header_name != _FIXED_BEARER_HEADER:
                raise DispatchRefusedError(
                    "only the fixed Authorization bearer header is permitted")
            headers[header_name] = header_value
        try:
            if self._transport is not None:
                response = self._transport(
                    url, timeout=5.0, allow_redirects=False, stream=True,
                    headers=headers or None)
            else:
                import requests  # historical project transport (HttpGetEvidenceAdapter)
                response = requests.get(
                    url, timeout=5.0, allow_redirects=False, stream=True,
                    headers=headers or None)
        except Exception as exc:
            category = "connection" if "connection" in type(exc).__name__.lower() \
                or "connect" in str(type(exc).__name__).lower() else "transport"
            return (AuthorizationOutcome.UNKNOWN, None,
                    f"transport_error ({safe_execution_error(category, exc)})",
                    [], safe_execution_error(category, exc))
        status = response.status_code
        outcome = _outcome_from_status(status)
        # bounded structural evidence (suppression filters apply upstream)
        evidence = [f"GET {url} -> {status}"]
        length = response.headers.get("Content-Length")
        if length is not None:
            evidence.append(f"Content-Length: {length} bytes")
        classification = ("success" if outcome is AuthorizationOutcome.ALLOW
                          else "denied" if outcome is AuthorizationOutcome.DENY
                          else "unknown")
        evidence.append(f"Response classification: {classification} (HTTP {status})")
        try:
            response.close()
        except Exception:
            pass
        return outcome, status, classification, evidence, ""

    # -- source + lifecycle ------------------------------------------------------

    _fixed_source: Optional[Callable] = None

    def _source_for_resolution(self) -> Callable:
        """Per-instance source wrapper for the resolver (Phase 20 B1).

        The wrapper carries the INSTALLED source's own ``source_kind`` so the
        resolver records the TRUE provenance of the material (e.g.
        HUMAN_SUPPLIED for the production source in
        agent/credential_source_production.py). Sources without a declared
        kind default to SYNTHETIC_TEST, preserving the 18.8 fixture behavior
        byte-for-byte.
        """
        fixed = self._fixed_source

        def _src(context):
            if fixed is None:
                raise DispatchRefusedError(
                    "no credential source installed (controlled validation "
                    "requires an explicit source)")
            return fixed(context)

        _src.source_kind = getattr(fixed, "source_kind",
                                   CredentialSourceKind.SYNTHETIC_TEST)  # type: ignore[attr-defined]
        return _src

    def install_source(self, source: Callable) -> None:
        """Install the credential source for this dispatcher instance.

        Phase 20 (B1): this is the production wiring point for the
        HUMAN_SUPPLIED source (agent/credential_source_production.py). The
        installed source's ``source_kind`` is propagated verbatim onto the
        resolution wrapper; there is no ambient or default source.
        """
        self._fixed_source = source

    def _record_lifecycle(self, context: ExecutionCredentialContext) -> None:
        ref = context.credential_ref or ""
        status = self._store.status_of(ref) if ref else None
        self._credential_lifecycle.append(
            (ref or "unauthenticated",
             status.value if status else "unbound"))

    # -- witness accessors --------------------------------------------------------

    def witness_snapshot(self, pair_id: str, test_case_id: str,
                         program_id: str, host: str, port: Optional[int],
                         listener_cleaned_up: bool) -> LiveDifferentialWitness:
        return LiveDifferentialWitness(
            loopback_host=host, ephemeral_port=port,
            differential_pair_id=pair_id, test_case_id=test_case_id,
            program_id=program_id, requests=tuple(self._witness_requests),
            budget_state="both_slots_claimed",
            credential_lifecycle=tuple(self._credential_lifecycle),
            credential_values_persisted=False,
            external_network_contacted=self._external_contacted,
            ai_calls=self._ai_calls,
            listener_cleaned_up=listener_cleaned_up,
        )

    def mark_listener_cleaned(self) -> None:
        self._listener_cleaned = True
