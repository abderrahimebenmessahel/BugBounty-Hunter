"""Phase 18.4: Authorization Differential Execution Readiness (offline).

Blocker-resolution artifacts for B1/B2/B3/B4 (Phase 18.3 blocker register).
Everything here is deterministic and OFFLINE: no network, no sockets, no
credential values, no ProvenanceToken minting, no execution authorization,
no AI involvement, no modification of the trust root or assessment engine.

HONEST BLOCKER VERDICTS (source-verified, Phase 18.4A audit):

- B1 response-body credential redaction: REDACTION IS BLOCKED. A deterministic
  regex/pattern sanitizer CANNOT prove exact prevention: case variants,
  percent/double encoding, JSON/HTML/Unicode escaping, token fragments,
  reflected headers, compressed and binary bodies make coverage
  unexhaustable. What IS provable is CHANNEL SUPPRESSION: for a
  credential-carrying request, suppress the reflection channels wholesale
  (body preview, ALL response headers incl. Set-Cookie) and keep only
  credential-free structural lines (Content-Length, response
  classification). A secret with no carrier cannot leak. This module
  implements the suppression policy OFFLINE; wiring it into
  HttpGetEvidenceAdapter is future live-execution work (18.3 blocker B1
  therefore becomes PARTIALLY RESOLVED, not RESOLVED).

- B2 pair budget: RequestBudget (ingestion/transport.py) is a mutable
  single-threaded dataclass with no role semantics and applies to INGESTION
  ONLY. DifferentialPairBudget (Phase 18.3) provides two-slot semantics but
  has no concurrency guard. SingleSessionPairBudget below adds the Phase
  18.2 convention: a second concurrent budget session is REJECTED
  (fail-closed) and a closed/released pair id can never be re-registered
  (no replacement). Transport-level integration remains future work
  (B2 = PARTIALLY RESOLVED).

- B3 fingerprint: _compute_test_case_fingerprint
  (agent/workflow_orchestration.py) hashes program_id + hypothesis_id +
  discovered_parameter_id + test_profile + operation_category and omits the
  authorization dimension, so a pair's VARIANT side collides with its
  BASELINE and is swallowed by duplicate suppression. Historical fingerprint
  semantics MUST NOT change silently, so compute_differential_fingerprint
  below is a VERSIONED, NAMESPACED fingerprint ("dfp-v1") that distinguishes
  roles/principals and never includes credential material. Production
  call-site adoption is future work (B3 = PARTIALLY RESOLVED).

- B4 attachment: SecurityTestCase has no differential attachment point. The
  safest contract (evaluated against optional-field / wrapper / dedicated-
  type alternatives) is a MINIMAL NAMESPACED test_parameters entry
  ("authorization_differential") carrying ONLY two reference fields —
  differential_pair_id and role. Every injection vector (URL, resource,
  principal, credential value, authorization expectation, execution
  authorization) is an UNKNOWN KEY and is rejected by
  validate_attachment. Real-validator parity is proven by tests: adding the
  namespace does not change SecurityTestCaseValidator outcomes, and
  historical test_case_id generation remains deterministic
  (B4 = PARTIALLY RESOLVED; production generator wiring is future work).
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import List, Mapping, Optional, Tuple

from agent.auth_differential import (
    AuthenticationState,
    AuthorizationDifferentialSpec,
    DifferentialRole,
)
from agent.differential_orchestration import (
    DifferentialOrchestrationError,
    DifferentialPairBudget,
)


# =============================================================================
# B1 — credential-response evidence policy (channel suppression)
# =============================================================================

REGEX_REDACTION_STATUS = (
    "BLOCKED: exact redaction of arbitrary reflected secrets cannot be proven "
    "(case variants, percent/double encoding, JSON/HTML/Unicode escaping, "
    "token fragments, reflected headers, compressed/binary/chunked bodies)")

SUPPRESSED_EVIDENCE_NOTE = (
    "SUPPRESSED_EVIDENCE: credential-carrying request; reflection channels "
    "(body preview, all response headers incl. Set-Cookie) removed by channel "
    "suppression; regex redaction is NOT relied upon")

FULL_EVIDENCE_NOTE = "FULL_EVIDENCE: unauthenticated request; current production evidence behavior"


class EvidenceMode(str, Enum):
    """Evidence mode for a controlled request (offline policy decision)."""

    FULL_EVIDENCE = "full_evidence"                # unauthenticated (status quo)
    SUPPRESSED_EVIDENCE = "suppressed_evidence"    # credential-carrying (no reflection channels)


# Structural evidence lines that are credential-free BY CONSTRUCTION:
# "Content-Length: N bytes" is an integer; "Response classification: ..." is a
# fixed-format classifier string built from the numeric status. The full
# "GET <url> -> <status>" line is NOT kept in suppressed mode: the request URL
# itself could carry injected credential material.
_SUPPRESSED_ALLOWED_PREFIXES = (
    "Content-Length:",
    "Response classification:",
)


def policy_for_request(injects_credential: bool) -> EvidenceMode:
    """Deterministic policy selection: any request that injects credential
    material runs in SUPPRESSED_EVIDENCE mode. Never the reverse."""
    if injects_credential:
        return EvidenceMode.SUPPRESSED_EVIDENCE
    return EvidenceMode.FULL_EVIDENCE


def filter_response_evidence(
    evidence_lines: List[str],
    mode: EvidenceMode,
) -> Tuple[List[str], str]:
    """Apply the evidence policy to an adapter-shaped evidence line list.

    FULL_EVIDENCE: lines pass through unchanged (documented current behavior
    for unauthenticated requests — unchanged by this phase).

    SUPPRESSED_EVIDENCE: keep ONLY structural credential-free lines. Body
    previews, ALL response headers (including Set-Cookie), and any other
    free-text line are dropped WHOLESALE — suppression is by channel, not by
    pattern matching, so no encoding of a reflected secret can survive.
    """
    if mode is EvidenceMode.FULL_EVIDENCE:
        return list(evidence_lines), FULL_EVIDENCE_NOTE
    kept = [line for line in evidence_lines
            if any(line.startswith(prefix) for prefix in _SUPPRESSED_ALLOWED_PREFIXES)]
    return kept, SUPPRESSED_EVIDENCE_NOTE


def suppressed_exception_text(exc: BaseException) -> str:
    """Credential-path exception safety: exception str() may embed URLs or
    payloads containing secret material; the suppressed path emits a FIXED
    constant plus the exception TYPE name only (never the message)."""
    return f"EXECUTION_EXCEPTION_SUPPRESSED ({type(exc).__name__})"


# =============================================================================
# B2 — single-session, no-replacement pair budget
# =============================================================================

class SingleSessionPairBudget:
    """Fail-closed wrapper around DifferentialPairBudget (Phase 18.2
    conventions applied to the 18.3 two-slot ledger):

    - single-session: a second concurrent session is REJECTED, never
      serialized (exact two-slot accounting cannot be guaranteed for
      concurrent users, so concurrency fails closed);
    - unguarded mutation is rejected (no ambient/implicit budget use);
    - no replacement: a pair id that was RELEASED (rejected pair) or fully
      consumed can never be re-registered.
    """

    def __init__(self, max_pairs: int = 1):
        self._budget = DifferentialPairBudget(max_pairs=max_pairs)
        self._in_use = False
        self._closed: set = set()

    def session(self) -> "_BudgetSession":
        if self._in_use:
            raise DifferentialOrchestrationError(
                "concurrent budget session detected; single-session by design "
                "(fail-closed, exact accounting cannot be guaranteed for "
                "concurrent users)")
        self._in_use = True
        return _BudgetSession(self)

    def register_pair(self, differential_pair_id: str) -> None:
        self._require_session("register_pair")
        if differential_pair_id in self._closed:
            raise DifferentialOrchestrationError(
                f"differential pair {differential_pair_id!r} was previously "
                "closed (released or consumed); re-registration (replacement) "
                "is rejected")
        self._budget.register_pair(differential_pair_id)

    def claim_slot(self, differential_pair_id: str, role: DifferentialRole) -> None:
        self._require_session("claim_slot")
        self._budget.claim_slot(differential_pair_id, role)

    def release_pair(self, differential_pair_id: str) -> None:
        self._require_session("release_pair")
        self._budget.release_pair(differential_pair_id)
        self._closed.add(differential_pair_id)

    def both_slots_used(self, differential_pair_id: str) -> bool:
        return self._budget.both_slots_used(differential_pair_id)

    def is_registered(self, differential_pair_id: str) -> bool:
        return self._budget.is_registered(differential_pair_id)

    def slots_snapshot(self) -> Tuple[Tuple[str, bool, bool], ...]:
        return self._budget.slots_snapshot()

    def closed_pair_ids(self) -> Tuple[str, ...]:
        return tuple(sorted(self._closed))

    def _require_session(self, operation: str) -> None:
        if not self._in_use:
            raise DifferentialOrchestrationError(
                f"{operation} requires an open budget session (no ambient or "
                "unguarded budget mutation)")


class _BudgetSession:
    def __init__(self, guard: SingleSessionPairBudget):
        self._guard = guard

    def __enter__(self) -> SingleSessionPairBudget:
        return self._guard

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._guard._in_use = False
        return False


# =============================================================================
# B3 — versioned, namespaced differential fingerprint
# =============================================================================

DIFFERENTIAL_FINGERPRINT_VERSION = "dfp-v1"


def compute_differential_fingerprint(
    spec: AuthorizationDifferentialSpec,
    role: DifferentialRole,
) -> str:
    """Versioned differential fingerprint for ONE side of one pair.

    Namespaced under DIFFERENTIAL_FINGERPRINT_VERSION and deliberately
    SEPARATE from the historical production test-case fingerprint
    (workflow_orchestration._compute_test_case_fingerprint), whose inputs and
    dedup semantics are preserved untouched.

    Inputs (all authorization-relevant, none secret):
      version, parent_test_case_id, program_id, operation_category,
      test_profile, method, url, parameter identity (binding items),
      resource identity (url + provenance kind + provenance ref),
      differential_pair_id, role, authentication state, principal_ref.

    NEVER included: credential_value (no such field exists anywhere in the
    model) and credential_ref (not necessary: role + authentication state +
    principal_ref + pair id already distinguish the authorization dimension;
    excluding it makes the fingerprint stable under credential rotation).
    """
    if role not in (DifferentialRole.BASELINE, DifferentialRole.VARIANT):
        raise DifferentialOrchestrationError("unknown differential role")
    side = spec.baseline if role is DifferentialRole.BASELINE else spec.variant
    d = spec.dimensions
    payload = "|".join([
        DIFFERENTIAL_FINGERPRINT_VERSION,
        spec.parent_test_case_id,
        d.program_id,
        d.operation_category,
        d.test_profile,
        d.method,
        d.url,
        repr(d.parameter_binding),
        d.resource_ref.url,
        d.resource_ref.provenance_kind.value,
        d.resource_ref.provenance_ref,
        spec.differential_pair_id,
        role.value,
        side.auth_state.value,
        side.principal_ref,
    ])
    return hashlib.md5(payload.encode("utf-8", errors="replace")).hexdigest()[:32]


# =============================================================================
# B4 — minimal namespaced differential attachment contract
# =============================================================================

ATTACHMENT_NAMESPACE = "authorization_differential"

# ONLY these keys may appear in an attachment. Every injection vector named by
# the Phase 18.4 adversarial matrix (arbitrary URL, arbitrary resource,
# arbitrary principal, credential value/headers/cookies, authorization
# expectation, execution authorization/provenance) is an UNKNOWN KEY and is
# therefore rejected outright.
ATTACHMENT_ALLOWED_KEYS = frozenset({"differential_pair_id", "role"})
_VALID_ROLES = ("baseline", "variant")

_SECRET_SHAPED = (
    re.compile(r"(?i)authorization\s*:"),
    re.compile(r"(?i)cookie\s*:"),
    re.compile(r"(?i)bearer\s+"),
    re.compile(r"(?i)basic\s+[a-z0-9+/=]{8,}"),
    re.compile(r"(?i)\b(?:api_key|apikey|session|token|password|secret|credential)\s*=\s*\S"),
)


def _reject_secret_shaped(value: str) -> bool:
    return any(p.search(value) for p in _SECRET_SHAPED)


def build_attachment(spec: AuthorizationDifferentialSpec, role: DifferentialRole) -> dict:
    """Build the minimal namespaced attachment from a VALIDATED spec object.

    Because the spec object was already validated by the 18.1A/18.1B model
    (AI-created relationships/resources are unconstructible there), the
    attachment can only ever carry references INTO that validated object —
    it cannot inject new authorization state.
    """
    if role not in (DifferentialRole.BASELINE, DifferentialRole.VARIANT):
        raise DifferentialOrchestrationError("unknown differential role")
    return {
        ATTACHMENT_NAMESPACE: {
            "differential_pair_id": spec.differential_pair_id,
            "role": role.value,
        }
    }


def attach_to_test_parameters(
    test_parameters: dict,
    spec: AuthorizationDifferentialSpec,
    role: DifferentialRole,
) -> dict:
    """Return a copy of test_parameters with the attachment namespace set.
    Existing keys are preserved; an existing namespace is rejected (no silent
    overwrite)."""
    if ATTACHMENT_NAMESPACE in test_parameters:
        raise DifferentialOrchestrationError(
            "test_parameters already carry an authorization differential "
            "attachment (no silent overwrite)")
    merged = dict(test_parameters)
    merged.update(build_attachment(spec, role))
    return merged


def extract_attachment(test_parameters: Mapping) -> Optional[dict]:
    """Read the attachment namespace from test parameters (or None). This is
    a targeted accessor — it creates NO alternate evidence-correlation path."""
    attachment = test_parameters.get(ATTACHMENT_NAMESPACE)
    return dict(attachment) if isinstance(attachment, dict) else None


def validate_attachment(
    attachment: dict,
    expected_spec: Optional[AuthorizationDifferentialSpec] = None,
    expected_pair_id: Optional[str] = None,
) -> Tuple[bool, str]:
    """Fail-closed attachment validation. No normalization, no repair.

    - keys must be EXACTLY the allowed reference keys (unknown key -> reject);
    - differential_pair_id must be a 32-char hex reference;
    - role must be baseline|variant;
    - values must not be secret-shaped;
    - when expected_spec is supplied, the attachment must reference THAT spec
      (pair id equality — binds the attachment against cross-program /
      cross-test / cross-pair reuse, because the pair id is deterministic
      over the spec's program, test case, dimensions and resource).
    """
    if not isinstance(attachment, dict):
        return False, "attachment must be a dict"
    for key in attachment:
        if key not in ATTACHMENT_ALLOWED_KEYS:
            return False, f"unknown attachment key rejected: {key}"
    pair_id = attachment.get("differential_pair_id")
    if not isinstance(pair_id, str) or len(pair_id) != 32 \
            or any(c not in "0123456789abcdef" for c in pair_id):
        return False, "differential_pair_id must be a 32-char hex reference"
    if _reject_secret_shaped(pair_id):
        return False, "SECRET_MATERIAL_REJECTED"
    role = attachment.get("role")
    if role not in _VALID_ROLES:
        return False, "role must be baseline|variant"
    if _reject_secret_shaped(str(role)):
        return False, "SECRET_MATERIAL_REJECTED"
    if expected_spec is not None and pair_id != expected_spec.differential_pair_id:
        return False, ("attachment pair id does not match the expected "
                       "validated spec (cross-program / cross-test / "
                       "cross-pair reuse rejected)")
    if expected_pair_id is not None and pair_id != expected_pair_id:
        return False, "attachment pair id does not match the expected pair"
    return True, "attachment valid"
