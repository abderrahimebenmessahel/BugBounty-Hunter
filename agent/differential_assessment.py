"""Phase 19.1: Deterministic IDOR/BOLA Differential Assessment Model.

Implements the Phase 19.0-recommended MINIMUM architecture on top of the
verified Phase 18 differential objects:

    OBSERVATION (18.1A/18.1B outcome + provenance)
    + DECLARED RELATIONSHIP (AccessBasis, never inferred)
    + DECLARED EXPECTATION (HumanDeclaredAuthorizationExpectation-family data)
    + TRUSTED PROVENANCE (operation category ∈ {HTTP_HEAD_CHECK,
      HTTP_GET_EVIDENCE_CHECK} — Phase 16.1 trusted operations)
    + EVIDENCE SUFFICIENCY (complete, coherent pair)
    + EXPOSURE EVIDENCE (human-declared deterministic marker, where
      confirmation is considered)
    = DifferentialAssessmentVerdict (NO_FINDING / NEEDS_MORE_EVIDENCE /
      POTENTIAL / CONFIRMED; requires_human_review=True ALWAYS)

Marker semantics decision (Phase 19.1 §4, chosen from source compatibility):
  PER-DIFFERENTIAL-PAIR. The marker lives in the EXISTING 18.4
  `authorization_differential` attachment namespace as the optional key
  `exposure_marker`, because that attachment is already deterministically
  bound to (differential_pair_id, resource) via the pair id, already
  validated against the validated spec, already namespaced and
  reference-only. Per-side placement is rejected (the marker identifies
  RESOURCE CONTENT, not a side — it is evaluated ONLY against the VARIANT
  side's evidence by the validation function); a separate resource-only
  namespace is rejected (it must co-vary with the declared DENY expectation,
  which lives on the pair). The 18.4 allowed-key set gains ONE additive key;
  all existing keys and validation behavior are unchanged.

Hard rules enforced here (Phase 19.1 §5/§13/§18):
  - HTTP status alone NEVER confirms (no 2xx/403/length/similarity logic).
  - Missing/empty/mismatched/mis-bound marker → NEVER CONFIRMED.
  - Unknown relationship / missing expectation / incomplete pair / wrong
    pair_id / test_case_id / program_id / resource / untrusted operation →
    NEVER CONFIRMED.
  - Evidence or marker containing credential_ref-shaped or secret-shaped
    material → fail closed (never CONFIRMED, marker refused at declaration).
  - AI has no role anywhere: markers are human-declared, validation is exact
    string containment, decisions are pure functions.
  - requires_human_review=True unconditionally.

The default ConfirmationTrustPolicy is NOT modified in 19.1 (Phase 19.1
§11): CONFIRMED exists here as a deterministic differential-assessment
verdict whose exact prerequisites are modeled and enforced; wiring IDOR into
the engine's CONFIRMED path remains a separately gated future step
(19.2+). The generic engine gains ONE additive IDOR evidence-support branch
so POTENTIAL is meaningful there too.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from enum import Enum
from typing import Dict, List, Optional, Sequence, Tuple

from agent.auth_differential import (
    AccessBasis,
    AuthorizationOutcome,
    DifferentialRole,
)
from agent.differential_execution_readiness import (
    ATTACHMENT_ALLOWED_KEYS,
    ATTACHMENT_NAMESPACE,
)

# --- 18.4 attachment namespace: ONE additive key -----------------------------
EXPOSURE_MARKER_KEY = "exposure_marker"
_ATTACHMENT_KEYS_WITH_MARKER = ATTACHMENT_ALLOWED_KEYS | {EXPOSURE_MARKER_KEY}


def declare_exposure_marker(
    differential_pair_id: str,
    role: DifferentialRole,
    marker: str,
    existing_attachment: Optional[dict] = None,
) -> dict:
    """Attach a HUMAN-DECLARED exposure marker to the pair's attachment dict.

    The marker is a deterministic resource-content identifier supplied by a
    human (never AI, never inferred). It is validated structurally:
    non-empty, non-whitespace, bounded length, NOT secret-shaped, NOT
    URL/credential-shaped. Fail-closed on any violation.

    Scope: PER-DIFFERENTIAL-PAIR (the attachment is already pair-bound).
    Evaluation side: VARIANT ONLY (enforced by validate_exposure_marker).
    """
    if existing_attachment is not None:
        if not isinstance(existing_attachment, dict):
            raise ExposureMarkerError("existing attachment must be a dict")
        for key in existing_attachment:
            if key not in _ATTACHMENT_KEYS_WITH_MARKER:
                raise ExposureMarkerError(
                    f"unknown attachment key rejected: {key}")
        if EXPOSURE_MARKER_KEY in existing_attachment:
            raise ExposureMarkerError(
                "duplicate exposure marker (no silent overwrite)")
    if role is not DifferentialRole.VARIANT:
        raise ExposureMarkerError(
            "exposure marker may only be declared for the VARIANT side "
            "(it identifies content the unauthorized principal would see)")
    _validate_marker_text(marker)
    attachment = dict(existing_attachment or {
        # caller normally passes the 18.4 attachment; require its identity keys
    })
    if "differential_pair_id" not in attachment:
        raise ExposureMarkerError(
            "marker declaration requires the pair's differential_pair_id")
    attachment[EXPOSURE_MARKER_KEY] = marker
    return attachment


class ExposureMarkerError(ValueError):
    """Fail-closed exposure-marker violation (never echoes the marker)."""


# Secret/URL-shaped rejection for MARKER TEXT (§14: the marker is resource
# evidence, never authentication material).
_SECRET_SHAPED = (
    re.compile(r"(?i)authorization\s*:"),
    re.compile(r"(?i)cookie\s*:"),
    re.compile(r"(?i)bearer\s+"),
    re.compile(r"(?i)basic\s+[a-z0-9+/=]{8,}"),
    re.compile(r"(?i)\b(?:api_key|apikey|session|token|password|secret|credential)\s*=\s*\S"),
    re.compile(r"(?i)\bcredential_ref\b"),
)
_MAX_MARKER_LENGTH = 256
_VALID_MARKER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.\-:@#]{2,255}$")


def _validate_marker_text(marker: str) -> None:
    if not isinstance(marker, str) or not marker:
        raise ExposureMarkerError("marker must be a non-empty string")
    if not marker.strip() or marker != marker.strip():
        raise ExposureMarkerError(
            "marker must not be whitespace-only or untrimmed")
    if len(marker) > _MAX_MARKER_LENGTH:
        raise ExposureMarkerError("marker exceeds maximum length")
    if not _VALID_MARKER.match(marker):
        raise ExposureMarkerError(
            "malformed marker (must be alphanumeric with limited punctuation)")
    if any(p.search(marker) for p in _SECRET_SHAPED):
        raise ExposureMarkerError(
            "marker contains credential/URL-shaped material (rejected)")


# =============================================================================
# Differential assessment inputs (structural, all IDs/references)
# =============================================================================

TRUSTED_CONFIRMATION_OPERATIONS = frozenset({
    "http_head_check",
    "http_get_evidence_check",
})


@dataclass(frozen=True)
class DifferentialSideRecord:
    """One assessed side: identity + outcome + provenance + evidence lines.

    Mirrors the fields the assessment engine consumes from EvidenceResult
    (evidence_collected, operation_category, status) plus the Phase 18
    identity fields. Evidence lines are STRUCTURAL strings only.
    """

    differential_pair_id: str
    role: DifferentialRole
    test_case_id: str
    program_id: str
    resource_url: str
    operation_category: str
    principal_ref: str
    observed_outcome: AuthorizationOutcome
    evidence_lines: Tuple[str, ...] = ()
    evidence_result_id: str = ""  # Phase 19.2: provenance link to EvidenceResult


@dataclass(frozen=True)
class DeclaredRelationship:
    """The human-declared authorization frame for the pair (never inferred).

    access_basis: OWNER / ROLE_BASED can carry a DENY expectation (signal
    path). PUBLIC / SHARED / ADMINISTRATIVE are declared-authorized bases.
    DELEGATED is decided ONLY by its explicit expectation. UNKNOWN never
    confirms.
    """

    access_basis: AccessBasis
    expected_outcome: AuthorizationOutcome


class DifferentialVerdictStatus(str, Enum):
    """Deterministic differential assessment outcomes (observation-only
    vocabulary extended to model CONFIRMED prerequisites explicitly)."""

    NO_FINDING = "no_finding"                          # declared-authorized / enforcement observed
    NEEDS_MORE_EVIDENCE = "needs_more_evidence"        # cannot assess (fail-closed)
    POTENTIAL = "potential"                            # violation signal, exposure unproven
    CONFIRMED = "confirmed"                            # deterministic exposure proven


@dataclass(frozen=True)
class DifferentialAssessmentVerdict:
    """The deterministic result. requires_human_review=True unconditionally.

    The declared relationship (access_basis + expected_outcome) is STAMPED
    into the verdict (Phase 19.2): the verdict is self-contained evidence, so
    a downstream bridge recomputes with the SAME relationship the assessment
    used — a caller can never re-validate a verdict under a different
    declared frame.
    """

    differential_pair_id: str
    status: DifferentialVerdictStatus
    reason: str
    requires_human_review: bool = True
    category: str = "idor"  # the existing VulnerabilityCategory.IDOR value
    access_basis: AccessBasis = AccessBasis.UNKNOWN
    expected_outcome: AuthorizationOutcome = AuthorizationOutcome.UNKNOWN

    def to_safe_dict(self) -> dict:
        return {
            "differential_pair_id": self.differential_pair_id,
            "status": self.status.value,
            "reason": self.reason,
            "requires_human_review": self.requires_human_review,
            "category": self.category,
            "access_basis": self.access_basis.value,
            "expected_outcome": self.expected_outcome.value,
        }


def _has_credential_material(lines: Sequence[str]) -> bool:
    """§13/§14: credential-shaped material in evidence → fail closed."""
    for line in lines:
        if any(p.search(line) for p in _SECRET_SHAPED):
            return True
        if re.search(r"(?i)\bcredential_ref\b", line):
            return True
    return False


# =============================================================================
# Marker validation (§5) — exact containment, variant-only, provenance-bound
# =============================================================================

@dataclass(frozen=True)
class MarkerValidationResult:
    matched: bool
    reason: str


def validate_exposure_marker(
    marker: str,
    pair_id: str,
    variant_record: DifferentialSideRecord,
    expected_test_case_id: Optional[str] = None,
) -> MarkerValidationResult:
    """Evaluate the declared marker against the VARIANT side's evidence ONLY.

    Requirements enforced (each fail-closed):
      - marker structurally valid (declaration-time rules re-checked);
      - evidence belongs to the same differential_pair_id;
      - evidence side is the VARIANT side (baseline never validates);
      - when expected_test_case_id is supplied, the evidence record's
        test_case_id must match EXACTLY (wrong-TC evidence never validates);
      - evidence came from a trusted confirmation operation;
      - evidence contains no credential-shaped material;
      - the marker appears in the variant evidence via EXACT containment.
    """
    try:
        _validate_marker_text(marker)
    except ExposureMarkerError as exc:
        return MarkerValidationResult(False, f"marker invalid: {exc}")
    if variant_record.differential_pair_id != pair_id:
        return MarkerValidationResult(
            False, "evidence pair_id does not match the declared marker pair")
    if variant_record.role is not DifferentialRole.VARIANT:
        return MarkerValidationResult(
            False, "marker may only be validated against the VARIANT side")
    if expected_test_case_id is not None and \
            variant_record.test_case_id != expected_test_case_id:
        return MarkerValidationResult(
            False, "evidence test_case_id does not match the declared "
                   "variant test case (cross-test evidence rejected)")
    if variant_record.operation_category not in TRUSTED_CONFIRMATION_OPERATIONS:
        return MarkerValidationResult(
            False, f"untrusted operation category "
                   f"{variant_record.operation_category!r}")
    if _has_credential_material(variant_record.evidence_lines):
        return MarkerValidationResult(
            False, "evidence contains credential-shaped material (fail-closed)")
    if any(marker in line for line in variant_record.evidence_lines):
        return MarkerValidationResult(
            True, "human-declared marker matched exactly in variant evidence")
    return MarkerValidationResult(
        False, "marker not found in variant evidence")


# =============================================================================
# The deterministic assessment (§6/§7)
# =============================================================================

def assess_authorization_differential(
    pair_id: str,
    baseline: DifferentialSideRecord,
    variant: DifferentialSideRecord,
    relationship: DeclaredRelationship,
    exposure_marker: Optional[str] = None,
    declared_variant_test_case_id: Optional[str] = None,
) -> DifferentialAssessmentVerdict:
    """Deterministic differential assessment. Pure function; no I/O; no AI.

    Decision order is fail-closed: every precondition is checked before any
    violation signal, and exposure (marker) is considered ONLY for
    confirmation — never as the trigger of a finding.

    ``declared_variant_test_case_id``: when the caller supplies the declared
    variant test-case identity (from the differential specification /
    attachment context), the variant record's test_case_id must match
    EXACTLY — a mismatch is a cross-test contamination and fails closed to
    NEEDS_MORE_EVIDENCE (Phase 19.2 §5.4 binding).

    The DECLARED relationship is stamped onto the returned verdict so the
    verdict is self-contained (Phase 19.2): downstream bridges recompute
    with the verdict's own relationship, never a caller-supplied one.
    """
    verdict = _decide_authorization_differential(
        pair_id, baseline, variant, relationship, exposure_marker,
        declared_variant_test_case_id)
    return replace(verdict,
                   access_basis=relationship.access_basis,
                   expected_outcome=relationship.expected_outcome)


def _decide_authorization_differential(
    pair_id: str,
    baseline: DifferentialSideRecord,
    variant: DifferentialSideRecord,
    relationship: DeclaredRelationship,
    exposure_marker: Optional[str] = None,
    declared_variant_test_case_id: Optional[str] = None,
) -> DifferentialAssessmentVerdict:
    """Internal decision core (see assess_authorization_differential)."""
    # 0. pair coherence (18.3 binding rules re-asserted)
    if baseline.differential_pair_id != pair_id or \
            variant.differential_pair_id != pair_id:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "pair id mismatch between declaration and side records")
    if declared_variant_test_case_id is not None and \
            variant.test_case_id != declared_variant_test_case_id:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "variant test_case_id does not match the declared variant test "
            "case (cross-test contamination rejected)")
    for rec in (baseline, variant):
        if rec.program_id != baseline.program_id:
            return DifferentialAssessmentVerdict(
                pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
                "cross-program side detected")
        if rec.resource_url != baseline.resource_url:
            return DifferentialAssessmentVerdict(
                pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
                "cross-resource side detected")
        if rec.operation_category not in TRUSTED_CONFIRMATION_OPERATIONS:
            return DifferentialAssessmentVerdict(
                pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
                f"untrusted operation category {rec.operation_category!r}")
        if _has_credential_material(rec.evidence_lines):
            return DifferentialAssessmentVerdict(
                pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
                "evidence contains credential-shaped material (fail-closed)")
    if baseline.principal_ref == variant.principal_ref:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "sides do not form a principal differential")
    if baseline.role is not DifferentialRole.BASELINE or \
            variant.role is not DifferentialRole.VARIANT:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "role integrity violation")

    # 1. relationship safety (declared, never inferred)
    if relationship.access_basis is AccessBasis.UNKNOWN:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "UNKNOWN relationship never produces a finding")
    if relationship.expected_outcome is AuthorizationOutcome.UNKNOWN:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "no explicit declared expectation (unknown stays unknown)")

    # 2. declared-authorized bases: an ALLOW is NOT a finding
    if relationship.access_basis in (AccessBasis.PUBLIC,
                                     AccessBasis.SHARED,
                                     AccessBasis.ADMINISTRATIVE):
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NO_FINDING,
            f"{relationship.access_basis.value} access is declared authorized")

    # 3. outcome comparison against the DECLARED expectation
    if variant.observed_outcome is AuthorizationOutcome.UNKNOWN:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "variant outcome unknown")
    if variant.observed_outcome == relationship.expected_outcome:
        if relationship.expected_outcome is AuthorizationOutcome.DENY:
            return DifferentialAssessmentVerdict(
                pair_id, DifferentialVerdictStatus.NO_FINDING,
                "authorization enforcement observed (DENY as declared)")
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NO_FINDING,
            "observed access matches the declared expectation")

    # 4. violation signal: declared DENY + observed ALLOW (OWNER / ROLE_BASED /
    #    DELEGATED-with-DENY — anything carrying an explicit DENY expectation
    #    that is not a declared-authorized basis)
    if relationship.expected_outcome is not AuthorizationOutcome.DENY:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE,
            "observed outcome differs from expectation but expectation is "
            "not an explicit DENY (fail-closed)")

    # 5. exposure consideration (confirmation ONLY)
    if exposure_marker is None:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.POTENTIAL,
            "authorization violation signal (declared DENY, observed ALLOW) "
            "without exposure evidence")
    marker_result = validate_exposure_marker(
        exposure_marker, pair_id, variant,
        expected_test_case_id=variant.test_case_id)
    if not marker_result.matched:
        return DifferentialAssessmentVerdict(
            pair_id, DifferentialVerdictStatus.POTENTIAL,
            f"authorization violation signal; exposure NOT confirmed "
            f"({marker_result.reason})")
    return DifferentialAssessmentVerdict(
        pair_id, DifferentialVerdictStatus.CONFIRMED,
        "deterministic protected-resource exposure: declared DENY observed "
        "ALLOW with the human-declared resource marker matched exactly in "
        "trusted-variant evidence")


# =============================================================================
# Deterministic observation evidence line (engine-facing format)
# =============================================================================

OBSERVATION_LINE_PREFIX = "AUTHORIZATION_DIFFERENTIAL_OBSERVATION"
_OBSERVATION_FIELDS = re.compile(
    r"^" + re.escape(OBSERVATION_LINE_PREFIX) +
    r"\[pair=(?P<pair>[0-9a-f]{32}) expected=(?P<expected>deny|allow|unknown) "
    r"observed=(?P<observed>deny|allow|unknown) role=(?P<role>baseline|variant)\]$")


def format_observation_line(pair_id: str, expected: AuthorizationOutcome,
                            observed: AuthorizationOutcome,
                            role: DifferentialRole) -> str:
    """Deterministic observation-evidence line for trusted-operation evidence."""
    return (f"{OBSERVATION_LINE_PREFIX}[pair={pair_id} "
            f"expected={expected.value} observed={observed.value} "
            f"role={role.value}]")


def parse_observation_line(line: str) -> Optional[Dict[str, str]]:
    """Exact-format parse (no interpretation). None for anything else."""
    m = _OBSERVATION_FIELDS.match(line.strip())
    return m.groupdict() if m else None


# =============================================================================
# Phase 19.2: verdict → VulnerabilityAssessment bridge (THE gated path)
# =============================================================================

class DifferentialAssessmentBridgeError(ValueError):
    """Fail-closed bridge violation (fabricated verdicts, wrong category,
    NO_FINDING results — never an echo of secret material)."""


_STATUS_MAP = {
    DifferentialVerdictStatus.POTENTIAL: None,       # resolved lazily (circular import)
    DifferentialVerdictStatus.CONFIRMED: None,
    DifferentialVerdictStatus.NEEDS_MORE_EVIDENCE: None,
}

_ENGINE_IDOR_EVIDENCE_CAP = 10


def build_vulnerability_assessment(
    verdict: DifferentialAssessmentVerdict,
    hypothesis,
    baseline: DifferentialSideRecord,
    variant: DifferentialSideRecord,
    exposure_marker: Optional[str] = None,
    declared_variant_test_case_id: Optional[str] = None,
):
    """Convert a VALIDATED differential verdict into a VulnerabilityAssessment.

    This is the ONE authoritative path to IDOR CONFIRMED (Phase 19.2 §20).
    Safety properties:

    - SELF-CONTAINED VERDICT: the declared relationship is stamped into the
      verdict (access_basis/expected_outcome); the bridge recomputes with the
      VERDICT'S OWN relationship — a caller can never re-validate a verdict
      under a different declared frame (Phase 19.2 design fix).
    - RE-VALIDATION: the verdict is recomputed from the supplied records via
      assess_authorization_differential (including the declared variant
      test-case binding) and must match exactly — a fabricated or stale
      verdict object cannot reach an assessment (fail-closed).
    - CATEGORY: the hypothesis MUST be VulnerabilityCategory.IDOR (the
      existing enum member; no second member exists or is created).
    - NO_FINDING produces NO assessment (declared-authorized observations are
      not findings) — DifferentialAssessmentBridgeError is raised instead.
    - DEFAULT POLICY UNCHANGED: the generic engine keeps idor NON-confirmable,
      so ordinary IDOR EvidenceResult + HTTP 200 can NEVER confirm (§9/§18).
      The bridge's re-validated verdict is the ONLY admission ticket.
    - requires_human_review=True (VulnerabilityAssessment's unconditional
      default) is preserved.
    - Determinism: assessment_id is generated by the engine's own
      _generate_assessment_id over (hypothesis_id, sorted test_case_ids,
      status) — identical inputs yield identical ids, so re-entry/retry/
      duplicate orchestration cannot create duplicate findings (§21).
    """
    from agent.vulnerability_assessment import (
        VulnerabilityAssessment,
        VulnerabilityAssessmentEngine,
        VulnerabilityAssessmentStatus,
    )
    from agent.vulnerability_intelligence import VulnerabilityCategory

    if hypothesis.category is not VulnerabilityCategory.IDOR:
        raise DifferentialAssessmentBridgeError(
            "bridge requires a VulnerabilityCategory.IDOR hypothesis")
    if verdict.differential_pair_id != baseline.differential_pair_id or \
            verdict.differential_pair_id != variant.differential_pair_id:
        raise DifferentialAssessmentBridgeError(
            "verdict pair id does not match the side records")
    verdict_relationship = DeclaredRelationship(
        access_basis=verdict.access_basis,
        expected_outcome=verdict.expected_outcome)
    recomputed = assess_authorization_differential(
        verdict.differential_pair_id, baseline, variant, verdict_relationship,
        exposure_marker=exposure_marker,
        declared_variant_test_case_id=declared_variant_test_case_id)
    if recomputed.status is not verdict.status:
        raise DifferentialAssessmentBridgeError(
            "verdict does not match the deterministic recomputation from the "
            "supplied records (fabricated/stale verdict rejected)")
    if verdict.status is DifferentialVerdictStatus.NO_FINDING:
        raise DifferentialAssessmentBridgeError(
            "NO_FINDING verdicts produce no assessment (declared-authorized "
            "observations are not findings)")

    if verdict.status is DifferentialVerdictStatus.CONFIRMED:
        status = VulnerabilityAssessmentStatus.CONFIRMED
    elif verdict.status is DifferentialVerdictStatus.POTENTIAL:
        status = VulnerabilityAssessmentStatus.POTENTIAL
    else:
        status = VulnerabilityAssessmentStatus.NEEDS_MORE_EVIDENCE

    # Supporting evidence: VARIANT-side lines only — the deterministic
    # observation line and (when declared) the marker-matched lines. Baseline
    # evidence NEVER satisfies variant exposure (§11). Supporting test cases
    # exist ONLY when there is actual support (POTENTIAL/CONFIRMED);
    # NEEDS_MORE_EVIDENCE carries none (no artificial upgrade, §6).
    supporting: List[str] = []
    for line in variant.evidence_lines:
        if parse_observation_line(line.strip()) is not None:
            supporting.append(line)
        elif exposure_marker is not None and exposure_marker in line:
            supporting.append(line)
    supporting = sorted(set(supporting))[:_ENGINE_IDOR_EVIDENCE_CAP]
    if status is VulnerabilityAssessmentStatus.CONFIRMED and not supporting:
        raise DifferentialAssessmentBridgeError(
            "CONFIRMED requires non-empty variant supporting evidence")
    supporting_tcs = ([variant.test_case_id]
                      if status in (VulnerabilityAssessmentStatus.POTENTIAL,
                                    VulnerabilityAssessmentStatus.CONFIRMED)
                      else [])

    engine = VulnerabilityAssessmentEngine()
    assessment_id = engine._generate_assessment_id(
        hypothesis.hypothesis_id,
        tuple(sorted({baseline.test_case_id, variant.test_case_id})),
        status.value,
    )
    result_ids = [r.evidence_result_id for r in (baseline, variant)
                  if r.evidence_result_id]

    return VulnerabilityAssessment(
        assessment_id=assessment_id,
        hypothesis_id=hypothesis.hypothesis_id,
        program_id=hypothesis.program_id,
        status=status,
        rationale=verdict.reason,
        supporting_test_cases=supporting_tcs,
        contradicting_test_cases=[],
        inconclusive_test_cases=[],
        failed_test_cases=[],
        supporting_evidence=supporting,
        contradicting_evidence=[],
        missing_expected_evidence=[],
        test_case_evidence_result_ids=result_ids,
        provenance_notes=(
            f"differential_pair_id={verdict.differential_pair_id} "
            f"baseline_tc={baseline.test_case_id} "
            f"variant_tc={variant.test_case_id} "
            f"access_basis={verdict.access_basis.value} "
            f"declared_expectation={verdict.expected_outcome.value} "
            f"source=differential_assessment; {verdict.reason}"),
    )
