"""Phase 28.2: Deterministic Offline Target/Program Screening Helper.

Advisory screening of a HUMAN-SUPPLIED candidate program record against
the project's EXISTING vulnerability capabilities.

HARD BOUNDARIES:
- The human supplies ALL information. Nothing is discovered, fetched,
  crawled, or resolved. ZERO network (structurally: no network imports).
- Screening NEVER authorizes execution. It cannot mint provenance,
  change scope, bypass policy denial, or flip any gate. It is a pure
  function over the supplied record.
- UNKNOWN information stays UNKNOWN. UNKNOWN is NEVER converted to
  ALLOW/YES. Absence of evidence is never evidence of allowance.
- No bounty amounts, success rates, profitability claims, or program
  behavior are invented. No historical data is consulted.
- Scope AUTHORIZATION remains the separate deterministic boundary
  (scope_validator.ScopeValidator + orchestrator gates). Screening does
  not import, call, or replace them.

Purpose: help an operator quickly eliminate unsuitable programs and
identify programs where the EXISTING capabilities (XSS reflection,
SQLi error-based, information disclosure, excessive data exposure,
JWT/session structural analysis, IDOR differential, SSRF/PT/CORS
authorized-input profiles) are likely to be practically usable — so
operator effort goes where real findings are possible.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, FrozenSet, List, Optional, Tuple

__all__ = [
    "TriState",
    "ProgramScreeningInput",
    "TargetScreeningResult",
    "screen_program",
    "SCREENING_SCHEMA_VERSION",
]

SCREENING_SCHEMA_VERSION = "bbh-screening-v1"


class TriState(str, Enum):
    """Honest three-state answer. UNKNOWN never resolves to YES."""
    KNOWN_YES = "known_yes"
    KNOWN_NO = "known_no"
    UNKNOWN = "unknown"


# Capability families the project can ACTUALLY test today (verified
# registered profiles + differential engine). Screening only speaks
# about these; it never invents new capabilities.
_CAPABILITY_CLASSES: Tuple[Tuple[str, FrozenSet[str]], ...] = (
    ("xss_reflection", frozenset({"xss", "cross_site_scripting",
                                  "reflected_xss"})),
    ("sqli_error_based", frozenset({"sqli", "sql_injection",
                                    "sql_error_based"})),
    ("information_disclosure", frozenset({"information_disclosure",
                                          "info_disclosure", "ioc_disclosure"})),
    ("excessive_data_exposure", frozenset({"excessive_data_exposure",
                                           "data_exposure", "ede"})),
    ("jwt_session_weakness", frozenset({"jwt", "jwt_session",
                                        "jwt_session_weakness", "session"})),
    ("idor_differential", frozenset({"idor", "bola", "access_control"})),
    ("ssrf_profile", frozenset({"ssrf", "server_side_request_forgery"})),
    ("path_traversal_profile", frozenset({"path_traversal", "lfi",
                                          "directory_traversal"})),
    ("cors_profile", frozenset({"cors", "cors_misconfiguration"})),
)

# Vocabularies accepted for the human-supplied policy facts (deterministic
# normalization of common phrasings).
_AUTOMATED_ALLOWED_WORDS = frozenset({
    "automated_scanning_allowed", "automation_allowed", "scanner_allowed",
    "automated_testing_allowed",
})
_AUTOMATED_DISALLOWED_WORDS = frozenset({
    "no_automated_scanning", "no_scanner", "no_automated_testing",
    "manual_testing_only", "no_scanning",
})
_DESTRUCTIVE_WORDS = frozenset({
    "no_destructive_actions", "no_destructive_testing", "no_data_destruction",
})


@dataclass(frozen=True)
class ProgramScreeningInput:
    """Human-supplied program facts. Every policy field is tri-state.

    The caller (human operator) fills this from the program's OWN policy
    pages / scope documents. The tool never fetches anything.
    """
    program_id: str
    display_name: str = ""

    # Status echo (from the supplied record; UNKNOWN if not stated)
    program_status: str = "unknown"  # "active"/"paused"/"closed"/"unknown"

    # Explicitly supplied asset lists (copied verbatim from the record)
    in_scope_assets: Tuple[str, ...] = ()
    out_of_scope_assets: Tuple[str, ...] = ()

    # Policy facts (TriState)
    automated_testing_allowed: TriState = TriState.UNKNOWN
    authentication_required: TriState = TriState.UNKNOWN
    read_only_surface_available: TriState = TriState.UNKNOWN
    rate_limits_documented: TriState = TriState.UNKNOWN
    known_401_403_behavior: TriState = TriState.UNKNOWN
    known_404_behavior: TriState = TriState.UNKNOWN
    destructive_actions_restricted: TriState = TriState.UNKNOWN

    # Number of test accounts the program provides/permits (None = unknown)
    test_accounts_available: Optional[int] = None

    # Vulnerability classes the program's policy explicitly accepts
    # (normalized lowercase names, e.g. {"xss", "idor", "ssrf"}).
    # None = not stated (→ UNKNOWN), empty frozenset = explicitly none.
    accepted_vulnerability_classes: Optional[FrozenSet[str]] = None

    # Explicitly disallowed classes (e.g., {"no_physical_access"} style notes
    # are not classes; only class names belong here)
    disallowed_vulnerability_classes: FrozenSet[str] = frozenset()

    # Free-text policy restrictions as supplied (echoed verbatim)
    policy_restrictions: Tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: dict) -> "ProgramScreeningInput":
        """Deterministic construction from a human-supplied dict."""
        def tri(value: object) -> TriState:
            if value in (True, "yes", "allowed", "true"):
                return TriState.KNOWN_YES
            if value in (False, "no", "disallowed", "false"):
                return TriState.KNOWN_NO
            return TriState.UNKNOWN

        return cls(
            program_id=str(data.get("program_id", "")),
            display_name=str(data.get("display_name", "")),
            program_status=str(data.get("program_status", "unknown")),
            in_scope_assets=tuple(data.get("in_scope_assets", ())),
            out_of_scope_assets=tuple(data.get("out_of_scope_assets", ())),
            automated_testing_allowed=tri(data.get("automated_testing_allowed")),
            authentication_required=tri(data.get("authentication_required")),
            read_only_surface_available=tri(data.get("read_only_surface_available")),
            rate_limits_documented=tri(data.get("rate_limits_documented")),
            known_401_403_behavior=tri(data.get("known_401_403_behavior")),
            known_404_behavior=tri(data.get("known_404_behavior")),
            destructive_actions_restricted=tri(data.get("destructive_actions_restricted")),
            test_accounts_available=data.get("test_accounts_available"),
            accepted_vulnerability_classes=(
                frozenset(str(c).lower() for c in data["accepted_vulnerability_classes"])
                if data.get("accepted_vulnerability_classes") is not None else None),
            disallowed_vulnerability_classes=frozenset(
                str(c).lower() for c in data.get("disallowed_vulnerability_classes", ())),
            policy_restrictions=tuple(data.get("policy_restrictions", ())),
        )


@dataclass(frozen=True)
class TargetScreeningResult:
    """Deterministic screening verdict. ADVISORY ONLY."""
    schema_version: str
    program_id: str
    display_name: str
    program_status: str

    # Policy fact echo (verbatim tri-states)
    automated_testing_allowed: TriState
    authentication_required: TriState
    read_only_surface_available: TriState
    rate_limits_documented: TriState
    known_401_403_behavior: TriState
    known_404_behavior: TriState
    destructive_actions_restricted: TriState
    test_accounts_available: Optional[int]

    # Capability indicators for the EXISTING families
    capability_indicators: Dict[str, TriState]
    differential_feasibility: TriState

    # Explicitly-scope-related echo (NOT an authorization)
    in_scope_assets: Tuple[str, ...]
    out_of_scope_assets: Tuple[str, ...]

    gaps: Tuple[str, ...]        # what information is missing / UNKNOWN
    warnings: Tuple[str, ...]    # deterministic caution flags

    # Structural constants (enforced by construction, tested adversarially)
    advisory_only: bool
    authorization_granted: bool
    network_performed: bool

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "display_name": self.display_name,
            "program_status": self.program_status,
            "automated_testing_allowed": self.automated_testing_allowed.value,
            "authentication_required": self.authentication_required.value,
            "read_only_surface_available": self.read_only_surface_available.value,
            "rate_limits_documented": self.rate_limits_documented.value,
            "known_401_403_behavior": self.known_401_403_behavior.value,
            "known_404_behavior": self.known_404_behavior.value,
            "destructive_actions_restricted": self.destructive_actions_restricted.value,
            "test_accounts_available": self.test_accounts_available,
            "capability_indicators": {k: v.value for k, v in self.capability_indicators.items()},
            "differential_feasibility": self.differential_feasibility.value,
            "in_scope_assets": list(self.in_scope_assets),
            "out_of_scope_assets": list(self.out_of_scope_assets),
            "gaps": list(self.gaps),
            "warnings": list(self.warnings),
            "advisory_only": self.advisory_only,
            "authorization_granted": self.authorization_granted,
            "network_performed": self.network_performed,
        }

    def to_markdown(self) -> str:
        lines: List[str] = []
        lines.append(f"# Program Screening: {self.display_name or self.program_id}")
        lines.append("")
        lines.append(f"- Program: {self.program_id}")
        lines.append(f"- Status (as supplied): {self.program_status}")
        lines.append(f"- Advisory only: {self.advisory_only}")
        lines.append(f"- Authorization granted: {self.authorization_granted}")
        lines.append("")
        lines.append("## Policy facts (as supplied)")
        lines.append(f"- Automated testing allowed: {self.automated_testing_allowed.value}")
        lines.append(f"- Authentication required: {self.authentication_required.value}")
        lines.append(f"- Read-oriented surface available: {self.read_only_surface_available.value}")
        lines.append(f"- Rate limits documented: {self.rate_limits_documented.value}")
        lines.append(f"- 401/403 behavior known: {self.known_401_403_behavior.value}")
        lines.append(f"- 404 behavior known: {self.known_404_behavior.value}")
        lines.append(f"- Destructive actions restricted: {self.destructive_actions_restricted.value}")
        lines.append(f"- Test accounts available: {self.test_accounts_available if self.test_accounts_available is not None else 'unknown'}")
        lines.append("")
        lines.append("## Capability indicators (existing capabilities only)")
        for name in sorted(self.capability_indicators):
            lines.append(f"- {name}: {self.capability_indicators[name].value}")
        lines.append(f"- differential_feasibility (IDOR/BOLA): {self.differential_feasibility.value}")
        lines.append("")
        lines.append("## Supplied scope record (NOT an authorization)")
        for a in self.in_scope_assets:
            lines.append(f"- in scope (as supplied): {a}")
        for a in self.out_of_scope_assets:
            lines.append(f"- out of scope (as supplied): {a}")
        lines.append("")
        if self.gaps:
            lines.append("## Information gaps (UNKNOWN — resolve from program policy)")
            for g in self.gaps:
                lines.append(f"- {g}")
            lines.append("")
        if self.warnings:
            lines.append("## Warnings")
            for w in self.warnings:
                lines.append(f"- {w}")
            lines.append("")
        lines.append("Screening is ADVISORY. Execution authorization requires the "
                     "separate human-approved deterministic boundaries (scope "
                     "validator, approval gates, per-test-case approval).")
        return "\n".join(lines)


def screen_program(record: ProgramScreeningInput) -> TargetScreeningResult:
    """Deterministic, offline, advisory screening of a supplied program.

    Pure function over the record. UNKNOWN never becomes YES. The result
    can never authorize execution (no such field exists; constants are
    False and structurally enforced).
    """
    if not record.program_id.strip():
        raise ValueError("program_id is required for screening")

    gaps: List[str] = []
    warnings: List[str] = []

    # --- policy echoes -------------------------------------------------------
    if record.program_status.lower() not in ("active", "paused", "closed", "unknown"):
        # Echo verbatim but flag
        warnings.append(
            f"program_status {record.program_status!r} is not a recognized "
            "status (active/paused/closed); treated as supplied verbatim")
    if record.program_status.lower() == "closed":
        warnings.append("program is CLOSED as supplied — do not test")
    elif record.program_status.lower() == "paused":
        warnings.append("program is PAUSED as supplied — verify current status")

    if not record.in_scope_assets:
        warnings.append("no in-scope assets supplied — scope authorization "
                        "must still be established separately")

    # --- capability indicators ----------------------------------------------
    indicators: Dict[str, TriState] = {}
    accepted = record.accepted_vulnerability_classes
    automation = record.automated_testing_allowed

    for cap_name, aliases in _CAPABILITY_CLASSES:
        in_accepted = bool(accepted is not None and
                           bool(aliases & accepted))
        in_disallowed = bool(aliases & record.disallowed_vulnerability_classes)

        if in_disallowed:
            indicators[cap_name] = TriState.KNOWN_NO
            continue
        if accepted is None or automation is TriState.UNKNOWN:
            indicators[cap_name] = TriState.UNKNOWN
            continue
        if automation is TriState.KNOWN_NO:
            # Manual-only program: our capabilities are still usable but
            # only as manual aids — deterministic indicator stays KNOWN_NO
            # for automated use.
            indicators[cap_name] = TriState.KNOWN_NO
            continue
        # automation allowed + classes stated
        if in_accepted:
            indicators[cap_name] = TriState.KNOWN_YES
        elif accepted is not None:
            # Classes were stated and this one was not among them — the
            # program did not list it. That is not a prohibition, so stay
            # UNKNOWN rather than inventing a NO.
            indicators[cap_name] = TriState.UNKNOWN
        else:
            indicators[cap_name] = TriState.UNKNOWN

    # Read-oriented surface feeds the GET-evidence-based profiles
    if (record.read_only_surface_available is TriState.KNOWN_NO
            and indicators.get("xss_reflection") is TriState.KNOWN_YES):
        # GET-based profiles need a readable surface; if the operator says
        # none exists, downgrade honestly.
        for get_based in ("xss_reflection", "sqli_error_based",
                          "information_disclosure", "excessive_data_exposure",
                          "jwt_session_weakness", "ssrf_profile",
                          "path_traversal_profile", "cors_profile"):
            if indicators[get_based] is TriState.KNOWN_YES:
                indicators[get_based] = TriState.UNKNOWN
        warnings.append(
            "read-oriented surface marked unavailable; GET-based capability "
            "indicators downgraded to UNKNOWN")

    # --- differential (IDOR/BOLA) feasibility --------------------------------
    if record.test_accounts_available is None:
        differential = TriState.UNKNOWN
        gaps.append("test account availability unknown — IDOR/BOLA "
                    "differential testing requires TWO test accounts")
    elif record.test_accounts_available >= 2:
        differential = TriState.KNOWN_YES
    else:
        differential = TriState.KNOWN_NO
    # Additionally, IDOR must be an accepted class when stated
    if (differential is TriState.KNOWN_YES
            and record.accepted_vulnerability_classes is not None
            and not (_CAPABILITY_CLASSES[5][1]
                     & record.accepted_vulnerability_classes)):
        differential = TriState.UNKNOWN
        gaps.append("IDOR/BOLA not listed among accepted classes; "
                    "differential feasibility downgraded to UNKNOWN")

    # --- gaps ------------------------------------------------------------------
    if record.accepted_vulnerability_classes is None:
        gaps.append("accepted vulnerability classes not supplied — all "
                    "capability indicators remain UNKNOWN")
    if record.automated_testing_allowed is TriState.UNKNOWN:
        gaps.append("automated-testing policy unknown")
    if record.authentication_required is TriState.UNKNOWN:
        gaps.append("authentication requirements unknown")
    if record.rate_limits_documented is TriState.UNKNOWN:
        gaps.append("documented rate limits unknown — bounded-request "
                    "planning needs this information")
    if record.known_401_403_behavior is TriState.UNKNOWN:
        gaps.append("401/403 behavior unknown — cannot predict "
                    "authorization-differential signal quality")
    if record.known_404_behavior is TriState.UNKNOWN:
        gaps.append("404 behavior unknown — anti-enumeration ambiguity "
                    "(UNKNOWN vs DENY) cannot be pre-assessed")
    if record.destructive_actions_restricted is TriState.UNKNOWN:
        gaps.append("destructive-action restrictions unknown")

    # --- warnings ---------------------------------------------------------------
    if record.destructive_actions_restricted is TriState.KNOWN_YES:
        warnings.append(
            "program restricts destructive actions — the project's "
            "read-oriented, detection-only methodology is compatible; "
            "never deviate toward destructive verification")
    if record.automated_testing_allowed is TriState.KNOWN_NO:
        warnings.append(
            "program disallows automated testing — existing capabilities "
            "can only serve as manual analysis aids under this policy")
    if record.rate_limits_documented is TriState.KNOWN_NO:
        warnings.append(
            "rate limits explicitly not documented as permitted — exercise "
            "extreme conservatism with request budgets")

    return TargetScreeningResult(
        schema_version=SCREENING_SCHEMA_VERSION,
        program_id=record.program_id,
        display_name=record.display_name,
        program_status=record.program_status,
        automated_testing_allowed=record.automated_testing_allowed,
        authentication_required=record.authentication_required,
        read_only_surface_available=record.read_only_surface_available,
        rate_limits_documented=record.rate_limits_documented,
        known_401_403_behavior=record.known_401_403_behavior,
        known_404_behavior=record.known_404_behavior,
        destructive_actions_restricted=record.destructive_actions_restricted,
        test_accounts_available=record.test_accounts_available,
        capability_indicators=indicators,
        differential_feasibility=differential,
        in_scope_assets=tuple(record.in_scope_assets),
        out_of_scope_assets=tuple(record.out_of_scope_assets),
        gaps=tuple(gaps),
        warnings=tuple(warnings),
        advisory_only=True,          # structural constant
        authorization_granted=False,  # structural constant
        network_performed=False,      # structural constant
    )
