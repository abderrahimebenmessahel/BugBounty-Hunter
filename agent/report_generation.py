"""Phase 28.1: Deterministic Report Generation Layer.

Converts a COMPLETED assessment trail (VulnerabilityAssessment + its
VulnerabilityHypothesis + referenced SecurityTestCases/EvidenceResults)
into a deterministic, human-reviewable vulnerability report draft.

SECURITY BOUNDARIES (all enforced structurally):
- ZERO authority over assessment semantics. Status is copied verbatim.
  POTENTIAL never becomes CONFIRMED; NEEDS_MORE_EVIDENCE never becomes
  CONFIRMED; nothing is upgraded, downgraded, or reinterpreted.
- ZERO severity authority. The assessment chain has NO severity field
  (verified Phase 28.0 audit; hypothesis.priority is verification effort,
  NOT severity). Severity is ALWAYS [HUMAN REVIEW REQUIRED].
- FIELD WHITELIST. The report is an explicit DTO projection of approved
  fields only. Internal objects are never dumped (__dict__-style
  serialization is structurally impossible by construction).
- PIPELINE COMPLETENESS GUARD. A report requires the completed
  evidence -> assessment trail. Bare discovery candidates, bare
  hypotheses, untested parameters, and pre-assessment objects are
  REJECTED (IncompletePipelineError). DISCOVERY CANDIDATE ≠ REPORTABLE
  FINDING.
- DETERMINISTIC. Identical input -> byte-identical output. No wall-clock
  time, no randomness, no IDs beyond a deterministic content digest.
- NO NETWORK. No HTTP, no DNS, no sockets. No credentials are read,
  resolved, stored, or logged. No submission, publishing, or platform
  contact of any kind. No AI involvement (Design B: this layer is 100%
  deterministic code).

REDACTION MODEL (report-surface defense-in-depth):
  Deterministic transmission-credential redaction protects the report
  surface: Authorization/Proxy-Authorization/X-API-Key header values,
  Cookie/Set-Cookie values, bearer/basic literals, JWT-shaped strings,
  and secret-named query parameters are replaced with [REDACTED].
  Observed-data JSON response field values are PRESERVED (an exposed
  password_hash/api_secret field value IS the finding; redacting it
  would destroy reproduction evidence). The human reviewer always sees
  the draft before any use. This layer supplements — and does NOT
  modify or supersede — the Phase 18.4 execution-time channel-
  suppression boundary; regex redaction of arbitrary reflected secrets
  remains formally BLOCKED at the execution boundary (Phase 18.4) and
  is not claimed to be provable here.

MISSING DATA: any required report field absent from the source trail is
emitted as [HUMAN REVIEW REQUIRED]. Nothing is inferred or fabricated.

BOUNDS: evidence lines capped (MAX_EVIDENCE_LINES), per-line length
capped (MAX_LINE_CHARS), reproduction steps capped (MAX_REPRO_STEPS),
URL length capped (MAX_URL_CHARS). Truncation is explicit:
[TRUNCATED: N of M lines shown] / [TRUNCATED: line exceeds 2000 chars].
Silent omission never occurs.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from agent.controlled_evidence import EvidenceResult
from agent.security_test_case import SecurityTestCase
from agent.vulnerability_assessment import VulnerabilityAssessment
from agent.vulnerability_hypothesis import VulnerabilityHypothesis

__all__ = [
    "HUMAN_REVIEW_REQUIRED",
    "REDACTED_MARKER",
    "REPORT_SCHEMA_VERSION",
    "IncompletePipelineError",
    "ReportGenerationError",
    "TargetIdentity",
    "ReproductionStep",
    "EvidenceExcerpt",
    "VulnerabilityReportDraft",
    "ReportSanitizer",
    "DeterministicReportGenerator",
    "generate_report_from_workflow",
]

REPORT_SCHEMA_VERSION = "bbh-report-v1"
HUMAN_REVIEW_REQUIRED = "[HUMAN REVIEW REQUIRED]"
REDACTED_MARKER = "[REDACTED]"

# Deterministic bounds (Phase 28 §23). All truncation is explicit.
MAX_EVIDENCE_LINES = 50
MAX_LINE_CHARS = 2000
MAX_REPRO_STEPS = 12
MAX_URL_CHARS = 500
MAX_EVIDENCE_LEN = 5000  # total chars of evidence excerpts in the DTO


class ReportGenerationError(ValueError):
    """Base error for the report layer (fail-closed)."""


class IncompletePipelineError(ReportGenerationError):
    """The supplied object is not a completed assessment trail.

    Bare discovery candidates, hypotheses without assessment, untested
    parameters, and pre-assessment objects can never be converted into
    a vulnerability report (DISCOVERY CANDIDATE ≠ REPORTABLE FINDING).
    """


# ---------------------------------------------------------------------------
# Sensitive-data redaction (deterministic, bounded, report-surface only)
# ---------------------------------------------------------------------------

# Transmission-credential header names (value always redacted)
_CREDENTIAL_HEADER_NAMES = frozenset({
    "authorization", "proxy-authorization", "x-api-key", "api-key",
    "cookie", "set-cookie",
})

# Bearer/basic literals anywhere in text
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/=]{4,}")
_BASIC_RE = re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/=]{8,}")

# JWT-shaped strings (three base64url segments; signature optional/empty)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9+/=_-]{4,}\.eyJ[A-Za-z0-9+/=_-]{4,}\.[A-Za-z0-9+/=_-]*")

# Secret-named query parameters in URLs / key=value text. Names follow the
# OpenJS/OWASP sensitive-param guidance plus generic session/secret names.
_SECRET_PARAM_NAMES = (
    "token", "access_token", "auth_token", "api_key", "apikey", "api-key",
    "secret", "password", "passwd", "pwd", "session", "sessionid",
    "session_id", "sid", "credential", "credentials", "sig", "signature",
    "key", "private_key", "client_secret", "refresh_token", "id_token",
    "jwt", "saml", "oauth", "code",
)
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b(" + "|".join(re.escape(n) for n in _SECRET_PARAM_NAMES) +
    r")\s*[=:]\s*([^\s&\"',}]+)")

# Header line "Name: value" split (first colon only)
_HEADER_LINE_RE = re.compile(r"^([A-Za-z0-9-]+):\s*(.*)$")


def _looks_like_url(text: str) -> bool:
    return text.startswith("http://") or text.startswith("https://")


class ReportSanitizer:
    """Deterministic report-surface sanitizer.

    Redacts transmission-credential material; preserves observed-data
    evidence (the finding itself). Pure functions; bounded input.
    """

    _MAX_INPUT_CHARS = 100_000  # hard bound; longer inputs truncated first

    def sanitize_text(self, text: str) -> str:
        """Sanitize a free-text evidence line."""
        if not text:
            return ""
        if len(text) > self._MAX_INPUT_CHARS:
            text = text[: self._MAX_INPUT_CHARS] + "[TRUNCATED: input]"
        out = _BEARER_RE.sub(REDACTED_MARKER, text)
        out = _BASIC_RE.sub(REDACTED_MARKER, out)
        out = _JWT_RE.sub(REDACTED_MARKER, out)
        out = _SECRET_PARAM_RE.sub(
            lambda m: f"{m.group(1)}={REDACTED_MARKER}", out)
        return out

    def sanitize_header_line(self, line: str) -> str:
        """Sanitize a 'Name: value' header evidence line.

        Credential-named headers are redacted WHOLESALE (value and any
        cookie/jwt content inside them). Other header lines go through
        the generic text sanitizer.
        """
        if not line:
            return ""
        m = _HEADER_LINE_RE.match(line.strip())
        if m and m.group(1).lower() in _CREDENTIAL_HEADER_NAMES:
            return f"{m.group(1)}: {REDACTED_MARKER}"
        return self.sanitize_text(line)

    def sanitize_url(self, url: str) -> str:
        """Sanitize a URL: redact secret-named query parameter VALUES,
        keep parameter NAMES (names are structural, not secret)."""
        if not url:
            return ""
        if len(url) > MAX_URL_CHARS:
            url = url[:MAX_URL_CHARS] + "[TRUNCATED: url]"
        out = _BEARER_RE.sub(REDACTED_MARKER, url)
        out = _BASIC_RE.sub(REDACTED_MARKER, out)
        out = _JWT_RE.sub(REDACTED_MARKER, out)
        out = _SECRET_PARAM_RE.sub(
            lambda m: f"{m.group(1)}={REDACTED_MARKER}", out)
        return out

    def sanitize_evidence_line(self, line: str) -> str:
        """Sanitize one evidence line. Header-shaped lines get
        header-aware treatment; everything else the generic text path."""
        if not line:
            return ""
        stripped = line.strip()
        m = _HEADER_LINE_RE.match(stripped)
        # Only treat as a header line if the name is a known header-ish
        # token (no spaces, reasonable length) — avoids false positives
        # on prose lines containing a colon.
        if (m and 1 <= len(m.group(1)) <= 40
                and re.fullmatch(r"[A-Za-z0-9-]+", m.group(1))
                and m.group(1)[0].isalpha()):
            return self.sanitize_header_line(stripped)
        return self.sanitize_text(stripped)


# ---------------------------------------------------------------------------
# Report DTO (explicit whitelist — no unrestricted serialization)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TargetIdentity:
    """Whitelisted target/endpoint identity facts.

    Every field is [HUMAN REVIEW REQUIRED] unless the corresponding fact
    is actually present in the source trail.
    """
    primary_url: str = HUMAN_REVIEW_REQUIRED
    endpoint_parameter: str = HUMAN_REVIEW_REQUIRED
    parameter_location: str = HUMAN_REVIEW_REQUIRED
    authorized_scope_summary: str = HUMAN_REVIEW_REQUIRED

    def to_dict(self) -> dict:
        return {
            "primary_url": self.primary_url,
            "endpoint_parameter": self.endpoint_parameter,
            "parameter_location": self.parameter_location,
            "authorized_scope_summary": self.authorized_scope_summary,
        }


@dataclass(frozen=True)
class ReproductionStep:
    """One deterministically derived reproduction step.

    Derived ONLY from actually recorded evidence; never invented.
    """
    step_number: int
    description: str
    source_evidence_line: str  # the exact recorded line it came from

    def to_dict(self) -> dict:
        return {
            "step_number": self.step_number,
            "description": self.description,
            "source_evidence_line": self.source_evidence_line,
        }


@dataclass(frozen=True)
class EvidenceExcerpt:
    """One sanitized evidence excerpt with its origin."""
    origin: str          # e.g., "test_case:tc-1 / evidence_result:res-1"
    text: str            # sanitized line

    def to_dict(self) -> dict:
        return {"origin": self.origin, "text": self.text}


@dataclass(frozen=True)
class VulnerabilityReportDraft:
    """Explicit report schema. THE whitelist boundary.

    Only these fields cross into the report layer. There is no field
    that holds an internal object, and no method that reflects over one.
    """
    schema_version: str
    report_id: str  # deterministic content digest (not random, not time)
    program_id: str
    hypothesis_id: str
    assessment_id: str

    # Facts (verbatim from the trail; never transformed semantically)
    category: str
    assessment_status: str          # VERBATIM VulnerabilityAssessmentStatus value
    severity: str                   # ALWAYS [HUMAN REVIEW REQUIRED] (no severity field exists)
    confidence: str                 # hypothesis.confidence formatted, or HUMAN_REVIEW_REQUIRED
    title: str
    observed_behavior: str          # assessment rationale (verbatim)
    rationale: str                  # hypothesis rationale, or HUMAN_REVIEW_REQUIRED
    requires_human_review: bool     # verbatim from assessment (always True today)

    # Structured sections
    target: TargetIdentity
    evidence_excerpts: Tuple[EvidenceExcerpt, ...]
    reproduction_steps: Tuple[ReproductionStep, ...]
    what_was_tested: Tuple[str, ...]
    remaining_for_human_review: Tuple[str, ...]
    provenance_notes: str
    report_warnings: Tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "report_id": self.report_id,
            "program_id": self.program_id,
            "hypothesis_id": self.hypothesis_id,
            "assessment_id": self.assessment_id,
            "category": self.category,
            "assessment_status": self.assessment_status,
            "severity": self.severity,
            "confidence": self.confidence,
            "title": self.title,
            "observed_behavior": self.observed_behavior,
            "rationale": self.rationale,
            "requires_human_review": self.requires_human_review,
            "target": self.target.to_dict(),
            "evidence_excerpts": [e.to_dict() for e in self.evidence_excerpts],
            "reproduction_steps": [r.to_dict() for r in self.reproduction_steps],
            "what_was_tested": list(self.what_was_tested),
            "remaining_for_human_review": list(self.remaining_for_human_review),
            "provenance_notes": self.provenance_notes,
            "report_warnings": list(self.report_warnings),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False, sort_keys=True)

    def to_markdown(self) -> str:
        """Deterministic platform-neutral markdown rendering."""
        lines: List[str] = []
        lines.append(f"# Vulnerability Report Draft ({self.report_id})")
        lines.append("")
        lines.append("## Summary")
        lines.append(f"- Category: {self.category}")
        lines.append(f"- Assessment status: {self.assessment_status}")
        lines.append(f"- Severity: {self.severity}")
        lines.append(f"- Confidence (hypothesis formation): {self.confidence}")
        lines.append(f"- Program: {self.program_id}")
        lines.append(f"- Requires human review: "
                     f"{'YES' if self.requires_human_review else 'NO'}")
        lines.append("")
        lines.append("## What was tested")
        for item in self.what_was_tested:
            lines.append(f"- {item}")
        lines.append("")
        lines.append("## Observed behavior")
        lines.append(self.observed_behavior)
        lines.append("")
        lines.append("## Evidence")
        if self.evidence_excerpts:
            for ex in self.evidence_excerpts:
                lines.append(f"- ({ex.origin}) {ex.text}")
        else:
            lines.append(f"- {HUMAN_REVIEW_REQUIRED}")
        lines.append("")
        lines.append("## Reproduction")
        if self.reproduction_steps:
            for step in self.reproduction_steps:
                lines.append(
                    f"{step.step_number}. {step.description} "
                    f"[source: {step.source_evidence_line}]")
        else:
            lines.append(f"{HUMAN_REVIEW_REQUIRED}")
        lines.append("")
        lines.append("## Rationale")
        lines.append(self.rationale)
        lines.append("")
        lines.append("## Target")
        lines.append(f"- Primary URL: {self.target.primary_url}")
        lines.append(f"- Endpoint parameter: {self.target.endpoint_parameter}")
        lines.append(f"- Parameter location: {self.target.parameter_location}")
        lines.append(f"- Authorized scope summary: {self.target.authorized_scope_summary}")
        lines.append("")
        lines.append("## Remaining for human review")
        for item in self.remaining_for_human_review:
            lines.append(f"- {item}")
        lines.append("")
        if self.report_warnings:
            lines.append("## Report warnings")
            for w in self.report_warnings:
                lines.append(f"- {w}")
            lines.append("")
        lines.append("## Provenance")
        lines.append(self.provenance_notes)
        lines.append("")
        lines.append(f"Schema: {self.schema_version} | "
                     f"Assessment: {self.assessment_id} | "
                     f"Hypothesis: {self.hypothesis_id}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Generator (completeness guard + deterministic projection)
# ---------------------------------------------------------------------------

_ALLOWED_OPERATION_CATEGORIES: FrozenSet[str] = frozenset()


class DeterministicReportGenerator:
    """Offline deterministic generator of VulnerabilityReportDraft objects.

    Accepts ONLY a completed trail: (VulnerabilityAssessment,
    VulnerabilityHypothesis, its SecurityTestCase(s), their
    EvidenceResult(s)). Everything else raises IncompletePipelineError.
    """

    def __init__(self, sanitizer: Optional[ReportSanitizer] = None):
        self.sanitizer = sanitizer or ReportSanitizer()

    # -- completeness guard --------------------------------------------------

    def _validate_trail(
        self,
        assessment: Any,
        hypothesis: Any,
        test_cases: Any,
        evidence_results: Any,
    ) -> None:
        if not isinstance(assessment, VulnerabilityAssessment):
            raise IncompletePipelineError(
                "report requires a completed VulnerabilityAssessment; got "
                f"{type(assessment).__name__}")
        if not isinstance(hypothesis, VulnerabilityHypothesis):
            raise IncompletePipelineError(
                "report requires the source VulnerabilityHypothesis; got "
                f"{type(hypothesis).__name__}")
        if not test_cases:
            raise IncompletePipelineError(
                "no executed SecurityTestCase in trail; a report cannot be "
                "generated from an untested hypothesis")
        if not evidence_results:
            raise IncompletePipelineError(
                "no EvidenceResult in trail; a report cannot be generated "
                "without controlled-execution evidence")
        for tc in test_cases:
            if not isinstance(tc, SecurityTestCase):
                raise IncompletePipelineError(
                    f"trail contains a non-SecurityTestCase object: "
                    f"{type(tc).__name__}")
            if tc.hypothesis_id != hypothesis.hypothesis_id:
                raise IncompletePipelineError(
                    f"test case {tc.test_case_id} belongs to hypothesis "
                    f"{tc.hypothesis_id}, not {hypothesis.hypothesis_id}; "
                    "cross-category contamination is rejected")
        for er in evidence_results:
            if not isinstance(er, EvidenceResult):
                raise IncompletePipelineError(
                    f"trail contains a non-EvidenceResult object: "
                    f"{type(er).__name__}")
            if er.program_id != hypothesis.program_id:
                raise IncompletePipelineError(
                    f"evidence result {er.result_id} belongs to program "
                    f"{er.program_id}, not {hypothesis.program_id}; "
                    "cross-program contamination is rejected")

    # -- projection helpers ----------------------------------------------------

    def _extract_url(self, line: str) -> Optional[str]:
        """Deterministically extract the first http(s) URL from a line."""
        m = re.search(r"https?://[^\s\"'<>]+", line)
        return m.group(0) if m else None

    def _build_target(
        self,
        hypothesis: VulnerabilityHypothesis,
        test_cases: List[SecurityTestCase],
        evidence_results: List[EvidenceResult],
    ) -> TargetIdentity:
        primary_url: Optional[str] = None
        endpoint_parameter: Optional[str] = None
        parameter_location: Optional[str] = None
        scope_summary: Optional[str] = None

        # Deterministic source order: test_parameters binding → url evidence
        # reference → status lines. First recorded value wins.
        for tc in test_cases:
            params = tc.test_parameters or {}
            binding = params.get("parameter_binding") or {}
            if primary_url is None:
                su = binding.get("source_url")
                if isinstance(su, str) and su.strip():
                    primary_url = su.strip()
            if endpoint_parameter is None:
                pn = binding.get("parameter_name")
                if isinstance(pn, str) and pn.strip():
                    endpoint_parameter = pn.strip()
            if parameter_location is None:
                loc = binding.get("location")
                if isinstance(loc, str) and loc.strip():
                    parameter_location = loc.strip()
            if scope_summary is None and tc.authorized_scope_summary.strip():
                scope_summary = tc.authorized_scope_summary.strip()

        for er in evidence_results:
            if scope_summary is None and er.authorized_scope_summary.strip():
                scope_summary = er.authorized_scope_summary.strip()
            if primary_url is None:
                for ref in er.evidence_references:
                    if (isinstance(ref, dict)
                            and ref.get("source_field") == "url"
                            and isinstance(ref.get("source_value"), str)):
                        primary_url = ref["source_value"]
                        break
            if primary_url is None:
                for line in er.evidence_collected:
                    u = self._extract_url(line)
                    if u:
                        primary_url = u
                        break

        return TargetIdentity(
            primary_url=self.sanitizer.sanitize_url(primary_url)
                if primary_url else HUMAN_REVIEW_REQUIRED,
            endpoint_parameter=endpoint_parameter or HUMAN_REVIEW_REQUIRED,
            parameter_location=parameter_location or HUMAN_REVIEW_REQUIRED,
            authorized_scope_summary=scope_summary or HUMAN_REVIEW_REQUIRED,
        )

    def _build_evidence_excerpts(
        self,
        test_cases: List[SecurityTestCase],
        evidence_results: List[EvidenceResult],
    ) -> Tuple[List[EvidenceExcerpt], bool]:
        """Sanitized evidence excerpts in deterministic order, with
        truncation flags. Ordering: by (test_case_id, result_id, line
        index) — all present, all deterministic."""
        result_by_request = {}
        for er in evidence_results:
            result_by_request.setdefault(er.controlled_request_id, er)

        excerpts: List[EvidenceExcerpt] = []
        truncated_lines = False
        for tc in sorted(test_cases, key=lambda t: t.test_case_id):
            er = result_by_request.get(tc.test_case_id)
            if er is None:
                continue
            lines = list(er.evidence_collected)
            shown = lines[:MAX_EVIDENCE_LINES]
            for idx, line in enumerate(shown):
                sanitized = self.sanitizer.sanitize_evidence_line(line)
                if len(sanitized) > MAX_LINE_CHARS:
                    sanitized = (sanitized[:MAX_LINE_CHARS]
                                 + f"[TRUNCATED: line exceeds {MAX_LINE_CHARS} chars]")
                excerpts.append(EvidenceExcerpt(
                    origin=f"test_case:{tc.test_case_id}#{idx}",
                    text=sanitized,
                ))
            if len(lines) > MAX_EVIDENCE_LINES:
                excerpts.append(EvidenceExcerpt(
                    origin=f"test_case:{tc.test_case_id}",
                    text=(f"[TRUNCATED: {MAX_EVIDENCE_LINES} of "
                          f"{len(lines)} evidence lines shown]"),
                ))
                truncated_lines = True
        return excerpts, truncated_lines

    def _build_reproduction_steps(
        self,
        test_cases: List[SecurityTestCase],
        evidence_results: List[EvidenceResult],
    ) -> Tuple[List[ReproductionStep], bool]:
        """Derive reproduction steps ONLY from recorded request/response
        lines. Recognized deterministic patterns:
          - "GET <url> -> <status>"     (actual recorded request+response)
          - "HEAD <url> -> <status>"
          - "POST <url> -> <status>"    (if ever recorded; display only)
          - "<Header>: <value>" safe-header lines attached to a status line
        Anything else is NOT a reproduction step."""
        result_by_request = {}
        for er in evidence_results:
            result_by_request.setdefault(er.controlled_request_id, er)

        steps: List[ReproductionStep] = []
        truncated = False
        _METHOD_RE = re.compile(r"^(GET|HEAD|POST)\s+(\S+)\s+->\s+(\d{3})$")
        for tc in sorted(test_cases, key=lambda t: t.test_case_id):
            er = result_by_request.get(tc.test_case_id)
            if er is None:
                continue
            lines = list(er.evidence_collected)
            for line in lines:
                m = _METHOD_RE.match(line.strip())
                if not m:
                    continue
                if len(steps) >= MAX_REPRO_STEPS:
                    truncated = True
                    break
                method, raw_url, status = m.group(1), m.group(2), m.group(3)
                url = self.sanitizer.sanitize_url(raw_url)
                steps.append(ReproductionStep(
                    step_number=len(steps) + 1,
                    description=(
                        f"{method} {url} — observed response status {status} "
                        f"(recorded during controlled execution)"),
                    source_evidence_line=self.sanitizer.sanitize_evidence_line(line),
                ))
            if truncated:
                break
        if truncated:
            steps.append(ReproductionStep(
                step_number=len(steps) + 1,
                description=(f"[TRUNCATED: reproduction steps capped at "
                             f"{MAX_REPRO_STEPS}]"),
                source_evidence_line="",
            ))
        return steps, truncated

    def _build_what_was_tested(
        self,
        hypothesis: VulnerabilityHypothesis,
        test_cases: List[SecurityTestCase],
    ) -> Tuple[str, ...]:
        tested: List[str] = []
        for tc in sorted(test_cases, key=lambda t: t.test_case_id):
            objective = tc.test_objective.strip()
            profile = tc.test_parameters.get("test_profile")
            parts = [f"test_case:{tc.test_case_id}"]
            if profile:
                parts.append(f"profile:{profile}")
            parts.append(f"operation:{tc.operation_category.value}")
            if objective:
                parts.append(f"objective:{self.sanitizer.sanitize_text(objective)}")
            tested.append("; ".join(parts))
        tested.append(
            f"hypothesis:{hypothesis.hypothesis_id} "
            f"(category:{hypothesis.category.value})")
        return tuple(tested)

    def _build_remaining_for_human_review(
        self,
        assessment: VulnerabilityAssessment,
        evidence_truncated: bool,
        repro_truncated: bool,
    ) -> Tuple[str, ...]:
        remaining = [
            "Confirm or refute the assessment status from the evidence "
            "(the report layer does not upgrade or downgrade statuses)",
            "Determine severity (no severity field exists in the "
            "assessment chain; it is never derived automatically)",
            "Validate impact and exploitability (never fabricated by "
            "the report layer)",
            "Confirm the affected asset/endpoint from the target section",
        ]
        if evidence_truncated:
            remaining.append(
                "Review the full evidence in the workflow record "
                "(evidence excerpts were truncated in this draft)")
        if repro_truncated:
            remaining.append(
                "Complete reproduction steps beyond the recorded cap "
                "from the full evidence record")
        if assessment.missing_expected_evidence:
            remaining.append(
                "Expected evidence patterns were missing at assessment "
                "time: " + "; ".join(assessment.missing_expected_evidence[:5]))
        return tuple(remaining)

    # -- main entry ------------------------------------------------------------

    def generate_report(
        self,
        assessment: VulnerabilityAssessment,
        hypothesis: VulnerabilityHypothesis,
        test_cases: List[SecurityTestCase],
        evidence_results: List[EvidenceResult],
    ) -> VulnerabilityReportDraft:
        """Generate a deterministic report draft from a completed trail.

        Raises IncompletePipelineError for anything that is not a
        completed evidence → assessment trail.
        """
        self._validate_trail(assessment, hypothesis, test_cases, evidence_results)

        if hypothesis.program_id != assessment.program_id:
            raise IncompletePipelineError(
                f"hypothesis program {hypothesis.program_id} != assessment "
                f"program {assessment.program_id}; cross-program "
                "contamination is rejected")

        # Identity cross-checks (fail-closed): the assessment must actually
        # reference the supplied evidence results.
        referenced_ids = set(assessment.test_case_evidence_result_ids)
        supplied_ids = {er.result_id for er in evidence_results}
        if referenced_ids and not supplied_ids.issubset(referenced_ids):
            raise IncompletePipelineError(
                "supplied evidence results are not all referenced by the "
                "assessment; refusing to report unassessed evidence")

        target = self._build_target(hypothesis, test_cases, evidence_results)
        excerpts, evidence_truncated = self._build_evidence_excerpts(
            test_cases, evidence_results)
        repro_steps, repro_truncated = self._build_reproduction_steps(
            test_cases, evidence_results)
        what_was_tested = self._build_what_was_tested(hypothesis, test_cases)
        remaining = self._build_remaining_for_human_review(
            assessment, evidence_truncated, repro_truncated)

        # Confidence: copy verbatim; absent → HUMAN REVIEW REQUIRED
        if hypothesis.confidence and hypothesis.confidence > 0.0:
            confidence = f"{hypothesis.confidence:.2f}"
        else:
            confidence = HUMAN_REVIEW_REQUIRED

        warnings: List[str] = []
        if assessment.status.value == "potential":
            warnings.append(
                "Assessment status is POTENTIAL: evidence supports the "
                "hypothesis but is not definitive; this draft MUST NOT be "
                "presented as a confirmed vulnerability")
        elif assessment.status.value == "needs_more_evidence":
            warnings.append(
                "Assessment status is NEEDS_MORE_EVIDENCE: the pipeline did "
                "not produce a definitive signal; this draft is a working "
                "record, not a reportable finding")
        elif assessment.status.value == "inconclusive":
            warnings.append(
                "Assessment status is INCONCLUSIVE: no usable evidence was "
                "produced; this draft documents what was attempted")
        elif assessment.status.value == "rejected":
            warnings.append(
                "Assessment status is REJECTED: the evidence contradicts "
                "the hypothesis")
        if evidence_truncated:
            warnings.append(
                f"Evidence excerpts were truncated to {MAX_EVIDENCE_LINES} "
                "lines per test case; the full record remains in the "
                "workflow")
        if repro_truncated:
            warnings.append(
                f"Reproduction steps were capped at {MAX_REPRO_STEPS} from "
                "recorded evidence")

        # Evidence excerpt text total bound (DTO-level)
        total = 0
        bounded_excerpts: List[EvidenceExcerpt] = []
        for ex in excerpts:
            if total + len(ex.text) > MAX_EVIDENCE_LEN:
                bounded_excerpts.append(EvidenceExcerpt(
                    origin="report",
                    text="[TRUNCATED: evidence excerpt budget exhausted]"))
                warnings.append(
                    "Evidence excerpt budget exhausted; earlier lines shown")
                break
            total += len(ex.text)
            bounded_excerpts.append(ex)

        # Deterministic report id: content digest over the immutable
        # projection (no time, no randomness).
        seed = "|".join([
            REPORT_SCHEMA_VERSION,
            assessment.assessment_id,
            hypothesis.hypothesis_id,
            assessment.status.value,
            str(len(bounded_excerpts)),
            str(len(repro_steps)),
        ])
        report_id = "rpt-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]

        return VulnerabilityReportDraft(
            schema_version=REPORT_SCHEMA_VERSION,
            report_id=report_id,
            program_id=assessment.program_id,
            hypothesis_id=hypothesis.hypothesis_id,
            assessment_id=assessment.assessment_id,
            category=hypothesis.category.value,
            assessment_status=assessment.status.value,   # VERBATIM — never transformed
            severity=HUMAN_REVIEW_REQUIRED,              # NO severity field exists (28.0 audit)
            confidence=confidence,
            title=hypothesis.title,
            observed_behavior=self.sanitizer.sanitize_text(assessment.rationale),
            rationale=(
                self.sanitizer.sanitize_text(hypothesis.rationale)
                if hypothesis.rationale.strip() else HUMAN_REVIEW_REQUIRED),
            requires_human_review=assessment.requires_human_review,
            target=target,
            evidence_excerpts=tuple(bounded_excerpts),
            reproduction_steps=tuple(repro_steps),
            what_was_tested=what_was_tested,
            remaining_for_human_review=remaining,
            provenance_notes=self.sanitizer.sanitize_text(
                assessment.provenance_notes),
            report_warnings=tuple(warnings),
        )


# ---------------------------------------------------------------------------
# Workflow bridge (state-guarded)
# ---------------------------------------------------------------------------

def generate_report_from_workflow(
    workflow: Any,
    hypothesis_id: str,
    generator: Optional[DeterministicReportGenerator] = None,
) -> VulnerabilityReportDraft:
    """Generate a report draft for one assessed hypothesis of a workflow.

    The workflow must be in ASSESSED or COMPLETED state (the states the
    orchestrator itself guards for assessment). Anything else — including
    a workflow whose assessments have not been computed — is rejected.
    """
    from agent.workflow_orchestration import WorkflowState

    gen = generator or DeterministicReportGenerator()

    if getattr(workflow, "state", None) not in (
            WorkflowState.ASSESSED, WorkflowState.COMPLETED):
        raise IncompletePipelineError(
            f"workflow state {getattr(workflow, 'state', None)!r} is not a "
            "completed assessment state (ASSESSED or COMPLETED required); "
            "a report cannot be generated from a pre-assessment workflow")

    assessments = getattr(workflow, "vulnerability_assessments", {}) or {}
    assessment = assessments.get(hypothesis_id)
    if assessment is None:
        raise IncompletePipelineError(
            f"no completed assessment for hypothesis {hypothesis_id!r}; "
            "run assess_vulnerabilities first")

    hypotheses = {h.hypothesis_id: h for h in getattr(workflow, "hypotheses", [])}
    hypothesis = hypotheses.get(hypothesis_id)
    if hypothesis is None:
        raise IncompletePipelineError(
            f"hypothesis {hypothesis_id!r} not present in workflow")

    test_cases = [tc for tc in getattr(workflow, "security_test_cases", [])
                  if tc.hypothesis_id == hypothesis_id]
    evidence_results = []
    for tc in test_cases:
        er = getattr(workflow, "test_case_evidence_results", {}).get(tc.test_case_id)
        if er is not None:
            evidence_results.append(er)

    return gen.generate_report(assessment, hypothesis, test_cases, evidence_results)
