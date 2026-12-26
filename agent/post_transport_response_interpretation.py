"""Offline, post-transport interpretation of already-recorded evidence.

This module deliberately sits outside Phase 31.  It neither contacts a target
nor changes an :class:`EvidenceResult`; it only makes an immutable audit record
from evidence lines that the transport already recorded.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Iterable, Tuple

from agent.controlled_evidence import EvidenceResult


STRUCTURED_API_ERROR = "structured_api_error"
_JSON_CONTENT_TYPE = re.compile(r"^application/(?:json|[a-z0-9.!#$&^_-]+\+json)$")
_STATUS_LINE = re.compile(r"^GET\s+\S+\s+->\s+(\d{3})$")
_CONTENT_LENGTH = re.compile(r"^Content-Length:\s*(\d+)\s+bytes$")
_BODY_PREVIEW = re.compile(r"^Body preview \((\d+) chars\): (.*)$", re.DOTALL)
_CLASSIFICATION = re.compile(r"^Response classification:\s*([a-z_]+)\b.*$", re.DOTALL)

# A CDN or infrastructure name alone is intentionally absent.  These strings
# are evidence of a challenge rather than merely evidence of a delivery tier.
_EXPLICIT_CHALLENGE_MARKERS = (
    "cloudflare challenge",
    "checking your browser",
    "__cf_chl_",
    "edge challenge",
    "please enable javascript",
)


def evidence_lines_digest(lines: Iterable[str]) -> str:
    """Return the stable digest of the exact persisted evidence-line sequence."""
    items = tuple(lines)
    if not all(isinstance(line, str) for line in items):
        raise ValueError("evidence lines must be strings")
    return hashlib.sha256(
        json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def provenance_reference_from_token(token) -> Tuple[Tuple[str, str], ...]:
    """Extract a minimal, immutable provenance reference from a real token."""
    if token is None:
        raise ValueError("post-transport interpretation requires provenance")
    classification = getattr(token, "classification", None)
    classification_value = getattr(classification, "value", classification)
    values = (
        ("transport_type", getattr(token, "transport_type", None)),
        ("classification", classification_value),
        ("timestamp", getattr(token, "timestamp", None)),
        ("request_id", getattr(token, "request_id", None)),
    )
    if not all(isinstance(value, str) and value for _name, value in values):
        raise ValueError("post-transport provenance is incomplete")
    return tuple(values)


@dataclass(frozen=True)
class PostTransportResponseInterpretation:
    """A provenance-bound audit interpretation; never an execution decision."""

    original_classification: str
    interpreted_classification: str
    deterministic_reasons: Tuple[str, ...]
    result_id: str
    controlled_request_id: str
    bounded_plan_id: str
    program_id: str
    operation_category: str
    evidence_lines_digest: str
    provenance_reference: Tuple[Tuple[str, str], ...]
    approval_required: bool = True
    test_authorized: bool = False
    execution_permitted: bool = False

    def __post_init__(self) -> None:
        # ``frozen=True`` prevents attribute assignment but not mutations made
        # through a caller-owned list.  Canonicalize both collections before
        # validation so no mutable constructor alias can survive.
        if (isinstance(self.deterministic_reasons, (str, bytes))
                or isinstance(self.provenance_reference, (str, bytes))):
            raise ValueError("invalid post-transport interpretation")
        try:
            reasons = tuple(self.deterministic_reasons)
            provenance = tuple((name, value) for name, value in self.provenance_reference)
        except (TypeError, ValueError):
            raise ValueError("invalid post-transport interpretation") from None
        object.__setattr__(self, "deterministic_reasons", reasons)
        object.__setattr__(self, "provenance_reference", provenance)
        identifiers = (
            self.original_classification, self.interpreted_classification,
            self.result_id, self.controlled_request_id, self.bounded_plan_id,
            self.program_id, self.operation_category, self.evidence_lines_digest,
        )
        if (not all(isinstance(item, str) and item for item in identifiers)
                or not re.fullmatch(r"[0-9a-f]{64}", self.evidence_lines_digest)
                or not all(isinstance(reason, str) and reason for reason in reasons)
                or not self.provenance_reference
                or self.approval_required is not True
                or self.test_authorized is not False
                or self.execution_permitted is not False):
            raise ValueError("invalid post-transport interpretation")
        if tuple(name for name, _value in provenance) != (
            "transport_type", "classification", "timestamp", "request_id"):
            raise ValueError("invalid post-transport provenance reference")
        if not all(isinstance(value, str) and value for _name, value in provenance):
            raise ValueError("invalid post-transport provenance reference")

    def to_dict(self) -> dict:
        return {
            "original_classification": self.original_classification,
            "interpreted_classification": self.interpreted_classification,
            "deterministic_reasons": list(self.deterministic_reasons),
            "result_id": self.result_id,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "program_id": self.program_id,
            "operation_category": self.operation_category,
            "evidence_lines_digest": self.evidence_lines_digest,
            "provenance_reference": dict(self.provenance_reference),
            "approval_required": True,
            "test_authorized": False,
            "execution_permitted": False,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PostTransportResponseInterpretation":
        if not isinstance(data, dict):
            raise ValueError("post-transport interpretation must be a dictionary")
        provenance = data.get("provenance_reference")
        if not isinstance(provenance, dict):
            raise ValueError("post-transport provenance reference must be a dictionary")
        return cls(
            original_classification=data.get("original_classification", ""),
            interpreted_classification=data.get("interpreted_classification", ""),
            deterministic_reasons=tuple(data.get("deterministic_reasons", ())),
            result_id=data.get("result_id", ""),
            controlled_request_id=data.get("controlled_request_id", ""),
            bounded_plan_id=data.get("bounded_plan_id", ""),
            program_id=data.get("program_id", ""),
            operation_category=data.get("operation_category", ""),
            evidence_lines_digest=data.get("evidence_lines_digest", ""),
            provenance_reference=tuple((name, provenance.get(name)) for name in (
                "transport_type", "classification", "timestamp", "request_id")),
            approval_required=data.get("approval_required", True),
            test_authorized=data.get("test_authorized", False),
            execution_permitted=data.get("execution_permitted", False),
        )


def _first_match(lines: Tuple[str, ...], pattern: re.Pattern[str]):
    for line in lines:
        matched = pattern.fullmatch(line)
        if matched:
            return matched
    return None


def _original_classification(lines: Tuple[str, ...]) -> str:
    matched = _first_match(lines, _CLASSIFICATION)
    return matched.group(1) if matched else "unknown"


def _has_explicit_challenge_marker(lines: Tuple[str, ...]) -> bool:
    material = "\n".join(lines).lower()
    return any(marker in material for marker in _EXPLICIT_CHALLENGE_MARKERS)


def _structured_error_state(lines: Tuple[str, ...], status: int) -> str:
    """Return structured, not_structured, or unavailable without guessing."""
    content_type = next((line.split(":", 1)[1].split(";", 1)[0].strip().lower()
                         for line in lines if line.lower().startswith("content-type:")), "")
    if not _JSON_CONTENT_TYPE.fullmatch(content_type):
        return "not_structured"
    length_match = _first_match(lines, _CONTENT_LENGTH)
    preview_match = _first_match(lines, _BODY_PREVIEW)
    if length_match is None or preview_match is None:
        return "unavailable"
    declared_bytes = int(length_match.group(1))
    declared_chars = int(preview_match.group(1))
    body = preview_match.group(2)
    # The persisted preview can be used only when it proves it is the complete
    # byte body.  This excludes truncated or ambiguous text without rebuilding
    # a carrier or retaining raw bytes.
    if len(body) != declared_chars or len(body.encode("utf-8")) != declared_bytes:
        return "unavailable"
    try:
        def reject_duplicates(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON key")
                result[key] = value
            return result
        decoded = json.loads(body, object_pairs_hook=reject_duplicates)
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return "unavailable"
    if not isinstance(decoded, dict):
        return "not_structured"
    error_code = decoded.get("error_code")
    if isinstance(error_code, bool) or not isinstance(error_code, (int, float)):
        return "not_structured"
    if error_code != status:
        return "not_structured"
    return ("structured" if (isinstance(decoded.get("error_type"), str)
                               or isinstance(decoded.get("error_message"), str))
            else "not_structured")


def interpret_evidence_result(result: EvidenceResult) -> PostTransportResponseInterpretation:
    """Interpret existing evidence lines without changing their source result."""
    if not isinstance(result, EvidenceResult):
        raise ValueError("post-transport interpretation requires EvidenceResult")
    lines = tuple(result.evidence_collected)
    digest = evidence_lines_digest(lines)
    provenance = provenance_reference_from_token(result.provenance_token)
    original = _original_classification(lines)
    status_match = _first_match(lines, _STATUS_LINE)
    if status_match is None:
        interpreted, reasons = original, ("status_unavailable_preserved_original",)
    else:
        status = int(status_match.group(1))
        if status == 429:
            interpreted, reasons = "rate_limited", ("http_429_precedence",)
        elif 300 <= status < 400:
            interpreted, reasons = "redirect", ("http_redirect_precedence",)
        elif _has_explicit_challenge_marker(lines):
            interpreted, reasons = "waf_challenge", ("explicit_challenge_marker",)
        elif 400 <= status < 600 and _structured_error_state(lines, status) == "structured":
            interpreted, reasons = STRUCTURED_API_ERROR, (
                "complete_json_error_structure", "error_code_matches_http_status")
        elif 400 <= status < 600 and _structured_error_state(lines, status) == "unavailable":
            interpreted, reasons = original, ("json_evidence_incomplete_preserved_original",)
        elif 400 <= status < 600:
            interpreted, reasons = "transport_error", ("http_error_without_complete_structured_error",)
        elif 200 <= status < 300 and original == "success":
            interpreted, reasons = "success", ("original_success_preserved",)
        else:
            interpreted, reasons = original, ("unhandled_status_preserved_original",)
    return PostTransportResponseInterpretation(
        original_classification=original,
        interpreted_classification=interpreted,
        deterministic_reasons=reasons,
        result_id=result.result_id,
        controlled_request_id=result.controlled_request_id,
        bounded_plan_id=result.bounded_plan_id,
        program_id=result.program_id,
        operation_category=result.operation_category.value,
        evidence_lines_digest=digest,
        provenance_reference=provenance,
    )
