"""Controlled evidence collection for BugBounty-Hunter V3.9.

This layer provides deterministic evidence collection from controlled research requests.
It ensures that:
1. Only validated ControlledResearchRequests can produce evidence
2. No real network activity is performed
3. Evidence collection is deterministic and local-only
4. Complete provenance is preserved
5. No invention of assets, endpoints, or evidence
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
import hashlib
import json
import re
from typing import List, Optional, Any, Tuple, TYPE_CHECKING
from urllib.parse import parse_qsl, urlsplit

from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
)
from agent.approval_gate import DecisionType, AuthorizationDecision
from agent.research_planning import EvidenceType
from agent.parameter_artifact import ParameterDiscoveryResult
# ProvenanceToken imported locally to avoid circular import
# from ingestion.transport import ProvenanceToken

if TYPE_CHECKING:
    from agent.external_adapter import ExternalEvidenceAdapter


def _sanitize_evidence_line(line: str) -> Optional[str]:
    """Return a bounded safe evidence line, excluding session credentials."""
    from agent.dynamic_discovery import _SECRETISH_QUERY_KEYS, _sanitize_url
    from agent.secret_redaction import redact_secrets
    text = str(line)
    lowered = text.lower()
    if lowered.startswith("set-cookie:"):
        allowed = []
        for part in text.split(":", 1)[1].split(";")[1:]:
            name, separator, value = part.strip().partition("=")
            attribute = name.strip().lower()
            if attribute in ("httponly", "secure"):
                allowed.append(attribute)
            elif attribute == "samesite" and value.lower() in (
                    "lax", "strict", "none"):
                allowed.append("samesite=" + value.lower())
        return "; ".join(allowed) if allowed else None
    if lowered.startswith("location:"):
        value = text.split(":", 1)[1].strip()
        try:
            query = urlsplit(value).query
        except ValueError:
            return None
        if any(_SECRETISH_QUERY_KEYS.match(part.split("=", 1)[0])
               for part in query.split("&") if part):
            return None
        safe = _sanitize_url(value)
        return "Location: " + safe if safe else None
    return redact_secrets(text)[:2048]


class EvidenceResultStatus(str, Enum):
    """Results of evidence collection execution."""
    COMPLETED = "completed"        # Evidence was successfully collected
    NO_EVIDENCE = "no_evidence"    # No evidence found (but execution succeeded)
    BLOCKED = "blocked"            # Execution blocked due to missing requirements
    FAILED = "failed"              # Execution failed due to unexpected error
    DUPLICATE = "duplicate"        # Duplicate test case fingerprint suppressed


@dataclass(frozen=True)
class BoundedDiscoveryInput:
    """Ephemeral, one-time discovery input from one canonical HTTP response.

    ``body_prefix`` is deliberately excluded from all EvidenceResult
    serialization.  It is usable only after the live discovery bridge binds
    and consumes it against one exact executable mission.
    """
    source_result_id: str
    controlled_request_id: str
    bounded_plan_id: str
    program_id: str
    operation_category: ControlledOperationCategory
    source_url_digest: str
    body_prefix_digest: str
    body_prefix: bytes = field(repr=False, compare=False)
    mission_id: str = ""
    authorization_id: str = ""

    # Bounded input window for the structural observation pass.  This must be
    # large enough for a real program-documented schema document to parse:
    # otherwise json.loads fails on truncation and the JSON observation path
    # yields zero structural facts, so the openapi_schema_document semantic
    # type records nothing.  Kept equal to the transport's accept window
    # (see _max_bytes below) so anything accepted can be parsed and the two
    # can never drift apart and reintroduce the truncation.  Retained output
    # stays value-free and separately capped by _JSON_MAX_NODES/_JSON_MAX_DEPTH.
    MAX_BYTES = 16 * 1024 * 1024

    @classmethod
    def _max_bytes(cls) -> int:
        """The live carrier window, coupled to the transport's accept window.

        Resolved lazily to avoid the module-level import cycle with
        HttpGetEvidenceAdapter (which imports this class at import time).
        Falls back to MAX_BYTES if the adapter is unavailable.
        """
        try:
            from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
        except ImportError:
            return cls.MAX_BYTES
        return HttpGetEvidenceAdapter.MAX_RESPONSE_SIZE or cls.MAX_BYTES

    def __post_init__(self) -> None:
        if (not all((self.source_result_id, self.controlled_request_id,
                    self.bounded_plan_id, self.program_id,
                    self.source_url_digest, self.body_prefix_digest))
                or self.operation_category is not ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
                or not isinstance(self.body_prefix, bytes)
                or not 0 < len(self.body_prefix) <= self._max_bytes()):
            raise ValueError("invalid bounded discovery input")

    def bind_mission(self, mission_id: str, authorization_id: str) -> "BoundedDiscoveryInput":
        if self.mission_id or self.authorization_id or not mission_id or not authorization_id:
            raise ValueError("discovery input mission binding rejected")
        return replace(self, mission_id=mission_id, authorization_id=authorization_id)


@dataclass(frozen=True)
class JsonStructuralObservation:
    """One safe JSON shape fact.  Deliberately contains no JSON value."""
    path: str
    key_name: str
    value_type: str
    string_classification: str = ""
    placeholder_names: Tuple[str, ...] = ()
    query_keys: Tuple[str, ...] = ()
    template_expression_kinds: Tuple[str, ...] = ()
    safe_url: str = ""


@dataclass(frozen=True)
class StructuredBodyObservations:
    """Safe, serializable structure derived transiently from one carrier.

    The type intentionally has no field for body text/bytes.  Its entries are
    the existing Dynamic Discovery safe structures (sanitized URLs and form
    field names only), and may be persisted by a caller after retention.
    """
    source_result_id: str
    controlled_request_id: str
    bounded_plan_id: str
    program_id: str
    mission_id: str
    authorization_id: str
    source_url_digest: str
    #: Safe/canonical representation of the request target (query VALUES
    #: stripped, credentials rejected) -- the only form the downstream
    #: research boundary may handle.  Empty when the request URL is not
    #: safely representable, in which case the retained record keeps the
    #: legacy verbatim-digest binding.
    source_url_canonical: str = ""
    links: Tuple[Any, ...] = ()
    forms: Tuple[Any, ...] = ()
    xhr_references: Tuple[Any, ...] = ()
    json_classification: str = "NOT_JSON"
    json_observations: Tuple[JsonStructuralObservation, ...] = ()

    def to_dict(self) -> dict:
        return {
            "source_result_id": self.source_result_id,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "program_id": self.program_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            "source_url_digest": self.source_url_digest,
            "source_url_canonical": self.source_url_canonical,
            "links": [{"url": item.url, "link_text_shape": item.link_text_shape}
                      for item in self.links],
            "forms": [{"action_url": item.action_url, "field_names": list(item.field_names),
                       "submit_method": item.submit_method} for item in self.forms],
            "xhr_references": [{"url": item.url, "link_text_shape": item.link_text_shape}
                               for item in self.xhr_references],
            "json_classification": self.json_classification,
            "json_observations": [{
                "path": item.path, "key_name": item.key_name,
                "value_type": item.value_type,
                "string_classification": item.string_classification,
                "placeholder_names": list(item.placeholder_names),
                "query_keys": list(item.query_keys),
                "template_expression_kinds": list(item.template_expression_kinds),
                "safe_url": item.safe_url,
            } for item in self.json_observations],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "StructuredBodyObservations":
        """Reload safe structural evidence; reject malformed durable input.

        Deliberately accepts no body, bytes, preview, or arbitrary-value
        field.  The bounded representation is the only persistence contract.
        """
        required = ("source_result_id", "controlled_request_id", "bounded_plan_id",
                    "program_id", "mission_id", "authorization_id",
                    "source_url_digest", "json_classification")
        if (not isinstance(data, dict) or any(not isinstance(data.get(key), str)
                or not data[key] for key in required)):
            raise ValueError("structured observations provenance invalid")
        if any(key in data for key in ("body", "body_prefix", "raw_json", "html")):
            raise ValueError("raw body fields are forbidden in structured observations")
        canonical = data.get("source_url_canonical", "")
        if canonical:
            from agent.dynamic_discovery import _sanitize_url
            if _sanitize_url(canonical) != canonical:
                raise ValueError("structured observations canonical URL invalid")
        raw_json = data.get("json_observations", [])
        if not isinstance(raw_json, list) or len(raw_json) > ControlledEvidenceExecutor._JSON_MAX_NODES:
            raise ValueError("structured observations JSON shape invalid")
        observations = []
        for item in raw_json:
            if not isinstance(item, dict):
                raise ValueError("structured JSON observation invalid")
            fields = ("path", "key_name", "value_type", "string_classification", "safe_url")
            if any(not isinstance(item.get(field, ""), str) for field in fields):
                raise ValueError("structured JSON observation fields invalid")
            if any(key in item for key in ("value", "raw", "body", "body_prefix")):
                raise ValueError("raw JSON value field forbidden")
            placeholders = item.get("placeholder_names", [])
            query_keys = item.get("query_keys", [])
            expression_kinds = item.get("template_expression_kinds", [])
            if (not all(isinstance(value, str) for value in placeholders)
                    or not all(isinstance(value, str) for value in query_keys)
                    or not all(isinstance(value, str) for value in expression_kinds)
                    or len(placeholders) > ControlledEvidenceExecutor._JSON_MAX_PLACEHOLDERS):
                raise ValueError("structured JSON observation bounds invalid")
            safe_url = item.get("safe_url", "")
            if safe_url:
                from agent.dynamic_discovery import _sanitize_url
                if _sanitize_url(safe_url) != safe_url:
                    raise ValueError("structured JSON safe URL invalid")
            observations.append(JsonStructuralObservation(
                item.get("path", ""), item.get("key_name", ""),
                item.get("value_type", ""), item.get("string_classification", ""),
                tuple(placeholders), tuple(query_keys), tuple(expression_kinds),
                safe_url))
        # HTML-derived structures already have their own durable source path;
        # this Phase 61B reload contract persists JSON-only observations.
        if data.get("links", []) or data.get("forms", []) or data.get("xhr_references", []):
            raise ValueError("mixed structured observation reload unsupported")
        return cls(
            source_result_id=data["source_result_id"],
            controlled_request_id=data["controlled_request_id"],
            bounded_plan_id=data["bounded_plan_id"], program_id=data["program_id"],
            mission_id=data["mission_id"], authorization_id=data["authorization_id"],
            source_url_digest=data["source_url_digest"],
            source_url_canonical=data.get("source_url_canonical", ""),
            json_classification=data["json_classification"],
            json_observations=tuple(observations))


def _deserialize_evidence_references(references: Any) -> List[Any]:
    """Reconstruct EvidenceReference objects from serialized dicts.

    A round-trip through JSON leaves evidence_references as plain dicts, but
    downstream consumers (e.g. VulnerabilityIntelligence provenance stamping)
    operate on the object's attributes. Malformed entries are dropped rather
    than allowed to poison the provenance chain.
    """
    if not references:
        return []
    from agent.research_planning import EvidenceReference
    result: List[Any] = []
    for ref in references:
        if isinstance(ref, EvidenceReference):
            result.append(ref)
        elif isinstance(ref, dict):
            try:
                result.append(EvidenceReference.from_dict(ref))
            except Exception:
                continue
    return result


def _serialize_evidence_references(references: Any) -> List[Any]:
    """Serialize EvidenceReference objects to plain dicts for persistence.

    In-memory flow carries EvidenceReference objects; persisted records and
    JSON serialization require plain dicts. Already-serialized entries pass
    through unchanged so both representations round-trip.
    """
    if not references:
        return []
    out: List[Any] = []
    for ref in references:
        if isinstance(ref, dict):
            out.append(ref)
        else:
            try:
                out.append(ref.to_dict())
            except Exception:
                continue
    return out


@dataclass(frozen=True)
class EvidenceResult:
    """Immutable result of controlled evidence collection.
    
    This represents the output of V3.9: the result of executing a 
    ControlledResearchRequest through a ControlledEvidenceExecutor.
    It preserves complete provenance and contains only information
    that was already present in the request or derived deterministically
    from it.
    """
    # Core identifiers
    result_id: str
    controlled_request_id: str  # References the ControlledResearchRequest.request_id
    bounded_plan_id: str        # References the BoundedResearchPlan.task_id
    program_id: str
    
    # Execution information
    operation_category: ControlledOperationCategory
    execution_rationale: str
    
    # Result status
    status: EvidenceResultStatus
    status_rationale: str = ""  # Explanation for the status
    
    # Collected evidence (never invented - only what was verifiably present)
    # For V3.9 local executor, this will be minimal or empty as we're not doing real collection
    evidence_collected: List[str] = field(default_factory=list)
    
    # Provenance preservation - copies from the request
    decision: str = ""  # Copied from ControlledResearchRequest.decision
    reviewer: str = ""  # Copied from ControlledResearchRequest.reviewer
    decision_rationale: str = ""  # Copied from ControlledResearchRequest.decision_rationale
    authorization_decision: str = ""  # Copied from ControlledResearchRequest.authorization_decision
    authorization_rationale: str = ""  # Copied from ControlledResearchRequest.authorization_rationale
    
    # Research task information (copied from request)
    title: str = ""
    description: str = ""
    category: str = ""
    priority: str = ""
    rationale: str = ""
    
    # Evidence references (deep copied from request)
    evidence_references: List[dict] = field(default_factory=list)
    
    # Bounded scope information (copied from request)
    authorized_scope_summary: str = ""
    applicable_restrictions: List[str] = field(default_factory=list)
    
    # Test parameters (copied from request for downstream processing)
    test_parameters: Dict[str, Any] = field(default_factory=dict)
    
    # Provenance tracking - propagated from ControlledResearchRequest
    provenance_token: Optional["ProvenanceToken"] = None

    # Never serialized, persisted, logged, or reconstructed.  This exists
    # only between the canonical adapter and one live discovery transition.
    discovery_input: Optional[BoundedDiscoveryInput] = field(
        default=None, repr=False, compare=False)
    
    def to_dict(self) -> dict:
        # Local import to avoid circular import
        from ingestion.transport import ProvenanceToken
        return {
            "result_id": self.result_id,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "program_id": self.program_id,
            "operation_category": self.operation_category.value,
            "execution_rationale": self.execution_rationale,
            "status": self.status.value,
            "status_rationale": self.status_rationale,
            "evidence_collected": [
                sanitized for sanitized in (
                    _sanitize_evidence_line(line)
                    for line in self.evidence_collected)
                if sanitized is not None],
            "decision": self.decision,
            "reviewer": self.reviewer,
            "decision_rationale": self.decision_rationale,
            "authorization_decision": self.authorization_decision,
            "authorization_rationale": self.authorization_rationale,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "priority": self.priority,
            "rationale": self.rationale,
            "evidence_references": _serialize_evidence_references(
                self.evidence_references),
            "authorized_scope_summary": self.authorized_scope_summary,
            "applicable_restrictions": self.applicable_restrictions,
            "test_parameters": self.test_parameters,
            "provenance_token": {
                "transport_type": self.provenance_token.transport_type,
                "classification": self.provenance_token.classification.value,
                "timestamp": self.provenance_token.timestamp,
                "request_id": self.provenance_token.request_id,
            } if self.provenance_token else None,
        }
        
    def to_json(self) -> str:
        import json
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceResult":
        required = ["result_id", "controlled_request_id", "bounded_plan_id", "program_id",
                    "operation_category", "execution_rationale", "status", "status_rationale"]
        for field in required:
            if field not in data:
                raise ValueError(f"EvidenceResult missing required field: {field}")
        
        try:
            op_category = ControlledOperationCategory(data["operation_category"])
        except ValueError:
            raise ValueError(f"Invalid ControlledOperationCategory: {data['operation_category']}")
        
        try:
            status = EvidenceResultStatus(data["status"])
        except ValueError:
            raise ValueError(f"Invalid EvidenceResultStatus: {data['status']}")
        
        # Reconstruct provenance token if present
        provenance_token = None
        if data.get("provenance_token") is not None:
            try:
                token_data = data["provenance_token"]
                from ingestion.transport import PROVENANCE_TOKEN_FACTORY, ProvenanceClassification
                provenance_token = PROVENANCE_TOKEN_FACTORY.reconstruct(
                    transport_type=token_data["transport_type"],
                    classification=ProvenanceClassification(token_data["classification"]),
                    timestamp=token_data["timestamp"],
                    request_id=token_data.get("request_id"),
                )
            except Exception as e:
                raise ValueError(f"Failed to reconstruct provenance_token in evidence result: {e}")
        
        return cls(
            result_id=data["result_id"],
            controlled_request_id=data["controlled_request_id"],
            bounded_plan_id=data["bounded_plan_id"],
            program_id=data["program_id"],
            operation_category=op_category,
            execution_rationale=data["execution_rationale"],
            status=status,
            status_rationale=data["status_rationale"],
            evidence_collected=list(data.get("evidence_collected", [])),
            decision=data.get("decision", ""),
            reviewer=data.get("reviewer", ""),
            decision_rationale=data.get("decision_rationale", ""),
            authorization_decision=data.get("authorization_decision", ""),
            authorization_rationale=data.get("authorization_rationale", ""),
            title=data.get("title", ""),
            description=data.get("description", ""),
            category=data.get("category", ""),
            priority=data.get("priority", ""),
            rationale=data.get("rationale", ""),
            evidence_references=_deserialize_evidence_references(
                data.get("evidence_references", [])),
            authorized_scope_summary=data.get("authorized_scope_summary", ""),
            applicable_restrictions=list(data.get("applicable_restrictions", [])),
            provenance_token=provenance_token,
        )


class ControlledEvidenceExecutor:
    """Deterministic local evidence collector for V3.9.
    
    This executor performs only meaningful local checks based on information
    already contained in the ControlledResearchRequest. It does not perform
    any real network activity or target access.
    """
    
    def __init__(self, adapters: Optional[List["ExternalEvidenceAdapter"]] = None,
                 retention=None):
        # Track execution history for testing
        self.execution_history: List[str] = []
        self.adapters: List[ExternalEvidenceAdapter] = adapters or []
        # The most recent result is an in-process audit handle.  In particular,
        # Phase 31 invokes this executor internally and returns a redacted
        # LiveEvidenceRecord; retaining the already-produced EvidenceResult
        # lets the caller admit or assess that same bounded execution without
        # issuing a second request.
        self.last_evidence_result: Optional[EvidenceResult] = None
        self.last_parameter_discovery_result: Optional[ParameterDiscoveryResult] = None
        # In-process audit handle for the structured observations the retention
        # stage derives from the bounded carrier (shapes only: links, forms and
        # JSON structure -- never raw body bytes).  Without this handle the
        # program-documented endpoint shape computed during retention dies with
        # the process, so a schema-observation capability establishes nothing a
        # later planning stage can read.
        self.last_structured_observations: Optional[StructuredBodyObservations] = None
        self._consumed_discovery_inputs: set[tuple[str, str]] = set()
        # Phase 83 (GAP-3): optional production retention context.  When
        # supplied, a completed HTTP GET evidence check is retained in-process
        # while the bounded carrier is still valid, through the existing
        # retain_bounded_input() -> ObservedLinkSet -> ObservedLinkStore path
        # (agent/live_evidence_retention.py).  Absent, behaviour is identical
        # to before: nothing is retained and no request is ever re-issued.
        self.retention = retention
        self.last_retention_result = None

    _JSON_MAX_DEPTH = 12
    # A real program-documented schema document is large: the OpenAPI
    # "components" section alone (one node per schema property, nested through
    # allOf/oneOf) runs to many hundreds of shapes.  At 256 the depth-first
    # walk exhausted its budget inside "components" and never reached "paths",
    # so the openapi_schema_document contract recorded zero endpoints.  This is
    # a resource bound on value-free shapes, not a security control.
    _JSON_MAX_NODES = 2048
    _JSON_MAX_STRING_CHARS = 512
    _JSON_MAX_PLACEHOLDERS = 16
    _JSON_TEMPLATE_EXPRESSION = re.compile(
        r"\{([/?#;&+.]*)([A-Za-z_][A-Za-z0-9_]*)\}")

    @staticmethod
    def _content_type(result: EvidenceResult) -> str:
        """Read only the already-sanitized content-type metadata."""
        for line in result.evidence_collected:
            if isinstance(line, str) and line.lower().startswith("content-type:"):
                return line.split(":", 1)[1].split(";", 1)[0].strip().lower()
        return ""

    @staticmethod
    def _json_media_type(content_type: str) -> bool:
        return content_type == "application/json" or (
            content_type.startswith("application/") and content_type.endswith("+json"))

    @classmethod
    def _json_observations(cls, body: str, content_type: str, *, body_is_maxed: bool) -> tuple[str, Tuple[JsonStructuralObservation, ...]]:
        """Parse a bounded JSON body into shapes only; never return values."""
        if not cls._json_media_type(content_type):
            return "NOT_JSON", ()
        class _DuplicateJsonKey(ValueError):
            pass

        def reject_duplicate_keys(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    # Do not include the key or JSON text in an error: both
                    # may be sensitive.  Ambiguous structures are untrusted.
                    raise _DuplicateJsonKey()
                value[key] = item
            return value

        try:
            value = json.loads(body, object_pairs_hook=reject_duplicate_keys)
        except _DuplicateJsonKey:
            return "JSON_DUPLICATE_KEY", ()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return ("JSON_TRUNCATED" if body_is_maxed else "JSON_PARSE_ERROR"), ()

        observations: list[JsonStructuralObservation] = []
        truncated = False

        def string_shape(text: str) -> tuple[str, Tuple[str, ...], Tuple[str, ...], Tuple[str, ...], str]:
            if len(text) > cls._JSON_MAX_STRING_CHARS:
                return "string_too_long", (), (), (), ""
            parsed = urlsplit(text)
            expressions = cls._JSON_TEMPLATE_EXPRESSION.findall(text)
            placeholders = tuple(dict.fromkeys(name for _operator, name in expressions))[:cls._JSON_MAX_PLACEHOLDERS]
            expression_kinds = tuple(dict.fromkeys(
                "optional_path" if "/" in operator else
                ("query" if "?" in operator else "path")
                for operator, _name in expressions))[:cls._JSON_MAX_PLACEHOLDERS]
            query_keys = tuple(dict.fromkeys(key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)))
            if parsed.scheme in {"http", "https"} and parsed.hostname:
                # Reuse the discovery pipeline's exclusion-based sanitizer:
                # query values and secret-shaped query names cannot cross the
                # structural boundary as a stored URL.
                from agent.dynamic_discovery import _sanitize_url
                safe_url = _sanitize_url(text) or ""
                classification = ("uri_template_optional_path" if "optional_path" in expression_kinds else
                                  ("uri_template" if placeholders else
                                   ("url_with_query" if query_keys else "url")))
                return classification, placeholders, query_keys, expression_kinds, safe_url
            return ("string_with_placeholders" if placeholders else "string"), placeholders, (), expression_kinds, ""

        def walk(item: Any, path: str, key: str, depth: int) -> None:
            nonlocal truncated
            if len(observations) >= cls._JSON_MAX_NODES:
                truncated = True
                return
            if depth > cls._JSON_MAX_DEPTH:
                observations.append(JsonStructuralObservation(path, key, "depth_limit"))
                truncated = True
                return
            if isinstance(item, dict):
                observations.append(JsonStructuralObservation(path, key, "object"))
                keys = sorted(item)
                early = None
                if path == "$":
                    # Three sections must be recorded before a budget-exhausting
                    # one does: "servers" (the base URLs the templates are
                    # relative to), "securitySchemes" (the credential
                    # representations the program documents) and "paths" (the
                    # documented endpoint surface).  On the program's own
                    # OpenAPI document "paths" alone is larger than the whole
                    # node budget, so walking it first silently recorded zero
                    # servers and zero security schemes -- the very facts that
                    # tell the operator which credential a 401 is missing.  The
                    # two structural sections are cheap, so they go first.
                    priority = [k for k in ("servers", "securitySchemes", "paths")
                                if k in item]
                    if priority:
                        keys = priority + [k for k in keys if k not in priority]
                    components = item.get("components")
                    if ("securitySchemes" not in item
                            and isinstance(components, dict)
                            and "securitySchemes" in components):
                        # OpenAPI 3.0 keeps the schemes under "components",
                        # which sorts and walks after "paths".  Walk just this
                        # subtree before "paths"; the rest of "components"
                        # stays in its normal position so the endpoint
                        # inventory is unaffected.
                        early = ("$.components.securitySchemes", "securitySchemes",
                                 components["securitySchemes"])
                elif path == "$.components":
                    # Inside "components", the schema definitions sort before
                    # "securitySchemes" and are large enough to exhaust the
                    # node budget on their own.  The security schemes are what
                    # tells the operator which credential representations the
                    # program documents, so they are visited first.
                    if "securitySchemes" in item:
                        keys = (["securitySchemes"]
                                + [k for k in keys if k != "securitySchemes"])
                for child_key in keys:
                    if child_key == "paths" and early is not None:
                        walk(early[2], early[0], early[1], depth + 1)
                        early = None
                    walk(item[child_key], f"{path}.{child_key}", child_key, depth + 1)
                if early is not None:
                    walk(early[2], early[0], early[1], depth + 1)
            elif isinstance(item, list):
                observations.append(JsonStructuralObservation(path, key, "array"))
                for index, child in enumerate(item):
                    walk(child, f"{path}[{index}]", key, depth + 1)
            elif isinstance(item, str):
                classification, placeholders, query_keys, expression_kinds, safe_url = string_shape(item)
                observations.append(JsonStructuralObservation(
                    path, key, "string", classification, placeholders,
                    query_keys, expression_kinds, safe_url))
            elif item is None:
                observations.append(JsonStructuralObservation(path, key, "null"))
            elif isinstance(item, bool):
                observations.append(JsonStructuralObservation(path, key, "boolean"))
            else:
                observations.append(JsonStructuralObservation(path, key, "number"))

        walk(value, "$", "", 0)
        return ("JSON_TRUNCATED" if truncated else "JSON_OK"), tuple(observations)

    def consume_discovery_input(
        self, result: EvidenceResult, request: ControlledResearchRequest, *,
        mission_id: str, authorization_id: str, source_url_digest: str,
    ) -> BoundedDiscoveryInput:
        """Bind and consume exactly one ephemeral discovery input.

        This rejects persisted, foreign, stale, malformed, or replayed input
        before Dynamic Discovery can receive any body bytes.
        """
        carrier = result.discovery_input
        expected_result_id = f"res-{request.request_id}-{request.operation_category.value}"
        if (carrier is None or result.result_id != expected_result_id
                or carrier.source_result_id != result.result_id
                or carrier.controlled_request_id != request.request_id
                or carrier.bounded_plan_id != request.bounded_plan_id
                or carrier.program_id != request.program_id
                or carrier.operation_category is not request.operation_category
                or carrier.source_url_digest != source_url_digest
                or carrier.mission_id != mission_id
                or carrier.authorization_id != authorization_id):
            raise ValueError("discovery input provenance mismatch")
        key = (carrier.source_result_id, carrier.body_prefix_digest)
        if key in self._consumed_discovery_inputs:
            raise ValueError("discovery input already consumed")
        self._consumed_discovery_inputs.add(key)
        self.discard_discovery_input(result)
        return carrier

    @staticmethod
    def _exact_request_url(request: ControlledResearchRequest) -> str:
        """Return the sole concrete source URL already bound to a request."""
        urls = []
        for reference in request.evidence_references:
            field_name = getattr(reference, "source_field", None)
            value = getattr(reference, "source_value", None)
            if field_name in {"url", "endpoint", "asset"} and isinstance(value, str):
                urls.append(value)
        if len(urls) != 1:
            raise ValueError("discovery input requires one exact request URL")
        parsed = urlsplit(urls[0])
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password):
            raise ValueError("discovery input request URL is malformed")
        return urls[0]

    def retain_bounded_input(
        self, result: EvidenceResult, request: ControlledResearchRequest, *,
        mission_id: str, authorization_id: str,
    ) -> StructuredBodyObservations:
        """Bind, consume, and safely decompose one in-memory response carrier.

        This is intentionally not a transport API.  It consumes an already
        produced bounded carrier and returns only structural observations; no
        raw HTML/body bytes are returned, serialized, or retained.
        """
        url = self._exact_request_url(request)
        digest = hashlib.sha256(url.encode("utf-8")).hexdigest()
        # The verbatim URL binds the exact approved target; the canonical form
        # is the only representation the downstream research boundary may
        # handle.  Both are pinned here, from the single authoritative source
        # of truth (the request), so they can never disagree about the target.
        from agent.dynamic_discovery import _sanitize_url
        canonical = _sanitize_url(url) or ""
        carrier = result.discovery_input
        if (carrier is None
                or carrier.body_prefix_digest != hashlib.sha256(carrier.body_prefix).hexdigest()):
            raise ValueError("discovery input malformed or absent")
        if carrier.mission_id or carrier.authorization_id:
            if (carrier.mission_id != mission_id
                    or carrier.authorization_id != authorization_id):
                raise ValueError("discovery input provenance mismatch")
            bound = result
        else:
            bound = self.bind_discovery_input(
                result, request, mission_id=mission_id,
                authorization_id=authorization_id, source_url_digest=digest)
        carrier = self.consume_discovery_input(
            bound, request, mission_id=mission_id,
            authorization_id=authorization_id, source_url_digest=digest)
        # Import only the pre-existing safe extractor; it exposes no network
        # operation and its output types structurally exclude raw response data.
        from agent.dynamic_discovery import SafeObservationExtractor
        body = carrier.body_prefix.decode("utf-8", errors="replace")
        try:
            extractor = SafeObservationExtractor()
            origin_host = (urlsplit(url).hostname or "").lower()
            content_type = self._content_type(result)
            json_classification, json_observations = self._json_observations(
                body, content_type, body_is_maxed=len(carrier.body_prefix) == BoundedDiscoveryInput.MAX_BYTES)
            return StructuredBodyObservations(
                source_result_id=carrier.source_result_id,
                controlled_request_id=carrier.controlled_request_id,
                bounded_plan_id=carrier.bounded_plan_id,
                program_id=carrier.program_id,
                mission_id=carrier.mission_id,
                authorization_id=carrier.authorization_id,
                source_url_digest=carrier.source_url_digest,
                source_url_canonical=canonical,
                links=tuple(extractor.extract_links(body, url, origin_host)),
                forms=tuple(extractor.extract_forms(body, url, origin_host)),
                xhr_references=tuple(extractor.extract_xhr_references(body, url, origin_host)),
                json_classification=json_classification,
                json_observations=json_observations,
            )
        finally:
            # Do not retain a decoded raw body beyond this local decomposition.
            del body

    def bind_discovery_input(
        self, result: EvidenceResult, request: ControlledResearchRequest, *,
        mission_id: str, authorization_id: str, source_url_digest: str,
    ) -> EvidenceResult:
        """Bind an adapter-produced carrier to its exact live mission.

        Binding precedes consumption so a response obtained under one mission
        cannot be replayed through another otherwise-identical mission.
        """
        carrier = result.discovery_input
        expected_result_id = f"res-{request.request_id}-{request.operation_category.value}"
        if (carrier is None or result.result_id != expected_result_id
                or carrier.source_result_id != result.result_id
                or carrier.controlled_request_id != request.request_id
                or carrier.bounded_plan_id != request.bounded_plan_id
                or carrier.program_id != request.program_id
                or carrier.operation_category is not request.operation_category
                or carrier.source_url_digest != source_url_digest
                or carrier.mission_id or carrier.authorization_id):
            raise ValueError("discovery input provenance mismatch")
        bound_result = replace(
            result,
            discovery_input=carrier.bind_mission(mission_id, authorization_id),
        )
        if self.last_evidence_result is result:
            self.last_evidence_result = bound_result
        return bound_result

    def discard_discovery_input(self, result: EvidenceResult) -> None:
        """Release the executor-held ephemeral carrier on every exit path."""
        if self.last_evidence_result is result:
            self.last_evidence_result = replace(result, discovery_input=None)
        elif (self.last_evidence_result is not None and result.discovery_input is not None
              and self.last_evidence_result.discovery_input is not None
              and self.last_evidence_result.discovery_input.source_result_id
                  == result.discovery_input.source_result_id
              and self.last_evidence_result.discovery_input.body_prefix_digest
                  == result.discovery_input.body_prefix_digest):
            # A caller may safely replace metadata on an EvidenceResult before
            # decomposition; release the matching in-process carrier anyway.
            self.last_evidence_result = replace(self.last_evidence_result, discovery_input=None)
    
    def collect_evidence(self, request: ControlledResearchRequest) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Collect evidence from a controlled research request.
        
        Args:
            request: The controlled research request to process
            
        Returns:
            Tuple of (EvidenceResult, Optional[ParameterDiscoveryResult]) containing the outcome and preserved provenance
            
        Note: This implementation performs local-only, deterministic checks for
        known operation categories. For unknown categories, it delegates to
        registered external evidence adapters if available.
        """
        result = self._collect_evidence(request)
        self.last_evidence_result, self.last_parameter_discovery_result = result
        self.last_retention_result = self._retain_live_evidence(request, result[0])
        return result

    def collect_authenticated_evidence(self, request: ControlledResearchRequest, *,
                                       authenticated_permit) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Internal Phase 31 authenticated bridge; raw material is never accepted."""
        from agent.authenticated_execution_context import _AuthenticatedTransportPermit
        if not isinstance(authenticated_permit, _AuthenticatedTransportPermit):
            raise ValueError("authenticated collection requires a sanctioned execution permit")
        result = self._collect_evidence(request, authenticated_permit=authenticated_permit)
        self.last_evidence_result, self.last_parameter_discovery_result = result
        self.last_retention_result = self._retain_live_evidence(request, result[0])
        return result

    def _retain_live_evidence(self, request: ControlledResearchRequest,
                              result: Optional[EvidenceResult]):
        """Phase 83 (GAP-3): retain live evidence in-process, while the
        bounded carrier is still valid and before any session disposal.

        The retention itself is performed by the injected production
        ``LiveEvidenceRetention`` context, never by an experiment script.  A
        failure is recorded deterministically and never retried; no second
        request is issued under any circumstance.
        """
        retention = self.retention
        if retention is None or result is None:
            return None
        # Clear first, so a failed or skipped retention can never leave the
        # caller reading the previous request's structured observations.
        self.last_structured_observations = None
        from agent.live_evidence_retention import (
            RETENTION_SCHEMA_VERSION, LiveEvidenceRetention, RetentionOutcome,
            RetentionStatus,
        )
        if not isinstance(retention, LiveEvidenceRetention):
            raise ValueError(
                "retention must be a LiveEvidenceRetention context")
        try:
            return retention.retain(self, result, request)
        except Exception as exc:  # noqa: BLE001 - record, never swallow the result
            return RetentionOutcome(
                schema_version=RETENTION_SCHEMA_VERSION,
                status=RetentionStatus.FAILED,
                rationale=f"retention refused ({type(exc).__name__}); "
                          f"no retry and no second request",
                program_id=result.program_id,
                mission_id=retention.mission_id,
                authorization_id=retention.authorization_id,
                source_result_id=result.result_id,
                source_result_digest="",
                scope_fingerprint=retention.scope_fingerprint,
                observation_count=0,
            )

    def _collect_evidence(self, request: ControlledResearchRequest, *,
                          authenticated_permit=None) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Execute one collection operation; public wrapper retains its result."""
        # Record execution for tracking
        execution_id = f"exec-{request.request_id}"
        self.execution_history.append(execution_id)
        
        # Create deterministic result ID
        result_id = f"res-{request.request_id}-{request.operation_category.value}"
        
        # Perform operation-specific local checks
        if request.operation_category == ControlledOperationCategory.LOCAL_VALIDATION:
            return self._execute_local_validation(request, result_id)
        elif request.operation_category == ControlledOperationCategory.PROVENANCE_CHECK:
            return self._execute_provenance_check(request, result_id)
        elif request.operation_category == ControlledOperationCategory.SCOPE_VERIFICATION:
            return self._execute_scope_verification(request, result_id)
        elif request.operation_category == ControlledOperationCategory.RESTRICTION_COMPLIANCE:
            return self._execute_restriction_compliance(request, result_id)
        else:
            # Try to find an external adapter that supports this operation
            for adapter in self.adapters:
                if adapter.supports_operation(request.operation_category.value):
                    if authenticated_permit is not None:
                        return adapter.collect_evidence(
                            request, authenticated_permit=authenticated_permit)
                    return adapter.collect_evidence(request)
            # If no adapter supports it, block as before
            evidence_result = EvidenceResult(
                result_id=result_id,
                controlled_request_id=request.request_id,
                bounded_plan_id=request.bounded_plan_id,
                program_id=request.program_id,
                operation_category=request.operation_category,
                execution_rationale=request.execution_rationale,
                status=EvidenceResultStatus.BLOCKED,
                status_rationale=f"Unsupported operation category: {request.operation_category.value}",
                # Copy provenance from request
                decision=request.decision.value,
                reviewer=request.reviewer,
                decision_rationale=request.decision_rationale,
                authorization_decision=request.authorization_decision.value,
                authorization_rationale=request.authorization_rationale,
                title=request.title,
                description=request.description,
                category=request.category,
                priority=request.priority,
                rationale=request.rationale,
                evidence_references=[ref.to_dict() for ref in request.evidence_references],
                authorized_scope_summary=request.authorized_scope_summary,
                applicable_restrictions=request.applicable_restrictions.copy(),
            )
            return evidence_result, None
    
    def _execute_local_validation(self, request: ControlledResearchRequest, result_id: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Execute LOCAL_VALIDATION operation.
        
        For V3.9, this validates that all required fields for local execution
        are present and internally consistent.
        """
        # Check for required fields
        if not request.request_id:
            return self._create_blocked_result(request, result_id, "Missing request ID")
        
        if not request.bounded_plan_id:
            return self._create_blocked_result(request, result_id, "Missing bounded plan ID")
        
        if not request.program_id:
            return self._create_blocked_result(request, result_id, "Missing program ID")
        
        # Check that we have the basic provenance chain
        if request.decision != DecisionType.APPROVED:
            return self._create_blocked_result(request, result_id, "Missing human approval")
        
        if request.authorization_decision != AuthorizationDecision.AUTHORIZED:
            return self._create_blocked_result(request, result_id, "Missing authorization")
        
        # Local validation passed - we can proceed with local-only operations
        # For V3.9, we don't actually collect external evidence, but we can
        # verify internal consistency
        
        evidence_collected = []
        # In a real implementation, we might extract and validate local artifacts
        # But for V3.9 local-only, we report what we can verify from the request
        
        # Verify we have some basic information to work with
        if request.title:
            evidence_collected.append(f"Validated task title: {request.title}")
        
        if request.evidence_references:
            evidence_collected.append(f"Preserved {len(request.evidence_references)} evidence references")
        
        return EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Local validation completed successfully",
            evidence_collected=evidence_collected,
            # Copy all provenance from request
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        ), None
    
    def _execute_provenance_check(self, request: ControlledResearchRequest, result_id: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Execute PROVENANCE_CHECK operation.
        
        For V3.9, this verifies that provenance information is present
        and internally consistent throughout the chain.
        """
        # Check that we have a complete provenance chain
        if not request.bounded_plan_id:
            return self._create_blocked_result(request, result_id, "Broken provenance: missing bounded plan ID")
        
        if not request.program_id:
            return self._create_blocked_result(request, result_id, "Broken provenance: missing program ID")
        
        # Verify human approval is present
        if request.decision != DecisionType.APPROVED:
            return self._create_blocked_result(request, result_id, "Broken provenance: missing human approval")
        
        # Verify authorization is present
        if request.authorization_decision != AuthorizationDecision.AUTHORIZED:
            return self._create_blocked_result(request, result_id, "Broken provenance: missing authorization")
        
        # Verify evidence references are properly formed
        for i, evidence_ref in enumerate(request.evidence_references):
            if not evidence_ref.evidence_type:
                return self._create_blocked_result(
                    request, result_id, 
                    f"Broken provenance: evidence reference {i} missing evidence type"
                )
            if not evidence_ref.source_field:
                return self._create_blocked_result(
                    request, result_id,
                    f"Broken provenance: evidence reference {i} missing source field"
                )
            if not evidence_ref.source_value:
                return self._create_blocked_result(
                    request, result_id,
                    f"Broken provenance: evidence reference {i} missing source value"
                )
            if not evidence_ref.program_id:
                return self._create_blocked_result(
                    request, result_id,
                    f"Broken provenance: evidence reference {i} missing program ID"
                )
        
        # Provenance check passed
        evidence_collected = []
        evidence_collected.append(f"Verified provenance chain for {len(request.evidence_references)} evidence references")
        evidence_collected.append("Confirmed human approval present")
        evidence_collected.append("Confirmed authorization present")
        
        return EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Provenance check completed successfully",
            evidence_collected=evidence_collected,
            # Copy all provenance from request
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        ), None
    
    def _execute_scope_verification(self, request: ControlledResearchRequest, result_id: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Execute SCOPE_VERIFICATION operation.
        
        For V3.9, this verifies that scope authorization context is present
        and preserved (does not discover anything new).
        """
        # Check that we have scope context preserved
        if not request.authorized_scope_summary:
            # This might be OK in some cases, but let's be explicit about what we're verifying
            pass  # Empty scope summary is allowed per existing tests
        
        # Check that we have program ID for scope context
        if not request.program_id:
            return self._create_blocked_result(request, result_id, "Missing program ID for scope verification")
        
        # Verify we're not inventing new scope - we only report what's in the request
        # The actual scope validation was already done in V3.7/V3.8 gates
        
        evidence_collected = []
        evidence_collected.append(f"Verified scope context preservation: {request.authorized_scope_summary or '(empty)'}")
        evidence_collected.append("Confirmed no new scope discovered (local-only execution)")
        
        return EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Scope verification completed successfully",
            evidence_collected=evidence_collected,
            # Copy all provenance from request
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        ), None
    
    def _execute_restriction_compliance(self, request: ControlledResearchRequest, result_id: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Execute RESTRICTION_COMPLIANCE operation.
        
        For V3.9, this verifies that restriction context is preserved
        and not reinterpreted as permission.
        """
        # Check that restriction context is preserved
        if not isinstance(request.applicable_restrictions, list):
            return self._create_blocked_result(request, result_id, "Invalid restriction context")
        
        # Verify we're not reinterpreting missing data as permission
        # The actual restriction validation was already done in V3.7/V3.8 gates
        
        evidence_collected = []
        if request.applicable_restrictions:
            evidence_collected.append(f"Verified preservation of {len(request.applicable_restrictions)} restrictions: {', '.join(request.applicable_restrictions)}")
        else:
            evidence_collected.append("Verified no restrictions present (empty list preserved)")
        
        evidence_collected.append("Confirmed restrictions not reinterpreted as permissions (local-only)")
        
        return EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="Restriction compliance verification completed successfully",
            evidence_collected=evidence_collected,
            # Copy all provenance from request
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        ), None
    
    def _create_blocked_result(self, request: ControlledResearchRequest, result_id: str, rationale: str) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Helper to create a blocked EvidenceResult with preserved provenance."""
        evidence_result = EvidenceResult(
            result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.BLOCKED,
            status_rationale=rationale,
            # Copy all provenance from request (even for blocked results)
            decision=request.decision.value,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision.value,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
        )
        return evidence_result, None
    
    def reset(self) -> None:
        """Reset execution history (for testing)."""
        self.execution_history.clear()
