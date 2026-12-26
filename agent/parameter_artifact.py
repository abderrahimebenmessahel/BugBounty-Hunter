"""Parameter Artifact model for BugBounty-Hunter V6.5 Phase 1.

This module defines the deterministic, provenance-preserving parameter artifact
that represents a discovered input parameter from an authorized attack surface.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class ParameterLocation(str, Enum):
    """Location of the discovered parameter."""
    QUERY = "query"
    PATH = "path"
    FORM = "form"
    HEADER_REFERENCE = "header_reference"
    JSON_BODY_REFERENCE = "json_body_reference"
    API_SPEC = "api_spec"


class ParameterDiscoverySource(str, Enum):
    """Source from which the parameter was discovered."""
    HTML_FORM = "html_form"
    HTML_LINK = "html_link"
    OPENAPI_SPEC = "openapi_spec"
    JAVASCRIPT_STATIC = "javascript_static"
    HTTP_EVIDENCE_BODY = "http_evidence_body"
    DYNAMIC_SESSION = "dynamic_session"  # Phase 22: bounded session-aware dynamic discovery (Source 6; offline structure from safe DiscoveryObservations)
    GRAPHQL_INTROSPECTION = "graphql_introspection"  # Phase 23: offline GraphQL schema extraction (Source 7; parses already-collected introspection artifacts)


@dataclass(frozen=True)
class DiscoveredParameter:
    """Immutable representation of a discovered parameter.
    
    Represents a parameter/input found during parameter discovery on an 
    authorized attack surface. Preserves complete provenance from the 
    discovery operation.
    """
    # Core identifiers
    parameter_id: str
    program_id: str
    
    # Parameter details
    parameter_name: str
    location: ParameterLocation
    source_url: str  # The authorized URL from which this parameter was discovered
    
    # Discovery metadata
    discovery_source: ParameterDiscoverySource
    # The source FIELD KIND that carried the parameter ("http_body", "html",
    # "openapi", "javascript").  This is part of the parameter's deterministic
    # identity (see generate_parameter_id): it distinguishes a query parameter
    # observed in a response body from one read out of an API spec.  It is NOT
    # an EvidenceResult identity -- use source_result_id for that.
    source_evidence_id: str
    
    # Optional context
    hypothesis_id: Optional[str] = None
    strategy_id: Optional[str] = None
    
    # Quality metrics
    confidence: float = 0.0  # 0.0 to 1.0
    
    # Detailed confidence breakdown
    confidence_breakdown: Optional[Dict[str, float]] = None
    
    # Provenance
    discovery_rationale: str = ""
    provenance_notes: str = ""
    
    # Constraints
    max_parameters_per_operation: int = 100  # Enforced by adapter

    # Provenance binding to the authoritative evidence record that observed
    # this parameter.  A DiscoveredParameter is serialized standalone (as a
    # "ParameterArtifacts:" payload inside evidence_collected), detached from
    # its enclosing ParameterDiscoveryResult; without this reference a
    # reviewer or downstream consumer cannot trace the parameter back to the
    # evidence that established it.  Deliberately NOT part of
    # generate_parameter_id: adding it would change every historical
    # parameter identity and break replay.  Records without it are legacy.
    source_result_id: Optional[str] = None

    def __post_init__(self):
        if not self.parameter_id:
            raise ValueError("parameter_id is required")
        if not self.program_id:
            raise ValueError("program_id is required")
        if not self.parameter_name:
            raise ValueError("parameter_name is required")
        if not isinstance(self.location, ParameterLocation):
            raise ValueError("location must be ParameterLocation")
        if not self.source_url:
            raise ValueError("source_url is required")
        if not isinstance(self.discovery_source, ParameterDiscoverySource):
            raise ValueError("discovery_source must be ParameterDiscoverySource")
        if not self.source_evidence_id:
            raise ValueError("source_evidence_id is required")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError("confidence must be in [0.0, 1.0]")

    def provenance_complete(self) -> bool:
        """Whether this artifact carries its authoritative source binding.

        Historical records created before the binding existed are incomplete
        for any operation that needs to cite the evidence result; they must be
        classified as legacy rather than retroactively completed.  Never
        fabricate a value for them.
        """
        return bool(self.source_result_id)

    def to_dict(self) -> dict:
        return {
            "parameter_id": self.parameter_id,
            "program_id": self.program_id,
            "parameter_name": self.parameter_name,
            "location": self.location.value,
            "source_url": self.source_url,
            "discovery_source": self.discovery_source.value,
            "source_evidence_id": self.source_evidence_id,
            "hypothesis_id": self.hypothesis_id,
            "strategy_id": self.strategy_id,
            "confidence": self.confidence,
            "discovery_rationale": self.discovery_rationale,
            "provenance_notes": self.provenance_notes,
            "max_parameters_per_operation": self.max_parameters_per_operation,
            "source_result_id": self.source_result_id,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
    
    @classmethod
    def from_dict(cls, data: dict) -> "DiscoveredParameter":
        required = [
            "parameter_id", "program_id", "parameter_name", "location",
            "source_url", "discovery_source", "source_evidence_id"
        ]
        for field_name in required:
            if field_name not in data:
                raise ValueError(f"DiscoveredParameter missing required field: {field_name}")
        
        try:
            location = ParameterLocation(data["location"])
        except ValueError:
            raise ValueError(f"Invalid ParameterLocation: {data['location']}")
        
        try:
            discovery_source = ParameterDiscoverySource(data["discovery_source"])
        except ValueError:
            raise ValueError(f"Invalid ParameterDiscoverySource: {data['discovery_source']}")
        
        return cls(
            parameter_id=data["parameter_id"],
            program_id=data["program_id"],
            parameter_name=data["parameter_name"],
            location=location,
            source_url=data["source_url"],
            discovery_source=discovery_source,
            source_evidence_id=data["source_evidence_id"],
            hypothesis_id=data.get("hypothesis_id"),
            strategy_id=data.get("strategy_id"),
            confidence=float(data.get("confidence", 0.0)),
            discovery_rationale=data.get("discovery_rationale", ""),
            provenance_notes=data.get("provenance_notes", ""),
            max_parameters_per_operation=int(data.get("max_parameters_per_operation", 100)),
            source_result_id=(
                data["source_result_id"]
                if isinstance(data.get("source_result_id"), str)
                and data["source_result_id"].strip() else None),
        )


def generate_parameter_id(
    program_id: str,
    source_url: str,
    parameter_name: str,
    location: ParameterLocation,
    source_evidence_id: str,
) -> str:
    """Generate a deterministic parameter ID from source artifacts.

    errors="replace" keeps ID generation fail-closed on hostile strings
    containing lone surrogates: they map deterministically to U+FFFD instead
    of raising UnicodeEncodeError mid-discovery. Valid inputs are unchanged.
    """
    m = hashlib.md5()
    m.update(program_id.encode("utf-8", errors="replace"))
    m.update(source_url.encode("utf-8", errors="replace"))
    m.update(parameter_name.encode("utf-8", errors="replace"))
    m.update(location.value.encode("utf-8", errors="replace"))
    m.update(source_evidence_id.encode("utf-8", errors="replace"))
    return m.hexdigest()[:32]


@dataclass(frozen=True)
class ParameterDiscoveryResult:
    """Result of a parameter discovery operation.
    
    Contains the discovered parameters and preserves complete provenance.
    """
    # Core identifiers
    result_id: str
    controlled_request_id: str
    bounded_plan_id: str
    program_id: str
    
    # Operation info
    operation_category: str = "parameter_discovery"
    execution_rationale: str = ""
    
    # Result status
    status: str = "completed"  # completed, blocked, failed
    status_rationale: str = ""
    
    # Discovered parameters
    discovered_parameters: List[DiscoveredParameter] = field(default_factory=list)
    
    # Provenance preservation
    decision: str = ""
    reviewer: str = ""
    decision_rationale: str = ""
    authorization_decision: str = ""
    authorization_rationale: str = ""
    title: str = ""
    description: str = ""
    category: str = ""
    priority: str = ""
    rationale: str = ""
    evidence_references: List[Dict[str, Any]] = field(default_factory=list)
    authorized_scope_summary: str = ""
    applicable_restrictions: List[str] = field(default_factory=list)
    
    def to_dict(self) -> dict:
        return {
            "result_id": self.result_id,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "program_id": self.program_id,
            "operation_category": self.operation_category,
            "execution_rationale": self.execution_rationale,
            "status": self.status,
            "status_rationale": self.status_rationale,
            "discovered_parameters": [p.to_dict() for p in self.discovered_parameters],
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
            "evidence_references": self.evidence_references,
            "authorized_scope_summary": self.authorized_scope_summary,
            "applicable_restrictions": self.applicable_restrictions,
        }
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)
    
    @classmethod
    def from_dict(cls, data: dict) -> "ParameterDiscoveryResult":
        required = [
            "result_id", "controlled_request_id", "bounded_plan_id", "program_id"
        ]
        for field_name in required:
            if field_name not in data:
                raise ValueError(f"ParameterDiscoveryResult missing required field: {field_name}")
        
        parameters = []
        for p_data in data.get("discovered_parameters", []):
            parameters.append(DiscoveredParameter.from_dict(p_data))
        
        return cls(
            result_id=data["result_id"],
            controlled_request_id=data["controlled_request_id"],
            bounded_plan_id=data["bounded_plan_id"],
            program_id=data["program_id"],
            operation_category=data.get("operation_category", "parameter_discovery"),
            execution_rationale=data.get("execution_rationale", ""),
            status=data.get("status", "completed"),
            status_rationale=data.get("status_rationale", ""),
            discovered_parameters=parameters,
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
            evidence_references=data.get("evidence_references", []),
            authorized_scope_summary=data.get("authorized_scope_summary", ""),
            applicable_restrictions=data.get("applicable_restrictions", []),
        )