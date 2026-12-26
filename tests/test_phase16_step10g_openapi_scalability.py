"""Phase 16 Step 10G: OpenAPI Scalability Adversarial Validation.

Deterministic offline validation of the OpenAPI extractor scalability.
Tests input size scaling, extraction latency, candidate counts,
deduplication, normalization, memory behavior, and determinism.

No network requests. No AI calls. No external URL resolution.
"""

import pytest
import time
import json
import re
import sys
import os
from typing import List, Dict, Any, Tuple
from dataclasses import dataclass
from collections import defaultdict

# Add agent to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from agent.discovery.config import DEFAULT_DISCOVERY_CONFIG
from agent.discovery.source_extractors import (
    OpenAPIExtractor, SourceEvidence, SourceExtractorConfig,
    ParameterDiscoverySource, ExtractedParameter, _parse_url_query
)
from agent.discovery.normalizer import ParameterNormalizer
from agent.discovery.deduplicator import DeterministicDeduplicator
from agent.discovery.confidence_scorer import ConfidenceScorer
from agent.discovery.prioritizer import CandidatePrioritizer
from agent.discovery.evidence_aware import EvidenceAwareFilter
from agent.parameter_artifact import ParameterLocation
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.vulnerability_intelligence import VulnerabilityCategory


# =============================================================================
# Deterministic OpenAPI Fixture Generators
# =============================================================================

# Fixed parameter names for deterministic generation
PATH_TEMPLATES = [
    "/users/{user_id}",
    "/products/{product_id}",
    "/orders/{order_id}",
    "/search",
    "/reports/{report_id}",
    "/settings/{setting_id}",
    "/analytics/{metric}",
    "/notifications/{notification_id}",
    "/webhooks/{webhook_id}",
    "/integrations/{integration_id}",
    "/files/{file_id}",
    "/comments/{comment_id}",
    "/reviews/{review_id}",
    "/ratings/{rating_id}",
    "/tags/{tag_id}",
    "/categories/{category_id}",
    "/brands/{brand_id}",
    "/customers/{customer_id}",
    "/invoices/{invoice_id}",
    "/subscriptions/{subscription_id}",
]

QUERY_PARAMS = [
    "id", "name", "email", "status", "page", "limit", "sort", "filter",
    "category", "date_from", "date_to", "q", "query", "search", "term",
    "offset", "count", "include", "fields", "expand", "embed",
    "min_price", "max_price", "brand", "color", "size", "quantity",
    "sort_by", "sort_dir", "group_by", "having", "distinct", "cursor",
    "after", "before", "first", "last", "skip", "take", "where", "select",
]

PATH_PARAMS = [
    "user_id", "product_id", "order_id", "report_id", "setting_id",
    "metric", "notification_id", "webhook_id", "integration_id",
    "file_id", "comment_id", "review_id", "rating_id", "tag_id",
    "category_id", "brand_id", "customer_id", "invoice_id", "subscription_id",
]

HEADER_PARAMS = [
    "authorization", "x-api-key", "x-request-id", "x-correlation-id",
    "accept", "content-type", "user-agent", "x-forwarded-for",
    "x-client-version", "x-platform", "x-device-id", "x-session-id",
    "if-none-match", "if-modified-since", "range", "accept-language",
]

COOKIE_PARAMS = [
    "session_id", "csrf_token", "auth_token", "preferences",
    "tracking_id", "cart_id", "locale", "timezone",
]

BODY_PROPERTIES = [
    "name", "email", "password", "username", "first_name", "last_name",
    "address", "phone", "city", "state", "zip", "country", "company",
    "title", "description", "tags", "keywords", "metadata", "settings",
    "preferences", "permissions", "roles", "groups", "attributes",
    "status", "type", "category", "priority", "severity", "owner",
    "assignee", "reporter", "created_at", "updated_at", "deleted_at",
]

NESTED_OBJECTS = [
    "address", "shipping_address", "billing_address", "contact",
    "profile", "settings", "preferences", "metadata", "configuration",
    "options", "parameters", "filters", "criteria", "pagination",
    "sorting", "grouping", "aggregation", "formatting", "localization",
]

ARRAY_OBJECTS = [
    "items", "products", "orders", "users", "tags", "categories",
    "images", "files", "documents", "comments", "reviews", "ratings",
    "attributes", "variants", "options", "accessories", "related",
]

SERVER_VARIABLES = [
    "version", "environment", "region", "basePath", "apiVersion",
    "deployment", "stage", "tenant", "organization", "workspace",
]

SECURITY_SCHEMES = [
    ("api_key", "header", "X-API-Key"),
    ("api_key_query", "query", "api_key"),
    ("bearer_token", "header", "Authorization"),
    ("basic_auth", "header", "Authorization"),
]

OAUTH2_FLOWS = [
    ("client_credentials", ["read", "write", "admin", "delete"]),
    ("authorization_code", ["read", "write", "profile", "email"]),
    ("password", ["read", "write", "offline_access"]),
    ("implicit", ["read", "profile"]),
]


def generate_deterministic_openapi(
    path_count: int = 10,
    operations_per_path: int = 2,
    query_params_per_op: int = 5,
    header_params_per_op: int = 2,
    cookie_params_per_op: int = 1,
    body_properties_per_op: int = 8,
    nested_depth: int = 2,
    server_variables_count: int = 3,
    security_schemes_count: int = 2,
    oauth2_flows_count: int = 1,
) -> str:
    """Generate a deterministic OpenAPI specification as JSON string."""
    
    spec = {
        "openapi": "3.0.0",
        "info": {
            "title": "Scalability Test API",
            "version": "1.0.0",
            "description": "Deterministic OpenAPI spec for scalability testing"
        },
        "servers": [{
            "url": "https://api.example.com/v1",
            "variables": {}
        }],
        "paths": {},
        "components": {
            "securitySchemes": {},
            "schemas": {}
        },
        "security": []
    }
    
    # Server variables
    server_vars = {}
    for i in range(server_variables_count):
        var_name = SERVER_VARIABLES[i % len(SERVER_VARIABLES)]
        server_vars[var_name] = {
            "default": f"value{i}",
            "description": f"Server variable {var_name}"
        }
    spec["servers"][0]["variables"] = server_vars
    
    # Security schemes
    security_schemes = {}
    security_requirements = []
    for i in range(security_schemes_count):
        scheme_name, scheme_in, scheme_param = SECURITY_SCHEMES[i % len(SECURITY_SCHEMES)]
        full_name = f"{scheme_name}_{i}"
        security_schemes[full_name] = {
            "type": "apiKey",
            "in": scheme_in,
            "name": scheme_param,
            "description": f"API key authentication via {scheme_in}"
        }
        security_requirements.append({full_name: []})
    
    for i in range(oauth2_flows_count):
        flow_name, scopes = OAUTH2_FLOWS[i % len(OAUTH2_FLOWS)]
        full_name = f"oauth2_{i}"
        flow_scopes = {scope: f"Access to {scope}" for scope in scopes}
        security_schemes[full_name] = {
            "type": "oauth2",
            "flows": {
                flow_name: {
                    "tokenUrl": "https://auth.example.com/token",
                    "authorizationUrl": "https://auth.example.com/authorize",
                    "scopes": flow_scopes
                }
            }
        }
        security_requirements.append({full_name: scopes})
    
    spec["components"]["securitySchemes"] = security_schemes
    spec["security"] = security_requirements
    
    # Generate paths
    for i in range(path_count):
        path_template = PATH_TEMPLATES[i % len(PATH_TEMPLATES)]
        # Ensure unique paths at any scale: suffix when template cycles
        if path_template in spec["paths"]:
            path_key = f"{path_template}~{i}"
        else:
            path_key = path_template
        
        # Add path-specific variables
        path_variables = re.findall(r"\{([^}]+)\}", path_template)
        
        methods = {}
        op_count = min(operations_per_path, 4)
        http_methods = ["get", "post", "put", "delete"][:op_count]
        
        for method_idx, method in enumerate(http_methods):
            # Parameters
            parameters = []
            
            # Path parameters
            for path_param in path_variables:
                parameters.append({
                    "name": path_param,
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                    "description": f"Path parameter {path_param}"
                })
            
            # Query parameters
            for j in range(query_params_per_op):
                param_name = QUERY_PARAMS[(i * query_params_per_op + j) % len(QUERY_PARAMS)]
                parameters.append({
                    "name": f"{param_name}_{i}_{method_idx}_{j}",
                    "in": "query",
                    "required": j < 2,  # First 2 required
                    "schema": {"type": "string"},
                    "description": f"Query parameter {param_name}"
                })
            
            # Header parameters
            for j in range(header_params_per_op):
                param_name = HEADER_PARAMS[(i * header_params_per_op + j) % len(HEADER_PARAMS)]
                parameters.append({
                    "name": f"{param_name}_{i}_{method_idx}_{j}",
                    "in": "header",
                    "required": False,
                    "schema": {"type": "string"},
                    "description": f"Header parameter {param_name}"
                })
            
            # Cookie parameters
            for j in range(cookie_params_per_op):
                param_name = COOKIE_PARAMS[(i * cookie_params_per_op + j) % len(COOKIE_PARAMS)]
                parameters.append({
                    "name": f"{param_name}_{i}_{method_idx}_{j}",
                    "in": "cookie",
                    "required": False,
                    "schema": {"type": "string"},
                    "description": f"Cookie parameter {param_name}"
                })
            
            # Request body
            request_body = None
            if method in ["post", "put", "patch"]:
                # Build nested schema
                properties = {}
                required = []
                
                for k in range(body_properties_per_op):
                    prop_name = BODY_PROPERTIES[(i * body_properties_per_op + k) % len(BODY_PROPERTIES)]
                    full_prop_name = f"{prop_name}_{i}_{method_idx}_{k}"
                    
                    # Add some nested objects
                    if k % 4 == 0 and nested_depth > 1:
                        nested_props = {}
                        for n in range(min(3, nested_depth)):
                            nested_name = NESTED_OBJECTS[(k + n) % len(NESTED_OBJECTS)]
                            nested_props[nested_name] = {
                                "type": "string",
                                "description": f"Nested property {nested_name}"
                            }
                        properties[full_prop_name] = {
                            "type": "object",
                            "properties": nested_props,
                            "description": f"Nested object {full_prop_name}"
                        }
                    # Add some arrays of objects
                    elif k % 5 == 0 and nested_depth > 1:
                        array_name = ARRAY_OBJECTS[(k // 5) % len(ARRAY_OBJECTS)]
                        item_props = {}
                        for n in range(min(2, nested_depth - 1)):
                            item_prop = BODY_PROPERTIES[(k + n) % len(BODY_PROPERTIES)]
                            item_props[item_prop] = {"type": "string"}
                        properties[full_prop_name] = {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": item_props
                            },
                            "description": f"Array of objects {full_prop_name}"
                        }
                    else:
                        properties[full_prop_name] = {
                            "type": "string",
                            "description": f"Property {full_prop_name}"
                        }
                    
                    if k < body_properties_per_op // 2:
                        required.append(full_prop_name)
                
                request_body = {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": properties,
                                "required": required
                            },
                            "examples": {
                                "default": {
                                    "value": {prop: f"example_{prop}" for prop in properties}
                                }
                            }
                        }
                    }
                }
            
            # Response bodies
            responses = {
                "200": {
                    "description": "Successful response",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "data": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "id": {"type": "string"},
                                                "name": {"type": "string"},
                                                "status": {"type": "string"}
                                            }
                                        }
                                    },
                                    "meta": {
                                        "type": "object",
                                        "properties": {
                                            "page": {"type": "integer"},
                                            "limit": {"type": "integer"},
                                            "total": {"type": "integer"}
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "201": {
                    "description": "Created",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "id": {"type": "string"},
                                    "name": {"type": "string"},
                                    "created_at": {"type": "string", "format": "date-time"}
                                }
                            }
                        }
                    }
                }
            }
            
            methods[method] = {
                "parameters": parameters,
                "responses": responses,
            }
            if request_body:
                methods[method]["requestBody"] = request_body
            
            # Add security to some operations
            if i % 2 == 0:
                methods[method]["security"] = [security_requirements[0]] if security_requirements else []
        
        spec["paths"][path_key] = methods
    
    return json.dumps(spec)


def create_openapi_evidence(
    openapi_spec: str,
    evidence_id: str = "openapi-1",
    base_url: str = "https://example.com"
) -> SourceEvidence:
    """Create SourceEvidence for OpenAPI."""
    return SourceEvidence(
        evidence_id=evidence_id,
        content=openapi_spec,
        source_type="openapi",
        source_url=base_url
    )


# =============================================================================
# Benchmark Data Classes
# =============================================================================

@dataclass
class OpenAPIScalabilityResult:
    """Results for a single OpenAPI scalability test point."""
    scale_label: str
    path_count: int
    operations_per_path: int
    query_params_per_op: int
    
    # Input
    input_size_bytes: int
    input_size_kb: float
    paths: int
    operations: int
    
    # Extraction
    extraction_time_ms: float
    raw_candidates: int
    
    # Normalization
    normalization_time_ms: float
    normalized_candidates: int
    
    # Deduplication
    deduplication_time_ms: float
    deduplicated_candidates: int
    
    # Confidence scoring
    confidence_time_ms: float
    avg_confidence: float
    confidence_distribution: Dict[str, int]
    
    # Prioritization
    prioritization_time_ms: float
    final_candidates: int
    
    # Totals
    total_time_ms: float
    
    # Memory (approximate via object counts)
    peak_raw_params: int
    peak_normalized_params: int
    peak_deduplicated_params: int
    
    # Correctness
    deterministic_runs_passed: int = 0
    determinism_verified: bool = False


# =============================================================================
# Test Class
# =============================================================================

class TestOpenAPIScalability:
    """OpenAPI extractor scalability and correctness tests."""
    
    @pytest.fixture(autouse=True)
    def setup_components(self):
        """Initialize all discovery components."""
        self.config = DEFAULT_DISCOVERY_CONFIG
        self.openapi_extractor = OpenAPIExtractor(self.config.source_extractors.get("openapi"))
        self.normalizer = ParameterNormalizer(self.config.normalization)
        self.deduplicator = DeterministicDeduplicator(self.config.deduplication)
        self.confidence_scorer = ConfidenceScorer(self.config.confidence_scoring)
        self.prioritizer = CandidatePrioritizer(self.config.prioritization)
        self.evidence_filter = EvidenceAwareFilter()
        
        # Test hypothesis for prioritization
        self.test_hypothesis = VulnerabilityHypothesis(
            hypothesis_id="hyp-openapi-scalability-test",
            program_id="prog-scalability",
            category=VulnerabilityCategory.POTENTIAL_SQLI_INDICATOR,
            title="OpenAPI Scalability Test Hypothesis",
            description="Test hypothesis for OpenAPI scalability benchmarking",
            confidence=0.75,
            supporting_evidence=["https://example.com/"],
            candidate_references=[],
            pattern_references=[],
            correlated_finding_references=[],
        )
    
    def run_single_scale_point(
        self,
        path_count: int,
        operations_per_path: int = 2,
        query_params_per_op: int = 5,
        header_params_per_op: int = 2,
        cookie_params_per_op: int = 1,
        body_properties_per_op: int = 8,
        nested_depth: int = 2,
        server_variables_count: int = 3,
        security_schemes_count: int = 2,
        oauth2_flows_count: int = 1,
        scale_label: str = ""
    ) -> OpenAPIScalabilityResult:
        """Run full pipeline at a single scale point and return measurements."""
        base_url = "https://api.example.com/v1"
        
        # Generate OpenAPI spec
        spec = generate_deterministic_openapi(
            path_count=path_count,
            operations_per_path=operations_per_path,
            query_params_per_op=query_params_per_op,
            header_params_per_op=header_params_per_op,
            cookie_params_per_op=cookie_params_per_op,
            body_properties_per_op=body_properties_per_op,
            nested_depth=nested_depth,
            server_variables_count=server_variables_count,
            security_schemes_count=security_schemes_count,
            oauth2_flows_count=oauth2_flows_count,
        )
        
        evidence = create_openapi_evidence(spec, f"openapi-{path_count}", base_url)
        input_size = len(spec.encode('utf-8'))
        
        # Count paths and operations
        spec_obj = json.loads(spec)
        paths_count = len(spec_obj.get("paths", {}))
        operations_count = sum(len(methods) for methods in spec_obj.get("paths", {}).values())
        
        # Stage 1: Extraction
        start = time.perf_counter()
        raw_params = self.openapi_extractor.extract(evidence, base_url)
        extraction_time = (time.perf_counter() - start) * 1000
        raw_count = len(raw_params)
        
        # Stage 2: Normalization
        start = time.perf_counter()
        normalized_params = [self.normalizer.normalize(p) for p in raw_params]
        normalization_time = (time.perf_counter() - start) * 1000
        normalized_count = len(normalized_params)
        
        # Stage 3: Deduplication
        start = time.perf_counter()
        deduplicated = self.deduplicator.deduplicate(normalized_params, "prog-scalability")
        deduplication_time = (time.perf_counter() - start) * 1000
        deduplicated_count = len(deduplicated)
        
        # Stage 4: Confidence Scoring
        evidence_context = {"hypothesis_keywords": {"id", "filter", "query", "search", "page", "limit", "sort", "name", "email"}}
        start = time.perf_counter()
        confidence_scores = self.confidence_scorer.score_batch(deduplicated, evidence_context)
        confidence_time = (time.perf_counter() - start) * 1000
        
        # Calculate confidence stats
        conf_dist = defaultdict(int)
        total_conf = 0.0
        for _, cb in confidence_scores:
            total_conf += cb.final_confidence
            if cb.final_confidence >= 0.8:
                conf_dist["high"] += 1
            elif cb.final_confidence >= 0.5:
                conf_dist["medium"] += 1
            else:
                conf_dist["low"] += 1
        avg_conf = total_conf / len(confidence_scores) if confidence_scores else 0.0
        
        # Stage 5: Prioritization
        start = time.perf_counter()
        prioritized = self.prioritizer.prioritize(
            deduplicated, confidence_scores, self.test_hypothesis, None
        )
        prioritization_time = (time.perf_counter() - start) * 1000
        final_count = len(prioritized)
        
        total_time = extraction_time + normalization_time + deduplication_time + confidence_time + prioritization_time
        
        return OpenAPIScalabilityResult(
            scale_label=scale_label or f"{path_count}p_{operations_per_path}op_{query_params_per_op}qp",
            path_count=path_count,
            operations_per_path=operations_per_path,
            query_params_per_op=query_params_per_op,
            input_size_bytes=input_size,
            input_size_kb=input_size / 1024.0,
            paths=paths_count,
            operations=operations_count,
            extraction_time_ms=extraction_time,
            raw_candidates=raw_count,
            normalization_time_ms=normalization_time,
            normalized_candidates=normalized_count,
            deduplication_time_ms=deduplication_time,
            deduplicated_candidates=deduplicated_count,
            confidence_time_ms=confidence_time,
            avg_confidence=avg_conf,
            confidence_distribution=dict(conf_dist),
            prioritization_time_ms=prioritization_time,
            final_candidates=final_count,
            total_time_ms=total_time,
            peak_raw_params=raw_count,
            peak_normalized_params=normalized_count,
            peak_deduplicated_params=deduplicated_count,
        )
    
    def verify_determinism(self, path_count: int, runs: int = 5) -> bool:
        """Verify deterministic results across multiple runs."""
        spec = generate_deterministic_openapi(path_count=path_count)
        evidence = create_openapi_evidence(spec, f"openapi-determinism-{path_count}")
        base_url = "https://api.example.com/v1"
        
        first_raw = None
        first_norm = None
        first_dedup = None
        first_prio = None
        
        for run in range(runs):
            # Reset caches between runs
            from agent.discovery.source_extractors import _cached_urlparse, _cached_parse_qs
            _cached_urlparse.cache_clear()
            _cached_parse_qs.cache_clear()
            self.normalizer.clear_cache()
            
            raw_params = self.openapi_extractor.extract(evidence, base_url)
            normalized = [self.normalizer.normalize(p) for p in raw_params]
            deduped = self.deduplicator.deduplicate(normalized, "prog-scalability")
            
            evidence_context = {"hypothesis_keywords": {"id", "filter", "query"}}
            scores = self.confidence_scorer.score_batch(deduped, evidence_context)
            prioritized = self.prioritizer.prioritize(deduped, scores, self.test_hypothesis, None)
            
            if run == 0:
                first_raw = [(p.name, p.location, p.source_url, p.discovery_source, p.confidence_hint) for p in raw_params]
                first_norm = [(p.normalized_name, p.canonical_location.value, p.source_url, p.discovery_source, p.confidence_hint) for p in normalized]
                first_dedup = [(p.primary.normalized_name, p.primary.canonical_location.value, p.primary.source_url, p.source_count) for p in deduped]
                first_prio = [(p.parameter.primary.normalized_name, p.final_priority) for p in prioritized]
            else:
                curr_raw = [(p.name, p.location, p.source_url, p.discovery_source, p.confidence_hint) for p in raw_params]
                curr_norm = [(p.normalized_name, p.canonical_location.value, p.source_url, p.discovery_source, p.confidence_hint) for p in normalized]
                curr_dedup = [(p.primary.normalized_name, p.primary.canonical_location.value, p.primary.source_url, p.source_count) for p in deduped]
                curr_prio = [(p.parameter.primary.normalized_name, p.final_priority) for p in prioritized]
                
                assert curr_raw == first_raw, f"Raw params differ on run {run}"
                assert curr_norm == first_norm, f"Normalized params differ on run {run}"
                assert curr_dedup == first_dedup, f"Deduplicated params differ on run {run}"
                assert curr_prio == first_prio, f"Prioritized params differ on run {run}"
        
        return True

    def test_scale_1x(self):
        """Scale 1x: ~10 paths, 2 ops/path, 5 query params/op (~15-25 KB)."""
        result = self.run_single_scale_point(
            path_count=10,
            operations_per_path=2,
            query_params_per_op=5,
            header_params_per_op=2,
            cookie_params_per_op=1,
            body_properties_per_op=8,
            nested_depth=2,
            server_variables_count=3,
            security_schemes_count=2,
            oauth2_flows_count=1,
            scale_label="1x"
        )
        
        print(f"\n=== OpenAPI Scale 1x ===")
        print(f"Input: {result.input_size_kb:.1f} KB ({result.input_size_bytes} bytes)")
        print(f"  Paths: {result.paths}, Operations: {result.operations}")
        print(f"Extraction: {result.extraction_time_ms:.2f} ms -> {result.raw_candidates} raw")
        print(f"Normalization: {result.normalization_time_ms:.2f} ms -> {result.normalized_candidates} norm")
        print(f"Deduplication: {result.deduplication_time_ms:.2f} ms -> {result.deduplicated_candidates} dedup")
        print(f"Confidence: {result.confidence_time_ms:.2f} ms, avg={result.avg_confidence:.3f}, dist={result.confidence_distribution}")
        print(f"Prioritization: {result.prioritization_time_ms:.2f} ms -> {result.final_candidates} final")
        print(f"Total: {result.total_time_ms:.2f} ms")
        
        assert result.raw_candidates > 0, "Should extract some parameters"
        assert result.deduplicated_candidates <= result.normalized_candidates, "Dedup should not increase count"
        assert result.final_candidates <= result.deduplicated_candidates, "Prioritization should not increase count"
        assert result.avg_confidence > 0.1, "Average confidence should be reasonable"
        assert result.total_time_ms < 5000, "Should complete quickly at 1x"
        
        # Verify determinism
        self.verify_determinism(10, runs=3)
        result.determinism_verified = True
        result.deterministic_runs_passed = 3

    def test_scale_2x(self):
        """Scale 2x: ~20 paths, 2 ops/path, 5 query params/op (~100-120 KB)."""
        result = self.run_single_scale_point(
            path_count=20,
            operations_per_path=2,
            query_params_per_op=5,
            header_params_per_op=2,
            cookie_params_per_op=1,
            body_properties_per_op=8,
            nested_depth=2,
            server_variables_count=3,
            security_schemes_count=2,
            oauth2_flows_count=1,
            scale_label="2x"
        )
        
        print(f"\n=== OpenAPI Scale 2x ===")
        print(f"Input: {result.input_size_kb:.1f} KB ({result.input_size_bytes} bytes)")
        print(f"  Paths: {result.paths}, Operations: {result.operations}")
        print(f"Extraction: {result.extraction_time_ms:.2f} ms -> {result.raw_candidates} raw")
        print(f"Normalization: {result.normalization_time_ms:.2f} ms -> {result.normalized_candidates} norm")
        print(f"Deduplication: {result.deduplication_time_ms:.2f} ms -> {result.deduplicated_candidates} dedup")
        print(f"Confidence: {result.confidence_time_ms:.2f} ms, avg={result.avg_confidence:.3f}, dist={result.confidence_distribution}")
        print(f"Prioritization: {result.prioritization_time_ms:.2f} ms -> {result.final_candidates} final")
        print(f"Total: {result.total_time_ms:.2f} ms")
        
        assert result.raw_candidates > 0, "Should extract some parameters"
        assert result.deduplicated_candidates <= result.normalized_candidates, "Dedup should not increase count"
        assert result.final_candidates <= result.deduplicated_candidates, "Prioritization should not increase count"
        assert result.avg_confidence > 0.1, "Average confidence should be reasonable"
        assert result.total_time_ms < 10000, "Should complete within 10s at 2x"
        
        # Verify determinism
        self.verify_determinism(20, runs=3)
        result.determinism_verified = True
        result.deterministic_runs_passed = 3

    def test_scale_4x(self):
        """Scale 4x: ~40 paths, 2 ops/path, 5 query params/op (~220 KB)."""
        result = self.run_single_scale_point(
            path_count=40,
            operations_per_path=2,
            query_params_per_op=5,
            header_params_per_op=2,
            cookie_params_per_op=1,
            body_properties_per_op=8,
            nested_depth=2,
            server_variables_count=3,
            security_schemes_count=2,
            oauth2_flows_count=1,
            scale_label="4x"
        )
        
        print(f"\n=== OpenAPI Scale 4x ===")
        print(f"Input: {result.input_size_kb:.1f} KB ({result.input_size_bytes} bytes)")
        print(f"  Paths: {result.paths}, Operations: {result.operations}")
        print(f"Extraction: {result.extraction_time_ms:.2f} ms -> {result.raw_candidates} raw")
        print(f"Normalization: {result.normalization_time_ms:.2f} ms -> {result.normalized_candidates} norm")
        print(f"Deduplication: {result.deduplication_time_ms:.2f} ms -> {result.deduplicated_candidates} dedup")
        print(f"Confidence: {result.confidence_time_ms:.2f} ms, avg={result.avg_confidence:.3f}, dist={result.confidence_distribution}")
        print(f"Prioritization: {result.prioritization_time_ms:.2f} ms -> {result.final_candidates} final")
        print(f"Total: {result.total_time_ms:.2f} ms")
        
        assert result.raw_candidates > 0
        assert result.deduplicated_candidates <= result.normalized_candidates
        assert result.final_candidates <= result.deduplicated_candidates
        assert result.avg_confidence > 0.1
        assert result.total_time_ms < 30000, "Should complete within 30s at 4x"
        
        self.verify_determinism(40, runs=3)
        result.determinism_verified = True
        result.deterministic_runs_passed = 3

    def test_scale_8x(self):
        """Scale 8x: ~80 paths, 2 ops/path, 5 query params/op (~440 KB)."""
        result = self.run_single_scale_point(
            path_count=80,
            operations_per_path=2,
            query_params_per_op=5,
            header_params_per_op=2,
            cookie_params_per_op=1,
            body_properties_per_op=8,
            nested_depth=2,
            server_variables_count=3,
            security_schemes_count=2,
            oauth2_flows_count=1,
            scale_label="8x"
        )
        
        print(f"\n=== OpenAPI Scale 8x ===")
        print(f"Input: {result.input_size_kb:.1f} KB ({result.input_size_bytes} bytes)")
        print(f"  Paths: {result.paths}, Operations: {result.operations}")
        print(f"Extraction: {result.extraction_time_ms:.2f} ms -> {result.raw_candidates} raw")
        print(f"Normalization: {result.normalization_time_ms:.2f} ms -> {result.normalized_candidates} norm")
        print(f"Deduplication: {result.deduplication_time_ms:.2f} ms -> {result.deduplicated_candidates} dedup")
        print(f"Confidence: {result.confidence_time_ms:.2f} ms, avg={result.avg_confidence:.3f}, dist={result.confidence_distribution}")
        print(f"Prioritization: {result.prioritization_time_ms:.2f} ms -> {result.final_candidates} final")
        print(f"Total: {result.total_time_ms:.2f} ms")
        
        assert result.raw_candidates > 0
        assert result.deduplicated_candidates <= result.normalized_candidates
        assert result.final_candidates <= result.deduplicated_candidates
        assert result.avg_confidence > 0.1
        assert result.total_time_ms < 60000, "Should complete within 60s at 8x"
        
        self.verify_determinism(80, runs=3)
        result.determinism_verified = True
        result.deterministic_runs_passed = 3

    def test_scale_16x(self):
        """Scale 16x: ~160 paths, 2 ops/path, 5 query params/op (~880 KB)."""
        result = self.run_single_scale_point(
            path_count=160,
            operations_per_path=2,
            query_params_per_op=5,
            header_params_per_op=2,
            cookie_params_per_op=1,
            body_properties_per_op=8,
            nested_depth=2,
            server_variables_count=3,
            security_schemes_count=2,
            oauth2_flows_count=1,
            scale_label="16x"
        )
        
        print(f"\n=== OpenAPI Scale 16x ===")
        print(f"Input: {result.input_size_kb:.1f} KB ({result.input_size_bytes} bytes)")
        print(f"  Paths: {result.paths}, Operations: {result.operations}")
        print(f"Extraction: {result.extraction_time_ms:.2f} ms -> {result.raw_candidates} raw")
        print(f"Normalization: {result.normalization_time_ms:.2f} ms -> {result.normalized_candidates} norm")
        print(f"Deduplication: {result.deduplication_time_ms:.2f} ms -> {result.deduplicated_candidates} dedup")
        print(f"Confidence: {result.confidence_time_ms:.2f} ms, avg={result.avg_confidence:.3f}, dist={result.confidence_distribution}")
        print(f"Prioritization: {result.prioritization_time_ms:.2f} ms -> {result.final_candidates} final")
        print(f"Total: {result.total_time_ms:.2f} ms")
        
        assert result.raw_candidates > 0
        assert result.deduplicated_candidates <= result.normalized_candidates
        assert result.final_candidates <= result.deduplicated_candidates
        assert result.avg_confidence > 0.1
        
        self.verify_determinism(160, runs=3)
        result.determinism_verified = True
        result.deterministic_runs_passed = 3

    def test_boundedness_per_source_limit(self):
        """Verify max_parameters_per_source=50 limit is enforced at all scales."""
        # Check the actual configured limit
        limit = self.config.source_extractors.get("openapi").max_parameters_per_source
        print(f"\n=== Boundedness: Per-Source Limit ===")
        print(f"Configured max_parameters_per_source for openapi: {limit}")
        
        for path_count in [10, 40, 160]:
            spec = generate_deterministic_openapi(path_count=path_count)
            evidence = create_openapi_evidence(spec, f"openapi-bound-{path_count}")
            base_url = "https://api.example.com/v1"
            
            raw_params = self.openapi_extractor.extract(evidence, base_url)
            assert len(raw_params) <= limit, \
                f"Raw candidates ({len(raw_params)}) exceed per-source limit ({limit}) at {path_count} paths"
            print(f"  {path_count} paths: {len(raw_params)} raw (<= {limit} OK)")
            
            normalized = [self.normalizer.normalize(p) for p in raw_params]
            deduped = self.deduplicator.deduplicate(normalized, "prog-bound")
            # Dedup can only reduce, not increase
            assert len(deduped) <= len(normalized)
            print(f"    -> {len(deduped)} dedup (bounded)")

    def test_correctness_smoke_16x(self):
        """Correctness smoke check on 16x fixture: verify representative sample stays evidence-backed."""
        spec = generate_deterministic_openapi(
            path_count=160,
            operations_per_path=2,
            query_params_per_op=5,
            header_params_per_op=2,
            cookie_params_per_op=1,
            body_properties_per_op=8,
            nested_depth=2,
            server_variables_count=3,
            security_schemes_count=2,
            oauth2_flows_count=1,
        )
        evidence = create_openapi_evidence(spec, "openapi-smoke-16x")
        base_url = "https://api.example.com/v1"
        
        raw_params = self.openapi_extractor.extract(evidence, base_url)
        
        # Categorize by location
        by_location = defaultdict(list)
        for p in raw_params:
            by_location[p.location].append(p)
        
        print(f"\n=== Correctness Smoke Check (16x) ===")
        print(f"Total raw: {len(raw_params)}")
        for loc, params in sorted(by_location.items(), key=lambda x: str(x[0])):
            print(f"  {loc.value}: {len(params)}")
        
        # Verify each category exists and is evidence-backed
        assert ParameterLocation.QUERY in by_location, "Should have query params"
        assert ParameterLocation.PATH in by_location, "Should have path params"
        assert ParameterLocation.HEADER_REFERENCE in by_location, "Should have header params"
        assert ParameterLocation.JSON_BODY_REFERENCE in by_location, "Should have body params"
        
        # Verify provenance on a sample
        sample = raw_params[:10] + raw_params[-10:]
        for p in sample:
            assert p.source_evidence_id == "openapi-smoke-16x", f"Provenance lost: {p.source_evidence_id}"
            assert p.source_url, f"Missing source_url for {p.name}"
            assert p.raw_context, f"Missing raw_context for {p.name}"
            assert p.discovery_source == ParameterDiscoverySource.OPENAPI_SPEC, \
                f"Wrong discovery_source: {p.discovery_source}"
            assert 0.0 <= p.confidence_hint <= 1.0, f"Confidence out of bounds: {p.confidence_hint}"
        
        # Verify nested body property is present (has dot notation from nested objects)
        body_params = by_location.get(ParameterLocation.JSON_BODY_REFERENCE, [])
        nested_names = [p.name for p in body_params if "." in p.name]
        print(f"Nested body properties (dot-notation): {len(nested_names)}")
        if nested_depth_support := nested_names:
            print(f"  Example: {nested_names[0]}")
        
        # Verify array-object property is present (has [] notation)
        array_names = [p.name for p in body_params if "[]" in p.name]
        print(f"Array-object properties ([]-notation): {len(array_names)}")
        if array_names:
            print(f"  Example: {array_names[0]}")
        
        # Every extracted parameter name must be grounded in the source spec (no invention).
        # Composite names (nested '.' / '[]' notation) are constructed by the extractor
        # from schema hierarchy, so each component segment must appear in the spec.
        def name_is_grounded(name: str) -> bool:
            if name in spec:
                return True
            segments = re.split(r'\.|\[\]', name)
            return all(seg in spec for seg in segments if seg)

        for p in sample:
            assert name_is_grounded(p.name), f"Speculative invention: '{p.name}' not grounded in source spec"
        
        print(f"All {len(sample)} sampled parameters verified: evidence-backed, provenance complete, no invention")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short", "-s"])