"""Source Extractors for BugBounty-Hunter Discovery Intelligence Layer.

Enhanced multi-source passive parameter extraction from authorized evidence.
All extractors are strictly read-only, deterministic, and perform no network operations.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from functools import lru_cache
from typing import Dict, List, Optional, Set, Tuple, Any
from urllib.parse import urlparse, parse_qs

from agent.discovery.config import SourceExtractorConfig, DEFAULT_DISCOVERY_CONFIG
from agent.parameter_artifact import (
    DiscoveredParameter,
    ParameterLocation,
    ParameterDiscoverySource,
    generate_parameter_id,
)


# ============================================================================
# Pre-compiled Regex Patterns (Performance Optimization)
# ============================================================================

# HTML Patterns
# Updated pattern to capture full form element including opening tag attributes
HTML_FORM_PATTERN = re.compile(r'(<form[^>]*>.*?</form>)', re.IGNORECASE | re.DOTALL)
HTML_FORM_ACTION_PATTERN = re.compile(r'action=["\']([^"\']*)["\']', re.IGNORECASE)
HTML_FORM_METHOD_PATTERN = re.compile(r'method=["\']([^"\']*)["\']', re.IGNORECASE)
HTML_FORM_ENCTYPE_PATTERN = re.compile(r'enctype=["\']([^"\']*)["\']', re.IGNORECASE)
HTML_FORM_OPENING_TAG_PATTERN = re.compile(r'<form[^>]*>', re.IGNORECASE)
# Enhanced input pattern: captures name, type, value for various input elements
HTML_INPUT_PATTERN = re.compile(r'<input[^>]*name=["\']([^"\']+)["\'][^>]*>', re.IGNORECASE)
HTML_SELECT_PATTERN = re.compile(r'<select[^>]*name=["\']([^"\']+)["\'][^>]*>.*?</select>', re.IGNORECASE | re.DOTALL)
HTML_TEXTAREA_PATTERN = re.compile(r'<textarea[^>]*name=["\']([^"\']+)["\'][^>]*>.*?</textarea>', re.IGNORECASE | re.DOTALL)
HTML_BUTTON_PATTERN = re.compile(r'<button[^>]*name=["\']([^"\']+)["\'][^>]*>', re.IGNORECASE)
HTML_HREF_PATTERN = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
HTML_AREA_PATTERN = re.compile(r'<area[^>]*href=["\']([^"\']+)["\']', re.IGNORECASE)
HTML_BUTTON_FORMACTION_PATTERN = re.compile(r'<button[^>]*formaction=["\']([^"\']+)["\']', re.IGNORECASE)
HTML_ONCLICK_NAV_PATTERN = re.compile(r'onclick=["\']([^"\']*(?:location\.href|window\.location|navigate)[^"\']*)["\']', re.IGNORECASE)
HTML_URL_ATTR_PATTERN = re.compile(r'(?:src|action|href|formaction|data-url|data-href|data-action)=["\']([^"\']+)["\']', re.IGNORECASE)
# Input type extraction
HTML_INPUT_TYPE_PATTERN = re.compile(r'<input[^>]*type=["\']([^"\']+)["\'][^>]*name=["\']([^"\']+)["\']', re.IGNORECASE)
# Option values in select
HTML_OPTION_VALUE_PATTERN = re.compile(r'<option[^>]*value=["\']([^"\']*)["\']', re.IGNORECASE)

# JavaScript Patterns
JS_URL_STRING_PATTERN = re.compile(r'["\']([^"\']*\?[^"\']*)["\']')
JS_NEW_URL_PATTERN = re.compile(r'new\s+URL\(["\']([^"\']+)["\']')
JS_FETCH_PATTERN = re.compile(r'fetch\(["\']([^"\']+)["\']')
JS_XHR_PATTERN = re.compile(r'XMLHttpRequest\(["\']([^"\']+)["\']')
JS_URLSEARCHPARAMS_PATTERN = re.compile(r'URLSearchParams\(["\']([^"\']+)["\']')
JS_AXIOS_PATTERN = re.compile(r'axios\.(?:get|post|put|patch|delete)\(["\']([^"\']+)["\']')
JS_JQUERY_AJAX_PATTERN = re.compile(r'\$\.ajax\([^}]*url\s*:\s*["\']([^"\']+)["\']')

# Enhanced JS patterns - URL in string
JS_TEMPLATE_LITERAL_PATTERN = re.compile(r'`([^`]*\?[^`*]*)`')
JS_FETCH_WITH_OPTIONS_PATTERN = re.compile(r'fetch\(["\']([^"\']+)["\'][^)]*\)')
JS_AXIOS_WITH_CONFIG_PATTERN = re.compile(r'axios\.(?:get|post|put|patch|delete)\(["\']([^"\']+)["\'][^)]*\)')
JS_JQUERY_GET_PATTERN = re.compile(r'\$\.(?:get|post|getJSON)\(["\']([^"\']+)["\']')
JS_SUPERAGENT_PATTERN = re.compile(r'(?:request|superagent)\.(?:get|post|put|patch|delete)\(["\']([^"\']+)["\']')
JS_KY_PATTERN = re.compile(r'ky\.(?:get|post|put|patch|delete)\(["\']([^"\']+)["\']')

# NEW: URLSearchParams with object syntax: new URLSearchParams({q: "foo", page: 1})
JS_URLSEARCHPARAMS_OBJECT_PATTERN = re.compile(r'URLSearchParams\(\s*\{([^}]+)\}\s*\)')

# NEW: Axios config object with params: axios.get(url, {params: {id: 1, token: "abc"}})
JS_AXIOS_CONFIG_PARAMS_PATTERN = re.compile(r'axios\.(?:get|post|put|patch|delete)\([^,]+,\s*\{[^}]*params\s*:\s*\{([^}]+)\}[^}]*\}')

# NEW: jQuery ajax data object: $.ajax({url: "...", data: {filter: "foo", sort: "bar"}})
JS_JQUERY_AJAX_DATA_PATTERN = re.compile(r'\$\.ajax\([^}]*data\s*:\s*\{([^}]+)\}')

# NEW: FormData.append calls: formData.append('param', value)
JS_FORMDATA_APPEND_PATTERN = re.compile(r'formData\.append\(\s*["\']([^"\']+)["\']')

# Dynamic URL construction patterns
JS_STRING_CONCAT_URL_PATTERN = re.compile(r'["\']([^"\']*\?[^"\']*)["\']\s*\+\s*["\']([^"\']*)["\']')
JS_URL_WITH_PARAMS_PATTERN = re.compile(r'["\']([^"\']*)["\']\s*\+\s*encodeURIComponent\([^)]+\)')

# Framework-specific patterns
JS_REACT_ROUTER_PATTERN = re.compile(r'(?:<Link|<NavLink|useNavigate|useHistory)[^>]*to=["\']([^"\']+)["\']')
JS_VUE_ROUTER_PATTERN = re.compile(r'(?:<router-link|this\.\$router\.push)[^>]*to=["\']([^"\']+)["\']')
JS_ANGULAR_ROUTER_PATTERN = re.compile(r'(?:routerLink|router\.navigate)[^>]*["\']([^"\']+)["\']')

# JSON Patterns
JSON_PARAM_PATTERN = re.compile(r'["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']\s*:')
JSON_STRING_VALUE_PATTERN = re.compile(r'["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']\s*:\s*["\']([^"\']*)["\']')

# Common non-parameter JSON keys to filter
NON_PARAMETER_JSON_KEYS = frozenset({
    "id", "name", "value", "type", "data", "result", "error", "message",
    "status", "code", "success", "timestamp", "version", "count", "total",
    "page", "limit", "offset", "sort", "order", "filter", "query", "search",
    "key", "token", "auth", "session", "user", "admin", "config", "settings",
    "meta", "links", "self", "next", "prev", "first", "last", "href", "rel"
})

# URL Extraction
URL_PATTERN = re.compile(r'https?://[^\s<>"\')\]]+')
URL_IN_TEXT_PATTERN = re.compile(r'(?:https?://|//)[^\s<>"\')\]]+')


# ============================================================================
# Cached URL Parsing (Performance Optimization)
# ============================================================================

@lru_cache(maxsize=2048)
def _cached_urlparse(url: str):
    """LRU-cached urlparse for repeated URL parsing."""
    return urlparse(url)


@lru_cache(maxsize=2048)
def _cached_parse_qs(query: str):
    """LRU-cached parse_qs for repeated query string parsing.

    keep_blank_values=True: a key present with an empty value (``?page=``) is
    still a real parameter occurrence and must not be silently dropped --
    the canonical-link form of many functional pages is exactly ``?page=``.
    An empty *name* (``?=``) is not a parameter, so it is filtered out.
    """
    params = parse_qs(query, keep_blank_values=True)
    return {name: values for name, values in params.items() if name}


def _parse_url_query(url: str):
    """Parse URL and return (netloc, query_params_dict) tuple, using cache."""
    parsed = _cached_urlparse(url)
    query_params = _cached_parse_qs(parsed.query)
    return parsed.netloc, query_params


def _parse_url_for_scope(url: str):
    """Parse URL for scope checking, using cache."""
    return _cached_urlparse(url)


# ============================================================================
# Data Classes
# ============================================================================

@dataclass(frozen=True)
class SourceEvidence:
    """Input evidence for parameter extraction."""
    evidence_id: str
    content: str
    source_type: str  # "html", "openapi", "javascript", "http_body"
    source_url: str = ""  # Base URL if known


@dataclass(frozen=True)
class ExtractedParameter:
    """Raw extracted parameter before normalization."""
    name: str
    location: ParameterLocation
    source_url: str
    discovery_source: ParameterDiscoverySource
    source_evidence_id: str
    raw_context: str = ""  # Surrounding context for provenance
    confidence_hint: float = 0.0  # Initial confidence hint from extractor


# ============================================================================
# Base Extractor
# ============================================================================

class SourceExtractor(ABC):
    """Abstract base class for source extractors."""

    def __init__(self, config: SourceExtractorConfig):
        self.config = config
        self._compiled_patterns = {}

    @abstractmethod
    def extract(self, evidence: SourceEvidence, authorized_scope: str) -> List[ExtractedParameter]:
        """Extract parameters from evidence."""
        pass

    def _is_in_scope(self, url: str, authorized_scope: str) -> bool:
        """Check if URL is within authorized scope.

        A bare hostname scope (``help.nextcloud.com``) parses with an empty
        netloc -- urlparse puts it in ``path`` -- so the naive netloc equality
        comparison is vacuously true for any two bare hostnames and lets an
        out-of-scope host match. Compare the effective host instead, and only
        require scheme agreement when the scope actually carries a scheme.
        """
        if not authorized_scope:
            return True
        try:
            url_parsed = _parse_url_for_scope(url)
            scope_parsed = _parse_url_for_scope(authorized_scope)
            url_host = url_parsed.netloc or url_parsed.path
            scope_host = scope_parsed.netloc or scope_parsed.path
            if scope_parsed.netloc and url_parsed.netloc:
                if url_parsed.scheme != scope_parsed.scheme:
                    return False
            return bool(url_host) and url_host == scope_host
        except Exception:
            return False

    def _apply_limit(self, params: List[ExtractedParameter]) -> List[ExtractedParameter]:
        """Apply per-source parameter limit."""
        if len(params) > self.config.max_parameters_per_source:
            return params[:self.config.max_parameters_per_source]
        return params


# ============================================================================
# HTML Extractor
# ============================================================================

class HTMLExtractor(SourceExtractor):
    """Extract parameters from HTML content (forms, links, etc.)."""

    def extract(self, evidence: SourceEvidence, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        html = evidence.content

        # Determine base URL
        base_url = evidence.source_url or self._extract_base_url(html) or authorized_scope
        if not base_url or not self._is_in_scope(base_url, authorized_scope):
            return []

        # 1. Form parameters
        params.extend(self._extract_form_parameters(html, evidence.evidence_id, base_url))

        # 2. Link query parameters
        params.extend(self._extract_link_parameters(html, evidence.evidence_id, base_url))

        # 3. Area map parameters
        params.extend(self._extract_area_parameters(html, evidence.evidence_id))

        # 4. Button formaction parameters
        params.extend(self._extract_button_formaction(html, evidence.evidence_id))

        # 5. onclick navigation parameters
        params.extend(self._extract_onclick_navigation(html, evidence.evidence_id))

        # 6. Other URL attributes (src, data-*)
        params.extend(self._extract_other_url_attributes(html, evidence.evidence_id))

        return self._apply_limit(params)

    def _extract_base_url(self, html: str) -> Optional[str]:
        """Extract base URL from HTML (first href/action/src found)."""
        for pattern in [HTML_HREF_PATTERN, HTML_FORM_ACTION_PATTERN, HTML_URL_ATTR_PATTERN]:
            match = pattern.search(html)
            if match:
                url = match.group(1)
                if url.startswith("http"):
                    return url
        return None

    def _extract_form_parameters(self, html: str, evidence_id: str, base_url: str) -> List[ExtractedParameter]:
        params = []
        for form_match in HTML_FORM_PATTERN.finditer(html):
            form_html = form_match.group(1)

            # Get form method
            method_match = HTML_FORM_METHOD_PATTERN.search(form_html)
            method = method_match.group(1).upper() if method_match else "GET"
            location = ParameterLocation.QUERY if method == "GET" else ParameterLocation.FORM

            # Get form enctype (for multipart/form-data detection)
            enctype_match = HTML_FORM_ENCTYPE_PATTERN.search(form_html)
            enctype = enctype_match.group(1).lower() if enctype_match else "application/x-www-form-urlencoded"

            # Get form action (optional)
            action_match = HTML_FORM_ACTION_PATTERN.search(form_html)
            form_url = action_match.group(1) if action_match else base_url
            if not form_url.startswith("http"):
                # Properly join relative URL with base_url
                if form_url.startswith("/"):
                    parsed_base = _parse_url_for_scope(base_url)
                    form_url = f"{parsed_base.scheme}://{parsed_base.netloc}{form_url}"
                elif form_url.startswith("//"):
                    parsed_base = _parse_url_for_scope(base_url)
                    form_url = f"{parsed_base.scheme}:{form_url}"
                else:
                    # Relative path - join with base_url path
                    parsed_base = _parse_url_for_scope(base_url)
                    base_path = parsed_base.path.rsplit("/", 1)[0] + "/"
                    form_url = f"{parsed_base.scheme}://{parsed_base.netloc}{base_path}{form_url}"

            # Extract input elements (including hidden, email, password, number, date, etc.)
            for input_match in HTML_INPUT_PATTERN.finditer(form_html):
                input_tag = input_match.group(0)
                name = input_match.group(1)
                
                # Extract input type for confidence hint
                type_match = re.search(r'type=["\']([^"\']+)["\']', input_tag, re.IGNORECASE)
                input_type = type_match.group(1).lower() if type_match else "text"
                
                # Adjust confidence based on input type
                # Hidden inputs are high confidence (often contain CSRF tokens, IDs)
                # Password/email/number/date are specific and high value
                if input_type in ("hidden", "password", "email", "number", "date", "datetime-local", "search"):
                    confidence_hint = 0.95
                elif input_type in ("text", "submit", "button"):
                    confidence_hint = 0.85
                else:
                    confidence_hint = 0.9

                param = ExtractedParameter(
                    name=name,
                    location=location,
                    source_url=form_url,
                    discovery_source=ParameterDiscoverySource.HTML_FORM,
                    source_evidence_id=evidence_id,
                    raw_context=input_tag[:200],
                    confidence_hint=confidence_hint,
                )
                params.append(param)

            # Extract select elements with options
            for select_match in HTML_SELECT_PATTERN.finditer(form_html):
                select_html = select_match.group(0)
                select_name_match = re.search(r'name=["\']([^"\']+)["\']', select_html, re.IGNORECASE)
                if select_name_match:
                    name = select_name_match.group(1)
                    # Extract option values for context
                    option_values = HTML_OPTION_VALUE_PATTERN.findall(select_html)
                    raw_context = f"select:{name} options={option_values[:5]}"
                    
                    param = ExtractedParameter(
                        name=name,
                        location=location,
                        source_url=form_url,
                        discovery_source=ParameterDiscoverySource.HTML_FORM,
                        source_evidence_id=evidence_id,
                        raw_context=raw_context[:200],
                        confidence_hint=0.9,
                    )
                    params.append(param)

            # Extract textarea elements
            for textarea_match in HTML_TEXTAREA_PATTERN.finditer(form_html):
                textarea_html = textarea_match.group(0)
                textarea_name_match = re.search(r'name=["\']([^"\']+)["\']', textarea_html, re.IGNORECASE)
                if textarea_name_match:
                    name = textarea_name_match.group(1)
                    
                    param = ExtractedParameter(
                        name=name,
                        location=location,
                        source_url=form_url,
                        discovery_source=ParameterDiscoverySource.HTML_FORM,
                        source_evidence_id=evidence_id,
                        raw_context=textarea_html[:200],
                        confidence_hint=0.85,
                    )
                    params.append(param)

            # Extract button elements with name (for form submission)
            for button_match in HTML_BUTTON_PATTERN.finditer(form_html):
                button_html = button_match.group(0)
                name = button_match.group(1)
                
                param = ExtractedParameter(
                    name=name,
                    location=location,
                    source_url=form_url,
                    discovery_source=ParameterDiscoverySource.HTML_FORM,
                    source_evidence_id=evidence_id,
                    raw_context=button_html[:200],
                    confidence_hint=0.7,
                )
                params.append(param)

        return params

    def _extract_link_parameters(self, html: str, evidence_id: str, base_url: str = "") -> List[ExtractedParameter]:
        params = []
        for match in HTML_HREF_PATTERN.finditer(html):
            url = match.group(1)
            if not url.startswith("http"):
                # Resolve relative URLs against base_url
                if base_url and not url.startswith("http"):
                    if url.startswith("//"):
                        url = "https:" + url
                    elif url.startswith("/"):
                        # Extract scheme and netloc from base_url
                        parsed_base = _parse_url_for_scope(base_url)
                        url = f"{parsed_base.scheme}://{parsed_base.netloc}{url}"
                    else:
                        # Relative path - join with base_url
                        parsed_base = _parse_url_for_scope(base_url)
                        base_path = parsed_base.path.rsplit("/", 1)[0] + "/"
                        url = f"{parsed_base.scheme}://{parsed_base.netloc}{base_path}{url}"
                else:
                    continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.HTML_LINK,
                    source_evidence_id=evidence_id,
                    raw_context=match.group(0)[:200],
                    confidence_hint=0.8,
                )
                params.append(param)
        return params

    def extract_link_parameters(self, html: str, evidence_id: str) -> List[ExtractedParameter]:
        """Public wrapper for extracting link parameters from HTML content."""
        # Apply the per-source limit: this public method is called directly by the
        # adapter on full body content and must stay bounded like extract().
        return self._apply_limit(self._extract_link_parameters(html, evidence_id))

    def _extract_area_parameters(self, html: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        for match in HTML_AREA_PATTERN.finditer(html):
            url = match.group(1)
            if not url.startswith("http"):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.HTML_LINK,
                    source_evidence_id=evidence_id,
                    raw_context=match.group(0)[:200],
                    confidence_hint=0.75,
                )
                params.append(param)
        return params

    def _extract_button_formaction(self, html: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        for match in HTML_BUTTON_FORMACTION_PATTERN.finditer(html):
            url = match.group(1)
            if not url.startswith("http"):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.FORM,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.HTML_FORM,
                    source_evidence_id=evidence_id,
                    raw_context=match.group(0)[:200],
                    confidence_hint=0.85,
                )
                params.append(param)
        return params

    def _extract_onclick_navigation(self, html: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        for match in HTML_ONCLICK_NAV_PATTERN.finditer(html):
            onclick = match.group(1)
            # Extract URL from JavaScript navigation
            urls = URL_PATTERN.findall(onclick)
            for url in urls:
                netloc, query_params = _parse_url_query(url)
                for param_name in query_params.keys():
                    param = ExtractedParameter(
                        name=param_name,
                        location=ParameterLocation.QUERY,
                        source_url=url,
                        discovery_source=ParameterDiscoverySource.HTML_LINK,
                        source_evidence_id=evidence_id,
                        raw_context=match.group(0)[:200],
                        confidence_hint=0.6,
                    )
                    params.append(param)
        return params

    def _extract_other_url_attributes(self, html: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        for match in HTML_URL_ATTR_PATTERN.finditer(html):
            url = match.group(1)
            if not url.startswith("http"):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                    source_evidence_id=evidence_id,
                    raw_context=match.group(0)[:200],
                    confidence_hint=0.65,
                )
                params.append(param)
        return params


# ============================================================================
# OpenAPI Extractor
# ============================================================================

class OpenAPIExtractor(SourceExtractor):
    """Extract parameters from OpenAPI/Swagger specifications."""

    def extract(self, evidence: SourceEvidence, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        try:
            spec = json.loads(evidence.content)
        except json.JSONDecodeError:
            return []

        # Extract base URL from servers (fail-closed on malformed shapes:
        # non-dict server entries, non-string url, non-dict variables)
        base_url = evidence.source_url or authorized_scope
        server_variables = {}
        if "servers" in spec and spec["servers"]:
            server = spec["servers"][0]
            if isinstance(server, dict):
                server_url = server.get("url")
                if isinstance(server_url, str) and server_url:
                    base_url = server_url
                # Extract server variables for URL template expansion
                variables = server.get("variables")
                if isinstance(variables, dict):
                    for var_name, var_spec in variables.items():
                        default_val = var_spec.get("default", "") if isinstance(var_spec, dict) else ""
                        server_variables[var_name] = default_val

        if not self._is_in_scope(base_url, authorized_scope):
            return []

        # Extract security schemes for context (fail-closed on malformed shapes)
        components = spec.get("components")
        security_schemes = components.get("securitySchemes", {}) if isinstance(components, dict) else {}
        if not isinstance(security_schemes, dict):
            security_schemes = {}
        security_requirements = spec.get("security", [])

        paths = spec.get("paths", {})
        if not isinstance(paths, dict):
            paths = {}
        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            full_url = base_url.rstrip("/") + "/" + path.lstrip("/")
            # Expand server variables in URL
            for var_name, var_val in server_variables.items():
                full_url = full_url.replace(f"{{{var_name}}}", var_val)

            # Path parameters
            path_params = re.findall(r"\{([^}]+)\}", path)
            for param_name in path_params:
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.PATH,
                    source_url=full_url,
                    discovery_source=ParameterDiscoverySource.OPENAPI_SPEC,
                    source_evidence_id=evidence.evidence_id,
                    raw_context=f"path:{path}",
                    confidence_hint=1.0,
                )
                params.append(param)

            # Method parameters
            for method, details in methods.items():
                if not isinstance(details, dict):
                    continue
                if method.lower() not in ["get", "post", "put", "patch", "delete", "head", "options"]:
                    continue

                # OpenAPI parameters array (fail-closed on non-list)
                parameters_list = details.get("parameters", [])
                if not isinstance(parameters_list, list):
                    parameters_list = []
                for param_spec in parameters_list:
                    param = self._extract_openapi_parameter(param_spec, method, full_url, evidence.evidence_id)
                    if param:
                        params.append(param)

                # Request body (OpenAPI 3.0)
                request_body = details.get("requestBody", {})
                request_content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
                if isinstance(request_content, dict):
                    for media_type, media_spec in request_content.items():
                        if not isinstance(media_spec, dict):
                            continue
                        schema = media_spec.get("schema", {})
                        # Extract examples if present
                        examples = media_spec.get("examples", {})
                        if not isinstance(examples, dict):
                            examples = {}
                        body_params = self._extract_schema_parameters(
                            schema, full_url, evidence.evidence_id, method.upper(), examples
                        )
                        params.extend(body_params)

                # Response body parameters (for understanding return structures)
                responses = details.get("responses", {})
                if isinstance(responses, dict):
                    for status_code, response_spec in responses.items():
                        if not isinstance(response_spec, dict):
                            continue
                        if status_code.startswith("2"):  # Success responses
                            content = response_spec.get("content", {})
                            if not isinstance(content, dict):
                                continue
                            for media_type, media_spec in content.items():
                                if not isinstance(media_spec, dict):
                                    continue
                                schema = media_spec.get("schema", {})
                                # Extract response parameters with lower confidence (for understanding API shape)
                                response_params = self._extract_schema_parameters(
                                    schema, full_url, evidence.evidence_id, f"{method.upper()}_RESPONSE", {}
                                )
                                # Lower confidence for response params since they're not direct inputs
                                # ExtractedParameter is frozen, so create new instances with adjusted confidence
                                adjusted_response_params = []
                                for rp in response_params:
                                    adjusted_confidence = max(0.3, rp.confidence_hint - 0.4)
                                    adjusted_response_params.append(ExtractedParameter(
                                        name=rp.name,
                                        location=rp.location,
                                        source_url=rp.source_url,
                                        discovery_source=rp.discovery_source,
                                        source_evidence_id=rp.source_evidence_id,
                                        raw_context=rp.raw_context,
                                        confidence_hint=adjusted_confidence,
                                    ))
                                params.extend(adjusted_response_params)

        # Extract security scheme parameters (e.g., API key names, OAuth scopes)
        for scheme_name, scheme_spec in security_schemes.items():
            if not isinstance(scheme_spec, dict):
                continue
            if scheme_spec.get("type") == "apiKey":
                param_name = scheme_spec.get("name", "")
                param_in = scheme_spec.get("in", "")
                if param_name:
                    location = ParameterLocation.HEADER_REFERENCE if param_in == "header" else ParameterLocation.QUERY
                    param = ExtractedParameter(
                        name=param_name,
                        location=location,
                        source_url=base_url,
                        discovery_source=ParameterDiscoverySource.OPENAPI_SPEC,
                        source_evidence_id=evidence.evidence_id,
                        raw_context=f"securityScheme:{scheme_name} type=apiKey in={param_in}",
                        confidence_hint=0.8,
                    )
                    params.append(param)
            elif scheme_spec.get("type") == "oauth2":
                flows = scheme_spec.get("flows", {})
                if not isinstance(flows, dict):
                    flows = {}
                for flow_name, flow_spec in flows.items():
                    if not isinstance(flow_spec, dict):
                        continue
                    scopes = flow_spec.get("scopes", {})
                    if not isinstance(scopes, dict):
                        continue
                    for scope_name in scopes.keys():
                        param = ExtractedParameter(
                            name=f"scope_{scope_name}",
                            location=ParameterLocation.HEADER_REFERENCE,
                            source_url=base_url,
                            discovery_source=ParameterDiscoverySource.OPENAPI_SPEC,
                            source_evidence_id=evidence.evidence_id,
                            raw_context=f"securityScheme:{scheme_name} oauth2 flow={flow_name} scope={scope_name}",
                            confidence_hint=0.6,
                        )
                        params.append(param)

        return self._apply_limit(params)

    def _extract_openapi_parameter(self, param_spec: Dict, method: str, url: str, evidence_id: str) -> Optional[ExtractedParameter]:
        if not isinstance(param_spec, dict):
            return None
        param_name = param_spec.get("name", "")
        param_in = param_spec.get("in", "")

        if not param_name or not isinstance(param_name, str):
            return None

        location_map = {
            "query": ParameterLocation.QUERY,
            "header": ParameterLocation.HEADER_REFERENCE,
            "path": ParameterLocation.PATH,
            "cookie": ParameterLocation.HEADER_REFERENCE,
        }
        location = location_map.get(param_in, ParameterLocation.QUERY)

        # Extract example value if present
        example = param_spec.get("example", "")
        raw_context = f"{method.upper()} {param_in}:{param_name}"
        if example:
            raw_context += f" example={example}"

        return ExtractedParameter(
            name=param_name,
            location=location,
            source_url=url,
            discovery_source=ParameterDiscoverySource.OPENAPI_SPEC,
            source_evidence_id=evidence_id,
            raw_context=raw_context,
            confidence_hint=1.0,
        )

    def _extract_schema_parameters(self, schema: Dict, url: str, evidence_id: str, method: str, examples: Dict = None) -> List[ExtractedParameter]:
        """Extract parameters from JSON schema (request/response body). Supports nested objects."""
        params = []
        if not isinstance(schema, dict) or schema.get("type") != "object":
            return params

        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            return params
        required = set(schema.get("required", []) or [])

        def extract_properties(props: Dict, prefix: str = "", is_required: bool = False):
            extracted = []
            for prop_name, prop_spec in props.items():
                if not isinstance(prop_spec, dict):
                    # Malformed property spec: treat as primitive with no metadata
                    prop_spec = {}
                full_name = f"{prefix}.{prop_name}" if prefix else prop_name
                prop_required = is_required or (prop_name in required)
                
                # Handle nested objects
                if prop_spec.get("type") == "object" and "properties" in prop_spec:
                    extracted.extend(extract_properties(prop_spec["properties"], full_name, prop_required))
                elif prop_spec.get("type") == "array" and "items" in prop_spec:
                    items = prop_spec["items"]
                    if items.get("type") == "object" and "properties" in items:
                        extracted.extend(extract_properties(items["properties"], f"{full_name}[]", prop_required))
                    else:
                        # Array of primitives - treat as single parameter
                        location = ParameterLocation.JSON_BODY_REFERENCE
                        example_val = ""
                        if full_name in examples:
                            example_val = f" example={json.dumps(examples[full_name])[:50]}"
                        
                        extracted.append(ExtractedParameter(
                            name=full_name,
                            location=location,
                            source_url=url,
                            discovery_source=ParameterDiscoverySource.OPENAPI_SPEC,
                            source_evidence_id=evidence_id,
                            raw_context=f"{method} body:{full_name} (required={prop_required}){example_val}",
                            confidence_hint=0.9 if prop_required else 0.8,
                        ))
                else:
                    # Primitive property
                    location = ParameterLocation.JSON_BODY_REFERENCE
                    example_val = ""
                    if full_name in examples:
                        example_val = f" example={json.dumps(examples[full_name])[:50]}"
                    
                    extracted.append(ExtractedParameter(
                        name=full_name,
                        location=location,
                        source_url=url,
                        discovery_source=ParameterDiscoverySource.OPENAPI_SPEC,
                        source_evidence_id=evidence_id,
                        raw_context=f"{method} body:{full_name} (required={prop_required}){example_val}",
                        confidence_hint=0.95 if prop_required else 0.85,
                    ))
            return extracted

        params.extend(extract_properties(properties))
        return params


# ============================================================================
# JavaScript Extractor
# ============================================================================

class JavaScriptExtractor(SourceExtractor):
    """Extract parameters from JavaScript content (static analysis only)."""

    def extract(self, evidence: SourceEvidence, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        js = evidence.content

        # 1. Generic URL patterns (absolute URLs)
        params.extend(self._extract_generic_urls(js, evidence.evidence_id))

        # 2. Relative URL resolution
        params.extend(self._extract_relative_urls(js, evidence.evidence_id, evidence.source_url))

        # 3. Framework-specific patterns
        params.extend(self._extract_react_router(js, evidence.evidence_id))
        params.extend(self._extract_vue_router(js, evidence.evidence_id))
        params.extend(self._extract_angular_router(js, evidence.evidence_id))

        # 4. AJAX/fetch patterns
        params.extend(self._extract_ajax_patterns(js, evidence.evidence_id))

        # 5. Object-based parameter extraction (NEW)
        params.extend(self._extract_urlsearchparams_object(js, evidence.evidence_id))
        params.extend(self._extract_axios_config_params(js, evidence.evidence_id))
        params.extend(self._extract_jquery_ajax_data(js, evidence.evidence_id))
        params.extend(self._extract_formdata_append(js, evidence.evidence_id))

        return self._apply_limit(params)

    def _resolve_relative_url(self, url: str, base_url: str) -> str:
        """Resolve relative URL against base URL."""
        if not url:
            return ""
        if url.startswith("http"):
            return url
        if not base_url:
            return ""
        try:
            base = _parse_url_for_scope(base_url)
            if url.startswith("//"):
                return f"{base.scheme}:{url}"
            elif url.startswith("/"):
                return f"{base.scheme}://{base.netloc}{url}"
            else:
                base_path = base.path.rsplit("/", 1)[0] + "/"
                return f"{base.scheme}://{base.netloc}{base_path}{url}"
        except Exception:
            return ""

    def _extract_generic_urls(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        urls_found = set()

        patterns = [
            JS_URL_STRING_PATTERN,
            JS_NEW_URL_PATTERN,
            JS_FETCH_PATTERN,
            JS_XHR_PATTERN,
            JS_URLSEARCHPARAMS_PATTERN,
            # New patterns
            JS_TEMPLATE_LITERAL_PATTERN,
            JS_FETCH_WITH_OPTIONS_PATTERN,
            JS_AXIOS_WITH_CONFIG_PATTERN,
            JS_JQUERY_GET_PATTERN,
            JS_SUPERAGENT_PATTERN,
            JS_KY_PATTERN,
        ]

        for pattern in patterns:
            for match in pattern.finditer(js):
                urls_found.add(match.group(1))

        # Handle dynamic URL construction patterns
        for match in JS_STRING_CONCAT_URL_PATTERN.finditer(js):
            # Combine the parts to form the URL
            url = match.group(1) + match.group(2)
            urls_found.add(url)

        for match in JS_URL_WITH_PARAMS_PATTERN.finditer(js):
            # Base URL with dynamic params - extract base
            urls_found.add(match.group(1))

        for url in urls_found:
            if not url.startswith("http"):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"JS URL: {url[:100]}",
                    confidence_hint=0.6,
                )
                params.append(param)

        return params

    def _extract_relative_urls(self, js: str, evidence_id: str, base_url: str) -> List[ExtractedParameter]:
        """Extract and resolve relative URLs with query parameters."""
        params = []
        urls_found = set()

        # Same patterns but for relative URLs too
        patterns = [
            JS_URL_STRING_PATTERN,
            JS_NEW_URL_PATTERN,
            JS_FETCH_PATTERN,
            JS_XHR_PATTERN,
            JS_URLSEARCHPARAMS_PATTERN,
            JS_TEMPLATE_LITERAL_PATTERN,
            JS_FETCH_WITH_OPTIONS_PATTERN,
            JS_AXIOS_WITH_CONFIG_PATTERN,
            JS_JQUERY_GET_PATTERN,
            JS_SUPERAGENT_PATTERN,
            JS_KY_PATTERN,
        ]

        for pattern in patterns:
            for match in pattern.finditer(js):
                urls_found.add(match.group(1))

        for match in JS_STRING_CONCAT_URL_PATTERN.finditer(js):
            url = match.group(1) + match.group(2)
            urls_found.add(url)

        for match in JS_URL_WITH_PARAMS_PATTERN.finditer(js):
            urls_found.add(match.group(1))

        for url in urls_found:
            if url.startswith("http"):
                continue  # Already handled in _extract_generic_urls
            if "?" not in url:
                continue  # No query parameters

            resolved = self._resolve_relative_url(url, base_url)
            if not resolved or not self._is_in_scope(resolved, ""):
                continue
            netloc, query_params = _parse_url_query(resolved)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=resolved,
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"JS relative URL: {url} -> {resolved[:100]}",
                    confidence_hint=0.55,
                )
                params.append(param)

        return params

    def _extract_urlsearchparams_object(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        """Extract parameters from URLSearchParams({key: value, ...}) object syntax."""
        params = []
        for match in JS_URLSEARCHPARAMS_OBJECT_PATTERN.finditer(js):
            obj_content = match.group(1)
            # Parse key: value pairs
            kv_pattern = re.compile(r'["\']?([a-zA-Z_][a-zA-Z0-9_]*)["\']?\s*:\s*[^,}]+')
            for kv_match in kv_pattern.finditer(obj_content):
                param_name = kv_match.group(1)
                if param_name.lower() in NON_PARAMETER_JSON_KEYS:
                    continue
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url="",  # Unknown URL context
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"URLSearchParams object: {obj_content[:100]}",
                    confidence_hint=0.65,
                )
                params.append(param)
        return params

    def _extract_axios_config_params(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        """Extract parameters from axios config object: axios.get(url, {params: {id: 1, token: 'abc'}})."""
        params = []
        for match in JS_AXIOS_CONFIG_PARAMS_PATTERN.finditer(js):
            obj_content = match.group(1)
            kv_pattern = re.compile(r'["\']?([a-zA-Z_][a-zA-Z0-9_]*)["\']?\s*:\s*[^,}]+')
            for kv_match in kv_pattern.finditer(obj_content):
                param_name = kv_match.group(1)
                if param_name.lower() in NON_PARAMETER_JSON_KEYS:
                    continue
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url="",
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"axios config params: {obj_content[:100]}",
                    confidence_hint=0.7,
                )
                params.append(param)
        return params

    def _extract_jquery_ajax_data(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        """Extract parameters from jQuery ajax data object: $.ajax({data: {filter: 'foo', sort: 'bar'}})."""
        params = []
        for match in JS_JQUERY_AJAX_DATA_PATTERN.finditer(js):
            obj_content = match.group(1)
            kv_pattern = re.compile(r'["\']?([a-zA-Z_][a-zA-Z0-9_]*)["\']?\s*:\s*[^,}]+')
            for kv_match in kv_pattern.finditer(obj_content):
                param_name = kv_match.group(1)
                if param_name.lower() in NON_PARAMETER_JSON_KEYS:
                    continue
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,  # Could be body or query depending on method
                    source_url="",
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"jQuery ajax data: {obj_content[:100]}",
                    confidence_hint=0.65,
                )
                params.append(param)
        return params

    def _extract_formdata_append(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        """Extract parameters from FormData.append('param', value) calls."""
        params = []
        for match in JS_FORMDATA_APPEND_PATTERN.finditer(js):
            param_name = match.group(1)
            if param_name.lower() in NON_PARAMETER_JSON_KEYS:
                continue
            param = ExtractedParameter(
                name=param_name,
                location=ParameterLocation.FORM,
                source_url="",
                discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                source_evidence_id=evidence_id,
                raw_context=f"FormData.append: {match.group(0)[:100]}",
                confidence_hint=0.7,
            )
            params.append(param)
        return params

    def _extract_ajax_patterns(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        patterns = [
            (JS_AXIOS_PATTERN, "axios"),
            (JS_JQUERY_AJAX_PATTERN, "jquery.ajax"),
            (JS_AXIOS_WITH_CONFIG_PATTERN, "axios.with_config"),
            (JS_JQUERY_GET_PATTERN, "jquery.get/post"),
            (JS_SUPERAGENT_PATTERN, "superagent"),
            (JS_KY_PATTERN, "ky"),
        ]

        for pattern, lib_name in patterns:
            for match in pattern.finditer(js):
                url = match.group(1)
                if not url.startswith("http"):
                    continue
                netloc, query_params = _parse_url_query(url)
                for param_name in query_params.keys():
                    param = ExtractedParameter(
                        name=param_name,
                        location=ParameterLocation.QUERY,
                        source_url=url,
                        discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                        source_evidence_id=evidence_id,
                        raw_context=f"{lib_name}: {url[:100]}",
                        confidence_hint=0.7,
                    )
                    params.append(param)

        return params

    def _extract_react_router(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        for match in JS_REACT_ROUTER_PATTERN.finditer(js):
            url = match.group(1)
            if not url.startswith("http"):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"React Router: {url[:100]}",
                    confidence_hint=0.65,
                )
                params.append(param)
        return params

    def _extract_vue_router(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        for match in JS_VUE_ROUTER_PATTERN.finditer(js):
            url = match.group(1)
            if not url.startswith("http"):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"Vue Router: {url[:100]}",
                    confidence_hint=0.65,
                )
                params.append(param)
        return params

    def _extract_angular_router(self, js: str, evidence_id: str) -> List[ExtractedParameter]:
        params = []
        for match in JS_ANGULAR_ROUTER_PATTERN.finditer(js):
            url = match.group(1)
            if not url.startswith("http"):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.JAVASCRIPT_STATIC,
                    source_evidence_id=evidence_id,
                    raw_context=f"Angular Router: {url[:100]}",
                    confidence_hint=0.65,
                )
                params.append(param)
        return params


# ============================================================================
# HTTP Body Extractor
# ============================================================================

class HTTPBodyExtractor(SourceExtractor):
    """Extract parameters from HTTP response body content."""

    def extract(self, evidence: SourceEvidence, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        body = evidence.content

        base_url = evidence.source_url or authorized_scope

        # 1. URLs with query parameters in body
        params.extend(self._extract_urls_from_body(body, evidence.evidence_id, authorized_scope))

        # 2. JSON parameter references
        params.extend(self._extract_json_parameters(body, evidence.evidence_id, base_url, authorized_scope))

        # 3. XML parameter references (if present)
        params.extend(self._extract_xml_parameters(body, evidence.evidence_id, base_url, authorized_scope))

        # 4. Form-data / multipart boundaries
        params.extend(self._extract_formdata_parameters(body, evidence.evidence_id, base_url, authorized_scope))

        # 5. GraphQL query variables
        params.extend(self._extract_graphql_parameters(body, evidence.evidence_id, base_url, authorized_scope))

        return self._apply_limit(params)

    def _extract_urls_from_body(self, body: str, evidence_id: str, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        urls = URL_PATTERN.findall(body)

        for url in urls:
            if not self._is_in_scope(url, authorized_scope):
                continue
            netloc, query_params = _parse_url_query(url)
            for param_name in query_params.keys():
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                    source_evidence_id=evidence_id,
                    raw_context=f"Body URL: {url[:100]}",
                    confidence_hint=0.7,
                )
                params.append(param)

        return params

    def _extract_json_regex_fallback(self, body: str, base_url: str, evidence_id: str, authorized_scope: str) -> List[ExtractedParameter]:
        """Depth-independent regex extraction of JSON-like keys (deterministic)."""
        params = []
        for match in JSON_PARAM_PATTERN.finditer(body):
            param_name = match.group(1)
            if param_name.lower() in NON_PARAMETER_JSON_KEYS:
                continue
            if not base_url or not self._is_in_scope(base_url, authorized_scope):
                continue
            param = ExtractedParameter(
                name=param_name,
                location=ParameterLocation.JSON_BODY_REFERENCE,
                source_url=base_url,
                discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                source_evidence_id=evidence_id,
                raw_context=match.group(0)[:200],
                confidence_hint=0.5,
            )
            params.append(param)
        return params

    def _extract_json_parameters(self, body: str, evidence_id: str, base_url: str, authorized_scope: str) -> List[ExtractedParameter]:
        params = []

        # Try to parse as JSON first. RecursionError is caught fail-closed:
        # hostile extreme nesting must not crash discovery; fall back to the
        # deterministic depth-independent regex path.
        try:
            data = json.loads(body)
            try:
                params.extend(self._extract_from_json_object(data, base_url, evidence_id, ""))
            except RecursionError:
                params.extend(self._extract_json_regex_fallback(
                    body, base_url, evidence_id, authorized_scope))
        except (json.JSONDecodeError, RecursionError):
            # Fall back to regex extraction for JSON-like structures
            params.extend(self._extract_json_regex_fallback(
                body, base_url, evidence_id, authorized_scope))

        # Also extract from form-urlencoded content (application/x-www-form-urlencoded)
        params.extend(self._extract_form_urlencoded(body, evidence_id, base_url, authorized_scope))

        return params

    def _extract_form_urlencoded(self, body: str, evidence_id: str, base_url: str, authorized_scope: str) -> List[ExtractedParameter]:
        """Extract parameters from form-urlencoded content (key=value&key2=value2)."""
        params = []
        # Match form-urlencoded patterns: key=value&key2=value2
        # Can appear in request bodies or in response bodies that echo form data
        form_urlencoded_pattern = re.compile(r'(?:^|&)([a-zA-Z_][a-zA-Z0-9_]*)=([^&]*)')
        
        # Also check for form-urlencoded in the body (often in error responses or logs)
        for match in form_urlencoded_pattern.finditer(body):
            param_name = match.group(1)
            param_value = match.group(2)
            
            # Skip non-parameter keys
            if param_name.lower() in NON_PARAMETER_JSON_KEYS:
                continue
            
            if not base_url or not self._is_in_scope(base_url, authorized_scope):
                continue
                
            # Higher confidence for form-urlencoded since it's explicit parameter data
            param = ExtractedParameter(
                name=param_name,
                location=ParameterLocation.FORM,
                source_url=base_url,
                discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                source_evidence_id=evidence_id,
                raw_context=f"form-urlencoded: {param_name}={param_value[:50]}",
                confidence_hint=0.75,
            )
            params.append(param)
        
        return params

    def _extract_from_json_object(self, obj: Any, base_url: str, evidence_id: str, path: str) -> List[ExtractedParameter]:
        """Recursively extract parameter names from JSON object."""
        params = []

        if isinstance(obj, dict):
            for key, value in obj.items():
                if key.lower() in NON_PARAMETER_JSON_KEYS:
                    continue
                new_path = f"{path}.{key}" if path else key
                param = ExtractedParameter(
                    name=key,
                    location=ParameterLocation.JSON_BODY_REFERENCE,
                    source_url=base_url,
                    discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                    source_evidence_id=evidence_id,
                    raw_context=f"JSON path: {new_path}",
                    confidence_hint=0.55,
                )
                params.append(param)
                # Recurse into nested objects
                if isinstance(value, (dict, list)):
                    params.extend(self._extract_from_json_object(value, base_url, evidence_id, new_path))

        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                new_path = f"{path}[{i}]"
                params.extend(self._extract_from_json_object(item, base_url, evidence_id, new_path))

        return params

    def _extract_xml_parameters(self, body: str, evidence_id: str, base_url: str, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        # Simple XML attribute extraction
        xml_attr_pattern = re.compile(r'<(\w+)[^>]*\s+(\w+)=["\']([^"\']*)["\']')
        for match in xml_attr_pattern.finditer(body):
            tag, attr_name, attr_value = match.groups()
            if attr_name.lower() in NON_PARAMETER_JSON_KEYS:
                continue
            if not base_url or not self._is_in_scope(base_url, authorized_scope):
                continue
            param = ExtractedParameter(
                name=attr_name,
                location=ParameterLocation.JSON_BODY_REFERENCE,  # Treat as body reference
                source_url=base_url,
                discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                source_evidence_id=evidence_id,
                raw_context=f"XML {tag}@{attr_name}",
                confidence_hint=0.45,
            )
            params.append(param)
        return params

    def _extract_formdata_parameters(self, body: str, evidence_id: str, base_url: str, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        # Look for multipart form-data boundaries
        boundary_pattern = re.compile(r'--([^\r\n]+)')
        for match in boundary_pattern.finditer(body):
            boundary = match.group(1)
            # Look for Content-Disposition with name
            disp_pattern = re.compile(
                rf'Content-Disposition:[^\r\n]*name=["\']([^"\']+)["\']',
                re.IGNORECASE
            )
            # Search in region after boundary
            region = body[match.end():match.end()+2000]
            for disp_match in disp_pattern.finditer(region):
                param_name = disp_match.group(1)
                if not base_url or not self._is_in_scope(base_url, authorized_scope):
                    continue
                param = ExtractedParameter(
                    name=param_name,
                    location=ParameterLocation.FORM,
                    source_url=base_url,
                    discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                    source_evidence_id=evidence_id,
                    raw_context=f"multipart boundary={boundary[:20]} name={param_name}",
                    confidence_hint=0.6,
                )
                params.append(param)
        return params

    def _extract_graphql_parameters(self, body: str, evidence_id: str, base_url: str, authorized_scope: str) -> List[ExtractedParameter]:
        params = []
        # Look for GraphQL variables in request/response
        graphql_vars_pattern = re.compile(r'"variables"\s*:\s*({[^}]+})')
        for match in graphql_vars_pattern.finditer(body):
            try:
                vars_obj = json.loads(match.group(1))
                # Extract nested variables recursively
                params.extend(self._extract_graphql_variables(vars_obj, base_url, evidence_id, ""))
            except json.JSONDecodeError:
                pass
        
        # Also look for GraphQL query to extract arguments
        graphql_query_pattern = re.compile(r'"query"\s*:\s*"([^"]+)"')
        for match in graphql_query_pattern.finditer(body):
            query = match.group(1)
            # Extract variable definitions from query: $varName: Type
            var_defs = re.findall(r'\$(\w+)\s*:', query)
            for var_name in var_defs:
                if not base_url or not self._is_in_scope(base_url, authorized_scope):
                    continue
                param = ExtractedParameter(
                    name=var_name,
                    location=ParameterLocation.JSON_BODY_REFERENCE,
                    source_url=base_url,
                    discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                    source_evidence_id=evidence_id,
                    raw_context=f"GraphQL query variable: ${var_name}",
                    confidence_hint=0.8,
                )
                params.append(param)
        
        return params

    def _extract_graphql_variables(self, vars_obj: Dict, base_url: str, evidence_id: str, prefix: str) -> List[ExtractedParameter]:
        """Recursively extract GraphQL variables including nested objects."""
        params = []
        for var_name, var_value in vars_obj.items():
            full_name = f"{prefix}.{var_name}" if prefix else var_name
            
            if not base_url:
                continue
            
            param = ExtractedParameter(
                name=full_name,
                location=ParameterLocation.JSON_BODY_REFERENCE,
                source_url=base_url,
                discovery_source=ParameterDiscoverySource.HTTP_EVIDENCE_BODY,
                source_evidence_id=evidence_id,
                raw_context=f"GraphQL variable: {full_name}",
                confidence_hint=0.75,
            )
            params.append(param)
            
            # Recurse into nested objects
            if isinstance(var_value, dict):
                params.extend(self._extract_graphql_variables(var_value, base_url, evidence_id, full_name))
        
        return params


# ============================================================================
# Extractor Factory
# ============================================================================



# ============================================================================
# Dynamic Session Extractor (Phase 22 Source 6 — ZERO network, ZERO AI)
# ============================================================================

class DynamicSessionExtractor(SourceExtractor):
    """Extract parameters from SAFE dynamic-discovery observation metadata.

    Input evidence: content = JSON array of DiscoveryObservation.to_safe_dict()
    entries produced by agent/dynamic_discovery.py (bounded session-aware
    dynamic discovery). Those artifacts are SAFE BY CONSTRUCTION: URLs are
    sanitized (query values stripped, fragments/userinfo dropped), forms
    carry field NAMES only (secret-shaped names pre-redacted), and no raw
    response/request material exists anywhere in the structure.

    This extractor therefore performs pure offline structure parsing —
    exactly like the HTML/OpenAPI/JavaScript extractors — and adds NO
    network, NO AI, NO authentication responsibility to Discovery
    Intelligence (Phase 22 mission invariant preserved).
    """

    _SECRETISH = re.compile(
        r"(?i)^(?:token|api[_-]?key|apikey|secret|password|passwd|session|"
        r"sessionid|session_id|auth|authorization|csrf[_-]?\w*|xsrf[_-]?\w*|"
        r"credential|sig|signature|nonce|code|access[_-]?token|"
        r"refresh[_-]?token)$")

    def extract(self, evidence: SourceEvidence, authorized_scope: str) -> List[ExtractedParameter]:
        import json as _json
        params: List[ExtractedParameter] = []
        try:
            entries = _json.loads(evidence.content)
        except (ValueError, TypeError):
            return []  # fail-closed: malformed metadata contributes nothing
        if not isinstance(entries, list):
            return []
        for entry in entries[:50]:  # bounded per-evidence
            if not isinstance(entry, dict):
                continue
            url = str(entry.get("normalized_url", ""))[:2000]
            if not url or not self._is_in_scope(url, authorized_scope):
                continue
            obs_id = str(entry.get("observation_id", ""))[:200]
            confidence = 0.9 if entry.get("response_class") == "success" else 0.5
            # query parameter NAMES from the sanitized URL (values were
            # already stripped at observation construction)
            parsed = _parse_url_for_scope(url)
            for name in (parsed.query or "").split("&"):
                name = name.split("=", 1)[0]
                if not name or self._SECRETISH.match(name):
                    continue
                params.append(ExtractedParameter(
                    name=name[:120], location=ParameterLocation.QUERY,
                    source_url=url,
                    discovery_source=ParameterDiscoverySource.DYNAMIC_SESSION,
                    source_evidence_id=obs_id,
                    raw_context="",
                    confidence_hint=confidence))
            # form field NAMES from safe metadata
            for form in entry.get("form_metadata", [])[:10]:
                if not isinstance(form, dict):
                    continue
                for fname in (form.get("field_names") or [])[:30]:
                    fname = str(fname)
                    if not fname or fname.startswith("<redacted-secret-field>"):
                        continue
                    if self._SECRETISH.match(fname):
                        continue
                    params.append(ExtractedParameter(
                        name=fname[:120], location=ParameterLocation.FORM,
                        source_url=url,
                        discovery_source=ParameterDiscoverySource.DYNAMIC_SESSION,
                        source_evidence_id=obs_id,
                        raw_context="",
                        confidence_hint=confidence * 0.9))
        return self._apply_limit(params)



# ============================================================================
# GraphQL Schema Extractor (Phase 23 Source 7 — ZERO network, ZERO AI)
# ============================================================================

class GraphQLSchemaExtractor(SourceExtractor):
    """Extract parameters from an already-collected GraphQL introspection
    artifact (standard shape: {"data": {"__schema": {...}}}, optionally the
    bare __schema dict).

    PURE OFFLINE PARSER: deterministic, bounded (visited-set type traversal,
    max type/field/arg caps), zero network, zero AI, zero execution. Follows
    the OpenAPIExtractor pattern: fail-closed per-node type checks; malformed
    or hostile shapes contribute NOTHING rather than raising.

    Discovery semantics: query/mutation/subscription root fields and their
    arguments are recorded as named parameters on the endpoint URL.
    raw_context preserves the GraphQL structural role:
      "query_field:<Type>", "mutation_field:<Type>",
      "subscription_field:<Type>", "arg:<field>:<Type>"
    MUTATION DISCOVERY != MUTATION EXECUTION (Phase 23 §7): a discovered
    mutation is schema knowledge only — this extractor has no capability to
    execute anything, and the live introspection transport accepts only its
    fixed introspection operation.
    """

    MAX_TYPES = 200
    MAX_FIELDS_PER_TYPE = 100
    MAX_ARGS_PER_FIELD = 25
    MAX_NAME_LEN = 120

    def extract(self, evidence: SourceEvidence, authorized_scope: str) -> List[ExtractedParameter]:
        import json as _json
        try:
            payload = _json.loads(evidence.content)
        except (ValueError, TypeError):
            return []  # fail-closed: malformed JSON contributes nothing
        if not isinstance(payload, dict):
            return []
        data = payload.get("data")
        schema = data.get("__schema") if isinstance(data, dict) else None
        if not isinstance(schema, dict):
            schema = payload.get("__schema") if isinstance(
                payload.get("__schema"), dict) else None
        if not isinstance(schema, dict):
            return []  # no usable schema structure
        endpoint = evidence.source_url or authorized_scope
        if not endpoint or not self._is_in_scope(endpoint, authorized_scope):
            return []

        params: List[ExtractedParameter] = []
        seen: set = set()
        type_count = 0
        types = schema.get("types")
        if not isinstance(types, list):
            return []
        for t in types:
            if type_count >= self.MAX_TYPES:
                break
            if not isinstance(t, dict):
                continue
            t_name = t.get("name")
            if not isinstance(t_name, str) or not t_name:
                continue
            t_kind = t.get("kind")
            if t_kind not in ("OBJECT", "INPUT_OBJECT", "INTERFACE", "UNION",
                              "ENUM", "SCALAR"):
                continue
            # skip built-in introspection meta types (deterministic rule)
            if t_name.startswith("__"):
                continue
            type_count += 1
            role_by_kind = {
                "OBJECT": "type_field", "INPUT_OBJECT": "input_field",
                "INTERFACE": "interface_field", "UNION": "union_member",
                "ENUM": "enum_value", "SCALAR": "scalar",
            }
            role = role_by_kind[t_kind]
            if t_kind == "ENUM":
                values = t.get("enumValues")
                if isinstance(values, list):
                    for v in values[:100]:
                        if isinstance(v, dict) and isinstance(v.get("name"), str):
                            self._add(params, seen, v["name"], "enum_value",
                                      t_name, endpoint, evidence.evidence_id,
                                      0.7)
                continue
            fields = t.get("fields") or t.get("inputFields")
            if not isinstance(fields, list):
                continue
            for f in fields[:self.MAX_FIELDS_PER_TYPE]:
                if not isinstance(f, dict):
                    continue
                f_name = f.get("name")
                if not isinstance(f_name, str) or not f_name or                         f_name.startswith("__"):
                    continue
                # structural type reference (bounded repr, no traversal)
                f_type = self._type_repr(f.get("type"), depth=0)
                self._add(params, seen, f_name, role, f"{t_name}.{f_type}",
                          endpoint, evidence.evidence_id, 0.9)
                args = f.get("args")
                if isinstance(args, list):
                    for a in args[:self.MAX_ARGS_PER_FIELD]:
                        if not isinstance(a, dict):
                            continue
                        a_name = a.get("name")
                        if not isinstance(a_name, str) or not a_name:
                            continue
                        a_type = self._type_repr(a.get("type"), depth=0)
                        self._add(params, seen, a_name, "arg",
                                  f"{f_name}:{a_type}", endpoint,
                                  evidence.evidence_id, 0.8)
        return self._apply_limit(params)

    def _add(self, params, seen, name, role, context, endpoint,
             evidence_id, confidence):
        key = (name, role, context)
        if key in seen:
            return
        seen.add(key)
        params.append(ExtractedParameter(
            name=name[:self.MAX_NAME_LEN],
            location=ParameterLocation.QUERY,
            source_url=endpoint,
            discovery_source=ParameterDiscoverySource.GRAPHQL_INTROSPECTION,
            source_evidence_id=evidence_id,
            raw_context=f"{role}:{context}"[:200],
            confidence_hint=confidence))

    def _type_repr(self, type_ref, depth: int) -> str:
        """Bounded structural repr of a GraphQL type reference; cyclic
        references terminate by depth cap (deterministic)."""
        if depth > 8 or not isinstance(type_ref, dict):
            return "?"
        kind = type_ref.get("kind")
        name = type_ref.get("name")
        of_type = type_ref.get("of_type")
        if kind == "NON_NULL":
            return self._type_repr(of_type, depth + 1) + "!"
        if kind == "LIST":
            return "[" + self._type_repr(of_type, depth + 1) + "]"
        return name if isinstance(name, str) else "?"

class SourceExtractorFactory:
    """Factory for creating source extractors."""

    _extractors: Dict[str, SourceExtractor] = {}

    @classmethod
    def get_extractor(cls, source_type: str, config: Optional[SourceExtractorConfig] = None) -> Optional[SourceExtractor]:
        """Get or create an extractor for the given source type."""
        if source_type in cls._extractors:
            return cls._extractors[source_type]

        if config is None:
            config = DEFAULT_DISCOVERY_CONFIG.source_extractors.get(source_type, SourceExtractorConfig())

        if not config.enabled:
            return None

        if source_type == "html":
            extractor = HTMLExtractor(config)
        elif source_type == "openapi":
            extractor = OpenAPIExtractor(config)
        elif source_type == "javascript":
            extractor = JavaScriptExtractor(config)
        elif source_type in ("http_body", "evidence_body"):
            extractor = HTTPBodyExtractor(config)
        elif source_type == "dynamic_session":
            # Phase 22 Source 6: safe DiscoveryObservation metadata
            # (already-sanitized structure; ZERO network, ZERO AI)
            extractor = DynamicSessionExtractor(config)
        elif source_type == "graphql_introspection":
            # Phase 23 Source 7: already-collected GraphQL introspection
            # artifact (offline parsing ONLY; ZERO network, ZERO AI, zero
            # execution — mutation discovery != mutation execution)
            extractor = GraphQLSchemaExtractor(config)
        else:
            return None

        cls._extractors[source_type] = extractor
        return extractor

    @classmethod
    def clear_cache(cls) -> None:
        """Clear extractor cache (for testing)."""
        cls._extractors.clear()

    @classmethod
    def extract_all(cls, evidence_list: List[SourceEvidence], authorized_scope: str, config: Optional[Any] = None) -> List[ExtractedParameter]:
        """Extract parameters from all evidence sources."""
        all_params = []

        for evidence in evidence_list:
            extractor = cls.get_extractor(evidence.source_type)
            if extractor:
                try:
                    params = extractor.extract(evidence, authorized_scope)
                    all_params.extend(params)
                except Exception:
                    # Fail-closed: skip this source on error
                    pass

        return all_params