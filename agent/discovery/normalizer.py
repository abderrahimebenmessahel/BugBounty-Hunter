"""Parameter Normalizer for BugBounty-Hunter Discovery Intelligence Layer.

High-quality normalization of discovered parameters for consistency and deduplication.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, Optional, Tuple
from urllib.parse import urlparse

from agent.discovery.config import NormalizationConfig, DEFAULT_DISCOVERY_CONFIG
from agent.parameter_artifact import (
    ParameterLocation,
    generate_parameter_id,
)
from agent.discovery.source_extractors import ExtractedParameter


# ============================================================================
# Pre-compiled Patterns
# ============================================================================

# Common parameter name prefixes to strip
PREFIX_PATTERN = re.compile(r'^(?:data-|aria-|ng-|v-|x-|on|bind-|model-|ref-)')

# Case conversion patterns
CAMEL_TO_SNAKE = re.compile(r'([a-z0-9])([A-Z])')
SNAKE_TO_CAMEL = re.compile(r'_([a-z])')
KEBAB_TO_SNAKE = re.compile(r'-([a-z])')

# Parameter name validation
VALID_PARAM_PATTERN = re.compile(r'^[a-zA-Z_][a-zA-Z0-9_]*$')

# Common parameter name patterns for type inference
ARRAY_SUFFIX_PATTERN = re.compile(r'(\w+)\[\]$')
INDEXED_PATTERN = re.compile(r'(\w+)\[(\d+)\]$')
NESTED_PATTERN = re.compile(r'(\w+)\.(\w+)$')


# ============================================================================
# Data Classes
# ============================================================================

@dataclass(frozen=True)
class NormalizedParameter:
    """Normalized parameter with enriched metadata."""
    # Core fields (match ExtractedParameter)
    name: str
    original_name: str
    location: ParameterLocation
    source_url: str
    discovery_source: str  # Keep as string for flexibility
    source_evidence_id: str
    raw_context: str
    confidence_hint: float

    # Normalized fields
    normalized_name: str
    canonical_location: ParameterLocation
    value_pattern: str = ""  # Inferred value pattern (e.g., "email", "id", "search")
    inferred_type: str = ""  # Inferred type (e.g., "string", "integer", "email", "url")
    is_array: bool = False
    is_nested: bool = False
    parent_param: str = ""  # For nested parameters

    # Deterministic ID for tracking through pipeline
    parameter_id: str = ""


# ============================================================================
# Normalizer
# ============================================================================

class ParameterNormalizer:
    """Normalize extracted parameters for consistency and deduplication."""

    def __init__(self, config: Optional[NormalizationConfig] = None):
        self.config = config or DEFAULT_DISCOVERY_CONFIG.normalization
        self._cache: Dict[str, NormalizedParameter] = {}
        self._cache_order: List[str] = []

    def normalize(self, param: ExtractedParameter) -> NormalizedParameter:
        """Normalize a single parameter."""
        # Check cache
        cache_key = self._make_cache_key(param)
        if cache_key in self._cache:
            return self._cache[cache_key]

        # 1. Normalize name
        normalized_name = self._normalize_name(param.name)

        # 2. Canonicalize location
        canonical_location = self._canonicalize_location(param.location, param.source_url)

        # 3. Infer value pattern and type
        value_pattern, inferred_type = self._infer_value_pattern(param.name, param.raw_context)

        # 4. Check for array/nested patterns
        is_array, is_nested, parent_param = self._analyze_structure(param.name)

        # 5. Validate normalized name
        if not self._is_valid_name(normalized_name):
            normalized_name = self._sanitize_name(normalized_name)

        normalized = NormalizedParameter(
            name=param.name,
            original_name=param.name,
            location=param.location,
            source_url=param.source_url,
            discovery_source=param.discovery_source.value if hasattr(param.discovery_source, 'value') else str(param.discovery_source),
            source_evidence_id=param.source_evidence_id,
            raw_context=param.raw_context,
            confidence_hint=param.confidence_hint,
            normalized_name=normalized_name,
            canonical_location=canonical_location,
            value_pattern=value_pattern,
            inferred_type=inferred_type,
            is_array=is_array,
            is_nested=is_nested,
            parent_param=parent_param,
            parameter_id=generate_parameter_id(
                program_id="",  # Will be set later if needed
                source_url=param.source_url,
                parameter_name=normalized_name,
                location=canonical_location,
                source_evidence_id=param.source_evidence_id,
            ),
        )

        # Update cache (LRU)
        self._update_cache(cache_key, normalized)

        return normalized

    def normalize_batch(self, params: list) -> list:
        """Normalize a batch of parameters."""
        return [self.normalize(p) for p in params]

    def _make_cache_key(self, param: ExtractedParameter) -> str:
        """Generate cache key for parameter."""
        return f"{param.source_evidence_id}:{param.name}:{param.location.value}:{param.source_url}"

    def _update_cache(self, key: str, value: NormalizedParameter) -> None:
        """Update LRU cache."""
        if key in self._cache:
            self._cache_order.remove(key)
        elif len(self._cache) >= DEFAULT_DISCOVERY_CONFIG.performance.normalization_cache_size:
            # Evict oldest
            oldest = self._cache_order.pop(0)
            self._cache.pop(oldest, None)

        self._cache[key] = value
        self._cache_order.append(key)

    def _normalize_name(self, name: str) -> str:
        """Normalize parameter name according to config."""
        normalized = name

        # Strip common prefixes
        if self.config.strip_prefixes:
            normalized = PREFIX_PATTERN.sub('', normalized)

        # Convert case
        if self.config.convert_case == "snake_case":
            normalized = self._to_snake_case(normalized)
        elif self.config.convert_case == "camelCase":
            normalized = self._to_camel_case(normalized)
        # "preserve" keeps original (after prefix stripping)

        # Truncate if too long
        if len(normalized) > self.config.max_name_length:
            normalized = normalized[:self.config.max_name_length]

        return normalized

    def _to_snake_case(self, name: str) -> str:
        """Convert to snake_case."""
        # Handle kebab-case
        name = KEBAB_TO_SNAKE.sub(r'_\1', name)
        # Handle camelCase
        name = CAMEL_TO_SNAKE.sub(r'\1_\2', name)
        return name.lower()

    def _to_camel_case(self, name: str) -> str:
        """Convert to camelCase."""
        # Handle snake_case
        name = SNAKE_TO_CAMEL.sub(lambda m: m.group(1).upper(), name)
        # Handle kebab-case
        name = KEBAB_TO_SNAKE.sub(lambda m: m.group(1).upper(), name)
        # Ensure first char is lowercase
        if name:
            name = name[0].lower() + name[1:]
        return name

    def _canonicalize_location(self, location: ParameterLocation, source_url: str) -> ParameterLocation:
        """Canonicalize parameter location."""
        # For now, keep location as-is but ensure consistency
        # Future: could infer from URL structure
        return location

    def _infer_value_pattern(self, name: str, context: str) -> Tuple[str, str]:
        """Infer value pattern and type from parameter name and context."""
        name_lower = name.lower()
        context_lower = context.lower()

        # Common patterns
        patterns = {
            "id": ("identifier", "integer"),
            "uuid": ("uuid", "string"),
            "email": ("email", "string"),
            "phone": ("phone", "string"),
            "url": ("url", "string"),
            "uri": ("url", "string"),
            "link": ("url", "string"),
            "href": ("url", "string"),
            "search": ("search_query", "string"),
            "query": ("search_query", "string"),
            "q": ("search_query", "string"),
            "term": ("search_query", "string"),
            "keyword": ("search_query", "string"),
            "filter": ("filter", "string"),
            "sort": ("sort_field", "string"),
            "order": ("sort_order", "string"),
            "page": ("pagination", "integer"),
            "limit": ("pagination", "integer"),
            "offset": ("pagination", "integer"),
            "start": ("pagination", "integer"),
            "end": ("pagination", "integer"),
            "count": ("count", "integer"),
            "size": ("size", "integer"),
            "max": ("limit", "integer"),
            "min": ("limit", "integer"),
            "date": ("date", "string"),
            "time": ("timestamp", "string"),
            "timestamp": ("timestamp", "string"),
            "created": ("timestamp", "string"),
            "updated": ("timestamp", "string"),
            "name": ("name", "string"),
            "title": ("title", "string"),
            "description": ("description", "string"),
            "content": ("content", "string"),
            "body": ("content", "string"),
            "message": ("content", "string"),
            "comment": ("content", "string"),
            "text": ("content", "string"),
            "input": ("input", "string"),
            "value": ("value", "string"),
            "data": ("data", "string"),
            "payload": ("payload", "string"),
            "json": ("json", "string"),
            "xml": ("xml", "string"),
            "file": ("file", "string"),
            "image": ("file", "string"),
            "avatar": ("file", "string"),
            "photo": ("file", "string"),
            "password": ("password", "string"),
            "passwd": ("password", "string"),
            "secret": ("secret", "string"),
            "token": ("token", "string"),
            "api_key": ("api_key", "string"),
            "apikey": ("api_key", "string"),
            "key": ("key", "string"),
            "signature": ("signature", "string"),
            "hash": ("hash", "string"),
            "csrf": ("csrf_token", "string"),
            "xsrf": ("xsrf_token", "string"),
            "nonce": ("nonce", "string"),
            "state": ("state", "string"),
            "redirect": ("redirect_url", "string"),
            "return": ("redirect_url", "string"),
            "next": ("redirect_url", "string"),
            "callback": ("callback_url", "string"),
            "continue": ("redirect_url", "string"),
            "goto": ("redirect_url", "string"),
            "target": ("target", "string"),
            "dest": ("destination", "string"),
            "destination": ("destination", "string"),
            "source": ("source", "string"),
            "from": ("source", "string"),
            "to": ("destination", "string"),
            "action": ("action", "string"),
            "cmd": ("command", "string"),
            "command": ("command", "string"),
            "exec": ("command", "string"),
            "do": ("action", "string"),
            "method": ("method", "string"),
            "func": ("function", "string"),
            "function": ("function", "string"),
            "api": ("api_endpoint", "string"),
            "endpoint": ("api_endpoint", "string"),
            "path": ("path", "string"),
            "route": ("route", "string"),
            "controller": ("controller", "string"),
            "action": ("action", "string"),
            "view": ("view", "string"),
            "template": ("template", "string"),
            "layout": ("layout", "string"),
            "theme": ("theme", "string"),
            "locale": ("locale", "string"),
            "lang": ("language", "string"),
            "language": ("language", "string"),
            "timezone": ("timezone", "string"),
            "tz": ("timezone", "string"),
            "currency": ("currency", "string"),
            "amount": ("amount", "number"),
            "price": ("price", "number"),
            "cost": ("cost", "number"),
            "quantity": ("quantity", "integer"),
            "qty": ("quantity", "integer"),
            "sku": ("sku", "string"),
            "product": ("product_id", "string"),
            "item": ("item_id", "string"),
            "cart": ("cart_id", "string"),
            "order": ("order_id", "string"),
            "invoice": ("invoice_id", "string"),
            "transaction": ("transaction_id", "string"),
            "payment": ("payment_id", "string"),
            "card": ("card", "string"),
            "cc": ("credit_card", "string"),
            "cvv": ("cvv", "string"),
            "expiry": ("expiry_date", "string"),
            "exp": ("expiry_date", "string"),
        }

        # Check for exact match first
        if name_lower in patterns:
            return patterns[name_lower]

        # Check for suffix match (e.g., user_id, product_id)
        for key, (pattern, ptype) in patterns.items():
            if name_lower.endswith(f"_{key}") or name_lower.endswith(key):
                return (pattern, ptype)

        # Check context for hints
        if "email" in context_lower or "mail" in context_lower:
            return ("email", "string")
        if "search" in context_lower or "query" in context_lower:
            return ("search_query", "string")
        if "id" in context_lower or "identifier" in context_lower:
            return ("identifier", "integer")

        return ("unknown", "string")

    def _analyze_structure(self, name: str) -> Tuple[bool, bool, str]:
        """Analyze parameter name for array/nested patterns."""
        # Check for array syntax: param[]
        array_match = ARRAY_SUFFIX_PATTERN.match(name)
        if array_match:
            return True, False, ""

        # Check for indexed syntax: param[0]
        indexed_match = INDEXED_PATTERN.match(name)
        if indexed_match:
            return True, False, ""

        # Check for nested syntax: parent.child
        nested_match = NESTED_PATTERN.match(name)
        if nested_match:
            return False, True, nested_match.group(1)

        return False, False, ""

    def _is_valid_name(self, name: str) -> bool:
        """Check if normalized name is valid."""
        return bool(VALID_PARAM_PATTERN.match(name))

    def _sanitize_name(self, name: str) -> str:
        """Sanitize invalid name to make it valid."""
        # Replace invalid chars with underscore
        sanitized = re.sub(r'[^a-zA-Z0-9_]', '_', name)
        # Ensure starts with letter or underscore
        if sanitized and not sanitized[0].isalpha() and sanitized[0] != '_':
            sanitized = '_' + sanitized
        # Remove consecutive underscores
        sanitized = re.sub(r'_+', '_', sanitized)
        return sanitized

    def clear_cache(self) -> None:
        """Clear the normalization cache."""
        self._cache.clear()
        self._cache_order.clear()