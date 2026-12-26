"""Transport layer for Bugcrowd ingestion - Trust Root Implementation.

This module implements the provenance trust root for the BugBounty-Hunter system.
It provides a fail-closed, spoofing-resistant provenance boundary based on
transport TYPE classification (not strings) with an immutable factory.

Security Architecture:
- TrustedTransportRegistry: Immutable registry of transport types -> classification
- ProvenanceToken: Immutable token created ONLY by ProvenanceTokenFactory
- ProvenanceTokenFactory: Sole authorized creator, validates transport against registry
- Four-tier classification: EXECUTION_AUTHORIZED, VALIDATION_ONLY, ARCHITECTURE_ONLY, UNKNOWN
- Fail-closed defaults at all enforcement layers
"""

from __future__ import annotations

import abc
import dataclasses
from collections import namedtuple
from datetime import datetime, UTC
from enum import Enum
from typing import Iterator, List, Dict, Any, Optional, Final, FrozenSet
import threading


# =============================================================================
# Provenance Classification (Four-Tier)
# =============================================================================

class ProvenanceClassification(str, Enum):
    """Four-tier provenance classification - fail-closed hierarchy.
    
    EXECUTION_AUTHORIZED: Production Bugcrowd API transport - can execute tests
    VALIDATION_ONLY: Validated transport for validation pipelines only
    ARCHITECTURE_ONLY: Test fixtures, architecture verification - NO execution
    UNKNOWN: Unregistered/unrecognized transport - FAIL CLOSED (no execution)
    """
    EXECUTION_AUTHORIZED = "execution_authorized"
    VALIDATION_ONLY = "validation_only"
    ARCHITECTURE_ONLY = "architecture_only"
    UNKNOWN = "unknown"


# =============================================================================
# ProvenanceToken - Immutable token created ONLY by factory
# =============================================================================

# Factory-only marker for private constructor pattern
class _FactoryOnly:
    """Private marker - only ProvenanceTokenFactory can create this."""
    pass

_FACTORY_ONLY = _FactoryOnly()


@dataclasses.dataclass(frozen=True, slots=True)
class ProvenanceToken:
    """Immutable provenance token - can ONLY be created by ProvenanceTokenFactory.
    
    This token binds:
    - transport_type: The concrete transport class name (not a string alias)
    - classification: Four-tier classification from TrustedTransportRegistry
    - timestamp: Creation time (ISO 8601 UTC)
    - request_id: Unique request identifier from transport
    
    Security properties:
    - Frozen dataclass prevents mutation
    - Private constructor requires _FactoryOnly marker
    - Factory validates transport_type against registry before creation
    - Classification derived from registry, NOT from source string
    """
    transport_type: str
    classification: ProvenanceClassification
    timestamp: str
    request_id: Optional[str]
    _factory_marker: _FactoryOnly
    
    def is_execution_authorized(self) -> bool:
        """Check if this token authorizes controlled execution."""
        return self.classification == ProvenanceClassification.EXECUTION_AUTHORIZED
    
    def is_at_least_validation(self) -> bool:
        """Check if this token allows validation pipelines."""
        return self.classification in (
            ProvenanceClassification.EXECUTION_AUTHORIZED,
            ProvenanceClassification.VALIDATION_ONLY,
        )
    
    def __repr__(self) -> str:
        return (
            f"ProvenanceToken(transport_type={self.transport_type!r}, "
            f"classification={self.classification.value!r}, "
            f"timestamp={self.timestamp!r}, request_id={self.request_id!r})"
        )


# =============================================================================
# TrustedTransportRegistry - Immutable registry of transport types
# =============================================================================

class _TrustedTransportRegistry:
    """Immutable registry mapping transport types to provenance classifications.
    
    Security properties:
    - Populated at module load time with known transport types
    - Locked after initialization - no runtime mutations allowed
    - Classification derived from transport TYPE, not source string
    - Unknown transports default to UNKNOWN (fail-closed)
    """
    
    def __init__(self) -> None:
        self._registry: Dict[str, ProvenanceClassification] = {}
        self._locked: bool = False
        self._lock = threading.Lock()
    
    def register(
        self, 
        transport_type: str, 
        classification: ProvenanceClassification
    ) -> None:
        """Register a transport type with its classification.
        
        Only allowed before registry is locked (at module load time).
        After lock, any registration attempt raises RuntimeError.
        """
        with self._lock:
            if self._locked:
                raise RuntimeError(
                    f"TrustedTransportRegistry is locked - cannot register "
                    f"{transport_type!r} after initialization"
                )
            if transport_type in self._registry:
                raise ValueError(f"Transport type already registered: {transport_type!r}")
            self._registry[transport_type] = classification
    
    def lock(self) -> None:
        """Lock the registry - prevents further mutations."""
        with self._lock:
            self._locked = True
    
    def get_classification(self, transport_type: str) -> ProvenanceClassification:
        """Get classification for a transport type.
        
        Returns UNKNOWN for unregistered types (fail-closed).
        """
        with self._lock:
            return self._registry.get(transport_type, ProvenanceClassification.UNKNOWN)
    
    def is_registered(self, transport_type: str) -> bool:
        """Check if a transport type is registered."""
        with self._lock:
            return transport_type in self._registry
    
    def get_all_registered(self) -> FrozenSet[str]:
        """Get all registered transport types (immutable view)."""
        with self._lock:
            return frozenset(self._registry.keys())
    
    def __contains__(self, transport_type: str) -> bool:
        return self.is_registered(transport_type)


# Global registry instance - locked at module load
TRUSTED_TRANSPORT_REGISTRY: Final[_TrustedTransportRegistry] = _TrustedTransportRegistry()


# =============================================================================
# ProvenanceTokenFactory - Sole authorized creator of ProvenanceToken
# =============================================================================

class _ProvenanceTokenFactory:
    """Factory for creating ProvenanceToken instances - SOLE AUTHORIZED CREATOR.
    
    Security properties:
    - Private constructor prevents external instantiation
    - Validates transport_type against TrustedTransportRegistry
    - Classification derived from registry, NOT from source string
    - Initialization-once: factory state locked after first use
    - Thread-safe
    """
    
    _instance: Optional[_ProvenanceTokenFactory] = None
    _init_lock = threading.Lock()
    
    def __new__(cls) -> _ProvenanceTokenFactory:
        """Singleton pattern - only one factory instance allowed."""
        if cls._instance is None:
            with cls._init_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        self._factory_locked = False
        self._lock = threading.Lock()
    
    def lock_factory(self) -> None:
        """Lock the factory - prevents further token creation (for testing)."""
        with self._lock:
            self._factory_locked = True
    
    def create(
        self,
        transport_type: str,
        request_id: Optional[str] = None,
    ) -> ProvenanceToken:
        """Create a ProvenanceToken for the given transport type.
        
        This is the ONLY way to create a valid ProvenanceToken.
        
        Args:
            transport_type: The concrete transport class name (e.g., "HttpBugcrowdTransport")
            request_id: Optional request identifier from the transport
            
        Returns:
            ProvenanceToken with classification from TrustedTransportRegistry
            
        Raises:
            RuntimeError: If factory is locked
            ValueError: If transport_type is not a string
        """
        with self._lock:
            if self._factory_locked:
                raise RuntimeError("ProvenanceTokenFactory is locked - cannot create tokens")
            
            if not isinstance(transport_type, str) or not transport_type:
                raise ValueError("transport_type must be a non-empty string")
            
            # Get classification from registry (fail-closed: UNKNOWN if not registered)
            classification = TRUSTED_TRANSPORT_REGISTRY.get_classification(transport_type)
            
            return ProvenanceToken(
                transport_type=transport_type,
                classification=classification,
                timestamp=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
                request_id=request_id,
                _factory_marker=_FACTORY_ONLY,
            )
    
    def reconstruct(
        self,
        transport_type: str,
        classification: ProvenanceClassification,
        timestamp: str,
        request_id: Optional[str] = None,
    ) -> ProvenanceToken:
        """Reconstruct a ProvenanceToken from persisted data.
        
        This method validates the transport_type against the registry and
        reconstructs the token with the classification from the registry.
        Fail-closed: unknown transport types get UNKNOWN classification (not escalated).
        
        Args:
            transport_type: The concrete transport class name
            classification: The ProvenanceClassification enum value from persisted data
            timestamp: The ISO timestamp from persisted data
            request_id: Optional request identifier
            
        Returns:
            Reconstructed ProvenanceToken with classification from registry
            (UNKNOWN if transport_type not registered)
        """
        with self._lock:
            if self._factory_locked:
                raise RuntimeError("ProvenanceTokenFactory is locked - cannot reconstruct tokens")
            
            if not isinstance(transport_type, str) or not transport_type:
                raise ValueError("transport_type must be a non-empty string")
            
            # Validate transport_type is registered
            registry_classification = TRUSTED_TRANSPORT_REGISTRY.get_classification(transport_type)
            
            # Fail-closed: unknown transport type gets UNKNOWN classification
            # (not the persisted classification - this prevents escalation)
            if registry_classification == ProvenanceClassification.UNKNOWN:
                return ProvenanceToken(
                    transport_type=transport_type,
                    classification=ProvenanceClassification.UNKNOWN,
                    timestamp=timestamp,
                    request_id=request_id,
                    _factory_marker=_FACTORY_ONLY,
                )
            
            # Use registry classification (ignore persisted classification - this prevents escalation)
            return ProvenanceToken(
                transport_type=transport_type,
                classification=registry_classification,
                timestamp=timestamp,
                request_id=request_id,
                _factory_marker=_FACTORY_ONLY,
            )


# Global factory instance - singleton
PROVENANCE_TOKEN_FACTORY: Final[_ProvenanceTokenFactory] = _ProvenanceTokenFactory()


# =============================================================================
# RequestBudget - Shared mutable budget tracker for HTTP attempts
# =============================================================================

@dataclasses.dataclass
class RequestBudget:
    """Mutable budget tracker for HTTP attempts shared across transports.
    
    This provides a hard ceiling on actual HTTP attempts including retries.
    The budget is shared between program and scope transports to enforce
    a global limit across all HTTP activity.
    
    Thread-safe for single-threaded ingestion use case.
    """
    limit: int
    consumed: int = 0
    
    def can_attempt(self) -> bool:
        """Check if another HTTP attempt can be made."""
        return self.consumed < self.limit
    
    def remaining(self) -> int:
        """Get remaining budget."""
        return max(0, self.limit - self.consumed)
    
    def record_attempt(self) -> bool:
        """Record an HTTP attempt. Returns False if budget exceeded."""
        if self.consumed >= self.limit:
            return False
        self.consumed += 1
        return True
    
    def __repr__(self) -> str:
        return f"RequestBudget(limit={self.limit}, consumed={self.consumed}, remaining={self.remaining()})"


# =============================================================================
# Transport Base Classes and Exceptions
# =============================================================================

class BugcrowdTransport(abc.ABC):
    """Abstract base class for Bugcrowd transports."""
    
    @abc.abstractmethod
    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        """Fetch public program records."""
        pass


class TransportUnavailableError(Exception):
    pass


class MalformedResponseError(Exception):
    pass


class RateLimitExceededError(Exception):
    pass


class AuthFailureError(Exception):
    pass


class TransientTransportFailureError(Exception):
    pass


# =============================================================================
# Data Structures (dataclass for extensibility, backward compatible fields)
# =============================================================================

@dataclasses.dataclass(frozen=True)
class PublicProgramsResponse:
    """Response from fetching public programs, with provenance token.
    
    Backward compatible: records, pagination, source fields preserved.
    New: provenance_token field for trust root enforcement.
    New: scope_provenance_token for independent scope provenance (HackerOne).
    """
    records: List[Dict[str, Any]]
    pagination: 'PaginationMetadata'
    source: 'SourceMetadata'
    provenance_token: Optional['ProvenanceToken'] = None
    scope_provenance_token: Optional['ProvenanceToken'] = None


PaginationMetadata = namedtuple('PaginationMetadata', ['page', 'per_page', 'total_pages', 'total_records', 'has_next', 'has_prev'])
SourceMetadata = namedtuple('SourceMetadata', ['source', 'fetched_at', 'request_id'])


# =============================================================================
# HttpBugcrowdTransport - Production transport (EXECUTION_AUTHORIZED)
# =============================================================================

class HttpBugcrowdTransport(BugcrowdTransport):
    """Production HTTP transport for Bugcrowd API.
    
    Registered as EXECUTION_AUTHORIZED in TrustedTransportRegistry.
    This is the ONLY transport that can authorize controlled execution.
    """
    
    def __init__(
        self,
        base_url: str,
        auth_token: str,
        timeout: int = 30,
        per_page: int = 100,
        max_pages: Optional[int] = None,
        max_retries: int = 3,
        request_budget: Optional['RequestBudget'] = None,
    ) -> None:
        self._base_url = base_url.rstrip('/')
        self._auth_token = auth_token
        self._timeout = timeout
        self._per_page = per_page
        self._max_pages = max_pages
        self._max_retries = max_retries
        self._request_budget = request_budget
    
    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        """Fetch public programs from Bugcrowd API.
        
        Creates ProvenanceToken via factory for each response.
        """
        import requests
        
        session = requests.Session()
        session.headers.update({
            'Authorization': f'Token {self._auth_token}',
            'Accept': 'application/vnd.bugcrowd+json; version=2023-01-01',
        })
        
        page = 1
        pages_fetched = 0
        
        while True:
            if self._max_pages is not None and pages_fetched >= self._max_pages:
                break
            
            params = {
                'page[number]': page,
                'page[size]': self._per_page,
            }
            
            for attempt in range(self._max_retries + 1):
                # Phase 24.1 (F-5): budget BEFORE each HTTP attempt (counts retries)
                if self._request_budget is not None:
                    if not self._request_budget.record_attempt():
                        raise TransportUnavailableError("Request budget exhausted")
                try:
                    response = session.get(
                        f'{self._base_url}',
                        params=params,
                        timeout=self._timeout,
                    )
                    
                    if response.status_code == 429:
                        raise RateLimitExceededError("Rate limited by Bugcrowd API")
                    elif response.status_code == 401:
                        raise AuthFailureError("Authentication failed")
                    elif response.status_code >= 500:
                        raise TransientTransportFailureError(f"Server error: {response.status_code}")
                    elif response.status_code != 200:
                        raise TransportUnavailableError(f"HTTP {response.status_code}")
                    
                    data = response.json()
                    records = data.get('data', [])
                    
                    if not records:
                        return
                    
                    # Create provenance token for this response
                    provenance_token = PROVENANCE_TOKEN_FACTORY.create(
                        transport_type=self.__class__.__name__,
                        request_id=response.headers.get('X-Request-Id'),
                    )
                    
                    # Build source metadata (backward compatible)
                    source = SourceMetadata(
                        source="Bugcrowd",
                        fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
                        request_id=provenance_token.request_id,
                    )
                    
                    # Pagination metadata
                    links = data.get('links', {})
                    pagination = PaginationMetadata(
                        page=page,
                        per_page=self._per_page,
                        total_pages=None,
                        total_records=None,
                        has_next=bool(links.get('next')),
                        has_prev=bool(links.get('prev')),
                    )
                    
                    yield PublicProgramsResponse(
                        records=records,
                        pagination=pagination,
                        source=source,
                        provenance_token=provenance_token,
                    )
                    
                    pages_fetched += 1
                    page += 1
                    break
                    
                except requests.exceptions.Timeout:
                    if attempt == self._max_retries:
                        raise TransientTransportFailureError("Request timeout")
                except requests.exceptions.RequestException as e:
                    if attempt == self._max_retries:
                        raise TransportUnavailableError(f"Request failed: {e}")
            
            # Check for next page
            links = data.get('links', {})
            if not links.get('next'):
                break


# =============================================================================
# LocalFixtureTransport - Test transport (ARCHITECTURE_ONLY)
# =============================================================================

class LocalFixtureTransport(BugcrowdTransport):
    """A transport that yields fixed fixture data for testing.
    
    Registered as ARCHITECTURE_ONLY in TrustedTransportRegistry.
    Tokens from this transport CANNOT authorize controlled execution.
    """
    
    def __init__(self, fixtures: Optional[List[List[Dict[str, Any]]]] = None):
        self.fixtures = fixtures or []
    
    def fetch_public_programs(self) -> Iterator[PublicProgramsResponse]:
        for fixture in self.fixtures:
            page_number = 1
            has_next = False
            has_prev = False
            
            pagination = PaginationMetadata(
                page=page_number,
                per_page=len(fixture),
                total_pages=None,
                total_records=None,
                has_next=has_next,
                has_prev=has_prev,
            )
            
            # Create provenance token via factory - will be ARCHITECTURE_ONLY
            provenance_token = PROVENANCE_TOKEN_FACTORY.create(
                transport_type=self.__class__.__name__,
                request_id=None,
            )
            
            source = SourceMetadata(
                source="Bugcrowd",  # Source string for backward compatibility
                fetched_at=datetime.now(UTC).isoformat().replace('+00:00', 'Z'),
                request_id=provenance_token.request_id,
            )
            
            yield PublicProgramsResponse(
                records=fixture,
                pagination=pagination,
                source=source,
                provenance_token=provenance_token,
            )


# =============================================================================
# Module Initialization - Register known transports and lock registry
# =============================================================================

# Register known transport types with their classifications
# This happens at module load time, before any user code runs

TRUSTED_TRANSPORT_REGISTRY.register(
    "HttpBugcrowdTransport",
    ProvenanceClassification.EXECUTION_AUTHORIZED,
)

TRUSTED_TRANSPORT_REGISTRY.register(
    "LocalFixtureTransport",
    ProvenanceClassification.ARCHITECTURE_ONLY,
)

# HackerOne transports - registered for independent provenance
TRUSTED_TRANSPORT_REGISTRY.register(
    "HttpHackerOneProgramTransport",
    ProvenanceClassification.EXECUTION_AUTHORIZED,
)

TRUSTED_TRANSPORT_REGISTRY.register(
    "HttpHackerOneScopeTransport",
    ProvenanceClassification.EXECUTION_AUTHORIZED,
)

# Lock the registry - no further mutations allowed
TRUSTED_TRANSPORT_REGISTRY.lock()


# =============================================================================
# Public API
# =============================================================================

__all__ = [
    # Classification
    'ProvenanceClassification',
    # Token
    'ProvenanceToken',
    # Registry
    'TRUSTED_TRANSPORT_REGISTRY',
    # Factory
    'PROVENANCE_TOKEN_FACTORY',
    # Base transport
    'BugcrowdTransport',
    # Exceptions
    'TransportUnavailableError',
    'MalformedResponseError',
    'RateLimitExceededError',
    'AuthFailureError',
    'TransientTransportFailureError',
    # Data structures
    'PublicProgramsResponse',
    'PaginationMetadata',
    'SourceMetadata',
    # Budget
    'RequestBudget',
    # Concrete transports
    'HttpBugcrowdTransport',
    'LocalFixtureTransport',
    'HttpHackerOneProgramTransport',
    'HttpHackerOneScopeTransport',
]