"""HTTP GET evidence adapter for BugBounty-Hunter V6.5 Phase 3.

This adapter performs a controlled HTTP GET request on an explicitly
authorized URL and returns the status code, selected safe headers, and a
body preview (max 2KB) as evidence.

For test_profile="xss_reflection", additionally performs deterministic
reflection analysis on the response body.

Strict safety constraints:
- Timeout: 15 seconds default
- Max response size: 1 MB (streamed enforcement)
- allow_redirects=False
- Credential material is carried ONLY through the frozen live-validation
  runner's one-take ``AuthenticatedTransportPermit``, under the FIXED header
  names that layer produces (``Authorization`` for Bearer/Basic, ``Cookie``
  for a session cookie). No caller-controlled header map, no alternate
  credential representation, and no value the adapter has not been handed
  through that permit is ever placed on a request. Redacted from every
  preview, bounded carrier and retained artifact.
- HTTP/HTTPS scheme only
- URL from evidence references only (SOURCE_FACT with source_field in ["url", "endpoint", "asset"])
- Collect: status code, safe headers (Server, Content-Type, CSP, HSTS, X-Frame-Options, CORS, Set-Cookie for attributes)
- Body preview: max 2KB
- Full provenance preservation in EvidenceResult
- Fail-closed: BLOCKED for missing URL/invalid scheme/rate limit/scope, FAILED for timeout/network/oversize/transport
"""

from __future__ import annotations

import math
import re
import time
import hashlib
import requests
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Tuple
from dataclasses import dataclass, field
from threading import Lock

from agent.controlled_execution import (
    ControlledResearchRequest,
    ControlledOperationCategory,
)
from agent.controlled_evidence import (
    BoundedDiscoveryInput, EvidenceResult, EvidenceResultStatus)
from agent.external_adapter import ExternalEvidenceAdapter
from agent.research_planning import EvidenceType
from agent.vulnerability_profile import VulnerabilityProfileRegistry
from scope_validator import ScopeValidator, AuthorizationResult
from agent.parameter_artifact import ParameterDiscoveryResult
# ProvenanceClassification imported locally to avoid circular import
# from ingestion.transport import ProvenanceClassification


# =============================================================================
# Rate Limiter - Per-domain token bucket (testable, no sleeps in tests)
# =============================================================================

@dataclass
class RateLimitPolicy:
    """Configuration for per-domain rate limiting.
    
    This is a simple token bucket for single-process use.
    For production distributed systems, a shared backend would be required.
    """
    requests_per_window: int = 4           # Conservative default: no scanning cadence
    window_seconds: float = 60.0           # Time window in seconds
    burst_allowance: int = 0               # No burst above the declared cadence
    minimum_interval_seconds: Optional[float] = None
    
    def __post_init__(self):
        if self.requests_per_window <= 0:
            raise ValueError("requests_per_window must be positive")
        if self.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if self.burst_allowance < 0:
            raise ValueError("burst_allowance cannot be negative")
        if self.minimum_interval_seconds is not None and (
                not isinstance(self.minimum_interval_seconds, (int, float))
                or not math.isfinite(self.minimum_interval_seconds)
                or self.minimum_interval_seconds <= 0):
            raise ValueError("minimum_interval_seconds must be a finite positive number")


@dataclass
class DomainRateLimitState:
    """Per-domain rate limit state."""
    tokens: float
    last_refill: float
    request_count: int = 0
    server_backoff_until: float = 0.0
    last_granted_at: Optional[float] = None


class PerDomainRateLimiter:
    """Per-domain token bucket rate limiter.
    
    Thread-safe, single-process implementation for controlled execution.
    Uses an injectable time source for deterministic testing.
    
    Limitations (documented for future production hardening):
    - In-memory only (not distributed)
    - No persistence across restarts
    - Single-process only
    """
    
    def __init__(
        self,
        policy: Optional[RateLimitPolicy] = None,
        time_source: Optional[callable] = None,
    ):
        self.policy = policy or RateLimitPolicy()
        self._time = time_source or time.monotonic
        self._buckets: Dict[str, DomainRateLimitState] = {}
        self._lock = Lock()
    
    def _refill_bucket(self, bucket: DomainRateLimitState, now: float) -> None:
        """Refill bucket tokens based on elapsed time."""
        elapsed = now - bucket.last_refill
        if elapsed >= self.policy.window_seconds:
            # Window expired - full refill
            bucket.tokens = self.policy.requests_per_window + self.policy.burst_allowance
            bucket.last_refill = now
            bucket.request_count = 0
        else:
            # Partial refill based on elapsed time
            refill_rate = (self.policy.requests_per_window + self.policy.burst_allowance) / self.policy.window_seconds
            bucket.tokens = min(
                self.policy.requests_per_window + self.policy.burst_allowance,
                bucket.tokens + elapsed * refill_rate
            )
        # Account for elapsed time exactly once.  Without this, repeated
        # checks at the same later timestamp can incorrectly refill again.
        bucket.last_refill = now
    
    def _normalize_domain(self, hostname: str) -> str:
        """Normalize hostname for rate limit bucket.
        
        Uses the same dot-boundary logic as ScopeAsset.matches for consistency.
        """
        # Remove port if present
        if ':' in hostname:
            hostname = hostname.split(':')[0]
        return hostname.lower().rstrip('.')
    
    def try_acquire(self, hostname: str) -> tuple[bool, Optional[str]]:
        """Try to acquire a token for the given hostname.
        
        Returns:
            (allowed, rationale): allowed=True if token acquired, False if rate limited.
                If False, rationale explains why (for EvidenceResult status_rationale).
        """
        normalized = self._normalize_domain(hostname)
        now = self._time()
        
        with self._lock:
            if normalized not in self._buckets:
                # New bucket - start full
                self._buckets[normalized] = DomainRateLimitState(
                    tokens=self.policy.requests_per_window + self.policy.burst_allowance,
                    last_refill=now,
                    request_count=0,
                )
            
            bucket = self._buckets[normalized]
            self._refill_bucket(bucket, now)

            if now < bucket.server_backoff_until:
                return False, (
                    f"Server-requested backoff active for domain {normalized}: "
                    f"retry after ~{bucket.server_backoff_until - now:.1f}s")

            if (self.policy.minimum_interval_seconds is not None
                    and bucket.last_granted_at is not None):
                remaining = (self.policy.minimum_interval_seconds
                             - (now - bucket.last_granted_at))
                if remaining > 0:
                    return False, (
                        f"Minimum request interval active for domain {normalized}: "
                        f"retry after ~{remaining:.1f}s")
            
            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                bucket.request_count += 1
                bucket.last_granted_at = now
                return True, None
            
            # Rate limited
            retry_after = max(0.0, (1.0 - bucket.tokens) * self.policy.window_seconds / 
                            (self.policy.requests_per_window + self.policy.burst_allowance))
            return False, f"Rate limit exceeded for domain {normalized}: {bucket.request_count} requests in current window, retry after ~{retry_after:.1f}s"

    def register_server_backoff(self, hostname: str, retry_after_seconds: float) -> None:
        """Honor a server's Retry-After signal without retrying automatically.

        This is deliberately a local refusal for later independently approved
        requests, not a retry mechanism and not a way to evade a target limit.
        """
        if not isinstance(retry_after_seconds, (int, float)) or retry_after_seconds <= 0:
            return
        normalized = self._normalize_domain(hostname)
        now = self._time()
        with self._lock:
            bucket = self._buckets.setdefault(normalized, DomainRateLimitState(
                tokens=self.policy.requests_per_window + self.policy.burst_allowance,
                last_refill=now,
            ))
            bucket.server_backoff_until = max(
                bucket.server_backoff_until, now + min(float(retry_after_seconds), 3600.0))
    
    def get_state(self, hostname: str) -> Optional[Dict[str, Any]]:
        """Get current rate limit state for a domain (for testing/observability)."""
        normalized = self._normalize_domain(hostname)
        with self._lock:
            if normalized not in self._buckets:
                return None
            bucket = self._buckets[normalized]
            self._refill_bucket(bucket, self._time())
            return {
                "domain": normalized,
                "tokens_available": bucket.tokens,
                "requests_in_window": bucket.request_count,
                "max_requests": self.policy.requests_per_window + self.policy.burst_allowance,
                "window_seconds": self.policy.window_seconds,
                "server_backoff_active": self._time() < bucket.server_backoff_until,
                "minimum_interval_seconds": self.policy.minimum_interval_seconds,
            }
    
    def reset(self) -> None:
        """Reset all buckets (for testing)."""
        with self._lock:
            self._buckets.clear()


# =============================================================================
# Response Classification - Before profile analysis
# =============================================================================

class ResponseClassification(str, Enum):
    """Classification of HTTP response before vulnerability analysis."""
    SUCCESS = "success"              # 2xx - proceed to profile analysis
    RATE_LIMITED = "rate_limited"    # 429 - do not analyze, return controlled result
    WAF_CHALLENGE = "waf_challenge"  # Recognizable WAF/interstitial - do not analyze
    TRANSPORT_ERROR = "transport_error"  # 4xx/5xx other than 429 - collect evidence but don't analyze
    REDIRECT = "redirect"            # 3xx - should not happen (allow_redirects=False) but handle


class ResponseClassifier:
    """Classifies HTTP responses before vulnerability profile analysis.

    Conservative classification: only well-known patterns are classified.
    Uncertain responses default to TRANSPORT_ERROR (evidence collected, no analysis).

    A challenge is evidence of an *interstitial* — a response that is trying to
    make a client prove it is a browser.  A CDN tracing header proves only that
    the response travelled through that CDN, which is true of ordinary 2xx,
    ordinary 404 and ordinary 5xx responses alike.  Conflating the two made
    every Cloudflare-fronted error look like a block, so the tracing names were
    removed and only genuine challenge evidence now classifies as a challenge.

    This is the same principle already stated by the Phase 63 post-transport
    layer: "A CDN or infrastructure name alone is intentionally absent."
    """

    # Response HEADER NAMES that only a challenge/interstitial emits.  Compared
    # case-insensitively as a parsed name, so spacing is irrelevant.
    # Deliberately no CDN tracing identifiers (cf-ray, cloudflare-ray-id,
    # x-amzn-requestid, awselb, akamai): those are present on ordinary
    # responses and cannot distinguish a block from a normal answer.
    WAF_CHALLENGE_HEADER_NAMES = frozenset({
        "cf-chl-bypass",
        "x-amzn-waf-action",
        "x-amzn-waf",
        "x-datadome",
        "x-datadome-cid",
        "x-iinfo",            # Imperva/Incapsula challenge cookie
    })

    # BODY markers of a challenge/interstitial page.  These are matched only
    # against a non-JSON body (see classify); a JSON API error that happens to
    # contain such prose is a transport error, not an interstitial.
    WAF_CHALLENGE_BODY_MARKERS = (
        "__cf_chl_",
        "cloudflare challenge",
        "checking your browser",
        "enable javascript and cookies to continue",
        "edge challenge",
        "please enable javascript",
    )
    
    def __init__(self):
        pass
    
    def classify(self, response: requests.Response, body_preview: str) -> ResponseClassification:
        """Classify the response.
        
        Args:
            response: The requests.Response object
            body_preview: The body preview (max 2KB) already decoded
            
        Returns:
            ResponseClassification enum value
        """
        status = response.status_code
        
        # 429 - explicit rate limiting
        if status == 429:
            return ResponseClassification.RATE_LIMITED
        
        # 3xx - redirects (should not happen with allow_redirects=False)
        if 300 <= status < 400:
            return ResponseClassification.REDIRECT
        
        # 4xx/5xx - check for WAF/challenge patterns in headers and body.
        # We recognize and stop; we never solve, replay, or work around them.
        if 400 <= status < 600:
            body_lower = body_preview.lower()
            # Treat malformed/non-mapping headers as absent.  Classification
            # remains deterministic from status/body and never fails open.
            response_headers = getattr(response, "headers", {})
            header_items = (response_headers.items()
                            if isinstance(response_headers, Mapping) else ())
            headers_lower = "\n".join(
                f"{key}:{value}" for key, value in header_items).lower()
            
            # Determine whether this is a JSON payload at all.  A JSON API error
            # is an application answer, never an interstitial, even when its
            # text happens to contain challenge-like prose.
            content_type = ""
            for key, value in header_items:
                if str(key).strip().lower() == "content-type":
                    content_type = str(value).strip().lower()
                    break
            looks_json = (content_type.startswith("application/json")
                          or content_type.endswith("+json")
                          or body_preview.lstrip()[:1] in "{[")

            # An explicit challenge header is challenge evidence on its own.
            # Parsed by name/value rather than a joined string so header
            # spacing and casing cannot hide a real challenge signal.
            header_pairs = [(str(k).strip().lower(), str(v).strip().lower())
                             for k, v in header_items]
            if any(name == "cf-mitigated" and value == "challenge"
                   for name, value in header_pairs):
                return ResponseClassification.WAF_CHALLENGE
            for name, _value in header_pairs:
                if name in self.WAF_CHALLENGE_HEADER_NAMES:
                    return ResponseClassification.WAF_CHALLENGE

            # Challenge prose counts only in a non-JSON body.
            if not looks_json:
                for marker in self.WAF_CHALLENGE_BODY_MARKERS:
                    if marker in body_lower:
                        return ResponseClassification.WAF_CHALLENGE
            
            # Other 4xx/5xx - transport error
            return ResponseClassification.TRANSPORT_ERROR
        
        # 2xx - success
        return ResponseClassification.SUCCESS
    
    def get_classification_rationale(self, classification: ResponseClassification, status_code: int) -> str:
        """Get human-readable rationale for classification."""
        if classification == ResponseClassification.SUCCESS:
            return f"HTTP {status_code}: successful response, proceeding to profile analysis"
        elif classification == ResponseClassification.RATE_LIMITED:
            return f"HTTP 429: rate limited by server, not analyzing as vulnerability evidence"
        elif classification == ResponseClassification.WAF_CHALLENGE:
            return f"HTTP {status_code}: recognized WAF/challenge response, not analyzing as vulnerability evidence"
        elif classification == ResponseClassification.TRANSPORT_ERROR:
            return f"HTTP {status_code}: transport error, collecting evidence but not analyzing for vulnerabilities"
        elif classification == ResponseClassification.REDIRECT:
            return f"HTTP {status_code}: redirect response (unexpected with allow_redirects=False)"
        return f"HTTP {status_code}: unknown classification"


# =============================================================================
# HttpGetEvidenceAdapter
# =============================================================================

#: The shortest a cookie component's VALUE must be before it is redacted on
#: its own, outside the ``name=value`` context.  A shorter value is not a
#: secret in its own right, and replacing it wherever it appears would shred
#: the evidence (a one-character value replaced every "1" in a page).
_COOKIE_STANDALONE_REDACTION_MIN = 12


class HttpGetEvidenceAdapter(ExternalEvidenceAdapter):
    """Adapter that performs HTTP GET requests for evidence collection.

    Implements strict safety constraints for V6.4 "Authorized Safe External Evidence Expansion".
    """

    # Safe headers to collect (no sensitive data)
    DEFAULT_SAFE_HEADERS = [
        "Server",
        "Content-Type",
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "Access-Control-Allow-Origin",
        "Access-Control-Allow-Credentials",
        "Set-Cookie",  # Only for attribute inspection (HttpOnly, Secure, SameSite)
        # A redirect's destination is the evidence an open-redirect
        # assessment needs, and with allow_redirects=False it is the ONLY
        # chance to observe it: the transport refuses the 3xx and never
        # follows it, so without this header the campaign recorded a 302
        # with no headers at all and could not tell where it pointed.
        # A Location value is a URL, never a credential, and the derived
        # fact is the presence + target of the redirect, not a body.
        "Location",
    ]

    # Body preview limit (2KB)
    MAX_BODY_PREVIEW = 2048

    # Max response size (16MB) - enforced via streaming.  Bounded resource
    # guard, not a security control: a program-documented schema resource can
    # legitimately exceed 1MB, and only MAX_BODY_PREVIEW bytes are ever
    # retained as evidence, so the bound affects buffering alone.
    MAX_RESPONSE_SIZE = 16 * 1024 * 1024

    # Transparent, stable request metadata.  This deliberately does not
    # impersonate a browser, replay cookies/tokens, or alter TLS fingerprints.
    # It is ordinary HTTP metadata for an explicitly authorized research tool.
    DEFAULT_REQUEST_HEADERS = {
        "User-Agent": "BugBounty-Hunter/1.0 (authorized security research)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
    }

    def __init__(
        self,
        timeout: float = 15.0,
        safe_headers: Optional[List[str]] = None,
        max_body_preview: int = MAX_BODY_PREVIEW,
        max_response_size: int = MAX_RESPONSE_SIZE,
        scope_validator: Optional[ScopeValidator] = None,
        rate_limiter: Optional[PerDomainRateLimiter] = None,
        response_classifier: Optional[ResponseClassifier] = None,
    ):
        """
        Args:
            timeout: Request timeout in seconds (default 15s).
            safe_headers: List of header names to include in evidence.
                If None, defaults to safe security headers.
            max_body_preview: Maximum bytes of response body to collect (default 2KB).
            max_response_size: Maximum total response size to accept (default 1MB).
            scope_validator: ScopeValidator instance for runtime scope validation.
                If None, creates a new instance (must have scope loaded externally).
            rate_limiter: PerDomainRateLimiter instance for per-domain rate limiting.
                If None, creates a new instance with default policy.
            response_classifier: ResponseClassifier instance for response classification.
                If None, creates a new instance with default patterns.
        """
        if (not isinstance(timeout, (int, float)) or isinstance(timeout, bool)
                or not math.isfinite(timeout) or timeout <= 0 or timeout > 30):
            raise ValueError("timeout must be a finite positive value not exceeding 30 seconds")
        if (not isinstance(max_body_preview, int) or max_body_preview < 1
                or max_body_preview > self.MAX_BODY_PREVIEW):
            raise ValueError("max_body_preview must be between 1 and MAX_BODY_PREVIEW")
        if (not isinstance(max_response_size, int) or max_response_size < 1
                or max_response_size > self.MAX_RESPONSE_SIZE):
            raise ValueError("max_response_size must be between 1 and MAX_RESPONSE_SIZE")
        self.timeout = float(timeout)
        self.safe_headers = safe_headers or self.DEFAULT_SAFE_HEADERS
        self.max_body_preview = max_body_preview
        self.max_response_size = max_response_size
        self.scope_validator = scope_validator or ScopeValidator()
        # Space default adapter requests evenly.  This is in addition to the
        # per-window ceiling and ensures independently authorized calls cannot
        # form an initial token-bucket burst.
        self.rate_limiter = rate_limiter or PerDomainRateLimiter(
            RateLimitPolicy(minimum_interval_seconds=15.0))
        self.response_classifier = response_classifier or ResponseClassifier()

    def supports_operation(self, operation_category: str) -> bool:
        return operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK.value

    def collect_evidence(
        self, request: ControlledResearchRequest, *, authenticated_permit=None
    ) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Collect through the sole HTTP path and burn supplied material.

        The runner also finalizes its lease, but this local ``finally`` makes
        disposal structural for every direct adapter invocation, including a
        transport exception before an ``EvidenceResult`` can be assembled.

        Transport policy remains in ``_collect_evidence``: the PerDomainRateLimiter
        is used before transport, requests.get always has allow_redirects=False,
        and Retry-After calls register_server_backoff only for a future
        independently authorized request (never an automatic retry).
        """
        try:
            return self._collect_evidence(
                request, authenticated_permit=authenticated_permit)
        finally:
            if authenticated_permit is not None:
                try:
                    authenticated_permit.dispose()
                except Exception:
                    # Disposal must not replace the primary controlled result
                    # or expose implementation-specific error text.
                    pass

    def _collect_evidence(
        self, request: ControlledResearchRequest, *, authenticated_permit=None
    ) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        # V6.5 Phase 15E.3: Validate provenance before making any HTTP request
        # This is a defense-in-depth check - the ControlledExecutionGate should have already validated
        # but we verify again at the adapter level to prevent any bypass
        # Local import to avoid circular import
        from ingestion.transport import ProvenanceClassification
        if request.operation_category == ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK:
            if request.provenance_token is None:
                return self._blocked_result(
                    request,
                    "Provenance token required for HTTP GET evidence collection",
                )
            if request.provenance_token.classification != ProvenanceClassification.EXECUTION_AUTHORIZED:
                return self._blocked_result(
                    request,
                    f"HTTP GET evidence collection requires EXECUTION_AUTHORIZED provenance, got {request.provenance_token.classification.value}",
                )

        # Extract URL from evidence references
        url = self._extract_url(request)
        if url is None:
            return self._blocked_result(
                request,
                "Missing URL evidence reference (expected EvidenceType.SOURCE_FACT with source_field in ['url', 'endpoint', 'asset'])",
            )

        # Validate URL scheme (http/https only)
        if not url.lower().startswith(('http://', 'https://')):
            return self._blocked_result(
                request,
                f"URL must use http or https scheme: {url}",
            )

        # V6.5 Phase 2: Check for parameter binding
        parameter_binding = request.test_parameters.get("parameter_binding")
        if parameter_binding:
            url = self._apply_parameter_binding(url, parameter_binding)

        # CHANGE 2: Final runtime scope validation AFTER parameter binding and BEFORE HTTP request
        # Validate the exact final target URL against the program's loaded scope.
        #
        # The URL is passed WHOLE, not just its hostname: a program that
        # publishes a path ("example.com/account/*") authorises that path and
        # nothing else, and a hostname-only check discards the path before the
        # scope model ever sees it -- which is why Booking.com's own
        # "www.booking.com/bbmanage/*" authorized nothing under either
        # semantics version.  For a scope with no path-scoped asset this returns
        # exactly what the hostname-only check returned, so no existing
        # authorisation is widened by it.
        from urllib.parse import urlparse
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname
        if not hostname:
            return self._blocked_result(
                request, "URL must contain a valid hostname")
        scope_result = self.scope_validator.validate_url(request.program_id, url)
        if scope_result != AuthorizationResult.AUTHORIZED:
            return self._blocked_result(
                request,
                f"Final URL after parameter binding not authorized for program {request.program_id}: {url} (scope result: {scope_result.value})",
            )

        # CHANGE 3: Per-domain rate limiting AFTER scope validation, BEFORE HTTP request
        # Check rate limit for the target hostname
        rate_allowed, rate_rationale = self.rate_limiter.try_acquire(hostname)
        if not rate_allowed:
            return self._blocked_result(
                request,
                f"Rate limit exceeded: {rate_rationale}",
            )

        # Phase 25.3: controlled CORS Origin header (bounded, default OFF)
        # Only sent when explicitly provided via test_parameters["cors_origin"]
        # and ONLY for the CORS profile. NOT arbitrary header injection.
        cors_origin = request.test_parameters.get("cors_origin")
        req_headers = dict(self.DEFAULT_REQUEST_HEADERS)
        authenticated_redactions: Tuple[str, ...] = ()
        if cors_origin:
            req_headers["Origin"] = cors_origin

        # Policy-mandated research identification.  Some programs require an
        # identifying header on every testing request and state that reports
        # arising from testing without it forfeit bounty eligibility (Wolt:
        # "X-HackerOne-Research: [H1 username]").  The header NAME is fixed
        # here and only the operator-declared researcher handle is accepted as
        # its value, so this is not a general header channel and no
        # caller-controlled name/value pair is ever attached to a request.
        # A declared-but-unusable handle fails closed rather than silently
        # omitting a header the program policy requires.
        if "policy_research_handle" in request.test_parameters:
            research_handle = request.test_parameters["policy_research_handle"]
            if (not isinstance(research_handle, str)
                    or not research_handle.strip()
                    or len(research_handle) > 64
                    or any(c in research_handle for c in "\r\n")):
                return self._blocked_result(
                    request, "policy research handle is missing or malformed")
            req_headers["X-HackerOne-Research"] = research_handle.strip()
        # Program-documented application identifier.  Some APIs require the
        # caller's own app id in a fixed header on every request (Privy:
        # "privy-app-id"); the credential alone is rejected with 400
        # missing_or_invalid_privy_app_id.  The header NAME is fixed here and
        # only an operator-declared, shape-validated value is accepted, so this
        # is not a general header channel and no caller-controlled name/value
        # pair is ever attached to a request.  The value is a non-secret
        # identifier the operator holds legitimately, distinct from the
        # one-take Bearer material, and is redacted from evidence below only
        # if it collides with credential material.
        documented_app_id = request.test_parameters.get("documented_app_id")
        if "documented_app_id" in request.test_parameters:
            if (not isinstance(documented_app_id, str)
                    or not documented_app_id.strip()
                    or len(documented_app_id) > 128
                    or any(c in documented_app_id for c in "\r\n")
                    or any(c.isspace() and c != " " for c in documented_app_id)):
                return self._blocked_result(
                    request, "documented app id is missing or malformed")
            req_headers["privy-app-id"] = documented_app_id.strip()
        authenticated_request = authenticated_permit is not None
        if authenticated_permit is not None:
            # Authenticated execution has a FIXED set of sanctioned shapes: the
            # header names the typed, one-take transport-material layer
            # produces.  ``Authorization`` carries Bearer and Basic material;
            # ``Cookie`` carries a session cookie.  No caller-controlled header
            # map or alternate credential representation is accepted here: the
            # NAME is fixed by that layer and never chosen by the caller, and
            # the VALUE arrives only through this permit.
            from agent.authenticated_execution_context import _AuthenticatedTransportPermit
            if not isinstance(authenticated_permit, _AuthenticatedTransportPermit):
                return self._blocked_result(
                    request, "authenticated request requires sanctioned execution permit")
            try:
                header_name, header_value = authenticated_permit.take_for_adapter()
            except Exception:
                return self._blocked_result(
                    request, "authenticated credential material is unavailable")
            if header_name not in ("Authorization", "Cookie"):
                return self._blocked_result(
                    request, "authenticated credential material must use the "
                             "fixed Authorization or Cookie header")
            if header_value.startswith("Bearer "):
                authenticated_redactions = (header_value, header_value[len("Bearer "):])
            elif header_value.startswith("Basic "):
                # HTTP Basic material (server-to-server APIs whose documented
                # scheme is app-id:app-secret).  Redact the exact header value
                # and its encoded payload, and also decode the payload so a
                # server that echoes the raw username or password is scrubbed
                # too -- the encoded form alone would not match it.
                import base64
                redactions = [header_value, header_value[len("Basic "):]]
                try:
                    pair = base64.b64decode(
                        header_value[len("Basic "):], validate=True).decode(
                            "utf-8", errors="replace")
                    redactions.append(pair)
                    redactions.extend(p for p in pair.split(":", 1) if p)
                except Exception:
                    pass  # undecodable material is still redacted by value above
                authenticated_redactions = tuple(redactions)
            elif header_name == "Cookie":
                # A session cookie IS the secret, and it is a LIST: one
                # ``name=value`` pair per cookie, joined by "; ".  Redacting
                # only the joined string leaves every component individually
                # present, so a page that echoes one of them -- a consent id,
                # a WAF token, a session id -- retains session material the
                # operator's browser supplied.  The Basic branch already
                # splits its payload for exactly this reason ("the encoded form
                # alone would not match it"); a cookie needs the same
                # treatment, one level deeper.
                #
                # The bare VALUE of a component is redacted only when it is
                # long enough to be a token in its own right.  A one-character
                # value ("bkng_prue=1") would otherwise be replaced wherever
                # that character appears, and the evidence would come out
                # shredded -- a preview with every "1" replaced is worse
                # evidence than none, and it hides what the page actually
                # said.  The ``name=value`` PAIR is always redacted, so a short
                # value never survives in its own context.
                #
                # A cookie value is usually PERCENT-ENCODED, and a page that
                # echoes one of its parts usually echoes it DECODED: the
                # consent id that lives inside "consentId%3D77d7c905-..." came
                # back as "consentId=77d7c905-...".  The decoded form is
                # therefore redacted as well, and so are the parts of it.
                redactions = [header_value]
                for component in header_value.split(";"):
                    component = component.strip()
                    if not component:
                        continue
                    redactions.append(component)
                    for part in component.split("=", 1)[1:]:
                        part = part.strip()
                        if len(part) < _COOKIE_STANDALONE_REDACTION_MIN:
                            continue
                        redactions.append(part)
                        try:
                            from urllib.parse import unquote
                            decoded = unquote(part)
                        except Exception:
                            decoded = part
                        if decoded != part and                                 len(decoded) >= _COOKIE_STANDALONE_REDACTION_MIN:
                            redactions.append(decoded)
                            for piece in re.split(r"[&;,]", decoded):
                                piece = piece.strip()
                                if len(piece) >= _COOKIE_STANDALONE_REDACTION_MIN:
                                    redactions.append(piece)
                authenticated_redactions = tuple(redactions)
            else:
                return self._blocked_result(
                    request, "authenticated credential material violates the "
                             "fixed form")
            req_headers[header_name] = header_value

        # Perform GET request with strict safety settings
        try:
            response = requests.get(
                url,
                timeout=self.timeout,
                allow_redirects=False,  # Never follow redirects
                stream=True,  # Stream to enforce size limit
                headers=req_headers,
                # Credentials are absent unless the canonical runner supplied
                # the typed one-shot Bearer/Basic material above.
            )
        except requests.exceptions.Timeout:
            return self._failed_result(
                request,
                "AUTH_TIMEOUT" if authenticated_request else f"GET request timed out after {self.timeout} seconds",
            )
        except requests.exceptions.RequestException as e:
            return self._failed_result(
                request,
                "AUTH_TRANSPORT_ERROR" if authenticated_request else f"GET request failed: {str(e)}",
            )

        # Stream response with size enforcement
        body_bytes = b""
        try:
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    body_bytes += chunk
                    if len(body_bytes) > self.max_response_size:
                        response.close()
                        return self._failed_result(
                            request,
                            f"Response exceeds maximum size of {self.max_response_size} bytes",
                        )
        except requests.exceptions.RequestException as e:
            return self._failed_result(
                request,
                "AUTH_RESPONSE_READ_ERROR" if authenticated_request else f"Failed to read response body: {str(e)}",
            )

        # A cooperating or hostile endpoint can reflect an Authorization value.
        # For authenticated requests, redact the exact ephemeral material before
        # it reaches previews, the bounded carrier, analyzers, or evidence.
        if authenticated_request:
            for sensitive in authenticated_redactions:
                if sensitive:
                    body_bytes = body_bytes.replace(
                        sensitive.encode("utf-8", errors="ignore"), b"[REDACTED]")

        # Decode body preview (max max_body_preview bytes)
        body_preview = body_bytes[:self.max_body_preview].decode('utf-8', errors='replace')

        # CHANGE 4: Response classification BEFORE profile analysis
        # Classify response to prevent analyzing WAF/challenge/rate-limited responses as vulnerability evidence
        classification = self.response_classifier.classify(response, body_preview)
        classification_rationale = self.response_classifier.get_classification_rationale(classification, response.status_code)
        
        # Add classification to evidence for transparency
        evidence_collected = [
            f"GET {url} -> {response.status_code}",
            f"Content-Length: {len(body_bytes)} bytes",
            f"Response classification: {classification.value} ({classification_rationale})",
        ]

        for header in self.safe_headers:
            value = response.headers.get(header)
            if value is not None:
                if authenticated_request:
                    for sensitive in authenticated_redactions:
                        if sensitive:
                            value = value.replace(sensitive, "[REDACTED]")
                evidence_collected.append(f"{header}: {value}")

        # Respect Retry-After for later, separately authorized requests.  No
        # automatic retry is performed here.
        if classification == ResponseClassification.RATE_LIMITED:
            retry_after = self._retry_after_seconds(response.headers.get("Retry-After"))
            if retry_after is not None:
                self.rate_limiter.register_server_backoff(hostname, retry_after)
                evidence_collected.append(
                    f"Server backoff recorded: {retry_after:.0f} seconds")

        # Add body preview if present
        if body_preview:
            evidence_collected.append(f"Body preview ({len(body_preview)} chars): {body_preview}")

        # Handle non-SUCCESS classifications - do NOT run profile analyzers
        if classification != ResponseClassification.SUCCESS:
            # For rate limited, WAF challenge, redirect, transport error: return controlled result without analysis
            if classification == ResponseClassification.RATE_LIMITED:
                return self._failed_result(request, f"Rate limited by server: {classification_rationale}", evidence_collected=evidence_collected)
            elif classification == ResponseClassification.WAF_CHALLENGE:
                return self._blocked_result(request, f"Transport/WAF block: {classification_rationale}", evidence_collected=evidence_collected)
            elif classification == ResponseClassification.REDIRECT:
                return self._failed_result(request, f"Unexpected redirect: {classification_rationale}", evidence_collected=evidence_collected)
            elif classification == ResponseClassification.TRANSPORT_ERROR:
                # For transport errors (4xx/5xx), return COMPLETED with evidence but NO profile analysis
                return EvidenceResult(
                    result_id=f"res-{request.request_id}-{request.operation_category.value}",
                    controlled_request_id=request.request_id,
                    bounded_plan_id=request.bounded_plan_id,
                    program_id=request.program_id,
                    operation_category=request.operation_category,
                    execution_rationale=request.execution_rationale,
                    status=EvidenceResultStatus.COMPLETED,
                    status_rationale=f"Transport error: {classification_rationale}",
                    evidence_collected=evidence_collected,
                    decision=request.decision,
                    reviewer=request.reviewer,
                    decision_rationale=request.decision_rationale,
                    authorization_decision=request.authorization_decision,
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

        # V6.5 Phase 3/8: Profile-based evidence analysis
        # Only runs for SUCCESS classification
        test_profile = request.test_parameters.get("test_profile")
        if test_profile:
            profile = VulnerabilityProfileRegistry.get(test_profile)
            if profile:
                parameter_binding = request.test_parameters.get("parameter_binding")
                if parameter_binding:
                    test_value = parameter_binding.get("test_value")
                    if test_value:
                        try:
                            # Perform profile-specific reflection analysis
                            # Analyzer signature: (body, marker, max_context_chars=100)
                            observation = profile.evidence_analyzer(
                                body_preview,
                                test_value,
                            )
                            # Format and append profile evidence
                            reflection_evidence = profile.format_observation(observation)
                            evidence_collected.append(reflection_evidence)
                        except Exception as e:
                            # Exception containment: record diagnostic but do not crash
                            # Do NOT fabricate evidence - leave evidence_collected without analyzer output
                            if authenticated_request:
                                evidence_collected.append(
                                    "Profile analysis failed: AUTH_PROFILE_ANALYSIS_ERROR")
                            else:
                                evidence_collected.append(
                                    f"Profile analysis failed: {type(e).__name__}: {str(e)}"
                                )

        # Build EvidenceResult with preserved provenance
        # CHANGE 1: If profile analysis failed, return FAILED status
        analyzer_failure_msg = None
        for e in evidence_collected:
            if "Profile analysis failed:" in e:
                analyzer_failure_msg = e
                break
        
        if analyzer_failure_msg:
            evidence_result = EvidenceResult(
                result_id=f"res-{request.request_id}-{request.operation_category.value}",
                controlled_request_id=request.request_id,
                bounded_plan_id=request.bounded_plan_id,
                program_id=request.program_id,
                operation_category=request.operation_category,
                execution_rationale=request.execution_rationale,
                status=EvidenceResultStatus.FAILED,
                status_rationale=analyzer_failure_msg,
                evidence_collected=evidence_collected,
                # Copy all provenance from request (already strings, not enums)
                decision=request.decision,
                reviewer=request.reviewer,
                decision_rationale=request.decision_rationale,
                authorization_decision=request.authorization_decision,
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
        
        evidence_result = EvidenceResult(
            result_id=f"res-{request.request_id}-{request.operation_category.value}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.COMPLETED,
            status_rationale="HTTP GET evidence check completed successfully",
            evidence_collected=evidence_collected,
            # Copy all provenance from request (already strings, not enums)
            decision=request.decision,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision,
            authorization_rationale=request.authorization_rationale,
            title=request.title,
            description=request.description,
            category=request.category,
            priority=request.priority,
            rationale=request.rationale,
            evidence_references=[ref.to_dict() for ref in request.evidence_references],
            authorized_scope_summary=request.authorized_scope_summary,
            applicable_restrictions=request.applicable_restrictions.copy(),
            discovery_input=self._build_discovery_input(request, url, body_bytes),
        )
        return evidence_result, None

    @staticmethod
    def _build_discovery_input(
        request: ControlledResearchRequest, url: str, body_bytes: bytes,
    ) -> Optional[BoundedDiscoveryInput]:
        """Derive one bounded, non-persistent input from this same response."""
        prefix = body_bytes[:BoundedDiscoveryInput._max_bytes()]
        if not prefix:
            return None
        result_id = f"res-{request.request_id}-{request.operation_category.value}"
        return BoundedDiscoveryInput(
            source_result_id=result_id,
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            source_url_digest=hashlib.sha256(url.encode("utf-8")).hexdigest(),
            body_prefix_digest=hashlib.sha256(prefix).hexdigest(),
            body_prefix=prefix,
        )

    @staticmethod
    def _retry_after_seconds(value: Optional[str]) -> Optional[float]:
        """Parse only positive delta-seconds; dates are intentionally ignored.

        Ignoring ambiguous date forms is fail-closed: the request itself is
        already stopped and no retry is scheduled.
        """
        try:
            seconds = float((value or "").strip())
        except (TypeError, ValueError):
            return None
        return seconds if seconds > 0 else None

    def _extract_url(self, request: ControlledResearchRequest) -> Optional[str]:
        """Extract URL from evidence references.
        
        Looks for EvidenceType.SOURCE_FACT with source_field in ["url", "endpoint", "asset"].
        Returns the first matching source_value, or None if not found.
        """
        for ref in request.evidence_references:
            if ref.evidence_type == EvidenceType.SOURCE_FACT and ref.source_field in ["url", "endpoint", "asset"]:
                return ref.source_value
        return None

    def _apply_parameter_binding(self, base_url: str, parameter_binding: Dict[str, Any]) -> str:
        """Apply parameter binding to URL for QUERY parameters.
        
        Uses safe URL encoding. Only supports QUERY location.
        The parameter name and value come from the validated binding.
        """
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        
        location = parameter_binding.get("location")
        if location != "query":
            # Only QUERY is supported in this phase
            return base_url
        
        param_name = parameter_binding.get("parameter_name")
        test_value = parameter_binding.get("test_value")
        
        if not param_name or not test_value:
            return base_url
        
        # Parse the base URL
        parsed = urlparse(base_url)
        
        # Parse existing query parameters
        existing_params = parse_qs(parsed.query, keep_blank_values=True)
        
        # Add/replace the test parameter (single parameter as per binding)
        existing_params[param_name] = [test_value]
        
        # Rebuild query string
        new_query = urlencode(existing_params, doseq=True)
        
        # Reconstruct URL
        new_parsed = parsed._replace(query=new_query)
        return urlunparse(new_parsed)

    def _blocked_result(self, request: ControlledResearchRequest, rationale: str, evidence_collected: Optional[List[str]] = None) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Helper to create a blocked EvidenceResult with preserved provenance."""
        evidence_result = EvidenceResult(
            result_id=f"res-{request.request_id}-{request.operation_category.value}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.BLOCKED,
            status_rationale=rationale,
            evidence_collected=evidence_collected or [],
            # Copy all provenance from request (even for blocked results)
            # decision and authorization_decision are already strings (enum values) from request
            decision=request.decision,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision,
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

    def _failed_result(self, request: ControlledResearchRequest, rationale: str, evidence_collected: Optional[List[str]] = None) -> Tuple[EvidenceResult, Optional[ParameterDiscoveryResult]]:
        """Helper to create a failed EvidenceResult with preserved provenance."""
        evidence_result = EvidenceResult(
            result_id=f"res-{request.request_id}-{request.operation_category.value}",
            controlled_request_id=request.request_id,
            bounded_plan_id=request.bounded_plan_id,
            program_id=request.program_id,
            operation_category=request.operation_category,
            execution_rationale=request.execution_rationale,
            status=EvidenceResultStatus.FAILED,
            status_rationale=rationale,
            evidence_collected=evidence_collected or [],
            # Copy all provenance from request (even for failed results)
            decision=request.decision,
            reviewer=request.reviewer,
            decision_rationale=request.decision_rationale,
            authorization_decision=request.authorization_decision,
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
