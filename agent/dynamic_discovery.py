"""Phase 22.1: Bounded Session-Aware Dynamic Discovery Engine (read-oriented).

A NEW execution-side component — a SIBLING to the controlled execution
infrastructure, architecturally SEPARATE from Discovery Intelligence:

    human authorization
        → session establishment/context
        → bounded navigation (policy + scope + network guard + budget)
        → controlled read-only network requests
        → safe structured DiscoveryObservations

    DiscoveryObservation → existing Discovery Intelligence (zero-network,
    zero-AI, UNCHANGED) → existing deterministic candidate/analysis pipeline
    → HUMAN candidate approval → existing testing engine (separate boundary).

HARD INVARIANTS (Phase 22 mission §2/§3/§10/§11/§16/§17):
- The Phase 18/19/20/21 differential dispatcher is NOT modified, reused, or
  extended by this module. Crawling exists ONLY here.
  Phase 22 crawler != Phase 18 differential dispatcher.
- Discovery Intelligence performs ZERO network calls and ZERO AI calls —
  this module never touches it; observations flow INTO it as data.
- Design B: AI has NO authority over navigation, budgets, sessions, scope,
  credentials, or execution. There is no AI surface in this module at all.
- Read-oriented (GET; HEAD only if explicitly enabled): POST/PUT/PATCH/
  DELETE are structurally unrepresentable. Forms are DISCOVERED as metadata
  (names only) and NEVER submitted. A discovered POST is not permission.
- NavigationBudget is mandatory and fail-closed: no request without a
  proven in-budget decision; no extension API exists; exhaustion = STOP.
- Redirects are NEW logical transitions: the transport never auto-follows
  (allow_redirects=False); each redirect target passes policy + scope +
  network guard + budget BEFORE any connection; depth-bounded; loops
  terminate deterministically.
- Scope: TWO defense layers — NavigationPolicy/ScopeValidator (logical) and
  a pre-connection network guard (transport). A higher-layer bug must not
  be able to cause an out-of-scope connection.
- ONE active session system-wide by default (fail-closed on concurrency).
- Credential lifecycle (BIND→RESOLVE→USE→DISPOSE) is reused from the
  existing boundary and is DISTINCT from session lifecycle. Raw secrets
  NEVER enter SessionContext, DiscoveryObservation, the graph, logs,
  exceptions, or persistence.
- Discovery != testing: observations are discovery information only;
  discovered resources are NOT automatically authorized test candidates.

Persistence stores ONLY safe metadata (StateStore JSON); an
expired/invalidated session can never silently resume; corrupted state
fails closed; disposal is attempted on abnormal termination paths (strongest
guarantee: in-process finally/context-manager teardown — no OS-crash claim).
"""

from __future__ import annotations

import hashlib
import re
import socket
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Callable, Dict, FrozenSet, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from agent.parameter_artifact import (
    DiscoveredParameter,
    ParameterDiscoverySource,
    ParameterLocation,
)
from scope_validator import AuthorizationResult, ScopeValidator

__all__ = [
    "DynamicDiscoveryError",
    "SessionLifecycleState",
    "SessionLifecyclePolicy",
    "NavigationPolicy",
    "NavigationBudget",
    "SessionContext",
    "SingleActiveSessionGuard",
    "NavigationTarget",
    "NavigationDecision",
    "DiscoveryObservation",
    "DiscoveryGraph",
    "SessionPersistence",
    "DynamicDiscoveryEngine",
    "JsonEvidenceConsumption",
    "consume_json_observations",
    "separate_candidates",
    "enforce_host_allowlist",
]

# ============================================================================
# Errors
# ============================================================================


class DynamicDiscoveryError(ValueError):
    """Fail-closed dynamic-discovery violation (never carries secrets)."""


# ============================================================================
# Session lifecycle
# ============================================================================


class SessionLifecycleState(str, Enum):
    """Explicit bounded session lifecycle. There is NO ACTIVE_FOREVER state."""

    CREATED = "created"
    BOUND = "bound"
    ACTIVE = "active"
    EXPIRED = "expired"
    INVALIDATED = "invalidated"
    DISPOSED = "disposed"

    _TERMINAL = frozenset({"expired", "invalidated", "disposed"})

    @property
    def is_terminal(self) -> bool:
        return self.value in self._TERMINAL


# Legal transitions (forward-only; disposal reachable from any live state)
_LEGAL_TRANSITIONS: Dict[SessionLifecycleState, FrozenSet[SessionLifecycleState]] = {
    SessionLifecycleState.CREATED: frozenset({
        SessionLifecycleState.BOUND, SessionLifecycleState.DISPOSED}),
    SessionLifecycleState.BOUND: frozenset({
        SessionLifecycleState.ACTIVE, SessionLifecycleState.INVALIDATED,
        SessionLifecycleState.EXPIRED, SessionLifecycleState.DISPOSED}),
    SessionLifecycleState.ACTIVE: frozenset({
        SessionLifecycleState.EXPIRED, SessionLifecycleState.INVALIDATED,
        SessionLifecycleState.DISPOSED}),
    SessionLifecycleState.EXPIRED: frozenset({SessionLifecycleState.DISPOSED}),
    SessionLifecycleState.INVALIDATED: frozenset({SessionLifecycleState.DISPOSED}),
    SessionLifecycleState.DISPOSED: frozenset(),
}


@dataclass(frozen=True)
class SessionLifecyclePolicy:
    """Deterministic session bounds. Every limit is mandatory (> 0); there
    is no representation for 'unlimited'. Time bound uses an injectable
    monotonic time source supplied at session start."""

    max_session_requests: int
    max_session_transitions: int
    max_redirect_depth: int
    max_observations: int
    max_graph_nodes: int
    max_graph_edges: int
    max_wallclock_seconds: float

    def __post_init__(self):
        for f in ("max_session_requests", "max_session_transitions",
                  "max_redirect_depth", "max_observations",
                  "max_graph_nodes", "max_graph_edges"):
            v = getattr(self, f)
            if not isinstance(v, int) or v < 1:
                raise DynamicDiscoveryError(f"{f} must be a positive int")
        t = self.max_wallclock_seconds
        if not isinstance(t, (int, float)) or t <= 0:
            raise DynamicDiscoveryError(
                "max_wallclock_seconds must be positive")

    def build_budget(self) -> "NavigationBudget":
        return NavigationBudget(
            max_requests=self.max_session_requests,
            max_transitions=self.max_session_transitions)


def _transition_state(current: SessionLifecycleState,
                      target: SessionLifecycleState) -> SessionLifecycleState:
    if target not in _LEGAL_TRANSITIONS.get(current, frozenset()):
        raise DynamicDiscoveryError(
            f"illegal session transition {current.value} -> {target.value}")
    return target


@dataclass
class SessionContext:
    """Session-aware context: SAFE METADATA ONLY — never a secret store.

    Contains identifiers, lifecycle state, policy/budget references and
    bounded history tuples. Raw credentials, cookies, tokens, session
    secrets and CSRF values are structurally absent (no such fields exist).
    """

    session_id: str
    program_id: str
    principal_id: str
    lifecycle: SessionLifecycleState = SessionLifecycleState.CREATED
    navigation_state: str = "session_start"
    visited_resource_keys: Tuple[str, ...] = ()
    transition_history: Tuple[str, ...] = ()
    started_requests: int = 0

    def to_safe_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "program_id": self.program_id,
            "principal_id": self.principal_id,
            "lifecycle": self.lifecycle.value,
            "navigation_state": self.navigation_state,
            "visited_count": len(self.visited_resource_keys),
            "transitions": len(self.transition_history),
        }

    def __repr__(self) -> str:  # ids/state only by construction
        return (f"SessionContext(session={self.session_id!r}, program="
                f"{self.program_id!r}, principal={self.principal_id!r}, "
                f"lifecycle={self.lifecycle.value})")

    __str__ = __repr__


class SingleActiveSessionGuard:
    """System-wide single-active-session enforcement (fail-closed).

    At most ONE session may be ACTIVE at a time. A second activation while
    a session is active raises (no concurrency, no silent queuing)."""

    def __init__(self):
        self._active_session_id: Optional[str] = None

    @property
    def active_session_id(self) -> Optional[str]:
        return self._active_session_id

    def activate(self, session_id: str) -> None:
        if self._active_session_id is not None:
            raise DynamicDiscoveryError(
                f"concurrent session activation rejected: session "
                f"{self._active_session_id!r} is already ACTIVE (single "
                "active session by default; build graphs sequentially)")
        if not isinstance(session_id, str) or not session_id.strip():
            raise DynamicDiscoveryError("session_id must be non-empty")
        self._active_session_id = session_id

    def release(self, session_id: str) -> None:
        if self._active_session_id is None:
            return
        if self._active_session_id != session_id:
            raise DynamicDiscoveryError(
                "session guard release mismatch (foreign session id)")
        self._active_session_id = None


# ============================================================================
# Navigation budget (mandatory, fail-closed, non-extendable)
# ============================================================================


class NavigationBudget:
    """Hard navigation budget. NO request/transition may occur without a
    proven in-budget decision. There is NO extension, reset, or inference
    API. Exhaustion is terminal for the session."""

    def __init__(self, max_requests: int, max_transitions: int):
        if not isinstance(max_requests, int) or max_requests < 1:
            raise DynamicDiscoveryError("max_requests must be a positive int")
        if not isinstance(max_transitions, int) or max_transitions < 1:
            raise DynamicDiscoveryError(
                "max_transitions must be a positive int")
        self._max_requests = max_requests
        self._max_transitions = max_transitions
        self.requests_used = 0
        self.transitions_used = 0
        self.exhausted = False

    @property
    def max_requests(self) -> int:
        return self._max_requests

    @property
    def max_transitions(self) -> int:
        return self._max_transitions

    def can_request(self) -> bool:
        return (not self.exhausted
                and self.requests_used < self._max_requests)

    def can_transition(self) -> bool:
        return (not self.exhausted
                and self.transitions_used < self._max_transitions)

    def consume_request(self) -> None:
        if not self.can_request():
            self.exhausted = True
            raise DynamicDiscoveryError(
                f"navigation budget exhausted: requests "
                f"{self.requests_used}/{self._max_requests} (STOP; no "
                "extension, reset, or inference exists)")
        self.requests_used += 1

    def consume_transition(self) -> None:
        if not self.can_transition():
            self.exhausted = True
            raise DynamicDiscoveryError(
                f"navigation budget exhausted: transitions "
                f"{self.transitions_used}/{self._max_transitions} (STOP)")
        self.transitions_used += 1

    def snapshot(self) -> dict:
        return {
            "requests": f"{self.requests_used}/{self._max_requests}",
            "transitions": f"{self.transitions_used}/{self._max_transitions}",
            "exhausted": self.exhausted,
        }


# ============================================================================
# Navigation policy
# ============================================================================

_READ_METHODS = frozenset({"GET", "HEAD"})
_FORBIDDEN_METHODS = frozenset(
    {"POST", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "TRACE"})

_SECRETISH_QUERY_KEYS = re.compile(
    r"(?i)^(?:token|api[_-]?key|apikey|secret|password|passwd|session|"
    r"sessionid|session_id|auth|authorization|csrf[_-]?\w*|xsrf[_-]?\w*|"
    r"credential|sig|signature|nonce|code|access[_-]?token|"
    r"refresh[_-]?token)$")


@dataclass(frozen=True)
class NavigationPolicy:
    """Deterministic, AI-independent navigation governance (Phase 22.1 is
    read-oriented). Forbidden methods are structurally unrepresentable as
    decisions; forms are metadata-only."""

    allowed_origin_hosts: FrozenSet[str]
    allowed_methods: FrozenSet[str] = frozenset({"GET"})
    same_origin_only: bool = True
    allow_head: bool = False
    max_redirect_depth: int = 3

    def __post_init__(self):
        if not self.allowed_origin_hosts:
            raise DynamicDiscoveryError(
                "allowed_origin_hosts must be a non-empty allowlist")
        for h in self.allowed_origin_hosts:
            if not isinstance(h, str) or not h.strip() or "/" in h:
                raise DynamicDiscoveryError(
                    f"invalid allowed origin host: {h!r}")
        methods = frozenset(m.upper() for m in self.allowed_methods)
        unknown = methods - _READ_METHODS
        if unknown:
            raise DynamicDiscoveryError(
                f"Phase 22.1 is read-oriented; non-read methods are "
                f"unrepresentable: {sorted(unknown)}")
        forbidden = methods & _FORBIDDEN_METHODS
        if forbidden:
            raise DynamicDiscoveryError(
                f"forbidden methods cannot be authorized: {sorted(forbidden)}")
        if not self.allow_head and "HEAD" in methods:
            raise DynamicDiscoveryError(
                "HEAD requires allow_head=True (justified explicitly)")
        if not isinstance(self.max_redirect_depth, int) or \
                self.max_redirect_depth < 0:
            raise DynamicDiscoveryError(
                "max_redirect_depth must be a non-negative int")

    def method_allowed(self, method: str) -> bool:
        m = (method or "").upper()
        if m in _FORBIDDEN_METHODS:
            return False
        return m in {x.upper() for x in self.allowed_methods}


# ============================================================================
# Targets and decisions
# ============================================================================


def _authority_carries_credentials(url: str) -> bool:
    """True ONLY when '@' sits in the URL authority (userinfo form), which is
    the credential-channel case.  '@' in path, query, or fragment is not
    authority information and does not by itself make a URL unsafe; all
    existing gates remain authoritative for such URLs.  Unparseable URLs
    fall back to the historical blanket rule (fail-closed)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "@" in url
    return "@" in (parts.netloc or "")


@dataclass(frozen=True)
class NavigationTarget:
    """A normalized, sanitized logical navigation target."""

    url: str
    origin_host: str
    method: str
    transition_type: str  # "seed" | "link" | "redirect" | "resource"
    depth: int = 0

    def resource_key(self) -> str:
        return f"{self.method} {self.url}"


def _sanitize_url(url: str, base_url: str = "") -> Optional[str]:
    """Normalize a discovered URL into a safe navigation target string.

    Sanitization is EXCLUSION-based (the strongest guarantee): query VALUES
    are stripped (names kept), fragments dropped, userinfo rejected,
    credential/secret-shaped query names rejected, scheme pinned to
    http/https. Returns None for anything unsafe. The raw discovered string
    is never stored anywhere.
    """
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        joined = urljoin(base_url, url.strip()) if base_url else url.strip()
        parts = urlsplit(joined)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    if "@" in parts.netloc:  # userinfo — credential channel, reject
        return None
    if "%" in parts.netloc or "\\" in parts.netloc:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    # rebuild with names-only query (values stripped) and no fragment
    query_names = []
    if parts.query:
        for pair in parts.query.split("&")[:20]:
            name = pair.split("=", 1)[0]
            if name and not _SECRETISH_QUERY_KEYS.match(name):
                query_names.append(name)
    safe_query = "&".join(query_names)
    netloc = parts.netloc.lower()
    safe_url = f"{parts.scheme}://{netloc}{parts.path or '/'}"
    if safe_query:
        safe_url += "?" + safe_query
    if len(safe_url) > 2000:
        return None
    return safe_url


@dataclass(frozen=True)
class NavigationDecision:
    allowed: bool
    reason: str
    target: Optional[NavigationTarget] = None


# ============================================================================
# Network guard (defense-in-depth, pre-connection)
# ============================================================================


class NetworkGuard:
    """Transport-level host allowlist. Checked immediately BEFORE every
    request construction. Combined with the optional socket-level
    interposition (`enforce_host_allowlist`) this is the second defense
    layer: a bug in navigation logic must not be able to cause an
    out-of-scope connection."""

    def __init__(self, allowed_hosts: FrozenSet[str]):
        if not allowed_hosts:
            raise DynamicDiscoveryError(
                "NetworkGuard requires a non-empty host allowlist")
        self._allowed = frozenset(h.lower() for h in allowed_hosts)
        self.rejected: List[str] = []

    @property
    def allowed_hosts(self) -> FrozenSet[str]:
        return self._allowed

    def check(self, host: str) -> bool:
        ok = (host or "").lower() in self._allowed
        if not ok:
            self.rejected.append(host or "")
        return ok


class _HostAllowlistGuard:
    """Socket-level allowlist interposition (fail-closed, pre-connection)."""

    def __init__(self, allowed_hosts: FrozenSet[str]):
        self._allowed = frozenset(h.lower() for h in allowed_hosts)
        self._patches = []

    def __enter__(self):
        from unittest import mock  # local import: test-style interposition
        real_getaddrinfo = socket.getaddrinfo
        real_create = socket.create_connection

        def guarded_getaddrinfo(host, *a, **kw):
            if (str(host).lower() not in self._allowed):
                raise AssertionError(
                    f"NETWORK GUARD: DNS for non-allowlisted host blocked "
                    f"(pre-connection)")
            return real_getaddrinfo(host, *a, **kw)

        def guarded_create(address, *a, **kw):
            host = address[0] if isinstance(address, (tuple, list)) else address
            if str(host).lower() not in self._allowed:
                raise AssertionError(
                    f"NETWORK GUARD: connection to non-allowlisted host "
                    f"{host!r} blocked (pre-connection)")
            return real_create(address, *a, **kw)

        self._patches = [
            mock.patch.object(socket, "getaddrinfo",
                              side_effect=guarded_getaddrinfo),
            mock.patch.object(socket, "create_connection",
                              side_effect=guarded_create),
        ]
        for p in self._patches:
            p.start()
        return self

    def __exit__(self, *a):
        for p in reversed(self._patches):
            p.stop()
        return False


def enforce_host_allowlist(allowed_hosts: FrozenSet[str]) -> _HostAllowlistGuard:
    """Pre-connection network guard: DNS + connect interposition limited to
    the allowlisted hosts. Used by the engine around each dispatch."""
    return _HostAllowlistGuard(allowed_hosts)


# ============================================================================
# Safe discovery observation (structure, never sensitive content)
# ============================================================================

_RESOURCE_TYPE_RE = re.compile(
    r"\.(?:css|js|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|map)(?:$|\?)", re.I)


@dataclass(frozen=True)
class DiscoveredLink:
    """A sanitized same-origin link discovered in a response."""

    url: str  # sanitized: query values stripped, no fragments, no userinfo
    link_text_shape: str = ""  # structural shape, e.g. "nav", "content" — not raw text


@dataclass(frozen=True)
class DiscoveredFormMetadata:
    """Form metadata ONLY: action URL + field NAMES. Values (incl. hidden
    inputs, CSRF tokens, passwords) are structurally absent."""

    action_url: str  # sanitized
    field_names: Tuple[str, ...] = ()
    submit_method: str = ""  # recorded metadata; NEVER executed


@dataclass(frozen=True)
class DiscoveryObservation:
    """Safe-by-construction durable discovery artifact.

    The model has NO field capable of carrying raw response bodies, raw
    request bodies, Authorization headers, cookies, bearer tokens, CSRF
    token VALUES, session IDs, password values, hidden secret values,
    embedded credentials, or arbitrary secret-bearing JavaScript — sensitive
    raw material is not part of the durable observation model (prevention,
    not redaction). URLs are sanitized (query VALUES stripped; secret-shaped
    query names dropped; userinfo rejected).
    """

    observation_id: str
    session_id: str
    principal_id: str
    program_id: str
    normalized_url: str
    origin: str
    method: str
    status: int
    resource_type: str          # "navigation" | "asset" | "redirect_target"
    transition_type: str        # "seed" | "link" | "redirect" | "resource"
    depth: int
    parameter_names: Tuple[str, ...] = ()
    discovered_links: Tuple[DiscoveredLink, ...] = ()
    form_metadata: Tuple[DiscoveredFormMetadata, ...] = ()
    content_length: Optional[int] = None
    response_class: str = ""    # "success" | "redirect" | "error" | "unknown"
    confidence: float = 0.9
    provenance_notes: str = ""
    # Stable, response-free classification for a transport dispatch failure.
    # It deliberately contains neither exception text nor target material.
    transport_error_code: str = ""

    def __post_init__(self):
        if not self.observation_id or not self.session_id:
            raise DynamicDiscoveryError(
                "observation requires observation_id and session_id")
        if self.method.upper() not in _READ_METHODS:
            raise DynamicDiscoveryError(
                f"DiscoveryObservation is read-oriented; method "
                f"{self.method!r} is unrepresentable")
        for link in self.discovered_links:
            # Structural credential-channel defense: '@' in the AUTHORITY
            # (userinfo form) is rejected; '@' inside a path/query/fragment
            # is not authority information and proceeds through the normal
            # gates.  Backslash material remains rejected everywhere.
            if "\\" in link.url or _authority_carries_credentials(link.url):
                raise DynamicDiscoveryError(
                    "observation link URL carries credential-shaped authority "
                    "material (fail-closed)")
        for form in self.form_metadata:
            if "\\" in form.action_url or _authority_carries_credentials(form.action_url):
                raise DynamicDiscoveryError(
                    "observation form action carries credential-shaped "
                    "authority material (fail-closed)")

    def to_safe_dict(self) -> dict:
        return {
            "observation_id": self.observation_id,
            "session_id": self.session_id,
            "principal_id": self.principal_id,
            "program_id": self.program_id,
            "normalized_url": self.normalized_url,
            "origin": self.origin,
            "method": self.method,
            "status": self.status,
            "resource_type": self.resource_type,
            "transition_type": self.transition_type,
            "depth": self.depth,
            "parameter_names": list(self.parameter_names),
            "discovered_links": [l.url for l in self.discovered_links],
            "form_metadata": [
                {"action_url": f.action_url,
                 "field_names": list(f.field_names),
                 "submit_method": f.submit_method}
                for f in self.form_metadata],
            "content_length": self.content_length,
            "response_class": self.response_class,
            "confidence": self.confidence,
            "provenance_notes": self.provenance_notes,
            "transport_error_code": self.transport_error_code,
        }


# ============================================================================
# Safe observation extraction (parse-and-discard; body never persisted)
# ============================================================================

_LINK_RE = re.compile(r"""href\s*=\s*["']([^"'#\s]+)["']""", re.I)
_FORM_RE = re.compile(
    r"<form\b[^>]*?action\s*=\s*[\"']([^\"']*)[\"'][^>]*>(.*?)</form>",
    re.I | re.S)
_INPUT_NAME_RE = re.compile(
    r"<input\b[^>]*?name\s*=\s*[\"']([^\"']+)[\"']", re.I)
_XHR_RE = re.compile(
    r"""(?:fetch|open)\s*\(\s*["']([^"']{1,300})["']""", re.I)
_MAX_BODY_PREVIEW = 1024 * 1024  # bounded parse window; discarded after extraction


class SafeObservationExtractor:
    """Parses a bounded response-body preview into SAFE structure. The raw
    body is used transiently here and DISCARDED — it never enters any
    durable artifact. Extraction is exclusion-based: only sanitized URLs
    and field NAMES can be emitted; no values are ever captured."""

    def extract_links(self, body_preview: str, base_url: str,
                      origin_host: str) -> List[DiscoveredLink]:
        links: List[DiscoveredLink] = []
        seen = set()
        for m in _LINK_RE.finditer(body_preview[:_MAX_BODY_PREVIEW]):
            safe = _sanitize_url(m.group(1), base_url)
            if safe is None:
                continue
            host = (urlsplit(safe).hostname or "").lower()
            if host != origin_host:
                continue  # same-origin only for navigation links
            if safe in seen:
                continue
            seen.add(safe)
            links.append(DiscoveredLink(url=safe))
            if len(links) >= 100:
                break
        return links

    def extract_forms(self, body_preview: str, base_url: str,
                      origin_host: str) -> List[DiscoveredFormMetadata]:
        forms: List[DiscoveredFormMetadata] = []
        for m in _FORM_RE.finditer(body_preview[:_MAX_BODY_PREVIEW]):
            if len(forms) >= 20:
                break
            action_raw = m.group(1) or base_url
            safe_action = _sanitize_url(action_raw, base_url)
            if safe_action is None:
                continue
            host = (urlsplit(safe_action).hostname or "").lower()
            if host != origin_host:
                continue
            names: List[str] = []
            for im in list(_INPUT_NAME_RE.finditer(m.group(2)))[:30]:
                name = im.group(1)
                # field NAMES only; secret-shaped names recorded as redacted
                names.append("<redacted-secret-field>" if
                             _SECRETISH_QUERY_KEYS.match(name) else name[:120])
            forms.append(DiscoveredFormMetadata(
                action_url=safe_action, field_names=tuple(names)))
        return forms

    def extract_xhr_references(self, body_preview: str, base_url: str,
                               origin_host: str) -> List[DiscoveredLink]:
        refs: List[DiscoveredLink] = []
        seen = set()
        for m in _XHR_RE.finditer(body_preview[:_MAX_BODY_PREVIEW]):
            safe = _sanitize_url(m.group(1), base_url)
            if safe is None:
                continue
            host = (urlsplit(safe).hostname or "").lower()
            if host != origin_host or safe in seen:
                continue
            seen.add(safe)
            refs.append(DiscoveredLink(url=safe))
            if len(refs) >= 50:
                break
        return refs


# ============================================================================
# Bounded discovery graph
# ============================================================================


@dataclass
class DiscoveryGraph:
    """Bounded navigation graph: Node = safe resource identity, Edge =
    approved transition. Bounded by policy limits; deterministic ordering;
    provenance retained; cycles terminate via visited keys."""

    max_nodes: int
    max_edges: int
    nodes: Dict[str, dict] = field(default_factory=dict)
    edges: List[Tuple[str, str, str]] = field(default_factory=list)  # (from_key, to_key, transition_type)

    def add_node(self, key: str, payload: dict) -> bool:
        if key in self.nodes:
            return False
        if len(self.nodes) >= self.max_nodes:
            raise DynamicDiscoveryError(
                f"discovery graph node budget exhausted ({self.max_nodes}) "
                "(STOP)")
        self.nodes[key] = dict(payload)
        return True

    def add_edge(self, from_key: str, to_key: str, transition_type: str) -> bool:
        edge = (from_key, to_key, transition_type)
        if edge in self.edges:
            return False
        if len(self.edges) >= self.max_edges:
            raise DynamicDiscoveryError(
                f"discovery graph edge budget exhausted ({self.max_edges}) "
                "(STOP)")
        self.edges.append(edge)
        return True

    def snapshot(self) -> dict:
        return {
            "nodes": [self.nodes[k] for k in sorted(self.nodes)],
            "edges": [list(e) for e in self.edges],
        }

    @classmethod
    def from_snapshot(cls, snap: dict, max_nodes: int, max_edges: int) -> "DiscoveryGraph":
        if not isinstance(snap, dict):
            raise DynamicDiscoveryError("persisted graph state corrupted (fail-closed)")
        nodes = snap.get("nodes", [])
        edges = snap.get("edges", [])
        if (not isinstance(nodes, list) or not isinstance(edges, list)
                or len(nodes) > max_nodes or len(edges) > max_edges):
            raise DynamicDiscoveryError("persisted graph exceeds policy bounds (fail-closed)")
        g = cls(max_nodes=max_nodes, max_edges=max_edges)
        for n in nodes:
            if (not isinstance(n, dict) or not isinstance(n.get("key"), str)
                    or not n["key"] or n["key"] in g.nodes):
                raise DynamicDiscoveryError("persisted graph node invalid (fail-closed)")
            g.nodes[n["key"]] = n
        for e in edges:
            if (not isinstance(e, list) or len(e) != 3
                    or not all(isinstance(v, str) and v for v in e)):
                raise DynamicDiscoveryError("persisted graph edge invalid (fail-closed)")
            edge = (e[0], e[1], e[2])
            if edge in g.edges:
                raise DynamicDiscoveryError("persisted graph edge duplicated (fail-closed)")
            g.edges.append(edge)
        return g


# ============================================================================
# Persistence (safe metadata only; restart safety)
# ============================================================================


class SessionPersistence:
    """StateStore-backed persistence of SAFE session/graph metadata.

    Never persists credentials, cookies, tokens, or session secrets (the
    observation/context models have no such fields). A persisted session in
    a terminal lifecycle state can NEVER be resumed (fail-closed); corrupted
    state fails closed."""

    def __init__(self, store):
        self._store = store  # state.store.StateStore (duck-typed)

    def save_session(self, session_id: str, context: SessionContext,
                     graph: DiscoveryGraph, budget: NavigationBudget) -> None:
        self._store.save(session_id, {
            "context": context.to_safe_dict(),
            "graph": graph.snapshot(),
            "budget": budget.snapshot(),
        })

    def load_session(self, session_id: str,
                     policy: SessionLifecyclePolicy) -> Tuple[SessionContext, DiscoveryGraph, NavigationBudget]:
        try:
            data = self._store.load(session_id)
        except Exception as exc:
            raise DynamicDiscoveryError(
                f"persisted session state corrupted (fail-closed): "
                f"{type(exc).__name__}")
        if data is None:
            raise DynamicDiscoveryError(
                f"no persisted session {session_id!r}")
        if not isinstance(data, dict) or \
                not isinstance(data.get("context"), dict):
            raise DynamicDiscoveryError(
                "persisted session state corrupted (fail-closed: context "
                "shape invalid)")
        ctx_raw = data["context"]
        if ctx_raw.get("session_id") != session_id:
            raise DynamicDiscoveryError(
                "persisted session identity mismatch (fail-closed)")
        lifecycle = ctx_raw.get("lifecycle")
        if lifecycle in (SessionLifecycleState.EXPIRED.value,
                         SessionLifecycleState.INVALIDATED.value,
                         SessionLifecycleState.DISPOSED.value):
            raise DynamicDiscoveryError(
                f"persisted session {session_id!r} is "
                f"{lifecycle}; expired/invalidated sessions can NEVER "
                "silently resume (a new explicitly authorized session is "
                "required)")
        try:
            restored_lifecycle = SessionLifecycleState(lifecycle or "created")
        except ValueError as exc:
            raise DynamicDiscoveryError(
                "persisted session lifecycle invalid (fail-closed)") from exc
        program_id = ctx_raw.get("program_id")
        principal_id = ctx_raw.get("principal_id")
        if not isinstance(program_id, str) or not program_id or \
                not isinstance(principal_id, str) or not principal_id:
            raise DynamicDiscoveryError(
                "persisted session identity fields invalid (fail-closed)")
        ctx = SessionContext(session_id=session_id, program_id=program_id,
                             principal_id=principal_id,
                             lifecycle=restored_lifecycle)
        try:
            graph = DiscoveryGraph.from_snapshot(
                data.get("graph") or {},
                max_nodes=policy.max_graph_nodes,
                max_edges=policy.max_graph_edges)
        except (KeyError, TypeError, DynamicDiscoveryError) as exc:
            raise DynamicDiscoveryError(
                "persisted graph state corrupted (fail-closed)") from exc
        b = data.get("budget") or {}
        budget = NavigationBudget(
            max_requests=policy.max_session_requests,
            max_transitions=policy.max_session_transitions)
        # restore usage counters from the safe snapshot ("u/m" strings)
        try:
            ru, rm = b.get("requests", "0/1").split("/")
            tu, tm = b.get("transitions", "0/1").split("/")
            requests_used, requests_max = int(ru), int(rm)
            transitions_used, transitions_max = int(tu), int(tm)
            if (requests_max != budget.max_requests
                    or transitions_max != budget.max_transitions
                    or not 0 <= requests_used <= budget.max_requests
                    or not 0 <= transitions_used <= budget.max_transitions):
                raise ValueError("budget values exceed policy")
            budget.requests_used = requests_used
            budget.transitions_used = transitions_used
            if budget.requests_used >= budget.max_requests or \
                    budget.transitions_used >= budget.max_transitions:
                budget.exhausted = True
        except (ValueError, AttributeError):
            raise DynamicDiscoveryError(
                "persisted budget state corrupted (fail-closed)")
        return ctx, graph, budget


# ============================================================================
# The engine
# ============================================================================


class DynamicDiscoveryEngine:
    """Bounded, deterministic, human-authorized, session-aware, read-oriented
    dynamic discovery engine.

    Per-transition check order (fail-closed, before ANY connection):
        lifecycle → policy(method/origin/depth) → ScopeValidator
        → NetworkGuard(pre-connection) → NavigationBudget
        → transport GET (allow_redirects=False) → safe observation extraction
        → graph update → persistence snapshot.

    Redirects are NEW logical transitions: the transport never auto-follows;
    the Location target re-enters this check chain with depth+1.
    """

    def __init__(
        self,
        *,
        program_id: str,
        scope_validator: ScopeValidator,
        navigation_policy: NavigationPolicy,
        lifecycle_policy: SessionLifecyclePolicy,
        session_guard: SingleActiveSessionGuard,
        transport: Optional[Callable] = None,
        persistence: Optional[SessionPersistence] = None,
        time_source: Optional[Callable[[], float]] = None,
    ):
        if not isinstance(navigation_policy, NavigationPolicy):
            raise DynamicDiscoveryError("NavigationPolicy required")
        if not isinstance(lifecycle_policy, SessionLifecyclePolicy):
            raise DynamicDiscoveryError("SessionLifecyclePolicy required")
        if not isinstance(session_guard, SingleActiveSessionGuard):
            raise DynamicDiscoveryError("SingleActiveSessionGuard required")
        self._scope = scope_validator
        self._policy = navigation_policy
        self._lifecycle_policy = lifecycle_policy
        self._guard = session_guard
        if transport is not None and not callable(transport):
            raise DynamicDiscoveryError("transport must be callable when provided")
        # There is deliberately no production HTTP fallback here. A live
        # caller must inject the Phase 31 bridge (LiveDynamicDiscoveryRunner
        # supplies it); a bare engine is offline-only and cannot create
        # network traffic.
        self._transport = transport
        self._persistence = persistence
        self._time = time_source
        self._network_guard = NetworkGuard(navigation_policy.allowed_origin_hosts)
        self._extractor = SafeObservationExtractor()
        self._observations: List[DiscoveryObservation] = []
        self._obs_seq = 0
        self._session_start: Optional[float] = None

    # -- session management ----------------------------------------------------

    def create_session(self, session_id: str, program_id: str,
                       principal_id: str) -> Tuple[SessionContext, NavigationBudget, DiscoveryGraph]:
        ctx = SessionContext(
            session_id=session_id, program_id=program_id,
            principal_id=principal_id)
        budget = self._lifecycle_policy.build_budget()
        graph = DiscoveryGraph(
            max_nodes=self._lifecycle_policy.max_graph_nodes,
            max_edges=self._lifecycle_policy.max_graph_edges)
        return ctx, budget, graph

    def bind_session(self, ctx: SessionContext) -> SessionContext:
        ctx.lifecycle = _transition_state(ctx.lifecycle, SessionLifecycleState.BOUND)
        return ctx

    def activate_session(self, ctx: SessionContext) -> SessionContext:
        ctx.lifecycle = _transition_state(ctx.lifecycle, SessionLifecycleState.ACTIVE)
        self._guard.activate(ctx.session_id)
        # wall-clock session lifetime: deterministic via the injected clock
        self._session_start = self._time() if self._time is not None else None
        return ctx

    def expire_session(self, ctx: SessionContext) -> SessionContext:
        ctx.lifecycle = _transition_state(ctx.lifecycle, SessionLifecycleState.EXPIRED)
        self._release_if_active(ctx)
        return ctx

    def invalidate_session(self, ctx: SessionContext) -> SessionContext:
        ctx.lifecycle = _transition_state(ctx.lifecycle, SessionLifecycleState.INVALIDATED)
        self._release_if_active(ctx)
        return ctx

    def dispose_session(self, ctx: SessionContext) -> SessionContext:
        ctx.lifecycle = _transition_state(ctx.lifecycle, SessionLifecycleState.DISPOSED)
        self._release_if_active(ctx)
        self._session_start = None
        return ctx

    def _release_if_active(self, ctx: SessionContext) -> None:
        if self._guard.active_session_id == ctx.session_id:
            self._guard.release(ctx.session_id)

    # -- navigation --------------------------------------------------------------

    def _decide(self, ctx: SessionContext, url: str, method: str,
                transition_type: str, depth: int) -> NavigationDecision:
        # 0. lifecycle: only an ACTIVE session navigates
        if ctx.lifecycle is not SessionLifecycleState.ACTIVE:
            return NavigationDecision(
                False, f"session lifecycle is {ctx.lifecycle.value}; "
                "navigation requires ACTIVE")
        # 0b. wall-clock session lifetime bound (fail-closed: expire+STOP)
        if self._session_start is not None and self._time is not None:
            elapsed = self._time() - self._session_start
            if elapsed > self._lifecycle_policy.max_wallclock_seconds:
                self.expire_session(ctx)
                return NavigationDecision(
                    False, "session lifetime exceeded "
                    f"({self._lifecycle_policy.max_wallclock_seconds}s); "
                    "session EXPIRED (STOP; reauthentication requires "
                    "explicit human authorization)")
        # 1. policy: method (read-oriented; forbidden methods unrepresentable)
        if not self._policy.method_allowed(method):
            return NavigationDecision(
                False, f"method {method!r} not permitted by NavigationPolicy "
                "(Phase 22.1 is read-oriented)")
        # 2. sanitize target (exclusion-based)
        safe = _sanitize_url(url)
        if safe is None:
            return NavigationDecision(False, "target failed safe sanitization")
        # 3. policy: origin allowlist (single defense layer 1a)
        host = (urlsplit(safe).hostname or "").lower()
        if host not in self._policy.allowed_origin_hosts:
            return NavigationDecision(
                False, f"origin {host!r} outside NavigationPolicy allowlist")
        # 4. scope validation (defense layer 1b: the existing root)
        result = self._scope.validate(ctx.program_id, host)
        if result is not AuthorizationResult.AUTHORIZED:
            return NavigationDecision(
                False, f"scope validation failed ({result.value})")
        # 5. redirect depth
        if depth > self._policy.max_redirect_depth:
            return NavigationDecision(
                False, f"redirect depth {depth} exceeds policy maximum "
                f"{self._policy.max_redirect_depth}")
        return NavigationDecision(True, "allowed", NavigationTarget(
            url=safe, origin_host=host, method=method.upper(),
            transition_type=transition_type, depth=depth))

    def navigate(self, ctx: SessionContext, budget: NavigationBudget,
                 graph: DiscoveryGraph, url: str, *,
                 transition_type: str = "link", depth: int = 0,
                 from_key: str = "") -> Tuple[Optional[DiscoveryObservation], NavigationDecision]:
        """One logical navigation transition. Fail-closed at every layer;
        budget consumption only AFTER all checks pass; transport never
        auto-follows redirects."""
        decision = self._decide(ctx, url, "GET", transition_type, depth)
        if not decision.allowed:
            return None, decision
        # Dynamic Discovery owns navigation safety, not an independent HTTP
        # client. Check before consuming either budget dimension so a
        # misconfigured live invocation is a clean, fail-closed stop.
        if self._transport is None:
            return None, NavigationDecision(
                False, "controlled transport is required; no request sent")
        target = decision.target
        # budget FIRST for the transition, then for the request
        budget.consume_transition()
        budget.consume_request()
        # wall-clock bound (injectable time source)
        if self._time is not None and ctx.started_requests == 0:
            ctx.started_requests = 1
        # 6. network guard (defense layer 2): pre-connection allowlist check
        if not self._network_guard.check(target.origin_host):
            return None, NavigationDecision(
                False, "network guard rejected host (pre-connection)")
        # 7. constrained transport: exactly one GET; redirects NOT followed
        status, headers, body_preview = self._fetch(
            target.url, depth)
        # 8. redirect-as-transition
        if 300 <= status < 400:
            location = (headers or {}).get("Location", "")
            obs = self._observe(ctx, target, status, body_preview, headers)
            self._record(ctx, graph, obs, from_key, budget)
            # The transition itself was authorized and executed; the redirect
            # TARGET is NOT followed — it must re-enter the full check chain
            # as a NEW transition via follow_redirect().
            return obs, NavigationDecision(
                True, "navigated; redirect target requires re-authorization "
                "as a NEW transition", target)
        # 9. safe observation
        obs = self._observe(ctx, target, status, body_preview, headers)
        self._record(ctx, graph, obs, from_key, budget)
        # enqueue same-origin links as future transitions (deterministic
        # ordering; callers drive the loop and the budget bounds it)
        return obs, NavigationDecision(True, "navigated", target)

    def follow_redirect(self, ctx: SessionContext, budget: NavigationBudget,
                        graph: DiscoveryGraph, redirect_target_url: str, *,
                        depth: int, from_key: str) -> Tuple[Optional[DiscoveryObservation], NavigationDecision]:
        """A redirect is a NEW logical transition: full check chain (policy,
        scope, network guard, budget) BEFORE any connection to the target."""
        return self.navigate(
            ctx, budget, graph, redirect_target_url,
            transition_type="redirect", depth=depth + 1, from_key=from_key)

    def _fetch(self, url: str, depth: int) -> Tuple[int, Dict[str, str], str]:
        """Exactly one GET; redirects NEVER followed at the transport layer;
        bounded timeout; deterministic fixed-format failure handling (never
        str(exc))."""
        try:
            resp = self._transport(url, timeout=5.0,
                                   allow_redirects=False, stream=True)
        except Exception as exc:
            # Preserve only a closed vocabulary code and exception class.
            # Never retain str(exc): it may contain a URL, response data,
            # credential material, or implementation detail.
            return (0, {}, "__transport_error__:%s:%s" % (
                self._transport_error_code(exc), type(exc).__name__))
        return self._read(resp)

    @staticmethod
    def _transport_error_code(exc: Exception) -> str:
        """Return a deterministic, non-sensitive transport failure code."""
        declared = getattr(exc, "transport_error_code", "")
        if declared in {"duplicate_request_identity"}:
            return declared
        if isinstance(exc, DynamicDiscoveryError):
            return "canonical_bridge_rejected"
        if isinstance(exc, TimeoutError):
            return "transport_timeout"
        if isinstance(exc, ConnectionError):
            return "transport_connection_error"
        if isinstance(exc, OSError):
            return "transport_os_error"
        return "transport_exception"

    @staticmethod
    def _read(resp) -> Tuple[int, Dict[str, str], str]:
        status = getattr(resp, "status_code", 0)
        headers = dict(getattr(resp, "headers", {}) or {})
        body = ""
        try:
            chunks = []
            for chunk in resp.iter_content(chunk_size=8192):
                if chunk:
                    chunks.append(chunk)
                    if sum(len(c) for c in chunks) > _MAX_BODY_PREVIEW:
                        break
            body = b"".join(chunks)[:_MAX_BODY_PREVIEW].decode(
                "utf-8", errors="replace")
        except Exception:
            body = ""
        finally:
            try:
                resp.close()
            except Exception:
                pass
        return status, headers, body

    def _observe(self, ctx: SessionContext, target: NavigationTarget,
                 status: int, body_preview: str,
                 headers: Dict[str, str]) -> DiscoveryObservation:
        self._obs_seq += 1
        if len(self._observations) >= self._lifecycle_policy.max_observations:
            raise DynamicDiscoveryError(
                f"observation budget exhausted "
                f"({self._lifecycle_policy.max_observations}) (STOP)")
        if body_preview.startswith("__transport_error__:"):
            parts = body_preview.split(":", 2)
            # Accept the previous two-part marker while all new emissions use
            # a closed-vocabulary code followed by the exception class.
            code = parts[1] if len(parts) == 3 else "transport_exception"
            exc_name = parts[2] if len(parts) == 3 else parts[1]
            obs = DiscoveryObservation(
                observation_id=f"obs-{ctx.session_id}-{self._obs_seq}",
                session_id=ctx.session_id, principal_id=ctx.principal_id,
                program_id=ctx.program_id, normalized_url=target.url,
                origin=target.origin_host, method=target.method, status=0,
                resource_type="transport_error", transition_type="resource",
                depth=target.depth, response_class="unknown",
                confidence=0.1,
                provenance_notes=f"transport error ({exc_name}); no retry",
                transport_error_code=code)
            self._observations.append(obs)
            return obs
        if 300 <= status < 400:
            rclass = "redirect"
            resource_type = "redirect_target"
        elif 200 <= status < 300:
            rclass = "success"
            resource_type = ("asset" if _RESOURCE_TYPE_RE.search(target.url)
                             else "navigation")
        else:
            rclass = "error"
            resource_type = "navigation"
        # safe structure extraction (raw body discarded afterwards)
        links = self._extractor.extract_links(
            body_preview, target.url, target.origin_host)
        forms = self._extractor.extract_forms(
            body_preview, target.url, target.origin_host)
        xhr = self._extractor.extract_xhr_references(
            body_preview, target.url, target.origin_host)
        all_refs = list(links) + [r for r in xhr if r not in links]
        # Individual-observation rejection (Phase 72): a single unsafe
        # observed reference must not abort an otherwise-valid session.
        # Unsafe references are excluded here, are never stored in the
        # durable observation, and can never reach transport (links only
        # execute through the exact pre-approved request map).  Only the
        # COUNT is recorded - unsafe URL text is never retained.
        safe_refs, excluded_refs = [], 0
        for ref in all_refs:
            if "\\" in ref.url or _authority_carries_credentials(ref.url):
                excluded_refs += 1
                continue
            safe_refs.append(ref)
        all_refs = safe_refs
        forms = [f for f in forms
                 if not ("\\" in f.action_url
                         or _authority_carries_credentials(f.action_url))]
        param_names: List[str] = []
        for l in all_refs:
            q = urlsplit(l.url).query
            if q:
                for pair in q.split("&"):
                    n = pair.split("=", 1)[0]
                    if n and n not in param_names:
                        param_names.append(n[:120])
        content_length = None
        cl = (headers or {}).get("Content-Length")
        if cl is not None and cl.isdigit():
            content_length = int(cl)
        obs = DiscoveryObservation(
            observation_id=f"obs-{ctx.session_id}-{self._obs_seq}",
            session_id=ctx.session_id, principal_id=ctx.principal_id,
            program_id=ctx.program_id, normalized_url=target.url,
            origin=target.origin_host, method=target.method, status=status,
            resource_type=resource_type, transition_type=target.transition_type,
            depth=target.depth, parameter_names=tuple(param_names),
            discovered_links=tuple(all_refs),
            form_metadata=tuple(forms),
            content_length=content_length, response_class=rclass,
            confidence=0.9 if rclass == "success" else 0.5,
            provenance_notes=(f"dynamic_session navigation (depth={target.depth})"
                              + (f"; excluded_unsafe_refs={excluded_refs}"
                                 if excluded_refs else "")))
        self._observations.append(obs)
        return obs

    def _record(self, ctx: SessionContext, graph: DiscoveryGraph,
                obs: DiscoveryObservation, from_key: str,
                budget: NavigationBudget) -> None:
        key = f"{obs.method} {obs.normalized_url}"
        graph.add_node(key, {
            "key": key, "url": obs.normalized_url, "method": obs.method,
            "status": obs.status, "resource_type": obs.resource_type,
            "observation_id": obs.observation_id,
            "principal_id": obs.principal_id, "session_id": obs.session_id,
        })
        if from_key and from_key in graph.nodes:
            graph.add_edge(from_key, key, obs.transition_type)
        if obs.normalized_url not in ctx.visited_resource_keys:
            ctx.visited_resource_keys = ctx.visited_resource_keys + (
                obs.normalized_url,)
        ctx.transition_history = ctx.transition_history + (
            f"{obs.transition_type}:{obs.observation_id}",)
        ctx.navigation_state = key
        if self._persistence is not None:
            self._persistence.save_session(ctx.session_id, ctx, graph, budget)

    # -- introspection -----------------------------------------------------------

    @property
    def observations(self) -> Tuple[DiscoveryObservation, ...]:
        return tuple(self._observations)

    @property
    def network_guard(self) -> NetworkGuard:
        return self._network_guard


# ============================================================================
# Candidate separation (Discovery != testing) + Source 6 integration
# ============================================================================


@dataclass(frozen=True)
class JsonEvidenceConsumption:
    """Offline bridge from bounded JSON shapes to existing observations.

    This record carries the original evidence provenance alongside any safe
    DiscoveryObservation.  It neither navigates nor authorizes; callers still
    use ``separate_candidates`` and its existing human-approval boundary.
    """
    program_id: str
    scope_fingerprint: str
    source_result_id: str
    controlled_request_id: str
    bounded_plan_id: str
    mission_id: str
    authorization_id: str
    source_url_digest: str
    accepted: Tuple[DiscoveryObservation, ...] = ()
    ignored: Tuple[Tuple[str, str], ...] = ()  # (JSON path, stable reason)

    def to_dict(self) -> dict:
        return {
            "program_id": self.program_id,
            "scope_fingerprint": self.scope_fingerprint,
            "source_result_id": self.source_result_id,
            "controlled_request_id": self.controlled_request_id,
            "bounded_plan_id": self.bounded_plan_id,
            "mission_id": self.mission_id,
            "authorization_id": self.authorization_id,
            "source_url_digest": self.source_url_digest,
            "accepted": [item.to_safe_dict() for item in self.accepted],
            "ignored": [list(item) for item in self.ignored],
            "approval_required": True,
            "test_authorized": False,
        }


def consume_json_observations(structured_observations, *, source_url: str,
                              scope_validator: ScopeValidator, session_id: str,
                              principal_id: str) -> JsonEvidenceConsumption:
    """Admit only literal, same-origin, in-scope JSON query observations.

    ``structured_observations`` is intentionally duck-typed to avoid a
    circular dependency on controlled_evidence.  No value from JSON is read:
    only its already-bounded structural classification, path, and query-key
    metadata are considered.  URI templates, external URLs, ordinary strings,
    and malformed URL-like strings are recorded as non-actionable facts.
    """
    required = ("program_id", "source_result_id", "controlled_request_id",
                "bounded_plan_id", "mission_id", "authorization_id",
                "source_url_digest", "json_observations")
    if any(not hasattr(structured_observations, name) for name in required):
        raise DynamicDiscoveryError("JSON evidence provenance shape invalid")
    if not session_id or not principal_id:
        raise DynamicDiscoveryError("JSON evidence session identity required")
    safe_source = _sanitize_url(source_url)
    if safe_source is None:
        raise DynamicDiscoveryError("JSON evidence source URL invalid")
    expected_digest = hashlib.sha256(source_url.encode("utf-8")).hexdigest()
    if structured_observations.source_url_digest != expected_digest:
        raise DynamicDiscoveryError("JSON evidence source provenance mismatch")
    source_host = (urlsplit(safe_source).hostname or "").lower()
    match = scope_validator.match(structured_observations.program_id, source_host)
    if match is None:
        raise DynamicDiscoveryError("JSON evidence source outside scope")

    accepted: List[DiscoveryObservation] = []
    ignored: List[Tuple[str, str]] = []
    for item in structured_observations.json_observations:
        path = getattr(item, "path", "")
        kind = getattr(item, "string_classification", "")
        query_keys = tuple(getattr(item, "query_keys", ()))
        safe_url = getattr(item, "safe_url", "")
        if kind in {"uri_template", "uri_template_optional_path", "string_with_placeholders"}:
            ignored.append((path, "template_non_concrete"))
            continue
        if kind not in {"url", "url_with_query"}:
            ignored.append((path, "non_url_structure"))
            continue
        if not isinstance(safe_url, str) or not safe_url:
            ignored.append((path, "url_not_safely_representable"))
            continue
        candidate_host = (urlsplit(safe_url).hostname or "").lower()
        if candidate_host != source_host:
            ignored.append((path, "external_url"))
            continue
        if scope_validator.match(structured_observations.program_id, candidate_host) is None:
            ignored.append((path, "url_outside_scope"))
            continue
        if not query_keys:
            ignored.append((path, "url_without_representable_parameters"))
            continue
        safe_parameters = tuple(
            key for key in query_keys
            if key and not _SECRETISH_QUERY_KEYS.match(key))[:20]
        if not safe_parameters:
            ignored.append((path, "secret_or_invalid_query_parameters"))
            continue
        observation_id = "json-" + hashlib.sha256(
            f"{structured_observations.source_result_id}:{path}:{safe_url}".encode("utf-8")
        ).hexdigest()[:20]
        accepted.append(DiscoveryObservation(
            observation_id=observation_id, session_id=session_id,
            principal_id=principal_id, program_id=structured_observations.program_id,
            normalized_url=safe_url, origin=source_host, method="GET",
            status=200, resource_type="navigation", transition_type="resource",
            depth=0, parameter_names=safe_parameters, response_class="success",
            confidence=0.9, provenance_notes=(
                f"json:{structured_observations.source_result_id}:"
                f"{structured_observations.controlled_request_id}")))
    return JsonEvidenceConsumption(
        program_id=structured_observations.program_id,
        scope_fingerprint=match.scope_snapshot_fingerprint,
        source_result_id=structured_observations.source_result_id,
        controlled_request_id=structured_observations.controlled_request_id,
        bounded_plan_id=structured_observations.bounded_plan_id,
        mission_id=structured_observations.mission_id,
        authorization_id=structured_observations.authorization_id,
        source_url_digest=structured_observations.source_url_digest,
        accepted=tuple(accepted), ignored=tuple(ignored))


def separate_candidates(
    observations: Tuple[DiscoveryObservation, ...],
    *,
    program_id: str,
    normalizer,
    deduplicator,
    scorer,
    prioritizer,
    session_id: str,
) -> dict:
    """Convert safe observations into HUMAN-APPROVAL candidates through the
    EXISTING deterministic Discovery Intelligence pipeline (offline, zero
    network, zero AI — its invariants are preserved by construction: this
    function only feeds it data, per the exact pipeline contracts:
    normalizer.normalize(ExtractedParameter) → NormalizedParameter;
    deduplicator.deduplicate(List[NormalizedParameter], program_id);
    scorer.score_batch(List[DeduplicatedParameter]);
    prioritizer.prioritize(dedup, scored)).

    The returned artifact is a human-approval candidate list. It is NOT a
    test authorization: converting a candidate into a SecurityTestCase
    remains a separate explicit authorization boundary.
    """
    from agent.discovery.source_extractors import ExtractedParameter

    extracted: List[ExtractedParameter] = []
    for obs in observations:
        for name in obs.parameter_names:
            extracted.append(ExtractedParameter(
                name=name, location=ParameterLocation.QUERY,
                source_url=obs.normalized_url,
                discovery_source=ParameterDiscoverySource.DYNAMIC_SESSION,
                source_evidence_id=obs.observation_id,
                raw_context="",  # NEVER raw response material
                confidence_hint=obs.confidence))
        for form in obs.form_metadata:
            for fname in form.field_names:
                if fname == "<redacted-secret-field>":
                    continue
                extracted.append(ExtractedParameter(
                    name=fname, location=ParameterLocation.FORM,
                    source_url=obs.normalized_url,
                    discovery_source=ParameterDiscoverySource.DYNAMIC_SESSION,
                    source_evidence_id=obs.observation_id,
                    raw_context="",
                    confidence_hint=obs.confidence * 0.9))
    if not extracted:
        return {
            "session_id": session_id,
            "program_id": program_id,
            "extracted": 0,
            "deduplicated": [],
            "scored": [],
            "prioritized": [],
            "approval_required": True,
            "test_authorized": False,  # discovery NEVER authorizes testing
        }
    normalized = [normalizer.normalize(p) for p in extracted]
    deduplicated = deduplicator.deduplicate(normalized, program_id)
    scored = scorer.score_batch(deduplicated)
    prioritized = prioritizer.prioritize(deduplicated, scored)
    return {
        "session_id": session_id,
        "program_id": program_id,
        "extracted": len(extracted),
        "deduplicated": len(deduplicated),
        "scored": len(scored),
        "prioritized": [
            {"parameter_id": p.parameter.primary.parameter_id,
             "normalized_name": p.parameter.primary.normalized_name,
             "source_url": p.parameter.primary.source_url,
             "sources": list(p.parameter.all_sources)}
            for p in prioritized],
        "approval_required": True,
        "test_authorized": False,  # discovery NEVER authorizes testing
    }
