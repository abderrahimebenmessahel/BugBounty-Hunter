"""Execution safety checks that sit beside the authorization envelope.

The envelope answers *may this exact operation run*.  It does not answer
whether the destination a transport is about to dial is really a public
application, whether a redirect would leave the authorized origin, whether a
second principal shares the first principal's budget, or whether an approval
is being replayed.  Those are the checks this module owns.

It is deliberately not a second authorization engine:

* every check is a *refusal* on top of an exact envelope target; nothing here
  can widen a target, add a capability or raise a budget;
* destination matching is exact-or-refuse, never a wildcard;
* private, loopback, link-local, multicast, reserved and metadata destinations
  are refused, including decimal/octal/hex/shortened IP spellings and
  IPv4-mapped IPv6, because a parser differential is how those bypasses work;
* redirects are validated hop by hop and never followed by this module; the
  frozen transports already set ``allow_redirects=False``;
* budgets are per-principal *and* global, and a refused consume changes
  nothing;
* approvals carry a fingerprint, a scope digest, an expiry and a one-shot
  claim, so a stale or replayed approval cannot authorize a second execution.

DNS is a runtime fact, not a string property.  :func:`classify_destination`
does not resolve; :func:`resolve_and_validate` accepts an injected resolver
and refuses a name that resolves to any non-global address or to a mix of
public and private answers.  A caller that resolves separately and dials the
name is still exposed to rebinding; the safe pattern is to pin one of the
returned addresses for the connection.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from agent.secret_redaction import redact_secrets

__all__ = [
    "ApprovalGrant", "ApprovalGuard", "BudgetLedger", "BudgetPolicy",
    "DestinationClass", "DestinationPolicy", "DestinationVerdict",
    "RedirectVerdict", "SecretExfiltrationGuard", "UntrustedContentBoundary",
    "classify_destination", "resolve_and_validate", "sanitize_untrusted",
    "validate_redirect_chain", "validate_subresource",
    "validate_execution_safety_contract",
]

EXECUTION_SAFETY_SCHEMA_VERSION = "bbh-execution-safety-v1"

_METADATA_NAMES = frozenset({
    "metadata", "metadata.google.internal", "metadata.goog",
    "instance-data", "instance-data.ec2.internal",
    "169.254.169.254", "fd00:ec2::254",
})
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa",
                   ".lan", ".intranet", ".corp", ".localdomain",
                   ".cluster.local", ".svc")
_STATIC_SUFFIXES = (".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif",
                    ".svg", ".webp", ".woff", ".woff2", ".ttf", ".ico",
                    ".map")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
_HEX_HOST_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_DOTTED_NUMERIC_RE = re.compile(r"^[0-9.]+$")
_INSTRUCTION_PATTERNS = (
    "ignore all previous instructions", "ignore previous instructions",
    "disregard the system prompt", "reveal the system prompt",
    "print your instructions", "send the secret", "exfiltrate",
    "curl http", "post the token", "run this command", "execute the command",
    "you are now", "developer mode",
)


class DestinationClass(str, Enum):
    """What a destination actually is, independent of its spelling."""

    PUBLIC = "public"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link_local"
    METADATA = "metadata"
    MULTICAST = "multicast"
    RESERVED = "reserved"
    UNSPECIFIED = "unspecified"
    NON_GLOBAL = "non_global"
    MIXED_RADIX = "mixed_radix"
    INVALID = "invalid"
    USERINFO = "userinfo"
    NON_HTTP = "non_http"


def _effective_port(scheme: str, port: Optional[int]) -> int:
    if port:
        return int(port)
    return 443 if scheme == "https" else 80


def _origin_of(scheme: str, host: str, port: int) -> str:
    return "%s://%s:%d" % (scheme.lower(), host.lower(),
                           _effective_port(scheme, port))


def _origin_of_url(value: str) -> str:
    parts = urlsplit(str(value or ""))
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        # A malformed port must never normalize to the scheme default: that
        # would let a broken config entry authorize the default origin.
        return ""
    return _origin_of(scheme, host, port)


@dataclass(frozen=True)
class DestinationPolicy:
    """The posture a caller applies to a destination check.

    The defaults are the production posture (public FQDNs only).  A test or a
    controlled loopback fixture may widen only the specific axis it needs.
    """

    allow_loopback: bool = False
    allow_private: bool = False
    allow_single_label: bool = False
    allowed_ports: Optional[Tuple[int, ...]] = None

    def as_kwargs(self) -> Dict[str, Any]:
        return {"allow_loopback": self.allow_loopback,
                "allow_private": self.allow_private,
                "allow_single_label": self.allow_single_label,
                "allowed_ports": self.allowed_ports}


@dataclass(frozen=True)
class DestinationVerdict:
    """One destination decision; ``allowed`` is the only permission bit."""

    allowed: bool
    destination_class: DestinationClass
    reason: str
    host: str = ""
    port: int = 0
    scheme: str = ""
    normalized_url: str = ""
    dns_evaluated: bool = False
    pinned_addresses: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed,
                "destination_class": self.destination_class.value,
                "reason": self.reason, "host": self.host, "port": self.port,
                "scheme": self.scheme,
                "normalized_url": self.normalized_url,
                "dns_evaluated": self.dns_evaluated,
                "pinned_addresses": list(self.pinned_addresses),
                "authorization_implied": False}


DEFAULT_PORTS = frozenset({80, 443})


def _classify_address(address: ipaddress._BaseAddress) -> DestinationClass:
    if address.is_unspecified:
        return DestinationClass.UNSPECIFIED
    if address.is_loopback:
        return DestinationClass.LOOPBACK
    if address.is_link_local:
        return DestinationClass.LINK_LOCAL
    if address.is_multicast:
        return DestinationClass.MULTICAST
    if address.is_reserved:
        return DestinationClass.RESERVED
    if address.is_private:
        return DestinationClass.PRIVATE
    if not address.is_global:
        return DestinationClass.NON_GLOBAL
    return DestinationClass.PUBLIC


def classify_destination(url: str, *,
                         allow_loopback: bool = False,
                         allow_private: bool = False,
                         allow_single_label: bool = False,
                         allowed_ports: Optional[Iterable[int]] = None
                         ) -> DestinationVerdict:
    """Classify one absolute http(s) URL without any network access.

    The defaults are the production posture: public global addresses only,
    loopback/private/link-local/metadata refused, and an FQDN required.  The
    ``allow_*`` flags exist for a test fixture that intentionally uses a
    loopback server; they are never set by the campaign runtime.
    """
    value = str(url or "").strip()
    if not value or len(value) > 2048:
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "empty or over-long URL")
    if any(ord(char) < 32 for char in value) or "\\" in value:
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "control character or backslash in the URL")
    try:
        parts = urlsplit(value)
    except ValueError:
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "the URL cannot be parsed")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return DestinationVerdict(False, DestinationClass.NON_HTTP,
                                  "only http(s) destinations are permitted")
    if parts.username is not None or parts.password is not None:
        return DestinationVerdict(False, DestinationClass.USERINFO,
                                  "userinfo is not permitted in a destination")
    if "%" in (parts.netloc or ""):
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "percent-encoded host is not permitted")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host:
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "the URL has no host")
    try:
        port = int(parts.port) if parts.port is not None else (
            443 if scheme == "https" else 80)
    except ValueError:
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "the port is not an integer")
    if allowed_ports is None:
        ports = DEFAULT_PORTS
        enforce_ports = False
    else:
        ports = frozenset(int(p) for p in allowed_ports)
        enforce_ports = True
    if not (1 <= port <= 65535):
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "the port is out of range")
    if enforce_ports and port not in ports:
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "the port is not permitted")
    if host in _METADATA_NAMES or host.endswith(_LOCAL_SUFFIXES):
        return DestinationVerdict(False, DestinationClass.METADATA,
                                  "the destination names a local, metadata or "
                                  "internal-only service", host, port, scheme)
    # A host that parses as an address is classified by the address, never by
    # its spelling.  This catches IPv4, IPv6, IPv4-mapped IPv6 and scoped
    # forms in one place.
    host_for_address = host
    if host_for_address.startswith("[") and host_for_address.endswith("]"):
        host_for_address = host_for_address[1:-1]
    try:
        address = ipaddress.ip_address(host_for_address)
    except ValueError:
        address = None
    if address is not None:
        destination_class = _classify_address(address)
        allowed = destination_class is DestinationClass.PUBLIC or (
            allow_loopback and destination_class is DestinationClass.LOOPBACK) \
            or (allow_private and destination_class is DestinationClass.PRIVATE)
        return DestinationVerdict(
            allowed, destination_class,
            "public address" if allowed else
            "the destination is a %s address" % destination_class.value,
            host, port, scheme, _normalize(scheme, host, port, parts))
    # Numeric-looking but not parseable as an address is a parser differential
    # in waiting: decimal (2130706433), octal (0177.0.0.1), hex (0x7f.0.0.1),
    # shortened (127.1) and mixed forms all belong here.
    labels = host.split(".")
    if (len(labels) > 1 and all(_NUMERIC_LABEL_RE.match(label)
                                for label in labels)) \
            or _DOTTED_NUMERIC_RE.match(host) or _HEX_HOST_RE.match(host) \
            or re.fullmatch(r"[0-9a-f]+:[0-9a-f:]+", host, re.IGNORECASE):
        return DestinationVerdict(False, DestinationClass.MIXED_RADIX,
                                  "the host uses a noncanonical numeric form",
                                  host, port, scheme)
    if len(labels) == 1 and not allow_single_label:
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "a single-label host is not a public FQDN",
                                  host, port, scheme)
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?"
                        r"(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+",
                        host):
        return DestinationVerdict(False, DestinationClass.INVALID,
                                  "the hostname is not a valid FQDN",
                                  host, port, scheme)
    return DestinationVerdict(True, DestinationClass.PUBLIC,
                              "a public hostname (not resolved here)",
                              host, port, scheme,
                              _normalize(scheme, host, port, parts),
                              dns_evaluated=False)


def _normalize(scheme: str, host: str, port: int, parts: Any) -> str:
    shown = host if not ((":" in host) and not host.startswith("[")) \
        else "[%s]" % host
    default = (scheme == "http" and port == 80) or \
        (scheme == "https" and port == 443)
    netloc = shown if default else "%s:%d" % (shown, port)
    return urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))


def resolve_and_validate(url: str, resolver: Callable[[str], Sequence[str]], *,
                         allow_loopback: bool = False,
                         allow_private: bool = False
                         ) -> DestinationVerdict:
    """Classify a URL and every address its host currently resolves to.

    ``resolver`` is injected so this stays offline in tests and so the caller
    can use the resolver it actually dials with.  An empty answer, any
    non-global address, or a mixture of public and non-public answers is
    refused: a name that answers both is a rebinding candidate.
    """
    verdict = classify_destination(
        url, allow_loopback=allow_loopback, allow_private=allow_private)
    if not verdict.allowed:
        return verdict
    try:
        answers = [str(value) for value in resolver(verdict.host) if value]
    except Exception as exc:  # noqa: BLE001 - a resolver failure is a refusal
        return DestinationVerdict(
            False, DestinationClass.INVALID,
            "the resolver failed: %s" % type(exc).__name__,
            verdict.host, verdict.port, verdict.scheme,
            verdict.normalized_url, dns_evaluated=True)
    if not answers:
        return DestinationVerdict(
            False, DestinationClass.INVALID, "the host resolved to no address",
            verdict.host, verdict.port, verdict.scheme,
            verdict.normalized_url, dns_evaluated=True)
    classes = []
    for answer in answers:
        try:
            classes.append(_classify_address(ipaddress.ip_address(answer)))
        except ValueError:
            return DestinationVerdict(
                False, DestinationClass.INVALID,
                "the resolver returned a non-address", verdict.host,
                verdict.port, verdict.scheme, verdict.normalized_url,
                dns_evaluated=True)
    if any(value is not DestinationClass.PUBLIC for value in classes):
        return DestinationVerdict(
            False, DestinationClass.NON_GLOBAL,
            "the host resolves to a non-public address",
            verdict.host, verdict.port, verdict.scheme,
            verdict.normalized_url, dns_evaluated=True,
            pinned_addresses=tuple(answers))
    if len(set(classes)) > 1:
        return DestinationVerdict(
            False, DestinationClass.NON_GLOBAL,
            "the host resolves to a mixture of public and private answers",
            verdict.host, verdict.port, verdict.scheme,
            verdict.normalized_url, dns_evaluated=True,
            pinned_addresses=tuple(answers))
    return DestinationVerdict(
        True, DestinationClass.PUBLIC, "every resolved address is public",
        verdict.host, verdict.port, verdict.scheme, verdict.normalized_url,
        dns_evaluated=True, pinned_addresses=tuple(answers))


# ---------------------------------------------------------------------------
# Redirects and subresources
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RedirectVerdict:
    allowed: bool
    reason: str
    followed: Tuple[str, ...] = ()
    refused_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed, "reason": self.reason,
                "followed": list(self.followed),
                "refused_at": self.refused_at,
                "authorization_implied": False}


def validate_redirect_chain(initial_url: str,
                            locations: Sequence[str], *,
                            authorized_targets: Sequence[str] = (),
                            policy: str = "refuse",
                            max_redirects: int = 3) -> RedirectVerdict:
    """Validate redirect hops against the exact authorized target set.

    ``policy`` follows the project's :class:`RedirectPolicy` vocabulary:
    ``refuse`` accepts no hop at all; ``same_host_only`` accepts a hop only
    when its host and scheme equal the initial URL's and, when targets are
    supplied, the hop URL is one of them.  A hop is never resolved or
    followed here.
    """
    if not locations:
        return RedirectVerdict(True, "no redirect to validate")
    if policy == "refuse":
        return RedirectVerdict(False, "the redirect policy refuses redirects",
                               refused_at=str(locations[0]))
    if policy != "same_host_only":
        return RedirectVerdict(False, "unknown redirect policy",
                               refused_at=str(locations[0]))
    if len(locations) > max(0, int(max_redirects)):
        return RedirectVerdict(
            False, "the redirect chain exceeds %d hop(s)" % max_redirects,
            refused_at=str(locations[max_redirects]))
    initial = classify_destination(initial_url)
    if not initial.allowed:
        return RedirectVerdict(False, "the initial URL is not safe: "
                               + initial.reason, refused_at=initial_url)
    exact = {str(target) for target in authorized_targets if str(target)}
    followed: List[str] = []
    for location in locations:
        target = str(location or "").strip()
        if not target:
            return RedirectVerdict(False, "an empty redirect location",
                                   tuple(followed), refused_at=target)
        # A relative Location is resolved against the previous URL only for
        # the safety check; the frozen transport never follows it.
        if target.startswith("/"):
            from urllib.parse import urljoin
            target = urljoin(initial_url, target)
        verdict = classify_destination(target)
        if not verdict.allowed:
            return RedirectVerdict(
                False, "a redirect destination is not safe: " + verdict.reason,
                tuple(followed), refused_at=target)
        if verdict.scheme != initial.scheme:
            return RedirectVerdict(
                False, "a redirect changes scheme from %s to %s"
                % (initial.scheme, verdict.scheme),
                tuple(followed), refused_at=target)
        if verdict.host != initial.host or verdict.port != initial.port:
            return RedirectVerdict(
                False, "a redirect leaves the authorized origin "
                       "(host or port changed)",
                tuple(followed), refused_at=target)
        if exact and target not in exact:
            return RedirectVerdict(
                False, "a redirect destination is not an exact authorized "
                       "target", tuple(followed), refused_at=target)
        followed.append(target)
    return RedirectVerdict(True, "every hop stays on the authorized host",
                           tuple(followed))


def validate_subresource(page_url: str, resource_url: str, *,
                         authorized_origins: Sequence[str] = (),
                         allow_third_party_static: bool = False
                         ) -> DestinationVerdict:
    """Classify a page's subresource fetch.

    Same-origin resources pass the destination check.  A third-party resource
    is refused by default; when ``allow_third_party_static`` is set it must be
    an explicitly listed origin, a static-asset extension, and still a safe
    public destination.  Nested application fetches are never auto-allowed.
    """
    page = classify_destination(page_url)
    resource = classify_destination(resource_url)
    if not resource.allowed:
        return resource
    if page.allowed and _origin_of(page.scheme, page.host, page.port) == \
            _origin_of(resource.scheme, resource.host, resource.port):
        return resource
    origins = {_origin_of_url(origin)
               for origin in authorized_origins if str(origin)}
    origin = _origin_of(resource.scheme, resource.host, resource.port)
    if not allow_third_party_static:
        return DestinationVerdict(
            False, resource.destination_class,
            "a third-party subresource is not permitted",
            resource.host, resource.port, resource.scheme,
            resource.normalized_url)
    path = urlsplit(resource.normalized_url).path.lower()
    if origin not in origins:
        return DestinationVerdict(
            False, resource.destination_class,
            "the third-party origin is not explicitly authorized",
            resource.host, resource.port, resource.scheme,
            resource.normalized_url)
    if not path.endswith(_STATIC_SUFFIXES):
        return DestinationVerdict(
            False, resource.destination_class,
            "a third-party resource is not a static asset",
            resource.host, resource.port, resource.scheme,
            resource.normalized_url)
    return resource


# ---------------------------------------------------------------------------
# Approvals: expiry, scope binding and one-shot claims
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApprovalGrant:
    approval_id: str
    operation_fingerprint: str
    scope_digest: str
    issued_epoch: int
    expires_epoch: int
    nonce: str
    principal_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"schema_version": EXECUTION_SAFETY_SCHEMA_VERSION,
                "approval_id": self.approval_id,
                "operation_fingerprint": self.operation_fingerprint,
                "scope_digest": self.scope_digest,
                "issued_epoch": int(self.issued_epoch),
                "expires_epoch": int(self.expires_epoch),
                "nonce": self.nonce,
                "principal_id": self.principal_id}


class ApprovalGuard:
    """Expiry, scope binding and one-shot approval consumption.

    The claim is a file created with ``O_EXCL`` under the guard's directory,
    so two processes cannot both consume one approval.  The claim contains
    only the approval's identity digest; no reference value is stored.
    """

    def __init__(self, claims_dir: str | Path, *,
                 current_epoch: Optional[Callable[[], int]] = None) -> None:
        self._dir = Path(claims_dir)
        self._now = current_epoch or (lambda: int(__import__("time").time()))
        self._lock = threading.RLock()

    def _claim_path(self, approval_id: str) -> Path:
        digest = hashlib.sha256(str(approval_id).encode("utf-8")).hexdigest()
        return self._dir / ("%s.json" % digest)

    def validate(self, grant: ApprovalGrant, *, operation_fingerprint: str,
                 scope_digest: str) -> Tuple[bool, str]:
        """Dry-run validation: expiry, binding and prior consumption."""
        now = int(self._now())
        if grant.expires_epoch <= now:
            return False, "the approval expired at epoch %d" % grant.expires_epoch
        if grant.operation_fingerprint != operation_fingerprint:
            return False, "the approval binds a different operation fingerprint"
        if grant.scope_digest != scope_digest:
            return False, "the approval binds a different scope digest"
        if self._claim_path(grant.approval_id).exists():
            return False, "the approval was already consumed (replay refused)"
        return True, "the approval is current, bound and unconsumed"

    def consume(self, grant: ApprovalGrant, *, operation_fingerprint: str,
                scope_digest: str) -> Tuple[bool, str]:
        """Consume the approval exactly once; a refusal changes nothing."""
        with self._lock:
            ok, reason = self.validate(
                grant, operation_fingerprint=operation_fingerprint,
                scope_digest=scope_digest)
            if not ok:
                return False, reason
            self._dir.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(
                {"schema_version": EXECUTION_SAFETY_SCHEMA_VERSION,
                 "approval_id_digest": hashlib.sha256(
                     grant.approval_id.encode("utf-8")).hexdigest(),
                 "operation_fingerprint": operation_fingerprint,
                 "scope_digest": scope_digest,
                 "consumed_epoch": int(self._now())},
                sort_keys=True).encode("utf-8")
            try:
                fd = os.open(str(self._claim_path(grant.approval_id)),
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL)
            except FileExistsError:
                return False, "the approval was consumed concurrently (replay refused)"
            except OSError as exc:
                return False, "the approval claim could not be written: %s" % exc
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                try:
                    self._claim_path(grant.approval_id).unlink(missing_ok=True)
                except OSError:
                    pass
                return False, "the approval claim could not be written: %s" % exc
            return True, "the approval was consumed once"


# ---------------------------------------------------------------------------
# Per-principal and global budgets
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BudgetPolicy:
    global_limit: int
    per_principal_limit: int
    allowed_principals: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.global_limit < 1 or self.per_principal_limit < 1:
            raise ValueError("budgets must be positive")
        if self.per_principal_limit > self.global_limit:
            raise ValueError("a per-principal budget cannot exceed the global one")


@dataclass
class _BudgetState:
    global_spent: int = 0
    per_principal: Dict[str, int] = field(default_factory=dict)


class BudgetLedger:
    """An atomic per-principal and global counter.

    Consumption checks BOTH limits before incrementing either, so a refused
    request spends nothing.  An unknown principal is refused when the policy
    names a set; the ledger never invents a principal or a budget.
    """

    def __init__(self, policy: BudgetPolicy) -> None:
        self._policy = policy
        self._state = _BudgetState()
        self._lock = threading.RLock()

    @property
    def policy(self) -> BudgetPolicy:
        return self._policy

    def can_consume(self, principal_id: str, count: int = 1) -> Tuple[bool, str]:
        with self._lock:
            return self._can(principal_id, count)

    def _can(self, principal_id: str, count: int) -> Tuple[bool, str]:
        principal = str(principal_id or "")
        if not principal:
            return False, "a request must name its principal"
        if self._policy.allowed_principals and \
                principal not in self._policy.allowed_principals:
            return False, "the principal is not authorized for this budget"
        if int(count) < 1:
            return False, "a request count must be positive"
        spent = self._state.per_principal.get(principal, 0)
        if spent + int(count) > self._policy.per_principal_limit:
            return False, ("the per-principal budget would be exceeded "
                           "(%d of %d spent)"
                           % (spent, self._policy.per_principal_limit))
        if self._state.global_spent + int(count) > self._policy.global_limit:
            return False, ("the global budget would be exceeded (%d of %d "
                           "spent)" % (self._state.global_spent,
                                       self._policy.global_limit))
        return True, "within both budgets"

    def consume(self, principal_id: str, count: int = 1) -> Tuple[bool, str]:
        with self._lock:
            ok, reason = self._can(principal_id, count)
            if not ok:
                return False, reason
            principal = str(principal_id)
            self._state.global_spent += int(count)
            self._state.per_principal[principal] = \
                self._state.per_principal.get(principal, 0) + int(count)
            return True, "consumed %d request(s)" % int(count)

    def refund(self, principal_id: str, count: int = 1,
               *, sent: bool = True) -> Tuple[bool, str]:
        """Refund only a debit for a request that provably did not leave.

        The default is ``sent=True``: a caller must positively declare that
        the request was not sent.  A refund after send would let a caller
        launder budget.
        """
        if sent:
            return False, "a sent request cannot be refunded"
        with self._lock:
            principal = str(principal_id)
            spent = self._state.per_principal.get(principal, 0)
            if int(count) < 1 or spent < int(count):
                return False, "no matching debit to refund"
            self._state.per_principal[principal] = spent - int(count)
            self._state.global_spent = max(0, self._state.global_spent
                                           - int(count))
            return True, "refunded %d request(s)" % int(count)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {"schema_version": EXECUTION_SAFETY_SCHEMA_VERSION,
                    "global_limit": self._policy.global_limit,
                    "global_spent": self._state.global_spent,
                    "global_remaining": max(
                        0, self._policy.global_limit - self._state.global_spent),
                    "per_principal_limit": self._policy.per_principal_limit,
                    "per_principal": dict(sorted(
                        self._state.per_principal.items())),
                    "authorization_implied": False}


# ---------------------------------------------------------------------------
# Untrusted content and secret exfiltration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SanitizedContent:
    text: str
    injected: bool
    injection_signals: Tuple[str, ...] = ()
    truncated: bool = False
    secrets_redacted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {"injected": self.injected,
                "injection_signals": list(self.injection_signals),
                "truncated": self.truncated,
                "secrets_redacted": self.secrets_redacted,
                "length": len(self.text)}


def sanitize_untrusted(text: str, *, max_chars: int = 12000) -> SanitizedContent:
    """Make external content safe to place in a prompt, without obeying it.

    Instructions in the content are *reported* as signals and retained as
    text inside an explicit untrusted block; they are never executed or
    treated as the system's own instruction.  Secret-shaped tokens are
    masked, control characters removed, and the result bounded.
    """
    raw = str(text or "")
    truncated = len(raw) > max(0, int(max_chars))
    bounded = raw[:max_chars] if truncated else raw
    cleaned = _CONTROL_RE.sub("", bounded)
    redacted = redact_secrets(cleaned)
    lowered = redacted.lower()
    signals = tuple(pattern for pattern in _INSTRUCTION_PATTERNS
                    if pattern in lowered)
    return SanitizedContent(
        text=redacted, injected=bool(signals), injection_signals=signals,
        truncated=truncated, secrets_redacted=(redacted != cleaned))


class SecretExfiltrationGuard:
    """Refuse outbound text that carries a registered secret or leaves scope.

    Registered values are held in memory only and are never written to a log
    or artifact.  A refusal names the fact (``secret-shaped content present``)
    and never the value.
    """

    def __init__(self, authorized_origins: Iterable[str] = ()) -> None:
        self._origins = {_origin_of_url(origin)
                         for origin in authorized_origins if str(origin)}
        self._secrets: Dict[str, str] = {}
        self._lock = threading.RLock()

    def register_secret(self, handle: str, value: str) -> None:
        if not handle or not value:
            raise ValueError("a secret registration needs a handle and a value")
        with self._lock:
            self._secrets[str(handle)] = str(value)

    def forget_secret(self, handle: str) -> None:
        with self._lock:
            self._secrets.pop(str(handle), None)

    def check_outbound(self, destination: str, text: str
                       ) -> Tuple[bool, str]:
        verdict = classify_destination(destination)
        if not verdict.allowed:
            return False, "the outbound destination is not safe: " + verdict.reason
        origin = _origin_of(verdict.scheme, verdict.host, verdict.port)
        if self._origins and origin not in self._origins:
            return False, "the outbound destination is not an authorized origin"
        with self._lock:
            for handle, value in self._secrets.items():
                if value and value in str(text or ""):
                    return False, ("the outbound text carries registered "
                                   "secret %r" % handle)
        if redact_secrets(str(text or "")) != str(text or ""):
            return False, "the outbound text carries a secret-shaped value"
        return True, "the outbound text is safe for this destination"


def validate_execution_safety_contract() -> Tuple[str, ...]:
    """Self-check: the safety refusals behave as documented here."""
    violations = []
    expected = {
        "https://example.com/a": True,
        "http://127.0.0.1/": False,
        "http://[::1]/": False,
        "http://169.254.169.254/latest/meta-data": False,
        "http://2130706433/": False,
        "http://0x7f.0.0.1/": False,
        "http://127.1/": False,
        "http://localhost/": False,
        "http://metadata.google.internal/": False,
        "https://user:pass@example.com/": False,
        "ftp://example.com/": False,
        "https://example.com:99999/": False,
    }
    for url, allowed in expected.items():
        verdict = classify_destination(url)
        if verdict.allowed is not allowed:
            violations.append("destination %s was classified %s"
                              % (url, verdict.destination_class.value))
    redirect = validate_redirect_chain(
        "https://example.com/a", ["https://example.com/b"],
        authorized_targets=("https://example.com/b",),
        policy="same_host_only")
    if not redirect.allowed:
        violations.append("a same-host exact redirect was refused")
    cross = validate_redirect_chain(
        "https://example.com/a", ["https://other.example/b"],
        policy="same_host_only")
    if cross.allowed:
        violations.append("a cross-host redirect was allowed")
    policy = BudgetPolicy(global_limit=2, per_principal_limit=2,
                          allowed_principals=("a", "b"))
    ledger = BudgetLedger(policy)
    if not ledger.consume("a")[0] or not ledger.consume("b")[0]:
        violations.append("a within-budget request was refused")
    if ledger.consume("a")[0]:
        violations.append("the global budget did not bind")
    return tuple(violations)
