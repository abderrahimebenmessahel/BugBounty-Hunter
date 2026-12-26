"""Explicit browser workflow acquisition in an isolated, attested context.

This adapter is the workflow-aware companion to ``agent.browser_discovery``.
The existing journey answers "what does one page do when its JavaScript
loads?".  This module answers "what does one *declared* workflow do?", with
every step carrying an explicit action class and an execution contract.

Action classes
--------------

``READ_ONLY_NAVIGATION``
    Load one URL inside the attested asset/static-origin set.  The only
    browser-level navigation this module performs; there is no synthetic
    pointer-event path at all.
``OBSERVATION_ONLY``
    No transport action.  A named checkpoint at which the DOM/JSON shape is
    read; useful for "evidence appears only after JavaScript ran".
``FILL_WITHOUT_SUBMIT``
    Set declared input values through a fixed ``Runtime.evaluate`` expression
    (selector and values are JSON-encoded, never interpolated as code).  The
    form is never submitted; any request the page itself issues is still
    intercepted under the read-only network policy.
``TEST_DATA_SUBMISSION``
    Declared test data written to exactly one declared form.  Permitted only
    under a separate fingerprint-bound approval *and* only when the registered
    capability allows it.  The current canonical capability
    (``controlled_browser_discovery``) forbids form submission, so the
    canonical entry refuses this class even if a synthetic scope names it.
``STATE_CHANGING``
    Refused at plan time.  There is no execution path for it.

Network policy (unchanged in spirit from ``browser_discovery``)
---------------------------------------------------------------

Only same-asset GET/HEAD leaves the browser.  Third-party origins are blocked
before transport.  Attested *static* origins may serve Script/Stylesheet (and
``.js``/``.css`` Fetch) resources only.  Every non-read method is captured for
its *shape* (parameter names, GraphQL operation type/name/fields) and then
failed — the request is never sent.  Image/Font/Media subresources are blocked
so a single bound counts application requests.

Nothing durable carries a raw body, a query value, a header value, a cookie,
a token, a GraphQL variable value or an input value.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import shutil
import tempfile
import time
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from agent.acquisition_contracts import (
    ACQUISITION_SCHEMA_VERSION, AcquisitionBundle, AcquisitionCandidate,
    AcquisitionRefused, ApprovalScope, BlockerCode, DiscoveryCheckpoint,
    ExecutionClass, ExecutionContract, completion_key, evidence_provenance,
    execution_contract, normalize_route_key, normalize_route_template,
    read_only_approval, safe_name, sanitize_target, semantic_publication)
from agent.application_surface import (
    SURFACE_SCHEMA_VERSION, _is_static_path, _path_of)
from agent.browser_discovery import (
    _chrome_path, _free_port, _http_json, _json_shape, _launch_browser,
    _request_origin, _sanitized_url, _wait_devtools)
from agent.cdp_client import CDPConnection, CDPError, connect_to_page
from agent.graphql_acquisition import capture_graphql_shape

__all__ = [
    "WORKFLOW_SCHEMA_VERSION",
    "ActionClass",
    "BrowserAction",
    "ProgramOriginAllowlist",
    "WorkflowError",
    "WorkflowPlan",
    "WorkflowPolicy",
    "WorkflowScript",
    "capture_graphql_shape",
    "execute_authorized_browser_workflow",
    "plan_workflow",
    "run_browser_workflow",
]

WORKFLOW_SCHEMA_VERSION = "bbh-browser-workflow-v1"

_MAX_ACTIONS = 12
_MAX_FIELDS_PER_ACTION = 24
_MAX_POST_DATA_BYTES = 64 * 1024
_MAX_GRAPHQL_FIELDS = 200
_MAX_SELECTOR_LENGTH = 200

#: Runs before any page script.  WebSocket and EventSource bypass the Fetch
#: interception domain, so they are refused outright rather than left as an
#: unobserved egress channel.  Normal same-origin fetch/XHR is unaffected.
_EGRESS_REFUSAL_SCRIPT = """
(() => {
  const refuse = function () {
    throw new Error('blocked-by-acquisition-policy');
  };
  for (const name of ['WebSocket', 'EventSource']) {
    try {
      Object.defineProperty(window, name, {
        value: refuse, configurable: false, writable: false,
      });
    } catch (e) { /* a page-defined property keeps its own behaviour */ }
  }
})();
"""


class WorkflowError(RuntimeError):
    pass


class ActionClass(str, Enum):
    READ_ONLY_NAVIGATION = "read_only_navigation"
    OBSERVATION_ONLY = "observation_only"
    FILL_WITHOUT_SUBMIT = "fill_without_submit"
    TEST_DATA_SUBMISSION = "test_data_submission"
    STATE_CHANGING = "state_changing"


_ACTION_TO_EXECUTION = {
    ActionClass.READ_ONLY_NAVIGATION: ExecutionClass.READ_ONLY_NAVIGATION,
    ActionClass.OBSERVATION_ONLY: ExecutionClass.OBSERVATION_ONLY,
    ActionClass.FILL_WITHOUT_SUBMIT: ExecutionClass.FILL_WITHOUT_SUBMIT,
    ActionClass.TEST_DATA_SUBMISSION: ExecutionClass.TEST_DATA_SUBMISSION,
    ActionClass.STATE_CHANGING: ExecutionClass.STATE_CHANGING,
}


# ---------------------------------------------------------------------------
# Attested per-program origin allowlist
# ---------------------------------------------------------------------------


class AllowlistNotAttested(WorkflowError):
    pass


@dataclasses.dataclass(frozen=True)
class ProgramOriginAllowlist:
    """The exact origins one program attested for browser acquisition.

    An allowlist is *attested*: it names who attested it and when, and carries
    a fingerprint over its own content.  ``verify()`` recomputes that
    fingerprint; a mismatch refuses, and a record with no attestation refuses.
    A discovered origin is never added here, so an application cannot widen
    its own allowlist by emitting a URL.
    """

    program_id: str
    asset_hosts: Tuple[str, ...]
    attested_static_origins: Tuple[str, ...] = ()
    attestation_reference: str = ""
    attested_by: str = ""
    attested_epoch: int = 0
    attested_fingerprint: str = ""
    schema_version: str = "bbh-acquisition-allowlist-v1"

    def __post_init__(self) -> None:
        if not str(self.program_id).strip():
            raise AllowlistNotAttested("an allowlist requires a program id")
        hosts = tuple(self._host(h) for h in self.asset_hosts if str(h).strip())
        if not hosts:
            raise AllowlistNotAttested("an allowlist requires at least one asset")
        object.__setattr__(self, "asset_hosts", hosts)
        origins = []
        for origin in self.attested_static_origins:
            normalized = self._origin(origin)
            if normalized and normalized not in origins:
                origins.append(normalized)
        object.__setattr__(self, "attested_static_origins", tuple(origins))

    @staticmethod
    def _host(value: str) -> str:
        text = str(value or "").strip().lower()
        if text.startswith("*."):
            text = "." + text[2:]
        return text

    @staticmethod
    def _origin(value: str) -> str:
        text = str(value or "").strip().lower()
        if not text:
            return ""
        if "://" not in text:
            text = "https://" + text
        parts = urlsplit(text)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return "%s://%s:%d" % (parts.scheme, parts.hostname.lower(), port)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(json.dumps({
            "program_id": self.program_id,
            "asset_hosts": sorted(self.asset_hosts),
            "attested_static_origins": sorted(self.attested_static_origins),
            "attestation_reference": self.attestation_reference,
            "attested_by": self.attested_by,
            "attested_epoch": int(self.attested_epoch),
        }, sort_keys=True).encode("utf-8")).hexdigest()

    def verify(self) -> None:
        if not self.attestation_reference.strip():
            raise AllowlistNotAttested(
                "the program origin allowlist carries no attestation "
                "reference; browser acquisition refuses unattested origins")
        if not self.attested_by.strip() or int(self.attested_epoch) <= 0:
            raise AllowlistNotAttested(
                "the program origin allowlist does not record who attested it "
                "and when")
        if self.attested_fingerprint and \
                self.attested_fingerprint != self.fingerprint:
            raise AllowlistNotAttested(
                "the program origin allowlist fingerprint does not match its "
                "content; the attestation is stale or was edited")

    @staticmethod
    def origin_of(url: str) -> Tuple[str, str, int]:
        """(scheme, host, port) — an origin, not just a hostname."""
        try:
            parts = urlsplit(str(url or ""))
        except ValueError:
            return "", "", 0
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        default = 443 if scheme == "https" else 80
        try:
            port = parts.port or default
        except ValueError:
            port = default
        return scheme, host, port

    @classmethod
    def same_origin(cls, left: str, right: str) -> bool:
        return cls.origin_of(left) == cls.origin_of(right)

    def permits_navigation(self, url: str, seed_url: str) -> bool:
        """A navigation is in scope for the seed origin or a declared asset.

        A declared asset reached on a non-standard port is a *different*
        origin (the fixture's "third party" is exactly that), so it needs its
        own attestation rather than inheriting the asset's hostname.
        """
        if self.same_origin(url, seed_url):
            return True
        if self.asset_for(url) is None:
            return False
        scheme, _host, port = self.origin_of(url)
        return (scheme == "https" and port == 443) or             (scheme == "http" and port == 80)

    def asset_for(self, url: str) -> Optional[str]:
        """The declared asset host a URL belongs to, if any."""
        try:
            host = (urlsplit(str(url)).hostname or "").lower()
        except ValueError:
            return None
        if not host:
            return None
        for allowed in self.asset_hosts:
            if allowed.startswith("."):
                if host.endswith(allowed) or host == allowed[1:]:
                    return allowed[1:]
                continue
            if host == allowed:
                return allowed
        return None

    def static_origin_for(self, url: str) -> Optional[str]:
        origin = self._origin(url)
        return origin if origin in self.attested_static_origins else None

    @classmethod
    def from_record(cls, record: Mapping[str, Any], *, program_id: str = ""
                    ) -> "ProgramOriginAllowlist":
        """Read a program record's attested allowlist block."""
        raw = record.get("acquisition_allowlist")
        if not isinstance(raw, Mapping):
            raise AllowlistNotAttested(
                "the program record declares no acquisition_allowlist; a "
                "browser workflow cannot start without an attested one")
        hosts = raw.get("asset_hosts")
        if hosts is None:
            hosts = record.get("scope_hosts") or ()
        if isinstance(hosts, str):
            hosts = (hosts,)
        created = cls(
            program_id=str(raw.get("program_id") or program_id),
            asset_hosts=tuple(str(h) for h in hosts or ()),
            attested_static_origins=tuple(
                str(o) for o in raw.get("attested_static_origins") or ()),
            attestation_reference=str(raw.get("attestation_reference", "")),
            attested_by=str(raw.get("attested_by", "")),
            attested_epoch=int(raw.get("attested_epoch", 0) or 0),
            attested_fingerprint=str(raw.get("attested_fingerprint", "")),
        )
        created.verify()
        return created

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "program_id": self.program_id,
            "asset_hosts": list(self.asset_hosts),
            "attested_static_origins": list(self.attested_static_origins),
            "attestation_reference": self.attestation_reference,
            "attested_by": self.attested_by,
            "attested_epoch": int(self.attested_epoch),
            "attested_fingerprint": self.fingerprint,
        }


# ---------------------------------------------------------------------------
# Declared workflow script
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class BrowserAction:
    """One declared workflow step.  Values are in-memory only."""

    action_class: ActionClass
    rationale: str
    target_url: str = ""
    selector: str = ""
    fields: Tuple[Tuple[str, str], ...] = ()
    form_selector: str = ""
    submit_url: str = ""
    submit_method: str = "GET"
    route_expectation: str = ""
    observation_name: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.action_class, ActionClass):
            raise WorkflowError("an action requires an ActionClass")
        if not str(self.rationale).strip():
            raise WorkflowError("an action requires a rationale")
        if self.action_class is ActionClass.STATE_CHANGING:
            raise AcquisitionRefused(
                BlockerCode.STATE_CHANGING_BLOCKED,
                "a state-changing action cannot be declared in a workflow")
        if len(self.fields) > _MAX_FIELDS_PER_ACTION:
            raise WorkflowError("too many fields in one action")
        if self.selector and len(self.selector) > _MAX_SELECTOR_LENGTH:
            raise WorkflowError("selector is too long")
        if self.action_class is ActionClass.READ_ONLY_NAVIGATION and \
                not str(self.target_url).strip():
            raise WorkflowError("a navigation action requires a target URL")
        if self.action_class in (ActionClass.FILL_WITHOUT_SUBMIT,
                                 ActionClass.TEST_DATA_SUBMISSION):
            if not str(self.selector).strip():
                raise WorkflowError("a fill action requires a selector")
            if not self.fields:
                raise WorkflowError("a fill action requires declared fields")
        if self.action_class is ActionClass.TEST_DATA_SUBMISSION:
            if not str(self.form_selector).strip():
                raise WorkflowError(
                    "a test-data submission requires a declared form selector")
        for name, _value in self.fields:
            if not safe_name(name):
                raise WorkflowError(
                    "a field name is missing or secret-shaped: %r" % (name,))

    @property
    def fingerprint(self) -> str:
        """Binds the class, target, selector and the *values* being approved."""
        return "wfap-" + hashlib.sha256(json.dumps({
            "class": self.action_class.value,
            "target": str(self.target_url),
            "selector": str(self.selector),
            "form_selector": str(self.form_selector),
            "submit_url": str(self.submit_url),
            "submit_method": str(self.submit_method).upper(),
            "fields": [[str(n), str(v)] for n, v in self.fields],
            "observation": str(self.observation_name),
        }, sort_keys=True).encode("utf-8")).hexdigest()[:24]

    def to_dict(self) -> Dict[str, Any]:
        """Value-free: field *names* and value lengths only."""
        return {
            "schema_version": WORKFLOW_SCHEMA_VERSION,
            "action_class": self.action_class.value,
            "rationale": self.rationale[:300],
            "target": sanitize_target(self.target_url),
            "selector": self.selector[:200],
            "form_selector": self.form_selector[:200],
            "submit_method": str(self.submit_method).upper(),
            "submit_target": sanitize_target(self.submit_url),
            "route_expectation": self.route_expectation[:200],
            "observation_name": self.observation_name[:64],
            "field_names": [safe_name(n) for n, _v in self.fields],
            "field_value_lengths": [len(str(v)) for _n, v in self.fields],
            "action_fingerprint": self.fingerprint,
        }


@dataclasses.dataclass(frozen=True)
class WorkflowScript:
    actions: Tuple[BrowserAction, ...] = ()
    schema_version: str = WORKFLOW_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if len(self.actions) > _MAX_ACTIONS:
            raise WorkflowError("a workflow may declare at most %d actions"
                                % _MAX_ACTIONS)
        if any(a.action_class is ActionClass.STATE_CHANGING
               for a in self.actions):
            raise AcquisitionRefused(
                BlockerCode.STATE_CHANGING_BLOCKED,
                "state-changing actions are not executable")

    @property
    def fingerprint(self) -> str:
        return "wfsc-" + hashlib.sha256(json.dumps(
            [a.fingerprint for a in self.actions]).encode(
                "utf-8")).hexdigest()[:24]

    @property
    def write_actions(self) -> Tuple[BrowserAction, ...]:
        return tuple(a for a in self.actions
                     if a.action_class in (ActionClass.TEST_DATA_SUBMISSION,
                                           ActionClass.STATE_CHANGING))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "fingerprint": self.fingerprint,
            "actions": [a.to_dict() for a in self.actions],
        }

    @classmethod
    def from_records(cls, records: Iterable[Mapping[str, Any]]
                     ) -> "WorkflowScript":
        actions: List[BrowserAction] = []
        for raw in records or ():
            if not isinstance(raw, Mapping):
                continue
            try:
                action_class = ActionClass(str(raw.get("action_class", "")))
            except ValueError:
                raise WorkflowError(
                    "unknown action class in a workflow plan") from None
            fields_raw = raw.get("fields") or ()
            fields: List[Tuple[str, str]] = []
            if isinstance(fields_raw, Mapping):
                fields_raw = fields_raw.items()
            for item in fields_raw:
                if isinstance(item, Mapping):
                    fields.append((str(item.get("name", "")),
                                   str(item.get("value", ""))))
                elif isinstance(item, (list, tuple)) and len(item) == 2:
                    fields.append((str(item[0]), str(item[1])))
            actions.append(BrowserAction(
                action_class=action_class,
                rationale=str(raw.get("rationale", "")),
                target_url=str(raw.get("target_url", "")),
                selector=str(raw.get("selector", "")),
                fields=tuple(fields),
                form_selector=str(raw.get("form_selector", "")),
                submit_url=str(raw.get("submit_url", "")),
                submit_method=str(raw.get("submit_method", "GET")),
                route_expectation=str(raw.get("route_expectation", "")),
                observation_name=str(raw.get("observation_name", "")),
            ))
        return cls(actions=tuple(actions))


# ---------------------------------------------------------------------------
# Policy and plan
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class WorkflowPolicy:
    seed_url: str
    program_id: str
    asset: str
    allowlist: ProgramOriginAllowlist
    max_network_requests: int = 20
    timeout_ms: int = 25000
    idle_ms: int = 1200
    settle_ms: int = 600
    request_interval_ms: int = 250
    chrome_path: str = ""
    principal_context: str = "isolated-anonymous-profile"
    auth_headers: Tuple[Tuple[str, str], ...] = ()
    profile_dir: str = ""
    wait_for_chunks: bool = True

    def __post_init__(self) -> None:
        if not 1 <= int(self.max_network_requests) <= 80:
            raise WorkflowError("workflow request bound must be 1..80")
        if not 1000 <= int(self.timeout_ms) <= 60000:
            raise WorkflowError("workflow timeout must be 1..60 s")
        parts = urlsplit(str(self.seed_url))
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise WorkflowError("the seed must be an absolute URL")
        if parts.username is not None or parts.password is not None:
            raise WorkflowError("the seed must not carry userinfo")
        if not self.allowlist.asset_for(self.seed_url):
            raise AcquisitionRefused(
                BlockerCode.OUT_OF_SCOPE_ASSET,
                "the seed host is not a declared asset of this program")
        seed_host = str(parts.hostname or "").lower()
        if str(self.asset or "").lower() != seed_host:
            raise WorkflowError(
                "the asset label must be the seed's own host; mislabelling a "
                "journey would attribute evidence to the wrong asset")
        # An unattested allowlist never authorizes a browser process.
        self.allowlist.verify()
        if not str(self.principal_context).strip():
            raise WorkflowError("a principal context is required")
        for name, value in self.auth_headers:
            if not str(name).strip() or not str(value).strip():
                raise WorkflowError("an auth header requires a name and value")


@dataclasses.dataclass(frozen=True)
class WorkflowPlan:
    policy: WorkflowPolicy
    script: WorkflowScript
    approval: Optional[ApprovalScope]
    contracts: Tuple[Mapping[str, Any], ...] = ()
    blocked: Tuple[Mapping[str, Any], ...] = ()
    executable: bool = False
    schema_version: str = WORKFLOW_SCHEMA_VERSION

    @property
    def fingerprint(self) -> str:
        return "wfpl-" + hashlib.sha256(json.dumps({
            "seed": self.policy.seed_url,
            "script": self.script.fingerprint,
            "approval": self.approval.approval_id,
        }, sort_keys=True).encode("utf-8")).hexdigest()[:24]

    @property
    def requests_planned(self) -> int:
        extra = sum(
            1 for a in self.script.actions
            if a.action_class in (ActionClass.READ_ONLY_NAVIGATION,
                                  ActionClass.TEST_DATA_SUBMISSION))
        # The seed navigation is itself one request.
        return 1 + extra

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "fingerprint": self.fingerprint,
            "program_id": self.policy.program_id,
            "asset": self.policy.asset,
            "seed": sanitize_target(self.policy.seed_url),
            "principal_context": self.policy.principal_context,
            "approval_id": (self.approval.approval_id
                            if self.approval is not None else ""),
            "executable": self.executable,
            "requests_planned": self.requests_planned,
            "max_network_requests": self.policy.max_network_requests,
            "script": self.script.to_dict(),
            "contracts": [dict(c) for c in self.contracts],
            "blocked": [dict(b) for b in self.blocked],
            "allowlist": self.policy.allowlist.to_dict(),
        }


def plan_workflow(policy: WorkflowPolicy, script: WorkflowScript,
                  approval: Optional[ApprovalScope] = None) -> WorkflowPlan:
    """Derive the per-action contracts.  Starts no browser."""
    contracts: List[Mapping[str, Any]] = []
    blocked: List[Mapping[str, Any]] = []
    executable = True
    total_requests = 1
    for action in script.actions:
        execution_class = _ACTION_TO_EXECUTION[action.action_class]
        # A declared action may name a relative route; it is resolved against
        # the approved seed before scope is decided.
        target = urljoin(
            policy.seed_url,
            action.target_url or action.submit_url or policy.seed_url)
        contract = execution_contract(
            execution_class, method=action.submit_method if
            action.action_class is ActionClass.TEST_DATA_SUBMISSION else "GET",
            target=target, approval=approval,
            action_fingerprint=action.fingerprint)
        entry = {
            "action": action.to_dict(),
            "contract": contract.to_dict(),
            "permitted": contract.permitted,
        }
        contracts.append(entry)
        if action.action_class in (ActionClass.READ_ONLY_NAVIGATION,
                                   ActionClass.TEST_DATA_SUBMISSION):
            total_requests += 1
            if not policy.allowlist.permits_navigation(
                    target, policy.seed_url):
                blocked.append({
                    "code": BlockerCode.OUT_OF_SCOPE_ASSET,
                    "action_fingerprint": action.fingerprint,
                    "detail": ("the action target is not a declared asset of "
                               "this program"),
                    "target": sanitize_target(target),
                })
                executable = False
        if not contract.permitted:
            executable = False
            blocked.append({
                "code": contract.blocker_code,
                "action_fingerprint": action.fingerprint,
                "detail": contract.blocker_detail,
                "target": sanitize_target(target),
            })
    if total_requests > policy.max_network_requests:
        executable = False
        blocked.append({
            "code": "planned_requests_exceed_bound",
            "detail": "the script plans %d navigations but the bound is %d"
                      % (total_requests, policy.max_network_requests),
        })
    return WorkflowPlan(policy=policy, script=script, approval=approval,
                        contracts=tuple(contracts), blocked=tuple(blocked),
                        executable=executable)


# ---------------------------------------------------------------------------
# Request-body shape capture (values never survive)
# ---------------------------------------------------------------------------

def _body_parameter_names(post_data: str, content_type: str) -> List[str]:
    """Value-free parameter names for a non-GraphQL request body."""
    text = str(post_data or "")[:_MAX_POST_DATA_BYTES]
    lowered = str(content_type or "").lower()
    names: List[str] = []
    if "json" in lowered or text.lstrip().startswith(("{", "[")):
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            payload = None
        if isinstance(payload, Mapping):
            for key in payload:
                safe = safe_name(str(key))
                if safe and safe not in names:
                    names.append(safe)
        return names[:64]
    if "x-www-form-urlencoded" in lowered or ("=" in text and "&" in text):
        for part in text.split("&"):
            safe = safe_name(part.split("=", 1)[0])
            if safe and safe not in names:
                names.append(safe)
        return names[:64]
    if text and "graphql" not in lowered:
        # An opaque body still tells us the method; it names no parameter.
        return []
    return names


# ---------------------------------------------------------------------------
# Journey state
# ---------------------------------------------------------------------------


def _now() -> float:
    return time.time()


class _WorkflowJourney:
    """Interception, capture and action execution for one workflow."""

    def __init__(self, policy: WorkflowPolicy,
                 script: WorkflowScript,
                 plan: WorkflowPlan) -> None:
        self.policy = policy
        self.script = script
        self.plan = plan
        self.allowlist = policy.allowlist
        self.seed_origin = _request_origin(policy.seed_url)
        self.allowed: List[Dict[str, Any]] = []
        self.blocked: List[Dict[str, Any]] = []
        self.responses: Dict[str, Dict[str, Any]] = {}
        self.finished: List[str] = []
        self.redirects: List[Dict[str, Any]] = []
        self.graphql: List[Dict[str, Any]] = []
        self.request_shapes: List[Dict[str, Any]] = []
        self.action_log: List[Dict[str, Any]] = []
        self.loaded = False
        self.bound_reached = False
        self.allowed_count = 0
        self.blocked_count = 0
        self.last_allowed_at = 0.0
        self.final_url = policy.seed_url
        self.ready_state = ""
        self.chunk_settle_reached = False
        self.dom: Dict[str, Any] = {}
        self.json_paths: List[str] = []
        self.limitations: List[str] = []
        self.stage = "start"

    # -- CDP events -------------------------------------------------------

    def on_event(self, event: Mapping[str, Any],
                 connection: CDPConnection) -> None:
        method = str(event.get("method", ""))
        params = event.get("params") or {}
        if method == "Network.requestWillBeSent":
            redirect = params.get("redirectResponse") or {}
            if redirect:
                self.redirects.append({
                    "url": _sanitized_url(str(
                        (params.get("request") or {}).get("url", ""))),
                    "status": int(redirect.get("status", 0) or 0),
                    "location": _sanitized_url(str(
                        (redirect.get("headers") or {}).get(
                            "Location", ""))),
                })
        elif method == "Fetch.requestPaused":
            self._request_paused(params, connection)
        elif method == "Network.responseReceived":
            request_id = str(params.get("requestId", ""))
            response = params.get("response") or {}
            self.responses[request_id] = {
                "status": int(response.get("status", 0) or 0),
                "content_type": str(response.get("mimeType", "") or "")[:128],
                "url": str(response.get("url", "") or ""),
            }
        elif method == "Network.loadingFinished":
            self.finished.append(str(params.get("requestId", "")))
        elif method == "Page.loadEventFired":
            self.loaded = True
        elif method == "Page.frameNavigated":
            frame = params.get("frame") or {}
            if not frame.get("parentId"):
                self.final_url = str(frame.get("url", "") or self.final_url)

    # -- interception -----------------------------------------------------

    def _approved_submission(self, url: str, method: str) -> Optional[str]:
        if not self.allowlist.permits_navigation(url, self.policy.seed_url):
            # An approved submission can never be an out-of-scope egress.
            return None
        for action in self.script.actions:
            if action.action_class is not ActionClass.TEST_DATA_SUBMISSION:
                continue
            contract = self._contract_for(action)
            if contract is None or not contract.permitted:
                continue
            approved_url = action.submit_url or url
            if str(method).upper() != str(
                    action.submit_method or "POST").upper():
                continue
            if sanitize_target(approved_url) == sanitize_target(url):
                return action.fingerprint
        return None

    def _contract_for(self, action: BrowserAction) -> Any:
        from agent.acquisition_contracts import ExecutionContract
        for entry in self.plan.contracts:
            if entry["action"]["action_fingerprint"] == action.fingerprint:
                return ExecutionContract(
                    execution_class=ExecutionClass(
                        entry["contract"]["execution_class"]),
                    permitted=bool(entry["contract"]["permitted"]),
                    method=str(entry["contract"]["method"]),
                    target=str(entry["contract"]["target"]),
                    action_fingerprint=str(
                        entry["contract"]["action_fingerprint"]),
                    approval_requirement=str(
                        entry["contract"]["approval_requirement"]),
                    blocker_code=str(
                        (entry["contract"].get("blocker") or {}).get(
                            "code", "")),
                    blocker_detail=str(
                        (entry["contract"].get("blocker") or {}).get(
                            "detail", "")),
                )
        return None

    def _is_attested_static(self, url: str, resource_type: str) -> bool:
        if self.allowlist.static_origin_for(url) is None:
            return False
        if resource_type in ("Script", "Stylesheet"):
            return True
        if resource_type == "Fetch":
            path = (urlsplit(url).path or "").lower()
            return path.endswith((".js", ".mjs", ".css"))
        return False

    def _reset_bound(self) -> None:
        self.bound_reached = False

    def _request_paused(self, params: Mapping[str, Any],
                        connection: CDPConnection) -> None:
        request = params.get("request") or {}
        request_id = str(params.get("requestId", ""))
        url = str(request.get("url", "") or "")
        method = str(request.get("method", "GET") or "GET").upper()
        resource_type = str(params.get("resourceType", "") or "Other")
        headers = request.get("headers") or {}
        content_type = ""
        if isinstance(headers, Mapping):
            for name, value in headers.items():
                if str(name).lower() == "content-type":
                    content_type = str(value)
                    break
        safe_url = _sanitized_url(url)
        in_scope = self.allowlist.permits_navigation(
            url, self.policy.seed_url)
        same_origin = self.allowlist.same_origin(
            url, self.policy.seed_url)
        attested_static = self._is_attested_static(url, resource_type)
        reason = ""
        if not in_scope and not attested_static:
            reason = "origin_not_attested"
        elif method not in ("GET", "HEAD"):
            reason = "non_read_method:%s" % method
        elif resource_type in ("Image", "Font", "Media"):
            reason = "static_media_resource"
        elif self.allowed_count >= self.policy.max_network_requests:
            reason = "network_bound_reached"
            self.bound_reached = True

        if reason.startswith("non_read_method"):
            self._capture_write_shape(url, method, request, content_type)
        elif reason == "origin_not_attested" and method not in ("GET", "HEAD"):
            self._capture_write_shape(url, method, request, content_type)

        approved = self._approved_submission(url, method) \
            if method not in ("GET", "HEAD") else None
        if approved and not reason.startswith("network_bound"):
            # The one submission the operator approved, and only that one.
            self.allowed_count += 1
            self.allowed.append({
                "request_id": request_id,
                "url": safe_url[:512],
                "method": method,
                "resource_type": resource_type,
                "same_origin": True,
                "in_scope": True,
                "approved_action": approved,
            })
            try:
                connection.send("Fetch.continueRequest",
                                {"requestId": request_id})
            except CDPError:
                pass
            return

        if reason:
            self.blocked_count += 1
            self.blocked.append({
                "url": safe_url[:512] or "<malformed>",
                "method": method,
                "resource_type": resource_type,
                "reason": reason,
            })
            try:
                connection.send("Fetch.failRequest", {
                    "requestId": request_id,
                    "errorReason": "BlockedByClient"})
            except CDPError:
                pass
            return

        interval = max(0, int(self.policy.request_interval_ms)) / 1000.0
        wait = interval - (time.monotonic() - self.last_allowed_at)
        if wait > 0:
            time.sleep(wait)
        self.last_allowed_at = time.monotonic()
        self.allowed_count += 1
        self.allowed.append({
            "request_id": request_id,
            "url": safe_url[:512],
            "method": method,
            "resource_type": resource_type,
            "same_origin": bool(same_origin),
            "in_scope": bool(in_scope),
            "attested_static": bool(attested_static),
        })
        try:
            kwargs: Dict[str, Any] = {"requestId": request_id}
            if in_scope and self.policy.auth_headers:
                merged = dict(headers) if isinstance(headers, Mapping) else {}
                for name, value in self.policy.auth_headers:
                    merged[name] = value
                kwargs["headers"] = [
                    {"name": str(n), "value": str(v)}
                    for n, v in merged.items()]
            connection.send("Fetch.continueRequest", kwargs)
        except CDPError:
            pass

    def _capture_write_shape(self, url: str, method: str,
                             request: Mapping[str, Any],
                             content_type: str) -> None:
        """Record what a blocked write *would* carry, then never send it."""
        post_data = request.get("postData")
        if not isinstance(post_data, str):
            post_data = ""
        shape = {
            "schema_version": WORKFLOW_SCHEMA_VERSION,
            "endpoint": sanitize_target(url),
            "method": method,
            "resource_type": "write",
            "parameter_names": [],
            "body_bytes": len(post_data.encode("utf-8", "replace")),
            "blocked": True,
        }
        graphql = capture_graphql_shape(post_data, content_type, url)
        if graphql.get("graphql"):
            shape["graphql"] = graphql
            if not any(existing.get("endpoint") == graphql["endpoint"] and
                       existing.get("operation_name") ==
                       graphql.get("operation_name") and
                       existing.get("operation_type") ==
                       graphql.get("operation_type")
                       for existing in self.graphql):
                self.graphql.append(graphql)
        else:
            # A GraphQL envelope's `query`/`variables` keys are not request
            # parameters of the endpoint; only a non-GraphQL body names them.
            shape["parameter_names"] = _body_parameter_names(
                post_data, content_type)
        self.request_shapes.append(shape)

    # -- action execution -------------------------------------------------

    def execute_actions(self, connection: CDPConnection) -> None:
        for index, action in enumerate(self.script.actions):
            contract = self._contract_for(action)
            if contract is None or not contract.permitted:
                self.blocked.append({
                    "url": sanitize_target(action.target_url or
                                           action.submit_url),
                    "method": "GET",
                    "resource_type": "action",
                    "reason": contract.blocker_code if contract is not None
                    else "action_not_in_plan",
                })
                self.action_log.append({
                    "index": index, "action": action.to_dict(),
                    "executed": False,
                    "reason": contract.blocker_code if contract is not None
                    else "action_not_in_plan",
                })
                continue
            try:
                executed = self._execute_one(connection, action)
            except _ActionFailure as exc:
                self.action_log.append({
                    "index": index, "action": action.to_dict(),
                    "executed": False, "reason": exc.code,
                })
                continue
            self.action_log.append({
                "index": index, "action": action.to_dict(),
                "executed": bool(executed), "reason": "",
            })

    def navigate_to(self, connection: CDPConnection, url: str) -> None:
        """Navigate and wait for this document's load, ready state and chunks.

        ``Page.loadEventFired`` is the commit signal: waiting only for
        ``document.readyState`` could read the *previous* document, which is
        already complete.
        """
        self.loaded = False
        connection.call("Page.navigate", {"url": url}, timeout=10.0)
        deadline = time.monotonic() + self.policy.timeout_ms / 1000.0
        while not self.loaded and time.monotonic() < deadline:
            connection.pump_once()
        self._wait_ready(connection)
        self._wait_chunks(connection)
        self.final_url = str(self._evaluate(
            connection, "location.href", timeout=4.0) or self.final_url)

    def _execute_one(self, connection: CDPConnection,
                     action: BrowserAction) -> bool:
        if action.action_class is ActionClass.OBSERVATION_ONLY:
            self.dom = self._dom_summary(connection)
            return True
        if action.action_class is ActionClass.READ_ONLY_NAVIGATION:
            target = urljoin(self.final_url or self.policy.seed_url,
                             action.target_url)
            if not self.allowlist.permits_navigation(
                    target, self.policy.seed_url):
                raise _ActionFailure(BlockerCode.OUT_OF_SCOPE_ASSET)
            self._reset_bound()
            self.navigate_to(connection, target)
            self._wait_route(connection, action.route_expectation)
            return True
        if action.action_class is ActionClass.FILL_WITHOUT_SUBMIT:
            expression = (
                "(function(){var el=document.querySelector(%s);"
                "if(!el){return false;}"
                "var v=%s;el.value=v;"
                "el.dispatchEvent(new Event('input',{bubbles:true}));"
                "el.dispatchEvent(new Event('change',{bubbles:true}));"
                "return true;})()" % (
                    json.dumps(action.selector),
                    json.dumps(action.fields[0][1] if action.fields else "")))
            filled = bool(self._evaluate(connection, expression, timeout=4.0))
            self._wait_chunks(connection, minimum_wait_ms=0)
            return filled
        if action.action_class is ActionClass.TEST_DATA_SUBMISSION:
            for name, value in action.fields:
                expression = (
                    "(function(){var f=document.querySelector(%s);"
                    "if(!f){return false;}"
                    "var el=f.querySelector('[name=\"'+%s+'\"]')||"
                    "document.querySelector('[name=\"'+%s+'\"]');"
                    "if(!el){return false;}el.value=%s;"
                    "return true;})()" % (
                        json.dumps(action.form_selector),
                        json.dumps(name), json.dumps(name), json.dumps(value)))
                if not self._evaluate(connection, expression, timeout=4.0):
                    raise _ActionFailure("form_field_not_found")
            submit = (
                "(function(){var f=document.querySelector(%s);"
                "if(!f){return false;}"
                "if(typeof f.requestSubmit==='function'){f.requestSubmit();}"
                "else{f.submit();}return true;})()" % json.dumps(
                    action.form_selector))
            if not self._evaluate(connection, submit, timeout=4.0):
                raise _ActionFailure("form_not_found")
            self._wait_chunks(connection)
            return True
        raise _ActionFailure(BlockerCode.STATE_CHANGING_BLOCKED)

    # -- waits ------------------------------------------------------------

    def _evaluate(self, connection: CDPConnection, expression: str,
                  *, timeout: float = 5.0) -> Any:
        try:
            result = connection.call(
                "Runtime.evaluate",
                {"expression": expression, "returnByValue": True,
                 "awaitPromise": True}, timeout=timeout)
        except CDPError as exc:
            raise _ActionFailure("evaluation_failed:%s" % type(exc).__name__)
        return (result.get("result") or {}).get("value")

    def _wait_ready(self, connection: CDPConnection) -> None:
        deadline = time.monotonic() + self.policy.timeout_ms / 1000.0
        while time.monotonic() < deadline:
            try:
                state = "".join(str(self._evaluate(
                    connection, "document.readyState", timeout=3.0) or ""))
            except _ActionFailure:
                return
            self.ready_state = state
            if state == "complete":
                return
            time.sleep(0.05)

    def _wait_route(self, connection: CDPConnection,
                    expected_template: str) -> None:
        """Wait for an explicitly declared SPA route only.

        A navigation with no declared route expectation ends when the document
        is ready; polling a guessed template would stall on a redirect.
        """
        if not str(expected_template).strip():
            return
        expected = normalize_route_key(expected_template)
        deadline = time.monotonic() + min(
            8.0, self.policy.timeout_ms / 1000.0)
        while time.monotonic() < deadline:
            try:
                href = str(self._evaluate(
                    connection, "location.href", timeout=3.0) or "")
            except _ActionFailure:
                return
            if href and normalize_route_key(href) == expected:
                return
            time.sleep(0.05)

    def _wait_chunks(self, connection: CDPConnection,
                     *, minimum_wait_ms: Optional[int] = None) -> None:
        """Wait until JS chunk loading stops changing the resource count.

        ``performance.getEntriesByType('resource')`` grows as a bundle pulls
        in a chunk; two identical consecutive samples after the idle window
        mean the chunk graph has settled.  This is observation, not a click.
        """
        idle_ms = self.policy.idle_ms if minimum_wait_ms is None \
            else int(minimum_wait_ms)
        deadline = time.monotonic() + self.policy.timeout_ms / 1000.0
        previous = ""
        stable_since = 0.0
        while time.monotonic() < deadline and not self.bound_reached:
            try:
                sample = str(self._evaluate(
                    connection,
                    "JSON.stringify({r:document.readyState,"
                    "n:performance.getEntriesByType('resource').length})",
                    timeout=3.0) or "")
            except _ActionFailure:
                break
            if sample and sample == previous:
                if stable_since == 0.0:
                    stable_since = time.monotonic()
                elif (time.monotonic() - stable_since) * 1000.0 >= idle_ms:
                    self.chunk_settle_reached = True
                    break
            else:
                stable_since = 0.0
                previous = sample
            time.sleep(0.06)
        if self.policy.settle_ms:
            time.sleep(self.policy.settle_ms / 1000.0)

    def _dom_summary(self, connection: CDPConnection) -> Dict[str, Any]:
        expression = r"""
(() => {
  const forms = Array.from(document.forms || []).slice(0, 20).map(f => ({
    action: f.action || '',
    method: (f.method || 'GET').toUpperCase(),
    fields: Array.from(f.elements || []).slice(0, 40)
      .map(e => e.name || '').filter(Boolean)
  }));
  const links = Array.from(document.querySelectorAll('a[href]'))
    .slice(0, 200).map(a => a.href);
  return JSON.stringify({forms, links,
    final_url: location.href, title: document.title || '',
    body_text: (document.body ? document.body.innerText : '').slice(0, 8000)});
})()
"""
        try:
            raw = self._evaluate(connection, expression, timeout=5.0)
            parsed = json.loads(raw or "{}")
            return parsed if isinstance(parsed, dict) else {}
        except (ValueError, _ActionFailure):
            return {}

    def collect_json_shapes(self, connection: CDPConnection) -> None:
        paths: List[str] = []
        for request_id in list(self.finished):
            info = self.responses.get(request_id) or {}
            if "json" not in str(info.get("content_type", "")).lower():
                continue
            try:
                result = connection.call(
                    "Network.getResponseBody", {"requestId": request_id},
                    timeout=4.0)
            except CDPError:
                continue
            body = result.get("body", "")
            if result.get("base64Encoded"):
                continue
            text = str(body)
            if len(text) > 2 * 1024 * 1024:
                continue
            if not text.lstrip().startswith(("{", "[")):
                continue
            paths.extend(_json_shape(text))
        self.json_paths = sorted(set(paths))[:400]


class _ActionFailure(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------
# Browser run
# ---------------------------------------------------------------------------


def _launch_workflow_browser(chrome: str, profile: Path, port: int
                             ) -> Any:
    return _launch_browser(chrome, profile, port, headless=True)


def run_browser_workflow(policy: WorkflowPolicy, script: WorkflowScript,
                         *, approval: Optional[ApprovalScope] = None
                         ) -> Dict[str, Any]:
    """Run one planned workflow.  Every step is gated by its contract."""
    plan = plan_workflow(policy, script, approval)
    if not plan.executable:
        return {
            "executed": False,
            "stop_reason": "workflow_not_permitted",
            "detail": "; ".join(
                str(b.get("code", "")) for b in plan.blocked)[:400],
            "requests_made": 0,
            "plan": plan.to_dict(),
        }
    chrome = _chrome_path(policy.chrome_path)
    if not chrome:
        return {"executed": False, "stop_reason": "browser_unavailable",
                "detail": "no Chrome/Chromium executable was found",
                "requests_made": 0, "plan": plan.to_dict()}
    owns_profile = not str(policy.profile_dir or "").strip()
    profile = (Path(tempfile.mkdtemp(prefix="bbh-workflow-profile-"))
               if owns_profile else Path(policy.profile_dir))
    profile.mkdir(parents=True, exist_ok=True)
    process = None
    connection = None
    journey = _WorkflowJourney(policy, script, plan)
    try:
        journey.stage = "startup"
        port = _free_port()
        process = _launch_workflow_browser(chrome, profile, port)
        journey.stage = "devtools"
        version = _wait_devtools(port)
        targets = _http_json("http://127.0.0.1:%d/json/list" % port)
        page = next((t for t in targets if t.get("type") == "page"), None)
        if page is None:
            raise WorkflowError("Chrome started no page target")
        journey.stage = "connect"
        connection = connect_to_page(
            str(page["webSocketDebuggerUrl"]),
            timeout=policy.timeout_ms / 1000.0)
        connection.set_event_handler(
            lambda event: journey.on_event(event, connection))
        journey.stage = "enable"
        connection.call("Page.enable")
        connection.call("Network.enable", {
            "maxTotalBufferSize": 8 * 1024 * 1024,
            "maxResourceBufferSize": 2 * 1024 * 1024})
        desktop_ua = str(version.get("User-Agent", "")).replace(
            "HeadlessChrome", "Chrome")
        if desktop_ua:
            connection.call("Network.setUserAgentOverride", {
                "userAgent": desktop_ua, "acceptLanguage": "en-US,en"})
        connection.call("Runtime.enable")
        # Channels Fetch cannot intercept are refused at the page boundary:
        # a WebSocket/EventSource would be an unobserved egress path.
        connection.call("Page.addScriptToEvaluateOnNewDocument", {
            "source": _EGRESS_REFUSAL_SCRIPT})
        try:
            connection.call("Network.setBypassServiceWorker",
                            {"bypass": True})
        except CDPError:
            journey.limitations.append(
                "the DevTools protocol rejected service-worker bypass; a "
                "registered worker could serve requests outside interception")
        connection.call("Fetch.enable", {
            "patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        journey.stage = "navigate"
        journey.navigate_to(connection, policy.seed_url)
        journey.stage = "actions"
        journey.execute_actions(connection)
        journey.stage = "dom"
        journey.dom = journey._dom_summary(connection)
        journey.collect_json_shapes(connection)
        return {
            "executed": True,
            "seed_url": sanitize_target(policy.seed_url),
            "final_url": sanitize_target(journey.final_url),
            "allowed": list(journey.allowed),
            "blocked": list(journey.blocked),
            "responses": [
                {"url": sanitize_target(str(info.get("url", ""))),
                 "status": int(info.get("status", 0) or 0),
                 "content_type": str(info.get("content_type", ""))[:128]}
                for info in journey.responses.values()],
            "redirects": list(journey.redirects),
            "allowed_count": journey.allowed_count,
            "blocked_count": journey.blocked_count,
            "bound_reached": journey.bound_reached,
            "ready_state": journey.ready_state,
            "chunk_settle_reached": journey.chunk_settle_reached,
            "dom": journey.dom,
            "json_paths": list(journey.json_paths),
            "graphql": list(journey.graphql),
            "request_shapes": list(journey.request_shapes),
            "action_log": list(journey.action_log),
            "principal_context": policy.principal_context,
            "profile": ("isolated-authenticated-profile" if policy.auth_headers
                        else "isolated-anonymous-profile"),
            "javascript_executed": True,
            "raw_body_retained": False,
            "credentials_retained": False,
            "limitations": list(journey.limitations),
            "plan": plan.to_dict(),
        }
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return {
            "executed": False,
            "stop_reason": "workflow_failed",
            "detail": "%s at %s: %s; events=%s" % (
                type(exc).__name__, journey.stage, str(exc)[:300],
                getattr(connection, "event_errors", [])[:3]),
            "requests_made": int(journey.allowed_count),
            "limitations": list(journey.limitations),
            "plan": plan.to_dict(),
        }
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
        if process is not None:
            try:
                process.terminate()
                process.wait(timeout=5)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
        if owns_profile:
            for attempt in range(4):
                try:
                    shutil.rmtree(profile)
                    break
                except OSError:
                    if attempt == 3:
                        break
                    time.sleep(0.2)


# ---------------------------------------------------------------------------
# From observation to an acquisition bundle
# ---------------------------------------------------------------------------


def _observation_provenance(
        *, policy: WorkflowPolicy, request_id: str, authorization_id: str,
        capability_id: str, source_evidence: str, extraction_method: str,
        confidence: float, eligibility_reason: str, source_url: str,
) -> Dict[str, Any]:
    return evidence_provenance(
        source_evidence=source_evidence,
        extraction_method=extraction_method,
        confidence=confidence,
        eligibility_reason=eligibility_reason,
        source_kind="browser_workflow",
        source_url=source_url,
        request_id=request_id,
        authorization_id=authorization_id,
        capability_id=capability_id,
        principal_context=policy.principal_context,
        operation_fingerprint="",
        transport="browser",
        retention_kind="observed_structure",
        redaction=("suppressed" if policy.auth_headers else "unauthenticated"),
        in_scope=True,
        scope_detail="host is a declared asset of the program",
    )


def workflow_to_bundle(
        journey: Mapping[str, Any], *, policy: WorkflowPolicy,
        request_id: str, authorization_id: str, capability_id: str,
        approval: Optional[ApprovalScope] = None,
) -> AcquisitionBundle:
    """Translate a value-free journey into typed acquisition candidates."""
    candidates: List[AcquisitionCandidate] = []
    blocked: List[Mapping[str, Any]] = []
    limitations: List[str] = []
    resources: List[str] = []

    def add(*, kind: str, method: str, url: str, execution_class: ExecutionClass,
            extraction_method: str, confidence: float, reason: str,
            name: str = "", location: str = "",
            action_fingerprint: str = "", also: int = 1) -> None:
        template = normalize_route_template(url)
        path = _path_of(template)
        if _is_static_path(path):
            return
        provenance = _observation_provenance(
            policy=policy, request_id=request_id,
            authorization_id=authorization_id, capability_id=capability_id,
            source_evidence="%s:%s" % (request_id, hashlib.sha256(
                (kind + "|" + template + "|" + name).encode(
                    "utf-8")).hexdigest()[:16]),
            extraction_method=extraction_method, confidence=confidence,
            eligibility_reason=reason, source_url=url)
        contract = execution_contract(
            execution_class, method=method, target=url, approval=approval,
            action_fingerprint=action_fingerprint)
        candidates.append(AcquisitionCandidate(
            kind=kind, program_id=policy.program_id, asset=policy.asset,
            method=method, route_template=template, provenance=provenance,
            execution=contract, name=name, location=location,
            resource_reference=(path if kind == "resource" else ""),
            also_observed=also))
        if path not in resources:
            resources.append(path)
        if kind == "endpoint":
            # A query key the request carried is a parameter of that endpoint.
            for part in urlsplit(url).query.split("&"):
                key = safe_name(part.split("=", 1)[0])
                if not key:
                    continue
                add(kind="parameter", method=method, url=url,
                    execution_class=execution_class,
                    extraction_method="browser_query_parameter",
                    confidence=max(0.5, confidence - 0.05),
                    reason=("the same-origin request carried this query key; "
                            "its value was stripped"),
                    name=key, location="query")

    final_url = str(journey.get("final_url", "") or policy.seed_url)
    add(kind="endpoint", method="GET", url=final_url,
        execution_class=ExecutionClass.READ_ONLY_NAVIGATION,
        extraction_method="browser_workflow_document", confidence=0.95,
        reason=("the approved workflow loaded this page in an isolated "
                "browser and executed its JavaScript"))
    for request in journey.get("allowed") or ():
        resource_type = str(request.get("resource_type", ""))
        if resource_type not in ("XHR", "Fetch", "Document"):
            continue
        if not bool(request.get("in_scope", True)):
            continue
        add(kind="endpoint", method=str(request.get("method", "GET")),
            url=str(request.get("url", "")),
            execution_class=ExecutionClass.OBSERVATION_ONLY,
            extraction_method="browser_workflow_%s" % resource_type.lower(),
            confidence=0.92,
            reason=("the application itself issued this same-origin request "
                    "while the approved workflow executed"))
    for shape in journey.get("request_shapes") or ():
        if not isinstance(shape, Mapping):
            continue
        graphql = shape.get("graphql") if isinstance(
            shape.get("graphql"), Mapping) else None
        execution_class = ExecutionClass.MUTATION if graphql and \
            graphql.get("operation_type") == "mutation" else \
            ExecutionClass.TEST_DATA_SUBMISSION
        if graphql and graphql.get("operation_type") == "subscription":
            execution_class = ExecutionClass.SUBSCRIPTION
        add(kind="endpoint", method=str(shape.get("method", "POST")),
            url=str(shape.get("endpoint", "")),
            execution_class=execution_class,
            extraction_method=("browser_graphql_request_shape" if graphql
                               else "browser_request_body_shape"),
            confidence=0.85,
            reason=("the application attempted this write while the workflow "
                    "executed; the request was blocked before transport and "
                    "only its shape was retained"))
        for parameter in shape.get("parameter_names") or ():
            add(kind="parameter", method=str(shape.get("method", "POST")),
                url=str(shape.get("endpoint", "")),
                execution_class=execution_class,
                extraction_method="browser_request_body_parameter",
                confidence=0.7,
                reason=("the blocked request named this body parameter"),
                name=str(parameter), location="body")
        if graphql:
            for field in graphql.get("field_names") or ():
                add(kind="parameter", method="POST",
                    url=str(graphql.get("endpoint", "")),
                    execution_class=execution_class,
                    extraction_method="browser_graphql_field",
                    confidence=0.7,
                    reason=("the blocked GraphQL operation selected this "
                            "field"), name=str(field), location="graphql_field")
            blocked.append({
                "code": (BlockerCode.MUTATION_BLOCKED
                         if execution_class is ExecutionClass.MUTATION
                         else BlockerCode.TEST_DATA_SUBMISSION_BLOCKED),
                "operation_type": str(graphql.get("operation_type", "")),
                "operation_name": str(graphql.get("operation_name", ""))[:64],
                "endpoint": str(graphql.get("endpoint", ""))[:512],
                "detail": ("the application attempted a GraphQL write; it was "
                           "blocked before transport and is not executed"),
            })
    for raw in journey.get("blocked") or ():
        reason = str(raw.get("reason", ""))
        if reason in ("origin_not_attested", "third_party_origin"):
            blocked.append({
                "code": BlockerCode.ORIGIN_NOT_ATTESTED,
                "endpoint": str(raw.get("url", ""))[:512],
                "method": str(raw.get("method", "")),
                "detail": ("the page attempted a request to an origin the "
                           "program has not attested; it was blocked"),
            })
        elif reason.startswith("non_read_method:"):
            if any(shape.get("endpoint") == str(raw.get("url", ""))[:512]
                   for shape in journey.get("request_shapes") or ()
                   if isinstance(shape, Mapping)):
                continue
            blocked.append({
                "code": BlockerCode.WRITE_METHOD_BLOCKED,
                "endpoint": str(raw.get("url", ""))[:512],
                "method": str(raw.get("method", "")),
                "detail": ("a non-read method was blocked before transport and "
                           "names no capturable body shape"),
            })
    for path in journey.get("json_paths") or ():
        add(kind="parameter", method="GET", url=final_url,
            execution_class=ExecutionClass.OBSERVATION_ONLY,
            extraction_method="browser_json_shape", confidence=0.65,
            reason=("a same-origin JSON response named this field path"),
            name=str(path), location="json_field")
    dom = journey.get("dom") or {}
    for raw in (dom.get("forms") or ())[:20]:
        if not isinstance(raw, Mapping):
            continue
        action_url = urljoin(final_url, str(raw.get("action", "") or final_url))
        method = str(raw.get("method", "GET") or "GET").upper()
        fields = [safe_name(str(f)) for f in raw.get("fields") or ()
                  if safe_name(str(f))]
        execution_class = ExecutionClass.READ_ONLY_QUERY \
            if method in ("GET", "HEAD") else ExecutionClass.TEST_DATA_SUBMISSION
        add(kind="endpoint", method=method, url=action_url,
            execution_class=execution_class,
            extraction_method="browser_dom_form", confidence=0.9,
            reason=("the loaded page declared this form; the workflow never "
                    "submitted it"))
        for field in fields:
            add(kind="parameter", method=method, url=action_url,
                execution_class=execution_class,
                extraction_method="browser_dom_form_field", confidence=0.85,
                reason=("the page declared this form field name"),
                name=field, location="query" if method in ("GET", "HEAD")
                else "body")
        if method not in ("GET", "HEAD"):
            blocked.append({
                "code": BlockerCode.FORM_SUBMISSION_BLOCKED,
                "endpoint": sanitize_target(action_url)[:512],
                "method": method,
                "detail": ("the page declares a write form; declaring it is "
                           "structure, submitting it needs a separate approval"),
            })
    for link in (dom.get("links") or ())[:200]:
        target = urljoin(final_url, str(link))
        if not policy.allowlist.permits_navigation(target, policy.seed_url):
            continue
        add(kind="endpoint", method="GET", url=target,
            execution_class=ExecutionClass.READ_ONLY_NAVIGATION,
            extraction_method="browser_dom_link", confidence=0.8,
            reason=("the loaded page itself linked to this same-asset path"))
    for action in journey.get("action_log") or ():
        if not isinstance(action, Mapping) or action.get("executed"):
            continue
        blocked.append({
            "code": str(action.get("reason", ""))[:64],
            "detail": ("a declared workflow action was not executed"),
            "action_fingerprint": str(
                (action.get("action") or {}).get("action_fingerprint", "")),
        })
    limitations.extend(str(item) for item in journey.get("limitations") or ())
    bundle = AcquisitionBundle.from_candidates(
        program_id=policy.program_id, asset=policy.asset,
        source_kind="browser_workflow",
        source_reference=policy.seed_url,
        candidates=candidates, blocked=blocked, limitations=limitations,
        requests_made=int(journey.get("allowed_count", 0) or 0))
    if not journey.get("chunk_settle_reached"):
        limitations.append(
            "the chunk graph did not settle before the idle deadline; a late "
            "chunk may have named further items")
    return bundle


def persist_workflow(
        root: Path, *, journey: Mapping[str, Any], bundle: AcquisitionBundle,
        policy: WorkflowPolicy, script: WorkflowScript,
        request_id: str, authorization_id: str, capability_id: str,
        approval: ApprovalScope,
) -> Dict[str, Any]:
    """Write the value-free journey, the surface record and the checkpoint."""
    root = Path(root)
    record = {
        "schema_version": WORKFLOW_SCHEMA_VERSION,
        "program_id": policy.program_id,
        "asset": policy.asset,
        "request_id": request_id,
        "authorization_id": authorization_id,
        "capability_id": capability_id,
        "approval_id": approval.approval_id,
        "seed_url": sanitize_target(policy.seed_url),
        "final_url": str(journey.get("final_url", "")),
        "principal_context": policy.principal_context,
        "profile": str(journey.get("profile", "")),
        "javascript_executed": bool(journey.get("javascript_executed")),
        "ready_state": str(journey.get("ready_state", "")),
        "chunk_settle_reached": bool(journey.get("chunk_settle_reached")),
        "allowed_count": int(journey.get("allowed_count", 0) or 0),
        "blocked_count": int(journey.get("blocked_count", 0) or 0),
        "bound_reached": bool(journey.get("bound_reached")),
        "allowed": [dict(item) for item in journey.get("allowed") or ()],
        "blocked": [dict(item) for item in journey.get("blocked") or ()],
        "responses": [dict(item) for item in journey.get("responses") or ()],
        "redirects": [dict(item) for item in journey.get("redirects") or ()],
        "graphql": [dict(item) for item in journey.get("graphql") or ()],
        "request_shapes": [dict(item) for item in
                           journey.get("request_shapes") or ()],
        "action_log": [dict(item) for item in journey.get("action_log") or ()],
        "json_paths": list(journey.get("json_paths") or ()),
        "dom": {
            "form_count": len((journey.get("dom") or {}).get("forms") or ()),
            "link_count": len((journey.get("dom") or {}).get("links") or ()),
        },
        "script": script.to_dict(),
        "allowlist": policy.allowlist.to_dict(),
        "bundle_digest": bundle.digest,
        "raw_body_retained": False,
        "credentials_retained": False,
        "values_retained": False,
    }
    out_dir = root / "browser_workflows"
    out_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(json.dumps(
        record, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    path = out_dir / ("%s.json" % digest[:32])
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True),
                   encoding="utf-8")
    os.replace(tmp, path)

    surface_dir = root / "application_surfaces"
    surface_dir.mkdir(parents=True, exist_ok=True)
    surface = bundle.to_surface_record()
    surface_digest = hashlib.sha256(json.dumps(
        surface, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    surface_path = surface_dir / ("%s.json" % surface_digest[:32])
    surface_tmp = surface_path.with_suffix(".json.tmp")
    surface_tmp.write_text(json.dumps(surface, indent=2, sort_keys=True),
                           encoding="utf-8")
    os.replace(surface_tmp, surface_path)
    return {
        "workflow_record": str(path),
        "workflow_digest": digest,
        "surface_record": str(surface_path),
        "surface_digest": surface_digest,
        "surface_schema_version": SURFACE_SCHEMA_VERSION,
    }


# ---------------------------------------------------------------------------
# The canonical, approval-gated entry
# ---------------------------------------------------------------------------

#: The registered capability's own declaration.  Form submission and any
#: state change are on its ``forbidden`` list; a workflow plan cannot widen it.
_CANONICAL_CAPABILITY = "controlled_browser_discovery"
_CANONICAL_ALLOWED_ACTIONS = frozenset({
    ActionClass.READ_ONLY_NAVIGATION.value,
    ActionClass.OBSERVATION_ONLY.value,
    ActionClass.FILL_WITHOUT_SUBMIT.value,
})


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise WorkflowError("unreadable %s: %s" % (path.name, exc)) from None
    if not isinstance(value, dict):
        raise WorkflowError("%s is not a JSON object" % path.name)
    return value


def execute_authorized_browser_workflow(
        root: Path, *, current_epoch: Optional[int] = None,
        chrome_path: str = "", max_network_requests: Optional[int] = None,
        asset_remaining: Optional[int] = None,
) -> Dict[str, Any]:
    """Run one workflow only after its exact approval is in force.

    Checks, in order, before a browser process exists: prepared root and
    issued context readable; capability matches; an operator approval is
    recorded; the target named by preparation and authorization is identical;
    the authorization has not expired; the program allowlist is attested; the
    declared actions are inside the capability's allowed classes; the request
    bound leaves room; and the checkpoint says this scope has not completed.
    """
    root = Path(root)
    try:
        prepared = _read_json(root / "prepared_campaign.json")
        issued = _read_json(root / "issued_context.json")
    except WorkflowError as exc:
        return {"executed": False, "stop_reason": "workflow_root_refused",
                "detail": str(exc), "requests_made": 0}
    capability_id = str(prepared.get("capability_id", ""))
    if capability_id != _CANONICAL_CAPABILITY:
        return {"executed": False,
                "stop_reason": "workflow_capability_mismatch",
                "detail": "the prepared root is not a browser workflow",
                "requests_made": 0}
    if not (root / "operator_execution_approval.json").is_file():
        return {"executed": False, "stop_reason": "workflow_approval_missing",
                "detail": "no operator execution approval is recorded",
                "requests_made": 0}
    target_url = str(issued.get("target_url", "") or "")
    if target_url != str(prepared.get("target_url", "") or ""):
        return {"executed": False, "stop_reason": "workflow_target_mismatch",
                "detail": ("the authorization and preparation name different "
                           "targets"), "requests_made": 0}
    epoch = int(current_epoch if current_epoch is not None else _now())
    try:
        expiration = int(issued.get("expiration_epoch", 0) or 0)
    except (TypeError, ValueError):
        expiration = 0
    if expiration and epoch > expiration:
        return {"executed": False,
                "stop_reason": "workflow_authorization_expired",
                "detail": "the browser workflow authorization has expired",
                "requests_made": 0}

    program_id = str(prepared.get("program_id", ""))
    asset = str(prepared.get("hostname", ""))
    if not program_id or not asset:
        return {"executed": False, "stop_reason": "workflow_root_refused",
                "detail": "the prepared root names no program or asset",
                "requests_made": 0}

    raw_allowlist = prepared.get("acquisition_allowlist")
    if isinstance(raw_allowlist, Mapping):
        allowlist_record = {"acquisition_allowlist": dict(raw_allowlist),
                            "scope_hosts": prepared.get("scope_hosts") or ()}
    else:
        # A program record kept beside the prepared root is the only other
        # attested source; a bare hostname is not an attestation.
        candidate_path = root / "program_record.json"
        if candidate_path.is_file():
            allowlist_record = _read_json(candidate_path)
        else:
            return {
                "executed": False,
                "stop_reason": "workflow_allowlist_unattested",
                "detail": ("the prepared root carries no attested acquisition "
                           "allowlist and no program record; a discovered "
                           "origin may never widen the allowlist"),
                "requests_made": 0,
            }
    try:
        allowlist = ProgramOriginAllowlist.from_record(
            allowlist_record, program_id=program_id)
    except AllowlistNotAttested as exc:
        return {"executed": False,
                "stop_reason": "workflow_allowlist_unattested",
                "detail": str(exc), "requests_made": 0}

    plan_path = root / "workflow_plan.json"
    if plan_path.is_file():
        raw_plan = _read_json(plan_path)
        try:
            script = WorkflowScript.from_records(raw_plan.get("actions") or ())
        except (WorkflowError, AcquisitionRefused) as exc:
            return {"executed": False, "stop_reason": "workflow_plan_refused",
                    "detail": str(exc), "requests_made": 0}
        for action in script.actions:
            if action.action_class.value not in _CANONICAL_ALLOWED_ACTIONS:
                return {
                    "executed": False,
                    "stop_reason": "workflow_capability_forbids_action",
                    "detail": (
                        "the registered capability %s forbids action class %s; "
                        "a separate capability and a separate operator approval "
                        "are required before it can execute"
                        % (capability_id, action.action_class.value)),
                    "requests_made": 0,
                    "blocked_action": action.to_dict(),
                }
    else:
        script = WorkflowScript(actions=())

    try:
        bound = int((prepared.get("target_inputs") or {}).get(
            "max_network_requests", 20) or 20)
    except (TypeError, ValueError):
        bound = 20
    bound = max(1, min(bound, 80))
    if max_network_requests is not None:
        bound = min(bound, max(1, int(max_network_requests)))
    if asset_remaining is not None and int(asset_remaining) > 0:
        bound = min(bound, int(asset_remaining))
    if bound < 1:
        return {"executed": False,
                "stop_reason": "workflow_budget_exhausted",
                "detail": "no campaign or per-asset request budget remains",
                "requests_made": 0}

    seed_host = str(urlsplit(target_url).hostname or "").lower()
    if not seed_host or seed_host != asset.lower():
        return {"executed": False, "stop_reason": "workflow_asset_mismatch",
                "detail": ("the prepared asset label and the target's host "
                           "differ; evidence would be attributed to the wrong "
                           "asset"), "requests_made": 0}
    checkpoint = DiscoveryCheckpoint(root, program_id=program_id,
                                     asset=seed_host)
    key = completion_key(
        "browser_workflow", program_id=program_id, asset=asset,
        scope="%s|%s|%s" % (target_url, script.fingerprint, bound))
    completed = checkpoint.completed(key)
    if completed is not None:
        return checkpoint.already_completed_result(completed)

    if allowlist.asset_for(target_url) is None:
        return {"executed": False, "stop_reason": "workflow_seed_out_of_scope",
                "detail": ("the prepared target is not a declared asset of "
                           "this program's attested allowlist"),
                "requests_made": 0}
    try:
        policy = WorkflowPolicy(
            seed_url=target_url, program_id=program_id,
            asset=seed_host or asset, allowlist=allowlist,
            max_network_requests=bound, chrome_path=chrome_path)
    except (WorkflowError, AcquisitionRefused) as exc:
        return {"executed": False, "stop_reason": "workflow_policy_refused",
                "detail": str(exc)[:300], "requests_made": 0}
    approval_reference = str((_read_json(
        root / "operator_execution_approval.json")).get(
            "approval_reference", "") or "").strip()
    if not approval_reference:
        return {"executed": False, "stop_reason": "workflow_approval_missing",
                "detail": ("the approval file names no recorded approval "
                           "reference; an unexplained marker is not an "
                           "approval"), "requests_made": 0}
    approval_id = approval_reference
    approval = read_only_approval(approval_id)
    journey = run_browser_workflow(policy, script, approval=approval)
    if not journey.get("executed"):
        return {"executed": False,
                "stop_reason": str(journey.get("stop_reason", "workflow_failed")),
                "detail": str(journey.get("detail", ""))[:500],
                "requests_made": int(journey.get("requests_made", 0) or 0),
                "plan": journey.get("plan"),
                }
    request_id = "workflow-%s" % hashlib.sha256(
        (target_url + "|" + str(issued.get("auth_id", "")) + "|" +
         script.fingerprint).encode("utf-8")).hexdigest()[:16]
    authorization_id = str(issued.get("auth_id", ""))
    bundle = workflow_to_bundle(
        journey, policy=policy, request_id=request_id,
        authorization_id=authorization_id, capability_id=capability_id,
        approval=approval)
    persisted = persist_workflow(
        root, journey=journey, bundle=bundle, policy=policy, script=script,
        request_id=request_id, authorization_id=authorization_id,
        capability_id=capability_id, approval=approval)
    checkpoint.mark(key, result_digest=bundle.digest,
                    requests_made=int(journey.get("allowed_count", 0) or 0),
                    detail="browser workflow completed")
    publication = semantic_publication(
        "browser_application_surface",
        provenance=bundle.candidates[0].provenance if bundle.candidates
        else {"authorization_id": authorization_id},
        established=True,
        detail="the workflow observed the application's own structure")
    return {
        "executed": True,
        "requests_made": int(journey.get("allowed_count", 0) or 0),
        "request_id": request_id,
        "authorization_id": authorization_id,
        "principal_context": policy.principal_context,
        "workflow": {
            "allowed_count": int(journey.get("allowed_count", 0) or 0),
            "blocked_count": int(journey.get("blocked_count", 0) or 0),
            "chunk_settle_reached": bool(journey.get("chunk_settle_reached")),
            "graphql_operations": len(journey.get("graphql") or ()),
            "actions_executed": sum(
                1 for entry in journey.get("action_log") or ()
                if isinstance(entry, Mapping) and entry.get("executed")),
            "profile": str(journey.get("profile", "")),
        },
        "acquisition": {
            "candidate_count": len(bundle.candidates),
            "planner_candidate_count": len(bundle.planner_candidates()),
            "blocked_count": len(bundle.blocked),
            "digest": bundle.digest,
            "schema_version": ACQUISITION_SCHEMA_VERSION,
        },
        "persisted": persisted,
        "semantic_publication": publication,
    }
