"""Authorized browser-backed application discovery.

One approved journey loads ONE in-scope seed page in an isolated Chrome
profile, executes its JavaScript, and observes only same-origin GET/HEAD
requests.  Every request is intercepted through CDP before transport:
third-party origins, POST/PUT/PATCH/DELETE, form submissions and clicks are
blocked and recorded.  The profile contains no personal cookies or sessions.

The durable result is a value-free application surface plus a journey record:
sanitized URLs (query values stripped), parameter names, JSON field paths,
form field names, response status/content-type and per-item provenance.  Raw
bodies, tokens, cookies, credentials and secret query values are never
written.

This adapter is separate from the frozen Phase 31 caller.  A browser journey
is target-facing work with its own exact preparation/approval record and
network bound; it authorizes no mutation and no Phase 31 request.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence
from urllib.parse import parse_qs, urlsplit
from urllib.request import ProxyHandler, build_opener

from agent.application_surface import (
    SURFACE_SCHEMA_VERSION, _canonical_endpoint, _is_static_path,
    _path_of, _safe_parameter_name)
from agent.cdp_client import CDPConnection, CDPError, connect_to_page

__all__ = [
    "BROWSER_SCHEMA_VERSION",
    "BrowserPolicy",
    "normalize_route_template",
    "run_browser_journey",
    "capture_browser_surface",
    "execute_authorized_browser_discovery",
    "execute_authorized_browser_acquisition",
]

BROWSER_SCHEMA_VERSION = "bbh-browser-discovery-v1"
_MAX_BODY_FOR_SHAPES = 2 * 1024 * 1024
_MAX_JSON_NODES = 4000


class BrowserPolicyError(RuntimeError):
    pass


@dataclasses.dataclass(frozen=True)
class BrowserPolicy:
    seed_url: str
    max_network_requests: int = 20
    timeout_ms: int = 20000
    idle_ms: int = 1200
    chrome_path: str = ""
    allow_subresources: bool = True
    request_interval_ms: int = 500
    first_party_hosts: tuple = ()
    auth_headers: tuple = ()
    profile_dir: str = ""

    def __post_init__(self) -> None:
        if self.max_network_requests < 1 or self.max_network_requests > 80:
            raise BrowserPolicyError("browser request bound must be 1..80")
        if self.timeout_ms < 1000 or self.timeout_ms > 60000:
            raise BrowserPolicyError("browser journey timeout must be 1..60 s")
        parts = urlsplit(self.seed_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise BrowserPolicyError("browser seed must be an absolute URL")
        if parts.username is not None or parts.password is not None:
            raise BrowserPolicyError("browser seed must not carry userinfo")


_LOCALE_SEGMENTS = frozenset({
    "en", "en-us", "en-gb", "en-au", "en-ca", "de", "de-de", "fr", "fr-fr",
    "es", "es-es", "it", "it-it", "nl", "nl-nl", "pt", "pt-br", "pt-pt",
    "ja", "ja-jp", "ko", "ko-kr", "zh", "zh-cn", "zh-tw", "ru", "pl", "sv",
    "da", "no", "fi", "cs", "sk", "hu", "ro", "bg", "el", "tr", "ar", "he",
    "th", "vi", "id", "ms", "uk", "hr", "sl", "sr", "lt", "lv", "et", "is",
})
_UUID_RE = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-"
    r"[0-9a-f]{12}$")
_NUMBER_RE = re.compile(r"^\d+$")
_HEX_RE = re.compile(r"(?i)^[0-9a-f]{16,}$")


def _template_segment(segment: str) -> str:
    lowered = segment.lower()
    if lowered in _LOCALE_SEGMENTS:
        return "{locale}"
    if _UUID_RE.match(segment) or _NUMBER_RE.match(segment) or \
            _HEX_RE.match(segment):
        return "{id}"
    return segment


def normalize_route_template(url: str) -> str:
    """A value-free semantic route template.

    Locale prefixes collapse to ``{locale}``; numeric/UUID/hex identifiers
    collapse to ``{id}``; query keys are sorted and never carry values.
    """
    parts = urlsplit(str(url or ""))
    path = parts.path or "/"
    segments = [_template_segment(s) for s in path.split("/") if s]
    template = "/" + "/".join(segments)
    if path.endswith("/") and template != "/":
        template += "/"
    keys = []
    for name in parse_qs(parts.query, keep_blank_values=True):
        safe = _safe_parameter_name(name)
        if safe and safe not in keys:
            keys.append(safe)
    if keys:
        template += "?" + "&".join(sorted(keys))
    return template


def _now() -> float:
    return time.time()


def _free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def _chrome_path(explicit: str = "") -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    env = os.environ.get("BBH_CHROME_PATH", "")
    if env:
        candidates.append(env)
    candidates.extend([
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.join(os.environ.get("LOCALAPPDATA", ""),
                     "Google", "Chrome", "Application", "chrome.exe"),
        "/usr/bin/google-chrome", "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ])
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return ""


def _http_json(url: str, *, timeout: float = 10.0) -> Any:
    opener = build_opener(ProxyHandler({}))
    with opener.open(url, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def _wait_devtools(port: int, *, timeout: float = 12.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_error = ""
    while time.monotonic() < deadline:
        try:
            return _http_json("http://127.0.0.1:%d/json/version" % port)
        except Exception as exc:  # noqa: BLE001 - startup race
            last_error = type(exc).__name__
            time.sleep(0.15)
    raise BrowserPolicyError("Chrome DevTools did not start (%s)" % last_error)


def _json_paths(value: Any, *, prefix: str = "$", depth: int = 0,
                out: Optional[List[str]] = None) -> List[str]:
    if out is None:
        out = []
    if len(out) >= _MAX_JSON_NODES or depth > 8:
        return out
    if isinstance(value, dict):
        for key, child in value.items():
            name = str(key)[:64]
            path = "%s.%s" % (prefix, name)
            safe = _safe_parameter_name(name)
            if safe:
                out.append(path)
            _json_paths(child, prefix=path, depth=depth + 1, out=out)
    elif isinstance(value, list):
        for child in value[:20]:
            _json_paths(child, prefix=prefix + "[]", depth=depth + 1, out=out)
    return out


def _json_shape(body: str) -> List[str]:
    try:
        parsed = json.loads(body)
    except (TypeError, ValueError):
        return []
    return _json_paths(parsed)


def _body_shape_from_cdp(connection: CDPConnection, request_id: str
                         ) -> List[str]:
    try:
        result = connection.call(
            "Network.getResponseBody", {"requestId": request_id},
            timeout=4.0)
    except CDPError:
        return []
    body = result.get("body", "")
    if result.get("base64Encoded"):
        try:
            import base64
            raw = base64.b64decode(body.encode("ascii"), validate=False)
        except Exception:
            return []
    else:
        raw = str(body).encode("utf-8", "replace")
    if len(raw) > _MAX_BODY_FOR_SHAPES:
        return []
    text = raw.decode("utf-8", "replace")
    if not text.lstrip().startswith(("{", "[")):
        return []
    return _json_shape(text)


def _dom_summary(connection: CDPConnection) -> Dict[str, Any]:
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
    body_text: (document.body ? document.body.innerText : '').slice(0, 12000)});
})()
"""
    try:
        result = connection.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True,
             "awaitPromise": True}, timeout=5.0)
        raw = ((result.get("result") or {}).get("value") or "{}")
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (CDPError, ValueError):
        return {}


def _fetch_allowlist(seed_url: str) -> tuple:
    parts = urlsplit(seed_url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    origin = "%s://%s:%d" % (scheme, host, port)
    return scheme, host, port, origin


def _request_origin(url: str) -> tuple:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return scheme, host, port, "%s://%s:%d" % (scheme, host, port)


def _sanitized_url(url: str) -> str:
    from agent.dynamic_discovery import _sanitize_url
    return _sanitize_url(str(url or "")) or ""


class _Journey:
    def __init__(self, policy: BrowserPolicy) -> None:
        self.policy = policy
        self.scheme, self.host, self.port, self.origin = _fetch_allowlist(
            policy.seed_url)
        self.allowed: List[Dict[str, Any]] = []
        self.blocked: List[Dict[str, Any]] = []
        self.responses: Dict[str, Dict[str, Any]] = {}
        self.redirects: List[Dict[str, Any]] = []
        self.finished: List[str] = []
        self.allowed_count = 0
        self.blocked_count = 0
        self.bound_reached = False
        self.loaded = False
        self.last_allowed_at = 0.0
        self.first_party_hosts = tuple(
            str(h).lower().lstrip(".") for h in policy.first_party_hosts
            if str(h).strip())
        self.auth_headers = tuple(
            (str(name), str(value)) for name, value in policy.auth_headers
            if str(name).strip() and str(value).strip())
        self.final_url = policy.seed_url

    def on_event(self, event: Mapping[str, Any],
                 connection: CDPConnection) -> None:
        method = str(event.get("method", ""))
        params = event.get("params") or {}
        if method == "Network.requestWillBeSent":
            redirect = params.get("redirectResponse") or {}
            if redirect:
                self.redirects.append({
                    "url": _sanitized_url(str(params.get(
                        "request", {}).get("url", ""))),
                    "status": int(redirect.get("status", 0) or 0),
                    "location": _sanitized_url(str(
                        redirect.get("headers", {}).get("Location", ""))),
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

    def _is_first_party_static(self, host: str, url: str = "") -> bool:
        host = str(host or "").lower()
        return any(host == allowed or host.endswith("." + allowed)
                   for allowed in self.first_party_hosts)

    def _request_paused(self, params: Mapping[str, Any],
                        connection: CDPConnection) -> None:
        request = params.get("request") or {}
        request_id = str(params.get("requestId", ""))
        url = str(request.get("url", "") or "")
        method = str(request.get("method", "GET") or "GET").upper()
        resource_type = str(params.get("resourceType", "") or "Other")
        safe_url = _sanitized_url(url)
        reason = ""
        origin = _request_origin(url)
        same_origin = origin[:3] == (self.scheme, self.host, self.port)
        first_party_static = (
            not same_origin
            and (resource_type in ("Script", "Stylesheet")
                 or (resource_type == "Fetch"
                     and urlsplit(url).path.lower().endswith(
                         (".js", ".mjs", ".css"))))
            and self._is_first_party_static(origin[1], url))
        if not same_origin and not first_party_static:
            reason = "third_party_origin"
        elif method not in ("GET", "HEAD"):
            reason = "non_read_method:%s" % method
        elif resource_type in ("Image", "Font", "Media"):
            reason = "static_media_resource"
        elif self.allowed_count >= self.policy.max_network_requests:
            reason = "network_bound_reached"
            self.bound_reached = True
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
            "same_origin": same_origin,
        })
        try:
            kwargs = {"requestId": request_id}
            if same_origin and self.auth_headers:
                headers = dict(request.get("headers") or {})
                for name, value in self.auth_headers:
                    headers[name] = value
                kwargs["headers"] = [
                    {"name": str(name), "value": str(value)}
                    for name, value in headers.items()]
            connection.send("Fetch.continueRequest", kwargs)
        except CDPError:
            pass


def _launch_browser(chrome: str, profile: Path, port: int, *,
                    headless: bool = True,
                    initial_url: str = "about:blank") -> subprocess.Popen:
    argv = [
        chrome,
        *(["--headless=new"] if headless else []),
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-domain-reliability",
        "--disable-features=Translate,OptimizationHints,MediaRouter,"
        "InterestFeedContentSuggestions",
        "--metrics-recording-only",
        "--no-pings",
        "--remote-allow-origins=*",
        "--remote-debugging-address=127.0.0.1",
        "--remote-debugging-port=%d" % port,
        "--user-data-dir=%s" % profile,
        initial_url,
    ]
    return subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def run_browser_journey(policy: BrowserPolicy) -> Dict[str, Any]:
    """Execute one isolated journey and return value-free observations."""
    chrome = _chrome_path(policy.chrome_path)
    if not chrome:
        return {"executed": False,
                "stop_reason": "browser_unavailable",
                "detail": "no Chrome/Chromium executable was found"}
    owns_profile = not str(policy.profile_dir or "").strip()
    profile = (Path(tempfile.mkdtemp(prefix="bbh-browser-profile-"))
               if owns_profile else Path(policy.profile_dir))
    profile.mkdir(parents=True, exist_ok=True)
    process = None
    connection = None
    stage = "startup"
    try:
        port = _free_port()
        process = _launch_browser(chrome, profile, port)
        stage = "devtools"
        version = _wait_devtools(port)
        targets = _http_json("http://127.0.0.1:%d/json/list" % port)
        page = next((t for t in targets if t.get("type") == "page"), None)
        if page is None:
            raise BrowserPolicyError("Chrome started no page target")
        stage = "connect"
        connection = connect_to_page(str(page["webSocketDebuggerUrl"]),
                                     timeout=policy.timeout_ms / 1000.0)
        journey = _Journey(policy)
        connection.set_event_handler(
            lambda event: journey.on_event(event, connection))
        stage = "enable"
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
        connection.call("Fetch.enable", {
            "patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        stage = "navigate"
        connection.call("Page.navigate", {"url": policy.seed_url},
                        timeout=10.0)
        deadline = time.monotonic() + policy.timeout_ms / 1000.0
        while time.monotonic() < deadline and not journey.loaded:
            connection.pump_once()
        idle_deadline = time.monotonic() + policy.idle_ms / 1000.0
        while time.monotonic() < idle_deadline and not journey.bound_reached:
            connection.pump_once()
        # Settle one more short window so late application XHRs are observed.
        settle = time.monotonic() + 0.5
        while time.monotonic() < settle and not journey.bound_reached:
            connection.pump_once()
        stage = "dom"
        dom = _dom_summary(connection)
        json_paths: List[str] = []
        for request_id in list(journey.finished):
            info = journey.responses.get(request_id) or {}
            content_type = str(info.get("content_type", "")).lower()
            if "json" not in content_type:
                continue
            json_paths.extend(_body_shape_from_cdp(connection, request_id))
        return {
            "executed": True,
            "seed_url": policy.seed_url,
            "final_url": journey.final_url,
            "allowed": list(journey.allowed),
            "blocked": list(journey.blocked),
            "responses": {k: dict(v) for k, v in journey.responses.items()},
            "redirects": list(journey.redirects),
            "allowed_count": journey.allowed_count,
            "blocked_count": journey.blocked_count,
            "bound_reached": journey.bound_reached,
            "dom": dom,
            "json_paths": sorted(set(json_paths))[:400],
            "profile": "isolated-anonymous",
            "javascript_executed": True,
        }
    except Exception as exc:  # noqa: BLE001 - reported, never swallowed
        return {"executed": False, "stop_reason": "browser_journey_failed",
                "detail": "%s at %s: %s; events=%s" % (
                    type(exc).__name__, stage, str(exc)[:300],
                    getattr(connection, "event_errors", [])[:3])}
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


def _provenance(*, source_evidence: str, extraction_method: str,
                confidence: float, eligibility_reason: str,
                source_url: str, request_id: str, authorization_id: str,
                capability_id: str, principal_context: str =
                "isolated-anonymous-profile") -> Dict[str, Any]:
    return {
        "source_evidence": source_evidence[:256],
        "extraction_method": extraction_method[:96],
        "confidence": round(float(confidence), 3),
        "eligibility_reason": eligibility_reason[:500],
        "source_kind": "browser_journey",
        "source_url": source_url[:512],
        "request_id": request_id[:128],
        "authorization_id": authorization_id[:128],
        "capability_id": capability_id[:128],
        "principal_context": principal_context[:128],
    }


def capture_browser_surface(
        root: Path, *, asset: str, program_id: str, request_id: str,
        authorization_id: str, capability_id: str,
        journey: Mapping[str, Any],
        principal_context: str = "isolated-anonymous-profile",
) -> Optional[Dict[str, Any]]:
    """Translate a journey into the existing durable surface schema."""
    host = str(asset or "").lower()
    seed = str(journey.get("seed_url", ""))
    final_url = str(journey.get("final_url", "") or seed)
    if not host or not seed:
        return None
    endpoints: Dict[tuple, Dict[str, Any]] = {}
    parameters: Dict[tuple, Dict[str, Any]] = {}
    workflows: List[Dict[str, Any]] = []
    resources: List[str] = []
    json_paths = list(journey.get("json_paths") or [])

    def add(url: str, method: str, kind: str, confidence: float,
            reason: str, field_names: Sequence[str] = (),
            source: str = "") -> None:
        canonical = _canonical_endpoint(url, asset=host)
        if not canonical:
            return
        path = _path_of(canonical)
        if _is_static_path(path):
            return
        template = normalize_route_template(canonical)
        keys = []
        for part in urlsplit(canonical).query.split("&"):
            safe = _safe_parameter_name(part.split("=", 1)[0])
            if safe and safe not in keys:
                keys.append(safe)
        for name in field_names:
            safe = _safe_parameter_name(name)
            if safe and safe not in keys:
                keys.append(safe)
        key = (template, method.upper())
        if key in endpoints:
            existing = endpoints[key]
            merged = list(existing.get("parameters") or ())
            for name in keys:
                if name not in merged:
                    merged.append(name)
            existing["parameters"] = merged
            for name in keys:
                pkey = (name, "query")
                parameters.setdefault(pkey, {
                    "name": name, "location": "query",
                    "provenance": existing["provenance"]})
            return
        provenance = _provenance(
            source_evidence=source or ("%s:%s" % (
                request_id, hashlib.sha256(
                    canonical.encode("utf-8")).hexdigest()[:16])),
            extraction_method=kind, confidence=confidence,
            eligibility_reason=reason, source_url=canonical,
            request_id=request_id, authorization_id=authorization_id,
            capability_id=capability_id,
            principal_context=principal_context)
        endpoint = "%s://%s%s" % (
            urlsplit(seed).scheme, urlsplit(seed).netloc, path)
        if keys:
            endpoint += "?" + "&".join(keys)
        endpoints[key] = {
            "endpoint": endpoint, "method": method.upper(), "kind": kind,
            "parameters": keys, "route_template": template,
            "provenance": provenance,
        }
        for name in keys:
            pkey = (name, "query")
            parameters.setdefault(pkey, {
                "name": name, "location": "query",
                "provenance": provenance})
        if path not in resources:
            resources.append(path)

    add(final_url, "GET", "browser_document", 0.95,
        "the approved page loaded in the isolated browser and declared "
        "these application items")
    for request in journey.get("allowed") or ():
        resource_type = str(request.get("resource_type", ""))
        if resource_type not in ("XHR", "Fetch", "Document"):
            continue
        if not bool(request.get("same_origin", True)):
            continue
        add(str(request.get("url", "")),
            str(request.get("method", "GET")),
            "browser_%s" % resource_type.lower(), 0.92,
            "the application itself issued this same-origin request while "
            "the authorized page executed",
            source="browser:%s" % str(request.get("request_id", ""))[:64])
    for path in json_paths:
        safe = str(path)[:160]
        if safe and ("json_field", safe) not in parameters:
            parameters[("json_field", safe)] = {
                "name": safe, "location": "json_field",
                "provenance": _provenance(
                    source_evidence="%s:json:%s" % (request_id, safe),
                    extraction_method="browser_json_shape",
                    confidence=0.65,
                    eligibility_reason="a same-origin JSON response named "
                                       "this field path while the authorized "
                                       "page executed",
                    source_url=final_url, request_id=request_id,
                    authorization_id=authorization_id,
                    capability_id=capability_id,
                    principal_context=principal_context)}
    dom = journey.get("dom") or {}
    for raw in (dom.get("forms") or ())[:20]:
        if not isinstance(raw, Mapping):
            continue
        action = str(raw.get("action", "") or final_url)
        method = str(raw.get("method", "GET") or "GET").upper()
        fields = [str(f) for f in raw.get("fields") or ()
                  if str(f).strip()]
        add(action, method, "browser_dom_form", 0.9,
            "the loaded page declared this form action and field names; "
            "the form was not submitted",
            field_names=fields)
        canonical = _canonical_endpoint(action, asset=host)
        if canonical:
            workflows.append({
                "action_path": _path_of(canonical),
                "action_endpoint": canonical,
                "method": method,
                "field_names": [n for n in (_safe_parameter_name(f)
                                            for f in fields) if n][:32],
                "provenance": _provenance(
                    source_evidence="%s:form:%s" % (
                        request_id, hashlib.sha256(
                            canonical.encode("utf-8")).hexdigest()[:16]),
                    extraction_method="browser_dom_form", confidence=0.9,
                    eligibility_reason="the page declared this form; it "
                                       "was never submitted",
                    source_url=canonical, request_id=request_id,
                    authorization_id=authorization_id,
                    capability_id=capability_id,
                    principal_context=principal_context)})
    for link in (dom.get("links") or ())[:200]:
        add(str(link), "GET", "browser_dom_link", 0.8,
            "the loaded page itself linked to this same-origin endpoint")

    if not endpoints:
        return None
    record = {
        "schema_version": SURFACE_SCHEMA_VERSION,
        "program_id": str(program_id),
        "asset": host,
        "root_path": "/",
        "endpoints": list(endpoints.values()),
        "parameters": list(parameters.values()),
        "workflows": workflows,
        "resources": resources,
        "blocked_reasons": [],
        "request_id": request_id,
        "authorization_id": authorization_id,
        "capability_id": capability_id,
        "source": "browser_journey",
        "route_templates": sorted({e["route_template"]
                                   for e in endpoints.values()}),
    }
    out_dir = Path(root) / "application_surfaces"
    digest = hashlib.sha256(json.dumps(
        {"asset": host, "request": request_id,
         "routes": sorted(endpoints)}, sort_keys=True,
        default=str).encode("utf-8")).hexdigest()
    path = out_dir / ("%s.json" % digest[:32])
    out_dir.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True),
                   encoding="utf-8")
    os.replace(tmp, path)
    return {"record": str(path), "digest": digest,
            "surface": record}


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BrowserPolicyError("unreadable %s: %s" % (path.name, exc)) from None
    if not isinstance(value, dict):
        raise BrowserPolicyError("%s is not a JSON object" % path.name)
    return value


def execute_authorized_browser_discovery(
        root: Path, *, current_epoch: Optional[int] = None,
        chrome_path: str = "", max_network_requests: Optional[int] = None,
        asset_remaining: Optional[int] = None,
        first_party_hosts: Sequence[str] = (),
) -> Dict[str, Any]:
    """Run one browser journey ONLY after its exact approval is in force.

    The prepared root, the issued authorization and the execution approval
    are all read from disk; a missing or mismatched one refuses before any
    browser process starts.
    """
    root = Path(root)
    try:
        prepared = _read_json(root / "prepared_campaign.json")
        issued = _read_json(root / "issued_context.json")
    except BrowserPolicyError as exc:
        return {"executed": False, "stop_reason": "browser_root_refused",
                "detail": str(exc), "requests_made": 0}
    if str(prepared.get("capability_id", "")) != \
            "controlled_browser_discovery":
        return {"executed": False,
                "stop_reason": "browser_capability_mismatch",
                "detail": "the prepared root is not a browser journey",
                "requests_made": 0}
    if not (root / "operator_execution_approval.json").is_file():
        return {"executed": False, "stop_reason": "browser_approval_missing",
                "detail": "no operator execution approval is recorded",
                "requests_made": 0}
    target_url = str(issued.get("target_url", "") or "")
    if target_url != str(prepared.get("target_url", "") or ""):
        return {"executed": False, "stop_reason": "browser_target_mismatch",
                "detail": "the authorization and preparation name different "
                          "targets", "requests_made": 0}
    epoch = int(current_epoch if current_epoch is not None else _now())
    try:
        expiration = int(issued.get("expiration_epoch", 0) or 0)
    except (TypeError, ValueError):
        expiration = 0
    if expiration and epoch > expiration:
        return {"executed": False, "stop_reason": "browser_authorization_expired",
                "detail": "the browser journey authorization has expired",
                "requests_made": 0}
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
                "stop_reason": "browser_budget_exhausted",
                "detail": "no campaign or per-asset request budget remains",
                "requests_made": 0}
    policy = BrowserPolicy(seed_url=target_url,
                           max_network_requests=bound,
                           chrome_path=chrome_path,
                           first_party_hosts=tuple(first_party_hosts))
    journey = run_browser_journey(policy)
    if not journey.get("executed"):
        return {"executed": False,
                "stop_reason": str(journey.get("stop_reason", "browser_failed")),
                "detail": str(journey.get("detail", "")),
                "requests_made": 0}
    request_id = "browser-%s" % hashlib.sha256(
        (target_url + "|" + str(issued.get("auth_id", ""))).encode(
            "utf-8")).hexdigest()[:16]
    authorization_id = str(issued.get("auth_id", ""))
    program_id = str(prepared.get("program_id", ""))
    asset = str(prepared.get("hostname", ""))
    surface = capture_browser_surface(
        root, asset=asset, program_id=program_id, request_id=request_id,
        authorization_id=authorization_id,
        capability_id="controlled_browser_discovery", journey=journey)
    journey_record = {
        "schema_version": BROWSER_SCHEMA_VERSION,
        "program_id": program_id,
        "asset": asset,
        "request_id": request_id,
        "authorization_id": authorization_id,
        "capability_id": "controlled_browser_discovery",
        "seed_url": str(journey.get("seed_url", "")),
        "final_url": str(journey.get("final_url", "")),
        "profile": str(journey.get("profile", "")),
        "javascript_executed": bool(journey.get("javascript_executed")),
        "allowed_count": int(journey.get("allowed_count", 0) or 0),
        "blocked_count": int(journey.get("blocked_count", 0) or 0),
        "bound_reached": bool(journey.get("bound_reached")),
        "allowed": [dict(item) for item in journey.get("allowed") or ()],
        "blocked": [dict(item) for item in journey.get("blocked") or ()],
        "responses": [{"url": _sanitized_url(str((info or {}).get("url", ""))),
                       "status": int((info or {}).get("status", 0) or 0),
                       "content_type": str(
                           (info or {}).get("content_type", ""))}
                      for info in (journey.get("responses") or {}).values()],
        "json_paths": list(journey.get("json_paths") or ()),
        "dom": {
            "form_count": len((journey.get("dom") or {}).get("forms") or ()),
            "link_count": len((journey.get("dom") or {}).get("links") or ()),
            "final_url": _sanitized_url(str((journey.get("dom") or {}).get(
                "final_url", ""))),
        },
        "raw_body_retained": False,
        "credentials_retained": False,
    }
    out_dir = root / "browser_journeys"
    out_dir.mkdir(parents=True, exist_ok=True)
    digest = str((surface or {}).get("digest", "")) or hashlib.sha256(
        json.dumps(journey_record, sort_keys=True).encode("utf-8")
    ).hexdigest()[:32]
    path = out_dir / ("%s.json" % digest[:32])
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(journey_record, indent=2, sort_keys=True),
                   encoding="utf-8")
    os.replace(tmp, path)
    return {
        "executed": True,
        "requests_made": int(journey.get("allowed_count", 0) or 0),
        "request_id": request_id,
        "authorization_id": authorization_id,
        "browser_journey": {
            "record": str(path), "digest": digest,
            "allowed_count": journey_record["allowed_count"],
            "blocked_count": journey_record["blocked_count"],
            "bound_reached": journey_record["bound_reached"],
            "javascript_executed": True,
            "profile": "isolated-anonymous",
        },
        "application_surface": None if surface is None else {
            "record": surface["record"], "digest": surface["digest"],
            "endpoint_count": len(surface["surface"]["endpoints"]),
            "parameter_count": len(surface["surface"]["parameters"]),
            "schema_version": SURFACE_SCHEMA_VERSION,
        },
    }


def execute_authorized_browser_acquisition(root: Path, **kwargs: Any
                                           ) -> Dict[str, Any]:
    """The existing journey, or the declared workflow when one is planned.

    ``workflow_plan.json`` inside the prepared root switches to
    :func:`agent.browser_workflow.execute_authorized_browser_workflow`.  The
    workflow entry re-applies every check the journey entry applies — prepared
    root, issued context, operator approval, target identity, expiration,
    attested allowlist and budget — so this dispatch cannot loosen a boundary.
    With no plan the behaviour is byte-for-byte the existing journey.
    """
    root = Path(root)
    if (root / "workflow_plan.json").is_file():
        from agent.browser_workflow import (
            execute_authorized_browser_workflow)
        return execute_authorized_browser_workflow(root, **kwargs)
    return execute_authorized_browser_discovery(root, **kwargs)

